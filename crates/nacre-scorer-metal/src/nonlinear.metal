#include <metal_stdlib>
using namespace metal;

constant long norm_a = 65536;
constant long norm_p = 1073741824;
constant long norm_limit = 16777216;
constant uint norm_grid_last = 4 * 65536;

struct NormWide {
    ulong lo;
    ulong hi;
};

inline NormWide norm_add(NormWide a, NormWide b) {
    ulong lo = a.lo + b.lo;
    return {lo, a.hi + b.hi + ulong(lo < a.lo)};
}

inline NormWide norm_mul(ulong a, ulong b) {
    ulong low = (a & 0xfffffffful) * (b & 0xfffffffful);
    ulong cross_a = (a >> 32) * (b & 0xfffffffful);
    ulong cross_b = (a & 0xfffffffful) * (b >> 32);
    ulong hi = (a >> 32) * (b >> 32) + (cross_a >> 32) + (cross_b >> 32);
    return norm_add(norm_add({low, hi}, {cross_a << 32, 0}), {cross_b << 32, 0});
}

inline ulong norm_round(ulong n, ulong d) {
    ulong q = n / d, r = n % d;
    return q + ulong(r > d - r || (r == d - r && (q & 1ul)));
}

inline long norm_signed(long n, ulong d) {
    return n < 0 ? -long(norm_round(ulong(-n), d)) : long(norm_round(ulong(n), d));
}

// All scaled products have a quotient that fits u64. The fractional bits
// are wholly in the low limb for both callers (shifts 16 and 40).
inline ulong norm_round_shift(NormWide n, uint shift) {
    ulong q = (n.hi << (64 - shift)) | (n.lo >> shift);
    ulong half_way = 1ul << (shift - 1);
    ulong rest = n.lo & ((half_way << 1) - 1);
    return q + ulong(rest > half_way || (rest == half_way && (q & 1ul)));
}

inline NormWide norm_mean_square(NormWide n, ulong d) {
    if (n.hi == 0) return {norm_round(n.lo, d), 0};
    // Restoring division. Carry handles a divisor above 2^63 as well.
    NormWide q = {0, 0};
    ulong rest = 0;
    for (int limb = 1; limb >= 0; --limb) {
        ulong word = limb ? n.hi : n.lo;
        ulong quotient = 0;
        for (int bit = 63; bit >= 0; --bit) {
            bool carry = (rest >> 63) != 0;
            rest = (rest << 1) | ((word >> bit) & 1ul);
            if (carry || rest >= d) {
                rest -= d;
                quotient |= 1ul << bit;
            }
        }
        if (limb) q.hi = quotient;
        else q.lo = quotient;
    }
    return norm_add(q, {ulong(rest > d - rest || (rest == d - rest && (q.lo & 1ul))), 0});
}

inline NormWide norm_ceilroot(NormWide n) {
    // Restore one root bit per pair of input bits. The remainder and trial
    // divisor may both exceed u64 on the last iteration.
    NormWide rest = {0, 0};
    ulong root = 0;
    int limb = n.hi != 0;
    ulong first = limb ? n.hi : n.lo;
    int bit = first == 0 ? 0 : (63 - int(clz(first))) & ~1;
    for (; limb >= 0; --limb, bit = 62) {
        ulong word = limb ? n.hi : n.lo;
        for (; bit >= 0; bit -= 2) {
            rest = {(rest.lo << 2) | ((word >> bit) & 3ul), (rest.hi << 2) | (rest.lo >> 62)};
            NormWide trial = {(root << 2) | 1ul, root >> 62};
            root <<= 1;
            if (rest.hi > trial.hi || (rest.hi == trial.hi && rest.lo >= trial.lo)) {
                rest = {rest.lo - trial.lo, rest.hi - trial.hi - ulong(rest.lo < trial.lo)};
                root |= 1ul;
            }
        }
    }
    return norm_add({root, 0}, {ulong(rest.lo != 0 || rest.hi != 0), 0});
}

inline long norm_exp(long x, device const ulong *coefficients) {
    if (x < -32 * norm_p) return 0;
    // The host checks A_log at upload. All other callers pass x <= 0.
    long ln2 = long(coefficients[0]), scaled = 1024 * x;
    long b = scaled / ln2, t = scaled % ln2;
    if (t < 0) {
        --b;
        t += ln2;
    }
    ulong y = coefficients[13];
    for (int j = 12; j > 0; --j) {
        y = coefficients[j] + norm_round_shift(norm_mul(y, ulong(t)), 40);
    }
    long value = b < 10 ? long(norm_round_shift({y, 0}, uint(10 - b))) : long(y << (b - 10));
    return x <= 0 ? min(norm_p, value) : value;
}

inline long norm_sigmoid(long mass, bool negative) {
    long positive = long(norm_round(ulong(norm_p) * ulong(norm_p), ulong(norm_p + mass)));
    return negative ? norm_p - positive : positive;
}

inline long norm_sig(long x, device const ulong *coefficients) {
    long mass = x < -32 * norm_p || x > 32 * norm_p
        ? 0 : norm_exp(x > 0 ? -x : x, coefficients);
    return norm_sigmoid(mass, x < 0);
}

inline long norm_sig_a(int x, device const uint *grid, device const ulong *coefficients) {
    uint magnitude = uint(x < 0 ? -x : x);
    long mass = magnitude <= norm_grid_last
        ? grid[magnitude]
        : norm_exp(-long(magnitude) * 16384, coefficients);
    return norm_sigmoid(mass, x < 0);
}

inline int norm_saturate(long x, thread ulong &count) {
    count += ulong(x < -norm_limit || x > norm_limit);
    return int(clamp(x, -norm_limit, norm_limit));
}

inline NormWide norm_reduce(NormWide value, threadgroup NormWide *scratch, uint lane, uint lanes) {
    scratch[lane] = value;
    threadgroup_barrier(mem_flags::mem_threadgroup);
    for (uint step = lanes >> 1; step != 0; step >>= 1) {
        if (lane < step) scratch[lane] = norm_add(scratch[lane], scratch[lane + step]);
        threadgroup_barrier(mem_flags::mem_threadgroup);
    }
    NormWide result = scratch[0];
    threadgroup_barrier(mem_flags::mem_threadgroup);
    return result;
}

struct NormParams {
    ulong start[4];
    ulong rows;
    ulong width;
    ulong columns;
    ulong divisor;
    ulong period;
    ulong grid_pitch;
    uint operation;
    uint lanes;
};

struct NormSummary {
    ulong clamps;
    long mean;
    NormWide squares;
    ulong root;
    long rate;
    long beta;
};

enum NormOperation : uint {
    rms, weighted_rms, stream_prefix, centered, unit, query,
    sigmoid, silu, gated, swiglu, forget
};

kernel void nonlinear_norm(
    device const int *source [[buffer(0)]],
    device const int *gain [[buffer(1)]],
    device const int *bias [[buffer(2)]],
    device int *output [[buffer(6)]],
    device NormSummary *summaries [[buffer(7)]],
    constant NormParams &p [[buffer(8)]],
    threadgroup NormWide *scratch [[threadgroup(0)]],
    uint2 group [[threadgroup_position_in_grid]],
    uint lane [[thread_index_in_threadgroup]]) {
    ulong row = group.x + ulong(group.y) * p.grid_pitch;
    if (row >= p.rows) return;
    device const int *x = source + p.start[0] + row * p.width;
    ulong parameter = (row % p.period) * p.width;
    long mean = 0;
    if (p.operation == centered) {
        long sum = 0;
        for (ulong j = lane; j < p.width; j += p.lanes) sum += x[j];
        mean = norm_signed(as_type<long>(norm_reduce({as_type<ulong>(sum), 0}, scratch, lane, p.lanes).lo), p.width);
    }
    NormWide squares = {0, 0};
    for (ulong j = lane; j < p.width; j += p.lanes) {
        long v = long(x[j]) - mean;
        squares = norm_add(squares, {ulong(v * v), 0});
    }
    squares = norm_reduce(squares, scratch, lane, p.lanes);
    bool is_unit = p.operation == unit || p.operation == query;
    ulong root = 0;
    if (lane == 0) {
        NormWide average = is_unit ? squares : norm_mean_square(squares, p.divisor);
        ulong epsilon = is_unit || p.operation == centered ? 4295 : 42950;
        // The largest legal activation row is shorter than 2^34.
        scratch[0] = norm_ceilroot(norm_add(average, {epsilon, 0}));
    }
    threadgroup_barrier(mem_flags::mem_threadgroup);
    root = scratch[0].lo;
    threadgroup_barrier(mem_flags::mem_threadgroup);
    ulong count = 0;
    ulong work = p.operation == stream_prefix ? p.width : p.columns;
    for (ulong j = lane; j < work; j += p.lanes) {
        long value = long(x[j]) - mean;
        if (is_unit) {
            value = (value * norm_p) / long(root);
            if (p.operation == query) value = norm_signed(value * long(p.divisor), ulong(norm_p));
        } else {
            long weight = p.operation == centered ? gain[p.start[1] + parameter + j]
                : p.operation == weighted_rms ? gain[p.start[1] + j] : norm_a;
            value = norm_signed(value * weight, root);
            if (p.operation == centered) value += bias[p.start[2] + parameter + j];
            value = norm_saturate(value, count);
        }
        ulong column = j;
        if (p.operation == stream_prefix) {
            // Clamps in the discarded suffix still count.
            ulong stream_width = p.width / 4;
            ulong prefix = p.columns / 4;
            ulong local = j % stream_width;
            if (local >= prefix) continue;
            column = (j / stream_width) * prefix + local;
        }
        output[row * p.columns + column] = int(value);
    }
    count = norm_reduce({count, 0}, scratch, lane, p.lanes).lo;
    if (lane == 0) summaries[row] = {count, mean, squares, root, 0, 0};
}

kernel void nonlinear_gate(
    device const int *source [[buffer(0)]],
    device const int *aux [[buffer(1)]],
    device const int *bias [[buffer(2)]],
    device const int *a_log [[buffer(3)]],
    device const ulong *coefficients [[buffer(4)]],
    device const uint *grid [[buffer(5)]],
    device int *output [[buffer(6)]],
    device NormSummary *summaries [[buffer(7)]],
    constant NormParams &p [[buffer(8)]],
    threadgroup NormWide *scratch [[threadgroup(0)]],
    uint2 group [[threadgroup_position_in_grid]],
    uint lane [[thread_index_in_threadgroup]]) {
    ulong row = group.x + ulong(group.y) * p.grid_pitch;
    if (row >= p.rows) return;
    ulong head = row % p.period, start = row * p.width;
    long rate = 0, beta = 0;
    if (p.operation == forget) {
        if (lane == 0) {
            rate = norm_exp(long(a_log[p.start[3] + head]) * 16384, coefficients);
            beta = norm_sig_a(aux[p.start[1] + row], grid, coefficients);
            scratch[0] = {ulong(rate), ulong(beta)};
        }
        threadgroup_barrier(mem_flags::mem_threadgroup);
        rate = long(scratch[0].lo);
        beta = long(scratch[0].hi);
        threadgroup_barrier(mem_flags::mem_threadgroup);
    }
    ulong count = 0;
    for (ulong j = lane; j < p.width; j += p.lanes) {
        int x = source[p.start[0] + start + j];
        int value;
        if (p.operation == forget) {
            int f = norm_saturate(long(x) + bias[p.start[2] + head * p.width + j], count);
            long scaled = long(norm_round_shift(norm_mul(ulong(rate), ulong(f < 0 ? -f : f)), 16));
            long sig = norm_sig(f < 0 ? -scaled : scaled, coefficients);
            value = int(norm_exp(-5 * sig, coefficients));
        } else if (p.operation == sigmoid) {
            value = int(norm_sig_a(x, grid, coefficients));
        } else {
            constexpr int clip = 10 * 65536;
            int gate = p.operation == gated ? aux[p.start[1] + start + j] : x;
            if (p.operation == swiglu) gate = min(gate, clip);
            int activation = p.operation == gated ? x : gate;
            value = norm_saturate(norm_signed(long(activation) * norm_sig_a(gate, grid, coefficients), ulong(norm_p)), count);
            if (p.operation == swiglu) {
                int up = clamp(aux[p.start[1] + start + j], -clip, clip);
                value = norm_saturate(norm_signed(long(value) * up, ulong(norm_a)), count);
            }
        }
        output[start + j] = value;
    }
    count = norm_reduce({count, 0}, scratch, lane, p.lanes).lo;
    if (lane == 0) summaries[row] = {count, 0, {0, 0}, 0, rate, beta};
}

#ifdef NACRE_METAL_NONLINEAR_PROBE
struct NormProbe {
    NormWide wide;
    ulong divisor;
    long exp_input;
    long sig_input;
    long activation;
};

kernel void nonlinear_probe(
    device const NormProbe *input [[buffer(0)]],
    device const ulong *coefficients [[buffer(4)]],
    device const uint *grid [[buffer(5)]],
    device NormProbe *output [[buffer(6)]],
    constant ulong &rows [[buffer(8)]],
    uint index [[thread_position_in_grid]]) {
    if (index >= rows) return;
    NormProbe p = input[index];
    NormWide mean = norm_mean_square(p.wide, p.divisor);
    NormWide root = norm_ceilroot(p.wide);
    ulong status = root.hi | (ulong(p.exp_input > 16 * norm_p) << 1);
    output[2ul * index] = {
        root, status, p.exp_input > 16 * norm_p ? 0 : norm_exp(p.exp_input, coefficients),
        norm_sig(p.sig_input, coefficients), norm_sig_a(int(p.activation), grid, coefficients)};
    output[2ul * index + 1] = {mean, 0, 0, 0, 0};
}
#endif
