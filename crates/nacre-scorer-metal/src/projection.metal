#include <metal_stdlib>
using namespace metal;

// Signed two's-complement i128 represented entirely with unsigned limbs.
struct Wide {
    ulong lo;
    ulong hi;
};

inline Wide add_wide(Wide a, Wide b) {
    ulong lo = a.lo + b.lo;
    return {lo, a.hi + b.hi + ulong(lo < a.lo)};
}

inline Wide negate_wide(Wide a) {
    ulong lo = 0ul - a.lo;
    return {lo, ~a.hi + ulong(lo == 0)};
}

// |d| < 2^20, m <= 2^24, s <= 2^28. The first multiplication
// fits in 44 bits; split it at bit 32 before multiplying by s.
inline Wide group_product(int d, uint m, uint s) {
    ulong a = ulong(d < 0 ? -d : d) * ulong(m);
    ulong low = (a & 0xfffffffful) * ulong(s);
    ulong high = (a >> 32) * ulong(s);
    ulong lo = low + (high << 32);
    Wide result = {lo, (high >> 32) + ulong(lo < low)};
    return d < 0 ? negate_wide(result) : result;
}

// The specified rounding and saturation, including the saturation count.
// D * (2^24 + 1) < 2^63, so every magnitude whose high limb is nonzero
// necessarily rounds beyond the activation bound. Only a u64 division is
// needed in the remaining cases. The signed sum itself is never clipped.
inline int2 round_and_saturate(Wide sum) {
    constexpr ulong divisor = 270599716864ul;
    constexpr ulong limit = 16777216ul;
    bool negative = (sum.hi >> 63) != 0;
    Wide magnitude = negative ? negate_wide(sum) : sum;
    if (magnitude.hi != 0 || magnitude.lo > divisor * limit + divisor / 2) {
        return int2(negative ? -int(limit) : int(limit), 1);
    }
    ulong quotient = magnitude.lo / divisor;
    ulong remainder = magnitude.lo - quotient * divisor;
    if (remainder > divisor - remainder ||
        (remainder == divisor - remainder && (quotient & 1ul) != 0)) {
        ++quotient;
    }
    return int2(negative ? -int(quotient) : int(quotient), 0);
}

inline Wide widen_signed(ulong bits) {
    return {bits, 0ul - (bits >> 63)};
}

// Multiply the two scales first (at most 2^52). Dividing the signed
// magnitude bound by |dot| would cost another division per group. Instead
// split the scale into two exact partial products and check their sum.
inline bool width_try_add(thread ulong &sum, int d, uint m, uint s) {
    constexpr ulong sign = 1ul << 63;
    ulong scale = ulong(m) * s;
    ulong dot = ulong(d < 0 ? 0u - uint(d) : uint(d));
    ulong low = (scale & 0xfffffffful) * dot;
    ulong high = (scale >> 32) * dot;
    ulong bound = sign - ulong(d >= 0);
    if (high > (bound >> 32) || low > bound - (high << 32)) return false;
    ulong magnitude = low + (high << 32);
    ulong term = d < 0 ? 0ul - magnitude : magnitude;
    ulong next = sum + term;
    if (((sum ^ next) & (term ^ next) & sign) != 0) return false;
    sum = next;
    return true;
}

struct SplitCarry {
    ulong low;
    ulong high;
};

inline void add_split(thread SplitCarry &stage, int d, uint m, uint s) {
    // d*m fits in 44 magnitude bits. Splitting at bit 31 keeps each low
    // magnitude below 2^59 and the high below 2^41. Even 16 equal-sign
    // terms fit in signed 64 bits per limb. Carry once per stage.
    bool negative = d < 0;
    ulong scaled = ulong(negative ? -d : d) * m;
    ulong low = (scaled & 0x7ffffffful) * s;
    ulong high = (scaled >> 31) * s;
    stage.low += negative ? 0ul - low : low;
    stage.high += negative ? 0ul - high : high;
}

inline Wide fold_split(SplitCarry stage) {
    // Carry a two's-complement signed low sum without a signed shift.
    ulong high = stage.high + (stage.low >> 31) - ((stage.low >> 63) << 33);
    return {(stage.low & 0x7ffffffful) | (high << 31),
            (high >> 33) | ((0ul - (high >> 63)) << 31)};
}

enum class WidthMode : uint { Wide, Guarded, Split };

// The low two bits of the local device address selector hold the storage
// order. Higher bits select the arithmetic on identical buffers and tiles.
inline WidthMode projection_finish(uint address) {
    return WidthMode(address >> 2);
}

enum : uint { width_stage_groups = 16 };
static_assert(width_stage_groups * 0x7ffffffful * (1ul << 28) < (1ul << 63), "split low limb");
static_assert(width_stage_groups * (1ul << 41) + (1ul << 32) < (1ul << 63), "split high limb");

struct ProjectionSum {
    Wide wide;
    ulong narrow;
    SplitCarry stage;
    bool widened;
};

inline void add_product(
    thread ProjectionSum &sum, WidthMode mode, int dot, uint peak, uint scale, uint group
) {
    if (mode == WidthMode::Guarded && !sum.widened) {
        if (width_try_add(sum.narrow, dot, peak, scale)) return;
        sum.wide = widen_signed(sum.narrow);
        sum.widened = true;
    }
    if (mode == WidthMode::Split) {
        add_split(sum.stage, dot, peak, scale);
        if ((group + 1) % width_stage_groups == 0) {
            sum.wide = add_wide(sum.wide, fold_split(sum.stage));
            sum.stage = {0, 0};
        }
    } else {
        sum.wide = add_wide(sum.wide, group_product(dot, peak, scale));
    }
}

inline Wide projection_sum(ProjectionSum sum, WidthMode mode) {
    if (mode == WidthMode::Guarded && !sum.widened) return widen_signed(sum.narrow);
    if (mode == WidthMode::Split) return add_wide(sum.wide, fold_split(sum.stage));
    return sum.wide;
}

// Two 32-bit atomics count guarded outputs across drained commands. Wrap
// of the low word contributes exactly one carry without affecting rounding.
inline void record_continuation(ProjectionSum sum, device atomic_uint *counter) {
    if (counter && sum.widened &&
        atomic_fetch_add_explicit(counter, 1u, memory_order_relaxed) == 0xffffffffu) {
        atomic_fetch_add_explicit(counter + 1, 1u, memory_order_relaxed);
    }
}

#if defined(NACRE_COUNT_FINISH)
#define FINISH_COUNTER_BUFFER , device atomic_uint *counter [[buffer(15)]]
#define FINISH_COUNTER_ARGUMENT , counter
#else
#define FINISH_COUNTER_BUFFER
#define FINISH_COUNTER_ARGUMENT , nullptr
#endif

struct Projection {
    uint first_row;
    uint rows;
    uint columns;
    uint group_shift;
    uint address;
    uint matrix_rows;
    ulong output_base;
};

// Physical code index at a group boundary, in canonical linear or tiled order.
inline ulong group_offset(constant Projection &p, uint row, uint column) {
    uint layout = p.address & 3u;
    if (layout == 0) {
        return ulong(row) * p.columns + column;
    }
    ulong tile = layout == 1
        ? ulong(row / 256) * (p.columns / 256) + column / 256
        : ulong(column / 256) * (p.matrix_rows / 256) + row / 256;
    return tile * 65536ul + (row % 256) * 256 + column % 256;
}

inline int group_dot(
    device const char *weights, device const char *activations, uint width) {
    int d = 0;
    for (uint i = 0; i < width; ++i) {
        d += int(weights[i]) * int(activations[i]);
    }
    return d;
}

// One thread owns one complete (output row, token) projection.
inline int2 project_row(
    device const char *weights,
    device const uint *weight_scales,
    device const char *activations,
    device const uint *activation_scales,
    constant Projection &p,
    uint row,
    uint token,
    device atomic_uint *counter = nullptr) {
    // Every legal group width is a power of two. Use its log2 supplied by
    // the host so addressing scales does not introduce a division per group.
    uint group_width = 1u << p.group_shift;
    uint groups = p.columns >> p.group_shift;
    ulong input_base = ulong(token) * p.columns;
    ulong scale_base = ulong(token) * groups;
    ProjectionSum sum = {};
    WidthMode mode = projection_finish(p.address);
    for (uint group = 0; group < groups; ++group) {
        uint column = group << p.group_shift;
        ulong offset = group_offset(p, row, column);
        uint s = weight_scales[offset >> p.group_shift];
        uint m = activation_scales[scale_base + group];
        int d = s == 0 || m == 0 ? 0
            : group_dot(weights + offset, activations + input_base + column, group_width);
        add_product(sum, mode, d, m, s, group);
    }
    record_continuation(sum, counter);
    return round_and_saturate(projection_sum(sum, mode));
}

#if defined(NACRE_COOPERATIVE_PROJECTION)
struct TileParams {
    Projection projection;
    uint tokens;
    uint dot_lanes;
    uint tile_tokens;
    uint simd_lanes;
};

struct TileTrace {
    Wide sum;
    int dot;
    uint peak;
    uint scale;
    uint padding;
};

template<bool Trace>
inline void project_tile(
    device const char *weights, device const uint *weight_scales,
    device const char *activations, device const uint *activation_scales,
    device int2 *outputs, constant TileParams &params, device TileTrace *trace,
    threadgroup char *codes, threadgroup uint *scales, uint2 tile, uint lane,
    device atomic_uint *counter) {
    constant Projection &p = params.projection;
    uint width = 1u << p.group_shift;
    uint groups = p.columns >> p.group_shift;
    uint row = p.first_row + tile.x;
    uint slot = lane / params.dot_lanes;
    uint dot_lane = lane % params.dot_lanes;
    ulong token = ulong(tile.y) * params.tile_tokens + slot;
    bool active = token < params.tokens;
    ulong cell = token * p.rows + tile.x;
    threadgroup char *staged_input = codes + (slot + 1) * width;
    ProjectionSum sum = {};
    WidthMode mode = projection_finish(p.address);

    // Exactly one SIMD group per threadgroup. Each subgroup owns one token,
    // and all subgroups reuse the row's staged codes and scale.
    for (uint group = 0; group < groups; ++group) {
        uint column = group << p.group_shift;
        ulong offset = group_offset(p, row, column);
        for (uint i = lane; i < width; i += params.simd_lanes) {
            codes[i] = weights[offset + i];
        }
        if (lane == 0) scales[0] = weight_scales[offset >> p.group_shift];
        if (active) {
            for (uint i = dot_lane; i < width; i += params.dot_lanes) {
                staged_input[i] = activations[token * p.columns + column + i];
            }
            if (dot_lane == 0) scales[slot + 1] = activation_scales[token * groups + group];
        }
        threadgroup_barrier(mem_flags::mem_threadgroup);

        int dot = 0;
        if (active) {
            for (uint i = dot_lane; i < width; i += params.dot_lanes) {
                dot += int(codes[i]) * int(staged_input[i]);
            }
        }
        // Every lane reaches each shuffle. Only the lower half of each
        // reduction segment consumes the shuffled value at each step.
        for (uint stride = params.dot_lanes / 2; stride > 0; stride /= 2) {
            int other = simd_shuffle_down(dot, ushort(stride));
            if (dot_lane < stride) dot += other;
        }
        if (active && dot_lane == 0) {
            uint peak = scales[slot + 1];
            uint scale = scales[0];
            add_product(sum, mode, dot, peak, scale, group);
            if (Trace) trace[cell * groups + group] = {projection_sum(sum, mode), dot, peak, scale, 0};
        }
        // Inactive tail lanes also wait before any lane overwrites scratch
        // for the next group.
        threadgroup_barrier(mem_flags::mem_threadgroup);
    }
    if (active && dot_lane == 0) {
        record_continuation(sum, counter);
        outputs[p.output_base + cell] = round_and_saturate(projection_sum(sum, mode));
    }
}

kernel void project_simd_tile(
    device const char *weights [[buffer(0)]], device const uint *weight_scales [[buffer(1)]],
    device const char *activations [[buffer(2)]], device const uint *activation_scales [[buffer(3)]],
    device int2 *outputs [[buffer(4)]], constant TileParams &p [[buffer(5)]],
    threadgroup char *codes [[threadgroup(0)]], threadgroup uint *scales [[threadgroup(1)]],
    uint2 tile [[threadgroup_position_in_grid]], ushort lane [[thread_index_in_simdgroup]]
    FINISH_COUNTER_BUFFER) {
    project_tile<false>(weights, weight_scales, activations, activation_scales,
                        outputs, p, nullptr, codes, scales, tile, lane FINISH_COUNTER_ARGUMENT);
}

#if defined(NACRE_TEST_COOPERATIVE_TRACE)
kernel void project_simd_tile_trace(
    device const char *weights [[buffer(0)]], device const uint *weight_scales [[buffer(1)]],
    device const char *activations [[buffer(2)]], device const uint *activation_scales [[buffer(3)]],
    device int2 *outputs [[buffer(4)]], constant TileParams &p [[buffer(5)]],
    device TileTrace *trace [[buffer(6)]],
    threadgroup char *codes [[threadgroup(0)]], threadgroup uint *scales [[threadgroup(1)]],
    uint2 tile [[threadgroup_position_in_grid]], ushort lane [[thread_index_in_simdgroup]]) {
    project_tile<true>(weights, weight_scales, activations, activation_scales,
                       outputs, p, trace, codes, scales, tile, lane, nullptr);
}
#endif
#endif

struct WidthParams {
    Projection projection;
    uint tokens;
    uint padding;
};

// The same logical dots and physical addressing as project_groups. The
// group-major output is kept resident and reused by every finish launch.
#if defined(NACRE_TEST_RESIDENT_WIDTHS)
kernel void resident_width_dots(
    device const char *weights [[buffer(0)]],
    device const char *activations [[buffer(1)]],
    device int *dots [[buffer(2)]],
    constant WidthParams &params [[buffer(3)]],
    uint2 pos [[thread_position_in_grid]]) {
    constant Projection &p = params.projection;
    if (pos.x >= p.rows || pos.y >= params.tokens) return;
    ulong cells = ulong(p.rows) * params.tokens;
    ulong cell = ulong(pos.y) * p.rows + pos.x;
    for (uint g = 0; g < p.columns >> p.group_shift; ++g) {
        uint column = g << p.group_shift;
        ulong offset = group_offset(p, p.first_row + pos.x, column);
        ulong input = ulong(pos.y) * p.columns + column;
        dots[g * cells + cell] =
            group_dot(weights + offset, activations + input, 1u << p.group_shift);
    }
}

#endif

struct ResidentDots {
    device const int *dots;
    device const uint *peaks;
    device const uint *scales;
    ulong cells;
    ulong cell;
    uint row;
    ulong peak_base;
};

inline uint width_scale(ResidentDots input, constant Projection &p, uint group) {
    ulong offset = group_offset(p, input.row, group << p.group_shift);
    return input.scales[offset >> p.group_shift];
}

#if defined(NACRE_TEST_RESIDENT_WIDTHS)
inline void width_trace(device Wide *trace, ResidentDots input, uint g, Wide sum) {
    trace[ulong(g / width_stage_groups) * input.cells + input.cell] = sum;
}

#endif

template<WidthMode Mode, bool Trace>
inline int2 finish_width(
    ResidentDots input, constant Projection &p, device Wide *trace) {
    uint groups = p.columns >> p.group_shift;
    ProjectionSum sum = {};
#if defined(NACRE_TEST_RESIDENT_WIDTHS)
    uint recovery = groups;
#endif
    for (uint g = 0; g < groups; ++g) {
        add_product(sum, Mode, input.dots[g * input.cells + input.cell],
                    input.peaks[input.peak_base + g], width_scale(input, p, g), g);
#if defined(NACRE_TEST_RESIDENT_WIDTHS)
        if (Trace) {
            if (sum.widened && recovery == groups) recovery = g;
            if ((g + 1) % width_stage_groups == 0 || g + 1 == groups)
                width_trace(trace, input, g, projection_sum(sum, Mode));
        }
#endif
    }
#if defined(NACRE_TEST_RESIDENT_WIDTHS)
    if (Trace) {
        ulong stages = (groups - 1) / width_stage_groups + 1;
        trace[stages * input.cells + input.cell] = {recovery, 0};
    }
#endif
    return round_and_saturate(projection_sum(sum, Mode));
}

template<WidthMode Mode, bool Trace>
inline void project_width(
    device const int *dots, device const uint *peaks, device const uint *scales,
    device int2 *output, device Wide *trace, constant WidthParams &params, uint2 pos) {
    constant Projection &p = params.projection;
    if (pos.x >= p.rows || pos.y >= params.tokens) return;
    ulong cells = ulong(p.rows) * params.tokens;
    ulong cell = ulong(pos.y) * p.rows + pos.x;
    uint groups = p.columns >> p.group_shift;
    ResidentDots input = {dots, peaks, scales, cells, cell, p.first_row + pos.x,
                          ulong(pos.y) * groups};
    output[cell] = finish_width<Mode, Trace>(input, p, trace);
}

#define WIDTH_KERNEL(NAME, MODE) \
kernel void NAME( \
    device const int *dots [[buffer(0)]], device const uint *peaks [[buffer(1)]], \
    device const uint *scales [[buffer(2)]], device int2 *output [[buffer(3)]], \
    constant WidthParams &params [[buffer(4)]], uint2 pos [[thread_position_in_grid]]) { \
    project_width<WidthMode::MODE, false>(dots, peaks, scales, output, nullptr, params, pos); \
}

WIDTH_KERNEL(resident_width_wide, Wide)
WIDTH_KERNEL(resident_width_guarded, Guarded)
WIDTH_KERNEL(resident_width_split, Split)
#undef WIDTH_KERNEL

#if defined(NACRE_TEST_RESIDENT_WIDTHS)
#define WIDTH_TRACE(NAME, MODE) \
kernel void NAME( \
    device const int *dots [[buffer(0)]], device const uint *peaks [[buffer(1)]], \
    device const uint *scales [[buffer(2)]], device int2 *output [[buffer(3)]], \
    constant WidthParams &params [[buffer(4)]], device Wide *trace [[buffer(5)]], \
    uint2 pos [[thread_position_in_grid]]) { \
    project_width<WidthMode::MODE, true>(dots, peaks, scales, output, trace, params, pos); \
}
WIDTH_TRACE(resident_width_wide_trace, Wide)
WIDTH_TRACE(resident_width_guarded_trace, Guarded)
WIDTH_TRACE(resident_width_split_trace, Split)
#undef WIDTH_TRACE
#endif

kernel void project_groups(
    device const char *weights [[buffer(0)]],
    device const uint *weight_scales [[buffer(1)]],
    device const char *activations [[buffer(2)]],
    device const uint *activation_scales [[buffer(3)]],
    device int2 *outputs [[buffer(4)]],
    constant Projection &p [[buffer(5)]],
    uint2 pos [[thread_position_in_grid]] FINISH_COUNTER_BUFFER) {
    if (pos.x < p.rows) {
        outputs[p.output_base + ulong(pos.y) * p.rows + pos.x] =
            project_row(weights, weight_scales, activations, activation_scales,
                        p, p.first_row + pos.x, pos.y FINISH_COUNTER_ARGUMENT);
    }
}
