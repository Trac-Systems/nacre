// Compiled after nonlinear.metal for its exact integer RMS and Exp helpers.

constant long mix_eps = 1074;
constant uint mix_streams = 4;
constant uint mix_rows = 24;
constant uint mix_last = 39;

struct MixParams {
    ulong start;
    ulong width;
    ulong prefix;
    ulong divisor;
    ulong tokens;
    ulong module_start;
    ulong module_width;
    uint lanes;
    uint trace;
    uint interrupt;
    uint bypass;
};

struct MixCoefficients {
    long values[mix_rows];
    ulong clamps;
    ulong projection_clamps;
};

struct MixRms {
    NormWide squares;
    ulong root;
    ulong clamps;
};

kernel void mix_normalize(
    device const int *old [[buffer(0)]],
    device int *gathered [[buffer(1)]],
    device MixRms *summaries [[buffer(2)]],
    device int *normalized [[buffer(3)]],
    constant MixParams &p [[buffer(4)]],
    threadgroup NormWide *partial [[threadgroup(0)]],
    uint token [[threadgroup_position_in_grid]],
    uint lane [[thread_index_in_threadgroup]]) {
    ulong cells = mix_streams * p.width;
    device const int *source = old + p.start + token * cells;
    NormWide squares = {0, 0};
    for (ulong j = lane; j < cells; j += p.lanes) {
        long value = source[j];
        squares = norm_add(squares, {ulong(value * value), 0});
    }
    squares = norm_reduce(squares, partial, lane, p.lanes);
    if (lane == 0) {
        partial[0] = norm_ceilroot(norm_add(norm_mean_square(squares, p.divisor), {42950, 0}));
    }
    threadgroup_barrier(mem_flags::mem_threadgroup);
    ulong root = partial[0].lo;
    threadgroup_barrier(mem_flags::mem_threadgroup);

    ulong clamps = 0;
    for (ulong j = lane; j < cells; j += p.lanes) {
        int value = norm_saturate(norm_signed(long(source[j]) * norm_a, root), clamps);
        ulong channel = j % p.width;
        if (channel < p.prefix) {
            gathered[token * mix_streams * p.prefix + (j / p.width) * p.prefix + channel] = value;
        }
        if (p.trace) normalized[token * cells + j] = value;
    }
    clamps = norm_reduce({clamps, 0}, partial, lane, p.lanes).lo;
    if (lane == 0) summaries[token] = {squares, root, clamps};
}

inline void mix_rescale(thread long *matrix, bool column) {
    // The four source values for this line all contribute to the same
    // denominator before any is replaced. Lines in a pass are disjoint.
    uint stride = column ? mix_streams : 1;
    for (uint i = 0; i < mix_streams; ++i) {
        uint first = column ? i : i * mix_streams;
        long sum = mix_eps;
        for (uint j = 0; j < mix_streams; ++j) sum += matrix[first + j * stride];
        for (uint j = 0; j < mix_streams; ++j) {
            uint k = first + j * stride;
            matrix[k] = long(norm_round(ulong(matrix[k] * norm_p), ulong(sum)));
        }
    }
}

inline void mix_trace(device long *trace, thread const long *matrix) {
    for (uint j = 0; j < 16; ++j) trace[j] = matrix[j];
}

kernel void mix_coefficients(
    device const int2 *projected [[buffer(0)]],
    device const int *parameters [[buffer(1)]],
    device const ulong *exp_constants [[buffer(2)]],
    device MixCoefficients *output [[buffer(3)]],
    device int *scaled_logits [[buffer(4)]],
    device long *history [[buffer(5)]],
    constant MixParams &p [[buffer(6)]],
    uint token [[thread_position_in_grid]]) {
    if (token >= p.tokens) return;

    ulong offset = ulong(token) * mix_rows;
    int logits[mix_rows];
    ulong clamps = 0, projection_clamps = 0;
    for (uint j = 0; j < mix_rows; ++j) {
        int2 x = projected[offset + j];
        projection_clamps += ulong(x.y);
        long scaled = norm_signed(long(x.x) * parameters[min(j / mix_streams, 2u)], norm_a);
        logits[j] = norm_saturate(scaled + parameters[3 + j], clamps);
        if (p.trace) scaled_logits[offset + j] = logits[j];
    }

    long values[mix_rows];
    for (uint i = 0; i < mix_streams; ++i) {
        values[i] = norm_sig(long(logits[i]) * 16384, exp_constants) + mix_eps;
        values[mix_streams + i] = 2 * norm_sig(long(logits[mix_streams + i]) * 16384, exp_constants);
    }

    thread long *matrix = values + 2 * mix_streams;
    for (uint i = 0; i < 16; i += mix_streams) {
        thread const int *row = logits + 2 * mix_streams + i;
        int maximum = max(max(row[0], row[1]), max(row[2], row[3]));
        long masses[mix_streams], sum = 0;
        for (uint j = 0; j < mix_streams; ++j) {
            masses[j] = norm_exp((long(row[j]) - maximum) * 16384, exp_constants);
            sum += masses[j];
        }
        for (uint j = 0; j < mix_streams; ++j) {
            matrix[i + j] = long(norm_round(ulong(masses[j] * norm_p), ulong(sum))) + mix_eps;
        }
    }
    ulong trace_offset = ulong(token) * (mix_last + 1) * 16;
    if (p.trace) mix_trace(history + trace_offset, matrix);
    for (uint step = 1; step <= mix_last; ++step) {
        if (p.interrupt && step == mix_last) return;
        mix_rescale(matrix, (step & 1u) != 0);
        if (p.trace) mix_trace(history + trace_offset + step * 16, matrix);
    }
    for (uint j = 0; j < mix_rows; ++j) output[token].values[j] = values[j];
    output[token].clamps = clamps;
    output[token].projection_clamps = projection_clamps;
}

kernel void mix_collapse(
    device const int *old [[buffer(0)]],
    device const MixCoefficients *coefficients [[buffer(1)]],
    device int *hidden [[buffer(2)]],
    device ulong *counts [[buffer(3)]],
    constant MixParams &p [[buffer(4)]],
    threadgroup NormWide *partial [[threadgroup(0)]],
    uint token [[threadgroup_position_in_grid]],
    uint lane [[thread_index_in_threadgroup]]) {
    // The test interrupts the producer immediately before its final
    // column pass and must never consume the incomplete coefficients.
    if (p.interrupt) return;
    device const int *source = old + p.start + token * mix_streams * p.width;
    device const long *pre = coefficients[token].values;
    ulong clamps = 0;
    for (ulong j = lane; j < p.width; j += p.lanes) {
        long sum = 0;
        for (uint i = 0; i < mix_streams; ++i) sum += pre[i] * source[i * p.width + j];
        hidden[token * p.width + j] = norm_saturate(norm_signed(sum, norm_p), clamps);
    }
    clamps = norm_reduce({clamps, 0}, partial, lane, p.lanes).lo;
    if (lane == 0) counts[token] = clamps;
}

kernel void mix_finish(
    device const int *old [[buffer(0)]],
    device const int *module_output [[buffer(1)]],
    device const MixCoefficients *coefficients [[buffer(2)]],
    device int *next [[buffer(3)]],
    device int *head [[buffer(4)]],
    device ulong *counts [[buffer(5)]],
    constant MixParams &p [[buffer(6)]],
    threadgroup NormWide *partial [[threadgroup(0)]],
    uint token [[threadgroup_position_in_grid]],
    uint lane [[thread_index_in_threadgroup]]) {
    ulong token_start = token * mix_streams * p.width;
    device const int *source = old + p.start + token_start;
    ulong clamps = 0;
    for (ulong j = lane; j < p.width; j += p.lanes) {
        long mean = 0;
        if (p.bypass) {
            for (uint i = 0; i < mix_streams; ++i) mean += source[i * p.width + j];
        } else {
            device const long *post = coefficients[token].values + mix_streams;
            device const long *matrix = post + mix_streams;
            long module_value = j < p.module_width
                ? module_output[p.module_start + token * p.module_width + j] : 0;
            for (uint dest = 0; dest < mix_streams; ++dest) {
                long sum = post[dest] * module_value;
                for (uint src = 0; src < mix_streams; ++src) {
                    sum += matrix[src * mix_streams + dest] * source[src * p.width + j];
                }
                int value = norm_saturate(norm_signed(sum, norm_p), clamps);
                next[token_start + dest * p.width + j] = value;
                mean += value;
            }
        }
        head[token * p.width + j] = int(norm_signed(mean, mix_streams));
    }
    clamps = norm_reduce({clamps, 0}, partial, lane, p.lanes).lo;
    if (lane == 0) counts[token] = clamps;
}
