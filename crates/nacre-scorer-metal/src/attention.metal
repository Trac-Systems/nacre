// Compiled after projection, nonlinear, sparse selection and activation packing.

struct AttentionParams {
    ulong first;
    ulong end;
    ulong kv_start;
    ulong query_start;
    ulong heads;
    ulong key_width;
    ulong value_width;
    ulong positions;
    ulong inverse;
    ulong pitch;
    uint lanes;
    uint capture;
};

struct AttentionHead {
    int maximum;
    uint logit_clamps;
    ulong denominator;
};

kernel void attention_append_kv(
    device const int *source [[buffer(0)]],
    device int *kv [[buffer(1)]],
    constant AttentionParams &p [[buffer(2)]],
    uint2 group [[threadgroup_position_in_grid]],
    uint lane [[thread_index_in_threadgroup]]) {
    ulong cell = sparse_index(group, lane, p.pitch, p.lanes);
    ulong stride = p.heads * (p.key_width + p.value_width);
    if (cell < (p.end - p.first) * stride) {
        kv[p.first * stride + cell] = source[p.kv_start + cell];
    }
}

kernel void attention_logits(
    device const uint *positions [[buffer(0)]],
    device const int *query [[buffer(1)]],
    device const int *kv [[buffer(2)]],
    device int2 *logits [[buffer(3)]],
    device Wide *raw [[buffer(4)]],
    constant AttentionParams &p [[buffer(5)]],
    uint2 group [[threadgroup_position_in_grid]],
    uint lane [[thread_index_in_threadgroup]]) {
    ulong cell = sparse_index(group, lane, p.pitch, p.lanes);
    if (cell >= p.heads * p.positions) return;
    ulong head = cell / p.positions;
    ulong pos = positions[cell % p.positions];
    ulong stride = p.key_width + p.value_width;
    device const int *key = kv + (pos * p.heads + head) * stride;
    device const int *q = query + p.query_start + head * p.key_width;
    Wide dot = {0, 0};
    for (ulong i = 0; i < p.key_width; ++i) {
        dot = add_wide(dot, sparse_widen(long(q[i]) * key[i]));
    }
    ulong clamps = 0;
    int logit = sparse_scaled_dot(dot, p.inverse, clamps);
    logits[cell] = int2(logit, int(clamps));
    if (p.capture != 0) raw[cell] = dot;
}

// One group per head, spanning the complete selection. Lanes scan
// strided positions before reducing, including any ragged final stripe.
kernel void attention_maximum(
    device const int2 *logits [[buffer(0)]],
    device AttentionHead *heads [[buffer(1)]],
    constant AttentionParams &p [[buffer(2)]],
    threadgroup NormWide *scratch [[threadgroup(0)]],
    uint2 group [[threadgroup_position_in_grid]],
    uint lane [[thread_index_in_threadgroup]]) {
    ulong head = group.x + ulong(group.y) * p.pitch;
    if (head >= p.heads) return;
    int maximum = -int(norm_limit);
    ulong clamps = 0;
    for (ulong i = lane; i < p.positions; i += p.lanes) {
        int2 cell = logits[head * p.positions + i];
        maximum = max(maximum, cell.x);
        clamps += ulong(cell.y);
    }
    scratch[lane] = {as_type<uint>(maximum), clamps};
    threadgroup_barrier(mem_flags::mem_threadgroup);
    for (uint step = p.lanes >> 1; step != 0; step >>= 1) {
        if (lane < step) {
            NormWide a = scratch[lane], b = scratch[lane + step];
            int value = max(as_type<int>(uint(a.lo)), as_type<int>(uint(b.lo)));
            scratch[lane] = {as_type<uint>(value), a.hi + b.hi};
        }
        threadgroup_barrier(mem_flags::mem_threadgroup);
    }
    if (lane == 0) heads[head] = {as_type<int>(uint(scratch[0].lo)), uint(scratch[0].hi), 0};
}

kernel void attention_masses(
    device const int2 *logits [[buffer(0)]],
    device const AttentionHead *heads [[buffer(1)]],
    device const ulong *coefficients [[buffer(2)]],
    device uint *masses [[buffer(3)]],
    constant AttentionParams &p [[buffer(4)]],
    uint2 group [[threadgroup_position_in_grid]],
    uint lane [[thread_index_in_threadgroup]]) {
    ulong cell = sparse_index(group, lane, p.pitch, p.lanes);
    if (cell >= p.heads * p.positions) return;
    long delta = long(logits[cell].x) - heads[cell / p.positions].maximum;
    masses[cell] = uint(norm_exp(delta * 16384, coefficients));
}

kernel void attention_denominator(
    device const uint *masses [[buffer(0)]],
    device AttentionHead *heads [[buffer(1)]],
    constant AttentionParams &p [[buffer(2)]],
    threadgroup NormWide *scratch [[threadgroup(0)]],
    uint2 group [[threadgroup_position_in_grid]],
    uint lane [[thread_index_in_threadgroup]]) {
    ulong head = group.x + ulong(group.y) * p.pitch;
    if (head >= p.heads) return;
    ulong sum = 0;
    for (ulong i = lane; i < p.positions; i += p.lanes) {
        sum += masses[head * p.positions + i];
    }
    sum = norm_reduce({sum, 0}, scratch, lane, p.lanes).lo;
    if (lane == 0) heads[head].denominator = sum;
}

kernel void attention_means(
    device const uint *positions [[buffer(0)]],
    device const int *kv [[buffer(1)]],
    device const uint *masses [[buffer(2)]],
    device const AttentionHead *heads [[buffer(3)]],
    device int *values [[buffer(4)]],
    device Wide *numerators [[buffer(5)]],
    constant AttentionParams &p [[buffer(6)]],
    uint2 group [[threadgroup_position_in_grid]],
    uint lane [[thread_index_in_threadgroup]]) {
    ulong cell = sparse_index(group, lane, p.pitch, p.lanes);
    if (cell >= p.heads * p.value_width) return;
    ulong head = cell / p.value_width;
    ulong stride = p.key_width + p.value_width;
    ulong offset = head * stride + p.key_width + cell % p.value_width;
    Wide sum = {0, 0};
    for (ulong i = 0; i < p.positions; ++i) {
        long term = long(masses[head * p.positions + i]) *
                    kv[ulong(positions[i]) * p.heads * stride + offset];
        sum = add_wide(sum, sparse_widen(term));
    }
    bool negative = (sum.hi >> 63) != 0;
    NormWide magnitude = sparse_magnitude(sum, negative);
    // With at most 2051 positions and |term| <= 2^54, the sum can
    // exceed 64 bits. At least one mass equals P, so the divisor is positive.
    // The exact mean is a convex combination of bounded activations.
    long mean = long(norm_mean_square(magnitude, heads[head].denominator).lo);
    values[cell] = int(negative ? -mean : mean);
    if (p.capture != 0) numerators[cell] = sum;
}

// Reuse the projection dot and finish. Keep activations and clamp flags
// separate so the next resident stage can consume the activations in place.
kernel void attention_project(
    device const char *weights [[buffer(0)]],
    device const uint *scales [[buffer(1)]],
    device const char *codes [[buffer(2)]],
    device const uint *peaks [[buffer(3)]],
    device int *output [[buffer(4)]],
    device uint *clamps [[buffer(5)]],
    constant Projection &p [[buffer(6)]],
    uint2 id [[thread_position_in_grid]] FINISH_COUNTER_BUFFER) {
    if (id.x >= p.rows) return;
    int2 pair = project_row(
        weights, scales, codes, peaks, p, p.first_row + id.x, id.y FINISH_COUNTER_ARGUMENT);
    ulong cell = ulong(id.y) * p.rows + id.x;
    output[cell] = pair.x;
    clamps[cell] = uint(pair.y);
}
