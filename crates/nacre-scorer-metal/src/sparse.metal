// Compiled after projection.metal and nonlinear.metal.

struct PoolCell {
    int value;
    uint clamps;
};

struct PoolScore {
    int value;
    uint selected;
    ulong clamps;
};

struct PoolSummary {
    ulong candidates;
    ulong selected;
    ulong tail;
    ulong norm_clamps;
    ulong compression_clamps;
    ulong weight_clamps;
    ulong score_clamps;
};

struct SparseAppend {
    ulong first;
    ulong end;
    ulong channels;
    ulong gate_start;
    ulong ape_start;
    ulong pitch;
    uint lanes;
};

struct SparseSelect {
    ulong first;
    ulong end;
    ulong channels;
    ulong heads;
    ulong query_start;
    ulong weight_start;
    ulong inverse_channels;
    ulong inverse_heads;
    ulong norm_rows;
    ulong pitch;
    uint lanes;
    uint selected;
};

inline ulong sparse_index(uint2 group, uint lane, ulong pitch, uint lanes) {
    return (group.x + ulong(group.y) * pitch) * lanes + lane;
}

kernel void sparse_append(
    device const int *normalized [[buffer(0)]],
    device const int *gates [[buffer(1)]],
    device const int *ape [[buffer(2)]],
    device int *keys [[buffer(3)]],
    device int *cached_gates [[buffer(4)]],
    device PoolCell *pools [[buffer(5)]],
    device const ulong *coefficients [[buffer(6)]],
#ifdef NACRE_METAL_SPARSE_TRACE
    device int4 *logit_trace [[buffer(7)]],
    device uint4 *mass_trace [[buffer(8)]],
#endif
    constant SparseAppend &p [[buffer(9)]],
    uint2 group [[threadgroup_position_in_grid]],
    uint lane [[thread_index_in_threadgroup]]) {
    ulong i = sparse_index(group, lane, p.pitch, p.lanes);
    if (i < (p.end - p.first) * p.channels) {
        keys[p.first * p.channels + i] = normalized[i];
        cached_gates[p.first * p.channels + i] = gates[p.gate_start + i];
    }
    ulong first_pool = p.first / 4;
    if (i >= (p.end / 4 - first_pool) * p.channels) return;

    ulong pool = first_pool + i / p.channels;
    ulong channel = i % p.channels;
    int logits[4], values[4];
    ulong clamps = 0;
    int max_logit = -int(norm_limit);
    for (uint offset = 0; offset < 4; ++offset) {
        ulong position = pool * 4 + offset;
        ulong index = position * p.channels + channel;
        // A lane never reads another lane's writes. Old tail entries are
        // immutable and new entries come directly from this slab's inputs.
        long gate = position < p.first
            ? cached_gates[index] : gates[p.gate_start + index - p.first * p.channels];
        values[offset] = position < p.first
            ? keys[index] : normalized[index - p.first * p.channels];
        logits[offset] = norm_saturate(gate + ape[p.ape_start + offset * p.channels + channel], clamps);
        max_logit = max(max_logit, logits[offset]);
    }

    ulong total = 0;
    long weighted = 0;
#ifdef NACRE_METAL_SPARSE_TRACE
    uint4 masses;
#endif
    for (uint offset = 0; offset < 4; ++offset) {
        long mass = norm_exp(long(logits[offset] - max_logit) * 16384, coefficients);
        total += ulong(mass);
        weighted += mass * values[offset];
#ifdef NACRE_METAL_SPARSE_TRACE
        masses[offset] = uint(mass);
#endif
    }
    ulong cell = pool * p.channels + channel;
    int value = norm_saturate(norm_signed(weighted, total), clamps);
    pools[cell] = {value, uint(clamps)};
#ifdef NACRE_METAL_SPARSE_TRACE
    logit_trace[cell] = int4(logits[0], logits[1], logits[2], logits[3]);
    mass_trace[cell] = masses;
#endif
}

kernel void sparse_index_weights(
    device const int *projected [[buffer(0)]],
    device int2 *weights [[buffer(1)]],
    constant SparseSelect &p [[buffer(2)]],
    uint2 group [[threadgroup_position_in_grid]],
    uint lane [[thread_index_in_threadgroup]]) {
    ulong head = sparse_index(group, lane, p.pitch, p.lanes);
    if (head >= p.heads) return;
    ulong clamps = 0;
    int value = norm_saturate(norm_signed(long(projected[p.weight_start + head]) *
                                                  long(p.inverse_heads), ulong(norm_p)), clamps);
    weights[head] = int2(value, int(clamps));
}

inline Wide sparse_widen(long value) {
    ulong bits = as_type<ulong>(value);
    return {bits, 0ul - (bits >> 63)};
}

inline NormWide sparse_magnitude(Wide value, bool negative) {
    Wide magnitude = negative ? negate_wide(value) : value;
    return {magnitude.lo, magnitude.hi};
}

inline int sparse_finish(NormWide magnitude, bool negative, uint shift, thread ulong &clamps) {
    // At or below the high-limb threshold, the rounded quotient fits
    // comfortably in a signed word. The exact rounding handles the clamp edge.
    if (magnitude.hi > (ulong(norm_limit) >> (64 - shift))) {
        ++clamps;
        return negative ? -int(norm_limit) : int(norm_limit);
    }
    long value = long(norm_round_shift(magnitude, shift));
    return norm_saturate(negative ? -value : value, clamps);
}

inline int sparse_scaled_dot(Wide dot, ulong inverse, thread ulong &clamps) {
    bool negative = (dot.hi >> 63) != 0;
    NormWide magnitude = sparse_magnitude(dot, negative);
    NormWide scaled = norm_mul(magnitude.lo, inverse);
    // Fewer than 2^32 terms of magnitude at most 2^48 and an inverse
    // at most 2^30 give a product below 2^110.
    scaled.hi += magnitude.hi * inverse;
    return sparse_finish(scaled, negative, 46, clamps);
}

kernel void sparse_pool_scores(
    device const PoolCell *pools [[buffer(0)]],
    device const int *query [[buffer(1)]],
    device const int2 *weights [[buffer(2)]],
    device PoolScore *scores [[buffer(3)]],
    constant SparseSelect &p [[buffer(4)]],
    uint2 group [[threadgroup_position_in_grid]],
    uint lane [[thread_index_in_threadgroup]]) {
    ulong pool = sparse_index(group, lane, p.pitch, p.lanes);
    if (pool >= p.end / 4) return;

    Wide score = {0, 0};
    ulong clamps = 0;
    for (ulong head = 0; head < p.heads; ++head) {
        Wide dot = {0, 0};
        for (ulong c = 0; c < p.channels; ++c) {
            long product = long(query[p.query_start + head * p.channels + c]) *
                           pools[pool * p.channels + c].value;
            dot = add_wide(dot, sparse_widen(product));
        }
        int similarity = max(0, sparse_scaled_dot(dot, p.inverse_channels, clamps));
        long contribution = long(weights[head].x) * similarity;
        score = add_wide(score, sparse_widen(contribution));
    }
    bool negative = (score.hi >> 63) != 0;
    int value = sparse_finish(sparse_magnitude(score, negative), negative, 16, clamps);
    scores[pool] = {value, 0, clamps};
}

inline bool sparse_worse(uint a, uint b, device const PoolScore *scores) {
    return scores[a].value < scores[b].value ||
           (scores[a].value == scores[b].value && a > b);
}

// Maintains a heap with the worst retained pool at the root.
inline void sparse_sift(device uint *ranked, device const PoolScore *scores,
                        uint root, uint length) {
    uint item = ranked[root];
    for (uint child = 2 * root + 1; child < length; child = 2 * root + 1) {
        if (child + 1 < length && sparse_worse(ranked[child + 1], ranked[child], scores)) ++child;
        if (!sparse_worse(ranked[child], item, scores)) break;
        ranked[root] = ranked[child];
        root = child;
    }
    ranked[root] = item;
}

kernel void sparse_rank_pools(
    device PoolScore *scores [[buffer(0)]],
    device const PoolCell *pools [[buffer(1)]],
    device const int2 *weights [[buffer(2)]],
    device const NormSummary *norm [[buffer(3)]],
    device uint *ranked [[buffer(4)]],
    device uint *positions [[buffer(5)]],
    device PoolSummary *summary [[buffer(6)]],
    constant SparseSelect &p [[buffer(7)]]) {
    uint candidates = uint(p.end / 4);
    uint k = p.selected;
    PoolSummary result = {candidates, k, p.end % 4, 0, 0, 0, 0};
    for (ulong i = 0; i < p.norm_rows; ++i) result.norm_clamps += norm[i].clamps;
    for (ulong i = (p.first / 4) * p.channels; i < candidates * p.channels; ++i) {
        result.compression_clamps += pools[i].clamps;
    }
    for (ulong i = 0; i < p.heads; ++i) result.weight_clamps += weights[i].y;

    for (uint i = 0; i < k; ++i) ranked[i] = i;
    for (uint i = k / 2; i > 0; --i) sparse_sift(ranked, scores, i - 1, k);
    for (uint i = k; i < candidates; ++i) {
        if (sparse_worse(ranked[0], i, scores)) {
            ranked[0] = i;
            sparse_sift(ranked, scores, 0, k);
        }
    }
    for (uint end = k; end > 1; --end) {
        uint worst = ranked[0];
        ranked[0] = ranked[end - 1];
        ranked[end - 1] = worst;
        sparse_sift(ranked, scores, 0, end - 1);
    }
    for (uint i = 0; i < k; ++i) scores[ranked[i]].selected = 1;

    uint next = 0;
    for (uint i = 0; i < candidates; ++i) {
        result.score_clamps += scores[i].clamps;
        if (scores[i].selected) {
            for (uint b = 0; b < 4; ++b) positions[next++] = 4 * i + b;
        }
    }
    for (uint i = candidates * 4; i < p.end; ++i) positions[next++] = i;
    *summary = result;
}
