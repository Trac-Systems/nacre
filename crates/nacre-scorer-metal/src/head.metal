// Each group covers one vocabulary row band for one token. All four
// dispatches use the same fixed power-of-two threadgroup width.
enum : uint {
    head_lanes = 128,
    max_delta = 2097152,
    peak_complete = 1,
    loss_complete = 2,
};
enum : int { below_activation = -16777217 };

struct Head {
    uint rows;
    uint tiles;
    uint words;
    uint store_logits;
    uint audit;
};

inline int2 reduce_peak(threadgroup int2 *scratch, uint lane, int2 value) {
    scratch[lane] = value;
    threadgroup_barrier(mem_flags::mem_threadgroup);
    for (uint step = head_lanes / 2; step != 0; step /= 2) {
        if (lane < step) {
            int2 right = scratch[lane + step];
            scratch[lane] = int2(max(scratch[lane].x, right.x), scratch[lane].y + right.y);
        }
        threadgroup_barrier(mem_flags::mem_threadgroup);
    }
    return scratch[0];
}

inline ulong reduce_mass(threadgroup ulong *scratch, uint lane, ulong value) {
    scratch[lane] = value;
    threadgroup_barrier(mem_flags::mem_threadgroup);
    for (uint step = head_lanes / 2; step != 0; step /= 2) {
        if (lane < step) {
            scratch[lane] += scratch[lane + step];
        }
        threadgroup_barrier(mem_flags::mem_threadgroup);
    }
    return scratch[0];
}

kernel void head_project(
    device const char *weights [[buffer(0)]],
    device const uint *weight_scales [[buffer(1)]],
    device const char *activations [[buffer(2)]],
    device const uint *activation_scales [[buffer(3)]],
    device int *logits [[buffer(4)]],
    constant Projection &p [[buffer(5)]],
    device const uint *targets [[buffer(6)]],
    device int2 *peaks [[buffer(7)]],
    device uint *out [[buffer(8)]],
    constant Head &h [[buffer(9)]],
    uint2 group [[threadgroup_position_in_grid]],
    uint lane [[thread_index_in_threadgroup]] FINISH_COUNTER_BUFFER) {
    uint row = group.x * head_lanes + lane;
    uint token = group.y;
    int2 value = int2(below_activation, 0);
    if (row < h.rows) {
        value = project_row(weights, weight_scales, activations, activation_scales, p, row, token FINISH_COUNTER_ARGUMENT);
        if (h.store_logits) {
            logits[ulong(token) * h.rows + row] = value.x;
        }
        if (row == targets[token]) {
            out[ulong(token) * h.words + 1] = as_type<uint>(value.x);
        }
    }
    threadgroup int2 scratch[head_lanes];
    int2 peak = reduce_peak(scratch, lane, value);
    if (lane == 0) {
        peaks[ulong(token) * h.tiles + group.x] = peak;
    }
}

kernel void head_maximum(
    device const int2 *peaks [[buffer(0)]],
    device uint *out [[buffer(1)]],
    constant Head &h [[buffer(2)]],
    uint2 group [[threadgroup_position_in_grid]],
    uint lane [[thread_index_in_threadgroup]]) {
    uint token = group.y;
    int2 subtotal = int2(below_activation, 0);
    for (uint tile = lane; tile < h.tiles; tile += head_lanes) {
        int2 peak = peaks[ulong(token) * h.tiles + tile];
        subtotal = int2(max(subtotal.x, peak.x), subtotal.y + peak.y);
    }
    threadgroup int2 scratch[head_lanes];
    int2 peak = reduce_peak(scratch, lane, subtotal);
    if (lane == 0) {
        out[ulong(token) * h.words] = as_type<uint>(peak.x);
        out[ulong(token) * h.words + 2] = uint(peak.y);
        out[ulong(token) * h.words + 3] = peak_complete;
    }
}

kernel void head_mass_tiles(
    device const int *logits [[buffer(0)]],
    device const uint *table [[buffer(1)]],
    device const uint *out [[buffer(2)]],
    device ulong *sums [[buffer(3)]],
    device uint *audit_masses [[buffer(4)]],
    constant Head &h [[buffer(5)]],
    uint2 group [[threadgroup_position_in_grid]],
    uint lane [[thread_index_in_threadgroup]]) {
    uint row = group.x * head_lanes + lane;
    uint token = group.y;
    uint mass = 0;
    if (row < h.rows) {
        ulong cell = ulong(token) * h.rows + row;
        uint delta = uint(as_type<int>(out[ulong(token) * h.words]) - logits[cell]);
        mass = delta <= max_delta ? table[delta] : 0;
        if (h.audit) {
            audit_masses[cell] = mass;
        }
    }
    threadgroup ulong scratch[head_lanes];
    ulong sum = reduce_mass(scratch, lane, ulong(mass));
    if (lane == 0) {
        sums[ulong(token) * h.tiles + group.x] = sum;
    }
}

kernel void head_mass_total(
    device const ulong *sums [[buffer(0)]],
    device uint *out [[buffer(1)]],
    constant Head &h [[buffer(2)]],
    uint2 group [[threadgroup_position_in_grid]],
    uint lane [[thread_index_in_threadgroup]]) {
    uint token = group.y;
    ulong subtotal = 0;
    for (uint tile = lane; tile < h.tiles; tile += head_lanes) {
        subtotal += sums[ulong(token) * h.tiles + tile];
    }
    threadgroup ulong scratch[head_lanes];
    ulong sum = reduce_mass(scratch, lane, subtotal);
    if (lane == 0) {
        out[ulong(token) * h.words + 3] = loss_complete;
        out[ulong(token) * h.words + 4] = uint(sum);
        out[ulong(token) * h.words + 5] = uint(sum >> 32);
    }
}

// Copy a checked row range between resident allocations. The host supplies
// element offsets so short rows need no Metal buffer-offset alignment.
kernel void stack_copy_words(
    device const int *source [[buffer(0)]],
    device int *destination [[buffer(1)]],
    constant ulong4 &range [[buffer(2)]],
    uint2 lane [[thread_position_in_grid]]) {
    ulong index = ulong(lane.y) * range.w + lane.x;
    if (index < range.z) {
        destination[range.y + index] = source[range.x + index];
    }
}

#ifdef NACRE_METAL_STACK
kernel void stack_mix_summary(
    device const MixCoefficients *coefficients [[buffer(0)]],
    device const MixRms *rms [[buffer(1)]],
    device const ulong *collapse [[buffer(2)]],
    device ulong *counts [[buffer(3)]],
    constant ulong &rows [[buffer(4)]],
    uint row [[thread_position_in_grid]]) {
    if (row < rows) {
        counts[row] = coefficients[row].clamps + coefficients[row].projection_clamps
            + rms[row].clamps + collapse[row];
    }
}
#endif
