#include <metal_stdlib>
using namespace metal;

struct PackingParams {
    uint columns;
    uint width;
};

// Each lane owns a complete logical group. Inputs are in logical order
// regardless of how the consumer's weight tiles are stored.
kernel void pack_activations(
    device const int *raw [[buffer(0)]],
    device char *codes [[buffer(1)]],
    device uint *scales [[buffer(2)]],
    constant PackingParams &params [[buffer(3)]],
    uint2 id [[thread_position_in_grid]]) {
    uint groups = params.columns / params.width;
    if (id.x >= groups) {
        return;
    }
    ulong group = ulong(id.y) * groups + id.x;
    ulong base = group * params.width;
    uint maximum = 0;
    for (uint i = 0; i < params.width; ++i) {
        maximum = max(maximum, uint(abs(raw[base + i])));
    }
    scales[group] = maximum;
    for (uint i = 0; i < params.width; ++i) {
        int value = raw[base + i];
        uint magnitude = 0;
        if (maximum != 0) {
            // |value| <= 2^24, so multiplying by 127 fits in uint.
            uint numerator = 127u * uint(abs(value));
            magnitude = numerator / maximum;
            uint remainder = numerator - magnitude * maximum;
            if (remainder > maximum - remainder ||
                (remainder == maximum - remainder && (magnitude & 1u) != 0)) {
                ++magnitude;
            }
        }
        codes[base + i] = char(value < 0 ? -int(magnitude) : int(magnitude));
    }
}

// Validate both halves of each result before exposing the scalar rows.
// An invalid cell contributes a terminal marker and supplies safe input to
// later encoders. The layer checks the markers before publishing any result.
kernel void unpack_activation_cells(
    device const int2 *cells [[buffer(0)]],
    device int *values [[buffer(1)]],
    device ulong *counts [[buffer(2)]],
    constant uint &columns [[buffer(3)]],
    threadgroup ulong *partials [[threadgroup(0)]],
    uint row [[threadgroup_position_in_grid]],
    uint lane [[thread_index_in_threadgroup]],
    uint lanes [[threads_per_threadgroup]]
) {
    ulong start = ulong(row) * columns;
    ulong count = 0;
    for (ulong col = lane; col < columns; col += lanes) {
        int2 cell = cells[start + col];
        bool ok = cell.y >= 0 && cell.y <= 1 && cell.x >= -16777216 && cell.x <= 16777216
            && (cell.y == 0 || cell.x == -16777216 || cell.x == 16777216);
        values[start + col] = ok ? cell.x : 0;
        count += ok ? ulong(cell.y) : (1ul << 32);
    }
    partials[lane] = count;
    threadgroup_barrier(mem_flags::mem_threadgroup);
    if (lane == 0) {
        for (uint i = 1; i < lanes; ++i) count += partials[i];
        counts[row] = count <= columns ? count : ~0ul;
    }
}

kernel void copy_linear_words(
    device const uint *source [[buffer(0)]],
    device uint *destination [[buffer(1)]],
    constant ulong2 &range [[buffer(2)]],
    uint2 pos [[thread_position_in_grid]]
) {
    ulong index = ulong(pos.y) * range.y + pos.x;
    if (index < range.x) destination[index] = source[index];
}
