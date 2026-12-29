// Compiled after projection.metal and router.metal.
constant uint EXPERT_TILE_ROWS = 4;

struct ExpertView {
    ulong code_base;
    uint first_row;
    uint matrix_rows;
    uint address;
    uint padding;
};

struct ExpertPairParams {
    uint assignments;
    uint rows;
    uint columns;
    uint group_shift;
    uint first_token;
    uint tile_rows;
    uint trace;
    uint slots;
};

inline ulong expert_group_offset(
    ExpertView view, uint row, uint column, uint columns
) {
    uint layout = view.address & 3u;
    if (layout == 0) return ulong(row) * columns + column;
    ulong tile = layout == 1
        ? ulong(row / 256) * (columns / 256) + column / 256
        : ulong(column / 256) * (view.matrix_rows / 256) + row / 256;
    return tile * 65536ul + (row % 256) * 256 + column % 256;
}

kernel void expert_gather(
    device const uint *order [[buffer(0)]],
    device const char *codes [[buffer(1)]],
    device const uint *scales [[buffer(2)]],
    device char *gathered_codes [[buffer(3)]],
    device uint *gathered_scales [[buffer(4)]],
    constant ExpertPairParams &p [[buffer(5)]],
    uint2 pos [[thread_position_in_grid]]
) {
    uint groups = p.columns >> p.group_shift;
    if (pos.x >= groups) return;
    uint token = p.first_token + order[pos.y] / ROUTE_WINNERS;
    uint column = pos.x << p.group_shift;
    ulong input = ulong(token) * p.columns + column;
    ulong output = ulong(pos.y) * p.columns + column;
    for (uint i = 0; i < (1u << p.group_shift); ++i) {
        gathered_codes[output + i] = codes[input + i];
    }
    gathered_scales[ulong(pos.y) * groups + pos.x] = scales[ulong(token) * groups + pos.x];
}

inline void expert_project(
    device const RouteAssignment *routes,
    device const uint *counts,
    device const uint *order,
    device const ExpertView *descriptors,
    device const char *weights,
    device const uint *weight_scales,
    device const char *codes,
    device const uint *scales,
    device int2 *output,
    device uint4 *trace,
    constant ExpertPairParams &p,
    uint2 pos,
    uint branch,
    device atomic_uint *counter = nullptr
) {
    if (pos.x >= p.rows) return;
    uint start = pos.y * p.tile_rows;
    uint end = min(start + p.tile_rows, p.assignments);
    uint groups = p.columns >> p.group_shift;
    uint width = 1u << p.group_shift;
    uint passes = 0;
    uint nonzero_groups = 0;
    for (uint first = start; first < end; ) {
        uint slot = routes[order[first]].slot;
        uint next = min(end, route_bucket_end(counts, p.slots, slot));
        uint live = next - first;
        ExpertView view = descriptors[ulong(slot) * 2ul + branch];
        ProjectionSum sums[EXPERT_TILE_ROWS] = {};
        WidthMode mode = projection_finish(view.address);
        for (uint g = 0; g < groups; ++g) {
            uint column = g << p.group_shift;
            ulong offset = view.code_base + expert_group_offset(view, view.first_row + pos.x, column, p.columns);
            uint s = weight_scales[offset >> p.group_shift];
            if (s == 0) {
                if (mode == WidthMode::Split) {
                    for (uint j = 0; j < live; ++j) add_product(sums[j], mode, 0, 0, 0, g);
                }
                continue;
            }
            ++nonzero_groups;
            int dots[EXPERT_TILE_ROWS] = {};
            for (uint i = 0; i < width; ++i) {
                int w = int(weights[offset + i]);
                for (uint j = 0; j < live; ++j) {
                    dots[j] += w * int(codes[ulong(first + j) * p.columns + column + i]);
                }
            }
            for (uint j = 0; j < live; ++j) {
                uint m = scales[ulong(first + j) * groups + g];
                add_product(sums[j], mode, dots[j], m, s, g);
            }
        }
        // Each entry in order is unique. Both outputs use the original
        // flattened (source token, winner rank) order despite bucketed work.
        for (uint j = 0; j < live; ++j) {
            record_continuation(sums[j], counter);
            output[ulong(order[first + j]) * p.rows + pos.x] = round_and_saturate(projection_sum(sums[j], mode));
        }
        ++passes;
        first = next;
    }
    if (p.trace) {
        trace[ulong(pos.y) * p.rows + pos.x] =
            uint4(end - start, passes, passes * groups, nonzero_groups);
    }
}

#define EXPERT_PROJECT(NAME, BRANCH) \
kernel void NAME( \
    device const RouteAssignment *routes [[buffer(0)]], \
    device const uint *counts [[buffer(1)]], \
    device const uint *order [[buffer(2)]], \
    device const ExpertView *descriptors [[buffer(3)]], \
    device const char *weights [[buffer(4)]], \
    device const uint *weight_scales [[buffer(5)]], \
    device const char *codes [[buffer(6)]], \
    device const uint *scales [[buffer(7)]], \
    device int2 *output [[buffer(8)]], \
    device uint4 *trace [[buffer(9)]], \
    constant ExpertPairParams &p [[buffer(10)]], \
    uint2 pos [[thread_position_in_grid]] FINISH_COUNTER_BUFFER \
) { \
    expert_project(routes, counts, order, descriptors, weights, weight_scales, codes, scales, \
        output, trace, p, pos, BRANCH FINISH_COUNTER_ARGUMENT); \
}

EXPERT_PROJECT(expert_gate, 0)
EXPERT_PROJECT(expert_up, 1)

// A projection over direct input rows. The down atlas starts with dense or
// shared at index zero, then has one entry for each router slot ordinal.
struct BlockProjection {
    uint columns;
    uint rows;
    uint group_shift;
    uint first_token;
    uint view;
    uint routed;
};

inline void expert_block_dot(
    device const ExpertView *descriptors,
    device const char *weights,
    device const uint *weight_scales,
    device const char *codes,
    device const uint *scales,
    device const RouteAssignment *routes,
    device int2 *output,
    constant BlockProjection &p,
    uint2 pos,
    device atomic_uint *counter = nullptr
) {
    if (pos.x >= p.rows) return;
    ExpertView view = descriptors[p.routed ? 1 + routes[pos.y].slot : p.view];
    uint token = p.first_token + pos.y;
    uint width = 1u << p.group_shift;
    uint groups = p.columns >> p.group_shift;
    ProjectionSum sum = {};
    WidthMode mode = projection_finish(view.address);
    for (uint g = 0; g < groups; ++g) {
        uint column = g << p.group_shift;
        ulong offset = view.code_base + expert_group_offset(view, view.first_row + pos.x, column, p.columns);
        uint s = weight_scales[offset >> p.group_shift];
        uint m = scales[ulong(token) * groups + g];
        int dot = s == 0 || m == 0 ? 0
            : group_dot(weights + offset, codes + ulong(token) * p.columns + column, width);
        add_product(sum, mode, dot, m, s, g);
    }
    record_continuation(sum, counter);
    output[ulong(pos.y) * p.rows + pos.x] = round_and_saturate(projection_sum(sum, mode));
}

#define BLOCK_PROJECT(NAME) \
kernel void NAME( \
    device const ExpertView *descriptors [[buffer(0)]], \
    device const char *weights [[buffer(1)]], \
    device const uint *weight_scales [[buffer(2)]], \
    device const char *codes [[buffer(3)]], \
    device const uint *scales [[buffer(4)]], \
    device const RouteAssignment *routes [[buffer(5)]], \
    device int2 *output [[buffer(6)]], \
    constant BlockProjection &p [[buffer(7)]], \
    uint2 pos [[thread_position_in_grid]] FINISH_COUNTER_BUFFER \
) { \
    expert_block_dot(descriptors, weights, weight_scales, codes, scales, routes, output, p, pos FINISH_COUNTER_ARGUMENT); \
}

BLOCK_PROJECT(expert_block_project)
BLOCK_PROJECT(expert_block_down)

inline ulong expert_round(ulong n, ulong d) {
    ulong q = n / d, r = n % d;
    return q + ulong(r > d - r || (r == d - r && (q & 1ul) != 0));
}

inline long expert_round_signed(long n, ulong d) {
    return n < 0 ? -long(expert_round(ulong(-n), d)) : long(expert_round(ulong(n), d));
}

inline int2 expert_saturate(long value) {
    constexpr long bound = 16777216l;
    return int2(int(clamp(value, -bound, bound)), int(value < -bound || value > bound));
}

kernel void expert_swiglu_g16(
    device const int2 *gate [[buffer(0)]],
    device const int2 *up [[buffer(1)]],
    device const uint *sigmoids [[buffer(2)]],
    device int2 *hidden [[buffer(3)]],
    device char *codes [[buffer(4)]],
    device uint *scales [[buffer(5)]],
    constant uint &groups [[buffer(6)]],
    uint2 pos [[thread_position_in_grid]]
) {
    if (pos.x >= groups) return;
    ulong group = ulong(pos.y) * groups + pos.x;
    ulong base = group * 16;
    constexpr int clip = 10 * 65536;
    uint peak = 0;
    int values[16];
    for (uint i = 0; i < 16; ++i) {
        int g = min(gate[base + i].x, clip);
        int u = clamp(up[base + i].x, -clip, clip);
        // |g| is already in activation range and sigmoid is in [0,P],
        // so the SiLU rounding cannot saturate before the multiply.
        long silu = expert_round_signed(long(g) * router_sigmoid(g, sigmoids), ROUTE_P);
        int2 result = expert_saturate(expert_round_signed(silu * u, 65536ul));
        hidden[base + i] = result;
        values[i] = result.x;
        peak = max(peak, uint(abs(result.x)));
    }
    scales[group] = peak;
    for (uint i = 0; i < 16; ++i) {
        long code = peak == 0 ? 0 : expert_round_signed(127l * values[i], peak);
        codes[base + i] = char(code);
    }
}

inline ulong4 expert_clamps(
    device const int2 *gate, device const int2 *up, device const int2 *hidden,
    device const int2 *down, uint row, uint width, uint columns
) {
    ulong4 counts = 0;
    for (uint i = 0; i < width; ++i) {
        ulong j = ulong(row) * width + i;
        counts.x += ulong(gate[j].y);
        counts.y += ulong(up[j].y);
        counts.z += ulong(hidden[j].y);
    }
    for (uint i = 0; i < columns; ++i) counts.w += ulong(down[ulong(row) * columns + i].y);
    return counts;
}

kernel void expert_block_gather(
    device const RouteAssignment *routes [[buffer(0)]],
    device const int2 *base_down [[buffer(1)]],
    device const int2 *routed_down [[buffer(2)]],
    device int2 *output [[buffer(3)]],
    constant uint &columns [[buffer(4)]],
    uint2 pos [[thread_position_in_grid]]
) {
    if (pos.x >= columns) return;
    uint start = pos.y * ROUTE_WINNERS;
    uint order[ROUTE_WINNERS];
    for (uint i = 0; i < ROUTE_WINNERS; ++i) {
        uint slot = routes[start + i].slot;
        uint j = i;
        while (j > 0 && routes[order[j - 1]].slot > slot) {
            order[j] = order[j - 1];
            --j;
        }
        order[j] = start + i;
    }
    // Eight products of u32 route weights (<= 5P/2) and signed
    // activations (<= 2^24) have an absolute sum below 2^59.
    long sum = 0;
    for (uint i = 0; i < ROUTE_WINNERS; ++i) {
        uint j = order[i];
        sum += long(routes[j].weight) * routed_down[ulong(j) * columns + pos.x].x;
    }
    ulong cell = ulong(pos.y) * columns + pos.x;
    output[cell] = expert_saturate(expert_round_signed(sum, ROUTE_P) + base_down[cell].x);
}

struct BlockSummaryParams {
    uint tokens;
    uint width;
    uint columns;
    uint routed;
};

kernel void expert_block_counts(
    device const int2 *base_gate [[buffer(0)]],
    device const int2 *base_up [[buffer(1)]],
    device const int2 *base_hidden [[buffer(2)]],
    device const int2 *base_down [[buffer(3)]],
    device const int2 *route_gate [[buffer(4)]],
    device const int2 *route_up [[buffer(5)]],
    device const int2 *route_hidden [[buffer(6)]],
    device const int2 *route_down [[buffer(7)]],
    device const int2 *output [[buffer(8)]],
    device ulong4 *counts [[buffer(9)]],
    constant BlockSummaryParams &p [[buffer(10)]],
    uint token [[thread_position_in_grid]]
) {
    if (token >= p.tokens) return;
    ulong4 base = expert_clamps(base_gate, base_up, base_hidden, base_down, token, p.width, p.columns);
    ulong4 routed = 0;
    ulong gather = 0;
    if (p.routed) {
        for (uint i = 0; i < ROUTE_WINNERS; ++i) {
            routed += expert_clamps(route_gate, route_up, route_hidden, route_down,
                token * ROUTE_WINNERS + i, p.width, p.columns);
        }
        for (uint i = 0; i < p.columns; ++i) gather += ulong(output[ulong(token) * p.columns + i].y);
    }
    counts[ulong(token) * 3] = base;
    counts[ulong(token) * 3 + 1] = routed;
    counts[ulong(token) * 3 + 2] = ulong4(gather, 0, 0, 0);
}
