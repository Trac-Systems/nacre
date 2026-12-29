// Compiled after projection.metal to reuse its exact group dot and finish.
constant uint ROUTE_WINNERS = 8;
constant uint ROUTE_P = 1073741824;

struct RouteAssignment {
    uint slot;
    uint score;
    uint weight;
    uint rank;
    uint inverse;
};

struct RouteParams {
    uint rows;
    uint slots;
    uint assignments;
    uint audit;
};

kernel void router_project(
    device const char *weights [[buffer(0)]],
    device const uint *weight_scales [[buffer(1)]],
    device const char *codes [[buffer(2)]],
    device const uint *scales [[buffer(3)]],
    device int2 *logits [[buffer(4)]],
    constant Projection &p [[buffer(5)]],
    constant uint &first_token [[buffer(6)]],
    uint2 pos [[thread_position_in_grid]] FINISH_COUNTER_BUFFER
) {
    if (pos.x < p.rows) {
        logits[ulong(pos.y) * p.rows + pos.x] = project_row(
            weights, weight_scales, codes, scales, p, p.first_row + pos.x,
            first_token + pos.y FINISH_COUNTER_ARGUMENT);
    }
}

inline uint router_sigmoid(int logit, device const uint *sigmoids) {
    constexpr uint zero_mass = 23u * 65536u;
    uint delta = uint(abs(logit));
    uint positive = delta < zero_mass ? sigmoids[delta] : ROUTE_P;
    return logit < 0 ? ROUTE_P - positive : positive;
}

inline uint router_weight(uint score, ulong sum) {
    if (sum == 0) return 0;
    // 5 * P * P < 2^63. The quotient is at most 5 * P / 2.
    ulong numerator = 5ul * ROUTE_P * score;
    ulong divisor = 2ul * sum;
    ulong quotient = numerator / divisor;
    ulong remainder = numerator - quotient * divisor;
    return uint(quotient + ulong(remainder > divisor - remainder ||
        (remainder == divisor - remainder && (quotient & 1ul) != 0)));
}

kernel void router_select(
    device const int2 *logits [[buffer(0)]],
    device const int2 *metadata [[buffer(1)]],
    device const uint *sigmoids [[buffer(2)]],
    device RouteAssignment *routes [[buffer(3)]],
    device uint *saturations [[buffer(4)]],
    device long2 *trace [[buffer(5)]],
    constant RouteParams &p [[buffer(6)]],
    uint row [[thread_position_in_grid]]
) {
    if (row >= p.rows) return;
    uint chosen[ROUTE_WINNERS], scores[ROUTE_WINNERS];
    long corrected[ROUTE_WINNERS];
    uint filled = 0;
    uint clamps = 0;
    for (uint slot = 0; slot < p.slots; ++slot) {
        ulong index = ulong(row) * p.slots + slot;
        int2 logit = logits[index];
        clamps += uint(logit.y);
        uint score = router_sigmoid(logit.x, sigmoids);
        long rank = long(score) + 16384l * metadata[slot].x;
        if (p.audit) trace[index] = long2(score, rank);
        if (!metadata[slot].y) continue;

        // Strict comparison retains the earlier, lower numeric ID on ties.
        uint pos = filled;
        while (pos > 0 && corrected[pos - 1] < rank) --pos;
        if (pos == ROUTE_WINNERS) continue;
        filled = min(filled + 1, ROUTE_WINNERS);
        for (uint next = filled - 1; next > pos; --next) {
            chosen[next] = chosen[next - 1];
            scores[next] = scores[next - 1];
            corrected[next] = corrected[next - 1];
        }
        chosen[pos] = slot;
        scores[pos] = score;
        corrected[pos] = rank;
    }

    ulong sum = 0;
    for (uint winner = 0; winner < ROUTE_WINNERS; ++winner) sum += scores[winner];
    for (uint winner = 0; winner < ROUTE_WINNERS; ++winner) {
        ulong index = ulong(row) * ROUTE_WINNERS + winner;
        routes[index] = {chosen[winner], scores[winner], router_weight(scores[winner], sum), 0, 0};
    }
    saturations[row] = clamps;
}

// Each slot owns its count and the rank of each of its assignments. Reading
// assignment slots never races with updating the separate rank fields.
kernel void router_count(
    device RouteAssignment *routes [[buffer(0)]],
    device uint *counts [[buffer(1)]],
    constant RouteParams &p [[buffer(2)]],
    uint slot [[thread_position_in_grid]]
) {
    if (slot >= p.slots) return;
    uint count = 0;
    for (uint index = 0; index < p.assignments; ++index) {
        if (routes[index].slot == slot) routes[index].rank = count++;
    }
    counts[slot] = count;
}

kernel void router_scan(
    device uint *counts [[buffer(0)]],
    constant RouteParams &p [[buffer(1)]]
) {
    device uint *offsets = counts + p.slots;
    uint offset = 0;
    for (uint slot = 0; slot < p.slots; ++slot) {
        offsets[slot] = offset;
        offset += counts[slot];
    }
    offsets[p.slots] = offset;
}

kernel void router_scatter(
    device RouteAssignment *routes [[buffer(0)]],
    device const uint *counts [[buffer(1)]],
    device uint *order [[buffer(2)]],
    constant RouteParams &p [[buffer(3)]],
    uint index [[thread_position_in_grid]]
) {
    if (index >= p.assignments) return;
    device const uint *offsets = counts + p.slots;
    uint destination = offsets[routes[index].slot] + routes[index].rank;
    routes[index].inverse = destination;
    order[destination] = index;
}

// Used by resident consumers to stop a tile segment at its bucket boundary.
inline uint route_bucket_end(device const uint *counts, uint slots, uint slot) {
    return counts[ulong(slots) + slot + 1ul];
}
