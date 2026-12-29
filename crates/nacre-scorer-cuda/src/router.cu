// Device-owned MoE routes. Slot rows are in ascending numeric slot-ID order.
static constexpr u32 ROUTER_WINNERS = 8;
static constexpr u32 ROUTER_FIELDS = 4;
static constexpr u32 ROUTER_SLOT = 0;
static constexpr u32 ROUTER_WEIGHT = 1;
static constexpr u32 ROUTER_RANK = 2;
static constexpr u32 ROUTER_INVERSE = 3;

extern "C" __global__ void router_select(
    const int* logits, const int* metadata, const u32* sigmoid,
    u32 rows, u32 slots, u32 audit, u32* assignments, i64* trace
) {
    u64 row = u64(blockIdx.x) * blockDim.x + threadIdx.x;
    if (row >= rows) return;
    u32 chosen[ROUTER_WINNERS], scores[ROUTER_WINNERS];
    i64 corrected[ROUTER_WINNERS];
    u32 filled = 0;
    for (u32 slot = 0; slot < slots; ++slot) {
        u64 at = row * slots + slot;
        // The audit records every cell, including disabled ones.
        u32 score = u32(body_sig_a(logits[at], sigmoid));
        i64 rank = i64(score) + 16384LL * metadata[slot];
        if (audit) {
            trace[2 * at] = score;
            trace[2 * at + 1] = rank;
        }
        if (!metadata[u64(slots) + slot]) continue;
        u32 pos = filled;
        // A later slot has a larger ID, so an equal score never displaces
        // an earlier candidate.
        while (pos && corrected[pos - 1] < rank) --pos;
        if (pos == ROUTER_WINNERS) continue;
        if (filled < ROUTER_WINNERS) ++filled;
        for (u32 next = filled - 1; next > pos; --next) {
            chosen[next] = chosen[next - 1];
            scores[next] = scores[next - 1];
            corrected[next] = corrected[next - 1];
        }
        chosen[pos] = slot;
        scores[pos] = score;
        corrected[pos] = rank;
    }
    // Metadata admission guarantees at least eight enabled slots.
    u64 sum = 0;
    for (u32 winner = 0; winner < ROUTER_WINNERS; ++winner) sum += scores[winner];
    for (u32 winner = 0; winner < ROUTER_WINNERS; ++winner) {
        u64 at = (row * ROUTER_WINNERS + winner) * ROUTER_FIELDS;
        assignments[at + ROUTER_SLOT] = chosen[winner];
        // 5 * P * P fits u64, and the maximum resulting weight fits u32.
        assignments[at + ROUTER_WEIGHT] =
            sum ? u32(body_round(5ULL * BODY_P * scores[winner], 2 * sum)) : 0;
    }
}

extern "C" __global__ void router_rank(
    u32 count, u32 slots, u32* assignments, u32* buckets
) {
    u64 slot = u64(blockIdx.x) * blockDim.x + threadIdx.x;
    if (slot >= slots) return;
    u32 rank = 0;
    // There is at most one assignment for a given slot in each row.
    // Walking the original row order makes the rank independent of scheduling.
    for (u64 index = 0; index < count; ++index) {
        u64 at = index * ROUTER_FIELDS;
        if (assignments[at + ROUTER_SLOT] == slot)
            assignments[at + ROUTER_RANK] = rank++;
    }
    // Bucket layout: counts[slots], offsets[slots + 1], order[count].
    buckets[slot] = rank;
}

extern "C" __global__ void router_prefix(u32 slots, u32* buckets) {
    u32* offsets = buckets + slots;
    u32 total = 0;
    for (u32 slot = 0; slot < slots; ++slot) {
        offsets[slot] = total;
        total += buckets[slot];
    }
    offsets[slots] = total;
}

extern "C" __global__ void router_scatter(
    u32 count, u32 slots, u32* assignments, u32* buckets
) {
    u64 index = u64(blockIdx.x) * blockDim.x + threadIdx.x;
    if (index >= count) return;
    u64 at = index * ROUTER_FIELDS;
    u64 slot = assignments[at + ROUTER_SLOT];
    u32 destination = buckets[u64(slots) + slot] + assignments[at + ROUTER_RANK];
    assignments[at + ROUTER_INVERSE] = destination;
    buckets[2ULL * slots + 1 + destination] = u32(index);
}

// Emit only nonempty token tiles in bucket order. Each record keeps a
// full slot ordinal and start. Physical grids may visit the list in
// multiple ordered strides without changing the route or its inverse.
extern "C" __global__ void router_expert_tiles(
    u32 count, u32 slots, const u32* buckets, u64* tiles, u64* sources
) {
    u64 active = 0;
    for (u64 slot = 0; slot < slots; ++slot) {
        const u32 length = buckets[slot];
        for (u64 start = 0; start < length; start += 16) {
            tiles[1 + active++] = slot | (start << 32);
        }
    }
    tiles[0] = active;
    const u32* order = buckets + 2ULL * slots + 1;
    for (u64 index = 0; index < count; ++index) {
        sources[index] = order[index] / ROUTER_WINNERS;
    }
}

// The inverse record points directly from original winner order to the
// stable routed row. No packed 16-bit indices or host-built fanout map.
extern "C" __global__ void resident_expert_finish(
    const u32* assignments, const int* routed, const u64* assignment_counts, int* shared,
    const unsigned char* flags, u64* counts, u32 width
) {
    const u32 channel = blockIdx.x * blockDim.x + threadIdx.x;
    const u32 token = blockIdx.y;
    u64 expert_clamps = 0;
    unsigned char clamps = 0;
    if (channel < width) {
        i64 sum = 0;
        for (u32 winner = 0; winner < ROUTER_WINNERS; ++winner) {
            const u64 record = (u64(token) * ROUTER_WINNERS + winner) * ROUTER_FIELDS;
            const u32 index = assignments[record + ROUTER_INVERSE];
            const u32 weight = assignments[record + ROUTER_WEIGHT];
            sum += i64(weight) * routed[u64(index) * width + channel];
            if (channel == 0) expert_clamps += assignment_counts[index];
        }
        const u64 index = u64(token) * width + channel;
        clamps = flags[index];
        shared[index] = body_sat(body_signed(sum, BODY_P) + shared[index], clamps);
    }
    if (expert_clamps) atomicAdd(counts + token, expert_clamps);
    body_add_clamps(clamps, counts + token);
}
