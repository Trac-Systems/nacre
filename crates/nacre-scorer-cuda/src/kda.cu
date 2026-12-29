// Inputs are already normalized and contain the rounded forgetting gates.
// Device state is [sequence][head][value column][key row], allowing a warp
// to read consecutive rows. The launch shape keeps each launch-width
// (64-row) column in two registers per lane across the whole slab.

template <int shift>
__device__ __forceinline__ i128 kda_round(i128 value) {
    const bool negative = value < 0;
    const auto bits = u128(value);
    const auto magnitude = negative ? u128(0) - bits : bits;
    auto quotient = magnitude >> shift;
    constexpr u64 half = 1ULL << (shift - 1);
    const u64 tail = u64(magnitude) & (2 * half - 1);
    quotient += tail > half || (tail == half && (u64(quotient) & 1));
    return negative ? -i128(quotient) : i128(quotient);
}

__device__ __forceinline__ bool kda_fits_i64(i128 value) {
    constexpr i128 bound = i128(1) << 63;
    return value >= -bound && value < bound;
}

static constexpr u32 KDA_WARP = 32;
static constexpr u32 KDA_MASK = 0xffffffffu;
static constexpr int KDA_OVERFLOW = -2147483647 - 1;

__device__ __forceinline__ i128 kda_sum(i128 value) {
    // All adds are exact. Only lane zero consumes the reduction.
    #pragma unroll
    for (int offset = 16; offset > 0; offset /= 2) {
        const auto bits = u128(value);
        const u64 low = __shfl_down_sync(KDA_MASK, u64(bits), offset);
        const u64 high = __shfl_down_sync(KDA_MASK, u64(bits >> 64), offset);
        const auto other = (u128(high) << 64) | low;
        // Complement negative bit patterns before converting to signed.
        value += high >> 63 ? -1 - i128(~other) : i128(other);
    }
    return value;
}

template <u32 resident_width>
__device__ __forceinline__ void kda_column(
    i64* state, const int* inputs, int* reads, i64* trace,
    u32 width, u32 heads, u32 head, u32 column, u32 out_column, u32 columns,
    u32 first, u32 end, bool capture
) {
    const u32 lane = threadIdx.x % KDA_WARP;
    constexpr u32 slots = resident_width == 64 ? 2 : 1;
    const u32 rows = resident_width ? resident_width : width;
    const u64 row_chunks = resident_width ? slots : (u64(rows) + KDA_WARP - 1) / KDA_WARP;
    i64 cells[slots];
    if constexpr (resident_width != 0) {
        #pragma unroll
        for (u32 slot = 0; slot < slots; ++slot) {
            const u32 row = lane + KDA_WARP * slot;
            cells[slot] = row < rows ? state[row] : 0;
        }
    }

    for (u32 pos = first; pos < end; ++pos) {
        const u64 at = u64(pos) * heads + head;
        const int* key = inputs + at * (4 * u64(width) + 1);
        const int* query = key + width;
        const int* decay = query + width;
        const int* value = decay + width;
        const int beta = value[width];
        const u64 out = at * columns + out_column;
        i128 memory = 0;
        #pragma unroll slots
        for (u64 row = lane, slot = 0; slot < row_chunks; row += KDA_WARP, ++slot) {
            if (row >= rows) continue;
            const i64 old = resident_width ? cells[slot] : state[row];
            const i64 d = i64(kda_round<30>(i128(old) * decay[row]));
            if constexpr (resident_width != 0) {
                cells[slot] = d;
            } else {
                state[row] = d;
            }
            memory += i128(key[row]) * d;
        }
        memory = kda_sum(memory);
        i64 delta = 0;
        bool overflow = false;
        if (lane == 0) {
            memory = kda_round<30>(memory);
            const i128 wide_delta = kda_round<30>((i128(value[column]) * 16384 - memory) * beta);
            overflow = !kda_fits_i64(memory) || !kda_fits_i64(wide_delta);
            if (!overflow) delta = i64(wide_delta);
        }
        if (__any_sync(KDA_MASK, overflow)) {
            if (lane == 0) reads[out] = KDA_OVERFLOW;
            return;
        }
        delta = __shfl_sync(KDA_MASK, delta, 0);

        i128 read = 0;
        #pragma unroll slots
        for (u64 row = lane, slot = 0; slot < row_chunks; row += KDA_WARP, ++slot) {
            if (row >= rows) continue;
            const i64 d = resident_width ? cells[slot] : state[row];
            const i128 next = i128(d) + kda_round<30>(i128(key[row]) * delta);
            if (!kda_fits_i64(next)) {
                overflow = true;
                continue;
            }
            const i64 narrowed = i64(next);
            if constexpr (resident_width != 0) {
                cells[slot] = narrowed;
            } else {
                state[row] = narrowed;
            }
            if (capture) trace[out * rows + row] = narrowed;
            read += i128(query[row]) * narrowed;
        }
        if (__any_sync(KDA_MASK, overflow)) {
            if (lane == 0) reads[out] = KDA_OVERFLOW;
            return;
        }
        read = kda_sum(read);
        if (lane == 0) {
            const i128 rounded = kda_round<44>(read);
            // Encode the two clamped outputs one unit outside the valid
            // activation range, preserving exact-limit reads.
            reads[out] = rounded > i128(LIMIT) ? int(LIMIT) + 1 :
                         rounded < -i128(LIMIT) ? -int(LIMIT) - 1 : int(rounded);
        }
    }
    if constexpr (resident_width != 0) {
        #pragma unroll
        for (u32 slot = 0; slot < slots; ++slot) {
            const u32 row = lane + KDA_WARP * slot;
            if (row < rows) state[row] = cells[slot];
        }
    }
}

extern "C" __global__ void kda_advance(
    i64* states, const int* batch, int* reads, i64* trace,
    u32 width, u32 heads, u32 tiles, u32 first_column, u32 columns, u32 capture
) {
    // A block tiles four independent columns. Each warp has one column and
    // all warps in a block share a head and a run of consecutive positions.
    const u32 out_column = blockIdx.x % tiles * 4 + threadIdx.x / KDA_WARP;
    if (out_column >= columns) return;
    const u32 column = first_column + out_column;
    const u32 head = blockIdx.x / tiles;
    const int* run = batch + 3 * blockIdx.y;
    const int* steps = batch + 3 * gridDim.y;
    i64* state = states + ((u64(run[0]) * heads + head) * width + column) * width;
    if (width == 64) {
        kda_column<64>(state, steps, reads, trace, width, heads, head,
                       column, out_column, columns, run[1], run[2], capture);
    } else if (width == 8) {
        kda_column<8>(state, steps, reads, trace, width, heads, head,
                      column, out_column, columns, run[1], run[2], capture);
    } else {
        kda_column<0>(state, steps, reads, trace, width, heads, head,
                      column, out_column, columns, run[1], run[2], capture);
    }
}
