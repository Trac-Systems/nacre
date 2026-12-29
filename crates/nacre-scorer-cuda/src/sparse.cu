// Causal sparse attention for the strict warm body. Each slab carries one
// descriptor per token, followed by one descriptor per contiguous run.
static constexpr u32 SPARSE_POOL = 4;
static constexpr u32 SPARSE_KEEP = 512;
static constexpr u32 SPARSE_ATTENDED = SPARSE_POOL * SPARSE_KEEP + SPARSE_POOL - 1;
static constexpr u32 SPARSE_POOL_ID_BITS = 18; // T / SPARSE_POOL is 2^18.
static constexpr u32 SPARSE_WARPS = BODY_BLOCK / 32;

struct SparseRow {
    u32 kv_base;
    u32 pool_base;
    u32 visible;
};

struct SparseRun {
    u32 sequence;
    u32 first;
    u32 end;
};

__device__ __forceinline__ int sparse_scaled(
    i128 sum, u32 inverse, u32 shift, unsigned char& flags
) {
    // At most (2^32 - 1) products of magnitude 2^48 and an inverse
    // below 2^30. The rounded quotient for shift 46 fits u64.
    const bool negative = sum < 0;
    const auto magnitude = u128(negative ? -sum : sum);
    const u64 quotient = body_shift(magnitude * inverse, shift);
    if (quotient > LIMIT) {
        ++flags;
        return negative ? -int(LIMIT) : int(LIMIT);
    }
    return negative ? -int(quotient) : int(quotient);
}

// The caller reads the dot from lane zero. A signed 64-bit accumulator
// suffices for fewer than 2^15 products even when every activation clamps.
__device__ __forceinline__ i128 sparse_dot(const int* query, const int* key, u32 width) {
    const u32 lane = threadIdx.x % 32;
    if (width < (1u << 15)) {
        i64 sum = 0;
        for (u32 j = lane; j < width; j += 32)
            sum += i64(query[j]) * key[j];
        #pragma unroll
        for (int step = 16; step > 0; step /= 2)
            sum += __shfl_down_sync(0xffffffff, sum, step);
        return sum;
    }
    i128 sum = 0;
    for (u64 j = lane; j < width; j += 32)
        sum += i64(query[j]) * key[j];
    return kda_sum(sum);
}

extern "C" __global__ void sparse_append(
    const SparseRow* rows, const int* kv, const int* index_weights, int* cache,
    int* scaled, u64* counts, u32 kv_width, u32 index_heads, u32 inverse
) {
    const u32 row = blockIdx.y;
    const u64 col = u64(blockIdx.x) * BODY_BLOCK + threadIdx.x;
    const SparseRow meta = rows[row];
    if (col < kv_width)
        cache[(u64(meta.kv_base) + meta.visible - 1) * kv_width + col] =
            kv[u64(row) * kv_width + col];
    unsigned char clamps = 0;
    if (col < index_heads) {
        const u64 offset = u64(row) * index_heads + col;
        scaled[offset] = body_sat(body_signed(i64(index_weights[offset]) * inverse, BODY_P), clamps);
    }
    body_add_clamps(clamps, &counts[row]);
}

// Each run contains the rows of one sequence in this slab. Fold output
// projection flags into the previously accumulated row diagnostics.
extern "C" __global__ void sparse_count_runs(
    const SparseRow* rows, const u64* counts, const unsigned char* flags,
    u64* totals, u32 slab, u64 width
) {
    const auto* runs = reinterpret_cast<const SparseRun*>(rows + slab);
    const SparseRun run = runs[blockIdx.x];
    u64 total = 0;
    for (u32 row = run.first + threadIdx.x; row < run.end; row += BODY_BLOCK)
        total += counts[row];
    for (u64 cell = u64(run.first) * width + threadIdx.x; cell < u64(run.end) * width; cell += BODY_BLOCK)
        total += flags[cell];
    total = head_reduce<false>(total, u64(0));
    if (threadIdx.x == 0) totals[blockIdx.x] = total;
}

// Each thread processes one channel of a run. Only the first pool can
// depend on the previous slab's pending keys and gates. Its closing token
// owns the clamps, even when some inputs came from an earlier slab.
extern "C" __global__ void sparse_compress(
    const SparseRow* rows, const int* key, const int* gate, const int* ape,
    const u32* masses, int* pending, int* pooled, u64* counts, u32 width, u32 slab
) {
    const auto* runs = reinterpret_cast<const SparseRun*>(rows + slab);
    const SparseRun run = runs[blockIdx.y];
    const SparseRow meta = rows[run.first];
    const u32 first = meta.visible - 1;
    const u32 end = first + run.end - run.first;
    const u64 channel = u64(blockIdx.x) * BODY_BLOCK + threadIdx.x;
    const u64 pending_base = u64(run.sequence) * (SPARSE_POOL - 1) * 2 * width;

    for (u32 pool = first / SPARSE_POOL; pool < end / SPARSE_POOL; ++pool) {
        unsigned char clamps = 0;
        if (channel < width) {
            int logits[SPARSE_POOL], values[SPARSE_POOL];
            int peak = -int(LIMIT);
            #pragma unroll
            for (u32 j = 0; j < SPARSE_POOL; ++j) {
                const u32 position = SPARSE_POOL * pool + j;
                int g;
                if (position < first) {
                    const u64 offset = pending_base + u64(j) * 2 * width + channel;
                    values[j] = pending[offset];
                    g = pending[offset + width];
                } else {
                    const u64 offset = u64(run.first + (position - first)) * width + channel;
                    values[j] = key[offset];
                    g = gate[offset];
                }
                logits[j] = body_sat(i64(g) + ape[u64(j) * width + channel], clamps);
                peak = peak > logits[j] ? peak : logits[j];
            }
            i64 numerator = 0;
            u64 denominator = 0;
            #pragma unroll
            for (u32 j = 0; j < SPARSE_POOL; ++j) {
                const i64 mass = body_mass(peak - logits[j], masses);
                numerator += mass * values[j];
                denominator += mass;
            }
            pooled[(u64(meta.pool_base) + pool) * width + channel] =
                body_sat(body_signed(numerator, denominator), clamps);
        }
        const u32 closing_row = run.first + ((pool + 1) * SPARSE_POOL - 1 - first);
        body_add_clamps(clamps, &counts[closing_row]);
    }
    if (channel < width) {
        const u32 tail = end - end % SPARSE_POOL;
        for (u32 position = first > tail ? first : tail; position < end; ++position) {
            const u64 input = u64(run.first + (position - first)) * width + channel;
            const u64 offset = pending_base + u64(position - tail) * 2 * width + channel;
            pending[offset] = key[input];
            pending[offset + width] = gate[input];
        }
    }
}

// One warp per complete pool. Dot rounding and saturation precede ReLU
// and weighting. The weighted sum is rounded only after all heads.
extern "C" __global__ void sparse_pool_score(
    const SparseRow* rows, const int* query, const int* weights, const int* pooled,
    int* scores, u64* counts, u32 width, u32 heads, u32 stride, u32 inverse, bool store
) {
    const u32 row = blockIdx.y;
    const u32 pool = blockIdx.x * SPARSE_WARPS + threadIdx.x / 32;
    const bool leader = (threadIdx.x % 32) == 0;
    if (pool >= stride) return;
    const SparseRow meta = rows[row];
    const u64 output = u64(row) * stride + pool;
    if (pool >= meta.visible / SPARSE_POOL) {
        if (leader && store) scores[output] = 0;
        return;
    }
    const int* key = pooled + (u64(meta.pool_base) + pool) * width;
    const int* q = query + u64(row) * heads * width;
    const int* w = weights + u64(row) * heads;
    u64 clamps = 0;
    i128 total = 0;
    for (u32 head = 0; head < heads; ++head) {
        const i128 dot = sparse_dot(q + u64(head) * width, key, width);
        if (leader) {
            unsigned char flag = 0;
            const int similarity = sparse_scaled(dot, inverse, 46, flag);
            if (similarity > 0) total += i64(w[head]) * similarity;
            clamps += flag;
        }
    }
    if (leader) {
        unsigned char flag = 0;
        const int score = sparse_scaled(total, 1, 16, flag);
        if (store) scores[output] = score;
        if (clamps + flag) atomicAdd(&counts[row], clamps + flag);
    }
}

// The low bits make the key unique and put the lowest pool ID first on ties.
__device__ __forceinline__ u64 sparse_rank_key(int score, u32 pool) {
    constexpr u32 mask = (1u << SPARSE_POOL_ID_BITS) - 1;
    return (u64(score + int(LIMIT)) << SPARSE_POOL_ID_BITS) | (mask - pool);
}

// Find the 512th key by radix selection, then compact the chosen IDs
// in chronological order. Rank order only determines membership.
extern "C" __global__ void sparse_select(
    const SparseRow* rows, const int* scores, int* selected, u32 stride
) {
    const u32 row = blockIdx.x;
    const u32 lane = threadIdx.x;
    const u32 pools = rows[row].visible / SPARSE_POOL;
    selected += u64(row) * SPARSE_KEEP;
    if (pools <= SPARSE_KEEP) {
        for (u32 j = lane; j < SPARSE_KEEP; j += BODY_BLOCK)
            selected[j] = j < pools ? int(j) : -1;
        return;
    }
    scores += u64(row) * stride;

    constexpr u32 buckets = 64;
    __shared__ u32 hist[SPARSE_WARPS][buckets];
    __shared__ u32 offsets[BODY_BLOCK];
    __shared__ u64 threshold;
    __shared__ u32 rank;
    if (lane == 0) {
        threshold = 0;
        rank = SPARSE_KEEP;
    }
    __syncthreads();
    u64 mask = 0;
    for (int shift = 42; shift >= 0; shift -= 6) {
        const u64 prefix = threshold;
        for (u32 cell = lane; cell < SPARSE_WARPS * buckets; cell += BODY_BLOCK)
            hist[cell / buckets][cell % buckets] = 0;
        __syncthreads();
        for (u32 pool = lane; pool < pools; pool += BODY_BLOCK) {
            const u64 key = sparse_rank_key(scores[pool], pool);
            if ((key & mask) == prefix)
                atomicAdd(&hist[lane / 32][(key >> shift) & (buckets - 1)], 1u);
        }
        __syncthreads();
        if (lane == 0) {
            for (int digit = buckets - 1; digit >= 0; --digit) {
                u32 count = 0;
                #pragma unroll
                for (u32 warp = 0; warp < SPARSE_WARPS; ++warp)
                    count += hist[warp][digit];
                if (rank <= count) {
                    threshold |= u64(digit) << shift;
                    break;
                }
                rank -= count;
            }
        }
        __syncthreads();
        mask |= u64(buckets - 1) << shift;
    }

    // One contiguous band per thread, with a prefix sum over band counts.
    const u32 first = pools * lane / BODY_BLOCK;
    const u32 end = pools * (lane + 1) / BODY_BLOCK;
    u32 count = 0;
    for (u32 pool = first; pool < end; ++pool)
        count += sparse_rank_key(scores[pool], pool) >= threshold;
    offsets[lane] = count;
    __syncthreads();
    if (lane == 0) {
        u32 offset = 0;
        for (u32 band = 0; band < BODY_BLOCK; ++band) {
            const u32 size = offsets[band];
            offsets[band] = offset;
            offset += size;
        }
    }
    __syncthreads();
    u32 offset = offsets[lane];
    for (u32 pool = first; pool < end; ++pool)
        if (sparse_rank_key(scores[pool], pool) >= threshold)
            selected[offset++] = pool;
}

__device__ __forceinline__ u32 sparse_position(u32 item, u32 visible, const int* selected) {
    if (visible / SPARSE_POOL <= SPARSE_KEEP) return item;
    if (item < SPARSE_KEEP * SPARSE_POOL)
        return u32(selected[item / SPARSE_POOL]) * SPARSE_POOL + item % SPARSE_POOL;
    return visible - visible % SPARSE_POOL + item % SPARSE_POOL;
}

// One CTA per token and head. Keep exact logits and then unrounded masses
// in shared memory. The weighted mean has one division per output channel.
extern "C" __global__ void sparse_attend(
    const SparseRow* rows, const int* query, const int* cache, const int* selected,
    const u32* mass_table, int* output, u64* counts, u32 key_width, u32 value_width,
    u32 heads, u32 inverse
) {
    const u32 row = blockIdx.x / heads;
    const u32 head = blockIdx.x % heads;
    const u32 lane = threadIdx.x;
    const SparseRow meta = rows[row];
    const u32 visible = meta.visible;
    const bool filtered = visible / SPARSE_POOL > SPARSE_KEEP;
    const u32 size = filtered ? SPARSE_KEEP * SPARSE_POOL + visible % SPARSE_POOL : visible;
    // In the unfiltered case the supplied pointer is the run table, and it
    // is never read as a selection table or offset past that allocation.
    if (filtered) selected += u64(row) * SPARSE_KEEP;
    const u64 stride = u64(key_width) + value_width;
    const u64 kv_width = heads * stride;
    const u64 output_head = u64(row) * heads + head;
    const int* q = query + output_head * key_width;
    const int* kv = cache + u64(meta.kv_base) * kv_width + head * stride;
    u32 clamps = 0;
    int peak = -int(LIMIT);
    __shared__ int logits[SPARSE_ATTENDED];
    __shared__ int peak_logit;
    __shared__ u64 denominator;

    for (u32 item = lane / 32; item < size; item += SPARSE_WARPS) {
        const u32 pos = sparse_position(item, visible, selected);
        const i128 dot = sparse_dot(q, kv + pos * kv_width, key_width);
        if ((lane % 32) == 0) {
            unsigned char flag = 0;
            const int logit = sparse_scaled(dot, inverse, 46, flag);
            logits[item] = logit;
            peak = peak > logit ? peak : logit;
            clamps += flag;
        }
    }
    const int maximum = head_reduce<true>(peak, -int(LIMIT));
    if (lane == 0) peak_logit = maximum;
    __syncthreads();

    u64 sum = 0;
    for (u32 item = lane; item < size; item += BODY_BLOCK) {
        const i64 mass = body_mass(peak_logit - logits[item], mass_table);
        logits[item] = int(mass);
        sum += mass;
    }
    const u64 total = head_reduce<false>(sum, u64(0));
    if (lane == 0) denominator = total;
    __syncthreads();

    for (u64 channel = lane; channel < value_width; channel += BODY_BLOCK) {
        const int* values = kv + key_width + channel;
        i64 mean;
        if (denominator < (1ull << 39)) {
            // |value| <= 2^24, so bounding the sum of masses also bounds
            // every intermediate, irrespective of how many terms are visible.
            i64 numerator = 0;
            for (u32 item = 0; item < size; ++item) {
                const u32 pos = sparse_position(item, visible, selected);
                numerator += i64(logits[item]) * values[pos * kv_width];
            }
            mean = body_signed(numerator, denominator);
        } else {
            // Each 256-term partial fits i64. Only the complete sum can
            // exceed that range, e.g. 2,051 maximal values with equal logits.
            i128 numerator = 0;
            for (u32 first = 0; first < size; first += 256) {
                i64 partial = 0;
                const u32 end = first + 256 < size ? first + 256 : size;
                for (u32 item = first; item < end; ++item) {
                    const u32 pos = sparse_position(item, visible, selected);
                    partial += i64(logits[item]) * values[pos * kv_width];
                }
                numerator += partial;
            }
            const bool negative = numerator < 0;
            const i64 quotient = i64(body_mean_square(
                u128(negative ? -numerator : numerator), denominator
            ));
            mean = negative ? -quotient : quotient;
        }
        unsigned char flag = 0;
        output[output_head * value_width + channel] = body_sat(mean, flag);
        clamps += flag;
    }
    body_add_clamps(clamps, &counts[row]);
}
