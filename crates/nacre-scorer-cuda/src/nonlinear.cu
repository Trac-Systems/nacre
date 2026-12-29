// Fixed-point nonlinearities for strict warm prefill.
static constexpr i64 BODY_A = 1LL << 16;
static constexpr i64 BODY_P = 1LL << 30;
static constexpr u32 BODY_TABLE_MAX = 2097152;
static constexpr u32 BODY_BLOCK = 128;

__device__ __forceinline__ u64 body_round(u64 n, u64 d) {
    u64 q = n / d, r = n % d;
    return q + (r > d - r || (r == d - r && (q & 1)));
}

__device__ __forceinline__ i64 body_signed(i64 n, u64 d) {
    return n < 0 ? -i64(body_round(u64(-n), d)) : i64(body_round(u64(n), d));
}

// All callers have bounded nonnegative inputs and a constant power-of-two divisor.
__device__ __forceinline__ u64 body_shift(u128 n, u32 shift) {
    u64 q = u64(n >> shift);
    u128 rest = n & ((u128(1) << shift) - 1);
    u128 half = u128(1) << (shift - 1);
    return q + (rest > half || (rest == half && (q & 1)));
}

__device__ __forceinline__ u128 body_mean_square(u128 n, u64 d) {
    if (n <= ~u64(0)) return body_round(u64(n), d);
    // Wide inputs can occur after axis growth. Divide exact limbs only
    // on that path. The remainder shifted by one fits a wide word.
    u128 rest = 0, q = 0;
    for (int bit = 127 - __clzll(u64(n >> 64)); bit >= 0; --bit) {
        rest = (rest << 1) | ((n >> bit) & 1);
        if (rest >= d) {
            rest -= d;
            q |= u128(1) << bit;
        }
    }
    return q + (rest > d - rest || (rest == d - rest && (q & 1)));
}

__device__ __forceinline__ u128 body_ceilroot(u128 n) {
    if (n == 0) return 0;
    u64 hi = u64(n >> 64);
    int top = hi ? 127 - __clzll(hi) : 63 - __clzll(u64(n));
    u128 bit = u128(1) << (top & ~1);
    u128 root = 0;
    while (bit != 0) {
        if (n >= root + bit) {
            n -= root + bit;
            root = (root >> 1) + bit;
        } else {
            root >>= 1;
        }
        bit >>= 2;
    }
    return root + (n != 0);
}

__device__ __forceinline__ int body_sat(i64 x, unsigned char& flags) {
    if (x > i64(LIMIT) || x < -i64(LIMIT)) {
        ++flags;
        return x < 0 ? -int(LIMIT) : int(LIMIT);
    }
    return int(x);
}

// Coefficients and LN2 are passed from the Rust oracle. Only raw activation
// deltas use the shared head table. General Q30 arguments use this polynomial.
__device__ __forceinline__ i64 body_exp(i64 x, const i64* constants) {
    if (x < -32 * BODY_P) return 0;
    i64 ln2 = constants[0], scaled = 1024 * x;
    i64 b = scaled / ln2, t = scaled % ln2;
    if (t < 0) {
        --b;
        t += ln2;
    }
    u64 y = constants[13];
    for (int j = 12; j > 0; --j)
        y = constants[j] + body_shift(u128(y) * u64(t), 40);
    i64 value = b < 10 ? i64(body_shift(y, 10 - b)) : i64(y << (b - 10));
    return x <= 0 && value > BODY_P ? BODY_P : value;
}

__device__ __forceinline__ i64 body_mass(u32 delta, const u32* table) {
    return delta <= BODY_TABLE_MAX ? table[delta] : 0;
}

__device__ __forceinline__ i64 body_sigmoid(i64 e, bool negative) {
    u64 positive = body_round(u64(BODY_P) * BODY_P, BODY_P + e);
    return negative ? BODY_P - positive : positive;
}

__device__ __forceinline__ i64 body_sig_a(int x, const u32* sigmoids) {
    u32 magnitude = activation_magnitude(x);
    i64 positive = magnitude <= BODY_TABLE_MAX ? sigmoids[magnitude] : BODY_P;
    return x < 0 ? BODY_P - positive : positive;
}

__device__ __forceinline__ i64 body_sig(i64 x, const i64* constants) {
    i64 e = x < -32 * BODY_P || x > 32 * BODY_P
        ? 0 : body_exp(x > 0 ? -x : x, constants);
    return body_sigmoid(e, x < 0);
}

template <typename T>
__device__ __forceinline__ T body_sum(T value, T* scratch) {
    u32 lane = threadIdx.x;
    scratch[lane] = value;
    __syncthreads();
    for (u32 half = BODY_BLOCK / 2; half; half >>= 1) {
        if (lane < half) scratch[lane] += scratch[lane + half];
        __syncthreads();
    }
    T result = scratch[0];
    __syncthreads();
    return result;
}

// Each caller keeps full warps active through this reduction. Per-token
// totals from different blocks/groups can arrive in any order.
__device__ __forceinline__ void body_add_clamps(u32 count, u64* total) {
    for (u32 shift = 16; shift != 0; shift >>= 1)
        count += __shfl_down_sync(0xffffffff, count, shift);
    if ((threadIdx.x & 31) == 0 && count != 0)
        atomicAdd(total, u64(count));
}

// One block per row/group. RMS modes: plain/prefix, gather h per stream,
// centered norm, or RMS followed by the recurrent output gate.
extern "C" __global__ void body_norm(
    const int* input, const int* gain, const int* bias_gate, const u32* table,
    int* output, u64* counts, u64 width, u64 out_width, u64 divisor, u64 stride,
    u32 groups, u32 mode, bool has_gain
) {
    u64 row = blockIdx.x;
    u32 lane = threadIdx.x;
    const int* x = input + (mode == 2 ? (row / groups) * stride + (row % groups) * width : row * width);
    u64 gain_offset = mode == 2 ? (row % groups) * width : 0;
    __shared__ i64 sums[BODY_BLOCK];
    __shared__ u128 squares[BODY_BLOCK];
    __shared__ u64 root;
    i64 mean = 0;
    if (mode == 2) {
        i64 sum = 0;
        for (u64 j = lane; j < width; j += BODY_BLOCK) sum += x[j];
        mean = body_signed(body_sum(sum, sums), width);
    }
    u128 square = 0;
    for (u64 j = lane; j < width; j += BODY_BLOCK) {
        i64 v = i64(x[j]) - mean;
        square += u64(v * v);
    }
    square = body_sum(square, squares);
    if (lane == 0) root = u64(body_ceilroot(
        body_mean_square(square, divisor) + (mode == 2 ? 4295 : 42950)));
    __syncthreads();
    // Gather still counts clamps outside the gathered prefix in every stream.
    u64 work = mode == 1 ? width : out_width;
    u32 clamps = 0;
    for (u64 j = lane; j < work; j += BODY_BLOCK) {
        unsigned char count = 0;
        i64 v = i64(x[j]) - mean;
        i64 normalized = body_signed(v * (has_gain ? gain[gain_offset + j] : BODY_A), root);
        u64 at = row * out_width + j;
        if (mode == 2) normalized += bias_gate[gain_offset + j];
        int value = body_sat(normalized, count);
        if (mode == 3)
            value = body_sat(body_signed(i64(value) * body_sig_a(bias_gate[row * width + j], table), BODY_P), count);
        clamps += count;
        if (mode == 1) {
            u64 h = out_width / 4, local = j % (width / 4);
            if (local >= h) continue;
            at = row * out_width + (j / (width / 4)) * h + local;
        }
        output[at] = value;
    }
    body_add_clamps(clamps, counts + row / groups);
}

__device__ __forceinline__ int body_activation(
    int gate, int up, const u32* table, bool clipped, unsigned char& clamps
) {
    constexpr int clip = 10 * BODY_A;
    if (clipped && gate > clip) gate = clip;
    const int value = body_sat(body_signed(i64(gate) * body_sig_a(gate, table), BODY_P), clamps);
    if (!clipped) return value;
    up = up < -clip ? -clip : up > clip ? clip : up;
    return body_sat(body_signed(i64(value) * up, BODY_A), clamps);
}

extern "C" __global__ void body_activate(
    const int* gate, const int* up, const u32* table, int* output,
    u64* counts, u64 width, bool clipped
) {
    u64 col = u64(blockIdx.x) * blockDim.x + threadIdx.x;
    u64 row = blockIdx.y;
    unsigned char clamps = 0;
    if (col < width) {
        u64 j = row * width + col;
        output[j] = body_activation(gate[j], clipped ? up[j] : 0, table, clipped, clamps);
    }
    body_add_clamps(clamps, counts + row);
}

// Feed the down projection directly from the packed SwiGLU result.
// Each lane owns one word and each subgroup one quantization group.
extern "C" __global__ void body_swiglu_pack(
    const int* gate, const int* up, const unsigned char* gate_flags,
    const unsigned char* up_flags, const u32* table, u32* codes, u32* scales,
    u64* counts, u32 groups, u32 width, u32 words, u32 lane_shift
) {
    const u64 thread = u64(blockIdx.x) * BODY_BLOCK + threadIdx.x;
    const u32 lanes = 1u << lane_shift;
    const u64 group = thread >> lane_shift;
    const u32 word = u32(thread) & (lanes - 1);
    const u64 row = blockIdx.y;
    const u64 index = row * groups + group;
    int values[4] = {};
    u32 scale = 0;
    u32 clamps = 0;
    #pragma unroll
    for (u32 j = 0; j < 4; ++j) {
        const u32 column = 4 * word + j;
        if (group < groups && column < width) {
            const u64 at = index * width + column;
            unsigned char count = gate_flags[at] + up_flags[at];
            values[j] = body_activation(gate[at], up[at], table, true, count);
            clamps += count;
            const u32 magnitude = activation_magnitude(values[j]);
            scale = scale > magnitude ? scale : magnitude;
        }
    }
    scale = activation_group_max(scale, lanes);
    if (group < groups && word < words) {
        if (word == 0) scales[index] = scale;
        codes[index * words + word] = activation_word(values, scale);
    }
    body_add_clamps(clamps, &counts[row]);
}

// One thread owns a sequence/channel/branch history and walks its causal
// run. Each four-tap group is packed in registers and consumed immediately.
extern "C" __global__ void body_convolve_qkv(
    const int* q, const int* k, const int* v,
    const u32* qw, const u32* kw, const u32* vw,
    const u32* qs, const u32* ks, const u32* vs,
    const int* runs, int* history, const u32* table,
    int* q_out, int* k_out, int* v_out, u64* counts, u32 channels
) {
    const u32 channel = blockIdx.x * blockDim.x + threadIdx.x;
    const u32 plane = blockIdx.z;
    const int* run = runs + 3 * blockIdx.y;
    const bool live = channel < channels;
    const int* input = plane == 0 ? q : plane == 1 ? k : v;
    const u32* weights = plane == 0 ? qw : plane == 1 ? kw : vw;
    const u32* scales = plane == 0 ? qs : plane == 1 ? ks : vs;
    int* output = plane == 0 ? q_out : plane == 1 ? k_out : v_out;
    int* past = history + (u64(run[0]) * 3 + plane) * 3 * channels;
    int taps[4] = {};
    if (live) {
        taps[0] = past[channel];
        taps[1] = past[u64(channels) + channel];
        taps[2] = past[2 * u64(channels) + channel];
    }
    const u32 weight = live ? weights[channel] : 0;
    const u32 scale = live ? scales[channel] : 0;
    for (int row = run[1]; row < run[2]; ++row) {
        unsigned char clamps = 0;
        if (live) {
            u64 at = u64(row) * channels + channel;
            taps[3] = input[at];
            u32 peak = 0;
            #pragma unroll
            for (u32 j = 0; j < 4; ++j) {
                u32 magnitude = activation_magnitude(taps[j]);
                peak = peak > magnitude ? peak : magnitude;
            }
            u32 packed = 0;
            if (peak != 0) {
                #pragma unroll
                for (u32 j = 0; j < 4; ++j)
                    packed |= activation_code(taps[j], peak) << (8 * j);
            }
            int dot = 0;
            asm("dp4a.s32.s32 %0, %1, %2, %0;"
                : "+r"(dot) : "r"(weight), "r"(packed));
            int x;
            ProjectionSum<PROJECT_FINISH == WidthMode::Legacy ? WidthMode::Wide : PROJECT_FINISH> sum;
            sum.add(dot, peak, scale, 0);
            finish(sum.value(), 0, &x, &clamps);
            // SiLU uses a sigmoid in [0, P]. The rounded result stays in the
            // dot-rule range.
            output[at] = int(body_signed(i64(x) * body_sig_a(x, table), BODY_P));
            taps[0] = taps[1];
            taps[1] = taps[2];
            taps[2] = taps[3];
        }
        body_add_clamps(clamps, counts + row);
    }
    if (live) {
        past[channel] = taps[0];
        past[u64(channels) + channel] = taps[1];
        past[2 * u64(channels) + channel] = taps[2];
    }
}

extern "C" __global__ void body_expert_accumulate(
    const int* output, const unsigned char* flags, const u32* rows,
    const u32* weights, i64* sum, u64* counts, u64 width, u64 offset
) {
    u64 channel = u64(blockIdx.x) * blockDim.x + threadIdx.x;
    u64 local = blockIdx.y;
    u64 token = rows[local];
    // At most eight products of a bounded Q30 routing weight and a dot-rule value.
    // Distinct row indices avoid write conflicts within this launch.
    u32 clamps = 0;
    if (channel < width) {
        u64 j = local * width + channel;
        sum[token * width + channel] += i64(weights[local]) * output[j];
        clamps = flags[j];
    }
    if (channel == 0 && counts[offset + local] != 0)
        atomicAdd(counts + token, counts[offset + local]);
    body_add_clamps(clamps, counts + token);
}

extern "C" __global__ void body_expert_finish(
    const i64* sum, int* shared, const unsigned char* flags, u64* counts, u64 width
) {
    u64 col = u64(blockIdx.x) * blockDim.x + threadIdx.x;
    u64 row = blockIdx.y;
    unsigned char clamps = 0;
    if (col < width) {
        u64 j = row * width + col;
        clamps = flags[j];
        shared[j] = body_sat(body_signed(sum[j], BODY_P) + shared[j], clamps);
    }
    body_add_clamps(clamps, counts + row);
}

__device__ __forceinline__ void body_kda_roots(
    const int* query, const int* key, u64 width, u128* squares, u64* roots
) {
    u128 qs = 0, ks = 0;
    for (u64 j = threadIdx.x; j < width; j += BODY_BLOCK) {
        i64 q = query[j], k = key[j];
        qs += u64(q * q);
        ks += u64(k * k);
    }
    qs = body_sum(qs, squares);
    ks = body_sum(ks, squares);
    if (threadIdx.x == 0) {
        roots[0] = u64(body_ceilroot(qs + 4295));
        roots[1] = u64(body_ceilroot(ks + 4295));
    }
    __syncthreads();
}

extern "C" __global__ void body_kda_norm(
    const int* query, const int* key, i64* out, u64 width, i64 inverse
) {
    u64 row = blockIdx.x;
    u32 lane = threadIdx.x;
    u64 start = row * width, cells = u64(gridDim.x) * width;
    __shared__ u128 squares[BODY_BLOCK];
    __shared__ u64 roots[2];
    body_kda_roots(query + start, key + start, width, squares, roots);
    for (u64 j = lane; j < width; j += BODY_BLOCK) {
        i64 unit_q = i64(query[start + j]) * BODY_P / i64(roots[0]);
        out[start + j] = body_signed(unit_q * inverse, BODY_P);
        out[cells + start + j] = i64(key[start + j]) * BODY_P / i64(roots[1]);
    }
}

__device__ __forceinline__ i64 body_kda_decay(int v, i64 rate, const i64* constants) {
    u64 scaled = body_shift(u128(rate) * u64(v < 0 ? -v : v), 16);
    i64 e = body_exp(-i64(scaled), constants);
    i64 sig = body_sigmoid(e, v < 0 && scaled != 0);
    return body_exp(-5 * sig, constants);
}

extern "C" __global__ void body_kda_gates(
    const int* f, const int* beta, const int* bias, const int* a_log,
    const u32* table, const i64* constants, i64* out, u64* counts,
    u64 width, u32 heads
) {
    u64 row = blockIdx.x;
    u32 lane = threadIdx.x, head = u32(row % heads);
    u64 start = row * width, cells = u64(gridDim.x) * width;
    __shared__ i64 rate;
    if (lane == 0) {
        rate = body_exp(i64(a_log[head]) * 16384, constants);
        out[cells + row] = body_sig_a(beta[row], table);
    }
    __syncthreads();
    u32 count = 0;
    for (u64 j = lane; j < width; j += BODY_BLOCK) {
        unsigned char clamps = 0;
        int v = body_sat(i64(f[start + j]) + bias[u64(head) * width + j], clamps);
        out[start + j] = body_kda_decay(v, rate, constants);
        count += clamps;
    }
    body_add_clamps(count, counts + row / heads);
}

// Reduce per-cell clamp flags produced by the projection kernels.
extern "C" __global__ void body_count(
    const unsigned char* flags, u64 width, u64* counts
) {
    u64 row = blockIdx.x, count = 0;
    __shared__ u64 scratch[BODY_BLOCK];
    for (u64 j = threadIdx.x; j < width; j += BODY_BLOCK)
        count += flags[row * width + j];
    count = body_sum(count, scratch);
    if (threadIdx.x == 0) counts[row] += count;
}

// Fixture for exact root results across the entire u128 input domain and
// off-grid exponential/sigmoid arguments. Inputs and outputs are raw words.
extern "C" __global__ void body_nonlinear_probe(
    const i64* input, const i64* constants, const u32* table, i64* out, u32 rows
) {
    u32 j = blockIdx.x * blockDim.x + threadIdx.x;
    if (j >= rows) return;
    const i64* x = input + u64(j) * 5;
    i64* result = out + u64(j) * 5;
    u128 root = body_ceilroot((u128(u64(x[1])) << 64) | u64(x[0]));
    result[0] = i64(u64(root));
    result[1] = i64(u64(root >> 64));
    result[2] = body_exp(x[2], constants);
    result[3] = body_sig(x[3], constants);
    result[4] = body_sig_a(int(x[4]), table);
}

// Layout consumed by kda_advance. The small causal run table is supplied
// by the host. Normalized vectors, decay, value and beta are all resident.
extern "C" __global__ void body_kda_pack(
    const int* runs, const i64* normalized, const i64* gates, const int* value,
    int* packed, u64 run_words, u64 cells, u64 width, u64 words
) {
    u64 j = u64(blockIdx.x) * blockDim.x + threadIdx.x;
    if (j >= words) return;
    if (j < run_words) {
        packed[j] = runs[j];
        return;
    }
    u64 words_per_head = 4 * width + 1;
    u64 head = (j - run_words) / words_per_head;
    u64 part = (j - run_words) % words_per_head;
    u64 at = head * width + part % width;
    if (part < width) packed[j] = int(normalized[cells + at]);
    else if (part < 2 * width) packed[j] = int(normalized[at]);
    else if (part < 3 * width) packed[j] = int(gates[at]);
    else if (part < 4 * width) packed[j] = value[at];
    else packed[j] = int(gates[cells + head]);
}

extern "C" __global__ void body_kda_read(
    int* reads, u64* counts, u64 width
) {
    u64 col = u64(blockIdx.x) * blockDim.x + threadIdx.x;
    u64 row = blockIdx.y;
    unsigned char clamps = 0;
    if (col < width) {
        u64 j = row * width + col;
        int x = reads[j];
        if (x == (-2147483647 - 1)) {
            atomicOr(counts + gridDim.y, 1ull);
            x = 0;
        } else if (x < -int(LIMIT) - 1 || x > int(LIMIT) + 1) {
            atomicOr(counts + gridDim.y, 2ull);
            x = 0;
        }
        reads[j] = body_sat(x, clamps);
    }
    body_add_clamps(clamps, counts + row);
}

#if __CUDA_ARCH__ >= 800
struct SaveExpertGate {
    FinishedProjection (&gate)[4];

    __device__ __forceinline__ void operator()(
        const i128 (&sum)[4], u32, u32, u32, u32
    ) const {
        #pragma unroll
        for (u32 j = 0; j < 4; ++j) gate[j] = finish_value(sum[j]);
    }
};

struct PackExpertSwiGlu {
    const FinishedProjection (&gate)[4];
    const u32* sigmoid;
    u32* codes;
    u32* scales;
    u64* counts;
    u32 output_group;
    int* audit;
    u64 audit_stride;

    __device__ __forceinline__ void operator()(
        const i128 (&sum)[4], u32 row, u32 token, u32 rows, u32 batch
    ) const {
        #pragma unroll
        for (u32 column = 0; column < 2; ++column) {
            const u32 t = token + column;
            const auto up0 = finish_value(sum[column]);
            const auto up1 = finish_value(sum[column + 2]);
            unsigned char clamps0 = gate[column].clamped + up0.clamped;
            unsigned char clamps1 = gate[column + 2].clamped + up1.clamped;
            const bool lo_live = row < rows;
            const bool hi_live = row + 8 < rows;
            const int a = lo_live
                ? body_activation(gate[column].value, up0.value, sigmoid, true, clamps0) : 0;
            const int b = hi_live
                ? body_activation(gate[column + 2].value, up1.value, sigmoid, true, clamps1) : 0;
            if (audit && t < batch) {
                int* trace = audit + u64(t) * audit_stride;
                if (lo_live) {
                    trace[3ULL * row] = gate[column].value;
                    trace[3ULL * row + 1] = up0.value;
                    trace[3ULL * row + 2] = a;
                }
                if (hi_live) {
                    trace[3ULL * (row + 8)] = gate[column + 2].value;
                    trace[3ULL * (row + 8) + 1] = up1.value;
                    trace[3ULL * (row + 8) + 2] = b;
                }
            }
            const u32 scale = projection_tile_reduce<true>(
                head_combine<true>(activation_magnitude(a), activation_magnitude(b)));
            const u32 shift = 8 * (row & 3);
            u32 lo = scale ? activation_code(a, scale) << shift : 0;
            u32 hi = scale ? activation_code(b, scale) << shift : 0;
            // Each token spans every fourth lane. Four output rows make
            // one packed word, and sixteen share the exact same maximum.
            #pragma unroll
            for (u32 step = 4; step <= 8; step *= 2) {
                lo |= __shfl_xor_sync(0xffffffffu, lo, step);
                hi |= __shfl_xor_sync(0xffffffffu, hi, step);
            }
            const u32 clamps = projection_tile_reduce<false>(
                (lo_live ? u32(clamps0) : 0) + (hi_live ? u32(clamps1) : 0));
            if (t < batch && row % 4 == 0) {
                const u64 group = u64(t) * ((u64(rows) + 15) / 16) + output_group;
                const u32 word = (row % 16) / 4;
                codes[4 * group + word] = lo;
                codes[4 * group + word + 2] = hi;
                if (word == 0) {
                    scales[group] = scale;
                    if (clamps) atomicAdd(counts + t, u64(clamps));
                }
            }
        }
    }
};

extern "C" __global__ void expert_project_swiglu(
    const u64* routes, u32 assignments, u32 tile_offset,
    const u32* inputs, const u32* input_scales, u32 rows, u32 groups,
    const u32* sigmoid, u32* codes, u32* scales, u64* counts
) {
    alignas(16) __shared__ u32 tile_words[16][132];
    __shared__ u32 tile_scales[16 * 9];
    const ExpertTile tile(routes, assignments, tile_offset);
    const u64 base = u64(tile.first) * (rows / 16);
    FinishedProjection gate[4];
    project_shared_tile<16, true>(
        tile.pointer(0), tile.pointer(1), inputs, input_scales,
        0, rows, groups, tile.tokens, blockIdx.x * 16, tile.tile,
        tile_words, tile_scales, routes + tile.first, SaveExpertGate{gate});
    project_shared_tile<16, true>(
        tile.pointer(2), tile.pointer(3), inputs, input_scales,
        0, rows, groups, tile.tokens, blockIdx.x * 16, tile.tile,
        tile_words, tile_scales, routes + tile.first,
        PackExpertSwiGlu{gate, sigmoid, codes + 4 * base, scales + base,
            counts + tile.first, blockIdx.x, nullptr, 0});
}

template<u32 WORDS, bool DEFER>
__device__ __forceinline__ void resident_expert_swiglu_tile(
    ExpertTile tile, const u32* inputs, const u32* input_scales, const u64* sources,
    u32 rows, u32 groups, u32 row, const u32* sigmoid, u32* codes, u32* scales,
    u64* counts, u32 (&tile_words)[16][132], u32* tile_scales, int* audit, u64 audit_stride
) {
    const u64 base = u64(tile.first) * ((u64(rows) + 15) / 16);
    FinishedProjection gate[4];
    project_shared_tile<WORDS, DEFER>(
        tile.pointer(0), tile.pointer(1), inputs, input_scales,
        0, rows, groups, tile.tokens, row, tile.tile,
        tile_words, tile_scales, sources + tile.first, SaveExpertGate{gate});
    project_shared_tile<WORDS, DEFER>(
        tile.pointer(2), tile.pointer(3), inputs, input_scales,
        0, rows, groups, tile.tokens, row, tile.tile, tile_words, tile_scales,
        sources + tile.first,
        PackExpertSwiGlu{gate, sigmoid, codes + 4 * base, scales + base,
            counts + tile.first, row / 16, audit_stride ? audit + u64(tile.first) * audit_stride : nullptr,
            audit_stride});
}

extern "C" __global__ void resident_expert_swiglu(
    const u64* descriptors, const u32* buckets, u32 slots, const u64* tiles, const u64* sources,
    const u32* inputs, const u32* input_scales, u32 rows, u32 groups, u32 words, const u32* sigmoid,
    u32* codes, u32* scales, u64* counts, int* audit, u64 audit_stride
) {
    alignas(16) __shared__ u32 tile_words[16][132];
    __shared__ u32 tile_scales[16 * 33];
    const u64 row_tiles = (u64(rows) + 15) / 16;
    const u64 work = tiles[0] * row_tiles;
    for (u64 block = blockIdx.x; block < work; block += gridDim.x) {
        const ExpertTile tile = resident_expert_tile(
            descriptors, buckets, slots, tiles[1 + block / row_tiles]);
        const u32 row = u32(block % row_tiles) * 16;
        #define NACRE_EXPERT_PAIR(WORDS, DEFER) \
            resident_expert_swiglu_tile<WORDS, DEFER>(tile, inputs, input_scales, sources, \
                rows, groups, row, sigmoid, codes, scales, counts, tile_words, tile_scales, \
                audit, audit_stride)
        if (words == 4) {
            if (groups <= 34084928u / 4) NACRE_EXPERT_PAIR(4, true);
            else NACRE_EXPERT_PAIR(4, false);
        } else if (words == 8) {
            if (groups <= 34084928u / 4) NACRE_EXPERT_PAIR(8, true);
            else NACRE_EXPERT_PAIR(8, false);
        } else {
            if (groups <= 34084928u / 4) NACRE_EXPERT_PAIR(16, true);
            else NACRE_EXPERT_PAIR(16, false);
        }
        #undef NACRE_EXPERT_PAIR
        __syncthreads();
    }
}
#endif

extern "C" __global__ void expert_finish_grouped(
    const u64* routes, u32 assignments, u32 winners, const int* routed,
    const u64* assignment_counts, int* shared, const unsigned char* flags,
    u64* counts, u32 width
) {
    const u32 channel = blockIdx.x * blockDim.x + threadIdx.x;
    const u32 token = blockIdx.y;
    const u64* inverse = routes + assignments;
    u64 expert_clamps = 0;
    unsigned char clamps = 0;
    if (channel < width) {
        i64 sum = 0;
        for (u32 winner = 0; winner < winners; ++winner) {
            const u32 slot = token * winners + winner;
            const u32 assignment = u32(inverse[slot / 4] >> (16 * (slot % 4))) & 0xffffu;
            const u32 weight = u32(routes[assignment] >> 32);
            sum += i64(weight) * routed[assignment * width + channel];
            if (channel == 0) expert_clamps += assignment_counts[assignment];
        }
        const u64 index = u64(token) * width + channel;
        clamps = flags[index];
        shared[index] = body_sat(body_signed(sum, BODY_P) + shared[index], clamps);
    }
    if (expert_clamps) atomicAdd(counts + token, expert_clamps);
    body_add_clamps(clamps, counts + token);
}
