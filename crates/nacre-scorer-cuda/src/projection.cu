// Spec 03 dot rule: signed int8 group dots, exact wide accumulation, one final
// round-half-even and saturation. No floating-point instructions or tables.
static constexpr u64 DIVISOR = 270599716864ULL;
static constexpr u64 LIMIT = 16777216ULL;

__device__ __forceinline__ u32 activation_magnitude(int value) {
    return value < 0 ? 0u - u32(value) : u32(value);
}

__device__ __forceinline__ u32 activation_code(int value, u32 scale) {
    // Validated activations are bounded by 2^24, so 127*|x| fits u32.
    const u32 n = 127u * activation_magnitude(value);
    u32 q = n / scale;
    const u32 r = n - q * scale;
    q += r > scale - r || (r == scale - r && (q & 1));
    return (value < 0 ? 0u - q : q) & 255u;
}

__device__ __forceinline__ u32 activation_group_max(u32 scale, u32 lanes) {
    for (u32 offset = lanes / 2; offset; offset /= 2) {
        const u32 other = __shfl_xor_sync(0xffffffffu, scale, offset, lanes);
        scale = scale > other ? scale : other;
    }
    return scale;
}

__device__ __forceinline__ u32 activation_word(const int (&values)[4], u32 scale) {
    u32 code = 0;
    if (scale != 0) {
        #pragma unroll
        for (u32 j = 0; j < 4; ++j)
            code |= activation_code(values[j], scale) << (j * 8);
    }
    return code;
}

// Each lane owns one packed word. A power-of-two subgroup cooperates on
// the maximum, including for groups with a partial final word.
extern "C" __global__ void pack_activations(
    const int* input, const u32* selected, u32* codes, u32* scales, u64 groups,
    u32 width, u32 words, u32 lane_shift, u32 groups_per_row
) {
    const u64 thread = u64(blockIdx.x) * blockDim.x + threadIdx.x;
    const u32 lanes = 1u << lane_shift;
    const u64 group = thread >> lane_shift;
    const u32 word = u32(thread) & (lanes - 1);
    u64 source = group;
    if (groups_per_row && group < groups) {
        source = u64(selected[group / groups_per_row]) * groups_per_row + group % groups_per_row;
    }
    int values[4] = {};
    u32 scale = 0;
    #pragma unroll
    for (u32 j = 0; j < 4; ++j) {
        const u32 column = word * 4 + j;
        if (group < groups && column < width) {
            values[j] = input[source * width + column];
            const u32 magnitude = activation_magnitude(values[j]);
            scale = scale > magnitude ? scale : magnitude;
        }
    }
    scale = activation_group_max(scale, lanes);
    if (group >= groups || word >= words) return;
    if (word == 0) scales[group] = scale;
    codes[group * words + word] = activation_word(values, scale);
}

// Transfer one count per token for an intermediate whose values remain
// resident. Check flags and values before accepting the count.
extern "C" __global__ void count_resident_clamps(
    const int* values, const unsigned char* flags, u32* counts, u32 rows
) {
    const u64 base = u64(blockIdx.x) * rows;
    u32 count = 0;
    u32 invalid = 0;
    for (u32 row = threadIdx.x; row < rows; row += blockDim.x) {
        const u32 flag = flags[base + row];
        const u32 magnitude = activation_magnitude(values[base + row]);
        count += flag;
        invalid |= flag > 1 || magnitude > LIMIT || (flag == 1 && magnitude != LIMIT);
    }
    // One warp per token. All lanes finish the reduction.
    for (u32 offset = 16; offset; offset /= 2) {
        count += __shfl_xor_sync(0xffffffffu, count, offset);
        invalid |= __shfl_xor_sync(0xffffffffu, invalid, offset);
    }
    if (threadIdx.x == 0) counts[blockIdx.x] = invalid ? 0xffffffffu : count;
}

// Route selection is host-side. Gather the existing packed rows into an
// expert's token order using only the selected source indices.
extern "C" __global__ void gather_activations(
    const u32* source_codes, const u32* source_scales, const u32* indices,
    u32* codes, u32* scales, u32 groups, u32 words
) {
    const u32 stride = groups * words;
    const u32 column = blockIdx.x * blockDim.x + threadIdx.x;
    if (column >= stride) return;
    const u32 token = blockIdx.y;
    const u32 source = indices[token];
    codes[u64(token) * stride + column] = source_codes[u64(source) * stride + column];
    if (column % words == 0) {
        const u32 group = column / words;
        scales[u64(token) * groups + group] = source_scales[u64(source) * groups + group];
    }
}

// LIMIT is even. At exactly (LIMIT + 1/2) * DIVISOR the tie rounds
// to LIMIT without a clamp. A larger magnitude necessarily clamps.
// Magnitudes below the cutoff fit in u64, avoiding a wide division.
struct FinishedProjection {
    int value;
    unsigned char clamped;
};

__device__ __forceinline__ FinishedProjection finish_value(i128 sum) {
    const bool negative = sum < 0;
    const i128 magnitude = negative ? -sum : sum; // |sum| < 2^98
    constexpr u64 cutoff = LIMIT * DIVISOR + DIVISOR / 2;
    if (magnitude > i128(cutoff)) {
        return {negative ? -int(LIMIT) : int(LIMIT), 1};
    }
    const u64 narrow = u64(magnitude);
    u64 q = narrow / DIVISOR;
    const u64 r = narrow % DIVISOR;
    q += r > DIVISOR - r || (r == DIVISOR - r && (q & 1));
    return {negative ? -int(q) : int(q), 0};
}

__device__ __forceinline__ void finish(
    i128 sum, u64 index, int* values, unsigned char* clamped
) {
    const auto out = finish_value(sum);
#if defined(NACRE_PROJECTION_SUM_TRACE)
    // The diagnostic module uses five output words per element. Keep
    // both the rounded value and all bits before the final division.
    const u128 bits = u128(sum);
    values[5 * index] = out.value;
    for (u32 word = 0; word < 4; ++word)
        values[5 * index + 1 + word] = int(bits >> (32 * word));
#else
    values[index] = out.value;
#endif
    clamped[index] = out.clamped;
}

__device__ __forceinline__ i128 term(int dot, u32 m, u32 s) {
    return i128(dot) * (u64(m) * s);
}

static constexpr u32 WIDTH_STAGE_GROUPS = 16;
static_assert(WIDTH_STAGE_GROUPS * 0xffffffffULL * (1ULL << 28)
    <= ~0ULL - 0xffffffffULL);
static_assert(WIDTH_STAGE_GROUPS * (1ULL << 40) + (1ULL << 32) < (1ULL << 63));

__device__ __forceinline__ bool width_try_add(i64& sum, int dot, u32 m, u32 s) {
    constexpr u64 sign = 1ULL << 63;
    const bool negative = dot < 0;
    const u64 scale = u64(m) * s;
    const u64 abs_dot = u64(activation_magnitude(dot));
    // Check both halves of the unsigned product before constructing a
    // signed term. The unsigned low-half multiplication is defined to wrap.
    if (__umul64hi(abs_dot, scale) != 0) return false;
    const u64 magnitude = abs_dot * scale;
    if (magnitude > sign - !negative) return false;

    const u64 addend = negative ? 0ULL - magnitude : magnitude;
    const u64 bits = u64(sum);
    const u64 result = bits + addend;
    if (((bits ^ result) & (addend ^ result) & sign) != 0) return false;
    sum = result & sign ? -1 - i64(~result) : i64(result);
    return true;
}

__device__ __forceinline__ void scaled_dot_carry(u64& low, i64& high) {
    high += i64(low >> 32);
    low = u32(low);
}

__device__ __forceinline__ i128 scaled_dot_value(u64 low, i64 high) {
    return i128(u128(high) << 32) + low;
}

// Each output is represented exactly as low + high * 2^32. Splitting
// dot*m at bit 32 lets us accumulate each product with two wide MADs.
// In a stage of at most 16 groups, low starts below 2^32 and increases
// by at most 16*(2^32-1)*2^28, so it cannot wrap a u64. The signed high
// partial, including the carry, has magnitude below 2^45 for a stage.
// Legacy kernels that carry between stages use the dispatcher's cumulative
// group-count proof.
// No rounding is performed at the stage boundary.
__device__ __forceinline__ void scaled_dot_add(
    u64& low, i64& high, int dot, u32 m, u32 s
) {
    asm(
        "{ .reg .b64 dm; .reg .b32 lo, hi; "
        "mul.wide.s32 dm, %2, %3; mov.b64 {lo, hi}, dm; "
        "mad.wide.u32 %0, lo, %4, %0; "
        "mad.wide.s32 %1, hi, %4, %1; }"
        : "+l"(low), "+l"(high) : "r"(dot), "r"(m), "r"(s));
}

// The spec bounds |dot*m| < 2^44 and s <= 2^28. Split dot*m into
// an unsigned low word and a signed high word. Multiply the low word
// by s, then fold its carry into high*s. The signed high word of that
// result and the two low words comprise the exact product (< 2^72).
// Use native 32-bit wide multiplies to avoid a generic wide multiply in
// the inner loop. Accumulate in i128 and use the same final rounding.
__device__ __forceinline__ i128 mma_term(int dot, u32 m, u32 s) {
    u64 low;
    int high;
    asm(
        "{ .reg .b64 dm, product, upper, carry; .reg .b32 lo, hi, p0, p1; "
        "mul.wide.s32 dm, %2, %3; mov.b64 {lo, hi}, dm; "
        "mul.wide.u32 product, lo, %4; mov.b64 {p0, p1}, product; "
        "cvt.u64.u32 carry, p1; mad.wide.s32 upper, hi, %4, carry; "
        "mov.b64 {p1, %1}, upper; mov.b64 %0, {p0, p1}; }"
        : "=l"(low), "=r"(high) : "r"(dot), "r"(m), "r"(s));
    return i128((u128(high) << 64) | low);
}

#ifndef NACRE_FINISH
#define NACRE_FINISH 0
#endif
enum class WidthMode { Legacy, Wide, Guarded, Split };
static constexpr WidthMode PROJECT_FINISH = WidthMode(NACRE_FINISH);
enum class ProjectionPass { First, HeadReplay };

#if NACRE_FINISH == 2
extern "C" {
__device__ u64 nacre_wide_continuations = 0;
__device__ u64 nacre_wide_head_recomputations = 0;
}
#endif

template<WidthMode Mode, bool Carry = false>
struct ProjectionSum {
    i128 wide = 0;
    i64 narrow = 0;
    u64 low = 0;
    i64 high = 0;
    bool widened = false;

    __device__ __forceinline__ void add(int dot, u32 m, u32 s, u32 group) {
        if constexpr (Mode == WidthMode::Guarded) {
            if (!widened) {
                if (width_try_add(narrow, dot, m, s)) return;
                wide = i128(narrow);
                widened = true;
            }
            wide += term(dot, m, s);
        } else if constexpr (Mode == WidthMode::Split || Carry) {
            scaled_dot_add(low, high, dot, m, s);
            if ((group & (WIDTH_STAGE_GROUPS - 1)) == WIDTH_STAGE_GROUPS - 1) {
                scaled_dot_carry(low, high);
                if constexpr (Mode == WidthMode::Split) {
                    wide += scaled_dot_value(low, high);
                    low = 0;
                    high = 0;
                }
            }
        } else if constexpr (Mode == WidthMode::Legacy) {
            wide += mma_term(dot, m, s);
        } else {
            wide += term(dot, m, s);
        }
    }

    template<ProjectionPass Pass = ProjectionPass::First>
    __device__ __forceinline__ i128 value(bool live = true) const {
        if constexpr (Mode == WidthMode::Guarded) {
#if NACRE_FINISH == 2
            if (live && widened) {
                if constexpr (Pass == ProjectionPass::HeadReplay) {
                    atomicAdd(&nacre_wide_head_recomputations, 1ULL);
                } else {
                    atomicAdd(&nacre_wide_continuations, 1ULL);
                }
            }
#endif
            return widened ? wide : i128(narrow);
        } else if constexpr (Mode == WidthMode::Split || Carry) {
            return wide + scaled_dot_value(low, high);
        } else {
            return wide;
        }
    }
};

template<bool LegacyCarry = false>
using FusedSum = ProjectionSum<PROJECT_FINISH,
    PROJECT_FINISH == WidthMode::Legacy && LegacyCarry>;

template<WidthMode Mode, bool Carry>
__device__ __forceinline__ void add_dots(
    ProjectionSum<Mode, Carry> (&sum)[4], const int (&dots)[4],
    u32 s0, u32 s1, u32 m0, u32 m1, u32 group
) {
    sum[0].add(dots[0], m0, s0, group);
    sum[1].add(dots[1], m1, s0, group);
    sum[2].add(dots[2], m0, s1, group);
    sum[3].add(dots[3], m1, s1, group);
}

template<ProjectionPass Pass = ProjectionPass::First, WidthMode Mode, bool Carry>
__device__ __forceinline__ void tile_sums(
    const ProjectionSum<Mode, Carry> (&sum)[4], i128 (&out)[4],
    u32 r0, u32 t0, u32 rows, u32 tokens
) {
    out[0] = sum[0].template value<Pass>(r0 < rows && t0 < tokens);
    out[1] = sum[1].template value<Pass>(r0 < rows && t0 + 1 < tokens);
    out[2] = sum[2].template value<Pass>(r0 + 8 < rows && t0 < tokens);
    out[3] = sum[3].template value<Pass>(r0 + 8 < rows && t0 + 1 < tokens);
}

// Weight and activation layout: [row or token][group][word].
// Scale layout: [row or token][group]. Results: [token][requested row].
extern "C" __global__ void project_dp4a(
    const u32* weights, const u32* weight_scales,
    const u32* inputs, const u32* input_scales,
    int* values, unsigned char* clamped,
    u32 first, u32 rows, u32 groups, u32 words, u32 batch
) {
    const u32 row = blockIdx.x * blockDim.x + threadIdx.x;
    const u32 token = blockIdx.y;
    if (row >= rows || token >= batch) return;
    const u64 w = u64(first + row) * groups;
    const u64 a = u64(token) * groups;
    ProjectionSum<PROJECT_FINISH == WidthMode::Legacy ? WidthMode::Wide : PROJECT_FINISH> sum;
    for (u32 g = 0; g < groups; ++g) {
        const u32 s = weight_scales[w + g];
        const u32 m = input_scales[a + g];
        if (s == 0 || m == 0) {
            if constexpr (PROJECT_FINISH == WidthMode::Split) sum.add(0, 0, 0, g);
            continue;
        }
        int dot = 0;
        for (u32 j = 0; j < words; ++j) {
            const u32 q = weights[(w + g) * words + j];
            const u32 x = inputs[(a + g) * words + j];
            asm("dp4a.s32.s32 %0, %1, %2, %0;"
                : "+r"(dot) : "r"(q), "r"(x));
        }
        sum.add(dot, m, s, g);
    }
    finish(sum.value(), u64(token) * rows + row, values, clamped);
}

// One independently packed four-tap input per (token, channel).
extern "C" __global__ void project_depthwise(
    const u32* weights, const u32* weight_scales,
    const u32* inputs, const u32* input_scales,
    int* values, unsigned char* clamped,
    u32 first, u32 rows, u32 /*groups*/, u32 /*words*/, u32 batch
) {
    const u32 row = blockIdx.x * blockDim.x + threadIdx.x;
    const u32 token = blockIdx.y;
    if (row >= rows || token >= batch) return;
    const u64 index = u64(token) * rows + row;
    const u32 w = first + row;
    int dot = 0;
    asm("dp4a.s32.s32 %0, %1, %2, %0;"
        : "+r"(dot) : "r"(weights[w]), "r"(inputs[index]));
    ProjectionSum<PROJECT_FINISH == WidthMode::Legacy ? WidthMode::Wide : PROJECT_FINISH> sum;
    sum.add(dot, input_scales[index], weight_scales[w], 0);
    finish(sum.value(), index, values, clamped);
}

#if __CUDA_ARCH__ >= 800
// Each lane receives four packed A registers (two weight rows), two B
// registers (one input column), and four accumulators (two rows and two
// input columns). PTX ISA 9.0, m16n8k32 signed-int8 fragment layout.
__device__ __forceinline__ void mma(
    int (&d)[4], u32 a0, u32 a1, u32 a2, u32 a3, u32 b0, u32 b1
) {
    asm volatile(
        "mma.sync.aligned.m16n8k32.row.col.s32.s8.s8.s32 "
        "{%0, %1, %2, %3}, {%4, %5, %6, %7}, {%8, %9}, {%0, %1, %2, %3};"
        : "+r"(d[0]), "+r"(d[1]), "+r"(d[2]), "+r"(d[3])
        : "r"(a0), "r"(a1), "r"(a2), "r"(a3), "r"(b0), "r"(b1));
}

// Native k16 integer fragment: one packed four-byte word per lane and
// input column, two words for the two weight rows. The C/D layout is
// identical to k32. One instruction produces one independently scaled dot.
__device__ __forceinline__ void mma16(
    int (&d)[4], u32 a0, u32 a1, u32 b
) {
    asm volatile(
        "mma.sync.aligned.m16n8k16.row.col.s32.s8.s8.s32 "
        "{%0, %1, %2, %3}, {%4, %5}, {%6}, {%0, %1, %2, %3};"
        : "+r"(d[0]), "+r"(d[1]), "+r"(d[2]), "+r"(d[3])
        : "r"(a0), "r"(a1), "r"(b));
}

__device__ __forceinline__ u32 load_word(
    const u32* codes, bool live, u64 group, u32 words, u32 word
) {
    return live ? codes[group * words + word] : 0;
}

// One complete warp per 16-output-row x 8-token tile. For a 64-wide
// group the second MMA adds to the first group dot. Never carry an int32
// accumulator into the next independently scaled group.
template<bool DEFER_CARRY>
__device__ __forceinline__ void project_direct(
    const u32* weights, const u32* weight_scales,
    const u32* inputs, const u32* input_scales,
    int* values, unsigned char* clamped,
    u32 first, u32 rows, u32 groups, u32 words, u32 batch
) {
    const u32 lane = threadIdx.x;
    const u32 lane_group = lane >> 2;
    const u32 lane_in_group = lane & 3;
    const u32 r0 = blockIdx.x * 16 + lane_group;
    const u32 r1 = r0 + 8;
    const u32 input_token = blockIdx.y * 8 + lane_group;
    const u32 t0 = blockIdx.y * 8 + 2 * lane_in_group;
    const u32 t1 = t0 + 1;
    ProjectionSum<PROJECT_FINISH == WidthMode::Legacy && !DEFER_CARRY
        ? WidthMode::Wide : PROJECT_FINISH, PROJECT_FINISH == WidthMode::Legacy && DEFER_CARRY> sum[4];
    for (u32 g = 0; g < groups; ++g) {
        const u64 w0 = u64(first + r0) * groups + g;
        const u64 w1 = u64(first + r1) * groups + g;
        const u64 a = u64(input_token) * groups + g;
        int d[4] = {0, 0, 0, 0};
        for (u32 k = 0; k < (DEFER_CARRY ? 16 : words); k += 8) {
            const u32 j = k + lane_in_group;
            mma(d,
                load_word(weights, r0 < rows, w0, words, j),
                load_word(weights, r1 < rows, w1, words, j),
                load_word(weights, r0 < rows, w0, words, j + 4),
                load_word(weights, r1 < rows, w1, words, j + 4),
                load_word(inputs, input_token < batch, a, words, j),
                load_word(inputs, input_token < batch, a, words, j + 4));
        }
        const u32 s0 = r0 < rows ? weight_scales[w0] : 0;
        const u32 s1 = r1 < rows ? weight_scales[w1] : 0;
        const u32 m0 = t0 < batch ? input_scales[u64(t0) * groups + g] : 0;
        const u32 m1 = t1 < batch ? input_scales[u64(t1) * groups + g] : 0;
        add_dots(sum, d, s0, s1, m0, m1, g);
    }
    if (r0 < rows && t0 < batch) finish(sum[0].value(), u64(t0) * rows + r0, values, clamped);
    if (r0 < rows && t1 < batch) finish(sum[1].value(), u64(t1) * rows + r0, values, clamped);
    if (r1 < rows && t0 < batch) finish(sum[2].value(), u64(t0) * rows + r1, values, clamped);
    if (r1 < rows && t1 < batch) finish(sum[3].value(), u64(t1) * rows + r1, values, clamped);
}

extern "C" __global__ void project_mma(
    const u32* weights, const u32* weight_scales, const u32* inputs, const u32* input_scales,
    int* values, unsigned char* clamped, u32 first, u32 rows, u32 groups, u32 words, u32 batch
) {
    project_direct<false>(weights, weight_scales, inputs, input_scales,
        values, clamped, first, rows, groups, words, batch);
}

extern "C" __global__ void project_mma64_direct_scaled(
    const u32* weights, const u32* weight_scales, const u32* inputs, const u32* input_scales,
    int* values, unsigned char* clamped, u32 first, u32 rows, u32 groups, u32 /*words*/, u32 batch
) {
    project_direct<true>(weights, weight_scales, inputs, input_scales,
        values, clamped, first, rows, groups, 16, batch);
}

__device__ __forceinline__ void finish_tile(
    const i128 (&sum)[4], u32 r0, u32 t0, u32 rows, u32 batch,
    int* values, unsigned char* clamped
) {
    const u32 r1 = r0 + 8;
    const u32 t1 = t0 + 1;
    if (r0 < rows && t0 < batch) finish(sum[0], u64(t0) * rows + r0, values, clamped);
    if (r0 < rows && t1 < batch) finish(sum[1], u64(t1) * rows + r0, values, clamped);
    if (r1 < rows && t0 < batch) finish(sum[2], u64(t0) * rows + r1, values, clamped);
    if (r1 < rows && t1 < batch) finish(sum[3], u64(t1) * rows + r1, values, clamped);
}

// Independent warps, consecutive token tiles for the same weight rows.
// The launch may use more than one warp per block at larger batches.
extern "C" __global__ void project_mma16(
    const u32* weights, const u32* weight_scales,
    const u32* inputs, const u32* input_scales,
    int* values, unsigned char* clamped,
    u32 first, u32 rows, u32 groups, u32 /*words*/, u32 batch
) {
    const u32 token_tiles = (batch + 7) / 8;
    const u32 tile = blockIdx.x * (blockDim.x / 32) + threadIdx.x / 32;
    const u32 row_base = (tile / token_tiles) * 16;
    if (row_base >= rows) return; // warp-uniform, no block barriers
    const u32 token_base = (tile % token_tiles) * 8;
    const u32 lane = threadIdx.x & 31;
    const u32 r0 = row_base + (lane >> 2);
    const u32 r1 = r0 + 8;
    const u32 input_token = token_base + (lane >> 2);
    const u32 t0 = token_base + 2 * (lane & 3);
    const u32 t1 = t0 + 1;
    const u32 j = lane & 3;
    FusedSum<> sum[4];
    for (u32 g = 0; g < groups; ++g) {
        const u64 w0 = u64(first + r0) * groups + g;
        const u64 w1 = u64(first + r1) * groups + g;
        const u64 a = u64(input_token) * groups + g;
        int d[4] = {0, 0, 0, 0};
        mma16(d,
            load_word(weights, r0 < rows, w0, 4, j),
            load_word(weights, r1 < rows, w1, 4, j),
            load_word(inputs, input_token < batch, a, 4, j));
        const u32 s0 = r0 < rows ? weight_scales[w0] : 0;
        const u32 s1 = r1 < rows ? weight_scales[w1] : 0;
        const u32 m0 = t0 < batch ? input_scales[u64(t0) * groups + g] : 0;
        const u32 m1 = t1 < batch ? input_scales[u64(t1) * groups + g] : 0;
        add_dots(sum, d, s0, s1, m0, m1, g);
    }
    i128 output[4];
    tile_sums(sum, output, r0, t0, rows, batch);
    finish_tile(output, r0, t0, rows, batch, values, clamped);
}

// Copy aligned vectors so loading a weight tile needs one instruction
// per four words. The padded shared stride preserves the alignment.
__device__ __forceinline__ void stage_words4(const u32* src, u32* dst, bool live) {
    u32 q0 = 0, q1 = 0, q2 = 0, q3 = 0;
    if (live) {
        asm("{ .reg .b64 addr; cvta.to.global.u64 addr, %4; "
            "ld.global.v4.u32 {%0, %1, %2, %3}, [addr]; }"
            : "=r"(q0), "=r"(q1), "=r"(q2), "=r"(q3)
            : "l"(src) : "memory");
    }
    asm volatile(
        "{ .reg .b64 addr; cvta.to.shared.u64 addr, %0; "
        "st.shared.v4.u32 [addr], {%1, %2, %3, %4}; }"
        : : "l"(dst), "r"(q0), "r"(q1), "r"(q2), "r"(q3) : "memory");
}

// Several eight-token warps reuse one 16-row weight tile. Stage 128
// consecutive words per row (32 g16, 16 g32 or 8 g64 groups) for
// coalesced global reads and to amortize barriers, retaining each group's
// separate scale. The extra four words per shared row place the eight
// four-lane MMA row fragments in distinct banks. A scale row has an
// odd stride for the same reason.
// Neighboring CTAs cover token slabs of the same rows to favor cache reuse
// at batches larger than one CTA (the full head is larger than L2).
template<u32 WORDS, bool DEFER_CARRY, ProjectionPass Pass = ProjectionPass::First, class Epilogue>
__device__ __forceinline__ void project_shared_tile(
    const u32* weights, const u32* weight_scales,
    const u32* inputs, const u32* input_scales,
    u32 first, u32 rows, u32 groups, u32 batch, u32 row_base, u32 slab_base,
    u32 (&tile_words)[16][132], u32* tile_scales, const u64* selected, Epilogue emit
) {
    constexpr u32 STAGE_WORDS = WORDS == 4 && DEFER_CARRY ? 64 : 128;
    constexpr u32 STAGE_GROUPS = STAGE_WORDS / WORDS;
    static_assert(WORDS == 4 || WORDS == 8 || WORDS == 16);
    static_assert(!DEFER_CARRY || STAGE_GROUPS <= 16);
    const u32 token_base = slab_base + (threadIdx.x / 32) * 8;
    const u32 lane = threadIdx.x & 31;
    const u32 local_r0 = lane >> 2;
    const u32 local_r1 = local_r0 + 8;
    const u32 input_token = token_base + local_r0;
    const u32 t0 = token_base + 2 * (lane & 3);
    const u32 t1 = t0 + 1;
    const u32 input_row = selected && input_token < batch ? u32(selected[input_token]) : input_token;
    const u32 input_row0 = selected && t0 < batch ? u32(selected[t0]) : t0;
    const u32 input_row1 = selected && t1 < batch ? u32(selected[t1]) : t1;
    const bool live_warp = token_base < batch;
    FusedSum<DEFER_CARRY> sum[4];
    for (u32 base = 0; base < groups; base += STAGE_GROUPS) {
        const u32 count = groups - base < STAGE_GROUPS ? groups - base : STAGE_GROUPS;
        constexpr u32 copy_words = DEFER_CARRY ? 4 : 1;
        for (u32 i = threadIdx.x * copy_words; i < 16 * STAGE_WORDS; i += blockDim.x * copy_words) {
            const u32 row = i / STAGE_WORDS;
            const u32 word = i % STAGE_WORDS;
            const u64 offset = (u64(first + row_base + row) * groups + base) * WORDS + word;
            const bool live = row_base + row < rows && word < count * WORDS;
            if constexpr (DEFER_CARRY)
                stage_words4(live ? weights + offset : weights, &tile_words[row][word], live);
            else
                tile_words[row][word] = live ? weights[offset] : 0;
        }
        for (u32 i = threadIdx.x; i < 16 * STAGE_GROUPS; i += blockDim.x) {
            const u32 row = i / STAGE_GROUPS;
            const u32 g = i % STAGE_GROUPS;
            tile_scales[row * (STAGE_GROUPS + 1) + g] = row_base + row < rows && g < count
                ? weight_scales[u64(first + row_base + row) * groups + base + g] : 0;
        }
        __syncthreads();
        // A whole padded token warp skips MMA, but every thread still
        // participates in the cooperative tile loads and both barriers.
        if (live_warp) {
            for (u32 g = 0; g < count; ++g) {
                const u64 a = u64(input_row) * groups + base + g;
                int d[4] = {0, 0, 0, 0};
                if constexpr (WORDS == 4) {
                    const u32 j = lane & 3;
                    const u32 w = g * WORDS + j;
                    mma16(d,
                        tile_words[local_r0][w],
                        tile_words[local_r1][w],
                        load_word(inputs, input_token < batch, a, WORDS, j));
                } else {
                    #pragma unroll
                    for (u32 k = 0; k < WORDS; k += 8) {
                        const u32 j = k + (lane & 3);
                        const u32 w = g * WORDS + j;
                        mma(d,
                            tile_words[local_r0][w],
                            tile_words[local_r1][w],
                            tile_words[local_r0][w + 4],
                            tile_words[local_r1][w + 4],
                            load_word(inputs, input_token < batch, a, WORDS, j),
                            load_word(inputs, input_token < batch, a, WORDS, j + 4));
                    }
                }
                const u32 m0 = t0 < batch ? input_scales[u64(input_row0) * groups + base + g] : 0;
                const u32 m1 = t1 < batch ? input_scales[u64(input_row1) * groups + base + g] : 0;
                const u32 s0 = tile_scales[local_r0 * (STAGE_GROUPS + 1) + g];
                const u32 s1 = tile_scales[local_r1 * (STAGE_GROUPS + 1) + g];
                add_dots(sum, d, s0, s1, m0, m1, base + g);
            }
        }
        __syncthreads();
    }
    i128 output[4];
    tile_sums<Pass>(sum, output, row_base + local_r0, t0, rows, batch);
    emit(output, row_base + local_r0, t0, rows, batch);
}

struct WriteProjection {
    int* values;
    unsigned char* clamped;

    __device__ __forceinline__ void operator()(
        const i128 (&sum)[4], u32 row, u32 token, u32 rows, u32 batch
    ) const {
        finish_tile(sum, row, token, rows, batch, values, clamped);
    }
};

template<u32 WORDS, bool DEFER_CARRY = false>
__device__ __forceinline__ void project_shared(
    const u32* weights, const u32* weight_scales,
    const u32* inputs, const u32* input_scales,
    int* values, unsigned char* clamped,
    u32 first, u32 rows, u32 groups, u32 batch,
    u32 (&tile_words)[16][132], u32 (&tile_scales)[16][128 / WORDS + 1]
) {
    const u32 slab_tokens = blockDim.x / 4;
    const u32 token_slabs = (batch + slab_tokens - 1) / slab_tokens;
    project_shared_tile<WORDS, DEFER_CARRY>(
        weights, weight_scales, inputs, input_scales, first, rows, groups, batch,
        (blockIdx.x / token_slabs) * 16, (blockIdx.x % token_slabs) * slab_tokens,
        tile_words, &tile_scales[0][0], nullptr, WriteProjection{values, clamped});
}

// Width-specific entry points keep both the shared layout and MMA count
// compile-time constants while preserving the launch argument ABI.
extern "C" __global__ void project_mma16_shared(
    const u32* weights, const u32* weight_scales,
    const u32* inputs, const u32* input_scales,
    int* values, unsigned char* clamped,
    u32 first, u32 rows, u32 groups, u32 /*words*/, u32 batch
) {
    __shared__ u32 tile_words[16][132];
    __shared__ u32 tile_scales[16][33];
    project_shared<4>(weights, weight_scales, inputs, input_scales,
        values, clamped, first, rows, groups, batch, tile_words, tile_scales);
}

extern "C" __global__ void project_mma32_shared(
    const u32* weights, const u32* weight_scales,
    const u32* inputs, const u32* input_scales,
    int* values, unsigned char* clamped,
    u32 first, u32 rows, u32 groups, u32 /*words*/, u32 batch
) {
    __shared__ u32 tile_words[16][132];
    __shared__ u32 tile_scales[16][17];
    project_shared<8>(weights, weight_scales, inputs, input_scales,
        values, clamped, first, rows, groups, batch, tile_words, tile_scales);
}

extern "C" __global__ void project_mma_shared(
    const u32* weights, const u32* weight_scales,
    const u32* inputs, const u32* input_scales,
    int* values, unsigned char* clamped,
    u32 first, u32 rows, u32 groups, u32 /*words*/, u32 batch
) {
    __shared__ u32 tile_words[16][132];
    __shared__ u32 tile_scales[16][9];
    project_shared<16>(weights, weight_scales, inputs, input_scales,
        values, clamped, first, rows, groups, batch, tile_words, tile_scales);
}

extern "C" __global__ void project_mma64_scaled(
    const u32* weights, const u32* weight_scales,
    const u32* inputs, const u32* input_scales,
    int* values, unsigned char* clamped,
    u32 first, u32 rows, u32 groups, u32 /*words*/, u32 batch
) {
    alignas(16) __shared__ u32 tile_words[16][132];
    __shared__ u32 tile_scales[16][9];
    project_shared<16, true>(weights, weight_scales, inputs, input_scales,
        values, clamped, first, rows, groups, batch, tile_words, tile_scales);
}

static constexpr u32 PACKED16_GROUPS = 16;
static constexpr u32 PACKED16_WORDS = 4 * PACKED16_GROUPS;
static constexpr u32 PACKED16_CODE_STRIDE = PACKED16_WORDS + 4;
static constexpr u32 PACKED16_SCALE_STRIDE = PACKED16_GROUPS + 1;

// Weight and activation tiles use the same padded layout. Four adjacent
// lanes read distinct words and each eight-row MMA fragment occupies
// all 32 banks. Every lane copies one aligned four-word group and its
// scale. Adjacent lanes cover consecutive groups. Both the global layout
// and the padded shared code stride preserve 16-byte alignment.
__device__ __forceinline__ void stage_packed16(
    const u32* codes, const u32* scales, u32* tile_codes, u32* tile_scales,
    u32 origin, u32 live_rows, u32 tile_rows, u32 groups, u32 base, u32 count
) {
    for (u32 i = threadIdx.x; i < tile_rows * PACKED16_GROUPS; i += blockDim.x) {
        const u32 row = i / PACKED16_GROUPS;
        const u32 g = i % PACKED16_GROUPS;
        const bool live = row < live_rows && g < count;
        const u64 group = u64(origin + row) * groups + base + g;
        u32* dst = tile_codes + row * PACKED16_CODE_STRIDE + 4 * g;
        stage_words4(live ? codes + group * 4 : codes, dst, live);
        tile_scales[row * PACKED16_SCALE_STRIDE + g] = live ? scales[group] : 0;
    }
}

// Issue independent native k16 dots together, then consume their own
// scale pairs. A k32 dot over two groups would lose the individual dots.
// The packed step exposes instruction-level parallelism without that
// change to the dot rule. The scalar step handles the last one to three groups.
template<bool SHARED>
__device__ __forceinline__ u32 packed16_load(const u32* row, u32 offset) {
    if constexpr (SHARED) return row[offset];
    return row == nullptr ? 0 : row[offset];
}

template<u32 PACK, bool SHARED_WEIGHTS, bool SHARED_INPUTS>
__device__ __forceinline__ void packed16_step(
    FusedSum<true> (&sum)[4],
    const u32* w0, const u32* w1, const u32* a,
    const u32* s0, const u32* s1, const u32* m0, const u32* m1,
    u32 g, u32 word
) {
    int dots[PACK][4];
    #pragma unroll
    for (u32 p = 0; p < PACK; ++p) {
        const u32 j = (g + p) * 4 + word;
        dots[p][0] = dots[p][1] = dots[p][2] = dots[p][3] = 0;
        mma16(dots[p], packed16_load<SHARED_WEIGHTS>(w0, j),
            packed16_load<SHARED_WEIGHTS>(w1, j), packed16_load<SHARED_INPUTS>(a, j));
    }
    #pragma unroll
    for (u32 p = 0; p < PACK; ++p) {
        const u32 k = g + p;
        const u32 ws0 = packed16_load<SHARED_WEIGHTS>(s0, k);
        const u32 ws1 = packed16_load<SHARED_WEIGHTS>(s1, k);
        const u32 am0 = packed16_load<SHARED_INPUTS>(m0, k);
        const u32 am1 = packed16_load<SHARED_INPUTS>(m1, k);
        add_dots(sum, dots[p], ws0, ws1, am0, am1, k);
    }
}

template<bool SHARED_WEIGHTS, bool SHARED_INPUTS>
__device__ __forceinline__ void packed16_accumulate(
    FusedSum<true> (&sum)[4],
    const u32* w0, const u32* w1, const u32* a,
    const u32* s0, const u32* s1, const u32* m0, const u32* m1,
    u32 count, u32 word
) {
    u32 g = 0;
    #pragma unroll 1
    for (; g + 4 <= count; g += 4) {
        packed16_step<4, SHARED_WEIGHTS, SHARED_INPUTS>(
            sum, w0, w1, a, s0, s1, m0, m1, g, word);
    }
    for (; g < count; ++g) {
        packed16_step<1, SHARED_WEIGHTS, SHARED_INPUTS>(
            sum, w0, w1, a, s0, s1, m0, m1, g, word);
    }
}

__device__ __forceinline__ void finish_packed16(
    const FusedSum<true> (&sum)[4],
    u32 r0, u32 t0, u32 rows, u32 batch, int* values, unsigned char* clamped
) {
    i128 output[4];
    tile_sums(sum, output, r0, t0, rows, batch);
    finish_tile(output, r0, t0, rows, batch, values, clamped);
}

// Null pointers mark padded rows/tokens for global operand fragments.
__device__ __forceinline__ const u32* packed16_row(
    const u32* data, u32 row, u32 groups, u32 base, u32 words, bool live
) {
    return live ? data + (u64(row) * groups + base) * words : nullptr;
}

template<bool SHARED_INPUTS>
__device__ __forceinline__ void project_packed16_shared(
    const u32* weights, const u32* weight_scales,
    const u32* inputs, const u32* input_scales,
    int* values, unsigned char* clamped,
    u32 first, u32 rows, u32 groups, u32 batch,
    u32* weight_words, u32* weight_scale_tile, u32* activation_tile
) {
    const u32 slab_tokens = blockDim.x / 4;
    u32* activation_words = activation_tile;
    u32* activation_scale_tile = SHARED_INPUTS
        ? activation_tile + slab_tokens * PACKED16_CODE_STRIDE : nullptr;
    const u32 token_slabs = (batch + slab_tokens - 1) / slab_tokens;
    const u32 row_base = (blockIdx.x / token_slabs) * 16;
    const u32 slab_base = (blockIdx.x % token_slabs) * slab_tokens;
    const u32 lane = threadIdx.x & 31;
    const u32 r0 = lane >> 2;
    const u32 r1 = r0 + 8;
    const u32 warp_base = (threadIdx.x / 32) * 8;
    const u32 t0 = warp_base + 2 * (lane & 3);
    const u32 t1 = t0 + 1;
    const u32 input_token = warp_base + r0;
    const bool live_warp = slab_base + warp_base < batch;
    FusedSum<true> sum[4];
    for (u32 base = 0; base < groups; base += PACKED16_GROUPS) {
        const u32 count = groups - base < PACKED16_GROUPS ? groups - base : PACKED16_GROUPS;
        stage_packed16(weights, weight_scales, weight_words, weight_scale_tile,
            first + row_base, rows - row_base, 16, groups, base, count);
        if constexpr (SHARED_INPUTS) {
            stage_packed16(inputs, input_scales, activation_words, activation_scale_tile,
                slab_base, batch - slab_base, slab_tokens, groups, base, count);
        }
        __syncthreads();
        if (live_warp) {
            const u32* w0 = weight_words + r0 * PACKED16_CODE_STRIDE;
            const u32* w1 = weight_words + r1 * PACKED16_CODE_STRIDE;
            const u32* s0 = weight_scale_tile + r0 * PACKED16_SCALE_STRIDE;
            const u32* s1 = weight_scale_tile + r1 * PACKED16_SCALE_STRIDE;
            const u32* a = SHARED_INPUTS
                ? activation_words + input_token * PACKED16_CODE_STRIDE
                : packed16_row(inputs, slab_base + input_token, groups, base, 4,
                    slab_base + input_token < batch);
            const u32* m0 = SHARED_INPUTS
                ? activation_scale_tile + t0 * PACKED16_SCALE_STRIDE
                : packed16_row(input_scales, slab_base + t0, groups, base, 1, slab_base + t0 < batch);
            const u32* m1 = SHARED_INPUTS
                ? activation_scale_tile + t1 * PACKED16_SCALE_STRIDE
                : packed16_row(input_scales, slab_base + t1, groups, base, 1, slab_base + t1 < batch);
            packed16_accumulate<true, SHARED_INPUTS>(
                sum, w0, w1, a, s0, s1, m0, m1, count, lane & 3);
        }
        __syncthreads();
    }
    finish_packed16(sum, row_base + r0, slab_base + t0, rows, batch, values, clamped);
}

extern "C" __global__ void project_mma16_packed(
    const u32* weights, const u32* weight_scales,
    const u32* inputs, const u32* input_scales,
    int* values, unsigned char* clamped,
    u32 first, u32 rows, u32 groups, u32 /*words*/, u32 batch
) {
    alignas(16) __shared__ u32 weight_words[16 * PACKED16_CODE_STRIDE];
    __shared__ u32 weight_scale_tile[16 * PACKED16_SCALE_STRIDE];
    // Exactly 85 words per token, sized by the launch's warp count.
    alignas(16) extern __shared__ u32 activation_tile[];
    project_packed16_shared<true>(weights, weight_scales, inputs, input_scales,
        values, clamped, first, rows, groups, batch, weight_words, weight_scale_tile, activation_tile);
}

// Same packed arithmetic with a smaller shared footprint. The sweep
// measures whether staging activations outweighs the reduced occupancy.
extern "C" __global__ void project_mma16_packed_weights(
    const u32* weights, const u32* weight_scales,
    const u32* inputs, const u32* input_scales,
    int* values, unsigned char* clamped,
    u32 first, u32 rows, u32 groups, u32 /*words*/, u32 batch
) {
    alignas(16) __shared__ u32 weight_words[16 * PACKED16_CODE_STRIDE];
    __shared__ u32 weight_scale_tile[16 * PACKED16_SCALE_STRIDE];
    project_packed16_shared<false>(weights, weight_scales, inputs, input_scales,
        values, clamped, first, rows, groups, batch, weight_words, weight_scale_tile, nullptr);
}

// The original multi-warp direct path can win for small routed matrices in
// cache. Keep the same direct geometry while testing the new arithmetic in
// isolation.
extern "C" __global__ void project_mma16_packed_direct(
    const u32* weights, const u32* weight_scales,
    const u32* inputs, const u32* input_scales,
    int* values, unsigned char* clamped,
    u32 first, u32 rows, u32 groups, u32 /*words*/, u32 batch
) {
    const u32 token_tiles = (batch + 7) / 8;
    const u32 tile = blockIdx.x * (blockDim.x / 32) + threadIdx.x / 32;
    const u32 row_base = (tile / token_tiles) * 16;
    if (row_base >= rows) return;
    const u32 token_base = (tile % token_tiles) * 8;
    const u32 lane = threadIdx.x & 31;
    const u32 r0 = row_base + (lane >> 2);
    const u32 r1 = r0 + 8;
    const u32 input_token = token_base + (lane >> 2);
    const u32 t0 = token_base + 2 * (lane & 3);
    const u32 t1 = t0 + 1;
    FusedSum<true> sum[4];
    for (u32 base = 0; base < groups; base += PACKED16_GROUPS) {
        const u32 count = groups - base < PACKED16_GROUPS ? groups - base : PACKED16_GROUPS;
        const u32* w0 = packed16_row(weights, first + r0, groups, base, 4, r0 < rows);
        const u32* w1 = packed16_row(weights, first + r1, groups, base, 4, r1 < rows);
        const u32* a = packed16_row(inputs, input_token, groups, base, 4, input_token < batch);
        const u32* s0 = packed16_row(weight_scales, first + r0, groups, base, 1, r0 < rows);
        const u32* s1 = packed16_row(weight_scales, first + r1, groups, base, 1, r1 < rows);
        const u32* m0 = packed16_row(input_scales, t0, groups, base, 1, t0 < batch);
        const u32* m1 = packed16_row(input_scales, t1, groups, base, 1, t1 < batch);
        packed16_accumulate<false, false>(
            sum, w0, w1, a, s0, s1, m0, m1, count, lane & 3);
    }
    finish_packed16(sum, r0, t0, rows, batch, values, clamped);
}
#endif

// A CTA scans one band of finished logits for a single token. Its four
// warps first reduce independently, then the first warp merges the partials.
template<bool MAXIMUM, typename T>
__device__ __forceinline__ T head_combine(T a, T b) {
    if constexpr (MAXIMUM) return a > b ? a : b;
    return a + b;
}

template<bool MAXIMUM, typename T>
__device__ __forceinline__ T head_reduce(T value, T identity) {
    __shared__ T warps[4];
    const u32 lane = threadIdx.x % 32;
    const u32 warp = threadIdx.x / 32;
    for (int step = 16; step > 0; step /= 2) {
        value = head_combine<MAXIMUM>(value, __shfl_down_sync(0xffffffff, value, step));
    }
    if (lane == 0) warps[warp] = value;
    __syncthreads();
    if (warp == 0) {
        value = lane < 4 ? warps[lane] : identity;
        for (int step = 16; step > 0; step /= 2) {
            value = head_combine<MAXIMUM>(value, __shfl_down_sync(0xffffffff, value, step));
        }
    }
    return value;
}

static constexpr u32 HEAD_BAND_ROWS = 1024;

extern "C" __global__ void head_band_max(
    const int* values, const unsigned char* clamped, u64* partials, u32 rows
) {
    const u32 token = blockIdx.y;
    const u32 first = blockIdx.x * HEAD_BAND_ROWS;
    const u32 end = first + HEAD_BAND_ROWS < rows ? first + HEAD_BAND_ROWS : rows;
    const u64 base = u64(token) * rows;
    int peak = -int(LIMIT);
    u64 clamps = 0;
    for (u32 row = first + threadIdx.x; row < end; row += blockDim.x) {
        const int value = values[base + row];
        const u32 flag = clamped[base + row];
        const bool at_limit = value == -int(LIMIT) || value == int(LIMIT);
        const bool invalid = value < -int(LIMIT) || value > int(LIMIT)
            || flag > 1 || (flag == 1 && !at_limit);
        peak = head_combine<true>(peak, value);
        // Keep invalid flags out of the clamp count. The high word counts
        // invalid cells and survives exact addition in this band.
        clamps += (u64(invalid) << 32) + flag;
    }
    peak = head_reduce<true>(peak, -int(LIMIT));
    clamps = head_reduce<false>(clamps, 0ULL);
    if (threadIdx.x == 0) {
        const u32 count = clamps >> 32 ? rows + 1 : u32(clamps);
        partials[u64(token) * gridDim.x + blockIdx.x] = (u64(count) << 32) | u32(peak);
    }
}

extern "C" __global__ void head_global_max(
    const int* values, const u32* targets, const u64* partials, u64* summary,
    u32 rows, u32 bands, u32 words
) {
    const u32 token = blockIdx.x;
    int peak = -int(LIMIT);
    u32 clamps = 0;
    for (u32 band = threadIdx.x; band < bands; band += blockDim.x) {
        const u64 partial = partials[u64(token) * bands + band];
        const u32 peak_bits = u32(partial);
        const int signed_peak = peak_bits >> 31 ? -1 - int(~peak_bits) : int(peak_bits);
        peak = head_combine<true>(peak, signed_peak);
        clamps += u32(partial >> 32);
    }
    peak = head_reduce<true>(peak, -int(LIMIT));
    clamps = head_reduce<false>(clamps, 0U);
    if (threadIdx.x == 0) {
        const int target = values[u64(token) * rows + targets[token]];
        summary[u64(token) * words] = (u64(u32(target)) << 32) | u32(peak);
        summary[u64(token) * words + 1] = clamps;
    }
}

__device__ __forceinline__ u32 head_mass(
    const u32* table, u32 max_delta, u32 peak, int value
) {
    // For validated logits peak >= value and their difference fits in u32.
    // Unsigned subtraction also keeps table addressing safe on invalid data.
    const u32 delta = peak - u32(value);
    return delta <= max_delta ? table[delta] : 0;
}

extern "C" __global__ void head_band_mass(
    const int* values, const u64* summary, const u32* table, u64* partials,
    u32 rows, u32 max_delta
) {
    const u32 token = blockIdx.y;
    const u32 first = blockIdx.x * HEAD_BAND_ROWS;
    const u32 end = first + HEAD_BAND_ROWS < rows ? first + HEAD_BAND_ROWS : rows;
    const u64 base = u64(token) * rows;
    const u32 peak = u32(summary[u64(token) * 3]);
    u64 mass = 0;
    for (u32 row = first + threadIdx.x; row < end; row += blockDim.x) {
        mass += head_mass(table, max_delta, peak, values[base + row]);
    }
    mass = head_reduce<false>(mass, 0ULL);
    if (threadIdx.x == 0) partials[u64(token) * gridDim.x + blockIdx.x] = mass;
}

extern "C" __global__ void head_total_mass(const u64* partials, u64* summary, u32 bands) {
    const u32 token = blockIdx.x;
    u64 mass = 0;
    for (u32 band = threadIdx.x; band < bands; band += blockDim.x) {
        mass += partials[u64(token) * bands + band];
    }
    mass = head_reduce<false>(mass, 0ULL);
    if (threadIdx.x == 0) summary[u64(token) * 3 + 2] = mass;
}

// Differential-test probe using the same finished logits, global maximum
// and table lookup as the production mass reduction.
extern "C" __global__ void head_distribution(
    const int* values, const u64* summary, const u32* table, int* masses,
    u32 rows, u32 max_delta
) {
    const u32 row = blockIdx.x * blockDim.x + threadIdx.x;
    const u32 token = blockIdx.y;
    if (row < rows) {
        const u64 index = u64(token) * rows + row;
        masses[index] = int(head_mass(table, max_delta, u32(summary[u64(token) * 3]), values[index]));
    }
}

// Reduce each 16-row projection tile before it leaves the block. The
// vocabulary maximum must be known before applying the rounded exp table.
// A second pass recomputes only tiles with a nonuniform, nonzero mass.
#if __CUDA_ARCH__ >= 800
static constexpr u64 HEAD_VALUE_MASK = (1ULL << 26) - 1;

__device__ __forceinline__ int head_unpack(u64 field) {
    return int(field & HEAD_VALUE_MASK) - int(LIMIT);
}

template<bool Maximum, class T>
__device__ __forceinline__ T projection_tile_reduce(T value) {
    #pragma unroll
    for (u32 step = 16; step >= 4; step /= 2)
        if constexpr (sizeof(T) == 8) {
            const u32 lo = __shfl_xor_sync(0xffffffffu, u32(value), step);
            const u32 hi = __shfl_xor_sync(0xffffffffu, u32(u64(value) >> 32), step);
            value = head_combine<Maximum>(value, T((u64(hi) << 32) | lo));
        } else {
            value = head_combine<Maximum>(value, T(__shfl_xor_sync(0xffffffffu, u32(value), step)));
        }
    return value;
}

struct HeadTilePeak {
    const u32* targets;
    u64* partials;
    u64* summary;
    u32 tokens;
    u32 tile;

    __device__ __forceinline__ void operator()(
        const i128 (&sum)[4], u32 row, u32 token, u32 rows, u32 batch
    ) const {
        #pragma unroll
        for (u32 column = 0; column < 2; ++column) {
            const u32 t = token + column;
            const auto a = finish_value(sum[column]);
            const auto b = finish_value(sum[column + 2]);
            const bool lo = t < batch && row < rows;
            const bool hi = t < batch && row + 8 < rows;
            const int a_max = lo ? a.value : -int(LIMIT);
            const int b_max = hi ? b.value : -int(LIMIT);
            const int a_min = lo ? a.value : int(LIMIT);
            const int b_min = hi ? b.value : int(LIMIT);
            const int peak = projection_tile_reduce<true>(head_combine<true>(a_max, b_max));
            const int minimum = -projection_tile_reduce<true>(head_combine<true>(-a_min, -b_min));
            const u32 clamps = projection_tile_reduce<false>(u32(lo && a.clamped) + u32(hi && b.clamped));
            if (t < batch) {
                const u32 target = targets[t];
                if (lo && target == row) summary[u64(t) * 3] = u64(u32(a.value)) << 32;
                if (hi && target == row + 8) summary[u64(t) * 3] = u64(u32(b.value)) << 32;
                if (row % 16 == 0) {
                    partials[u64(tile) * tokens + t] = (u64(clamps) << 52)
                        | (u64(minimum + int(LIMIT)) << 26) | u32(peak + int(LIMIT));
                }
            }
        }
    }
};

struct HeadTileMass {
    const u64* summary;
    const u32* table;
    u64* partials;
    u32 max_delta;
    u32 tokens;
    u32 tile;

    __device__ __forceinline__ void operator()(
        const i128 (&sum)[4], u32 row, u32 token, u32 rows, u32 batch
    ) const {
        #pragma unroll
        for (u32 column = 0; column < 2; ++column) {
            const u32 t = token + column;
            u64 mass = 0;
            if (t < batch) {
                const u32 peak = u32(summary[u64(t) * 3]);
                if (row < rows) mass += head_mass(table, max_delta, peak, finish_value(sum[column]).value);
                if (row + 8 < rows) mass += head_mass(table, max_delta, peak, finish_value(sum[column + 2]).value);
            }
            mass = projection_tile_reduce<false>(mass);
            if (t < batch && row % 16 == 0) partials[u64(tile) * tokens + t] = mass;
        }
    }
};

extern "C" __global__ void head_project_tile_peak(
    const u32* weights, const u32* weight_scales, const u32* inputs, const u32* input_scales,
    const u32* targets, u64* partials, u64* summary, u32 first, u32 rows, u32 groups, u32 tokens
) {
    alignas(16) __shared__ u32 tile_words[16][132];
    __shared__ u32 tile_scales[16 * 9];
    // Consecutive CTAs use the same weights for different tokens. The
    // vocabulary matrix exceeds L2, so ordering by token first would
    // reread the full matrix for every token slab.
    const u32 slab_tokens = blockDim.x / 4;
    const u32 slabs = (tokens + slab_tokens - 1) / slab_tokens;
    const u32 tile = blockIdx.x / slabs;
    const u32 slab_base = (blockIdx.x % slabs) * slab_tokens;
    project_shared_tile<16, true>(
        weights, weight_scales, inputs, input_scales, first, rows, groups, tokens,
        tile * 16, slab_base, tile_words, tile_scales,
        nullptr, HeadTilePeak{targets, partials, summary, tokens, tile});
}

extern "C" __global__ void head_project_tile_mass(
    const u32* weights, const u32* weight_scales, const u32* inputs, const u32* input_scales,
    u64* partials, const u64* summary, const u32* table,
    u32 first, u32 rows, u32 groups, u32 tokens, u32 max_delta
) {
    alignas(16) __shared__ u32 tile_words[16][132];
    __shared__ u32 tile_scales[16 * 9];
    const u32 slab_tokens = blockDim.x / 4;
    const u32 slabs = (tokens + slab_tokens - 1) / slab_tokens;
    const u32 tile = blockIdx.x / slabs;
    const u32 slab_base = (blockIdx.x % slabs) * slab_tokens;
    const u32 token = slab_base + threadIdx.x;
    const bool live = threadIdx.x < slab_tokens && token < tokens;
    const u64 index = u64(tile) * tokens + token;
    const u64 partial = live ? partials[index] : 0;
    const int maximum = head_unpack(partial);
    const int minimum = head_unpack(partial >> 26);
    const u32 peak = live ? u32(summary[u64(token) * 3]) : 0;
    const u32 delta = peak - u32(maximum);
    const bool replay = live && minimum != maximum && delta <= max_delta;
    __shared__ u32 replay_warps[8];
    const u32 warp = threadIdx.x / 32;
    const bool replay_warp = __any_sync(0xffffffffu, replay);
    if ((threadIdx.x & 31) == 0) replay_warps[warp] = replay_warp;
    __syncthreads();
    u32 replay_block = 0;
    for (u32 w = 0; w < blockDim.x / 32; ++w) replay_block |= replay_warps[w];
    if (replay_block) {
        project_shared_tile<16, true, ProjectionPass::HeadReplay>(
            weights, weight_scales, inputs, input_scales, first, rows, groups, tokens,
            tile * 16, slab_base, tile_words, tile_scales, nullptr,
            HeadTileMass{summary, table, partials, max_delta, tokens, tile});
    } else if (live) {
        const u32 remaining = rows - tile * 16;
        const u32 count = remaining < 16 ? remaining : 16;
        partials[index] = u64(count) * head_mass(table, max_delta, peak, maximum);
    }
}
#endif

// Adjacent threads load adjacent tokens. Four warps scan disjoint row
// tiles and merge exact partials for the same token through shared memory.
template<bool MASS>
__device__ __forceinline__ void head_merge_tiles(
    const u64* partials, u64* summary, u32 tiles, u32 tokens
) {
    constexpr u32 TOKEN_TILE = 32;
    const u32 token = blockIdx.x * TOKEN_TILE + (threadIdx.x & 31);
    const u32 warp = threadIdx.x / 32;
    __shared__ u64 sums[4][TOKEN_TILE];
    __shared__ int maxima[4][TOKEN_TILE];
    u64 sum = 0;
    int peak = -int(LIMIT);
    if (token < tokens) {
        for (u32 tile = warp; tile < tiles; tile += 4) {
            const u64 partial = partials[u64(tile) * tokens + token];
            if constexpr (MASS) sum += partial;
            else {
                const int value = int(partial & ((1ULL << 26) - 1)) - int(LIMIT);
                peak = head_combine<true>(peak, value);
                sum += partial >> 52;
            }
        }
    }
    const u32 lane = threadIdx.x & 31;
    sums[warp][lane] = sum;
    if constexpr (!MASS) maxima[warp][lane] = peak;
    __syncthreads();
    if (warp != 0 || token >= tokens) return;
    #pragma unroll
    for (u32 w = 1; w < 4; ++w) {
        sum += sums[w][lane];
        if constexpr (!MASS) peak = head_combine<true>(peak, maxima[w][lane]);
    }
    if constexpr (MASS) summary[u64(token) * 3 + 2] = sum;
    else {
        const u64 target = summary[u64(token) * 3] & 0xffffffff00000000ULL;
        summary[u64(token) * 3] = target | u32(peak);
        summary[u64(token) * 3 + 1] = sum;
    }
}

extern "C" __global__ void head_merge_tile_peaks(
    const u64* partials, u64* summary, u32 tiles, u32 tokens
) {
    head_merge_tiles<false>(partials, summary, tiles, tokens);
}

extern "C" __global__ void head_merge_tile_masses(
    const u64* partials, u64* summary, u32 tiles, u32 tokens
) {
    head_merge_tiles<true>(partials, summary, tiles, tokens);
}

#if __CUDA_ARCH__ >= 800
// Routes pack a source row and Q30 weight. The inverse map has four
// assignment indices per word. Each expert then has three pairs of
// weight addresses and an assignment interval. The final words map
// CTAs to nonempty expert token tiles.
struct ExpertTile {
    const u64* records;
    u32 first;
    u32 tokens;
    u32 tile;

    __device__ __forceinline__ ExpertTile(const u64* records, u32 first, u32 tokens, u32 tile)
        : records(records), first(first), tokens(tokens), tile(tile) {}

    __device__ __forceinline__ ExpertTile(
        const u64* routes, u32 assignments, u32 tile_offset
    ) {
        const u64 entry = routes[tile_offset + blockIdx.y];
        records = routes + assignments + (assignments + 3) / 4 + 7 * u32(entry);
        first = u32(records[6]);
        tokens = u32(records[6] >> 32);
        tile = u32(entry >> 32);
    }

    __device__ __forceinline__ const u32* pointer(u32 index) const {
        return reinterpret_cast<const u32*>(records[index]);
    }
};

// The device tile list holds a full slot ordinal and a bucket-local token
// start. Counts and offsets are the original router buffers.
__device__ __forceinline__ ExpertTile resident_expert_tile(
    const u64* descriptors, const u32* buckets, u32 slots, u64 entry
) {
    const u32 slot = u32(entry);
    return ExpertTile{descriptors + 6ULL * slot, buckets[u64(slots) + slot],
        buckets[slot], u32(entry >> 32)};
}

struct StoreExpertDown {
    int* output;
    u64* counts;

    __device__ __forceinline__ void operator()(
        const i128 (&products)[4], u32 row, u32 token, u32 rows, u32 batch
    ) const {
        #pragma unroll
        for (u32 column = 0; column < 2; ++column) {
            const u32 t = token + column;
            const auto lo = finish_value(products[column]);
            const auto hi = finish_value(products[column + 2]);
            const bool a = t < batch && row < rows;
            const bool b = t < batch && row + 8 < rows;
            if (a) output[u64(t) * rows + row] = lo.value;
            if (b) output[u64(t) * rows + row + 8] = hi.value;
            const u32 clamps = projection_tile_reduce<false>(u32(a && lo.clamped) + u32(b && hi.clamped));
            if (t < batch && row % 16 == 0 && clamps) atomicAdd(counts + t, u64(clamps));
        }
    }
};

extern "C" __global__ void expert_project_down(
    const u64* routes, u32 assignments, u32 tile_offset,
    const u32* inputs, const u32* input_scales, u32 rows, u32 groups,
    u64* counts, int* output
) {
    alignas(16) __shared__ u32 tile_words[16][132];
    __shared__ u32 tile_scales[16 * 17];
    const ExpertTile tile(routes, assignments, tile_offset);
    const u64 base = u64(tile.first) * groups;
    project_shared_tile<4, true>(
        tile.pointer(4), tile.pointer(5), inputs + base * 4, input_scales + base,
        0, rows, groups, tile.tokens, blockIdx.x * 16, tile.tile,
        tile_words, tile_scales, nullptr,
        StoreExpertDown{output + u64(tile.first) * rows, counts + tile.first});
}

extern "C" __global__ void resident_expert_down(
    const u64* descriptors, const u32* buckets, u32 slots, const u64* tiles,
    const u32* inputs, const u32* input_scales, u32 rows, u32 groups,
    u64* counts, int* output
) {
    alignas(16) __shared__ u32 tile_words[16][132];
    __shared__ u32 tile_scales[16 * 33];
    const u64 row_tiles = (u64(rows) + 15) / 16;
    const u64 work = tiles[0] * row_tiles;
    for (u64 block = blockIdx.x; block < work; block += gridDim.x) {
        const ExpertTile tile = resident_expert_tile(
            descriptors, buckets, slots, tiles[1 + block / row_tiles]);
        const u32 row = u32(block % row_tiles) * 16;
        const u64 base = u64(tile.first) * groups;
        const auto store = StoreExpertDown{output + u64(tile.first) * rows, counts + tile.first};
        // The narrow partials have a proved limit. The wide path retains
        // one final rounding for any larger representable input width.
        if (groups <= 34084928u / 4) {
            project_shared_tile<4, true>(
                tile.pointer(4), tile.pointer(5), inputs + base * 4, input_scales + base,
                0, rows, groups, tile.tokens, row, tile.tile,
                tile_words, tile_scales, nullptr, store);
        } else {
            project_shared_tile<4, false>(
                tile.pointer(4), tile.pointer(5), inputs + base * 4, input_scales + base,
                0, rows, groups, tile.tokens, row, tile.tile,
                tile_words, tile_scales, nullptr, store);
        }
        // The next logical tile reuses both shared arrays.
        __syncthreads();
    }
}

#endif

// Resident post-dot inputs use [group][token][row] dots and group-major
// scales. All six entry points use the same tile and the same final rounding.
#if defined(NACRE_TEST_RESIDENT_WIDTHS)
__device__ __forceinline__ void width_trace(u64* trace, u64 cells, u64 index, u32 end, i128 sum) {
    const u64 base = (u64(end - 1) / WIDTH_STAGE_GROUPS * cells + index) * 2;
    trace[base] = u64(sum);
    // Legal prefix sums cannot have this bit pattern in the high limb. A
    // missing store leaves the zero sentinel even when the sum itself is zero.
    trace[base + 1] = u64(u128(sum) >> 64) ^ (1ULL << 63);
}

#endif

template<WidthMode Mode, bool Trace>
__device__ __forceinline__ void resident_width_finish(
    const int* dots, const u32* peaks, const u32* scales,
    int* values, unsigned char* clamped, u64* trace, u32 rows, u32 tokens, u32 groups
) {
    const u32 row = blockIdx.x * blockDim.x + threadIdx.x;
    const u32 token = blockIdx.y * blockDim.y + threadIdx.y;
    if (row >= rows || token >= tokens) return;

    const u64 cells = u64(rows) * tokens;
    const u64 index = u64(token) * rows + row;
    ProjectionSum<Mode> sum;
#if defined(NACRE_TEST_RESIDENT_WIDTHS)
    u64 recovery = u64(groups) + 1;
#endif
    for (u32 g = 0; g < groups; ++g) {
        sum.add(dots[g * cells + index], peaks[u64(g) * tokens + token],
                scales[u64(g) * rows + row], g);
#if defined(NACRE_TEST_RESIDENT_WIDTHS)
        if constexpr (Trace) {
            if (sum.widened && recovery == u64(groups) + 1) recovery = u64(g) + 1;
            if ((g + 1) % WIDTH_STAGE_GROUPS == 0 || g + 1 == groups)
                width_trace(trace, cells, index, g + 1, sum.value(false));
        }
#endif
    }
#if defined(NACRE_TEST_RESIDENT_WIDTHS)
    if constexpr (Trace) {
        const u64 stages = (groups - 1) / WIDTH_STAGE_GROUPS + 1;
        trace[2 * stages * cells + index] = recovery;
    }
#endif
    finish(sum.value(false), index, values, clamped);
}

#define NACRE_WIDTH_KERNEL(Name, Mode, Trace) \
extern "C" __global__ void Name( \
    const int* dots, const u32* peaks, const u32* scales, int* values, \
    unsigned char* clamped, u64* trace, u32 rows, u32 tokens, u32 groups \
) { \
    resident_width_finish<WidthMode::Mode, Trace>(dots, peaks, scales, values, clamped, trace, rows, tokens, groups); \
}
NACRE_WIDTH_KERNEL(resident_width_wide, Wide, false)
NACRE_WIDTH_KERNEL(resident_width_guarded, Guarded, false)
NACRE_WIDTH_KERNEL(resident_width_split, Split, false)
#if defined(NACRE_TEST_RESIDENT_WIDTHS)
NACRE_WIDTH_KERNEL(resident_width_wide_trace, Wide, true)
NACRE_WIDTH_KERNEL(resident_width_guarded_trace, Guarded, true)
NACRE_WIDTH_KERNEL(resident_width_split_trace, Split, true)
#endif
#undef NACRE_WIDTH_KERNEL
