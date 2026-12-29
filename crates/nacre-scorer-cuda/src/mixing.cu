// mHC coefficient layout per token: pre[4], post[4], matrix[4][4].
static constexpr i64 MIX_EPS = 1074;
static constexpr u32 MIX_TRACE = 40;

__device__ __forceinline__ void body_mix_snapshot(
    i64 value, i64* trace, u64 row, u32 step, u32 lane, bool enabled
) {
    if (enabled && lane < 16) trace[(row * MIX_TRACE + step) * 16 + lane] = value;
}

__device__ __forceinline__ u64 body_mix_sum(u64 v, u32 offset) {
    v += __shfl_xor_sync(0xffffffff, v, offset);
    return v + __shfl_xor_sync(0xffffffff, v, 2 * offset);
}

extern "C" __global__ void body_mix_coeff(
    const int* projected, const int* scale, const int* base, const u32* table,
    const u32* sigmoids, i64* coefficients, u64* counts, i64* trace, u32 rows, bool tracing
) {
    u64 row = u64(blockIdx.x) * (BODY_BLOCK / 32) + threadIdx.x / 32;
    if (row >= rows) return;
    u32 lane = threadIdx.x % 32;
    u64 start = row * 24;
    i64* mix = coefficients + start;
    // Lanes 0..15 carry the matrix entries. Lanes 16..23 form pre/post.
    // Upper lanes keep participating so every shuffle has a full warp.
    u32 j = lane < 16 ? lane + 8 : lane - 16;
    int logit = 0;
    unsigned char clamps = 0;
    if (lane < 24) {
        logit = body_sat(body_signed(i64(projected[start + j]) * scale[j < 8 ? j / 4 : 2], BODY_A)
            + base[j], clamps);
    }
    body_add_clamps(clamps, counts + row);
    if (lane >= 16 && lane < 24) {
        i64 sig = body_sig_a(logit, sigmoids);
        mix[j] = j < 4 ? sig + MIX_EPS : 2 * sig;
    }
    int peer = __shfl_xor_sync(0xffffffff, logit, 1);
    int peak = peer > logit ? peer : logit;
    peer = __shfl_xor_sync(0xffffffff, peak, 2);
    if (peer > peak) peak = peer;
    u64 mass = body_mass(peak - logit, table);
    u64 sum = body_mix_sum(mass, 1);
    u64 value = body_round(mass * BODY_P, sum) + MIX_EPS;
    body_mix_snapshot(value, trace, row, 0, lane, tracing);
    for (u32 step = 0; step < 20; ++step) {
        if (step != 0) {
            sum = body_mix_sum(value, 1);
            value = body_round(value * BODY_P, sum + MIX_EPS);
            body_mix_snapshot(value, trace, row, 2 * step, lane, tracing);
        }
        sum = body_mix_sum(value, 4);
        value = body_round(value * BODY_P, sum + MIX_EPS);
        body_mix_snapshot(value, trace, row, 2 * step + 1, lane, tracing);
    }
    if (lane < 16) mix[8 + lane] = value;
}

// Pre-mixture, residual update, or head mean, indexed by token and channel.
extern "C" __global__ void body_mix_apply(
    const int* old, const int* module, const i64* coeff, int* out,
    u64* counts, u64 width, u64 module_width, u32 mode
) {
    u64 j = u64(blockIdx.x) * blockDim.x + threadIdx.x;
    u64 row = blockIdx.y;
    u64 row_width = mode == 1 ? 4 * width : width;
    unsigned char clamps = 0;
    if (j < row_width) {
        u64 channel = j % width;
        const int* x = old + row * 4 * width + channel;
        const i64* mix = mode == 2 ? coeff : coeff + row * 24;
        i64 value = 0;
        if (mode == 0) {
            for (int i = 0; i < 4; ++i) value += mix[i] * x[i * width];
        } else if (mode == 1) {
            u32 dest = j / width;
            for (int i = 0; i < 4; ++i) value += mix[8 + 4 * i + dest] * x[i * width];
            if (channel < module_width) value += mix[4 + dest] * module[row * module_width + channel];
        } else {
            for (int i = 0; i < 4; ++i) value += x[i * width];
        }
        out[row * row_width + j] = body_sat(body_signed(value, mode == 2 ? 4 : BODY_P), clamps);
    }
    body_add_clamps(clamps, counts + row);
}
