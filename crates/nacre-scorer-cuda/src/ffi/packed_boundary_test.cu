// Appended only to the NVRTC source for the seeded boundary test.
extern "C" __global__ void test_packed16_boundary(
    i64 seed, int dot, u32 m, u32 s, u64* limbs, int* value,
    unsigned char* clamped, u32* boundary
) {
    if (threadIdx.x != 0) return;
    constexpr i128 high_max = (i128(1) << 63) - 1;
    constexpr i128 high_min = -high_max - 1;
    const i128 dm = i128(dot) * m;
    const i128 dm_high = dm >> 32;
    const i128 uncarried = i128(seed) + dm_high * s;
    u64 low = 0;
    i64 high = seed;
    i128 sum;
    if (uncarried < high_min || uncarried > high_max) {
        *boundary = 1;
        sum = scaled_dot_value(0, seed) + mma_term(dot, m, s);
    } else {
        // Feed two groups into the warm accumulator before carrying. Splitting
        // the scale preserves both the seeded sum and its boundary class.
        const u32 first_scale = s / 2;
        scaled_dot_add(low, high, dot, m, first_scale);
        scaled_dot_add(low, high, dot, m, s - first_scale);
        if (i128(high) + (low >> 32) > high_max) {
            *boundary = 2;
            sum = scaled_dot_value(0, seed) + mma_term(dot, m, s);
        } else {
            *boundary = 0;
            scaled_dot_carry(low, high);
            sum = scaled_dot_value(low, high);
        }
    }
    const u128 bits = u128(sum);
    limbs[0] = u64(bits);
    limbs[1] = u64(bits >> 64);
    limbs[2] = low;
    finish(sum, 0, value, clamped);
}
