// Independent accumulators sustain native signed-int8 MMA without
// loading packed matrices or timing any transfer.
extern "C" __global__ void measure_integer_mma(int* output, u32 iterations) {
    const u32 index = blockIdx.x * blockDim.x + threadIdx.x;
    const u32 a = 0x01010101u + (threadIdx.x & 3);
    const u32 b = 0x02020202u;
    int accumulators[8][4] = {};
    for (u32 iteration = 0; iteration < iterations; ++iteration) {
        #pragma unroll
        for (u32 chain = 0; chain < 8; ++chain)
            mma(accumulators[chain], a, a, a, a, b, b);
    }
    int sum = 0;
    #pragma unroll
    for (u32 chain = 0; chain < 8; ++chain) {
        #pragma unroll
        for (u32 i = 0; i < 4; ++i) sum += accumulators[chain][i];
    }
    output[index] = sum;
}
