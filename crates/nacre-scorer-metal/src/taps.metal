// Appended to projection.metal and nonlinear.metal for their exact arithmetic.
struct TapWeight {
    char codes[4];
    uint scale;
};

struct TapParams {
    ulong start[3];
    ulong width;
    ulong steps;
    ulong pitch;
    uint lanes;
    uint reset;
};

struct TapTrace {
    int peak;
    int codes[4];
    int dot;
    int rounded;
    uint clamped;
};

template<bool Trace>
inline void kda_taps(
    device const int *q, device const int *k, device const int *v,
    device const TapWeight *weights, device const int *accepted, device int *pending,
    device const ulong *coefficients, device int *values, device uint *clamps,
    constant TapParams &p, device TapTrace *trace, device uint *fault,
    uint2 group, uint lane) {
    ulong channel = (ulong(group.y) * p.pitch + group.x) * p.lanes + lane;
    if (channel >= 3 * p.width) return;
    uint branch = uint(channel / p.width);
    ulong column = channel % p.width;
    device const int *source = branch == 0 ? q : branch == 1 ? k : v;
    source += p.start[branch] + column;
    const TapWeight w = weights[channel];
    ulong history = 3 * channel;
    int a = 0, b = 0, c = 0;
    if (!p.reset) {
        a = accepted[history];
        b = accepted[history + 1];
        c = accepted[history + 2];
    }
    ulong base = ulong(branch) * p.width * p.steps + column;
    for (ulong step = 0; step < p.steps; ++step) {
        int d = source[step * p.width];
        int taps[4] = {a, b, c, d};
        int peak = max(max(abs(a), abs(b)), max(abs(c), abs(d)));
        int codes[4];
        int dot = 0;
        for (uint j = 0; j < 4; ++j) {
            codes[j] = peak == 0 ? 0 : int(norm_signed(127l * taps[j], ulong(peak)));
            dot += codes[j] * int(w.codes[j]);
        }
        int2 conv = round_and_saturate(group_product(dot, uint(peak), w.scale));
        long sig = norm_sig(long(conv.x) * 16384, coefficients);
        // The gate coefficient is in [0,P], so the result stays in range.
        int activated = int(norm_signed(long(conv.x) * sig, ulong(norm_p)));
        ulong out = base + step * p.width;
        values[out] = activated;
        clamps[out] = uint(conv.y);
        if (Trace) {
            trace[out] = {peak, {codes[0], codes[1], codes[2], codes[3]}, dot, conv.x, uint(conv.y)};
        }
        a = b;
        b = c;
        c = d;
    }
    pending[history] = a;
    pending[history + 1] = b;
    pending[history + 2] = c;
    // The test can reject the command after reading this terminal marker.
    if (Trace && fault != nullptr && channel == 3 * p.width - 1) *fault = 1;
}

kernel void advance_kda_taps(
    device const int *q [[buffer(0)]], device const int *k [[buffer(1)]], device const int *v [[buffer(2)]],
    device const TapWeight *weights [[buffer(3)]], device const int *accepted [[buffer(4)]],
    device int *pending [[buffer(5)]], device const ulong *coefficients [[buffer(6)]],
    device int *values [[buffer(7)]], device uint *clamps [[buffer(8)]], constant TapParams &p [[buffer(9)]],
    uint2 group [[threadgroup_position_in_grid]], uint lane [[thread_index_in_threadgroup]]) {
    kda_taps<false>(q, k, v, weights, accepted, pending, coefficients, values, clamps, p, nullptr, nullptr, group, lane);
}

kernel void trace_kda_taps(
    device const int *q [[buffer(0)]], device const int *k [[buffer(1)]], device const int *v [[buffer(2)]],
    device const TapWeight *weights [[buffer(3)]], device const int *accepted [[buffer(4)]],
    device int *pending [[buffer(5)]], device const ulong *coefficients [[buffer(6)]],
    device int *values [[buffer(7)]], device uint *clamps [[buffer(8)]], constant TapParams &p [[buffer(9)]],
    device TapTrace *trace [[buffer(10)]], device uint *fault [[buffer(11)]],
    uint2 group [[threadgroup_position_in_grid]], uint lane [[thread_index_in_threadgroup]]) {
    kda_taps<true>(q, k, v, weights, accepted, pending, coefficients, values, clamps, p, trace, fault, group, lane);
}
