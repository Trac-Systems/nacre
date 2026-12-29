// Appended to projection.metal for the common Wide representation and helpers.
struct KdaColumn {
    uint width;
    int value;
    uint beta;
    uint fail_last_cell;
};

inline Wide kda_signed(long value) {
    return {as_type<ulong>(value), value < 0 ? ~0ul : 0ul};
}

// Multiply a signed wide difference or i64 by a signed Q30 operand.
// |factor| <= P. Each 32-bit partial product fits in 62 bits. The wide
// difference in delta has at most 64 magnitude bits for validated inputs.
inline Wide kda_product(Wide value, long factor) {
    bool negative = (value.hi >> 63) != 0;
    Wide magnitude = negative ? negate_wide(value) : value;
    ulong scale = factor < 0 ? 0ul - as_type<ulong>(factor) : ulong(factor);
    ulong low = (magnitude.lo & 0xfffffffful) * scale;
    ulong high = (magnitude.lo >> 32) * scale;
    Wide product = add_wide({low, magnitude.hi * scale}, {high << 32, high >> 32});
    return negative != (factor < 0) ? negate_wide(product) : product;
}

// Round the magnitude and restore its sign, including when the result
// is zero or its magnitude occupies the full unsigned low limb.
template<uint Shift>
inline Wide kda_round(Wide value) {
    bool negative = (value.hi >> 63) != 0;
    Wide magnitude = negative ? negate_wide(value) : value;
    Wide quotient = {(magnitude.lo >> Shift) | (magnitude.hi << (64 - Shift)),
                     magnitude.hi >> Shift};
    constexpr ulong midpoint = 1ul << (Shift - 1);
    ulong remainder = magnitude.lo & ((midpoint << 1) - 1ul);
    if (remainder > midpoint || (remainder == midpoint && (quotient.lo & 1ul) != 0)) {
        quotient = add_wide(quotient, {1, 0});
    }
    return negative ? negate_wide(quotient) : quotient;
}

inline bool kda_narrow(Wide value, thread long &narrow) {
    ulong sign = (value.lo >> 63) != 0 ? ~0ul : 0ul;
    if (value.hi != sign) return false;
    narrow = as_type<long>(value.lo);
    return true;
}

// The second component is a clamp flag on success or a negative status
// on failure. Only the activation read can clamp.
inline int2 kda_read(Wide sum) {
    Wide rounded = kda_round<44>(sum); // P * 16384
    constexpr int limit = 16777216;
    long value;
    if (!kda_narrow(rounded, value)) return int2((rounded.hi >> 63) ? -limit : limit, 1);
    if (value > limit) return int2(limit, 1);
    if (value < -limit) return int2(-limit, 1);
    return int2(int(value), 0);
}

// One thread owns one column. The scratch column is disjoint from old S
// and is published by the caller only if the result status succeeds.
// With fewer than 2^32 rows, |factor| <= 2^30 and an i64 state, the absolute
// sums are at most 2^125. No partial sum can overflow the signed limbs.
template<bool Trace, typename Old, typename Coeff, typename Next>
inline int2 kda_column(
    Old old_state, Coeff decay, Coeff key, Coeff query, Next next_state,
    KdaColumn p, device long4 *trace, uint old_stride = 1, uint next_stride = 1) {
    Wide memory_sum = {0, 0};
    for (uint row = 0; row < p.width; ++row) {
        long d;
        if (!kda_narrow(kda_round<30>(kda_product(kda_signed(old_state[ulong(row) * old_stride]), decay[row])), d)) {
            return int2(0, -1);
        }
        next_state[ulong(row) * next_stride] = d;
        memory_sum = add_wide(memory_sum, kda_product(kda_signed(d), key[row]));
    }
    long memory;
    if (!kda_narrow(kda_round<30>(memory_sum), memory)) return int2(0, -2);
    Wide residual = add_wide(kda_signed(long(p.value) * 16384l), negate_wide(kda_signed(memory)));
    long delta;
    if (!kda_narrow(kda_round<30>(kda_product(residual, long(p.beta))), delta)) {
        return int2(0, -3);
    }
    if (Trace) trace[p.width] = long4(memory, delta, 0, 0);

    Wide read_sum = {0, 0};
    for (uint row = 0; row < p.width; ++row) {
        long d = next_state[ulong(row) * next_stride];
        Wide update = kda_round<30>(kda_product(kda_signed(delta), key[row]));
        long cell;
        if (!kda_narrow(add_wide(kda_signed(d), update), cell)) return int2(0, -4);
        if (p.fail_last_cell != 0 && row == p.width - 1) return int2(0, -5);
        if (Trace) {
            // A rounded update may be +2^63 even if the addition fits.
            trace[row] = long4(d, as_type<long>(update.lo), as_type<long>(update.hi), 0);
        }
        next_state[ulong(row) * next_stride] = cell;
        read_sum = add_wide(read_sum, kda_product(kda_signed(cell), query[row]));
    }
    return kda_read(read_sum);
}

kernel void advance_kda_column(
    device const long *old_state [[buffer(0)]], device const long *decay [[buffer(1)]],
    device const long *key [[buffer(2)]], device const long *query [[buffer(3)]],
    device long *next_state [[buffer(4)]], device int2 *result [[buffer(5)]],
    constant KdaColumn &p [[buffer(6)]]) {
    result[0] = kda_column<false>(old_state, decay, key, query, next_state, p, nullptr);
}

#if defined(NACRE_TEST_KDA_COLUMN)
kernel void trace_kda_column(
    device const long *old_state [[buffer(0)]], device const long *decay [[buffer(1)]],
    device const long *key [[buffer(2)]], device const long *query [[buffer(3)]],
    device long *next_state [[buffer(4)]], device int2 *result [[buffer(5)]],
    constant KdaColumn &p [[buffer(6)]], device long4 *trace [[buffer(7)]]) {
    result[0] = kda_column<true>(old_state, decay, key, query, next_state, p, trace);
}
#endif

struct KdaGateSummary {
    ulong clamps;
    long mean;
    ulong squares[2];
    ulong root;
    long rate;
    long beta;
};

struct KdaSequence {
    uint width;
    uint steps;
    uint heads;
    uint lanes;
    uint local_state;
    uint fail_last_cell;
    ulong value_start;
};

// Each lane owns its column for the entire slab. There is no sharing
// between lanes, including between heads, and no parallelism in time.
template<bool Trace, bool Resident>
inline void kda_sequence(
    device const long *accepted, device long *pending, device const int *inputs,
    device int2 *reads, device int *status, device long *trace,
    constant KdaSequence &p, threadgroup long *local, uint2 tid, uint lane,
    device const int *keys = nullptr, device const int *queries = nullptr,
    device const int *values = nullptr, device const KdaGateSummary *gates = nullptr) {
    const uint col = tid.x;
    const uint head = tid.y;
    if (col >= p.width) return;
    const ulong head_cells = ulong(p.width) * p.width;
    device const long *old = accepted + head * head_cells + col;
    device long *next = pending + head * head_cells + col;
    const ulong slot = ulong(head) * p.width + col;
    for (uint step = 0; step < p.steps; ++step) {
        const ulong index = ulong(step) * p.heads + head;
        ulong offset = index * p.width;
        device const int *row = inputs + (Resident ? offset : index * (4ul * p.width + 1));
        device const int *key = Resident ? keys + offset : row + p.width;
        device const int *query = Resident ? queries + offset : key + p.width;
        device const int *value = Resident ? values + p.value_start + offset : query + p.width;
        uint beta = Resident ? uint(gates[index].beta) : uint(value[p.width]);
        bool fail = p.fail_last_cell && step == p.steps - 1
            && head == p.heads - 1 && col == p.width - 1;
        KdaColumn params = {p.width, value[col], beta, uint(fail)};
        int2 read;
        if (p.local_state) {
            threadgroup long *state = local + lane;
            if (step == 0) {
                read = kda_column<false>(old, row, key, query, state, params, nullptr, p.width, p.lanes);
            } else {
                read = kda_column<false>(state, row, key, query, state, params, nullptr, p.lanes, p.lanes);
            }
            if (read.y >= 0 && (Trace || step == p.steps - 1)) {
                for (uint r = 0; r < p.width; ++r) {
                    long cell = state[ulong(r) * p.lanes];
                    if (Trace) trace[index * head_cells + ulong(r) * p.width + col] = cell;
                    if (step == p.steps - 1) next[ulong(r) * p.width] = cell;
                }
            }
        } else {
            // The column does not fit in the measured threadgroup storage.
            // Spill into the provisional state, which this lane alone owns.
            read = kda_column<false>(step == 0 ? old : next, row, key, query, next, params,
                                     nullptr, p.width, p.width);
            if (Trace && read.y >= 0) {
                for (uint r = 0; r < p.width; ++r) {
                    trace[index * head_cells + ulong(r) * p.width + col] = next[ulong(r) * p.width];
                }
            }
        }
        if (read.y < 0) {
            status[slot] = read.y;
            if (Resident) {
                for (uint remaining = step; remaining < p.steps; ++remaining) {
                    ulong cell = (ulong(remaining) * p.heads + head) * p.width + col;
                    reads[cell] = int2(0, 0);
                }
            }
            return;
        }
        reads[index * p.width + col] = read;
    }
    status[slot] = 0;
}

kernel void advance_kda_sequence(
    device const long *accepted [[buffer(0)]], device long *pending [[buffer(1)]],
    device const int *inputs [[buffer(2)]], device int2 *reads [[buffer(3)]],
    device int *status [[buffer(4)]], constant KdaSequence &p [[buffer(5)]],
    threadgroup long *local [[threadgroup(0)]], uint2 tid [[thread_position_in_grid]],
    uint lane [[thread_index_in_threadgroup]]) {
    kda_sequence<false, false>(accepted, pending, inputs, reads, status, nullptr, p, local, tid, lane);
}

kernel void advance_resident_kda_sequence(
    device const long *accepted [[buffer(0)]], device long *pending [[buffer(1)]],
    device const int *decay [[buffer(2)]], device int2 *reads [[buffer(3)]],
    device int *status [[buffer(4)]], constant KdaSequence &p [[buffer(5)]],
    device const int *keys [[buffer(6)]], device const int *queries [[buffer(7)]],
    device const int *values [[buffer(8)]], device const KdaGateSummary *gates [[buffer(9)]],
    threadgroup long *local [[threadgroup(0)]], uint2 tid [[thread_position_in_grid]],
    uint lane [[thread_index_in_threadgroup]]) {
    kda_sequence<false, true>(
        accepted, pending, decay, reads, status, nullptr, p, local, tid, lane,
        keys, queries, values, gates);
}

#if defined(NACRE_TEST_KDA_COLUMN)
kernel void trace_kda_sequence(
    device const long *accepted [[buffer(0)]], device long *pending [[buffer(1)]],
    device const int *inputs [[buffer(2)]], device int2 *reads [[buffer(3)]],
    device int *status [[buffer(4)]], constant KdaSequence &p [[buffer(5)]],
    device long *trace [[buffer(6)]], threadgroup long *local [[threadgroup(0)]],
    uint2 tid [[thread_position_in_grid]], uint lane [[thread_index_in_threadgroup]]) {
    kda_sequence<true, false>(accepted, pending, inputs, reads, status, trace, p, local, tid, lane);
}
#endif
