#include <cstdio>
#include <cstdlib>
#include <initializer_list>
#include <type_traits>

// The scalar helper tests execute ordinary C++ from both NVRTC branches.
// Only the KDA test executes a warp intrinsic, with the peer lane data
// supplied by the host at each shuffle step.
using Word = unsigned long long;
using SignedWord = long long;
using Bits = unsigned __int128;
using Integer = __int128;

static constexpr Word MASK32 = 0xffffffffULL;
static constexpr unsigned WARP = 32;
static Word shuffled[5][WARP][2];
static unsigned shuffle_call = 0;
static unsigned lane = 0;

static unsigned case_number = 0;

#define CHECK(pred) do { \
    if (!(pred)) { \
        std::fprintf(stderr, "line %d, case %u: %s\n", __LINE__, case_number, #pred); \
        std::exit(1); \
    } \
} while (false)

#define __CUDA_ARCH__ 800
#define __device__
#define __forceinline__ inline
#define __global__ inline
#define __shared__
#define asm(...) static_assert(true)

struct BlockCoordinate { unsigned x, y, z; };
static BlockCoordinate threadIdx{}, blockIdx{}, blockDim{}, gridDim{};
static void __syncthreads() { std::abort(); }
static bool __any_sync(unsigned, bool) { std::abort(); }
template <typename T> static T __shfl_xor_sync(unsigned, T, int, int = 32) { std::abort(); }
template <typename T> static T __shfl_sync(unsigned, T, int) { std::abort(); }
template <typename T> static void atomicAdd(T*, T) { std::abort(); }
template <typename T> static void atomicOr(T*, T) { std::abort(); }
static int __clzll(Word value) { return __builtin_clzll(value); }

template <typename T>
static T __shfl_down_sync(unsigned mask, T, int offset) {
    CHECK(shuffle_call < 10 && mask == MASK32);
    CHECK(offset == (16 >> (shuffle_call / 2)));
    unsigned peer = lane + offset;
    if (peer >= WARP) peer = lane;
    const auto value = shuffled[shuffle_call / 2][peer][shuffle_call % 2];
    ++shuffle_call;
    return T(value);
}

// Host definition of CUDA's high-half unsigned multiply. Each partial
// product and the intermediate carry fits a 64-bit word.
static Word __umul64hi(Word x, Word y) {
    const Word ll = (x & MASK32) * (y & MASK32);
    const Word mid = (x >> 32) * (y & MASK32) + (ll >> 32);
    const Word carry = (x & MASK32) * (y >> 32) + (mid & MASK32);
    return (x >> 32) * (y >> 32) + (mid >> 32) + (carry >> 32);
}

#define __CUDACC_RTC_INT128__
namespace native {
/* CUDA_SOURCE */
}
#define NACRE_FORCE_PORTABLE_WIDE 1
namespace portable {
/* CUDA_SOURCE */
}
#undef asm

static_assert(std::is_same_v<native::i128, Integer>);
static_assert(std::is_same_v<native::u128, Bits>);
static_assert(std::is_trivially_default_constructible_v<portable::u128>);
static_assert(std::is_trivially_copyable_v<portable::u128>);
static_assert(sizeof(portable::i128) == sizeof(Integer));

static Bits bits(portable::u128 x) { return (Bits(x.high) << 64) | x.low; }
static Bits bits(portable::i128 x) { return bits(portable::u128(x)); }
static portable::u128 word(Bits x) { return {Word(x), Word(x >> 64)}; }

// SplitMix64 for repeatable test data.
static constexpr Word SEED = 0x7d653e493c7a829bULL;
static Word random_state = SEED;
static Word next_word() {
    Word z = (random_state += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

static Bits next_bits() {
    const Word high = next_word();
    return (Bits(high) << 64) | next_word();
}

template <typename Wide, typename Ref>
static void check_comparisons(Wide a, Wide b, Ref x, Ref y) {
    CHECK((a == b) == (x == y));
    CHECK((a != b) == (x != y));
    CHECK((a < b) == (x < y));
    CHECK((a <= b) == (x <= y));
    CHECK((a > b) == (x > y));
    CHECK((a >= b) == (x >= y));
}

static void check_shift(portable::u128 a, Bits x, unsigned shift) {
    const portable::i128 sa(a);
    CHECK(bits(a << shift) == (x << shift));
    CHECK(bits(sa << shift) == (x << shift));
    CHECK(bits(a >> shift) == (x >> shift));
    CHECK(bits(sa >> shift) == Bits(Integer(x) >> shift));
    auto compound = a;
    compound >>= shift;
    CHECK(bits(compound) == (x >> shift));
}

static void check_operations(Bits x, Bits y, unsigned shift) {
    using portable::i128;
    using portable::u128;
    const u128 a = word(x), b = word(y);
    const i128 sa(a), sb(b);
    CHECK(bits(a) == x && bits(sa) == x && bits(u128(sa)) == x);
    CHECK(bits(a + b) == x + y && bits(sa + sb) == x + y);
    CHECK(bits(a - b) == x - y && bits(sa - sb) == x - y);
    CHECK(bits(-a) == Bits(0) - x && bits(-sa) == Bits(0) - x);
    CHECK(bits(~a) == ~x && bits(~sa) == ~x);
    CHECK(bits(a & b) == (x & y) && bits(sa & sb) == (x & y));
    CHECK(bits(a | b) == (x | y) && bits(sa | sb) == (x | y));
    check_comparisons(a, b, x, y);
    check_comparisons(sa, sb, Integer(x), Integer(y));
    CHECK(bool(a) == bool(x) && bool(sa) == bool(x));

    auto compound = a;
    compound += b;
    CHECK(bits(compound) == x + y);
    compound -= b;
    CHECK(bits(compound) == x);
    compound |= b;
    CHECK(bits(compound) == (x | y));
    check_shift(a, x, shift);

    const Word ux = Word(x), uy = Word(y);
    const SignedWord sx = SignedWord(x), sy = SignedWord(y);
    const unsigned un = unsigned(x), um = unsigned(y);
    const int sn = int(x), sm = int(y);
    CHECK(Word(a) == ux && Word(sa) == ux);
    CHECK(SignedWord(a) == sx && SignedWord(sa) == sx);
    CHECK(unsigned(a) == un && unsigned(sa) == un);
    CHECK(int(a) == sn && int(sa) == sn);
    CHECK(bits(u128(ux)) == Bits(ux) && bits(i128(ux)) == Bits(ux));
    CHECK(bits(u128(sx)) == Bits(sx) && bits(i128(sx)) == Bits(sx));
    CHECK(bits(u128(un)) == Bits(un) && bits(i128(un)) == Bits(un));
    CHECK(bits(u128(sn)) == Bits(sn) && bits(i128(sn)) == Bits(sn));
    CHECK(bits(u128(bool(x))) == Bits(bool(x)));

    // Full 64x64 products and truncated 128x64 products.
    CHECK(bits(u128(ux) * uy) == Bits(ux) * uy);
    CHECK(bits(i128(sx) * sy) == Bits(Integer(sx) * sy));
    CHECK(bits(i128(sx) * uy) == Bits(Integer(sx) * Integer(uy)));
    CHECK(bits(a * uy) == x * uy && bits(sa * sy) == x * Bits(sy));
    CHECK(bits(sa * uy) == x * uy && bits(a * sy) == x * Bits(sy));
    CHECK(bits(a * um) == x * um && bits(sa * sm) == x * Bits(sm));
}

static void check_finish(Integer value) {
    const auto a = native::finish_value(value);
    const auto b = portable::finish_value(portable::i128(word(value)));
    CHECK(a.value == b.value && a.clamped == b.clamped);
}

static void check_helpers(Bits x, Bits y, unsigned shift) {
    const auto a = word(x);
    const auto sa = portable::i128(a);
    const auto sx = Integer(x);
    const int dot = int(x);
    const unsigned m = unsigned(y), s = unsigned(y >> 64);
    CHECK(bits(portable::term(dot, m, s)) == Bits(native::term(dot, m, s)));
    CHECK(bits(portable::kda_round<30>(sa)) == Bits(native::kda_round<30>(sx)));
    CHECK(bits(portable::kda_round<44>(sa)) == Bits(native::kda_round<44>(sx)));
    CHECK(portable::kda_fits_i64(sa) == native::kda_fits_i64(sx));
    CHECK(portable::body_shift(a, shift) == native::body_shift(x, shift));
    const Word divisor = Word(y) == 0 ? 1 : Word(y);
    CHECK(bits(portable::body_mean_square(a, divisor)) == native::body_mean_square(x, divisor));
    CHECK(bits(portable::body_ceilroot(a)) == native::body_ceilroot(x));
    // finish_value only receives sums of magnitude below 2^98.
    const Integer magnitude = x & ((Bits(1) << 98) - 1);
    check_finish(y >> 127 ? -magnitude : magnitude);

    // Check an uncarried stage, then the exact reconstruction after carry.
    const Word low = Word(x);
    const SignedWord high = SignedWord(y);
    CHECK(bits(portable::scaled_dot_value(low, high)) == Bits(native::scaled_dot_value(low, high)));
    if (Integer(high) + (low >> 32) <= Integer(0x7fffffffffffffffLL)) {
        auto an = low, bn = low;
        auto ah = high, bh = high;
        native::scaled_dot_carry(an, ah);
        portable::scaled_dot_carry(bn, bh);
        CHECK(an == bn && ah == bh);
        CHECK(bits(portable::scaled_dot_value(bn, bh)) == Bits(native::scaled_dot_value(an, ah)));
        CHECK(bits(portable::scaled_dot_value(bn, bh)) == (Bits(high) << 32) + low);
    }
}

static void check_kda_sum(const Integer (&values)[WARP]) {
    Integer partial[WARP];
    for (unsigned i = 0; i < WARP; ++i) partial[i] = values[i];
    for (unsigned step = 0, offset = 16; offset; ++step, offset /= 2) {
        for (unsigned i = 0; i < WARP; ++i) {
            shuffled[step][i][0] = Word(partial[i]);
            shuffled[step][i][1] = Word(Bits(partial[i]) >> 64);
        }
        for (unsigned i = 0; i < WARP; ++i) {
            const unsigned peer = i + offset;
            partial[i] += peer < WARP ? partial[peer] : partial[i];
        }
    }
    for (lane = 0; lane < WARP; ++lane) {
        shuffle_call = 0;
        const auto expected = native::kda_sum(values[lane]);
        CHECK(shuffle_call == 10 && expected == partial[lane]);
        shuffle_call = 0;
        const auto actual = portable::kda_sum(portable::i128(word(values[lane])));
        CHECK(shuffle_call == 10 && bits(actual) == Bits(expected));
    }
}

int main() {
    constexpr Bits sign = Bits(1) << 127;
    constexpr Bits centers[] = {
        0, 1, Bits(-1), Bits(1) << 31, Bits(1) << 32, Bits(1) << 63,
        Bits(1) << 64, Bits(1) << 98, Bits(1) << 126, sign, sign - 1, ~Bits(0)
    };
    Bits boundary[72];
    unsigned count = 0;
    for (const Bits center : centers) {
        for (int delta = -1; delta <= 1; ++delta) {
            boundary[count++] = center + delta;
            boundary[count++] = Bits(0) - center + delta;
        }
    }
    for (unsigned i = 0; i < count; ++i) {
        for (unsigned j = 0; j < count; ++j) {
            ++case_number;
            check_operations(boundary[i], boundary[j], (i + j) % 128);
            check_helpers(boundary[i], boundary[j], 1 + (i + j) % 127);
        }
        for (unsigned shift = 0; shift < 128; ++shift)
            check_shift(word(boundary[i]), boundary[i], shift);
    }
    constexpr unsigned RANDOM_PAIRS = 10'000'000;
    constexpr unsigned RANDOM_HELPER_PAIRS = 20'000;
    for (unsigned i = 0; i < RANDOM_PAIRS; ++i) {
        ++case_number;
        const Bits x = next_bits(), y = next_bits();
        check_operations(x, y, i % 128);
        if (i < RANDOM_HELPER_PAIRS) check_helpers(x, y, 1 + i % 127);
    }
    // Both quotient parities, zero, and the saturation cutoff.
    for (Integer q : {0ULL, 1ULL, 2ULL, native::LIMIT - 1, native::LIMIT}) {
        for (int delta = -1; delta <= 1; ++delta) {
            const Integer value = q * native::DIVISOR + native::DIVISOR / 2 + delta;
            check_finish(value);
            check_finish(-value);
        }
    }
    for (unsigned i = 0; i < 2048; ++i) {
        Integer values[WARP];
        for (unsigned j = 0; j < WARP; ++j) {
            // Reserve enough bits for signed sums at every shuffle stage.
            const Integer value = (i < count ? boundary[(i + j) % count] : next_bits())
                                & ((Bits(1) << 120) - 1);
            values[j] = j % 3 ? value : -value;
        }
        check_kda_sum(values);
    }
    std::printf("wide operations: %u boundary pairs, %u seeded random pairs (0x%llx)\n",
                count * count, RANDOM_PAIRS, SEED);
    std::printf("helpers: %u boundary pairs, %u random pairs, 30 finish ties/cutoff cases, "
                "2048 KDA warp reductions\n", count * count, RANDOM_HELPER_PAIRS);
}
