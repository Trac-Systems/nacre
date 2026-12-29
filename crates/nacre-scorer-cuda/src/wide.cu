// Match the CUDA argument and intrinsic widths on LP64 and LLP64.
using u32 = unsigned int;
using i64 = long long;
using u64 = unsigned long long;
static_assert(sizeof(int) == 4 && sizeof(u32) == 4);
static_assert(sizeof(i64) == 8 && sizeof(u64) == 8);
static_assert(sizeof(void*) == 8 && sizeof(bool) == 1);

#if defined(__CUDACC_RTC_INT128__) && !defined(NACRE_FORCE_PORTABLE_WIDE)
using i128 = __int128;
using u128 = unsigned __int128;
#else

// Both forms hold two's complement bits. Only ordering and right shifts
// depend on signedness. Unsigned limbs make carries and truncation explicit.
template <bool Signed>
struct alignas(16) Wide128 {
    u64 low, high;

    // A trivial default constructor allows uninitialized CUDA shared arrays.
    __device__ Wide128() = default;
    __device__ constexpr Wide128(u64 low, u64 high) : low(low), high(high) {}
    __device__ constexpr Wide128(u64 value) : Wide128(value, 0) {}
    __device__ constexpr Wide128(i64 value) : Wide128(u64(value), value < 0 ? ~0ULL : 0) {}
    __device__ constexpr Wide128(u32 value) : Wide128(u64(value)) {}
    __device__ constexpr Wide128(int value) : Wide128(i64(value)) {}

    template <bool Other>
    __device__ explicit constexpr Wide128(Wide128<Other> bits) : Wide128(bits.low, bits.high) {}

    __device__ explicit constexpr operator u64() const { return low; }
    __device__ explicit constexpr operator i64() const {
        return low >> 63 ? -1 - i64(~low) : i64(low);
    }
    __device__ explicit constexpr operator u32() const { return u32(low); }
    __device__ explicit constexpr operator int() const {
        const u32 word = u32(low);
        return word >> 31 ? -1 - int(~word) : int(word);
    }
    __device__ explicit constexpr operator bool() const { return (low | high) != 0; }

    friend __device__ __forceinline__ constexpr Wide128 operator+(Wide128 a, Wide128 b) {
        const u64 low = a.low + b.low;
        return {low, a.high + b.high + (low < a.low)};
    }

    friend __device__ __forceinline__ constexpr Wide128 operator-(Wide128 a, Wide128 b) {
        return {a.low - b.low, a.high - b.high - (a.low < b.low)};
    }

    __device__ __forceinline__ constexpr Wide128 operator-() const { return Wide128(0) - *this; }

    // The upper limb includes the carry from the low product and both
    // cross products. A signed scalar supplies an all-ones sign limb.
    template <typename Scalar>
    friend __device__ __forceinline__ Wide128 operator*(Wide128 a, Scalar scalar) {
        static_assert(sizeof(Scalar) <= sizeof(u64));
        const Wide128 b(scalar);
        return {a.low * b.low, __umul64hi(a.low, b.low) + a.high * b.low + a.low * b.high};
    }

    // Shifts follow the built-in type's input range of 0 through 127.
    friend __device__ __forceinline__ constexpr Wide128 operator<<(Wide128 a, u32 shift) {
        if (shift == 0) return a;
        if (shift >= 64) return {0, a.low << (shift - 64)};
        return {a.low << shift, (a.high << shift) | (a.low >> (64 - shift))};
    }

    friend __device__ __forceinline__ constexpr Wide128 operator>>(Wide128 a, u32 shift) {
        if (shift == 0) return a;
        const u64 fill = Signed ? 0ULL - (a.high >> 63) : 0ULL;
        if (shift >= 64) {
            const u32 n = shift - 64;
            return {(a.high >> n) | (fill ^ (fill >> n)), fill};
        }
        return {(a.low >> shift) | (a.high << (64 - shift)),
                (a.high >> shift) | (fill ^ (fill >> shift))};
    }

    friend __device__ __forceinline__ constexpr Wide128 operator&(Wide128 a, Wide128 b) {
        return {a.low & b.low, a.high & b.high};
    }

    friend __device__ __forceinline__ constexpr Wide128 operator|(Wide128 a, Wide128 b) {
        return {a.low | b.low, a.high | b.high};
    }

    __device__ __forceinline__ constexpr Wide128 operator~() const { return {~low, ~high}; }

    friend __device__ __forceinline__ constexpr bool operator==(Wide128 a, Wide128 b) {
        return a.low == b.low && a.high == b.high;
    }

    friend __device__ __forceinline__ constexpr bool operator<(Wide128 a, Wide128 b) {
        constexpr u64 sign = Signed ? 1ULL << 63 : 0ULL;
        return a.high == b.high ? a.low < b.low : (a.high ^ sign) < (b.high ^ sign);
    }

    friend __device__ __forceinline__ constexpr bool operator!=(Wide128 a, Wide128 b) { return !(a == b); }
    friend __device__ __forceinline__ constexpr bool operator>(Wide128 a, Wide128 b) { return b < a; }
    friend __device__ __forceinline__ constexpr bool operator<=(Wide128 a, Wide128 b) { return !(b < a); }
    friend __device__ __forceinline__ constexpr bool operator>=(Wide128 a, Wide128 b) { return !(a < b); }

    __device__ __forceinline__ Wide128& operator+=(Wide128 b) { return *this = *this + b; }
    __device__ __forceinline__ Wide128& operator-=(Wide128 b) { return *this = *this - b; }
    __device__ __forceinline__ Wide128& operator|=(Wide128 b) { return *this = *this | b; }
    __device__ __forceinline__ Wide128& operator>>=(u32 shift) { return *this = *this >> shift; }
};

using i128 = Wide128<true>;
using u128 = Wide128<false>;
#endif
