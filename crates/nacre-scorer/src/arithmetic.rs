//! Scales, signed u128 magnitudes and integer rounding.
use crate::{Error, Result};

pub const A: i32 = 1 << 16;
pub const M: i32 = 1 << 24;
pub const P: i64 = 1 << 30;
pub const L: i64 = 1 << 40;
pub const F: u64 = 1 << 32;
pub const ACTIVATION_MAX: i32 = 256 * A;

/// Canonical signed integer with the entire u128 magnitude range.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SignedMagnitude {
    negative: bool,
    magnitude: u128,
}

impl SignedMagnitude {
    pub const fn new(negative: bool, magnitude: u128) -> Self {
        Self {
            negative: negative && magnitude != 0,
            magnitude,
        }
    }

    pub const fn negative(self) -> bool {
        self.negative
    }
    pub const fn magnitude(self) -> u128 {
        self.magnitude
    }

    pub const fn negated(self) -> Self {
        Self::new(!self.negative, self.magnitude)
    }

    pub fn checked_add(self, other: Self) -> Result<Self> {
        if self.negative == other.negative {
            Ok(Self::new(
                self.negative,
                self.magnitude
                    .checked_add(other.magnitude)
                    .ok_or(Error::Overflow("signed addition"))?,
            ))
        } else if self.magnitude >= other.magnitude {
            Ok(Self::new(self.negative, self.magnitude - other.magnitude))
        } else {
            Ok(Self::new(other.negative, other.magnitude - self.magnitude))
        }
    }

    pub fn checked_sub(self, other: Self) -> Result<Self> {
        self.checked_add(other.negated())
    }

    pub fn checked_mul(self, other: Self) -> Result<Self> {
        Ok(Self::new(
            self.negative != other.negative,
            self.magnitude
                .checked_mul(other.magnitude)
                .ok_or(Error::Overflow("signed multiplication"))?,
        ))
    }

    pub fn rn(self, divisor: u128) -> Result<Self> {
        let q = self
            .magnitude
            .checked_div(divisor)
            .ok_or(Error::Domain("zero divisor"))?;
        let r = self.magnitude % divisor;
        let increment = r > divisor - r || (r == divisor - r && q & 1 != 0);
        Ok(Self::new(
            self.negative,
            q.checked_add(u128::from(increment))
                .ok_or(Error::Overflow("rounded quotient"))?,
        ))
    }

    pub fn tz(self, divisor: u128) -> Result<Self> {
        Ok(Self::new(
            self.negative,
            self.magnitude
                .checked_div(divisor)
                .ok_or(Error::Domain("zero divisor"))?,
        ))
    }

    pub fn to_i128(self) -> Result<i128> {
        if self.negative && self.magnitude == 1u128 << 127 {
            return Ok(i128::MIN);
        }
        let value = i128::try_from(self.magnitude).map_err(|_| Error::Overflow("i128"))?;
        Ok(if self.negative { -value } else { value })
    }

    pub fn sat(self) -> i32 {
        let magnitude = self.magnitude.min(ACTIVATION_MAX as u128) as i32;
        if self.negative { -magnitude } else { magnitude }
    }
}

impl From<i128> for SignedMagnitude {
    fn from(value: i128) -> Self {
        Self::new(value < 0, value.unsigned_abs())
    }
}

/// Round nearest, ties to even. The divisor must be positive.
pub fn rn(n: i128, d: u128) -> Result<i128> {
    SignedMagnitude::from(n).rn(d)?.to_i128()
}

/// Round an unsigned quotient to nearest, ties to even. The divisor is positive.
#[inline]
pub(crate) fn round_unsigned(n: u64, d: u64) -> u64 {
    let q = n / d;
    let r = n % d;
    q + u64::from(r > d - r || (r == d - r && q & 1 != 0))
}

/// Truncate toward zero. The divisor must be positive.
pub fn tz(n: i128, d: u128) -> Result<i128> {
    SignedMagnitude::from(n).tz(d)?.to_i128()
}

/// Least integer root. The floor root's square always fits u128.
pub fn ceilroot(n: u128) -> u128 {
    let root = n.isqrt();
    root + u128::from(root * root != n)
}

pub fn sat(x: i128) -> i32 {
    x.clamp(-i128::from(ACTIVATION_MAX), i128::from(ACTIVATION_MAX)) as i32
}

pub fn mul(x: i32, y: i32) -> Result<i32> {
    SaturationCounter::default().mul(x, y)
}

pub fn gate(x: i32, w: i64) -> Result<i32> {
    SaturationCounter::default().gate(x, w)
}

pub(crate) fn activation(x: i32) -> Result<()> {
    if !(-ACTIVATION_MAX..=ACTIVATION_MAX).contains(&x) {
        return Err(Error::Domain("activation range"));
    }
    Ok(())
}

pub(crate) fn activations(x: &[i32], max: usize) -> Result<()> {
    if x.is_empty() || x.len() > max {
        return Err(Error::Shape("activation length"));
    }
    // The full maximum reduction can vectorize across activation rows.
    if x.iter()
        .map(|value| value.unsigned_abs())
        .max()
        .unwrap_or(0)
        > ACTIVATION_MAX as u32
    {
        return Err(Error::Domain("activation range"));
    }
    Ok(())
}

pub(crate) fn i64_checked(x: i128) -> Result<i64> {
    i64::try_from(x).map_err(|_| Error::Overflow("i64"))
}

/// Counts prescribed activation clamps within one module.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SaturationCounter(u128);

impl SaturationCounter {
    pub const fn count(self) -> u128 {
        self.0
    }

    pub fn add(&mut self, count: u128) -> Result<()> {
        self.0 = self
            .0
            .checked_add(count)
            .ok_or(Error::Overflow("saturation count"))?;
        Ok(())
    }

    pub fn sat(&mut self, x: i128) -> Result<i32> {
        let value = sat(x);
        if i128::from(value) != x {
            self.add(1)?;
        }
        Ok(value)
    }

    pub fn mul(&mut self, x: i32, y: i32) -> Result<i32> {
        activation(x)?;
        activation(y)?;
        self.sat(rn(i128::from(x) * i128::from(y), A as u128)?)
    }

    pub fn gate(&mut self, x: i32, w: i64) -> Result<i32> {
        activation(x)?;
        self.sat(rn(i128::from(x) * i128::from(w), P as u128)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use num_bigint::{BigInt, BigUint, Sign};
    use proptest::prelude::*;

    fn big(value: SignedMagnitude) -> BigInt {
        BigInt::from_biguint(
            if value.negative() {
                Sign::Minus
            } else {
                Sign::Plus
            },
            BigUint::from(value.magnitude()),
        )
    }

    fn compare(result: Result<SignedMagnitude>, oracle: BigInt) {
        if oracle.magnitude().bits() > 128 {
            assert!(matches!(result, Err(Error::Overflow(_))));
        } else {
            assert_eq!(big(result.unwrap()), oracle);
        }
    }

    proptest! {
        #[test]
        fn full_magnitude_operations_match_big_integers(
            a in any::<u128>(), b in any::<u128>(), sa in any::<bool>(), sb in any::<bool>(),
        ) {
            let x = SignedMagnitude::new(sa, a);
            let y = SignedMagnitude::new(sb, b);
            compare(x.checked_add(y), big(x) + big(y));
            compare(x.checked_sub(y), big(x) - big(y));
            compare(x.checked_mul(y), big(x) * big(y));
        }

        #[test]
        fn rounding_matches_unbounded_integer_oracle(n in any::<u128>(), d in 1..=u128::MAX, negative in any::<bool>()) {
            let x = SignedMagnitude::new(negative, n);
            let dividend = BigUint::from(n);
            let divisor = BigUint::from(d);
            let q = &dividend / &divisor;
            let twice = (&dividend % &divisor) * 2u8;
            let rounded = if twice > divisor || (twice == divisor && q.bit(0)) {
                &q + 1u8
            } else {
                q.clone()
            };
            let near = x.rn(d).unwrap();
            let trunc = x.tz(d).unwrap();
            prop_assert_eq!(BigUint::from(near.magnitude()), rounded);
            prop_assert_eq!(BigUint::from(trunc.magnitude()), q);
            prop_assert_eq!(near.negative(), negative && near.magnitude() != 0);
            prop_assert_eq!(trunc.negative(), negative && trunc.magnitude() != 0);
        }

        #[test]
        fn ceilroot_is_minimal(n in any::<u128>()) {
            let root = ceilroot(n);
            let target = BigUint::from(n);
            let square = BigUint::from(root).pow(2);
            prop_assert!(square >= target);
            if root != 0 {
                prop_assert!(BigUint::from(root - 1).pow(2) < target);
            }
        }
    }

    #[test]
    fn halfway_negative() {
        assert_eq!(rn(-5, 2).unwrap(), -2);
        assert_eq!(rn(-7, 2).unwrap(), -4);
        assert_eq!(rn(5, 2).unwrap(), 2);
        assert_eq!(rn(7, 2).unwrap(), 4);
        assert_eq!(tz(-7, 2).unwrap(), -3);
    }

    #[test]
    fn full_width_arithmetic() {
        let max = SignedMagnitude::new(false, u128::MAX);
        assert!(max.checked_add(1i128.into()).is_err());
        assert!(max.checked_mul(2i128.into()).is_err());
        assert_eq!(max.rn(2).unwrap().magnitude(), 1u128 << 127);
        assert_eq!(max.checked_sub(max).unwrap(), SignedMagnitude::default());
        assert_eq!(rn(i128::MIN, 1).unwrap(), i128::MIN);
        assert!(rn(0, 0).is_err());
        assert!(tz(0, 0).is_err());
        assert_eq!(ceilroot(u128::MAX), 1u128 << 64);
        assert_eq!(ceilroot(0), 0);
        assert_eq!(ceilroot(16), 4);
        assert_eq!(ceilroot(17), 5);
    }

    #[test]
    fn saturation_boundaries() {
        let mut counter = SaturationCounter::default();
        assert_eq!(counter.mul(ACTIVATION_MAX, A).unwrap(), ACTIVATION_MAX);
        assert_eq!(
            counter.gate(-ACTIVATION_MAX, 2 * P).unwrap(),
            -ACTIVATION_MAX
        );
        assert_eq!(counter.count(), 1);
        assert!(mul(i32::MAX, A).is_err());
    }

    #[test]
    fn sparse_saturation_count_at_full_context() {
        let mut counter = SaturationCounter::default();
        let sparse_layers = 8_193;
        let index_heads = 16_384;
        for visible in 1..crate::T {
            let complete_pools = (visible / 4) as u128;
            counter
                .add(complete_pools * index_heads * sparse_layers)
                .unwrap();
        }
        assert_eq!(counter.count(), 18_448_925_496_189_124_608);
        assert!(counter.count() > u128::from(u64::MAX));

        assert_eq!(
            counter.add(u128::MAX),
            Err(Error::Overflow("saturation count"))
        );
        assert_eq!(counter.count(), 18_448_925_496_189_124_608);
    }
}
