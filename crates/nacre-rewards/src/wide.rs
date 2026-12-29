//! Unsigned 20,480-bit scratch arithmetic for the exact rate comparison.

use crate::{Error, PEAK, RATE_COUNT};
use std::cmp::Ordering;

const LIMBS: usize = 320;
const POWER: u32 = 625;

struct Wide {
    // Little-endian limbs, with a cached number of significant limbs.
    limbs: [u64; LIMBS],
    used: usize,
}

impl Wide {
    fn zero() -> Self {
        Self {
            limbs: [0; LIMBS],
            used: 0,
        }
    }

    fn from_word(word: u64) -> Self {
        let mut result = Self::zero();
        result.limbs[0] = word;
        result.used = usize::from(word != 0);
        result
    }

    fn normalize(&mut self) {
        while self.used > 0 && self.limbs[self.used - 1] == 0 {
            self.used -= 1;
        }
    }

    fn compare(&self, other: &Self) -> Ordering {
        self.used.cmp(&other.used).then_with(|| {
            self.limbs[..self.used]
                .iter()
                .rev()
                .cmp(other.limbs[..other.used].iter().rev())
        })
    }

    fn checked_mul(&self, other: &Self) -> Result<Self, Error> {
        let mut result = Self::zero();
        if self.used == 0 || other.used == 0 {
            return Ok(result);
        }
        let length = self.used + other.used;
        if length > LIMBS + 1 {
            return Err(Error::Arithmetic);
        }
        for (i, &left) in self.limbs[..self.used].iter().enumerate() {
            let mut carry = 0u64;
            for (j, &right) in other.limbs[..other.used].iter().enumerate() {
                let slot = &mut result.limbs[i + j];
                // The product plus two u64 addends is at most u128::MAX.
                let product =
                    u128::from(left) * u128::from(right) + u128::from(*slot) + u128::from(carry);
                *slot = product as u64; // Low limb, with the high limb carried.
                carry = (product >> 64) as u64;
            }
            if carry != 0 {
                *result
                    .limbs
                    .get_mut(i + other.used)
                    .ok_or(Error::Arithmetic)? = carry;
            }
        }
        result.used = length.min(LIMBS);
        result.normalize();
        Ok(result)
    }

    fn checked_shr(&self, bits: usize) -> Result<Self, Error> {
        if bits >= 64 * LIMBS {
            return Err(Error::Arithmetic);
        }
        let mut result = Self::zero();
        let words = bits / 64;
        let shift = bits % 64;
        if words >= self.used {
            return Ok(result);
        }
        result.used = self.used - words;
        for i in 0..result.used {
            let source = i + words;
            result.limbs[i] = self.limbs[source] >> shift;
            if shift != 0 && source + 1 < self.used {
                result.limbs[i] |= self.limbs[source + 1] << (64 - shift);
            }
        }
        result.normalize();
        Ok(result)
    }

    fn power(word: u64) -> Result<Self, Error> {
        // Left-to-right binary exponentiation avoids large products by the base.
        let base = Self::from_word(word);
        let mut result = Self::from_word(word);
        for bit in (0..POWER.ilog2()).rev() {
            result = result.checked_mul(&result)?;
            if POWER & (1 << bit) != 0 {
                result = result.checked_mul(&base)?;
            }
        }
        Ok(result)
    }
}

fn fits(candidate: u128, limit: &Wide) -> Result<bool, Error> {
    let candidate = u64::try_from(candidate).map_err(|_| Error::Arithmetic)?;
    Ok(Wide::power(candidate)?.compare(limit) != Ordering::Greater)
}

pub(crate) fn generate_rates() -> Result<Vec<u128>, Error> {
    let peak_power = Wide::power(u64::try_from(PEAK).map_err(|_| Error::Arithmetic)?)?;
    let mut rates = Vec::with_capacity(RATE_COUNT);
    for epoch in 0..RATE_COUNT {
        let shift = 6u128
            .checked_mul(u128::try_from(epoch).map_err(|_| Error::Arithmetic)?)
            .ok_or(Error::Arithmetic)?;
        let limit =
            peak_power.checked_shr(usize::try_from(shift).map_err(|_| Error::Arithmetic)?)?;
        let rate = if epoch < POWER as usize {
            // Rates are nonincreasing, so the preceding integer rate is a safe
            // upper bound for the closed search interval.
            let mut low = 0u128;
            let mut high = rates.last().copied().unwrap_or(PEAK);
            while low < high {
                let middle = low + (high - low).div_ceil(2);
                if fits(middle, &limit)? {
                    low = middle;
                } else {
                    high = middle - 1;
                }
            }
            low
        } else {
            // Increasing e by 625 divides the real rate by exactly 64.
            // floor(floor(x) / 64) = floor(x / 64). Still prove every
            // candidate and its successor directly against Peak^625.
            rates[epoch - POWER as usize] >> 6
        };
        if rate > PEAK || !fits(rate, &limit)? || fits(rate + 1, &limit)? {
            return Err(Error::InvalidRewardTable);
        }
        rates.push(rate);
    }
    Ok(rates)
}

#[cfg(test)]
mod tests {
    use super::*;
    use num_bigint::BigUint;

    fn as_big(wide: &Wide) -> BigUint {
        let bytes: Vec<_> = wide
            .limbs
            .iter()
            .flat_map(|limb| limb.to_le_bytes())
            .collect();
        BigUint::from_bytes_le(&bytes)
    }

    #[test]
    fn powers_and_shifts_match_biguint() {
        for candidate in [0, 1, 2, 17, u32::MAX as u64, PEAK as u64, PEAK as u64 + 1] {
            let power = Wide::power(candidate).unwrap();
            let reference = BigUint::from(candidate).pow(POWER);
            assert_eq!(as_big(&power), reference);
            for shift in [0, 1, 63, 64, 65, 20142, 20479] {
                assert_eq!(
                    as_big(&power.checked_shr(shift).unwrap()),
                    &reference >> shift
                );
            }
        }
    }

    #[test]
    fn checked_arithmetic_rejects_overflow() {
        let full = Wide {
            limbs: [u64::MAX; LIMBS],
            used: LIMBS,
        };
        assert_eq!(
            as_big(&full.checked_mul(&Wide::from_word(1)).unwrap()),
            as_big(&full)
        );
        assert!(matches!(
            full.checked_mul(&Wide::from_word(2)),
            Err(Error::Arithmetic)
        ));
        assert!(matches!(full.checked_mul(&full), Err(Error::Arithmetic)));
        assert!(matches!(
            full.checked_shr(LIMBS * 64),
            Err(Error::Arithmetic)
        ));
    }
}
