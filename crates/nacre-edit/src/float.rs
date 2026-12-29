//! Software implementation of the exact 04 RN64 and RN32 steps. All finite
//! binary32 inputs are integers times a power of two. Within the allowed rank,
//! the binary64 products, sums and scaled sums are below 2^416,
//! and a nonzero intermediate is at least 2^-447. Thus each nonzero wide
//! intermediate is normal binary64. The final RN32 can be subnormal or zero.
//! No process floating-point mode, contraction or extended precision is used.

use crate::{Error, Result, finite, mul, weight};

#[derive(Clone, Copy, Debug)]
struct Wide {
    negative: bool,
    // Zero or a normalized 53-bit significand. Value is ±sig * 2^exponent.
    sig: u64,
    exponent: i32,
}

/// Round an exact unsigned integer divided by 2^shift to even.
fn round_shift(value: u128, shift: u32) -> u128 {
    if shift == 0 {
        return value;
    }
    if shift > 128 {
        return 0;
    }
    let half = 1u128 << (shift - 1);
    if shift == 128 {
        return u128::from(value > half);
    }
    let quotient = value >> shift;
    let remainder = value & ((1u128 << shift) - 1);
    quotient + u128::from(remainder > half || (remainder == half && quotient & 1 != 0))
}

impl Wide {
    const fn zero(negative: bool) -> Self {
        Self {
            negative,
            sig: 0,
            exponent: 0,
        }
    }

    /// RN64 of an exact signed dyadic number in the intermediate domain.
    fn rounded(negative: bool, value: u128, mut exponent: i32) -> Result<Self> {
        if value == 0 {
            return Ok(Self::zero(negative));
        }
        let bits = 128 - value.leading_zeros();
        let sig = if bits <= 53 {
            let shift = 53 - bits;
            exponent -= shift as i32;
            value << shift
        } else {
            let shift = bits - 53;
            exponent += shift as i32;
            let rounded = round_shift(value, shift);
            if rounded == 1 << 53 {
                exponent += 1;
                rounded >> 1
            } else {
                rounded
            }
        };
        if !(-1022..=1023).contains(&(exponent + 52)) {
            return Err(Error::Invalid("wide intermediate outside binary64 domain"));
        }
        Ok(Self {
            negative,
            sig: sig as u64,
            exponent,
        })
    }

    fn from_f32(bits: u32) -> Result<Self> {
        finite(bits)?;
        let negative = bits >> 31 != 0;
        let biased = ((bits >> 23) & 255) as i32;
        let fraction = u128::from(bits & 0x7f_ffff);
        if biased == 0 {
            Self::rounded(negative, fraction, -149)
        } else {
            Self::rounded(negative, (1 << 23) | fraction, biased - 150)
        }
    }

    fn multiply(self, other: Self) -> Result<Self> {
        Self::rounded(
            self.negative ^ other.negative,
            u128::from(self.sig) * u128::from(other.sig),
            self.exponent + other.exponent,
        )
    }

    fn add(self, other: Self) -> Result<Self> {
        if self.sig == 0 && other.sig == 0 {
            return Ok(Self::zero(self.negative && other.negative));
        }
        if self.sig == 0 {
            return Ok(other);
        }
        if other.sig == 0 {
            return Ok(self);
        }
        let (large, small) = if self.exponent >= other.exponent {
            (self, other)
        } else {
            (other, self)
        };
        let shift = (large.exponent - small.exponent) as u32;
        // At a binade boundary the gap to the lower neighbor can be half
        // the spacing to the upper neighbor. For shift > 54 even that
        // smaller half-ulp exceeds the entire small addend.
        if shift > 54 {
            return Ok(large);
        }
        let a = u128::from(large.sig) << shift;
        let b = u128::from(small.sig);
        if large.negative == small.negative {
            Self::rounded(large.negative, a + b, small.exponent)
        } else if a == b {
            Ok(Self::zero(false))
        } else if a > b {
            Self::rounded(large.negative, a - b, small.exponent)
        } else {
            Self::rounded(small.negative, b - a, small.exponent)
        }
    }

    fn to_f32(self) -> Result<u32> {
        let sign = u32::from(self.negative) << 31;
        if self.sig == 0 {
            return Ok(sign);
        }
        let mut exponent = self.exponent + 52;
        if exponent < -126 {
            // Subnormal quantization has fixed spacing 2^-149. Rounding
            // to 2^23 here naturally encodes the smallest normal value.
            let rounded = round_shift(u128::from(self.sig), (-149 - self.exponent) as u32);
            return Ok(sign | rounded as u32);
        }
        let mut sig = round_shift(u128::from(self.sig), 53 - 24);
        if sig == 1 << 24 {
            sig >>= 1;
            exponent += 1;
        }
        if exponent > 127 {
            return Err(Error::Invalid("nonfinite RN32 output"));
        }
        Ok(sign | ((exponent + 127) as u32) << 23 | (sig as u32 & 0x7f_ffff))
    }
}

/// The base is the frozen logical-order destination, updated in place only
/// after each cell has run the separately rounded operations of 04.
pub(crate) fn low_rank_add(
    base: &mut [u32],
    columns: usize,
    rank: usize,
    left: &[u32],
    right: &[u32],
    scale: u32,
) -> Result<()> {
    if columns == 0
        || rank == 0
        || !base.len().is_multiple_of(columns)
        || left.len() as u128 != mul((base.len() / columns) as u128, rank as u128)?
        || right.len() as u128 != mul(rank as u128, columns as u128)?
    {
        return Err(Error::Invalid("LowRankAdd shape"));
    }
    let scale = Wide::from_f32(scale)?;
    for (dst_row, left_row) in base.chunks_exact_mut(columns).zip(left.chunks_exact(rank)) {
        for (j, dst) in dst_row.iter_mut().enumerate() {
            let mut sum = Wide::zero(false);
            for (&a, right_row) in left_row.iter().zip(right.chunks_exact(columns)) {
                let p = Wide::from_f32(a)?.multiply(Wide::from_f32(right_row[j])?)?;
                sum = sum.add(p)?;
            }
            let delta = scale.multiply(sum)?;
            let result = Wide::from_f32(*dst)?.add(delta)?.to_f32()?;
            weight(result)?;
            *dst = result;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use nacre_codec::{Decode, Reader};

    #[test]
    fn independent_fraction_oracle() {
        // Generated with Python Fraction by tests/fixtures/generate.py.
        // The oracle rounds exact dyadic fractions at each specified point.
        let mut reader = Reader::new(include_bytes!("../tests/fixtures/low_rank.bin"));
        let count = u16::decode(&mut reader).unwrap();
        assert_eq!(count, 534);
        let mut different_fma = 0;
        let mut valid = 0;
        let mut invalid = 0;
        for index in 0..count {
            let base = u32::decode(&mut reader).unwrap();
            let scale = u32::decode(&mut reader).unwrap();
            let rank = usize::from(u16::decode(&mut reader).unwrap());
            let left: Vec<_> = (0..rank)
                .map(|_| u32::decode(&mut reader).unwrap())
                .collect();
            let right: Vec<_> = (0..rank)
                .map(|_| u32::decode(&mut reader).unwrap())
                .collect();
            let expected = Option::<u32>::decode(&mut reader).unwrap();
            let fused = Option::<u32>::decode(&mut reader).unwrap();
            let mut cell = [base];
            let actual = low_rank_add(&mut cell, 1, rank, &left, &right, scale).map(|_| cell[0]);
            match expected {
                Some(bits) => {
                    valid += 1;
                    assert_eq!(actual.unwrap(), bits, "oracle case {index}");
                }
                None => {
                    invalid += 1;
                    assert!(actual.is_err(), "oracle case {index}");
                }
            }
            if expected != fused {
                different_fma += 1;
            }
            if index < 2 {
                // These exact residuals survive a fused final operation.
                assert_eq!(expected, Some(0));
                assert_eq!(fused, Some([0x1d00_0000, 0x9b80_0000][usize::from(index)]));
            }
        }
        assert_eq!(reader.remaining(), 0);
        assert!(different_fma >= 2 && valid > 256 && invalid > 0);
    }
}
