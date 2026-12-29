//! Scalar operations with explicit reduction order. Rust's ordinary float
//! arithmetic does not contract multiplication and addition into FMA.

use std::cmp::Ordering;

use crate::{Error, Result};

pub(super) const RMS_EPS: f32 = 1e-5;
pub(super) const SMALL_EPS: f32 = 1e-6;
pub(super) const ROUTER_EPS: f32 = 1e-20;

pub(super) fn checked(value: f32, operation: &'static str) -> Result<f32> {
    if value.is_finite() {
        Ok(value)
    } else {
        Err(Error::NonFinite(operation))
    }
}

pub(super) fn sum(values: impl IntoIterator<Item = f32>) -> f32 {
    values.into_iter().fold(0.0f32, |acc, value| acc + value)
}

pub(super) fn dot(a: &[f32], b: &[f32]) -> f32 {
    debug_assert_eq!(a.len(), b.len());
    sum(a.iter().zip(b).map(|(&x, &y)| x * y))
}

pub(super) fn linear(matrix: &[f32], x: &[f32]) -> Result<Vec<f32>> {
    matrix
        .chunks_exact(x.len())
        .map(|row| checked(dot(row, x), "matrix projection"))
        .collect()
}

/// Express a positive finite binary32 number exactly as mantissa * 2^exponent.
fn dyadic(x: f32) -> (u128, i32) {
    let bits = x.to_bits();
    let exponent = ((bits >> 23) & 0xff) as i32;
    let fraction = u128::from(bits & 0x7f_ffff);
    if exponent == 0 {
        (fraction, -149)
    } else {
        (fraction | (1 << 23), exponent - 150)
    }
}

/// Compare x times the exact squared midpoint of two adjacent fp32 values
/// with 1. The aligned midpoint has at most 25 significand bits, so its
/// square times the input's 24-bit significand fits comfortably in u128.
fn compare_midpoint(x: f32, a: f32, b: f32) -> Ordering {
    let (a, ea) = dyadic(a);
    let (b, eb) = dyadic(b);
    let exponent = ea.min(eb);
    let midpoint = (a << (ea - exponent)) + (b << (eb - exponent));
    let (x, ex) = dyadic(x);
    let product = x * midpoint * midpoint;
    let power = -(ex + 2 * (exponent - 1));
    match power {
        ..0 => Ordering::Greater,
        0..=127 => product.cmp(&(1u128 << power)),
        _ => Ordering::Less,
    }
}

pub(super) fn rsqrt(x: f32) -> Result<f32> {
    checked(x, "reciprocal square root input")?;
    let approximation = checked((1.0 / f64::from(x).sqrt()) as f32, "reciprocal square root")?;
    // The binary64 estimate locates the result within one binary32 ULP.
    // Resolve the rounding boundaries exactly, including nearest-even ties,
    // to avoid depending on a possible binary64 midpoint rounding.
    let bits = approximation.to_bits();
    let lower = f32::from_bits(bits - 1);
    let upper = f32::from_bits(bits + 1);
    let odd = bits & 1 != 0;
    let lower_boundary = compare_midpoint(x, lower, approximation);
    if lower_boundary == Ordering::Greater || (lower_boundary == Ordering::Equal && odd) {
        return Ok(lower);
    }
    let upper_boundary = compare_midpoint(x, approximation, upper);
    if upper_boundary == Ordering::Less || (upper_boundary == Ordering::Equal && odd) {
        return Ok(upper);
    }
    Ok(approximation)
}

pub(super) fn exp(x: f32) -> Result<f32> {
    checked(x, "exp input")?;
    checked(
        super::rounding::round(x, super::rounding::Function::Exp),
        "exp",
    )
}

pub(super) fn sigmoid(x: f32) -> Result<f32> {
    checked(x, "sigmoid input")?;
    Ok(super::rounding::round(
        x,
        super::rounding::Function::Sigmoid,
    ))
}

pub(super) fn silu(x: f32) -> Result<f32> {
    checked(x * sigmoid(x)?, "SiLU")
}

pub(super) fn softmax(x: &mut [f32]) -> Result<()> {
    let max = x
        .iter()
        .copied()
        .try_fold(f32::NEG_INFINITY, |acc, value| {
            Ok::<_, Error>(acc.max(checked(value, "softmax input")?))
        })?;
    for value in x.iter_mut() {
        *value = exp(*value - max)?;
    }
    let denominator = checked(sum(x.iter().copied()), "softmax sum")?;
    for value in x {
        *value = checked(*value / denominator, "softmax division")?;
    }
    Ok(())
}

pub(super) fn rms_unweighted(x: &[f32], divisor: usize) -> Result<Vec<f32>> {
    let squares = checked(dot(x, x), "RMS sum of squares")?;
    let scale = rsqrt(squares / divisor as f32 + RMS_EPS)?;
    x.iter()
        .map(|&value| checked(value * scale, "RMS rescale"))
        .collect()
}

pub(super) fn rms(x: &[f32], gain: &[f32], divisor: usize) -> Result<Vec<f32>> {
    let mut norm = rms_unweighted(x, divisor)?;
    norm.truncate(gain.len());
    for (value, &weight) in norm.iter_mut().zip(gain) {
        *value = checked(weight * *value, "RMS gain")?;
    }
    Ok(norm)
}

pub(super) fn layer_norm(x: &[f32], gain: &[f32], bias: &[f32]) -> Result<Vec<f32>> {
    let mean = checked(sum(x.iter().copied()), "layer norm sum")? / x.len() as f32;
    let centered = x
        .iter()
        .map(|&value| checked(value - mean, "layer norm centering"))
        .collect::<Result<Vec<_>>>()?;
    let squares = checked(dot(&centered, &centered), "layer norm squared deviations")?;
    let scale = rsqrt(squares / x.len() as f32 + SMALL_EPS)?;
    centered
        .iter()
        .zip(gain)
        .zip(bias)
        .map(|((&value, &weight), &bias)| {
            let normalized = checked(value * scale, "layer norm rescale")?;
            let weighted = checked(normalized * weight, "layer norm gain")?;
            checked(weighted + bias, "layer norm bias")
        })
        .collect()
}

pub(super) fn unit(x: &mut [f32]) -> Result<()> {
    let square_sum = checked(dot(x, x), "L2 sum of squares")?;
    let norm = checked((square_sum + SMALL_EPS).sqrt(), "L2 norm")?;
    for value in x {
        *value = checked(*value / norm, "L2 normalization")?;
    }
    Ok(())
}

/// Lower numeric ID wins equal scores (including either sign of zero). Return
/// the selected IDs in increasing order for the subsequent reductions.
pub(super) fn select(scores: &mut [(usize, f32)], limit: usize) -> Vec<usize> {
    scores.sort_unstable_by(|(a_id, a_score), (b_id, b_score)| {
        b_score
            .partial_cmp(a_score)
            .expect("finite ranking score")
            .then_with(|| a_id.cmp(b_id))
    });
    let mut ids: Vec<_> = scores.iter().take(limit).map(|&(id, _)| id).collect();
    ids.sort_unstable();
    ids
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn index_order_no_contraction_and_gradual_underflow() {
        let next = f32::from_bits(1.0f32.to_bits() + 1);
        let previous = f32::from_bits(1.0f32.to_bits() - 2);
        // Their exact product is 1 - 2^-46, which rounds to 1 in fp32.
        // Contracting the multiply with the previous -1 would retain -2^-46.
        let a = std::hint::black_box([1.0, next]);
        let b = std::hint::black_box([-1.0, previous]);
        assert_eq!(dot(&a, &b).to_bits(), 0);
        assert_eq!(sum([1e20, 1.0, -1e20]), 0.0);
        assert_eq!(dot(&[f32::MIN_POSITIVE], &[0.5]).to_bits(), 0x0040_0000);
    }

    #[test]
    fn decimal_oracle_rounding_vectors() {
        let fixture = include_str!("../../reference/rounding_vectors.tsv");
        let mut r2 = 0;
        let mut exp_vectors = 0;
        for (index, line) in fixture
            .lines()
            .filter(|line| !line.starts_with('#'))
            .enumerate()
        {
            let mut fields = line.split('\t');
            let operation = fields.next().unwrap();
            let word = |hex: &str| u32::from_str_radix(hex, 16).unwrap().swap_bytes();
            let input = word(fields.next().unwrap());
            let expected = word(fields.next().unwrap());
            assert!(fields.next().is_none());
            let x = f32::from_bits(input);
            let function = if operation == "sigmoid" {
                super::super::rounding::Function::Sigmoid
            } else {
                super::super::rounding::Function::Exp
            };
            // Exercise the fixed-point fallback independently even when the
            // binary64 interval already resolves the actual rounding.
            if x != 0.0 && x.abs() < 128.0 {
                assert_eq!(
                    super::super::rounding::resolve(
                        x,
                        function,
                        expected.saturating_sub(1),
                        (expected + 1).min(f32::INFINITY.to_bits())
                    )
                    .to_bits(),
                    expected,
                    "precise {line}"
                );
            }
            let result = if operation == "sigmoid" {
                if index < 16 {
                    r2 += 1;
                }
                sigmoid(f32::from_bits(input))
            } else {
                assert_eq!(operation, "exp");
                exp_vectors += 1;
                exp(f32::from_bits(input))
            };
            if expected == f32::INFINITY.to_bits() {
                assert!(matches!(result, Err(Error::NonFinite("exp"))), "{line}");
            } else {
                assert_eq!(result.unwrap().to_bits(), expected, "{line}");
            }
        }
        assert_eq!(r2, 16);
        assert!(exp_vectors > 800);
        for value in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
            assert!(exp(value).is_err());
            assert!(sigmoid(value).is_err());
        }
    }

    #[test]
    fn reciprocal_square_root_rounding_boundaries() {
        for x in [
            f32::from_bits(1),
            f32::MIN_POSITIVE,
            0.25,
            1.0,
            2.0,
            4.0,
            f32::MAX,
        ] {
            let y = rsqrt(x).unwrap();
            assert_eq!(y, (1.0 / f64::from(x).sqrt()) as f32);
            let lower = f32::from_bits(y.to_bits() - 1);
            let upper = f32::from_bits(y.to_bits() + 1);
            assert_ne!(compare_midpoint(x, lower, y), Ordering::Greater);
            assert_ne!(compare_midpoint(x, y, upper), Ordering::Less);
        }
        assert!(rsqrt(0.0).is_err());
        assert!(rsqrt(-1.0).is_err());
    }
}
