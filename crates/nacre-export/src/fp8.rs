//! Version 1 block-scaled E4M3FN weight encoding.

use crate::{Error, Result};

pub const BLOCK: usize = 128;
pub const MAX_FINITE: f32 = 448.0;

/// The exact codec rule is also embedded in the ExportIndex settings bytes.
pub const CONVERSION_RULE: &str = "row-major 128x128 blocks; partial blocks use in-bounds values (outside +0); amax=max(abs(binary32)); weight_scale_inv=RNE_binary32(binary64(amax)/448), at least 2^-149 for nonzero amax; amax=0 gives scale=1; E4M3FN sign bit 7, exponent e bits 6..3 bias 7, mantissa m bits 2..0, magnitude m*2^-9 for e=0 and (8+m)*2^(e-10) otherwise, finite codes 0x00..0x7e and signed counterparts (0x7f/0xff reserved); nearest magnitude via exact binary64 midpoint*stored_scale comparisons, ties choose even code LSB, saturate at 448, preserve sign including zero; scales F32 little-endian [ceil(rows/128),ceil(cols/128)] row-major; dequantize represented value times stored scale; no extra matrix-axis padding except configuration projection; activations dynamic (runtime)";

#[derive(Debug, PartialEq)]
pub struct Fp8Matrix {
    pub codes: Vec<u8>,
    /// Multiplicative dequantization scales, stored as `weight_scale_inv`.
    pub scales: Vec<f32>,
    pub scale_shape: [usize; 2],
}

fn magnitude(code: u8) -> f64 {
    let exp = code >> 3;
    let mantissa = code & 7;
    if exp == 0 {
        f64::from(mantissa) * (1.0 / 512.0)
    } else {
        f64::from(8 + mantissa) * 2.0f64.powi(i32::from(exp) - 10)
    }
}

/// Decode a finite E4M3FN byte. 0x7f and 0xff are reserved NaN encodings.
pub fn decode_e4m3(code: u8) -> Option<f32> {
    let mag = code & 0x7f;
    if mag == 0x7f {
        return None;
    }
    let value = magnitude(mag) as f32;
    Some(if code & 0x80 == 0 { value } else { -value })
}

fn midpoints() -> [f64; 126] {
    std::array::from_fn(|i| (magnitude(i as u8) + magnitude(i as u8 + 1)) * 0.5)
}

fn encode_value(value: f32, scale: f32, mids: &[f64; 126]) -> u8 {
    let mag = f64::from(value.abs());
    let scale = f64::from(scale);
    // Both factors are small binary significands. Their product in f64 is
    // exact, avoiding a rounded quotient at an E4M3 halfway boundary.
    let code = mids.partition_point(|mid| *mid * scale < mag);
    let code = if code < mids.len() && mids[code] * scale == mag && code % 2 == 1 {
        code + 1
    } else {
        code
    };
    code as u8 | ((value.to_bits() >> 24) as u8 & 0x80)
}

pub(crate) fn scale_shape(rows: usize, columns: usize) -> [usize; 2] {
    [rows.div_ceil(BLOCK), columns.div_ceil(BLOCK)]
}

pub(crate) fn quantize_matrix(
    rows: usize,
    columns: usize,
    value: impl Fn(usize, usize) -> f32,
) -> Result<Fp8Matrix> {
    let count = crate::element_count(&[rows, columns])?;
    let scale_shape = scale_shape(rows, columns);
    let scale_count = crate::element_count(&scale_shape)?;
    let mut codes = Vec::new();
    codes
        .try_reserve_exact(count)
        .map_err(|_| Error::Invalid("FP8 matrix allocation"))?;
    codes.resize(count, 0);
    let mut scales = Vec::new();
    scales
        .try_reserve_exact(scale_count)
        .map_err(|_| Error::Invalid("FP8 scale allocation"))?;
    let mids = midpoints();
    for rb in 0..scale_shape[0] {
        let row_range = rb * BLOCK..((rb + 1) * BLOCK).min(rows);
        for cb in 0..scale_shape[1] {
            let col_range = cb * BLOCK..((cb + 1) * BLOCK).min(columns);
            let mut amax = 0.0f32;
            for row in row_range.clone() {
                for col in col_range.clone() {
                    let val = value(row, col);
                    if !val.is_finite() {
                        return Err(Error::Invalid("nonfinite FP8 input"));
                    }
                    amax = amax.max(val.abs());
                }
            }
            let scale = if amax == 0.0 {
                1.0
            } else {
                ((f64::from(amax) / f64::from(MAX_FINITE)) as f32).max(f32::from_bits(1))
            };
            scales.push(scale);
            for row in row_range.clone() {
                for col in col_range.clone() {
                    codes[row * columns + col] = encode_value(value(row, col), scale, &mids);
                }
            }
        }
    }
    Ok(Fp8Matrix {
        codes,
        scales,
        scale_shape,
    })
}

pub fn quantize_fp8(values: &[f32], rows: usize, columns: usize) -> Result<Fp8Matrix> {
    if crate::element_count(&[rows, columns])? != values.len() {
        return Err(Error::Invalid("FP8 matrix shape"));
    }
    quantize_matrix(rows, columns, |row, col| values[row * columns + col])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rounding_saturation_and_signed_zero() {
        let mids = midpoints();
        for code in 0..=0x7e {
            let val = decode_e4m3(code).unwrap();
            assert_eq!(encode_value(val, 1.0, &mids), code);
            assert_eq!(encode_value(-val, 1.0, &mids), code | 0x80);
        }
        for (lower, mid) in mids.iter().enumerate() {
            let expected = (lower + lower % 2) as u8;
            let tie = *mid as f32;
            assert_eq!(encode_value(tie, 1.0, &mids), expected);
            assert_eq!(
                encode_value(f32::from_bits(tie.to_bits() - 1), 1.0, &mids),
                lower as u8
            );
            assert_eq!(
                encode_value(f32::from_bits(tie.to_bits() + 1), 1.0, &mids),
                lower as u8 + 1
            );
        }
        assert_eq!(encode_value(1000.0, 1.0, &mids), 0x7e);
        assert_eq!(encode_value(-1000.0, 1.0, &mids), 0xfe);
        assert_eq!(decode_e4m3(0x7f), None);
        assert_eq!(decode_e4m3(0xff), None);
    }

    #[test]
    fn block_edges_zero_and_scale_underflow() {
        let mut values = vec![0.0; 129 * 130];
        values[0] = 448.0;
        values[1] = 1.0625;
        values[128] = -224.0;
        values[128 * 130] = -0.0;
        values[128 * 130 + 129] = f32::from_bits(1);
        let encoded = quantize_fp8(&values, 129, 130).unwrap();
        assert_eq!(encoded.scale_shape, [2, 2]);
        assert_eq!(encoded.scales, [1.0, 0.5, 1.0, f32::from_bits(1)]);
        assert_eq!(encoded.codes[0], 0x7e);
        assert_eq!(encoded.codes[1], 0x38); // 1.0625: tie between 1 and 1.125
        assert_eq!(encoded.codes[128], 0xfe);
        assert_eq!(encoded.codes[128 * 130], 0x80);
        assert_eq!(encoded.codes[128 * 130 + 129], 0x38);
        assert!(quantize_fp8(&[f32::INFINITY], 1, 1).is_err());
    }
}
