//! Four-stream mHC coefficients, collapse, update and head mean.
use crate::arithmetic::activations;
use crate::nonlinear::{sig_a, softmax};
use crate::{A, Error, P, Result, SaturationCounter, rn};

pub const STREAMS: usize = 4;
pub const MIX_ROWS: usize = 24;
const EPS: i64 = 1074;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mix {
    pub pre: [i64; STREAMS],
    pub post: [i64; STREAMS],
    /// Row-major source by destination Cmix.
    pub matrix: [[i64; STREAMS]; STREAMS],
}

/// Form the scaled p, q and M logits, then the 20-step Sinkhorn mix.
pub fn mix(
    projected: &[i32],
    scale: &[i32],
    base: &[i32],
    saturation: &mut SaturationCounter,
) -> Result<Mix> {
    if projected.len() != MIX_ROWS || scale.len() != 3 || base.len() != MIX_ROWS {
        return Err(Error::Shape("mHC projection"));
    }
    activations(projected, MIX_ROWS)?;
    activations(scale, 3)?;
    activations(base, MIX_ROWS)?;
    let mut logits = [0; MIX_ROWS];
    for (i, (&x, &b)) in projected.iter().zip(base).enumerate() {
        logits[i] = saturation.sat(
            rn(
                i128::from(x) * i128::from(scale[(i / STREAMS).min(2)]),
                A as u128,
            )? + i128::from(b),
        )?;
    }
    coefficients(&logits)
}

pub fn coefficients(logits: &[i32]) -> Result<Mix> {
    if logits.len() != MIX_ROWS {
        return Err(Error::Shape("mHC logits"));
    }
    activations(logits, MIX_ROWS)?;
    let mut pre = [0; STREAMS];
    let mut post = [0; STREAMS];
    for i in 0..STREAMS {
        pre[i] = i64::from(sig_a(logits[i])?) + EPS;
        post[i] = 2 * i64::from(sig_a(logits[STREAMS + i])?);
    }
    let mut matrix = [[0; STREAMS]; STREAMS];
    for (row, logits) in matrix
        .iter_mut()
        .zip(logits[2 * STREAMS..].as_chunks::<STREAMS>().0)
    {
        for (value, probability) in row.iter_mut().zip(softmax(logits)?.rounded()?) {
            *value = i64::from(probability) + EPS;
        }
    }
    divide_columns(&mut matrix)?;
    for _ in 1..20 {
        for row in &mut matrix {
            let sum = row.iter().sum::<i64>() + EPS;
            for value in row {
                *value = rn(i128::from(*value) * i128::from(P), sum as u128)? as i64;
            }
        }
        divide_columns(&mut matrix)?;
    }
    Ok(Mix { pre, post, matrix })
}

fn divide_columns(matrix: &mut [[i64; STREAMS]; STREAMS]) -> Result<()> {
    for j in 0..STREAMS {
        let sum = matrix.iter().map(|row| row[j]).sum::<i64>() + EPS;
        for row in &mut *matrix {
            row[j] = rn(i128::from(row[j]) * i128::from(P), sum as u128)? as i64;
        }
    }
    Ok(())
}

fn width(streams: &[i32]) -> Result<usize> {
    activations(streams, crate::nonlinear::MAX_NORM)?;
    if !streams.len().is_multiple_of(STREAMS) {
        return Err(Error::Shape("mHC streams"));
    }
    Ok(streams.len() / STREAMS)
}

impl Mix {
    fn validate(&self) -> Result<()> {
        if self.pre.iter().any(|&v| !(EPS..=P + EPS).contains(&v))
            || self.post.iter().any(|&v| !(0..=2 * P).contains(&v))
            || self.matrix.iter().flatten().any(|&v| !(0..=P).contains(&v))
        {
            return Err(Error::Domain("mHC coefficients"));
        }
        Ok(())
    }

    pub fn collapse(
        &self,
        streams: &[i32],
        saturation: &mut SaturationCounter,
    ) -> Result<Vec<i32>> {
        let h = width(streams)?;
        self.validate()?;
        (0..h)
            .map(|j| {
                let sum: i128 = (0..STREAMS)
                    .map(|i| i128::from(self.pre[i]) * i128::from(streams[i * h + j]))
                    .sum();
                saturation.sat(rn(sum, P as u128)?)
            })
            .collect()
    }

    pub fn update(
        &self,
        old: &[i32],
        y: &[i32],
        saturation: &mut SaturationCounter,
    ) -> Result<Vec<i32>> {
        let h = width(old)?;
        if y.len() > h {
            return Err(Error::Shape("mHC module output"));
        }
        activations(y, crate::MAX_AXIS)?;
        self.validate()?;
        let mut next = crate::buffer(old.len())?;
        for j in 0..STREAMS {
            for k in 0..h {
                let value = y.get(k).copied().unwrap_or(0);
                let residual: i128 = (0..STREAMS)
                    .map(|i| i128::from(self.matrix[i][j]) * i128::from(old[i * h + k]))
                    .sum();
                next.push(saturation.sat(rn(
                    i128::from(self.post[j]) * i128::from(value) + residual,
                    P as u128,
                )?)?);
            }
        }
        Ok(next)
    }
}

pub fn head_mean(streams: &[i32]) -> Result<Vec<i32>> {
    let h = width(streams)?;
    (0..h)
        .map(|j| {
            let sum: i128 = (0..STREAMS).map(|i| i128::from(streams[i * h + j])).sum();
            Ok(rn(sum, STREAMS as u128)? as i32)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn genesis_mhc() {
        let mix = coefficients(&[0; MIX_ROWS]).unwrap();
        assert_eq!(mix.pre, [536871986; STREAMS]);
        assert_eq!(mix.post, [P; STREAMS]);
        assert_eq!(mix.matrix, [[268435188; STREAMS]; STREAMS]);
        let mut saturation = SaturationCounter::default();
        let old = [A; STREAMS];
        assert_eq!(mix.update(&old, &[0], &mut saturation).unwrap(), old);
        assert_eq!(head_mean(&old).unwrap(), [A]);
    }

    #[test]
    fn scales_add_before_saturating() {
        let mut saturation = SaturationCounter::default();
        let mut projected = [0; MIX_ROWS];
        let mut base = [0; MIX_ROWS];
        projected[0] = 256 * A;
        base[0] = -256 * A;
        let a = mix(&projected, &[2 * A, 0, 0], &base, &mut saturation).unwrap();
        let mut logits = [0; MIX_ROWS];
        logits[0] = 256 * A;
        assert_eq!(a, coefficients(&logits).unwrap());
        assert_eq!(saturation.count(), 0);
    }
}
