//! Per-head KDA recurrence, including the prescribed integer unit vectors.
use crate::allowance::try_collect_buffer;
use crate::arithmetic::{activations, i64_checked};
use crate::nonlinear::{exp, inverse_root, sig, unit};
use crate::{A, Error, P, Result, SaturationCounter, buffer, rn};
use std::ops::Range;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeadState {
    width: usize,
    cells: Vec<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Normalized {
    pub key: Vec<i64>,
    pub query: Vec<i64>,
}

/// One head's inputs after convolution, normalization and forgetting gates.
pub struct Step<'a> {
    pub normalized: Normalized,
    pub value: &'a [i32],
    pub decay: Vec<i64>,
    pub beta: u32,
}

impl Step<'_> {
    pub fn validate(&self, width: usize) -> Result<()> {
        validate_step(width, &self.normalized, self.value, &self.decay, self.beta)
    }
}

/// Consecutive rows within a slab for one of its independent sequences.
pub struct Run {
    pub sequence: usize,
    pub rows: Range<usize>,
}

pub trait PrefillBackend {
    fn new_layer(
        &self,
        sequences: usize,
        heads: usize,
        width: usize,
    ) -> Result<Box<dyn PrefillLayer + '_>>;
}

pub trait PrefillLayer {
    /// Inputs are position-major, then head-major. Each result contains
    /// the reads and saturation count for one position across all heads.
    fn advance(&mut self, runs: &[Run], steps: &[Step<'_>])
    -> Result<Vec<crate::ProjectionOutput>>;
}

fn valid_width(width: usize) -> bool {
    width == 8 || ((64..=crate::MAX_AXIS).contains(&width) && width.is_multiple_of(64))
}

fn validate_step(
    width: usize,
    normalized: &Normalized,
    value: &[i32],
    decay: &[i64],
    beta: u32,
) -> Result<()> {
    let Normalized { key, query } = normalized;
    if key.len() != width || query.len() != width || value.len() != width || decay.len() != width {
        return Err(Error::Shape("KDA step dimensions"));
    }
    activations(value, crate::MAX_AXIS)?;
    if beta > P as u32
        || decay.iter().any(|&x| !(0..=P).contains(&x))
        || key.iter().chain(query).any(|&x| !(-P..=P).contains(&x))
        || key.iter().map(|&k| i128::from(k).pow(2)).sum::<i128>() > i128::from(P).pow(2)
    {
        return Err(Error::Domain("KDA probabilities or normalized vector"));
    }
    Ok(())
}

/// Normalize a fixed-width tiny head. Production callers supply the initial width.
pub fn normalize(query: &[i32], key: &[i32]) -> Result<Normalized> {
    if query.len() != 8 {
        return Err(Error::Shape("initial KDA channels required"));
    }
    normalize_scaled(query, key, 8)
}

pub fn normalize_scaled(query: &[i32], key: &[i32], initial_channels: usize) -> Result<Normalized> {
    if query.len() != key.len() || !valid_width(key.len()) {
        return Err(Error::Shape("KDA head dimension"));
    }
    let inv = inverse_root(initial_channels)?;
    let key = unit(key)?;
    let mut query = unit(query)?;
    for q in &mut query {
        *q = i64_checked(rn(i128::from(*q) * i128::from(inv), P as u128)?)?;
    }
    Ok(Normalized { key, query })
}

/// Compute each forgetting gate from a decoded A_log and the biased f.
pub fn decays(a_log: i32, f: &[i32]) -> Result<Vec<i64>> {
    if !valid_width(f.len()) {
        return Err(Error::Shape("KDA forgetting gate"));
    }
    activations(f, crate::MAX_AXIS)?;
    if a_log.unsigned_abs() > (16 * A) as u32 {
        return Err(Error::InvalidWeight("A_log"));
    }
    let rate = exp(i64::from(a_log) * 16384)?;
    try_collect_buffer(f.iter().map(|&f| {
        let scaled = i64_checked(rn(i128::from(rate) * i128::from(f), A as u128)?)?;
        exp(-5 * i64::from(sig(scaled)?))
    }))
}

fn state_cells(width: usize) -> Result<usize> {
    usize::try_from((width as u128) * (width as u128))
        .map_err(|_| Error::Allocation("KDA state cells"))
}

const VALUE_TILE: usize = 8;

#[inline]
fn round_shift<const SHIFT: u32>(value: i128) -> i128 {
    // Arithmetic shift gives the floor even for negative values. The low
    // bits give the nonnegative remainder, so ties advance an odd floor.
    let quotient = value >> SHIFT;
    let half = 1 << (SHIFT - 1);
    let remainder = value & ((half << 1) - 1);
    quotient + i128::from(remainder > half || (remainder == half && quotient & 1 != 0))
}

impl HeadState {
    pub fn new(width: usize) -> Result<Self> {
        if !valid_width(width) {
            return Err(Error::Shape("KDA state dimension"));
        }
        let n = state_cells(width)?;
        let mut cells = buffer(n)?;
        cells.resize(n, 0);
        Ok(Self { width, cells })
    }

    pub fn from_cells(width: usize, cells: Vec<i64>) -> Result<Self> {
        if !valid_width(width) || cells.len() != state_cells(width)? {
            return Err(Error::Shape("KDA state dimension"));
        }
        Ok(Self { width, cells })
    }

    pub fn cells(&self) -> &[i64] {
        &self.cells
    }

    /// Advance exactly one position through decay, memory, delta, update and read.
    pub fn step(
        &mut self,
        normalized: &Normalized,
        value: &[i32],
        decay: &[i64],
        beta: u32,
        saturation: &mut SaturationCounter,
    ) -> Result<Vec<i32>> {
        let c = self.width;
        validate_step(c, normalized, value, decay, beta)?;
        let Normalized { key, query } = normalized;
        // Fewer than 2^32 terms of magnitude at most 2^93 fit i128,
        // including imported i64 state. Narrow each persisted result.
        if (key.iter().all(|&x| x == 0) || value.iter().all(|&x| x == 0))
            && self.cells.iter().all(|&x| x == 0)
        {
            let mut read = buffer(c)?;
            read.resize(c, 0);
            return Ok(read);
        }
        let mut next = buffer(self.cells.len())?;
        next.resize(self.cells.len(), 0);
        let mut read = buffer(c)?;
        let mut pending = *saturation;
        let tiles = c / VALUE_TILE;
        let old = self.cells.as_chunks::<VALUE_TILE>().0;
        let updated = next.as_chunks_mut::<VALUE_TILE>().0;
        // Value columns are independent. Fuse decay with the memory read,
        // then update with the query read while each tile is hot. Each
        // column still adds key/query contributions in increasing row order.
        // A position commits only after every column is checked.
        for (tile, values) in value.as_chunks::<VALUE_TILE>().0.iter().enumerate() {
            let mut memory = [0i128; VALUE_TILE];
            let old = old[tile..].iter().step_by(tiles);
            let rows = updated[tile..].iter_mut().step_by(tiles);
            for (((&d, &k), old), row) in decay.iter().zip(key).zip(old).zip(rows) {
                for ((cell, &old), sum) in row.iter_mut().zip(old).zip(&mut memory) {
                    // Decay in [0, P] cannot grow the magnitude of an i64.
                    *cell = round_shift::<30>(i128::from(old) * i128::from(d)) as i64;
                    *sum += i128::from(k) * i128::from(*cell);
                }
            }
            let mut delta = [0i64; VALUE_TILE];
            for ((delta, &v), memory) in delta.iter_mut().zip(values).zip(memory) {
                let memory = i64_checked(round_shift::<30>(memory))?;
                *delta = i64_checked(round_shift::<30>(
                    (16384 * i128::from(v) - i128::from(memory)) * i128::from(beta),
                ))?;
            }
            let mut sums = [0i128; VALUE_TILE];
            let rows = updated[tile..].iter_mut().step_by(tiles);
            for ((&k, &q), row) in key.iter().zip(query).zip(rows) {
                for ((cell, d), sum) in row.iter_mut().zip(delta).zip(&mut sums) {
                    let correction = round_shift::<30>(i128::from(k) * i128::from(d));
                    *cell = i64_checked(i128::from(*cell) + correction)?;
                    *sum += i128::from(q) * i128::from(*cell);
                }
            }
            for sum in sums {
                read.push(pending.sat(round_shift::<44>(sum))?);
            }
        }
        self.cells = next;
        *saturation = pending;
        Ok(read)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grown_head_requires_initial_scale() {
        for width in [128, 192] {
            let mut basis = vec![0; width];
            basis[0] = A;
            assert!(normalize(&basis, &basis).is_err());
            let normalized = normalize_scaled(&basis, &basis, 64).unwrap();
            assert_eq!(normalized.query[0], 134_215_680);
        }
    }

    #[test]
    fn tiled_recurrence_matches_column_reference_at_every_position() {
        for width in [8, 64, 128] {
            let cells = (0..width * width)
                .map(|i| match i % 7 {
                    0 => (1 << 60) + 1,
                    1 => -(1 << 60) - 3,
                    j => 2 * j as i64 - 7,
                })
                .collect::<Vec<_>>();
            let mut reference = cells.clone();
            let mut state = HeadState::from_cells(width, cells).unwrap();
            let mut actual_sats = SaturationCounter::default();
            let mut expected_sats = SaturationCounter::default();
            for step in 0..5 {
                let key = (0..width)
                    .map(|i| (i as i64 % 3 - 1) * (P / 16))
                    .collect::<Vec<_>>();
                let query = key.iter().rev().map(|&k| -k).collect::<Vec<_>>();
                let decay = (0..width)
                    .map(|i| [P / 2, P, 0, P - 1][(i + step) % 4])
                    .collect::<Vec<_>>();
                let value = (0..width)
                    .map(|i| A * ((i + step) as i32 % 5 - 2))
                    .collect::<Vec<_>>();
                let beta = [0, P, P / 2, P - 1, 1][step];
                let expected = (0..width)
                    .map(|col| {
                        let d = (0..width)
                            .map(|row| {
                                rn(
                                    i128::from(reference[row * width + col])
                                        * i128::from(decay[row]),
                                    P as u128,
                                )
                                .unwrap()
                            })
                            .collect::<Vec<_>>();
                        let memory = rn(
                            d.iter().zip(&key).map(|(&d, &k)| d * i128::from(k)).sum(),
                            P as u128,
                        )
                        .unwrap();
                        let delta = rn(
                            (16384 * i128::from(value[col]) - memory) * i128::from(beta),
                            P as u128,
                        )
                        .unwrap();
                        let mut read = 0;
                        for row in 0..width {
                            let cell =
                                d[row] + rn(i128::from(key[row]) * delta, P as u128).unwrap();
                            reference[row * width + col] = i64_checked(cell).unwrap();
                            read += cell * i128::from(query[row]);
                        }
                        expected_sats
                            .sat(rn(read, (P as u128) << 14).unwrap())
                            .unwrap()
                    })
                    .collect::<Vec<_>>();
                let actual = state
                    .step(
                        &Normalized { key, query },
                        &value,
                        &decay,
                        beta as u32,
                        &mut actual_sats,
                    )
                    .unwrap();
                assert_eq!(actual, expected);
                assert_eq!(state.cells(), reference);
                assert_eq!(actual_sats, expected_sats);
            }
            assert!(actual_sats.count() > 0);
        }
    }

    #[test]
    fn overflow_in_last_tile_preserves_state_and_saturations() {
        let mut cells = vec![0; 64 * 64];
        cells[0] = 1 << 60;
        for row in 0..4 {
            cells[row * 64 + 63] = i64::MAX;
        }
        let mut state = HeadState::from_cells(64, cells.clone()).unwrap();
        let mut key = vec![0; 64];
        key[..4].fill(P / 2);
        let mut query = vec![0; 64];
        query[0] = P;
        let mut sats = SaturationCounter::default();
        assert!(matches!(
            state.step(&Normalized { key, query }, &[0; 64], &[P; 64], 0, &mut sats),
            Err(Error::Overflow(_))
        ));
        assert_eq!(state.cells(), cells);
        assert_eq!(sats.count(), 0);
    }

    #[test]
    fn standalone_kda_vector() {
        let basis = [A, 0, 0, 0, 0, 0, 0, 0];
        let normalized = normalize(&basis, &basis).unwrap();
        assert_eq!(normalized.key[0], 1073725440);
        assert_eq!(normalized.query[0], 379619269);
        let decay = decays(0, &[0; 8]).unwrap();
        assert_eq!(decay, [88138096; 8]);
        let mut state = HeadState::new(8).unwrap();
        let mut saturation = SaturationCounter::default();
        for (cell, o) in [(536862720, 11585), (558897580, 12060)] {
            let read = state
                .step(&normalized, &basis, &decay, (P / 2) as u32, &mut saturation)
                .unwrap();
            assert_eq!(state.cells()[0], cell);
            assert!(state.cells()[1..].iter().all(|&v| v == 0));
            assert_eq!(read, [o, 0, 0, 0, 0, 0, 0, 0]);
        }
    }

    #[test]
    fn padded_recurrence_above_previous_channel_bound() {
        let run = |width| {
            let mut input = vec![0; width];
            input[0] = A;
            let unit = normalize_scaled(&input, &input, 64).unwrap();
            let decay = decays(0, &vec![0; width]).unwrap();
            let mut state = HeadState::new(width).unwrap();
            let mut saturation = SaturationCounter::default();
            let mut outputs = Vec::new();
            for _ in 0..2 {
                let read = state
                    .step(&unit, &input, &decay, (P / 2) as u32, &mut saturation)
                    .unwrap();
                assert!(read[1..].iter().all(|&value| value == 0));
                outputs.push((read[0], state.cells()[0]));
            }
            outputs
        };
        assert_eq!(run(64), run(1088));
    }

    #[test]
    fn memory_overflow_is_typed_and_does_not_commit_state() {
        let mut state = HeadState::from_cells(8, vec![i64::MAX; 64]).unwrap();
        let before = state.clone();
        let normalized = Normalized {
            key: vec![P / 2, P / 2, P / 2, P / 2, 0, 0, 0, 0],
            query: vec![0; 8],
        };
        let err = state
            .step(
                &normalized,
                &[0; 8],
                &[P; 8],
                P as u32,
                &mut SaturationCounter::default(),
            )
            .unwrap_err();
        assert!(matches!(err, Error::Overflow(_)));
        assert_eq!(state, before);
    }

    #[test]
    fn rejected_step_preserves_state() {
        let mut state = HeadState::new(8).unwrap();
        let before = state.clone();
        let mut saturation = SaturationCounter::default();
        let normalized = normalize(&[0; 8], &[0; 8]).unwrap();
        assert!(
            state
                .step(&normalized, &[0; 8], &[P; 8], P as u32 + 1, &mut saturation)
                .is_err()
        );
        assert_eq!(state, before);
    }
}
