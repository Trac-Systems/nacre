use nacre_codec::Error;
use nacre_scorer::{F, SignedMagnitude, ceilroot};

use super::{Band, DRAW_ROWS, Schedule};

const ARITHMETIC: Error = Error::InvalidValue("outcome score arithmetic");

/// Counts after checking both endpoint verdicts in one derived band.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PairedBand {
    pub wins: u32,
    pub losses: u32,
    pub both_pass: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PairedOutcome {
    pub before: i128,
    pub after: i128,
    pub standard_error: u128,
    pub guards_pass: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VarianceTerm {
    pub numerator: u128,
    pub divisor: u128,
    pub ceiling: u128,
}

impl VarianceTerm {
    pub fn from_ratio(numerator: u128, divisor: u128) -> Result<Self, Error> {
        let quotient = numerator.checked_div(divisor).ok_or(ARITHMETIC)?;
        Ok(Self {
            numerator,
            divisor,
            ceiling: quotient + u128::from(!numerator.is_multiple_of(divisor)),
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BandStatistics {
    pub band: Band,
    pub paired: PairedBand,
    pub both_fail: u32,
    pub variance: VarianceTerm,
    pub guard_pass: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutcomeStatistics {
    pub outcome: PairedOutcome,
    pub weight_divisor: u128,
    pub weighted_successes: [u128; 2],
    pub total_variance: u128,
}

impl PairedOutcome {
    pub fn gain(self) -> i128 {
        self.after - self.before
    }
}

/// 05 endpoint rounding. Each base endpoint is the sum 2048 L + 1000 B
/// in raw ticks, before its final division by 2048000.
pub fn score_outcomes(
    schedule: &Schedule,
    base: [i128; 2],
    old_variance: u128,
    counts: &[PairedBand],
) -> Result<PairedOutcome, Error> {
    if counts.len() != schedule.bands.len() {
        return Err(ARITHMETIC);
    }
    Ok(score_outcome_bands(
        schedule,
        base,
        old_variance,
        counts.iter().copied().map(Ok),
        |_| {},
    )?
    .outcome)
}

/// Evaluate each scheduled band in order, preserving its own vote and ceiling.
pub fn score_outcome_bands(
    schedule: &Schedule,
    base: [i128; 2],
    old_variance: u128,
    mut counts: impl Iterator<Item = Result<PairedBand, Error>>,
    mut observe: impl FnMut(BandStatistics),
) -> Result<OutcomeStatistics, Error> {
    if base
        .iter()
        .any(|value| value.unsigned_abs() > (2048 * 525_000 + 1000 * 512) * u128::from(F))
    {
        return Err(ARITHMETIC);
    }

    let mut variance = old_variance;
    let mut successes = [0u128; 2];
    let mut guards_pass = true;
    // Q = 16 M 64r = 16 sum_b (64/a[k]) quota[b].
    let q = schedule
        .bands
        .iter()
        .map(|band| 16 * u128::from(64 / band.family().class.jobs()) * u128::from(band.quota()))
        .sum::<u128>();
    for &band in &schedule.bands {
        let pair = counts.next().ok_or(ARITHMETIC)??;
        let n = u128::from(band.quota());
        let w = u128::from(pair.wins);
        let l = u128::from(pair.losses);
        let both = u128::from(pair.both_pass);
        if w + l + both > n {
            return Err(Error::InvalidValue("outcome verdict counts"));
        }
        let p = u128::from(64 / band.family().class.jobs());
        successes[0] += p * (l + both);
        successes[1] += p * (w + both);
        let difference = w.abs_diff(l);
        let v = product(&[n, w + l])?
            .checked_sub(product(&[difference, difference])?)
            .ok_or(ARITHMETIC)?;
        let magnitude = product(&[u128::from(F), p])?;
        let extra = product(&[magnitude, magnitude, v])?;
        let denominator = product(&[n - 1, q, q])?;
        let term = VarianceTerm::from_ratio(extra, denominator)?;
        variance = variance.checked_add(term.ceiling).ok_or(ARITHMETIC)?;
        let guard_pass = l <= w || 64 * difference <= n;
        guards_pass &= guard_pass;
        observe(BandStatistics {
            band,
            paired: pair,
            both_fail: (n - w - l - both) as u32,
            variance: term,
            guard_pass,
        });
    }
    if counts.next().is_some() {
        return Err(ARITHMETIC);
    }

    debug_assert_eq!(q == 0, schedule.rows() == DRAW_ROWS as u64);
    let endpoint_scale = q.max(1);
    let denominator = product(&[2_048_000, endpoint_scale])?;
    let endpoint = |index: usize| {
        let term = product(&[2_048_000, u128::from(F), successes[index]])?;
        let numerator = SignedMagnitude::from(base[index])
            .checked_mul(SignedMagnitude::new(false, endpoint_scale))
            .and_then(|base| base.checked_add(SignedMagnitude::new(false, term)))
            .map_err(|_| ARITHMETIC)?;
        numerator
            .rn(denominator)
            .and_then(SignedMagnitude::to_i128)
            .map_err(|_| ARITHMETIC)
    };
    let standard_error = ceilroot(variance);
    if standard_error > u128::from(u64::MAX) {
        return Err(ARITHMETIC);
    }
    Ok(OutcomeStatistics {
        outcome: PairedOutcome {
            before: endpoint(0)?,
            after: endpoint(1)?,
            standard_error,
            guards_pass,
        },
        weight_divisor: q,
        weighted_successes: successes,
        total_variance: variance,
    })
}

fn product(values: &[u128]) -> Result<u128, Error> {
    values.iter().try_fold(1u128, |total, factor| {
        total.checked_mul(*factor).ok_or(ARITHMETIC)
    })
}
