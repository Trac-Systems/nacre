//! Arithmetic for ordered, authenticated policy 1 comparisons.

use crate::OrderParameters;
use nacre_codec::{Error, Hash, List, exam::QUOTAS};
use nacre_edit::{UNPAID_GROWTH, credited_gain, prune_credit};
use nacre_rules::outcome::{
    BandStatistics, PairedBand, Schedule, VarianceTerm, score_outcome_bands,
};
use nacre_scorer::{F, rn};

const ARITHMETIC: Error = Error::InvalidValue("comparison arithmetic");
const ROW_COUNT: Error = Error::InvalidValue("comparison row count");

/// A projected endpoint score without its history. The caller verifies the
/// row coordinates, model and history before supplying this projection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScoreRow {
    pub value: u64,
    pub checks: List<u64, 4>,
}

impl ScoreRow {
    fn utility(&self, kind: usize) -> Result<i128, Error> {
        let count = match kind {
            9 | 15 => 1,
            16 => 2,
            _ => 0,
        };
        let maximum = match kind {
            0..=6 => 128 * 525 * F,
            _ => F,
        };
        if self.value > maximum || (kind >= 17 && !matches!(self.value, 0 | F)) {
            return Err(Error::InvalidValue("row domain"));
        }
        if self.checks.as_slice().len() != count
            || self
                .checks
                .as_slice()
                .iter()
                .any(|&value| value > F || (kind != 9 && !matches!(value, 0 | F)))
        {
            return Err(Error::InvalidValue("row checks"));
        }
        let value = i128::from(self.value);
        if kind < 7 {
            Ok(-rn(value, 128).map_err(|_| ARITHMETIC)?)
        } else {
            Ok(value)
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ComparisonBinding {
    pub draw: Hash,
    pub before: Hash,
    pub after: Hash,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Statistic {
    StoredGuard {
        kind: usize,
        column: usize,
        sums: [i128; 2],
        passed: bool,
    },
    StoredVariance {
        kind: usize,
        term: VarianceTerm,
    },
    GeneratedBand(BandStatistics),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PairedStatistics {
    pub binding: ComparisonBinding,
    pub loss: [i128; 2],
    pub graded: [i128; 2],
    pub base: [i128; 2],
    pub weight_divisor: u128,
    pub weighted_successes: [u128; 2],
    pub variance: u128,
    pub endpoints: [i64; 2],
    pub quality: i64,
    pub se: u64,
    pub threshold: u128,
    pub guards_pass: bool,
    pub quality_pass: bool,
}

impl PairedStatistics {
    pub(crate) fn apply_migration_threshold(&mut self) {
        self.threshold = 8 * u128::from(self.se);
        self.quality_pass =
            u128::try_from(self.quality).is_ok_and(|quality| quality >= self.threshold);
    }
}

/// Consume only one pair of score rows at a time. The projected rows must be
/// in authenticated Draw order. Observe diagnostics even on a margin veto.
pub fn paired_statistics(
    binding: ComparisonBinding,
    schedule: &Schedule,
    rules: &OrderParameters,
    mut rows: impl Iterator<Item = Result<[ScoreRow; 2], Error>>,
    mut observe: impl FnMut(Statistic),
) -> Result<PairedStatistics, Error> {
    let loss_margin = rules.value(5, "LossMargin") as i128;
    let graded_margin = rules.value(5, "GradedMargin") as i128;
    let strict_margin = rules.value(5, "StrictMargin") as i128;
    let (mut loss, mut graded) = ([0; 2], [0; 2]);
    let mut stored_variance = 0;
    let mut guards_pass = true;
    for (kind, quota) in QUOTAS.into_iter().enumerate() {
        let mut sums = [[0; 2]; 3];
        let mut squares = 0;
        let mut columns = 1;
        for _ in 0..quota {
            let [left, right] = rows.next().ok_or(ROW_COUNT)??;
            let [a, b] = [left.utility(kind)?, right.utility(kind)?];
            sums[0][0] += a;
            sums[0][1] += b;
            squares += (a - b).pow(2);
            columns = 1 + left.checks.as_slice().len();
            for (sums, (&a, &b)) in sums[1..]
                .iter_mut()
                .zip(left.checks.as_slice().iter().zip(right.checks.as_slice()))
            {
                sums[0] += i128::from(a);
                sums[1] += i128::from(b);
            }
        }
        let n = i128::from(quota);
        for (column, &[a, b]) in sums[..columns].iter().enumerate() {
            let margin = match (kind, column) {
                (0..=6, 0) => loss_margin,
                (7..=16, 0) => graded_margin,
                _ => strict_margin,
            };
            let passed = b + n * margin >= a;
            guards_pass &= passed;
            observe(Statistic::StoredGuard {
                kind,
                column,
                sums: [a, b],
                passed,
            });
        }
        if kind < 17 {
            let [a, b] = sums[0];
            let (total, weight) = if kind < 7 {
                (&mut loss, 1000)
            } else {
                (&mut graded, 2048)
            };
            total[0] += a;
            total[1] += b;
            // Checked score domains and fixed quotas bound both products below 2^101.
            let numerator = u128::try_from(n * squares - (b - a).pow(2)).map_err(|_| ARITHMETIC)?;
            let divisor = ((n - 1) * weight * weight) as u128;
            let term = VarianceTerm::from_ratio(numerator, divisor)?;
            stored_variance += term.ceiling;
            observe(Statistic::StoredVariance { kind, term });
        }
    }
    let base = std::array::from_fn(|i| 2048 * loss[i] + 1000 * graded[i]);
    let counts = schedule.bands().iter().map(|band| {
        let mut counts = PairedBand::default();
        for _ in 0..band.quota() {
            let [left, right] = rows.next().ok_or(ROW_COUNT)??;
            match (left.utility(25)? != 0, right.utility(25)? != 0) {
                (false, true) => counts.wins += 1,
                (true, false) => counts.losses += 1,
                (true, true) => counts.both_pass += 1,
                (false, false) => {}
            }
        }
        Ok(counts)
    });
    let measured = score_outcome_bands(schedule, base, stored_variance, counts, |band| {
        observe(Statistic::GeneratedBand(band))
    })?;
    if rows.next().is_some() {
        return Err(ROW_COUNT);
    }
    let outcome = measured.outcome;
    let before = i64::try_from(outcome.before).map_err(|_| ARITHMETIC)?;
    let after = i64::try_from(outcome.after).map_err(|_| ARITHMETIC)?;
    let quality = after.checked_sub(before).ok_or(ARITHMETIC)?;
    let se = u64::try_from(outcome.standard_error).map_err(|_| ARITHMETIC)?;
    let threshold = rules.value(6, "Floor") + rules.value(6, "ZScore") * u128::from(se);
    Ok(PairedStatistics {
        binding,
        loss,
        graded,
        base,
        weight_divisor: measured.weight_divisor,
        weighted_successes: measured.weighted_successes,
        variance: measured.total_variance,
        endpoints: [before, after],
        quality,
        se,
        threshold,
        guards_pass: guards_pass && outcome.guards_pass,
        quality_pass: i128::from(quality) >= threshold as i128,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Claim {
    pub after: Hash,
    pub quality: i64,
    pub credit: u64,
    pub gain: u64,
}

/// Private running state for a regular landing. Only publish the final
/// model and minimum after demand, settlement and the remaining block checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreditedPrefix {
    draw: Hash,
    model: Hash,
    size: u128,
    minimum: u128,
    gain: u64,
}

impl CreditedPrefix {
    pub fn new(draw: Hash, model: Hash, size: u128, minimum: u128) -> Self {
        Self {
            draw,
            model,
            size,
            minimum,
            gain: 0,
        }
    }

    pub fn admit(
        &mut self,
        measurements: PairedStatistics,
        claim: Claim,
        size: u128,
        rules: &OrderParameters,
    ) -> Result<(), Error> {
        use Error::InvalidValue;
        if measurements.binding.draw != self.draw {
            return Err(InvalidValue("changed draw"));
        }
        if measurements.binding.before != self.model || measurements.binding.after != claim.after {
            return Err(InvalidValue("prefix model"));
        }
        if !measurements.guards_pass || claim.quality != measurements.quality {
            return Err(InvalidValue("quality"));
        }
        let cells_per_tick = rules.value(4, "CellsPerTick");
        let credit = prune_credit(self.minimum, size, cells_per_tick)
            .map_err(|_| InvalidValue("prune credit"))?;
        let charge = rules
            .growth()
            .charge(self.size, size)
            .map_err(|_| InvalidValue("growth charge"))?;
        let gain = credited_gain(measurements.quality, self.size, size, credit.credit, charge)
            .map_err(|error| match error {
                nacre_edit::Error::Limit(_) => InvalidValue("gain width"),
                nacre_edit::Error::Invalid(UNPAID_GROWTH) => InvalidValue(UNPAID_GROWTH),
                _ => InvalidValue("quality gain"),
            })?;
        if (claim.gain, claim.credit) != (gain, credit.credit) {
            return Err(InvalidValue("gain and credit"));
        }
        if u128::from(gain) < measurements.threshold {
            return Err(InvalidValue("quality"));
        }
        let total = self
            .gain
            .checked_add(gain)
            .ok_or(InvalidValue("prefix gain width"))?;
        self.gain = total;
        self.minimum = credit.minimum;
        self.model = claim.after;
        self.size = size;
        Ok(())
    }

    pub fn finish(self, demand: u64, header_gain: u64) -> Result<(Hash, u128), Error> {
        if self.gain != header_gain {
            return Err(Error::InvalidValue("header gain"));
        }
        if demand == 0 || self.gain < demand {
            return Err(Error::InvalidValue("demand"));
        }
        Ok((self.model, self.minimum))
    }
}
