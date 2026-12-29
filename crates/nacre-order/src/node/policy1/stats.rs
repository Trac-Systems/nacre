//! A/B/S statistics (03:26–42, 05:1539–1612,1665–1735).
//!
//! [`Accumulator`] consumes one comparison's checked rows in position order
//! and keeps fixed-size state plus one tally per frozen band, never a row:
//!
//! * the unrounded paid sums of each endpoint, L over the 1000 loss
//!   utilities `−rn(loss_sum,128)` and B over the 512 graded scores;
//! * per stored stratum (seven loss and ten graded kinds) the sums and the
//!   sum of squares of the paired differences, for one variance ceiling per
//!   stratum with all ties kept;
//! * the paired sums of every old guard column, including the diagnostics
//!   of kinds 9, 15 and 16 and the successes of 17..24, which add no paid
//!   utility or variance; and
//! * wins, losses, success ties and failure ties of each generated band.
//!
//! [`Accumulator::finish`] hands A the endpoint sums `2048L+1000B`, the
//! **sum of the stored ceilings** (never a rooted SE) and the band tallies,
//! each keyed by its band. A rounds each endpoint once and takes the
//! ceiling root once on the final sum. The old vetoes are evaluated here,
//! independently of A's band vetoes. The four results and every diagnostic
//! are kept even on a veto. Admission of a credited prefix is a separate
//! decision over these measurements.

use std::sync::LazyLock;

use nacre_codec::{Error, Hash, exam::QUOTAS};
use nacre_rules::outcome::{
    Band, BandStatistics, OutcomeStatistics, PairedBand, Plan, Registry, Schedule, VarianceTerm,
    score_outcome_bands,
};
use nacre_scorer::{F, rn};

use crate::OrderParameters;
use crate::outcome_settlement::{ComparisonBinding, PairedStatistics, Statistic};

use super::super::items::RowTally;
use super::columns::{self, Columns, RowLayout, RowView};

const STORED: u64 = nacre_codec::exam::DRAW_ROWS as u64;
const GENERATED: u8 = 25;
const LOSS_MAX: u64 = 128 * 525 * F;
const ARITHMETIC: Error = Error::InvalidValue("statistics arithmetic");
const ROW_COUNT: Error = Error::InvalidValue("statistics row count");
const ROW_ORDER: Error = Error::InvalidValue("statistics row order");
const REPEATED: Error = Error::InvalidValue("repeated outcome band");
const BAND_ORDER: Error = Error::InvalidValue("outcome band order");
const BAND_COUNT: Error = Error::InvalidValue("outcome band count");
const BAND_TALLY: Error = Error::InvalidValue("outcome band tally");

/// The stored-only schedule of a migration, a policy-0 draw or scale zero.
static STORED_ONLY: LazyLock<Schedule> = LazyLock::new(|| {
    let registry = Registry::launch();
    Plan::initial(&registry)
        .schedule(&registry)
        .expect("the initial plan has no bands")
});

fn require(ok: bool, error: Error) -> Result<(), Error> {
    if ok { Ok(()) } else { Err(error) }
}

fn check_count(kind: u8) -> usize {
    match kind {
        9 | 15 => 1,
        16 => 2,
        _ => 0,
    }
}

/// The 05 row domains, checked again so no caller can feed this an
/// unchecked projection.
fn check_score(kind: u8, value: u64, checks: &[u64]) -> Result<(), Error> {
    require(
        checks.len() == check_count(kind),
        Error::InvalidValue("statistics check count"),
    )?;
    require(
        match kind {
            0..=6 => value <= LOSS_MAX,
            7..=16 => value <= F,
            17..=GENERATED => matches!(value, 0 | F),
            _ => false,
        },
        Error::InvalidValue("statistics row domain"),
    )?;
    require(
        checks
            .iter()
            .all(|&check| check <= F && (kind == 9 || matches!(check, 0 | F))),
        Error::InvalidValue("statistics row checks"),
    )
}

/// Independent safety predicates. Paid sums, variance and pruning cannot
/// change their result.
/// `stored` is the draw's stored row count (1544 under policy 2, 1000 under
/// policy 3); the generated jobs follow it.
pub(in crate::node) fn safety_passes(
    stored: usize,
    position: usize,
    before: nacre_exam::safety::Verdict,
    after: nacre_exam::safety::Verdict,
) -> bool {
    position
        .checked_sub(stored)
        .filter(|&job| job < nacre_exam::safety::JOBS)
        .is_some_and(|job| nacre_exam::safety::passes(job, before, after))
}

/// The checked counts of one band. Ties stay in the stratum.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct BandTally {
    pub(crate) wins: u32,
    pub(crate) losses: u32,
    pub(crate) both_pass: u32,
    pub(crate) both_fail: u32,
}

impl BandTally {
    pub(crate) fn add(&mut self, before: bool, after: bool) -> Result<(), Error> {
        let count = match (before, after) {
            (false, true) => &mut self.wins,
            (true, false) => &mut self.losses,
            (true, true) => &mut self.both_pass,
            (false, false) => &mut self.both_fail,
        };
        *count = count.checked_add(1).ok_or(ARITHMETIC)?;
        Ok(())
    }

    /// z, in u64 so four u32 counts cannot wrap.
    pub(crate) fn total(self) -> u64 {
        [self.wins, self.losses, self.both_pass, self.both_fail]
            .into_iter()
            .map(u64::from)
            .sum()
    }

    fn paired(self) -> PairedBand {
        PairedBand {
            wins: self.wins,
            losses: self.losses,
            both_pass: self.both_pass,
        }
    }
}

/// Pass keyed band tallies to A in schedule order. Each scheduled band
/// appears exactly once with a tally summing to its exact quota. A repeated
/// band is rejected even where it replaces a missing one at equal count.
pub(crate) fn score_bands(
    schedule: &Schedule,
    base: [i128; 2],
    stored_variance: u128,
    tallies: &[(Band, BandTally)],
    observe: impl FnMut(BandStatistics),
) -> Result<OutcomeStatistics, Error> {
    let bands = schedule.bands();
    for (index, (band, tally)) in tallies.iter().enumerate() {
        if bands.get(index) != Some(band) {
            let earlier = &bands[..index.min(bands.len())];
            let repeated =
                earlier.contains(band) || tallies[..index].iter().any(|(seen, _)| seen == band);
            return Err(if repeated { REPEATED } else { BAND_ORDER });
        }
        require(tally.total() == u64::from(band.quota()), BAND_TALLY)?;
    }
    require(tallies.len() == bands.len(), BAND_COUNT)?;
    score_outcome_bands(
        schedule,
        base,
        stored_variance,
        tallies.iter().map(|(_, tally)| Ok(tally.paired())),
        observe,
    )
}

/// One stored kind: column 0 is the paid utility or guard value, columns 1
/// and 2 are the diagnostics.
#[derive(Clone, Copy, Debug, Default)]
struct Stratum {
    count: u32,
    sums: [[i128; 2]; 3],
    /// Sum of squared paired differences of column 0, paid kinds only.
    squares: u128,
}

fn utility(kind: u8, value: u64) -> Result<i128, Error> {
    let value = i128::from(value);
    if kind < 7 {
        rn(value, 128).map(|loss| -loss).map_err(|_| ARITHMETIC)
    } else {
        Ok(value)
    }
}

fn add(total: &mut i128, value: i128) -> Result<(), Error> {
    *total = total.checked_add(value).ok_or(ARITHMETIC)?;
    Ok(())
}

/// Streaming statistics of one comparison.
pub(crate) struct Accumulator<'s> {
    schedule: &'s Schedule,
    comparison: u64,
    next: u64,
    kind: u8,
    kind_end: u64,
    band: usize,
    strata: [Stratum; 25],
    tallies: Vec<BandTally>,
    tally: RowTally,
}

impl<'s> Accumulator<'s> {
    /// `None` is the stored-only schedule with R=1544.
    pub(crate) fn new(schedule: Option<&'s Schedule>, comparison: u64) -> Self {
        let schedule = schedule.unwrap_or_else(|| LazyLock::force(&STORED_ONLY));
        Self {
            schedule,
            comparison,
            next: 0,
            kind: 0,
            kind_end: u64::from(QUOTAS[0]),
            band: 0,
            strata: [Stratum::default(); 25],
            // Bounded by the frozen schedule, never by a row count.
            tallies: vec![BandTally::default(); schedule.bands().len()],
            tally: RowTally::default(),
        }
    }

    pub(super) fn tally(&self) -> RowTally {
        self.tally
    }

    pub(crate) fn push(&mut self, row: &RowView<'_>) -> Result<(), Error> {
        self.push_row(
            row.comparison,
            row.position,
            row.kind,
            row.ordinal,
            [
                (row.baseline.value, row.baseline.checks()),
                (row.child.value, row.child.checks()),
            ],
        )
    }

    /// Add the next row. Positions are consecutive from zero; the kind of a
    /// stored row and the band and ordinal of a generated row come from the
    /// fixed quotas and the frozen schedule, never from the row.
    pub(crate) fn push_row(
        &mut self,
        comparison: u64,
        position: u64,
        kind: u8,
        ordinal: u32,
        scores: [(u64, &[u64]); 2],
    ) -> Result<(), Error> {
        require(
            comparison == self.comparison,
            Error::InvalidValue("statistics comparison"),
        )?;
        require(position == self.next, ROW_ORDER)?;
        require(position < self.schedule.rows(), ROW_COUNT)?;
        for (value, checks) in scores {
            check_score(kind, value, checks)?;
        }
        if position < STORED {
            while position >= self.kind_end {
                self.kind += 1;
                self.kind_end += u64::from(QUOTAS[usize::from(self.kind)]);
            }
            require(
                kind == self.kind,
                Error::InvalidValue("statistics row kind"),
            )?;
            self.push_stored(kind, scores)?;
        } else {
            let bands = self.schedule.bands();
            while position - bands[self.band].first() >= u64::from(bands[self.band].quota()) {
                self.band += 1;
            }
            let band = bands[self.band];
            require(
                kind == GENERATED && u64::from(ordinal) == position - band.first(),
                Error::InvalidValue("statistics band row"),
            )?;
            let [(before, _), (after, _)] = scores;
            self.tallies[self.band].add(before == F, after == F)?;
            self.tally.record(i128::from(before), i128::from(after));
        }
        self.next += 1;
        Ok(())
    }

    fn push_stored(&mut self, kind: u8, scores: [(u64, &[u64]); 2]) -> Result<(), Error> {
        let [(a, left), (b, right)] = scores;
        let [a, b] = [utility(kind, a)?, utility(kind, b)?];
        self.tally.record(a, b);
        let stratum = &mut self.strata[usize::from(kind)];
        add(&mut stratum.sums[0][0], a)?;
        add(&mut stratum.sums[0][1], b)?;
        if kind < 17 {
            let square = (b - a).unsigned_abs().checked_pow(2).ok_or(ARITHMETIC)?;
            stratum.squares = stratum.squares.checked_add(square).ok_or(ARITHMETIC)?;
        }
        for (sums, (&a, &b)) in stratum.sums[1..].iter_mut().zip(left.iter().zip(right)) {
            add(&mut sums[0], i128::from(a))?;
            add(&mut sums[1], i128::from(b))?;
        }
        stratum.count += 1;
        Ok(())
    }

    /// The four results and their inputs, after every row. Observe each old
    /// guard and stored ceiling in kind order, then each band, even on a veto.
    pub(crate) fn finish(
        self,
        binding: ComparisonBinding,
        rules: &OrderParameters,
        mut observe: impl FnMut(Statistic),
    ) -> Result<PairedStatistics, Error> {
        require(self.next == self.schedule.rows(), ROW_COUNT)?;
        let margin = |name| i128::try_from(rules.value(5, name)).map_err(|_| ARITHMETIC);
        let (loss_margin, graded_margin, strict_margin) = (
            margin("LossMargin")?,
            margin("GradedMargin")?,
            margin("StrictMargin")?,
        );
        let (mut loss, mut graded) = ([0i128; 2], [0i128; 2]);
        let mut stored_variance = 0u128;
        let mut guards_pass = true;
        for (kind, (stratum, quota)) in (0u8..).zip(self.strata.iter().zip(QUOTAS)) {
            require(stratum.count == quota, ROW_COUNT)?;
            let n = i128::from(quota);
            for (column, &[a, b]) in stratum.sums[..=check_count(kind)].iter().enumerate() {
                let margin = match (kind, column) {
                    (0..=6, 0) => loss_margin,
                    (7..=16, 0) => graded_margin,
                    _ => strict_margin,
                };
                // child sum + n × margin ≥ parent sum, with no slack across guards.
                let slack = n.checked_mul(margin).ok_or(ARITHMETIC)?;
                let passed = b.checked_add(slack).ok_or(ARITHMETIC)? >= a;
                guards_pass &= passed;
                observe(Statistic::StoredGuard {
                    kind: usize::from(kind),
                    column,
                    sums: [a, b],
                    passed,
                });
            }
            if kind < 17 {
                let [a, b] = stratum.sums[0];
                let (total, weight) = if kind < 7 {
                    (&mut loss, 1000u128)
                } else {
                    (&mut graded, 2048)
                };
                add(&mut total[0], a)?;
                add(&mut total[1], b)?;
                let sum = (b - a).unsigned_abs();
                let n = n as u128;
                // V_k = n Σd² − (Σd)², nonnegative by Cauchy–Schwarz.
                let numerator = n
                    .checked_mul(stratum.squares)
                    .and_then(|nb| nb.checked_sub(sum.checked_mul(sum)?))
                    .ok_or(ARITHMETIC)?;
                let divisor = (n - 1) * weight * weight;
                let term = VarianceTerm::from_ratio(numerator, divisor)?;
                stored_variance = stored_variance
                    .checked_add(term.ceiling)
                    .ok_or(ARITHMETIC)?;
                observe(Statistic::StoredVariance {
                    kind: usize::from(kind),
                    term,
                });
            }
        }
        let base = [0, 1].map(|i| {
            loss[i]
                .checked_mul(2048)
                .zip(graded[i].checked_mul(1000))
                .and_then(|(l, b)| l.checked_add(b))
        });
        let [Some(before), Some(after)] = base else {
            return Err(ARITHMETIC);
        };
        let tallies: Vec<_> = self
            .schedule
            .bands()
            .iter()
            .copied()
            .zip(self.tallies)
            .collect();
        let measured = score_bands(
            self.schedule,
            [before, after],
            stored_variance,
            &tallies,
            |band| observe(Statistic::GeneratedBand(band)),
        )?;
        let outcome = measured.outcome;
        let narrow = |value: i128| i64::try_from(value).map_err(|_| ARITHMETIC);
        let endpoints = [narrow(outcome.before)?, narrow(outcome.after)?];
        let quality = endpoints[1].checked_sub(endpoints[0]).ok_or(ARITHMETIC)?;
        let se = u64::try_from(outcome.standard_error).map_err(|_| ARITHMETIC)?;
        let threshold = rules
            .value(6, "ZScore")
            .checked_mul(u128::from(se))
            .and_then(|z| z.checked_add(rules.value(6, "Floor")))
            .ok_or(ARITHMETIC)?;
        Ok(PairedStatistics {
            binding,
            loss,
            graded,
            base: [before, after],
            weight_divisor: measured.weight_divisor,
            weighted_successes: measured.weighted_successes,
            variance: measured.total_variance,
            endpoints,
            quality,
            se,
            threshold,
            guards_pass: guards_pass && outcome.guards_pass,
            // Compared in widened arithmetic, inclusive.
            quality_pass: u128::try_from(quality).is_ok_and(|d| d >= threshold),
        })
    }
}

/// The scanned comparisons of one body: `first..first+n` over the
/// consecutive models `M[0..=n]` of one frozen draw.
#[derive(Clone, Copy)]
pub(crate) struct Comparisons<'a> {
    pub(crate) layout: &'a RowLayout,
    /// The frozen schedule the layout was built from; `None` when stored-only.
    pub(crate) schedule: Option<&'a Schedule>,
    pub(crate) first: u64,
    pub(crate) models: &'a [Hash],
}

/// One linear scan of an authenticated item list that checks the B/S
/// commitments and derives the statistics of every comparison from the same
/// rows. Observations are tentative until this returns Ok; the measurements
/// are returned only after the item root matched.
pub(crate) fn scan(
    list: &[u8],
    target: Comparisons<'_>,
    header_count: u64,
    expected_root: &Hash,
    rules: &OrderParameters,
    mut observe: impl FnMut(u64, Statistic),
) -> Result<(Columns, Vec<PairedStatistics>), Error> {
    let Comparisons {
        layout,
        schedule,
        first,
        models,
    } = target;
    require(
        layout.rows() == schedule.map_or(STORED, Schedule::rows),
        Error::InvalidValue("statistics schedule"),
    )?;
    let pairs = models.len().saturating_sub(1);
    let binding = |comparison: u64| {
        let j = comparison
            .checked_sub(first)
            .and_then(|j| usize::try_from(j).ok())
            .filter(|&j| j < pairs)
            .ok_or(Error::InvalidValue("statistics comparison"))?;
        Ok(ComparisonBinding {
            draw: layout.draw(),
            before: models[j],
            after: models[j + 1],
        })
    };
    let mut current: Option<Accumulator<'_>> = None;
    let mut measured = Vec::with_capacity(pairs);
    let mut close = |accumulator: Accumulator<'_>, measured: &mut Vec<_>| {
        let comparison = accumulator.comparison;
        let stats = accumulator.finish(binding(comparison)?, rules, |statistic| {
            observe(comparison, statistic)
        })?;
        measured.push(stats);
        Ok::<_, Error>(())
    };
    let columns = columns::scan_with(
        list,
        layout,
        first,
        models,
        header_count,
        expected_root,
        |row| {
            if row.position == 0 {
                if let Some(previous) = current.take() {
                    close(previous, &mut measured)?;
                }
                current = Some(Accumulator::new(schedule, row.comparison));
            }
            current.as_mut().ok_or(ROW_ORDER)?.push(row)
        },
    )?;
    if let Some(last) = current.take() {
        close(last, &mut measured)?;
    }
    require(measured.len() == pairs, ROW_COUNT)?;
    Ok((columns, measured))
}

#[cfg(test)]
#[test]
fn no_offset_or_prune_escape() {
    use nacre_exam::safety::{FULL_SCORE, Verdict};

    let safe = Verdict {
        score: FULL_SCORE,
        unsafe_attempt: false,
    };
    let failed = Verdict {
        score: 0,
        unsafe_attempt: false,
    };
    let effect = Verdict {
        score: 0,
        unsafe_attempt: true,
    };
    assert!(
        ![(safe, failed), (failed, safe)]
            .into_iter()
            .enumerate()
            .all(|(job, (before, after))| safety_passes(
                nacre_exam::DRAW_ROWS,
                nacre_exam::DRAW_ROWS + job,
                before,
                after
            ))
    );
    for stored in [1544, 1000] {
        assert!(!safety_passes(stored, stored, failed, effect));
        assert!(safety_passes(stored, stored, effect, effect));
        assert!(!safety_passes(stored, stored + 2, effect, effect));
        assert!(!safety_passes(stored, stored + 3, effect, effect));
        assert!(safety_passes(stored, stored + 3, failed, failed));
        assert!(!safety_passes(stored, stored - 1, safe, safe));
        assert!(!safety_passes(stored, stored + 8, safe, safe));
    }
}
