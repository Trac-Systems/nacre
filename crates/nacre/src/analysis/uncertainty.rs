//! Evaluation sampling uncertainty over one independently frozen panel set.
//! Independent training runs are required to estimate training variation.
#![allow(
    dead_code,
    reason = "Some items await the decision table and reviewed audit input owners"
)]

use std::{
    cmp::Ordering,
    io,
    mem::size_of,
    num::NonZeroUsize,
    sync::atomic::{AtomicUsize, Ordering::Relaxed},
    thread,
};

use nacre_codec::Hash;
use nacre_host::{Budget as HostBudget, Request, Reservation};

use super::{
    BASE_PANELS_PER_PACK, DRAW_ROWS, Endpoint, F, FrozenPack, FrozenRow, LOSS_KINDS, MAX_LOSS_SUM,
    PairedRows, QUOTAS, RowKey, Score, TARGETS_PER_ROW,
    behavior::{Behavior, BehaviorResult},
    cost::Quantity,
};

const PAID: usize = LOSS_KINDS + 10;
const REPLICATES: usize = 10_000;
const MIN_PROJECTS: usize = 20;
const TARGET_SE: [f64; 2] = [0.001, 0.0025];
const DAY_NS: u64 = 86_400_000_000_000;

/// The empirical inverse CDF: one-based ranks ceil(n * 0.025) and
/// ceil(n * 0.975). Ties occupy separate ranks and there is no interpolation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum IntervalConvention {
    Percentile95,
}

impl IntervalConvention {
    fn ranks(self, n: usize) -> [usize; 2] {
        match self {
            // ceil(n * p / 40) - 1, expressed without multiplying n by p.
            Self::Percentile95 => [(n - 1) / 40, n - 1 - n / 40],
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Bootstrap {
    pub seed: u64,
    pub replicates: usize,
    pub interval: IntervalConvention,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Arm {
    Network,
    Control,
    /// The independent review found insufficient control support.
    SparseControl,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Comparison {
    pub arm: Hash,
    pub endpoints: [Endpoint; 2],
    pub role: Arm,
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum RateBasis {
    ElapsedNs([u64; 2]),
    AttemptedCompute([Option<Quantity>; 2]),
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum Contrast {
    Retention {
        midpoint: usize,
        final_gain: usize,
    },
    Rate {
        network: usize,
        control: usize,
        basis: RateBasis,
    },
}

/// The independent reviewer supplies the assignment identity and its frozen
/// pack rows, including guard families. Repeated occurrences of a project
/// must carry its same identity across all panels, arms and checkpoints.
pub(crate) struct Plan<'a> {
    pub assignment: Hash,
    pub packs: &'a [FrozenPack<'a>],
    pub comparisons: &'a [Comparison],
    pub contrasts: &'a [Contrast],
    /// The primary comparison used for the blinded precision targets.
    pub primary: usize,
    pub bootstrap: Bootstrap,
}

pub(crate) struct Input<'a, 'scores> {
    /// One already checked pair per frozen comparison. Missing pairs cannot
    /// be replaced with a reduced set of arms or checkpoints.
    pub pairs: &'a [Option<&'a PairedRows<Behavior<'scores>>>],
    pub run_complete: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Resource {
    Scratch,
    Draw,
    Sort,
    Workers,
}

#[derive(Debug)]
pub(crate) enum Error {
    Invalid(&'static str),
    Exhausted(Resource),
    Overflow,
    Allocate,
    Host(io::Error),
    Worker,
}

type Result<T> = std::result::Result<T, Error>;

/// A draw unit is one random word, including words rejected by index mapping.
/// Sort units are logical element steps, charged before each in-place sort.
pub(crate) struct Work {
    draws: AtomicUsize,
    sort: usize,
}

impl Work {
    pub(crate) fn new(draws: usize, sort: usize) -> Self {
        Self {
            draws: AtomicUsize::new(draws),
            sort,
        }
    }

    pub(crate) fn remaining(&self, resource: Resource) -> Option<usize> {
        match resource {
            Resource::Draw => Some(self.draws.load(Relaxed)),
            Resource::Sort => Some(self.sort),
            _ => None,
        }
    }

    fn sort(&mut self, n: usize, columns: usize) -> Result<()> {
        let levels = usize::BITS - n.saturating_sub(1).leading_zeros() + 1;
        let demand = product(product(n, levels as usize)?, columns)?;
        self.sort = self
            .sort
            .checked_sub(demand)
            .ok_or(Error::Exhausted(Resource::Sort))?;
        Ok(())
    }
}

/// Each replicate owns a deterministic SplitMix64 stream. The stream ID is
/// its frozen zero-based ordinal. Index rejection avoids modulo bias, and
/// changing work partitioning cannot change the stream or accumulation order.
struct IndexStream(u64);

impl IndexStream {
    fn new(seed: u64, replicate: usize) -> Self {
        Self(mix(seed.wrapping_add(replicate as u64)))
    }

    fn next(&mut self, projects: usize, work: &Work) -> Result<usize> {
        let bound = projects as u64;
        let threshold = bound.wrapping_neg() % bound;
        loop {
            work.draws
                .try_update(Relaxed, Relaxed, |left| left.checked_sub(1))
                .map_err(|_| Error::Exhausted(Resource::Draw))?;
            self.0 = self.0.wrapping_add(0x9e3779b97f4a7c15);
            let word = mix(self.0);
            if word >= threshold {
                return Ok((word % bound) as usize);
            }
        }
    }
}

fn mix(mut word: u64) -> u64 {
    word = (word ^ (word >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
    word = (word ^ (word >> 27)).wrapping_mul(0x94d049bb133111eb);
    word ^ (word >> 31)
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(crate) struct Coverage {
    pub projects: usize,
    pub families: usize,
    pub largest_project: Option<Hash>,
    pub largest_families: usize,
}

impl Coverage {
    fn add(&mut self, project: Hash, size: usize) {
        self.projects += 1;
        self.families += size;
        if size > self.largest_families {
            self.largest_project = Some(project);
            self.largest_families = size;
        }
    }

    pub(crate) fn largest_share(self) -> Option<f64> {
        (self.families != 0).then(|| self.largest_families as f64 / self.families as f64)
    }

    fn concentrated(self) -> bool {
        self.largest_families as u128 * 5 > self.families as u128
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Findings {
    pub too_few_projects: bool,
    pub concentrated: bool,
    pub above_target_se: bool,
    pub empty_paid_stratum: bool,
    pub unstable_replicates: usize,
    pub sparse_controls: bool,
    pub missing_endpoints: bool,
    pub undefined_rates: bool,
    pub incomplete_run: bool,
}

impl Findings {
    pub(crate) fn underpowered(self) -> bool {
        self.too_few_projects || self.concentrated || self.above_target_se
    }

    pub(crate) fn inconclusive(self) -> bool {
        self.empty_paid_stratum
            || self.unstable_replicates != 0
            || self.sparse_controls
            || self.missing_endpoints
            || self.undefined_rates
            || self.incomplete_run
    }
}

/// Loss reduction in nats per target, graded increase in probability-score
/// units, and their combined effect (loss + grade / 4), in that order.
pub(crate) type Effects = [f64; 3];

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct Interval {
    pub standard_deviation: f64,
    pub bounds: [f64; 2],
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(crate) struct Estimate {
    pub effect: Option<Effects>,
    pub intervals: Option<[Interval; 3]>,
    /// For retention, which point midpoint gains are positive. The contrast
    /// itself remains linear in every replicate, including negative draws.
    pub positive_midpoint: Option<[bool; 3]>,
}

#[derive(Debug, PartialEq)]
pub(crate) struct EvaluationUncertainty<'a> {
    pub assignment: Hash,
    pub bootstrap: Bootstrap,
    pub coverage: Coverage,
    pub kinds: [Coverage; QUOTAS.len()],
    pub findings: Findings,
    /// Effects, then contrasts, both in frozen order.
    pub estimates: &'a [Estimate],
    pub projects: &'a [Hash],
    /// Project-major. An entry is absent if deletion empties a paid stratum
    /// or if the effect or contrast itself is unavailable.
    pub leave_one_out: &'a [Option<Effects>],
    pub completed_replicates: usize,
    pub scratch_bytes: usize,
}

impl EvaluationUncertainty<'_> {
    /// Change from the full estimate after deleting the specified project.
    pub(crate) fn influence(&self, project: usize, outcome: usize) -> Option<Effects> {
        self.projects.get(project)?;
        let full = self.estimates.get(outcome)?.effect?;
        let without = self.leave_one_out[project * self.estimates.len() + outcome]?;
        Some(std::array::from_fn(|i| without[i] - full[i]))
    }
}

#[derive(Clone, Copy)]
struct Family<'a> {
    frozen: &'a FrozenRow,
    index: usize,
}

#[derive(Clone, Copy)]
struct Group {
    project: usize,
    kind: usize,
    families: usize,
}

#[derive(Clone, Copy)]
struct Projection {
    columns: [usize; 2],
    divisors: Option<[Quantity; 2]>,
    retention: bool,
}

impl Projection {
    fn apply(self, weights: &StratumWeights, totals: &[Sums]) -> Effects {
        let Some([a, b]) = self.divisors else {
            return [f64::NAN; 3];
        };
        let [left, right] = self.columns.map(|i| weights.numerators(&totals[i]));
        // A/a - 4B/(5b), with a and b themselves exact ratios.
        let denominator = weights
            .denominator
            .scaled(5)
            .scaled(a.numerator)
            .scaled(b.numerator);
        let contrast = std::array::from_fn(|i| {
            left[i]
                .scaled(5)
                .scaled(a.denominator)
                .scaled(b.numerator)
                .add(
                    right[i]
                        .scaled(4)
                        .scaled(b.denominator)
                        .scaled(a.numerator)
                        .negated(),
                )
        });
        effect(contrast, &denominator)
    }
}

#[derive(Default)]
struct Layout(usize);

impl Layout {
    fn add<T>(&mut self, len: usize) -> Result<()> {
        self.0 = sum(self.0, vector_bytes::<T>(len)?)?;
        Ok(())
    }
}

fn sum(a: usize, b: usize) -> Result<usize> {
    a.checked_add(b).ok_or(Error::Overflow)
}

fn product(a: usize, b: usize) -> Result<usize> {
    a.checked_mul(b).ok_or(Error::Overflow)
}

fn vector_bytes<T>(len: usize) -> Result<usize> {
    product(size_of::<T>(), len)?
        .try_into()
        .map(|bytes: isize| bytes as usize)
        .map_err(|_| Error::Overflow)
}

fn reserved_vec<T>(len: usize) -> Result<Vec<T>> {
    let mut vec = Vec::new();
    vec.try_reserve_exact(len).map_err(|_| Error::Allocate)?;
    // Every caller has admitted this capacity before allocating or growing.
    // Reject a capacity outside the reservation before writing to the buffer.
    if vec.capacity() != len {
        return Err(Error::Allocate);
    }
    Ok(vec)
}

fn filled_vec<T: Clone>(len: usize, value: T) -> Result<Vec<T>> {
    let mut vec = reserved_vec(len)?;
    vec.resize(len, value);
    Ok(vec)
}

fn admit(host: &HostBudget, bytes: usize, workers: NonZeroUsize) -> Result<Reservation> {
    let request = Request {
        fixed_bytes: u64::try_from(bytes).map_err(|_| Error::Overflow)?,
        setup_bytes: 0,
        workers,
        max_buffers: 0,
        bytes_per_buffer: 0,
    };
    let grant = host
        .try_reserve_with_status(&request)
        .map_err(Error::Host)?
        .map_err(|kind| match kind {
            io::ErrorKind::OutOfMemory => Error::Exhausted(Resource::Scratch),
            io::ErrorKind::ResourceBusy => Error::Exhausted(Resource::Workers),
            _ => Error::Host(kind.into()),
        })?;
    if grant.workers() != workers.get() {
        return Err(Error::Exhausted(Resource::Workers));
    }
    Ok(grant)
}

fn panel_count(actual: usize, additional: usize) -> Result<()> {
    if actual != sum(BASE_PANELS_PER_PACK, additional)? {
        return Err(Error::Invalid("complete quota panel count"));
    }
    Ok(())
}

fn frozen_rows<'a>(plan: &Plan<'a>) -> impl Iterator<Item = (RowKey, &'a FrozenRow)> {
    plan.packs.iter().flat_map(|pack| {
        pack.panels.iter().flat_map(|panel| {
            panel.rows.iter().map(|row| {
                (
                    RowKey {
                        pack: pack.id,
                        panel: panel.id,
                        draw: panel.draw,
                        kind: row.kind,
                        ordinal: row.ordinal,
                        family: row.family,
                    },
                    row,
                )
            })
        })
    })
}

fn validate(plan: &Plan<'_>, input: &Input<'_, '_>) -> Result<usize> {
    if plan.bootstrap.replicates != REPLICATES {
        return Err(Error::Invalid("planned replicates"));
    }
    if plan.primary >= plan.comparisons.len() || input.pairs.len() != plan.comparisons.len() {
        return Err(Error::Invalid("comparison coverage"));
    }
    let mut panels = 0;
    for pack in plan.packs {
        panel_count(pack.panels.len(), pack.additional_panels)?;
        panels = sum(panels, pack.panels.len())?;
        for panel in pack.panels {
            if panel.rows.len() != DRAW_ROWS {
                return Err(Error::Invalid("complete quota panel rows"));
            }
            let mut rows = panel.rows.iter();
            for (kind, quota) in QUOTAS.into_iter().enumerate() {
                if !rows
                    .by_ref()
                    .take(quota as usize)
                    .all(|row| usize::from(row.kind) == kind)
                {
                    return Err(Error::Invalid("frozen kind quotas or order"));
                }
            }
        }
    }
    let len = product(panels, DRAW_ROWS)?;
    for (comparison, paired) in plan.comparisons.iter().zip(input.pairs) {
        if comparison.endpoints[0].checkpoint == comparison.endpoints[1].checkpoint {
            return Err(Error::Invalid("repeated checkpoint"));
        }
        let Some(paired) = paired else { continue };
        if (paired.arm, paired.endpoints, paired.rows().len())
            != (comparison.arm, comparison.endpoints, len)
        {
            return Err(Error::Invalid("frozen arm, endpoints or row count"));
        }
        for (pair, (key, frozen)) in paired.rows().iter().zip(frozen_rows(plan)) {
            if pair.key != key || pair.project != frozen.project {
                return Err(Error::Invalid("frozen row or project assignment"));
            }
        }
    }
    Ok(len)
}

fn projection(plan: &Plan<'_>, input: &Input<'_, '_>, contrast: Contrast) -> Result<Projection> {
    let comparison = |i| {
        plan.comparisons
            .get(i)
            .ok_or(Error::Invalid("contrast comparison"))
    };
    match contrast {
        Contrast::Retention {
            midpoint,
            final_gain,
        } => {
            let (mid, end) = (comparison(midpoint)?, comparison(final_gain)?);
            if mid.arm != end.arm
                || mid.endpoints[0] != end.endpoints[0]
                || mid.endpoints[1].checkpoint == end.endpoints[1].checkpoint
            {
                return Err(Error::Invalid("retention endpoints"));
            }
            if let (Some(mid), Some(end)) = (input.pairs[midpoint], input.pairs[final_gain])
                && !mid
                    .rows()
                    .iter()
                    .zip(end.rows())
                    .all(|(m, f)| m.scores()[0] == f.scores()[0])
            {
                return Err(Error::Invalid("retention baseline rows"));
            }
            Ok(Projection {
                columns: [final_gain, midpoint],
                divisors: Some(
                    [Quantity {
                        numerator: 1,
                        denominator: 1,
                    }; 2],
                ),
                retention: true,
            })
        }
        Contrast::Rate {
            network,
            control,
            basis,
        } => {
            let (run, baseline) = (comparison(network)?, comparison(control)?);
            if run.arm == baseline.arm || run.role != Arm::Network || baseline.role == Arm::Network
            {
                return Err(Error::Invalid("rate arms"));
            }
            let [a, b] = match basis {
                RateBasis::ElapsedNs(ns) => ns.map(|ns| {
                    Some(Quantity {
                        numerator: u128::from(ns),
                        denominator: u128::from(DAY_NS),
                    })
                }),
                RateBasis::AttemptedCompute(equivalents) => equivalents,
            };
            let divisors = a.zip(b).and_then(|(a, b)| {
                [a, b]
                    .iter()
                    .all(|q| q.numerator != 0 && q.denominator != 0)
                    .then_some([a, b])
            });
            Ok(Projection {
                columns: [network, control],
                divisors,
                retention: false,
            })
        }
    }
}

fn difference(scores: [Score<Behavior<'_>>; 2], kind: usize) -> Result<i128> {
    match scores {
        [
            Score::Loss {
                targets: a,
                sum: before,
            },
            Score::Loss {
                targets: b,
                sum: after,
            },
        ] if kind < LOSS_KINDS
            && a == TARGETS_PER_ROW
            && b == TARGETS_PER_ROW
            && before <= MAX_LOSS_SUM
            && after <= MAX_LOSS_SUM =>
        {
            Ok(i128::from(before) - i128::from(after))
        }
        [Score::Behavior(before), Score::Behavior(after)] if (LOSS_KINDS..PAID).contains(&kind) => {
            match (before.result, after.result) {
                (
                    BehaviorResult::Graded { value: before, .. },
                    BehaviorResult::Graded { value: after, .. },
                ) if before <= F && after <= F => Ok(i128::from(after) - i128::from(before)),
                _ => Err(Error::Invalid("checked graded row")),
            }
        }
        _ => Err(Error::Invalid("checked paid row")),
    }
}

struct Data<'a> {
    groups: &'a [Group],
    ticks: &'a [i128],
    columns: usize,
    projections: &'a [Projection],
}

type Counts = [usize; QUOTAS.len()];
type Sums = [i128; PAID];

// A common stratum denominator contains at most one usize factor per paid
// kind. A numerator adds one tick total and at most two u128 rate factors.
// Beyond those factors, 64 bits cover the quota and unit scales, addition
// across strata and arms, and 53 bits normalize the reporting significand.
// This sizes arithmetic from the input types and schema, independent of the
// number of panels, projects or comparisons a caller can admit.
const WIDE_WORDS: usize =
    (PAID * usize::BITS as usize + 3 * u128::BITS as usize + 64 + 53).div_ceil(u64::BITS as usize);

#[derive(Clone, Copy)]
struct Wide {
    words: [u64; WIDE_WORDS],
    len: usize,
}

impl Wide {
    const ZERO: Self = Self {
        words: [0; WIDE_WORDS],
        len: 0,
    };

    fn from_word(word: u64) -> Self {
        let mut value = Self::ZERO;
        value.words[0] = word;
        value.len = usize::from(word != 0);
        value
    }

    fn cmp(&self, rhs: &Self) -> Ordering {
        self.len.cmp(&rhs.len).then_with(|| {
            self.words[..self.len]
                .iter()
                .rev()
                .cmp(rhs.words[..rhs.len].iter().rev())
        })
    }

    fn bits(&self) -> usize {
        self.len * 64 - self.words[self.len - 1].leading_zeros() as usize
    }

    fn add_product(&mut self, rhs: &Self, factor: u64, offset: usize) {
        if factor == 0 || rhs.len == 0 {
            return;
        }
        let mut carry = 0;
        for (i, &word) in rhs.words[..rhs.len].iter().enumerate() {
            let dst = &mut self.words[i + offset];
            let next = u128::from(word) * u128::from(factor) + u128::from(*dst) + carry;
            *dst = next as u64;
            carry = next >> 64;
        }
        let mut end = offset + rhs.len;
        while carry != 0 {
            let next = u128::from(self.words[end]) + carry;
            self.words[end] = next as u64;
            carry = next >> 64;
            end += 1;
        }
        self.len = self.len.max(end);
    }

    fn add_scaled(&mut self, rhs: &Self, factor: u128) {
        self.add_product(rhs, factor as u64, 0);
        self.add_product(rhs, (factor >> 64) as u64, 1);
    }

    fn scaled(&self, factor: u128) -> Self {
        let mut result = Self::ZERO;
        result.add_scaled(self, factor);
        result
    }

    fn div_word(mut self, divisor: u64) -> Self {
        let mut remainder = 0;
        for word in self.words[..self.len].iter_mut().rev() {
            let dividend = (remainder << 64) | u128::from(*word);
            *word = (dividend / u128::from(divisor)) as u64;
            remainder = dividend % u128::from(divisor);
        }
        debug_assert_eq!(remainder, 0);
        self.trim();
        self
    }

    fn subtract(mut self, rhs: &Self) -> Self {
        let mut borrow = false;
        for (word, &other) in self.words[..self.len].iter_mut().zip(&rhs.words) {
            let (difference, next_borrow) = word.borrowing_sub(other, borrow);
            *word = difference;
            borrow = next_borrow;
        }
        debug_assert!(!borrow);
        self.trim();
        self
    }

    fn trim(&mut self) {
        self.len = self.words[..self.len]
            .iter()
            .rposition(|&word| word != 0)
            .map_or(0, |i| i + 1);
    }

    fn shifted(&self, bits: usize) -> Self {
        let mut result = Self::ZERO;
        let offset = bits / 64;
        let shift = bits % 64;
        let mut carry = 0;
        for (i, &word) in self.words[..self.len].iter().enumerate() {
            let shifted = u128::from(word) << shift;
            result.words[offset + i] = shifted as u64 | carry;
            carry = (shifted >> 64) as u64;
        }
        result.len = offset + self.len;
        if carry != 0 {
            result.words[result.len] = carry;
            result.len += 1;
        }
        result
    }

    fn shifted_low(&self, bits: usize) -> u128 {
        let offset = bits / 64;
        let shift = bits % 64;
        let word = |i| u128::from(self.words.get(i).copied().unwrap_or(0));
        let low = word(offset) | (word(offset + 1) << 64);
        if shift == 0 {
            low
        } else {
            (low >> shift) | (word(offset + 2) << (128 - shift))
        }
    }

    /// Round toward zero on a common binary grid so sorting the magnitudes
    /// gives the reported value of the exact rank. Preserve the sign even
    /// when a nonzero ratio is smaller than the least subnormal.
    fn ratio(&self, denominator: &Self) -> f64 {
        if self.len == 0 {
            return 0.0;
        }
        let mut exponent = self.bits() as i32 - denominator.bits() as i32;
        let order = if exponent >= 0 {
            self.cmp(&denominator.shifted(exponent as usize))
        } else {
            self.shifted((-exponent) as usize).cmp(denominator)
        };
        exponent -= i32::from(order.is_lt());
        if exponent < -1074 {
            return f64::from_bits(1);
        }
        let exponent = exponent.max(-1022);
        let shift = 52 - exponent;
        let (dividend, divisor) = if shift >= 0 {
            (self.shifted(shift as usize), *denominator)
        } else {
            (*self, denominator.shifted((-shift) as usize))
        };
        // With the top 64 divisor bits, truncation overestimates this
        // <2^53 quotient by at most one. Check against the full divisor.
        let skip = divisor.bits().saturating_sub(64);
        let guess = (dividend.shifted_low(skip) / divisor.shifted_low(skip)) as u64;
        let significand =
            guess - u64::from(divisor.scaled(u128::from(guess)).cmp(&dividend).is_gt());
        f64::from_bits((((exponent + 1022) as u64) << 52) + significand)
    }
}

#[derive(Clone, Copy)]
struct Signed {
    magnitude: Wide,
    negative: bool,
}

impl Signed {
    fn is_positive(self) -> bool {
        !self.negative && self.magnitude.len != 0
    }

    fn difference(positive: Wide, negative: Wide) -> Self {
        let is_negative = positive.cmp(&negative).is_lt();
        let magnitude = if is_negative {
            negative.subtract(&positive)
        } else {
            positive.subtract(&negative)
        };
        Self {
            magnitude,
            negative: is_negative,
        }
    }

    fn negated(self) -> Self {
        Self {
            negative: !self.negative,
            ..self
        }
    }

    fn scaled(self, factor: u128) -> Self {
        Self {
            magnitude: self.magnitude.scaled(factor),
            ..self
        }
    }

    fn add(self, rhs: Self) -> Self {
        match (self.negative, rhs.negative) {
            (false, true) => Self::difference(self.magnitude, rhs.magnitude),
            (true, false) => Self::difference(rhs.magnitude, self.magnitude),
            _ => {
                let mut magnitude = self.magnitude;
                magnitude.add_product(&rhs.magnitude, 1, 0);
                Self { magnitude, ..self }
            }
        }
    }

    fn ratio(self, denominator: &Wide) -> f64 {
        let value = self.magnitude.ratio(denominator);
        if self.negative && value != 0.0 {
            -value
        } else {
            value
        }
    }
}

struct StratumWeights {
    weights: [Wide; PAID],
    denominator: Wide,
}

impl StratumWeights {
    fn new(counts: &Counts) -> Option<Self> {
        if counts[..PAID].contains(&0) {
            return None;
        }
        // The shared denominator normalizes loss and one quarter of grade.
        // Using the sample's actual counts restores the fixed quota weights.
        let common = counts[..PAID]
            .iter()
            .fold(Wide::from_word(1), |p, &n| p.scaled(n as u128));
        let loss_unit = TARGETS_PER_ROW as u128 * LOSS_QUOTA;
        let grade_unit = 4 * GRADE_QUOTA;
        let weights = std::array::from_fn(|k| {
            let unit = if k < LOSS_KINDS {
                grade_unit
            } else {
                loss_unit
            };
            common
                .div_word(counts[k] as u64)
                .scaled(unit * u128::from(QUOTAS[k]))
        });
        let denominator = common.scaled(loss_unit * grade_unit * u128::from(F));
        Some(Self {
            weights,
            denominator,
        })
    }

    fn numerators(&self, ticks: &Sums) -> [Signed; 2] {
        let mut terms = [[Wide::ZERO; 2]; 2];
        for (k, (&total, weight)) in ticks.iter().zip(&self.weights).enumerate() {
            terms[usize::from(k >= LOSS_KINDS)][usize::from(total < 0)]
                .add_scaled(weight, total.unsigned_abs());
        }
        terms.map(|[positive, negative]| Signed::difference(positive, negative))
    }
}

fn effect([loss, quarter_grade]: [Signed; 2], denominator: &Wide) -> Effects {
    [
        loss.ratio(denominator),
        quarter_grade.scaled(4).ratio(denominator),
        loss.add(quarter_grade).ratio(denominator),
    ]
}

impl Data<'_> {
    fn add(
        &self,
        group_index: usize,
        factor: usize,
        counts: &mut Counts,
        totals: &mut [Sums],
    ) -> Result<()> {
        let group = self.groups[group_index];
        if factor == 0 {
            return Ok(());
        }
        counts[group.kind] = sum(counts[group.kind], product(group.families, factor)?)?;
        if group.kind >= PAID {
            return Ok(());
        }
        let start = group_index * self.columns;
        for (total, &ticks) in totals
            .iter_mut()
            .zip(&self.ticks[start..start + self.columns])
        {
            let contribution = ticks.checked_mul(factor as i128).ok_or(Error::Overflow)?;
            total[group.kind] = total[group.kind]
                .checked_add(contribution)
                .ok_or(Error::Overflow)?;
        }
        Ok(())
    }

    fn estimate(
        &self,
        weights: Option<&StratumWeights>,
        totals: &[Sums],
        output: &mut [Effects],
    ) -> bool {
        let Some(weights) = weights else {
            output.fill([f64::NAN; 3]);
            return false;
        };
        let (effects, contrasts) = output.split_at_mut(self.columns);
        for (value, ticks) in effects.iter_mut().zip(totals) {
            *value = effect(weights.numerators(ticks), &weights.denominator);
        }
        for (effect, projection) in contrasts.iter_mut().zip(self.projections) {
            *effect = projection.apply(weights, totals);
        }
        true
    }

    fn replicate(
        &self,
        mut stream: IndexStream,
        work: &Work,
        weights: &mut [usize],
        totals: &mut [Sums],
        output: &mut [Effects],
    ) -> Result<bool> {
        weights.fill(0);
        let projects = weights.len();
        for _ in 0..projects {
            weights[stream.next(projects, work)?] += 1;
        }
        self.multiplicities(weights, totals, output)
    }

    fn multiplicities(
        &self,
        weights: &[usize],
        totals: &mut [Sums],
        output: &mut [Effects],
    ) -> Result<bool> {
        let counts = self.aggregate(weights, totals)?;
        Ok(self.estimate(StratumWeights::new(&counts).as_ref(), totals, output))
    }

    fn aggregate(&self, weights: &[usize], totals: &mut [Sums]) -> Result<Counts> {
        let mut counts = [0; QUOTAS.len()];
        totals.fill([0; PAID]);
        for (index, group) in self.groups.iter().enumerate() {
            self.add(index, weights[group.project], &mut counts, totals)?;
        }
        Ok(counts)
    }
}

const fn quota(start: usize, end: usize) -> u128 {
    let mut i = start;
    let mut total = 0;
    while i < end {
        total += QUOTAS[i] as u128;
        i += 1;
    }
    total
}

const LOSS_QUOTA: u128 = quota(0, LOSS_KINDS);
const GRADE_QUOTA: u128 = quota(LOSS_KINDS, PAID);

fn present(effect: Effects) -> Option<Effects> {
    effect[0].is_finite().then_some(effect)
}

fn above_target(loss: f64, grade: f64) -> bool {
    loss > TARGET_SE[0] || grade > TARGET_SE[1]
}

fn interval(column: &mut [f64], convention: IntervalConvention) -> Interval {
    // Welford variance in frozen replicate order, before rearranging for ranks.
    let mut mean = 0.0;
    let mut m2 = 0.0;
    for (i, &x) in column.iter().enumerate() {
        let before = x - mean;
        mean += before / (i + 1) as f64;
        m2 += before * (x - mean);
    }
    let standard_deviation = (m2 / (column.len() - 1) as f64).sqrt();
    let ranks = convention.ranks(column.len());
    column.sort_unstable_by(f64::total_cmp);
    Interval {
        standard_deviation,
        bounds: ranks.map(|i| column[i]),
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(field) => write!(out, "invalid evaluation uncertainty {field}"),
            Self::Exhausted(resource) => {
                write!(out, "evaluation uncertainty exhausted {resource:?}")
            }
            Self::Overflow => out.write_str("evaluation uncertainty arithmetic overflow"),
            Self::Allocate => out.write_str("evaluation uncertainty allocation failed"),
            Self::Host(error) => error.fmt(out),
            Self::Worker => out.write_str("evaluation uncertainty worker panicked"),
        }
    }
}

impl std::error::Error for Error {}

fn sample(
    bootstrap: Bootstrap,
    data: &Data<'_>,
    work: &Work,
    projects: usize,
    mut weights: &mut [usize],
    mut totals: &mut [Sums],
    mut samples: &mut [Effects],
) -> Result<()> {
    let columns = data.columns + data.projections.len();
    let workers = weights.len() / projects;
    let run = |start, weights: &mut [usize], totals: &mut [Sums], samples: &mut [Effects]| {
        for (i, output) in samples.chunks_exact_mut(columns).enumerate() {
            data.replicate(
                IndexStream::new(bootstrap.seed, start + i),
                work,
                weights,
                totals,
                output,
            )?;
        }
        Ok(())
    };
    if workers == 1 {
        return run(0, weights, totals, samples);
    }
    thread::scope(|scope| {
        let mut handles = reserved_vec(workers)?;
        let mut start = 0;
        let mut result = Ok(());
        for i in 0..workers {
            let count =
                bootstrap.replicates / workers + usize::from(i < bootstrap.replicates % workers);
            let weight_buffer = weights
                .split_off_mut(..projects)
                .expect("reserved worker weights");
            let total_buffer = totals
                .split_off_mut(..data.columns)
                .expect("reserved worker totals");
            let output = samples
                .split_off_mut(..count * columns)
                .expect("reserved replicate slots");
            let worker = thread::Builder::new().spawn_scoped(scope, move || {
                run(start, weight_buffer, total_buffer, output)
            });
            match worker {
                Ok(worker) => handles.push(worker),
                Err(error) => {
                    result = Err(Error::Host(error));
                    break;
                }
            }
            start += count;
        }
        for handle in handles {
            let joined = handle.join().unwrap_or(Err(Error::Worker));
            result = result.and(joined);
        }
        result
    })
}

fn influence(
    data: &Data<'_>,
    counts: &Counts,
    totals: &mut [Sums],
    values: &mut [Effects],
    output: &mut [Option<Effects>],
) {
    // For each deletion only the affected project's groups are subtracted
    // and restored. Guard families travel with their projects and remain
    // outside the paid effect and its veto rules.
    let mut index = 0;
    for (groups, destination) in data
        .groups
        .chunk_by(|a, b| a.project == b.project)
        .zip(output.chunks_exact_mut(values.len()))
    {
        let mut reduced_counts = *counts;
        for (group_index, group) in (index..).zip(groups) {
            reduced_counts[group.kind] -= group.families;
            if group.kind >= PAID {
                continue;
            }
            let start = group_index * data.columns;
            for (total, &ticks) in totals
                .iter_mut()
                .zip(&data.ticks[start..start + data.columns])
            {
                // Both totals are sums of addressable scored rows.
                total[group.kind] -= ticks;
            }
        }
        data.estimate(
            StratumWeights::new(&reduced_counts).as_ref(),
            totals,
            values,
        );
        for (destination, &value) in destination.iter_mut().zip(values.iter()) {
            *destination = present(value);
        }
        for (group_index, group) in (index..).zip(groups).filter(|(_, group)| group.kind < PAID) {
            let start = group_index * data.columns;
            for (total, &ticks) in totals
                .iter_mut()
                .zip(&data.ticks[start..start + data.columns])
            {
                total[group.kind] += ticks;
            }
        }
        index += groups.len();
    }
}

#[derive(Clone, Copy)]
struct Dimensions {
    projects: usize,
    groups: usize,
    comparisons: usize,
    contrasts: usize,
    replicates: usize,
    workers: usize,
}

impl Dimensions {
    fn layout(self) -> Result<Layout> {
        let mut layout = Layout::default();
        let outcomes = sum(self.comparisons, self.contrasts)?;
        layout.add::<Hash>(self.projects)?;
        layout.add::<Group>(self.groups)?;
        layout.add::<i128>(product(self.groups, self.comparisons)?)?;
        layout.add::<Projection>(self.contrasts)?;
        layout.add::<Estimate>(outcomes)?;
        layout.add::<Effects>(outcomes)?;
        layout.add::<Option<Effects>>(product(self.projects, outcomes)?)?;
        layout.add::<usize>(product(self.workers, self.projects)?)?;
        layout.add::<Sums>(product(self.workers, self.comparisons)?)?;
        layout.add::<Effects>(product(self.replicates, outcomes)?)?;
        layout.add::<f64>(self.replicates)?;
        if self.workers > 1 {
            layout.add::<thread::ScopedJoinHandle<'_, Result<()>>>(self.workers)?;
        }
        Ok(layout)
    }
}

/// The frozen manifest and the checked pairs remain caller-owned. Vector
/// storage and worker reservations live through the callback and are released
/// on success or error. Reached draw and sort work stays charged. A retry
/// starts from replicate zero with the same seed; no partial report escapes.
pub(crate) fn with_report<T>(
    plan: &Plan<'_>,
    input: &Input<'_, '_>,
    work: &mut Work,
    host: &HostBudget,
    workers: NonZeroUsize,
    report: impl FnOnce(EvaluationUncertainty<'_>) -> T,
) -> Result<T> {
    let len = validate(plan, input)?;
    let missing_endpoints = input.pairs.iter().any(Option::is_none);
    let replicates = if missing_endpoints || len == 0 {
        0
    } else {
        plan.bootstrap.replicates
    };
    let workers =
        NonZeroUsize::new(workers.get().min(replicates.max(1))).expect("positive worker count");
    let index_bytes = vector_bytes::<Family<'_>>(len)?;
    let mut order_grant = admit(host, index_bytes, workers)?;
    let _index_grant = order_grant.split(index_bytes as u64, 0);
    work.sort(len, 1)?;
    let mut order = reserved_vec(len)?;
    order.extend(
        frozen_rows(plan)
            .enumerate()
            .map(|(index, (_, frozen))| Family { frozen, index }),
    );
    order.sort_unstable_by_key(|family| (family.frozen.project, family.frozen.kind, family.index));
    drop(order_grant);

    let project_groups = || order.chunk_by(|a, b| a.frozen.project == b.frozen.project);
    let kind_groups = |families: &[Family<'_>]| {
        families
            .chunk_by(|a, b| a.frozen.kind == b.frozen.kind)
            .count()
    };
    let projects = project_groups().count();
    let groups = project_groups().map(kind_groups).sum();
    let mut findings = Findings {
        missing_endpoints,
        incomplete_run: !input.run_complete,
        sparse_controls: plan
            .comparisons
            .iter()
            .any(|c| c.role == Arm::SparseControl),
        empty_paid_stratum: projects == 0,
        ..Findings::default()
    };
    let dimensions = Dimensions {
        projects,
        groups,
        comparisons: plan.comparisons.len(),
        contrasts: plan.contrasts.len(),
        replicates,
        workers: workers.get(),
    };
    // At least one word is needed per draw. Rejected words are charged as
    // they are reached, so an exhausted attempt can be replayed from its seed.
    if work.draws.load(Relaxed) < product(replicates, projects)? {
        return Err(Error::Exhausted(Resource::Draw));
    }
    let layout = dimensions.layout()?;
    let scratch_bytes = sum(index_bytes, layout.0)?;
    let _grant = admit(host, layout.0, workers)?;
    let mut project_ids = reserved_vec(projects)?;
    let mut coverage = Coverage::default();
    let mut kinds = [Coverage::default(); QUOTAS.len()];
    let mut occupied = reserved_vec(groups)?;
    let mut ticks = reserved_vec(product(groups, dimensions.comparisons)?)?;
    for (project, families) in project_groups().enumerate() {
        let id = families[0].frozen.project;
        project_ids.push(id);
        coverage.add(id, families.len());
        for entries in families.chunk_by(|a, b| a.frozen.kind == b.frozen.kind) {
            let kind = usize::from(entries[0].frozen.kind);
            kinds[kind].add(id, entries.len());
            occupied.push(Group {
                project,
                kind,
                families: entries.len(),
            });
            for pair in input.pairs {
                let mut total = 0i128;
                if kind < PAID
                    && let Some(pair) = pair
                {
                    for entry in entries {
                        // Each score is bounded before any arithmetic.
                        total += difference(pair.rows()[entry.index].scores(), kind)?;
                    }
                }
                ticks.push(total);
            }
        }
    }
    let paid = &kinds[..PAID];
    findings.too_few_projects = paid.iter().any(|kind| kind.projects < MIN_PROJECTS);
    findings.concentrated = paid.iter().any(|kind| kind.concentrated());
    findings.empty_paid_stratum = paid.iter().any(|kind| kind.families == 0);

    let mut projections = reserved_vec(dimensions.contrasts)?;
    for &contrast in plan.contrasts {
        projections.push(projection(plan, input, contrast)?);
    }
    findings.undefined_rates = projections.iter().any(|p| p.divisors.is_none());
    let data = Data {
        groups: &occupied,
        ticks: &ticks,
        columns: dimensions.comparisons,
        projections: &projections,
    };
    let outcomes = sum(dimensions.comparisons, dimensions.contrasts)?;
    let mut estimates = filled_vec(outcomes, Estimate::default())?;
    let mut leave_one_out = filled_vec(product(projects, outcomes)?, None)?;
    if replicates != 0 {
        let mut weights = filled_vec(product(workers.get(), projects)?, 1)?;
        let mut totals = filled_vec(product(workers.get(), dimensions.comparisons)?, [0; PAID])?;
        let mut values = filled_vec(outcomes, [0.0; 3])?;
        let counts = data.aggregate(&weights[..projects], &mut totals[..data.columns])?;
        let point_weights = StratumWeights::new(&counts);
        data.estimate(point_weights.as_ref(), &totals[..data.columns], &mut values);
        for (estimate, &value) in estimates.iter_mut().zip(&values) {
            estimate.effect = present(value);
        }
        for (estimate, projection) in estimates[data.columns..].iter_mut().zip(&projections) {
            if projection.retention {
                estimate.positive_midpoint = Some(point_weights.as_ref().map_or([false; 3], |w| {
                    let [loss, grade] = w.numerators(&totals[projection.columns[1]]);
                    [loss, grade, loss.add(grade)].map(Signed::is_positive)
                }));
            }
        }
        influence(
            &data,
            &counts,
            &mut totals[..data.columns],
            &mut values,
            &mut leave_one_out,
        );
        let mut samples = filled_vec(product(replicates, outcomes)?, [f64::NAN; 3])?;
        sample(
            plan.bootstrap,
            &data,
            work,
            projects,
            &mut weights,
            &mut totals,
            &mut samples,
        )?;
        findings.unstable_replicates = samples
            .chunks_exact(outcomes)
            .filter(|row| row[0][0].is_nan())
            .count();
        if findings.unstable_replicates == 0 {
            let available = estimates
                .iter()
                .filter(|estimate| estimate.effect.is_some())
                .count();
            work.sort(replicates, product(available, 3)?)?;
            let mut column = filled_vec(replicates, 0.0)?;
            for (j, estimate) in estimates
                .iter_mut()
                .enumerate()
                .filter(|(_, e)| e.effect.is_some())
            {
                estimate.intervals = Some(std::array::from_fn(|component| {
                    for (dst, replicate) in column.iter_mut().zip(samples.chunks_exact(outcomes)) {
                        *dst = replicate[j][component];
                    }
                    interval(&mut column, plan.bootstrap.interval)
                }));
            }
            if let Some([loss, grade, _]) = estimates[plan.primary].intervals {
                findings.above_target_se =
                    above_target(loss.standard_deviation, grade.standard_deviation);
            }
        }
    }
    Ok(report(EvaluationUncertainty {
        assignment: plan.assignment,
        bootstrap: plan.bootstrap,
        coverage,
        kinds,
        findings,
        estimates: &estimates,
        projects: &project_ids,
        leave_one_out: &leave_one_out,
        completed_replicates: replicates,
        scratch_bytes,
    }))
}

#[cfg(test)]
pub(crate) mod fixture_checks {
    use super::*;

    const SEED: u64 = 91_823;

    fn close(actual: f64, expected: f64) {
        assert!((actual - expected).abs() <= 1e-14, "{actual} != {expected}");
    }

    pub(crate) fn multiplicities_and_replay() {
        let mut groups = Vec::new();
        let mut ticks = Vec::new();
        for project in 0..2 {
            for kind in 0..PAID {
                let families = if project == 1 && kind % 2 == 1 { 3 } else { 1 };
                groups.push(Group {
                    project,
                    kind,
                    families,
                });
                let unit = if kind < LOSS_KINDS {
                    i128::from(F) * i128::from(TARGETS_PER_ROW)
                } else {
                    i128::from(F)
                };
                let mid = unit * (1 + 2 * project as i128) * families as i128 / 8;
                ticks.extend([mid, 2 * mid, mid]);
            }
            groups.push(Group {
                project,
                kind: PAID,
                families: project + 1,
            });
            ticks.extend([0; 3]);
        }
        let projections = [
            Projection {
                columns: [1, 0],
                divisors: Some(
                    [Quantity {
                        numerator: 1,
                        denominator: 1,
                    }; 2],
                ),
                retention: true,
            },
            Projection {
                columns: [1, 2],
                divisors: Some([2, 1].map(|numerator| Quantity {
                    numerator,
                    denominator: 1,
                })),
                retention: false,
            },
        ];
        let data = Data {
            groups: &groups,
            ticks: &ticks,
            columns: 3,
            projections: &projections,
        };
        // AB and BA are distinct draws but share the same multiplicities.
        let mut distribution = [0.0; 4];
        for (i, (weights, loss, grade)) in [
            ([2, 0], 0.125, 0.125),
            ([1, 1], 0.27625, 0.28125),
            ([1, 1], 0.27625, 0.28125),
            ([0, 2], 0.375, 0.375),
        ]
        .into_iter()
        .enumerate()
        {
            let mut effects = [[0.0; 3]; 5];
            let counts = data.aggregate(&weights, &mut [[0; PAID]; 3]).unwrap();
            assert_eq!(counts[PAID], weights[0] + 2 * weights[1]);
            assert!(
                data.multiplicities(&weights, &mut [[0; PAID]; 3], &mut effects)
                    .unwrap()
            );
            for (j, component) in [loss, grade, loss + grade / 4.0].into_iter().enumerate() {
                for (effect, multiplier) in effects.iter().zip([1.0, 2.0, 1.0, 1.2, 0.2]) {
                    close(effect[j], multiplier * component);
                }
            }
            distribution[i] = effects[0][0];
        }
        let interval = interval(&mut distribution, IntervalConvention::Percentile95);
        assert_eq!(interval.bounds, [0.125, 0.375]);
        let mean = (0.125 + 2.0 * 0.27625 + 0.375) / 4.0;
        let variance = [0.125_f64, 0.27625, 0.27625, 0.375]
            .iter()
            .map(|x| (x - mean).powi(2))
            .sum::<f64>()
            / 3.0;
        close(interval.standard_deviation, variance.sqrt());

        let bootstrap = Bootstrap {
            seed: SEED,
            replicates: REPLICATES,
            interval: IntervalConvention::Percentile95,
        };
        let run = |workers: usize| {
            let mut sampled = vec![[f64::NAN; 3]; REPLICATES * 5];
            let work = Work::new(REPLICATES * 2, 0);
            sample(
                bootstrap,
                &data,
                &work,
                2,
                &mut vec![0; workers * 2],
                &mut vec![[0; PAID]; workers * 3],
                &mut sampled,
            )
            .unwrap();
            assert_eq!(work.remaining(Resource::Draw), Some(0));
            sampled
        };
        let serial = run(1);
        assert_eq!(serial, run(2));
        assert_eq!(serial, run(3));
        for (replicate, expected) in [
            (0, [5, 6, 1, 2, 6, 3, 0]),
            (1, [5, 2, 5, 0, 2, 3, 3]),
            (7, [3, 4, 1, 0, 5, 5, 6]),
            (9999, [6, 0, 2, 0, 3, 6, 6]),
        ] {
            let work = Work::new(7, 0);
            let mut stream = IndexStream::new(SEED, replicate);
            assert_eq!(
                std::array::from_fn::<_, 7, _>(|_| stream.next(7, &work).unwrap()),
                expected
            );
            assert!(matches!(
                stream.next(7, &work),
                Err(Error::Exhausted(Resource::Draw))
            ));
        }
    }

    pub(crate) fn numerical_boundaries() {
        exact_contrast_boundaries();
        let ranks = IntervalConvention::Percentile95.ranks(REPLICATES);
        assert_eq!(ranks, [249, 9749]);
        let mut ranked = (1..=10_000).rev().map(f64::from).collect::<Vec<_>>();
        let tails = interval(&mut ranked, IntervalConvention::Percentile95).bounds;
        for (rank, want) in ranks.into_iter().zip([250.0, 9750.0]) {
            assert_eq!(ranked[rank - 1..=rank + 1], [want - 1.0, want, want + 1.0]);
        }
        assert_eq!(tails, [250.0, 9750.0]);
        for target in 0..2 {
            for (value, underpowered) in [
                (TARGET_SE[target].next_down(), false),
                (TARGET_SE[target], false),
                (TARGET_SE[target].next_up(), true),
            ] {
                let mut se = [0.0; 2];
                se[target] = value;
                assert_eq!(above_target(se[0], se[1]), underpowered);
            }
        }

        let layout = Dimensions {
            projects: usize::MAX,
            groups: 1,
            comparisons: 2,
            contrasts: 0,
            replicates: 1,
            workers: 1,
        };
        assert!(matches!(layout.layout(), Err(Error::Overflow)));
        assert!(matches!(product(usize::MAX, 2), Err(Error::Overflow)));
        assert!(matches!(panel_count(0, usize::MAX), Err(Error::Overflow)));
        let mut work = Work::new(0, usize::MAX);
        assert!(matches!(work.sort(usize::MAX, 1), Err(Error::Overflow)));
        assert_eq!(work.remaining(Resource::Sort), Some(usize::MAX));
        let data = Data {
            groups: &[Group {
                project: 0,
                kind: 0,
                families: 2,
            }],
            ticks: &[i128::MAX],
            columns: 1,
            projections: &[],
        };
        assert!(matches!(
            data.add(0, usize::MAX, &mut [0; QUOTAS.len()], &mut [[0; PAID]]),
            Err(Error::Overflow)
        ));
        assert!(matches!(
            data.add(0, 2, &mut [0; QUOTAS.len()], &mut [[0; PAID]]),
            Err(Error::Overflow)
        ));

        if usize::BITS == 64 {
            let bound = usize::MAX / 2 + 2;
            let one = Work::new(1, 0);
            assert!(matches!(
                IndexStream::new(2, 0).next(bound, &one),
                Err(Error::Exhausted(Resource::Draw))
            ));
            assert_eq!(one.remaining(Resource::Draw), Some(0));
            let two = Work::new(2, 0);
            assert_eq!(
                IndexStream::new(2, 0).next(bound, &two).unwrap() as u64,
                7_281_357_885_678_180_532
            );
            assert_eq!(two.remaining(Resource::Draw), Some(0));
        }
    }

    fn exact_contrast_boundaries() {
        let counts = std::array::from_fn(|i| usize::MAX - i);
        let weights = StratumWeights::new(&counts).unwrap();
        let midpoint = std::array::from_fn(|i| 5 * counts[i] as i128);
        let final_gain = std::array::from_fn(|i| 4 * counts[i] as i128);
        for divisors in [
            [Quantity {
                numerator: 1,
                denominator: 1,
            }; 2],
            [u128::MAX, u128::MAX - 1].map(|n| Quantity {
                numerator: n,
                denominator: n,
            }),
        ] {
            let projection = Projection {
                columns: [0, 1],
                divisors: Some(divisors),
                retention: false,
            };
            for tick in [-1, 0, 1] {
                let mut adjusted = final_gain;
                adjusted[0] += tick;
                adjusted[LOSS_KINDS] += tick;
                for value in projection.apply(&weights, &[adjusted, midpoint]) {
                    assert_eq!(value.partial_cmp(&0.0), tick.partial_cmp(&0));
                }
            }
        }

        let one = Wide::from_word(1);
        let denominator = Wide::from_word(3).shifted(128);
        let mut above = denominator;
        above.add_product(&one, 1, 0);
        assert_eq!(
            denominator.subtract(&one).ratio(&denominator),
            1.0_f64.next_down()
        );
        assert_eq!(denominator.ratio(&denominator), 1.0);
        assert_eq!(above.ratio(&denominator), 1.0);
        if WIDE_WORDS * 64 > 1075 {
            for (shift, bits) in [(1073, 2), (1074, 1), (1075, 1)] {
                assert_eq!(one.ratio(&one.shifted(shift)).to_bits(), bits);
            }
        }
    }
}
