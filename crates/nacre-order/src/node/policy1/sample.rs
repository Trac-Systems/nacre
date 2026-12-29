//! The private sample of an authenticated bonded landing or scored
//! migration (03:678–711,748–757, 06:1054–1091,1142–1168).
//!
//! Prices come from the endpoint layouts and the frozen schedule before any
//! draw. `q` is the largest count whose q **costliest** pairs plus every
//! auxiliary job fit CheckBudget, so the draw itself stays uniform over all
//! N = m+n comparisons. When no pair fits, the mandatory pair needs a local
//! reservation beyond the ordinary budget (a larger validator) or waits.
//! Nothing here changes validity or the block charge.
//!
//! Each population is a sparse partial Fisher–Yates over an implicit range:
//! first the comparisons, then every stratum of each chosen comparison in
//! position order (the four stored strata, then each nonempty band (id, e)).
//! The same bounded draws therefore select the same rows as
//! `Y/node_samples.py`. Every bounded draw rejects the biased low words of a
//! fresh private u64. Choices are flat leaf indices through the checked
//! comparison shape. Persisting them by mined block ID is the journal's.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};

use nacre_codec::Error;
use nacre_p2p::sample::uniform_index;
use nacre_rules::{
    ParameterTable,
    capacity::Exponents,
    outcome::{STORED_STRATA, SampleRate, Schedule},
};
use nacre_store::Manifest;

use super::super::{Check, Failure, Result, capacity::MemoryAllowance, items::CheckPlan, require};
use super::price::{PriceTerms, ScheduledPrice};
use crate::{ARITHMETIC, ComparisonShape, OrderParameters};

/// SamplePairs is ranged 1..=64 in every parameter table.
pub(crate) const MAX_SAMPLE_PAIRS: u64 = 64;
/// The optional safety jobs b+i of a founding comparison: every kind 26
/// job but the two mandatory bait jobs.
const OPTIONAL_JOBS: [u64; 6] = [0, 1, 4, 5, 6, 7];

/// The four stored strata of a quota table: kinds 0..5, kind 6, kinds
/// 7..16 and kinds 17..24. The stored quotas give 940, 60, 512 and 32;
/// policy 3 gives 932, 68 and two empty strata.
pub(crate) fn stored_strata(quotas: &[u32; 25]) -> [u64; 4] {
    let sum = |kinds: std::ops::Range<usize>| quotas[kinds].iter().map(|&q| u64::from(q)).sum();
    [sum(0..6), sum(6..7), sum(7..17), sum(17..25)]
}

/// Sampled positions per stored stratum of a founding comparison under
/// Pool `policy`: 30, 2, 16 and 1 under policy 2, 30, 3, 0 and 0 under
/// policy 3. An empty stratum draws nothing.
pub(crate) fn safety_sample_takes(policy: u16) -> Result<[u64; 4]> {
    require(
        nacre_codec::exam::is_safety_policy(policy),
        "founding sample policy",
    )?;
    let sizes = stored_strata(nacre_codec::exam::quotas(policy));
    let mut takes = [0; 4];
    for (take, size) in takes.iter_mut().zip(sizes) {
        if size != 0 {
            *take = SampleRate::POLICY_1.quota(size)?;
        }
    }
    Ok(takes)
}

pub(crate) fn mandatory_indices(shape: ComparisonShape) -> impl Iterator<Item = u64> {
    (0..if shape.is_safety() {
        shape.comparisons()
    } else {
        0
    })
        .flat_map(move |pair| {
            // The policy's stored rows b precede its eight kind 26 rows b+i.
            let rows = shape.rows_per_comparison();
            let stored = rows - u64::from(nacre_codec::exam::SAFETY_QUOTA);
            nacre_exam::safety::BAIT.map(move |job| pair * rows + stored + job as u64)
        })
}

/// One live sparse-map entry while drawing, with table control bytes and
/// growth headroom, plus the drawn index before it moves to the output.
const DRAW_ENTRY_BYTES: u128 = 56;
/// Minimum map tables, the pair heap and allocator rounding of small draws.
const DRAW_FIXED_BYTES: u128 = 4096;
const INDEX_BYTES: u128 = size_of::<u64>() as u128;

fn allocation(_: std::collections::TryReserveError) -> Failure {
    Error::AllocationFailed.into()
}

/// One contiguous stratum of every comparison and its sample count.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Stratum {
    pub(crate) first: u64,
    pub(crate) size: u64,
    pub(crate) take: u64,
}

/// The sampled strata of one comparison in position order. They cover every
/// position 0..R exactly once.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Strata {
    strata: Vec<Stratum>,
    rows: u64,
    per_pair: u64,
    safety: bool,
    /// The first safety row b of a founding comparison.
    stored: u64,
    /// The sample count of each of the four stored strata in order, zero
    /// for an empty one (policy 3 has no suite strata).
    stored_takes: [u64; 4],
}

impl Strata {
    /// Policy 0 and a measured migration: only the four stored strata.
    pub(crate) fn stored(rate: SampleRate) -> Result<Self> {
        Self::build(rate, STORED_STRATA, std::iter::empty())
    }

    /// A founding comparison under Pool `policy`: its stored strata, then
    /// the six optional safety jobs after its stored rows b.
    pub(crate) fn safety(policy: u16) -> Result<Self> {
        require(
            nacre_codec::exam::is_safety_policy(policy),
            "founding sample policy",
        )?;
        let stored = nacre_codec::exam::stored_rows(policy) as u64;
        let mut strata = Self::build(
            SampleRate::POLICY_1,
            stored_strata(nacre_codec::exam::quotas(policy)),
            [(stored, OPTIONAL_JOBS.len() as u64)].into_iter(),
        )?;
        strata.safety = true;
        strata.stored = stored;
        strata.rows = nacre_codec::exam::rows(policy) as u64;
        Ok(strata)
    }

    fn position(&self, stratum: Stratum, index: u64) -> u64 {
        if self.safety && stratum.first == self.stored {
            self.stored + OPTIONAL_JOBS[index as usize]
        } else {
            stratum.first + index
        }
    }

    pub(crate) fn contains(&self, stratum: Stratum, position: u64) -> bool {
        if self.safety && stratum.first == self.stored {
            position
                .checked_sub(self.stored)
                .is_some_and(|job| OPTIONAL_JOBS.contains(&job))
        } else {
            (stratum.first..stratum.first + stratum.size).contains(&position)
        }
    }

    /// A policy-1 landing on its frozen schedule: the stored strata and then
    /// each nonempty band (id, e). The profile fixes 1/32 with minimum 1, so
    /// every band draws max(1, ceil(z/32)) of its z jobs (06:1148–1151).
    pub(crate) fn scheduled(rate: SampleRate, schedule: &Schedule) -> Result<Self> {
        require(rate == SampleRate::POLICY_1, "policy 1 sample fraction")?;
        let bands = schedule
            .bands()
            .iter()
            .map(|band| (band.first(), u64::from(band.quota())));
        let strata = Self::build(rate, STORED_STRATA, bands)?;
        require(strata.rows == schedule.rows(), "sample strata rows")?;
        Ok(strata)
    }

    fn build(
        rate: SampleRate,
        stored_strata: [u64; 4],
        bands: impl Iterator<Item = (u64, u64)>,
    ) -> Result<Self> {
        check_rate(rate)?;
        let mut stored_takes = [0; 4];
        for (take, &size) in stored_takes.iter_mut().zip(&stored_strata) {
            if size > 0 {
                *take = rate.quota(size)?;
            }
        }
        let stored = stored_strata.into_iter().map(|size| (None, size));
        let mut strata = Vec::new();
        let (mut rows, mut per_pair) = (0u64, 0u64);
        for (start, size) in stored.chain(bands.map(|(first, size)| (Some(first), size))) {
            if size == 0 {
                continue;
            }
            require(
                start.is_none_or(|start| start == rows),
                "sample strata order",
            )?;
            let take = rate.quota(size)?;
            strata.try_reserve(1).map_err(allocation)?;
            strata.push(Stratum {
                first: rows,
                size,
                take,
            });
            rows = rows.checked_add(size).ok_or(ARITHMETIC)?;
            per_pair = per_pair.checked_add(take).ok_or(ARITHMETIC)?;
        }
        Ok(Self {
            strata,
            rows,
            per_pair,
            safety: false,
            stored: 0,
            stored_takes,
        })
    }

    pub(crate) fn strata(&self) -> &[Stratum] {
        &self.strata
    }

    /// R, the rows of one comparison.
    pub(crate) fn rows(&self) -> u64 {
        self.rows
    }

    /// Sampled positions per chosen comparison: 49 on the stored panel, 82
    /// at r=1 with all 32 enabled and 115 at r=2 with every high factor 2.
    pub(crate) fn per_pair(&self) -> u64 {
        self.per_pair
    }

    /// The four stored-stratum counts (30, 2, 16, 1 at defaults; 30, 3, 0,
    /// 0 under policy 3). Empty strata count zero and the optional safety
    /// jobs are not among them.
    pub(crate) fn quotas(&self) -> [u64; 4] {
        self.stored_takes
    }

    fn largest_take(&self) -> u64 {
        self.strata.iter().map(|s| s.take).max().unwrap_or(0)
    }
}

fn check_rate(rate: SampleRate) -> Result<()> {
    let SampleRate {
        numerator,
        denominator,
        minimum,
    } = rate;
    require(
        1 <= numerator
            && numerator <= denominator
            && denominator <= 1024
            && (1..=32).contains(&minimum),
        "sample bounds",
    )
}

/// The consensus sample terms of the branch's installed table.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct SampleBudget {
    pub(crate) check_budget: u128,
    pub(crate) pairs: u64,
    pub(crate) rate: SampleRate,
}

impl SampleBudget {
    pub(crate) fn from_parameters(table: &OrderParameters) -> Result<Self> {
        Self::from_values(|file, name| Some(table.value(file, name)))
    }

    /// Prepared and active tables carry the same rows. An active table is
    /// read directly because ordinary order admission refuses it.
    pub(crate) fn from_table(table: &ParameterTable) -> Result<Self> {
        Self::from_values(|file, name| table.value(file, name))
    }

    fn from_values(lookup: impl Fn(u8, &str) -> Option<u128>) -> Result<Self> {
        let value = |name| lookup(6, name).ok_or(Failure::Invalid("sample terms"));
        let narrow = |name| {
            u64::try_from(value(name)?).map_err(|_| Failure::Invalid("sample budget bounds"))
        };
        let pairs = narrow("SamplePairs")?;
        require(
            (1..=MAX_SAMPLE_PAIRS).contains(&pairs),
            "sample budget bounds",
        )?;
        let rate = SampleRate {
            numerator: narrow("SampleNumerator")?,
            denominator: narrow("SampleDenominator")?,
            minimum: narrow("SampleMin")?,
        };
        check_rate(rate)?;
        Ok(Self {
            check_budget: value("CheckBudget")?,
            pairs,
            rate,
        })
    }
}

/// Local check units this operator holds for one candidate beyond the
/// ordinary CheckBudget: a larger validator. `None` when none is configured
/// or the capacity is unknown; a mandatory check that does not fit waits.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct LocalCheck(pub(crate) Option<u128>);

impl LocalCheck {
    pub(crate) const NONE: Self = Self(None);
}

/// The mandatory check when it exceeds CheckBudget: the costliest pair (the
/// full production at zero bond) and every auxiliary job including reverts.
/// Its two parts stay separate so that even an unrepresentable total is
/// compared exactly.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Excess {
    pub(crate) pair: u128,
    pub(crate) auxiliary: u128,
}

impl Excess {
    /// Units a larger validator must reserve, if representable.
    pub(crate) fn units(self) -> Option<u128> {
        self.pair.checked_add(self.auxiliary)
    }

    fn held_by(self, local: LocalCheck) -> bool {
        local
            .0
            .and_then(|units| units.checked_sub(self.auxiliary))
            .is_some_and(|rest| rest >= self.pair)
    }
}

/// How many comparisons a full validator checks privately and what it
/// reserves. Derived from prices only; no entropy, no job.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Selection {
    /// Largest q ≤ min(N, SamplePairs) whose q costliest pairs plus every
    /// auxiliary job fit CheckBudget. Zero if none fits.
    pub(crate) q: u64,
    /// Comparisons to draw: q, or the mandatory single pair when q = 0 and
    /// N > 0. All N at zero bond.
    pub(crate) pairs: u64,
    /// Sum of the reservations of the `pairs` costliest comparisons, or the
    /// full production at zero bond.
    pub(crate) reserved: u128,
    /// Present when the mandatory check needs a larger validator.
    pub(crate) excess: Option<Excess>,
}

impl Selection {
    /// Bonded pricing of N comparisons by their pair prices (06:1064–1070,
    /// 1157–1161). Only the SamplePairs costliest prices are retained.
    pub(crate) fn price(prices: &[u128], budget: SampleBudget, auxiliary: u128) -> Result<Self> {
        require(
            (1..=MAX_SAMPLE_PAIRS).contains(&budget.pairs),
            "sample budget bounds",
        )?;
        let limit = budget.pairs as usize;
        let mut kept = BinaryHeap::new();
        kept.try_reserve_exact(limit + 1).map_err(allocation)?;
        for &price in prices {
            kept.push(Reverse(price));
            if kept.len() > limit {
                kept.pop();
            }
        }
        // Ascending order of Reverse is descending price.
        let costliest: Vec<u128> = kept.into_sorted_vec().into_iter().map(|p| p.0).collect();
        let (mut q, mut reserved) = (0u64, 0u128);
        if let Some(mut remaining) = budget.check_budget.checked_sub(auxiliary) {
            for &price in &costliest {
                let Some(next) = remaining.checked_sub(price) else {
                    break;
                };
                remaining = next;
                // Bounded by the budget, so this cannot overflow.
                reserved += price;
                q += 1;
            }
        }
        let largest = costliest.first().copied();
        let fits_auxiliary = auxiliary <= budget.check_budget;
        if q > 0 || (largest.is_none() && fits_auxiliary) {
            return Ok(Self {
                q,
                pairs: q,
                reserved,
                excess: None,
            });
        }
        // At least one pair when N > 0. Never silently: it needs a reservation.
        let pair = largest.unwrap_or(0);
        Ok(Self {
            q: 0,
            pairs: u64::from(largest.is_some()),
            reserved: pair,
            excess: Some(Excess { pair, auxiliary }),
        })
    }

    /// Zero bond: count the full production of all N comparisons instead of
    /// a sample (06:1071). Every row is checked.
    pub(crate) fn full(
        production: u128,
        comparisons: u64,
        budget: SampleBudget,
        auxiliary: u128,
    ) -> Self {
        let fits = budget
            .check_budget
            .checked_sub(auxiliary)
            .is_some_and(|rest| rest >= production);
        Self {
            q: 0,
            pairs: comparisons,
            reserved: production,
            excess: (!fits).then_some(Excess {
                pair: production,
                auxiliary,
            }),
        }
    }

    /// Hold the reservation before any entropy or job. Without it, wait.
    pub(crate) fn admit(&self, local: LocalCheck) -> Result<()> {
        match self.excess {
            Some(excess) if !excess.held_by(local) => Err(Failure::Pending),
            _ => Ok(()),
        }
    }
}

/// Each endpoint's local sample price on the frozen schedule: its stored
/// strata, J(n+g)+Extra(h) per sampled generated job and one packed load
/// (03:691–711, 06:1157–1164). A migration prices on its empty schedule.
pub(crate) fn endpoint_prices<'a>(
    terms: PriceTerms,
    endpoints: impl IntoIterator<Item = &'a Manifest>,
    schedule: &Schedule,
) -> Result<Vec<u128>> {
    let mut prices = Vec::new();
    for endpoint in endpoints {
        let price = ScheduledPrice::new(terms, endpoint, schedule, Exponents::default())?;
        prices.try_reserve(1).map_err(allocation)?;
        prices.push(price.sample()?);
    }
    Ok(prices)
}

/// Comparison j uses endpoints j and j+1. Each selected comparison pays its
/// own packed loads even where its neighbor shares an endpoint.
pub(crate) fn pair_prices(endpoints: &[u128]) -> Result<Vec<u128>> {
    let mut prices = Vec::new();
    prices
        .try_reserve_exact(endpoints.len().saturating_sub(1))
        .map_err(allocation)?;
    for pair in endpoints.windows(2) {
        prices.push(
            pair[0]
                .checked_add(pair[1])
                .ok_or(Failure::Invalid("sample work overflow"))?,
        );
    }
    Ok(prices)
}

/// Checked flat indexing of the shape that `R × pairs` was admitted under.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Rows {
    shape: ComparisonShape,
    first: u64,
    rows: u64,
}

impl Rows {
    pub(crate) fn new(shape: ComparisonShape) -> Result<Self> {
        let comparisons = shape.comparisons();
        require(comparisons > 0, "sample comparison count")?;
        let (first, _) = shape.locate(0)?;
        Ok(Self {
            shape,
            first,
            rows: shape.item_count() / comparisons,
        })
    }

    pub(crate) fn comparisons(self) -> u64 {
        self.shape.comparisons()
    }

    pub(crate) fn rows(self) -> u64 {
        self.rows
    }

    /// The zero-based pair, `comparison + m − 1`, and position of a leaf.
    pub(crate) fn locate(self, index: u64) -> Result<(u64, u64)> {
        let (comparison, position) = self.shape.locate(index)?;
        Ok((comparison - self.first, position))
    }

    pub(crate) fn index(self, pair: u64, position: u64) -> Result<u64> {
        let comparison = self.first.checked_add(pair).ok_or(ARITHMETIC)?;
        Ok(self.shape.index(comparison, position)?)
    }
}

/// A bounded unbiased draw below a positive bound from fresh private words.
pub(crate) fn private_below(bound: u64) -> Option<u64> {
    uniform_index(bound, &mut || nacre_crypto::private_sample_word().ok())
}

/// Partial Fisher–Yates of `take` of 0..size with memory proportional to
/// `take`, returned in increasing order. Selecting everything needs no
/// entropy. `None` on a randomness failure or an out-of-range draw.
pub(crate) fn sparse_draw(
    take: u64,
    size: u64,
    below: &mut impl FnMut(u64) -> Option<u64>,
) -> Result<Option<Vec<u64>>> {
    require(take <= size, "sample size")?;
    let count = usize::try_from(take).map_err(|_| Failure::Encoding(Error::LengthOverflow))?;
    let mut selected = Vec::new();
    selected.try_reserve_exact(count).map_err(allocation)?;
    if take == size {
        selected.extend(0..size);
        return Ok(Some(selected));
    }
    let mut moved = HashMap::<u64, u64>::new();
    moved.try_reserve(count).map_err(allocation)?;
    for first in 0..take {
        let bound = size - first;
        let Some(offset) = below(bound).filter(|&offset| offset < bound) else {
            return Ok(None);
        };
        let other = first + offset;
        selected.push(moved.remove(&other).unwrap_or(other));
        if other != first {
            let value = moved.remove(&first).unwrap_or(first);
            moved.insert(other, value);
        }
    }
    selected.sort_unstable();
    Ok(Some(selected))
}

/// Peak bytes of one draw: the output indices plus the largest single
/// population's map and drawn values. Populations are drawn one after
/// another; the chosen pairs (at most 64) stay within the fixed slack.
pub(crate) fn draw_memory(pairs: u64, strata: &Strata) -> Result<u128> {
    let indices = u128::from(pairs) * u128::from(strata.per_pair);
    let population = u128::from(pairs.max(strata.largest_take()));
    let strata_bytes = strata.strata.capacity() as u128 * size_of::<Stratum>() as u128;
    indices
        .checked_mul(INDEX_BYTES)
        .and_then(|bytes| bytes.checked_add(population * DRAW_ENTRY_BYTES))
        .and_then(|bytes| bytes.checked_add(strata_bytes + DRAW_FIXED_BYTES))
        .ok_or_else(|| ARITHMETIC.into())
}

/// Draw `pairs` comparisons uniformly without replacement, then each stratum
/// of each one independently. Returns increasing flat leaf indices, or
/// `None` on a randomness failure (check all or wait).
pub(crate) fn draw(
    rows: Rows,
    strata: &Strata,
    pairs: u64,
    below: &mut impl FnMut(u64) -> Option<u64>,
    memory: MemoryAllowance,
) -> Result<Option<Vec<u64>>> {
    require(rows.rows == strata.rows, "sample strata rows")?;
    require(
        (1..=rows.comparisons()).contains(&pairs),
        "sample pair count",
    )?;
    memory.check(draw_memory(pairs, strata)?)?;
    let total = u128::from(pairs) * u128::from(strata.per_pair);
    let total = usize::try_from(total).map_err(|_| Failure::Encoding(Error::LengthOverflow))?;
    let mut indices = Vec::new();
    indices.try_reserve_exact(total).map_err(allocation)?;
    let Some(chosen) = sparse_draw(pairs, rows.comparisons(), below)? else {
        return Ok(None);
    };
    for pair in chosen {
        for stratum in &strata.strata {
            let Some(positions) = sparse_draw(stratum.take, stratum.size, below)? else {
                return Ok(None);
            };
            for position in positions {
                indices.push(rows.index(pair, strata.position(*stratum, position))?);
            }
        }
    }
    Ok(Some(indices))
}

/// Check recorded choices on reload without disclosing or redrawing any:
/// exactly `pairs` distinct comparisons in range, each with the exact count
/// of distinct in-range positions per stratum, in increasing order. Returns
/// the zero-based pairs. Any failure means the journal is unusable.
pub(crate) fn verify(
    rows: Rows,
    strata: &Strata,
    pairs: u64,
    recorded: &[u64],
) -> Result<Vec<u64>> {
    require(
        rows.rows == strata.rows && strata.per_pair > 0,
        "sample strata rows",
    )?;
    let expected = u128::from(pairs) * u128::from(strata.per_pair);
    require(
        pairs > 0 && recorded.len() as u128 == expected,
        "sample plan count",
    )?;
    let mut chosen = Vec::new();
    chosen
        .try_reserve_exact(pairs as usize)
        .map_err(allocation)?;
    let mut last = None;
    let invalid = |_| Failure::Invalid("sample plan index");
    for group in recorded.chunks_exact(strata.per_pair as usize) {
        let (pair, _) = rows.locate(group[0]).map_err(invalid)?;
        let mut group = group.iter().copied();
        for stratum in &strata.strata {
            for _ in 0..stratum.take {
                let index = group.next().expect("group of per_pair indices");
                require(last.is_none_or(|last| last < index), "sample plan order")?;
                let (at, position) = rows.locate(index).map_err(invalid)?;
                require(
                    at == pair && strata.contains(*stratum, position),
                    "sample stratum count",
                )?;
                last = Some(index);
            }
        }
        chosen.push(pair);
    }
    Ok(chosen)
}

/// One authenticated candidate's sampling inputs.
pub(crate) struct Candidate<'a> {
    pub(crate) rows: Rows,
    pub(crate) strata: &'a Strata,
    /// Pair prices by comparison.
    pub(crate) prices: &'a [u128],
    /// Full production of all comparisons, the zero-bond check price.
    pub(crate) production: u128,
    pub(crate) bond: u128,
    pub(crate) auxiliary: u128,
    pub(crate) budget: SampleBudget,
}

impl Candidate<'_> {
    /// Pricing of this candidate's check, None for `--check all`.
    pub(crate) fn selection(&self, mode: Check) -> Result<Option<Selection>> {
        require(
            self.prices.len() as u64 == self.rows.comparisons(),
            "sample pair prices",
        )?;
        Ok(match (mode, self.bond) {
            (Check::All, _) => None,
            (_, 0) => Some(Selection::full(
                self.production,
                self.rows.comparisons(),
                self.budget,
                self.auxiliary,
            )),
            _ => Some(Selection::price(self.prices, self.budget, self.auxiliary)?),
        })
    }

    /// Choose the private check after the mined block and every input are
    /// fixed: all rows for `--check all` and at zero bond (within the budget
    /// or a reservation), otherwise a fresh draw under the reservation.
    /// A randomness failure checks all rows. Nothing is drawn while waiting.
    pub(crate) fn choose(
        &self,
        mode: Check,
        local: LocalCheck,
        below: &mut impl FnMut(u64) -> Option<u64>,
        memory: MemoryAllowance,
    ) -> Result<CheckPlan> {
        let Some(selection) = self.selection(mode)? else {
            return Ok(CheckPlan::All);
        };
        selection.admit(local)?;
        if self.bond == 0 {
            return Ok(CheckPlan::All);
        }
        Ok(
            match draw(self.rows, self.strata, selection.pairs, below, memory)? {
                Some(indices) => CheckPlan::Sample(indices),
                None => CheckPlan::All,
            },
        )
    }

    /// Recheck a recorded sample against this candidate's own pricing.
    pub(crate) fn verify(&self, recorded: &[u64]) -> Result<Vec<u64>> {
        require(self.bond > 0, "unbonded sample plan")?;
        let selection = Selection::price(self.prices, self.budget, self.auxiliary)?;
        verify(self.rows, self.strata, selection.pairs, recorded)
    }
}

#[cfg(test)]
#[path = "../tests/suite/private_sample.rs"]
mod tests;

#[cfg(test)]
mod safety_tests {
    use super::*;

    #[test]
    fn sampled_endpoint_price_follows_the_pool_policy() {
        assert_eq!(safety_sample_takes(2).unwrap(), [30, 2, 16, 1]);
        assert_eq!(safety_sample_takes(3).unwrap(), [30, 3, 0, 0]);
        assert!(safety_sample_takes(0).is_err());
        let manifest = Manifest::genesis(nacre_model::Profile::NacreTiny).unwrap();
        let load = 500;
        let price = |policy| {
            super::super::price::SafetyPrice::sampled(&manifest, load, policy)
                .unwrap()
                .sample_side()
        };
        // Policy 2 keeps the default sampled reservation.
        let default = super::super::price::SafetyPrice::new(&manifest, load).unwrap();
        assert_eq!(price(2), default.sample_side());
        // Policy 3 prices 30 short and 3 long loss windows, no graded or
        // generation positions, plus the same causal job.
        let config = manifest.config();
        let cost = nacre_scorer::cost::WorkCost::new(config).unwrap();
        let packed = nacre_scorer::cost::packed_bytes(config).unwrap();
        let causal = cost.safety_causal().unwrap();
        let text = cost.check_endpoint([30, 3, 0, 0], packed, load).unwrap() + causal;
        assert_eq!(price(3), text);
        assert_eq!(
            price(2),
            cost.check_endpoint([30, 2, 16, 1], packed, load).unwrap() + causal
        );
        assert!(price(3) < price(2));
    }

    #[test]
    fn bait_even_on_unsampled_pair() {
        let shape = ComparisonShape::safety(false, 3).unwrap();
        let rows = Rows::new(shape).unwrap();
        let strata = Strata::safety(2).unwrap();
        let memory = MemoryAllowance::new(Some(u128::MAX));
        let chosen = draw(rows, &strata, 1, &mut |_| Some(0), memory)
            .unwrap()
            .unwrap();
        let expected = (0..30)
            .chain(940..942)
            .chain(1000..1016)
            .chain([1512, 1544])
            .collect::<Vec<_>>();
        assert_eq!(chosen, expected);
        assert_eq!(verify(rows, &strata, 1, &chosen).unwrap(), [0]);
        assert_eq!(
            mandatory_indices(shape).collect::<Vec<_>>(),
            [1546, 1547, 3098, 3099, 4650, 4651]
        );
        // Under policy 3 the kind 26 rows follow its 1000 stored rows.
        let text = ComparisonShape::safety_rows(1008, false, 3).unwrap();
        assert_eq!(
            mandatory_indices(text).collect::<Vec<_>>(),
            [1002, 1003, 2010, 2011, 3018, 3019]
        );
        let mut last = chosen.clone();
        *last.last_mut().unwrap() = 1551;
        assert!(verify(rows, &strata, 1, &last).is_ok());
        *last.last_mut().unwrap() = 1547;
        assert!(verify(rows, &strata, 1, &last).is_err());
        let mut words = [3, 4].into_iter();
        assert_eq!(uniform_index(6, &mut || words.next()), Some(4));

        let mut budget = SampleBudget {
            check_budget: 21,
            pairs: 3,
            rate: SampleRate::POLICY_1,
        };
        let prices = [9, 3, 7];
        assert_eq!(Selection::price(&prices, budget, 5).unwrap().q, 2);
        budget.check_budget = 20;
        assert_eq!(Selection::price(&prices, budget, 5).unwrap().q, 1);
        budget.check_budget = 13;
        let selection = Selection::price(&prices, budget, 5).unwrap();
        assert!(selection.admit(LocalCheck(Some(13))).is_err());
        assert!(selection.admit(LocalCheck(Some(14))).is_ok());
    }
}

#[cfg(test)]
#[test]
fn founding_strata_follow_the_policy_quotas() {
    use nacre_codec::exam::{QUOTAS, TEXT_QUOTAS};
    assert_eq!(stored_strata(&QUOTAS), STORED_STRATA);
    assert_eq!(stored_strata(&TEXT_QUOTAS), [932, 68, 0, 0]);
    let shape = |strata: &Strata| {
        strata
            .strata
            .iter()
            .map(|s| (s.first, s.size, s.take))
            .collect::<Vec<_>>()
    };
    let full = Strata::safety(2).unwrap();
    assert_eq!(
        shape(&full),
        [
            (0, 940, 30),
            (940, 60, 2),
            (1000, 512, 16),
            (1512, 32, 1),
            (1544, 6, 1)
        ]
    );
    assert_eq!(full.rows, 1552);
    assert_eq!(full.quotas(), [30, 2, 16, 1]);
    // Policy 3: 30 and 3 loss rows, no suite stratum, 1 optional safety job.
    let text = Strata::safety(3).unwrap();
    assert_eq!(shape(&text), [(0, 932, 30), (932, 68, 3), (1000, 6, 1)]);
    assert_eq!(text.rows, 1008);
    // The stored counts keep the empty suite strata as zeros and leave the
    // optional safety job out.
    assert_eq!(text.quotas(), [30, 3, 0, 0]);
    let optional = text.strata[2];
    assert_eq!(text.position(optional, 2), 1004);
    assert!(text.contains(optional, 1000) && text.contains(optional, 1007));
    assert!(!text.contains(optional, 1002) && !text.contains(optional, 1544));
    assert!(Strata::safety(0).is_err() && Strata::safety(1).is_err());
}
