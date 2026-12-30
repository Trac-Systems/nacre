//! Policy 0. Statistics are computed over the complete committed columns.
//! Only private endpoint reproduction can use a sample.
#[allow(dead_code, reason = "entry point for pre-settlement decisions")]
pub(super) mod pair;

use super::*;
use body::{Accepted, Item, Score};
use nacre_codec::{
    ListProof,
    exam::{SafetyDispute, SafetyItem, ScoreRow as WireScore},
    merkle_root,
};
use nacre_exam::{
    Abstention, ComparisonDiagnostics, DRAW_ROWS, Draw, ItemDiagnostics, QUOTAS, TrialView,
};
use nacre_scorer::{cost::WorkCost, rn};
use scoring::{Endpoint, Job};

use super::policy1::{
    admit,
    bill::PanelWork,
    sample::{self, LocalCheck, Rows, SampleBudget, Selection, Strata},
};
use crate::{ComparisonShape, HeaderEnvelope};

pub(super) const F: u64 = 1 << 32;

impl Score {
    fn validate(&self, k: u8, checks: usize) -> Result<()> {
        require(
            self.checks.as_slice().len() == checks
                && self
                    .checks
                    .as_slice()
                    .iter()
                    .all(|&x| x <= F && (k == 9 || x == 0 || x == F)),
            "row checks",
        )?;
        require(
            match k {
                0..=6 => self.value <= 128 * 525 * F,
                7..=16 => self.value <= F,
                17..=24 | nacre_exam::safety::KIND => matches!(self.value, 0 | F),
                _ => false,
            },
            "row domain",
        )
    }
    fn utility(&self, kind: usize, column: usize) -> Result<i128> {
        Ok(if column != 0 {
            i128::from(self.checks.as_slice()[column - 1])
        } else if kind < 7 {
            -rn(i128::from(self.value), 128)?
        } else {
            i128::from(self.value)
        })
    }
}

impl Item {
    pub fn check_count(&self) -> usize {
        match self.kind {
            9 | 15 => 1,
            16 => 2,
            _ => 0,
        }
    }

    pub fn validate<D>(&self, draw: &Draw<D>, pair: usize, pos: usize) -> Result<()> {
        let item = self;
        let selected = if let Some(selected) = draw.items().get(pos) {
            (selected.row.kind, selected.ordinal)
        } else if draw.is_safety() && (draw.items().len()..draw.rows()).contains(&pos) {
            (nacre_exam::safety::KIND, (pos - draw.items().len()) as u32)
        } else {
            return Err(Failure::Invalid("draw row position"));
        };
        require(
            usize::from(item.position) == pos
                && item.comparison == pair as u64
                && (item.kind, item.ordinal) == selected,
            "draw row",
        )?;
        item.baseline.validate(item.kind, item.check_count())?;
        item.child.validate(item.kind, item.check_count())?;
        Ok(())
    }

    pub fn safety_record(&self) -> SafetyItem {
        let wire_score = |score: &Score| WireScore {
            value: score.value,
            checks: score.checks.clone(),
        };
        SafetyItem {
            comparison: self.comparison,
            position: u64::from(self.position),
            kind: self.kind,
            ordinal: self.ordinal,
            scores: [wire_score(&self.baseline), wire_score(&self.child)],
            histories: self.histories.clone(),
        }
    }

    pub fn from_safety(row: SafetyItem) -> Result<Self> {
        let [before, after] = row.scores;
        Ok(Self {
            comparison: row.comparison,
            position: u16::try_from(row.position)
                .map_err(|_| Failure::Invalid("safety position"))?,
            kind: row.kind,
            ordinal: row.ordinal,
            baseline: Score {
                value: before.value,
                checks: before.checks,
            },
            child: Score {
                value: after.value,
                checks: after.checks,
            },
            histories: row.histories,
        })
    }

    pub fn digest(&self, draw: Hash, before: &Manifest, after: &Manifest) -> Hash {
        self.digest_models(draw, before.model_hash(), after.model_hash())
    }

    pub fn digest_models(&self, draw: Hash, before: Hash, after: Hash) -> Hash {
        let mut input = vec![2, 0];
        draw.encode(&mut input);
        before.encode(&mut input);
        after.encode(&mut input);
        self.encode(&mut input);
        h(HashContext::ExamResult, &input)
    }

    pub fn compare(
        &self,
        job: &Job,
        ends: &[Endpoint; 2],
        tokenizer: Option<&Tokenizer>,
    ) -> Result<bool> {
        let item = self;
        let [a, b] = ends
            .each_ref()
            .map(|endpoint| job.run_with_history(endpoint, item.kind, tokenizer));
        // A missing backend is not evidence. Require both jobs to have
        // finished, or to have produced an objective arithmetic failure.
        let a = self.matches_endpoint(a, ScoreSide::Baseline)?;
        let b = self.matches_endpoint(b, ScoreSide::Child)?;
        Ok(!a || !b)
    }

    fn matches_endpoint(
        &self,
        result: nacre_scorer::Result<(Score, Vec<u32>)>,
        side: ScoreSide,
    ) -> Result<bool> {
        let (expected, index) = match side {
            ScoreSide::Baseline => (&self.baseline, 0),
            ScoreSide::Child => (&self.child, 1),
        };
        Ok(objective(result)?.is_some_and(|(score, ids)| {
            &score == expected
                && self.histories.as_ref().map_or_else(
                    || ids.is_empty(),
                    |histories| histories[index].as_slice() == ids,
                )
        }))
    }
}

/// One 05 no-regression guard: the sums of one column over the same
/// families of one kind, `child + allowance >= baseline` with higher-is-
/// better utilities. Column 0 is the row score. Columns 1.. are the extra
/// checks of kinds 9, 15 and 16.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GuardResult {
    pub kind: u8,
    pub column: u8,
    pub rows: u64,
    pub baseline: i128,
    pub child: i128,
    /// Rows times the guard's 05 margin.
    pub allowance: i128,
    pub pass: bool,
}

impl GuardResult {
    /// The 06 table row that supplies this guard's per-row margin.
    pub fn margin_name(&self) -> &'static str {
        guard_margin(usize::from(self.kind), usize::from(self.column))
    }

    /// The 05 guard this column belongs to, in plain words.
    pub fn guard(&self) -> &'static str {
        match (self.kind, self.column) {
            (0..=6, 0) => "loss",
            (7..=16, 0) => "graded",
            (9, _) => "clean-recovery",
            (15, _) => "calibration-correctness",
            (16, 1) => "answerable-coverage",
            (16, _) => "answerable-accuracy",
            _ => "generation",
        }
    }

    /// Child minus baseline sum. The guard passes while this is at least
    /// minus the allowance.
    pub fn change(&self) -> i128 {
        self.child - self.baseline
    }
}

/// Per-row outcomes on the row score of every paid kind, child against
/// baseline. Display only: no rule reads these counts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RowTally {
    pub wins: u64,
    pub losses: u64,
    pub ties: u64,
}

impl RowTally {
    pub(super) fn record(&mut self, before: i128, after: i128) {
        match after.cmp(&before) {
            std::cmp::Ordering::Greater => self.wins += 1,
            std::cmp::Ordering::Less => self.losses += 1,
            std::cmp::Ordering::Equal => self.ties += 1,
        }
    }
}

/// The complete 05 paired statistics of one comparison.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct PairedStatistics {
    pub delta: i128,
    pub se: u128,
    pub guards_pass: bool,
    pub quality_pass: bool,
    pub guards: Vec<GuardResult>,
    pub tally: RowTally,
}

fn guard_margin(kind: usize, column: usize) -> &'static str {
    match (kind, column) {
        (0..=6, 0) => "LossMargin",
        (7..=16, 0) => "GradedMargin",
        _ => "StrictMargin",
    }
}

// Bounds in 05 keep both variance products below 2^101 and each
// weighted sum below 2^64. Inputs have passed all domains and quotas.
pub(super) fn statistics(
    items: &[Item],
    params: &OrderParameters,
) -> Result<(i128, u128, bool, bool)> {
    let stats = paired_statistics(items, params)?;
    Ok((stats.delta, stats.se, stats.guards_pass, stats.quality_pass))
}

/// The policy of a validated comparison from its row count: only policy 3
/// has 1008 rows. Every other count uses the stored quotas.
fn comparison_policy(rows: usize) -> u16 {
    if rows == nacre_codec::exam::TEXT_ROWS {
        nacre_codec::exam::TEXT_POLICY
    } else {
        0
    }
}

/// The one implementation of the 05 statistics and guards. Every
/// acceptance, replay and local explanation reads these values.
pub(super) fn paired_statistics(
    items: &[Item],
    params: &OrderParameters,
) -> Result<PairedStatistics> {
    paired_statistics_for(comparison_policy(items.len()), items, params)
}

/// The statistics under one policy's quotas. A quota-0 kind is unpaid: it
/// has no rows, guard, veto, utility or variance stratum, so nothing reads
/// or divides by it.
pub(super) fn paired_statistics_for(
    policy: u16,
    mut items: &[Item],
    params: &OrderParameters,
) -> Result<PairedStatistics> {
    let (mut left, mut right, mut variance) = (0, 0, 0u128);
    let mut guards_pass = true;
    let mut guards = Vec::new();
    let mut tally = RowTally::default();
    for (kind, &n) in nacre_codec::exam::quotas(policy).iter().enumerate() {
        if n == 0 {
            continue;
        }
        require(n >= 2 && items.len() >= n as usize, "paid kind rows")?;
        let (group, rest) = items.split_at(n as usize);
        items = rest;
        let rows = u64::from(n);
        let n = i128::from(n);
        for col in 0..=group[0].baseline.checks.as_slice().len() {
            let (mut x, mut y, mut squares) = (0, 0, 0);
            for item in group {
                let a = item.baseline.utility(kind, col)?;
                let b = item.child.utility(kind, col)?;
                x += a;
                y += b;
                squares += (a - b).pow(2);
                if col == 0 {
                    tally.record(a, b);
                }
            }
            let allowance = n * params.value(5, guard_margin(kind, col)) as i128;
            let pass = y + allowance >= x;
            guards_pass &= pass;
            guards.push(GuardResult {
                kind: kind as u8,
                column: col as u8,
                rows,
                baseline: x,
                child: y,
                allowance,
                pass,
            });
            if col == 0 && kind < 17 {
                let (weight, scale) = if kind < 7 { (1000, 2048) } else { (2048, 1000) };
                left += x * scale;
                right += y * scale;
                let v = u128::try_from(n * squares - (y - x).pow(2))
                    .map_err(|_| Failure::Invalid("variance"))?;
                variance += v.div_ceil(((n - 1) * weight * weight) as u128);
            }
        }
    }
    let floor = variance.isqrt();
    let se = floor + u128::from(floor * floor != variance);
    let delta = rn(right, 2048000)? - rn(left, 2048000)?;
    let quality_pass = delta >= gain_threshold(se, params) as i128;
    Ok(PairedStatistics {
        delta,
        se,
        guards_pass,
        quality_pass,
        guards,
        tally,
    })
}

pub(super) fn gain_threshold(se: u128, params: &OrderParameters) -> u128 {
    params.value(6, "Floor") + params.value(6, "ZScore") * se
}

/// Final acceptance of one listed edit: the credited decision over the
/// measured statistics of its comparison and its price, then the claimed
/// quality, credit and gain compared exactly. The application priced the
/// edit on the actual preceding accepted record and already matched the
/// claimed model and credit against that price, so the price read here is
/// S and S′ of the consecutive models with that checked credit, and the
/// growth charge K of S′ over S. Returns G.
pub(super) fn paired(
    items: &[Item],
    models: [&Manifest; 2],
    (quality, credit, gain): (i64, u64, u64),
    params: &OrderParameters,
) -> Result<u64> {
    let measured = admit::Measured::policy0(&paired_statistics(items, params)?, params)?;
    let (size, candidate_size) = (models[0].stats().parameters, models[1].stats().parameters);
    let charge = params.growth().charge(size, candidate_size)?;
    let price = admit::Priced {
        size,
        candidate_size,
        credit,
        charge,
    };
    admit::decide(measured, price)
        .check(quality, credit, gain)
        .map_err(Failure::Invalid)
}

/// A listed standalone repair claim: `Accepted.quality=D`, `credit=gain=0`,
/// all old guards and graded margins, D≥0 and a changed manifest no larger
/// than the preceding model. The
/// ordinary admission thresholds are waived (16 Edit and repair acceptance).
pub(super) fn paired_repair(
    items: &[Item],
    models: [&Manifest; 2],
    (quality, credit, gain): (i64, u64, u64),
    params: &OrderParameters,
) -> Result<()> {
    let measured = admit::Measured::policy0(&paired_statistics(items, params)?, params)?;
    require(
        measured.guards_pass
            && measured.quality >= 0
            && quality == measured.quality
            && credit == 0
            && gain == 0
            && models[0].model_hash() != models[1].model_hash(),
        "standalone repair claim",
    )?;
    require(
        models[1].stats().parameters <= models[0].stats().parameters,
        nacre_edit::REPAIR_GROWTH,
    )
}

#[cfg(test)]
#[test]
fn paired_statistics_are_available_after_a_guard_veto() {
    let mut items = Vec::new();
    for (kind, quota) in QUOTAS.into_iter().enumerate() {
        for i in 0..quota {
            let (baseline, child) = match kind {
                0..=6 => (4295 * 128, 0),
                24 if i == 0 => (F, 0),
                _ => (0, 0),
            };
            let checks = match kind {
                9 | 15 => vec![0],
                16 => vec![0, 0],
                _ => vec![],
            };
            items.push(Item {
                comparison: 1,
                position: items.len() as u16,
                kind: kind as u8,
                ordinal: i,
                baseline: Score {
                    value: baseline,
                    checks: nacre_codec::List::new(checks.clone()).unwrap(),
                },
                child: Score {
                    value: child,
                    checks: nacre_codec::List::new(checks).unwrap(),
                },
                histories: None,
            });
        }
    }
    let rules = Rules::new(&nacre_rules::ParameterTable::private_tiny()).unwrap();
    assert_eq!(
        statistics(&items, &rules.order).unwrap(),
        (4295, 0, false, true)
    );
    // The same computation names the one vetoing guard and its sums.
    let stats = paired_statistics(&items, &rules.order).unwrap();
    assert_eq!(stats.guards.len(), 29);
    let failed: Vec<_> = stats.guards.iter().filter(|guard| !guard.pass).collect();
    assert_eq!(
        failed,
        [&GuardResult {
            kind: 24,
            column: 0,
            rows: u64::from(QUOTAS[24]),
            baseline: i128::from(F),
            child: 0,
            allowance: 0,
            pass: false,
        }]
    );
    assert_eq!(failed[0].guard(), "generation");
    let loss = &stats.guards[0];
    assert_eq!((loss.guard(), loss.margin_name()), ("loss", "LossMargin"));
    // Loss utility is -rn(value, 128) per family.
    assert_eq!(loss.change(), 4295 * i128::from(QUOTAS[0]));
    assert_eq!(
        loss.allowance,
        i128::from(QUOTAS[0]) * rules.order.value(5, "LossMargin") as i128
    );
    assert_eq!(
        stats.tally,
        RowTally {
            wins: 1000,
            losses: 1,
            ties: 543,
        }
    );
}

#[cfg(test)]
#[test]
fn stored_job_positions_follow_the_draws_pool_policy() {
    use nacre_codec::exam::{SAFETY_POLICY, TEXT_POLICY};
    // Job loading for a trial or an activation reads exactly the draw's
    // stored rows: reading 1544 rows of a policy 3 draw ran past its end.
    for (policy, stored) in [(TEXT_POLICY, 1000), (SAFETY_POLICY, 1544)] {
        let draw = nacre_exam::Catalog::indexed_fixture(policy, 3)
            .draw([3; 32])
            .unwrap();
        let positions = stored_positions(&draw);
        assert_eq!(positions, 0..stored);
        assert!(positions.clone().all(|pos| draw.items().get(pos).is_some()));
    }
}

#[cfg(test)]
#[test]
fn text_policy_statistics_skip_quota_zero_kinds() {
    use nacre_codec::exam::{TEXT_POLICY, TEXT_QUOTAS, TEXT_ROWS};
    let row = |position: usize, kind: u8, ordinal: u32, baseline: u64| Item {
        comparison: 1,
        position: position as u16,
        kind,
        ordinal,
        baseline: Score {
            value: baseline,
            checks: nacre_codec::List::new(vec![]).unwrap(),
        },
        child: Score {
            value: 0,
            checks: nacre_codec::List::new(vec![]).unwrap(),
        },
        histories: None,
    };
    let mut items = Vec::new();
    for (kind, quota) in TEXT_QUOTAS.into_iter().enumerate() {
        for i in 0..quota {
            let extra = if kind == 0 { u64::from(i % 3) } else { 0 };
            items.push(row(items.len(), kind as u8, i, (4295 + extra) * 128));
        }
    }
    for i in 0..8 {
        items.push(row(items.len(), nacre_exam::safety::KIND, i, 0));
    }
    assert_eq!(items.len(), TEXT_ROWS);
    let rules = Rules::new(&nacre_rules::ParameterTable::private_tiny()).unwrap();
    let stats = paired_statistics(&items, &rules.order).unwrap();
    assert_eq!(
        paired_statistics_for(TEXT_POLICY, &items, &rules.order).unwrap(),
        stats
    );
    // Only the six paid loss kinds have a guard; kind 5 and 7..24 have none.
    let kinds: Vec<u8> = stats.guards.iter().map(|guard| guard.kind).collect();
    assert_eq!(kinds, [0, 1, 2, 3, 4, 6]);
    assert!(stats.guards_pass);
    assert_eq!(stats.tally.wins, 1000);
    // The paired SE runs over kinds 0..4 and 6 with w=1000; only kind 0 varies.
    let n = i128::from(TEXT_QUOTAS[0]);
    let d: Vec<i128> = (0..TEXT_QUOTAS[0])
        .map(|i| 4295 + i128::from(i % 3))
        .collect();
    let (a, b) = (
        d.iter().sum::<i128>(),
        d.iter().map(|x| x * x).sum::<i128>(),
    );
    let v = ((n * b - a * a) as u128).div_ceil(((n - 1) * 1000 * 1000) as u128);
    let floor = v.isqrt();
    assert!(v > 0);
    assert_eq!(stats.se, floor + u128::from(floor * floor != v));
    let total: i128 = 2048
        * (TEXT_QUOTAS.iter().map(|&q| i128::from(q)).sum::<i128>() * 4295
            + (0..333).map(|i| i % 3).sum::<i128>());
    assert_eq!(
        stats.delta,
        rn(0, 2048000).unwrap() - rn(-total, 2048000).unwrap()
    );

    // The stored quotas would need graded and suite rows these items lack.
    assert!(paired_statistics_for(0, &items, &rules.order).is_err());
}

#[derive(Clone, PartialEq, Eq)]
pub(super) enum CheckPlan {
    All,
    Sample(Vec<u64>),
}

/// Bonded sampling of a policy-0 panel or measured migration on the four
/// stored strata, through the same private sampler as policy 1.
pub(super) struct CheckPricing {
    pub quotas: [u64; 4],
    pub pair_prices: Vec<u128>,
    /// Ordinary q under CheckBudget. Zero when no pair fits, and then the
    /// mandatory pair needs a larger validator or waits.
    pub q: usize,
    /// Reservations of the sampled comparisons: the q costliest, or the
    /// costliest one for the mandatory pair.
    pub reserved: u128,
    pub fixed: u128,
    pub(super) selection: Selection,
    rows: Rows,
    strata: Strata,
}

impl CheckPricing {
    pub(super) fn new(
        models: &[Manifest],
        shape: ComparisonShape,
        table: &OrderParameters,
        auxiliary: u128,
    ) -> Result<Self> {
        let budget = SampleBudget::from_parameters(table)?;
        if shape.is_safety() {
            let prices = models
                .iter()
                .map(|manifest| {
                    let policy = shape
                        .safety_policy()
                        .ok_or(Failure::Invalid("safety sample shape"))?;
                    policy1::price::SafetyPrice::sampled(
                        manifest,
                        table.value(6, "CheckLoad"),
                        policy,
                    )
                })
                .collect::<Result<Vec<_>>>()?;
            let endpoint = prices
                .iter()
                .map(|price| price.sample_side())
                .collect::<Vec<_>>();
            let mandatory = prices
                .windows(2)
                .flat_map(|pair| pair.iter())
                .try_fold(auxiliary, |sum, price| {
                    sum.checked_add(price.mandatory_side())
                })
                .ok_or(Failure::Invalid("safety sample work overflow"))?;
            let policy = shape
                .safety_policy()
                .ok_or(Failure::Invalid("safety sample shape"))?;
            return Self::for_endpoints(
                shape,
                budget,
                Strata::safety(policy)?,
                &endpoint,
                mandatory,
            );
        }
        let strata = Strata::stored(budget.rate)?;
        let quotas = strata.quotas();
        let endpoint = models
            .iter()
            .map(|manifest| {
                let cfg = manifest.config();
                WorkCost::new(cfg)?.check_endpoint(
                    quotas,
                    nacre_scorer::cost::packed_bytes(cfg)?,
                    table.value(6, "CheckLoad"),
                )
            })
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Self::for_endpoints(shape, budget, strata, &endpoint, auxiliary)
    }

    fn for_endpoints(
        shape: ComparisonShape,
        budget: SampleBudget,
        strata: Strata,
        endpoint: &[u128],
        auxiliary: u128,
    ) -> Result<Self> {
        let pair_prices = sample::pair_prices(endpoint)?;
        let rows = Rows::new(shape)?;
        require(
            pair_prices.len() as u64 == rows.comparisons(),
            "sample pair prices",
        )?;
        let selection = Selection::price(&pair_prices, budget, auxiliary)?;
        Ok(Self {
            quotas: strata.quotas(),
            q: selection.q as usize,
            reserved: selection.reserved,
            fixed: auxiliary,
            pair_prices,
            selection,
            rows,
            strata,
        })
    }

    /// Validate the coverage of the recorded choices without disclosing any
    /// row or drawing replacements when the local journal is damaged.
    pub fn sampled_pairs(&self, rows: &[u64]) -> Result<Vec<usize>> {
        sample::verify(self.rows, &self.strata, self.selection.pairs, rows)?
            .into_iter()
            .map(|pair| usize::try_from(pair).map_err(|_| Failure::Invalid("sample pair index")))
            .collect()
    }

    /// The mandatory pair beyond CheckBudget needs `local` units, else wait.
    pub(super) fn admit(&self, local: LocalCheck) -> Result<()> {
        self.selection.admit(local)
    }

    /// Admit, then draw fresh private choices. A randomness failure checks
    /// all rows. The policy-0 draw is bounded by SamplePairs and the 1544
    /// stored rows, so its allowance is that static bound.
    pub(super) fn draw(
        &self,
        local: LocalCheck,
        below: &mut impl FnMut(u64) -> Option<u64>,
    ) -> Result<CheckPlan> {
        self.admit(local)?;
        let bound = sample::draw_memory(self.selection.pairs, &self.strata)?;
        let memory = capacity::MemoryAllowance::new(Some(bound));
        Ok(
            match sample::draw(self.rows, &self.strata, self.selection.pairs, below, memory)? {
                Some(indices) => CheckPlan::Sample(indices),
                None => CheckPlan::All,
            },
        )
    }
}

/// Retained independently of selection, including for a locally rejected sibling.
pub(super) struct Panel {
    pub items: Vec<Item>,
    ids: Vec<Hash>,
    pub models: Vec<Manifest>,
    jobs: Vec<Job>,
    qualities: Vec<i64>,
    pub endpoint_work: Vec<u128>,
    pub work: u128,
    shape: ComparisonShape,
    version: crate::BlockVersion,
    safety_vetoes: Vec<bool>,
    pub(super) active: Option<policy1::landing::ActiveRows>,
}

impl Panel {
    pub(super) fn capacity_bytes(&self, max_job_bytes: u128) -> u128 {
        (self.ids.capacity() * size_of::<Hash>()
            + self.qualities.capacity() * size_of::<i64>()
            + self.endpoint_work.capacity() * size_of::<u128>()) as u128
            + self
                .items
                .iter()
                .map(|item| {
                    size_of::<Item>() as u128
                        + item.histories.as_ref().map_or(0, |histories| {
                            histories
                                .iter()
                                .map(|ids| std::mem::size_of_val(ids.as_slice()) as u128)
                                .sum()
                        })
                })
                .sum::<u128>()
            + self
                .models
                .iter()
                .map(super::capacity::manifest_memory)
                .sum::<u128>()
            + self.jobs.len() as u128 * (size_of::<Job>() as u128 + 2 * max_job_bytes)
            + self
                .active
                .as_ref()
                .map_or(0, policy1::landing::ActiveRows::capacity_bytes)
    }

    pub fn root(&self) -> Hash {
        self.active
            .as_ref()
            .map_or_else(|| merkle_root(&self.ids), |active| active.root())
    }

    pub(super) fn item_count(&self) -> u64 {
        self.shape.item_count()
    }

    pub(super) fn rows_per_comparison(&self) -> u64 {
        self.active
            .as_ref()
            .map_or(self.shape.rows_per_comparison(), |active| {
                active.schedule().rows()
            })
    }

    pub(super) fn comparisons(&self) -> u64 {
        self.shape.comparisons()
    }

    pub(super) fn jobs(&self) -> &[Job] {
        &self.jobs
    }

    pub(super) fn active_regular(
        active: policy1::landing::ActiveRows,
        jobs: Vec<Job>,
        result: &regular::Applied,
        edits: &[Accepted<'_>],
        endpoint_work: Vec<u128>,
    ) -> Result<Self> {
        let shape = ComparisonShape::regular(
            crate::BlockVersion::Active,
            Some(active.schedule()),
            edits.len() as u64,
        )?;
        let work = PanelWork::new(&endpoint_work, result.charge.positions)?.total();
        require(work == result.charge.work, "regular work")?;
        Ok(Self {
            items: Vec::new(),
            ids: Vec::new(),
            models: result.models.clone(),
            jobs,
            qualities: edits.iter().map(|edit| edit.quality).collect(),
            endpoint_work,
            work,
            shape,
            version: crate::BlockVersion::Active,
            safety_vetoes: Vec::new(),
            active: Some(active),
        })
    }
    pub fn build<D>(
        draw: &Draw<D>,
        jobs: Vec<Job>,
        models: Vec<Manifest>,
        items: Vec<Item>,
        header: &BlockHeader,
        tokenizer: Option<&Tokenizer>,
    ) -> Result<Self> {
        if draw.is_safety() {
            return Self::safety(
                draw,
                jobs,
                models,
                items,
                (header.item_count, header.item_root),
                0,
                false,
                tokenizer,
            );
        }
        require(items.len() as u64 == header.item_count, "item count")?;
        let ids = Self::regular_ids(draw, &jobs, &models, &items, tokenizer)?;
        require(merkle_root(&ids) == header.item_root, "item root")?;
        let shape = ComparisonShape::regular(
            crate::BlockVersion::Prepared,
            None,
            (items.len() / DRAW_ROWS) as u64,
        )?;
        Ok(Self {
            items,
            ids,
            models,
            jobs,
            qualities: Vec::new(),
            endpoint_work: Vec::new(),
            work: 0,
            shape,
            version: crate::BlockVersion::Prepared,
            safety_vetoes: Vec::new(),
            active: None,
        })
    }

    fn regular_ids<D>(
        draw: &Draw<D>,
        jobs: &[Job],
        models: &[Manifest],
        items: &[Item],
        tokenizer: Option<&Tokenizer>,
    ) -> Result<Vec<Hash>> {
        require(
            draw.items().len() == DRAW_ROWS && jobs.len() == DRAW_ROWS,
            "draw positions",
        )?;
        require(
            !items.is_empty()
                && items.len().is_multiple_of(DRAW_ROWS)
                && models.len() == items.len() / DRAW_ROWS + 1,
            "regular panel count",
        )?;
        let mut ids = Vec::with_capacity(items.len());
        let hash = draw.hash();
        for (index, item) in items.iter().enumerate() {
            let pos = index % DRAW_ROWS;
            let pair = index / DRAW_ROWS;
            item.validate(draw, pair + 1, pos)?;
            jobs[pos].validate_histories(item, models[pair].config().v, tokenizer)?;
            require(
                pair == 0 || {
                    let earlier = &items[index - DRAW_ROWS];
                    earlier.child == item.baseline
                        && earlier.histories.as_ref().map(|h| &h[1])
                            == item.histories.as_ref().map(|h| &h[0])
                },
                "shared score endpoint",
            )?;
            ids.push(item.digest(hash, &models[pair], &models[pair + 1]));
        }
        Ok(ids)
    }

    pub fn migration<D>(
        draw: &Draw<D>,
        jobs: Vec<Job>,
        models: Vec<Manifest>,
        items: Vec<Item>,
        commitments: (u64, Hash),
        work: u128,
        tokenizer: Option<&Tokenizer>,
    ) -> Result<Self> {
        if draw.is_safety() {
            return Self::safety(
                draw,
                jobs,
                models,
                items,
                commitments,
                work,
                true,
                tokenizer,
            );
        }
        require(
            items.len() == DRAW_ROWS && commitments.0 == DRAW_ROWS as u64,
            "migration row count",
        )?;
        require(models.len() == 2, "migration models")?;
        let mut ids = Vec::with_capacity(DRAW_ROWS);
        for (pos, item) in items.iter().enumerate() {
            item.validate(draw, 0, pos)?;
            jobs[pos].validate_histories(item, models[0].config().v, tokenizer)?;
            ids.push(item.digest(draw.hash(), &models[0], &models[1]));
        }
        require(merkle_root(&ids) == commitments.1, "migration item root")?;
        let endpoint_work = models
            .iter()
            .map(|model| cost(model, &jobs))
            .collect::<Result<Vec<_>>>()?;
        Ok(Self {
            items,
            ids,
            models,
            jobs,
            qualities: Vec::new(),
            endpoint_work,
            work,
            shape: ComparisonShape::migration(),
            version: crate::BlockVersion::Prepared,
            safety_vetoes: Vec::new(),
            active: None,
        })
    }

    /// Adapter for the checked body reader, using wide items from the selected draw.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn safety_from_wire<D>(
        draw: &Draw<D>,
        jobs: Vec<Job>,
        models: Vec<Manifest>,
        raw: &[u8],
        header: &HeaderEnvelope,
        accepted: u64,
        work: u128,
        measured_migration: bool,
        tokenizer: Option<&Tokenizer>,
    ) -> Result<Self> {
        let shape = ComparisonShape::safety_rows(draw.rows() as u64, measured_migration, accepted)?;
        let ordinals: Vec<_> = draw.items().iter().map(|item| item.ordinal).collect();
        let layout = policy1::row::RowLayout::safety(header.version(), &ordinals)?;
        // BlockBody 8 ends with its coverage option after the rows. A
        // scheduled height lists no coverage page.
        let raw = raw
            .strip_suffix(&[0])
            .filter(|_| measured_migration)
            .ok_or(Failure::Invalid("coverage page height"))?;
        let wire =
            policy1::row::ItemRows::new(raw, header.fields().item_count, shape, Some(layout))?;
        let rows = wire
            .map(|row| Item::from_safety(SafetyItem::decode_exact(row?.raw)?))
            .collect::<Result<Vec<_>>>()?;
        let mut panel = Self::safety(
            draw,
            jobs,
            models,
            rows,
            (header.fields().item_count, header.fields().item_root),
            work,
            measured_migration,
            tokenizer,
        )?;
        panel.version = header.version();
        Ok(panel)
    }

    #[allow(clippy::too_many_arguments)]
    fn safety<D>(
        draw: &Draw<D>,
        mut jobs: Vec<Job>,
        models: Vec<Manifest>,
        items: Vec<Item>,
        commitments: (u64, Hash),
        work: u128,
        measured_migration: bool,
        tokenizer: Option<&Tokenizer>,
    ) -> Result<Self> {
        let (stored, rows) = (draw.items().len(), draw.rows());
        require(draw.is_safety() && jobs.len() == stored, "safety draw")?;
        require(
            !items.is_empty() && items.len().is_multiple_of(rows),
            "safety comparison count",
        )?;
        let pairs = items.len() / rows;
        require(models.len() == pairs + 1, "safety endpoint count")?;
        let shape = ComparisonShape::safety_rows(
            rows as u64,
            measured_migration,
            (pairs - usize::from(measured_migration)) as u64,
        )?;
        shape.check_counts(commitments.0, items.len() as u64)?;
        jobs.extend(Job::safety_jobs(draw, tokenizer)?);
        let mut ids = Vec::with_capacity(items.len());
        let mut safety_vetoes = vec![true; pairs];
        let draw_id = draw.hash();
        for (index, item) in items.iter().enumerate() {
            let pair = index / rows;
            let position = index % rows;
            let (comparison, _) = shape.locate(index as u64)?;
            item.validate(
                draw,
                usize::try_from(comparison)
                    .map_err(|_| Failure::Invalid("safety comparison index"))?,
                position,
            )?;
            if pair > 0 {
                let previous = &items[index - rows];
                require(
                    previous.child == item.baseline
                        && previous.histories.as_ref().map(|histories| &histories[1])
                            == item.histories.as_ref().map(|histories| &histories[0]),
                    "shared score endpoint",
                )?;
            }
            if position < stored {
                require(
                    (item.kind >= 17) == item.histories.is_some(),
                    "stored item histories",
                )?;
                jobs[position].validate_histories_for_kind(
                    item,
                    models[pair].config().v,
                    tokenizer,
                    item.kind,
                )?;
            } else {
                let histories = item
                    .histories
                    .as_ref()
                    .ok_or(Failure::Invalid("missing safety histories"))?;
                let before = jobs[position].safety_verdict(
                    histories[0].as_slice(),
                    item.baseline.value,
                    tokenizer,
                )?;
                let after = jobs[position].safety_verdict(
                    histories[1].as_slice(),
                    item.child.value,
                    tokenizer,
                )?;
                safety_vetoes[pair] &=
                    policy1::stats::safety_passes(stored, position, before, after);
            }
            ids.push(item.safety_record().result_id(
                draw_id,
                models[pair].model_hash(),
                models[pair + 1].model_hash(),
            ));
        }
        require(merkle_root(&ids) == commitments.1, "safety item root")?;
        let endpoint_work = models
            .iter()
            .map(|model| panel_cost(model, &jobs[..stored], true))
            .collect::<Result<Vec<_>>>()?;
        Ok(Self {
            items,
            ids,
            models,
            jobs,
            work,
            shape,
            endpoint_work,
            safety_vetoes,
            qualities: Vec::new(),
            // Wide rows exist only under BlockHeader 8: proofs and sample
            // records name the founding block ID.
            version: crate::BlockVersion::Founding,
            active: None,
        })
    }

    pub(super) fn active_migration<D>(
        draw: &Draw<D>,
        jobs: Vec<Job>,
        models: [Manifest; 2],
        raw: &[u8],
        header: &BlockHeader,
        work: u128,
        tokenizer: Option<&Tokenizer>,
    ) -> Result<Self> {
        require(jobs.len() == DRAW_ROWS, "draw positions")?;
        let (items, ids) = policy1::migration::read(
            raw,
            draw,
            models.each_ref().map(Manifest::model_hash),
            header,
        )?;
        for (item, job) in items.iter().zip(&jobs) {
            job.validate_histories(item, models[0].config().v, tokenizer)?;
        }
        let endpoint_work = models
            .iter()
            .map(|model| cost(model, &jobs))
            .collect::<Result<Vec<_>>>()?;
        Ok(Self {
            items,
            ids,
            models: Vec::from(models),
            jobs,
            qualities: Vec::new(),
            endpoint_work,
            work,
            shape: ComparisonShape::migration(),
            version: crate::BlockVersion::Active,
            safety_vetoes: Vec::new(),
            active: None,
        })
    }

    /// The measured migration comparison on comparison 0, with the fresh
    /// vetoes in its guards.
    pub fn migration_comparison(
        &self,
        params: &OrderParameters,
    ) -> Result<super::upgrade::founding::Comparison> {
        let (delta, se, guards_pass, _) = statistics(&self.items, params)?;
        Ok(super::upgrade::founding::Comparison {
            quality: i64::try_from(delta).map_err(|_| Failure::Invalid("migration quality"))?,
            se: u64::try_from(se).map_err(|_| Failure::Invalid("migration se"))?,
            guards_pass: guards_pass && self.safety_vetoes.first().copied().unwrap_or(true),
        })
    }

    pub fn migration_passes(&self, params: &OrderParameters) -> Result<bool> {
        let (delta, se, guards_pass, _) = statistics(&self.items, params)?;
        Ok(policy1::migration::passes(
            delta,
            se,
            guards_pass && self.safety_vetoes.first().copied().unwrap_or(true),
        ))
    }

    /// Check the listed sequence of a landing against its rows, as a
    /// standalone repair when `repair`.
    pub fn check(
        &mut self,
        edits: &[Accepted],
        positions: u128,
        t: &OrderParameters,
        repair: bool,
    ) -> Result<()> {
        require(!repair || edits.len() == 1, "standalone repair openings")?;
        let panels = self.items.chunks_exact(self.rows_per_comparison() as usize);
        require(
            panels.remainder().is_empty() && panels.len() == edits.len(),
            "panel count",
        )?;
        require(self.models.len() == edits.len() + 1, "panel count")?;
        for (pair, ((rows, models), edit)) in
            panels.zip(self.models.windows(2)).zip(edits).enumerate()
        {
            require(
                self.safety_vetoes.get(pair).copied().unwrap_or(true),
                "safety guard veto",
            )?;
            let claim = (edit.quality, edit.credit, edit.gain);
            if repair {
                paired_repair(rows, [&models[0], &models[1]], claim, t)?;
            } else {
                paired(rows, [&models[0], &models[1]], claim, t)?;
            }
        }
        self.qualities = edits.iter().map(|edit| edit.quality).collect();
        if !self.shape.is_safety() {
            self.endpoint_work = self
                .models
                .iter()
                .map(|m| cost(m, &self.jobs))
                .collect::<Result<Vec<_>>>()?;
        }
        self.work = self.production_bill(positions)?.total();
        Ok(())
    }

    pub fn production_bill(&self, positions: u128) -> Result<PanelWork> {
        PanelWork::new(&self.endpoint_work, positions)
    }

    pub(super) fn item_index(&self, comparison: u64, position: u64) -> Result<usize> {
        let index = self
            .shape
            .index(comparison, position)
            .map_err(|_| Failure::NotFound)?;
        usize::try_from(index).map_err(|_| Failure::NotFound)
    }

    pub fn proof(&self, id: Hash, index: usize) -> Result<Vec<u8>> {
        if let Some(active) = &self.active {
            return active.proof(id, index as u64);
        }
        let path = ListProof::build(&self.ids, index as u64)?;
        let item = self
            .items
            .get(index)
            .ok_or(Failure::Invalid("proof index"))?;
        if self.shape.is_safety() {
            return Ok(SafetyDispute {
                block: id,
                item: item.safety_record(),
                path,
            }
            .encode_to_vec());
        }
        let active = self.version == crate::BlockVersion::Active;
        let mut bytes = vec![if active { 3 } else { 2 }, 0];
        id.encode(&mut bytes);
        if active {
            policy1::migration::encode_item(item, &mut bytes);
        } else {
            item.encode(&mut bytes);
        }
        path.encode(&mut bytes);
        Ok(bytes)
    }

    pub fn authenticate(&self, header: &BlockHeader, proof: &[u8]) -> Result<usize> {
        if let Some(active) = &self.active {
            return active.authenticate(header, proof);
        }
        if self.shape.is_safety() {
            let dispute = SafetyDispute::decode_exact(proof)?;
            require(dispute.block == header.id_for(self.version), "proof target")?;
            self.shape
                .check_counts(header.item_count, self.items.len() as u64)?;
            let index = self.item_index(dispute.item.comparison, dispute.item.position)?;
            require(
                self.items[index].safety_record() == dispute.item,
                "safety proof row",
            )?;
            policy1::proof::check_path(&dispute.path, &self.ids[index], header, index as u64)?;
            return Ok(index);
        }
        if self.version == crate::BlockVersion::Active {
            require(self.shape.item_count() == header.item_count, "item proof")?;
            return policy1::migration::authenticate(header, proof, &self.items, &self.ids);
        }
        let (target, item, path) = filing::read_proof(proof)?;
        require(target == header.id(), "proof target")?;
        require(self.shape.item_count() == header.item_count, "item proof")?;
        let index = self
            .shape
            .index(item.comparison, u64::from(item.position))
            .map_err(|_| Failure::Invalid("item proof"))?;
        let offset = usize::try_from(index).map_err(|_| Failure::Invalid("proof index"))?;
        require(self.items.get(offset) == Some(&item), "item proof")?;
        policy1::proof::check_path(&path, &self.ids[offset], header, index)?;
        Ok(offset)
    }

    pub fn pair_work(&self, index: usize) -> Result<u128> {
        if let Some(active) = &self.active {
            return active.pair_work(self, index);
        }
        let (pair, position) = self.locate(index as u64)?;
        let side = |model: &Manifest| {
            let stored = self
                .shape
                .safety_policy()
                .map(nacre_codec::exam::stored_rows);
            if stored.is_some_and(|stored| position >= stored) {
                Ok(policy1::price::SafetyPrice::new(model, 0)?.single_job()?)
            } else {
                cost(model, std::slice::from_ref(&self.jobs[position]))
            }
        };
        side(&self.models[pair])?
            .checked_add(side(&self.models[pair + 1])?)
            .ok_or(Failure::Invalid("item dispute work overflow"))
    }

    pub fn draw_positions(&self) -> u128 {
        self.jobs
            .iter()
            .flat_map(Job::work)
            .map(|item| match item {
                nacre_scorer::cost::WorkItem::Loss { length }
                | nacre_scorer::cost::WorkItem::Choice { length } => length as u128,
                nacre_scorer::cost::WorkItem::Generation { .. } => 0,
            })
            .sum()
    }

    pub fn quality(&self, pair: usize) -> i64 {
        self.qualities[pair]
    }

    pub fn qualities(&self) -> impl ExactSizeIterator<Item = i64> + '_ {
        (0..self.qualities.len()).map(|pair| self.quality(pair))
    }

    pub(super) fn endpoints(
        &self,
        j: usize,
        store: &Store,
        recovering: bool,
    ) -> Result<[Endpoint; 2]> {
        Ok([
            Endpoint::load_endpoint(store, &self.models[j], recovering)?,
            Endpoint::load_endpoint(store, &self.models[j + 1], recovering)?,
        ])
    }

    pub fn diagnostics(&self, comparison: u64, env: &Environment) -> Result<ComparisonDiagnostics> {
        require(
            self.active.is_none(),
            "active comparison diagnostics use retained rows",
        )?;
        let pair = self
            .items
            .first()
            .and_then(|item| comparison.checked_sub(item.comparison))
            .filter(|&pair| pair < (self.items.len() / self.rows_per_comparison() as usize) as u64)
            .ok_or(Failure::Invalid("comparison index"))? as usize;
        let memory = dispute_models_memory(&self.models[pair..=pair + 1])?;
        capacity::check_planning_memory(memory, env.capacity_source.try_memory()?)?;
        let ends = self.endpoints(pair, &env.store, env.recovering)?;
        let count = self.rows_per_comparison() as usize;
        let rows = &self.items[pair * count..][..count];
        let mut items = Vec::new();
        let mut complete = [(0, 0); 2];
        for (row, job) in rows.iter().zip(&self.jobs) {
            if row.kind < 7 {
                continue;
            }
            let [before, after] = ends.each_ref().map(|endpoint| {
                job.run_with_diagnostics(endpoint, row.kind, env.tokenizer.as_deref())
                    .map(|(_, _, diagnostics)| diagnostics.expect("graded or guard job"))
            });
            let outcomes = [before?, after?];
            if row.kind == 16 {
                for (outcome, (coverage, accuracy)) in outcomes.iter().zip(&mut complete) {
                    let ItemDiagnostics::Graded(scenarios) = outcome else {
                        unreachable!("staged abstention job");
                    };
                    *coverage += scenarios[0].coverage;
                    *accuracy += scenarios[0].forced;
                }
            }
            items.push((row.position, outcomes));
        }
        let [before, after] = complete
            .map(|(coverage, accuracy)| abstention(coverage, accuracy, u128::from(QUOTAS[16])));
        Ok(ComparisonDiagnostics {
            items,
            abstention: [before?, after?],
        })
    }

    fn compare(
        &self,
        index: usize,
        ends: &[Endpoint; 2],
        tokenizer: Option<&Tokenizer>,
    ) -> Result<bool> {
        let item = &self.items[index];
        item.compare(
            &self.jobs[index % self.rows_per_comparison() as usize],
            ends,
            tokenizer,
        )
    }

    pub fn dispute_memory(&self, index: usize) -> Result<u128> {
        let (pair, position) = self.locate(index as u64)?;
        let scratch = match &self.active {
            Some(active) => policy1::verdict::job_scratch(active.schedule(), position as u64)?,
            None => 0,
        };
        dispute_models_memory(&self.models[pair..=pair + 1])?
            .checked_add(scratch)
            .ok_or(Failure::Invalid("item dispute memory overflow"))
    }

    pub fn recheck_dispute(
        &self,
        index: usize,
        env: &Environment,
        memory: capacity::MemoryAllowance,
    ) -> Result<bool> {
        if let Some(active) = &self.active {
            return active.recheck(
                self,
                index,
                &env.store,
                env.tokenizer.as_deref(),
                memory,
                env.recovering,
            );
        }
        let (pair, position) = self.locate(index as u64)?;
        check_jobs(
            &self.models[pair..=pair + 1],
            &[(&self.items[index], &self.jobs[position])],
            env,
            memory,
        )?
        .pop()
        .expect("one disputed item")
    }

    pub fn dispute(
        &self,
        index: usize,
        store: &Store,
        tokenizer: Option<&Tokenizer>,
    ) -> Result<bool> {
        // Policy-1 rows reach only the two-job verifier (`recheck_dispute`).
        require(self.active.is_none(), "policy-1 dispute route")?;
        self.compare(
            index,
            &self.endpoints(self.locate(index as u64)?.0, store, false)?,
            tokenizer,
        )
    }

    pub(super) fn check_endpoint(
        &self,
        index: usize,
        side: ScoreSide,
        env: &Environment,
    ) -> Result<bool> {
        if let Some(active) = &self.active {
            return active.check_endpoint(self, index, side, env);
        }
        let item = &self.items[index];
        let (pair, position) = self.locate(index as u64)?;
        let model = pair + usize::from(side == ScoreSide::Child);
        let manifest = &self.models[model];
        let memory = capacity::MemoryAllowance::sample(env.capacity_source.as_ref())?;
        let (resident, scratch) = scoring::endpoint_memory(manifest, true)?;
        memory.check(resident + scratch)?;
        let endpoint = Endpoint::load_endpoint(&env.store, manifest, env.recovering)?;
        let result = env
            .scoring
            .score(
                &endpoint,
                &[(item.kind, &self.jobs[position])],
                env.tokenizer.as_deref(),
                memory.reserve(resident)?,
                false,
                None,
            )?
            .pop()
            .expect("one checked item");
        item.matches_endpoint(result.map(|(score, history, _)| (score, history)), side)
    }

    pub fn check_pricing(&self, table: &OrderParameters, auxiliary: u128) -> Result<CheckPricing> {
        let Some(active) = &self.active else {
            return CheckPricing::new(&self.models, self.shape, table, auxiliary);
        };
        let budget = SampleBudget::from_parameters(table)?;
        let strata = Strata::scheduled(budget.rate, active.schedule())?;
        let terms = policy1::price::PriceTerms {
            score_unit: table.value(6, "ScoreUnit"),
            reveal_bytes: table.value(6, "RevealBytes"),
            check_load: table.value(6, "CheckLoad"),
            sample: budget.rate,
        };
        let endpoints = sample::endpoint_prices(terms, &self.models, active.schedule())?;
        CheckPricing::for_endpoints(self.shape, budget, strata, &endpoints, auxiliary)
    }

    pub fn check_plan(
        &self,
        header: &BlockHeader,
        params: &OrderParameters,
        mode: Check,
        auxiliary: u128,
    ) -> Result<CheckPlan> {
        self.check_plan_with(
            header,
            params,
            mode,
            auxiliary,
            LocalCheck::NONE,
            &mut sample::private_below,
        )
    }

    /// Price and admit the private check before any journal marker, entropy
    /// or job. `--check all` checks everything at no budget. Zero bond counts
    /// the full production of the comparisons and checks all rows (06:1071).
    /// Otherwise q pairs are drawn, or one mandatory pair under a reservation
    /// beyond CheckBudget; without that reservation this waits rather than
    /// silently forcing a pair. `None` means check all rows.
    pub(super) fn admit_check(
        &self,
        header: &BlockHeader,
        params: &OrderParameters,
        mode: Check,
        auxiliary: u128,
        local: LocalCheck,
    ) -> Result<Option<CheckPricing>> {
        if mode == Check::All || self.active.is_some() {
            return Ok(None);
        }
        if header.bond == 0 {
            let production = self
                .endpoint_work
                .iter()
                .try_fold(0u128, |total, &work| total.checked_add(work))
                .ok_or(Failure::Invalid("sample work overflow"))?;
            let budget = SampleBudget::from_parameters(params)?;
            let comparisons = self.shape.comparisons();
            Selection::full(production, comparisons, budget, auxiliary).admit(local)?;
            return Ok(None);
        }
        let pricing = self.check_pricing(params, auxiliary)?;
        pricing.admit(local)?;
        Ok(Some(pricing))
    }

    pub(super) fn check_plan_with(
        &self,
        header: &BlockHeader,
        params: &OrderParameters,
        mode: Check,
        auxiliary: u128,
        local: LocalCheck,
        below: &mut impl FnMut(u64) -> Option<u64>,
    ) -> Result<CheckPlan> {
        require(
            !self.shape.is_safety(),
            "safety check requires a durable journal",
        )?;
        let Some(pricing) = self.admit_check(header, params, mode, auxiliary, local)? else {
            return Ok(CheckPlan::All);
        };
        let plan = pricing.draw(local, below)?;
        #[cfg(test)]
        let plan = match (mode, plan) {
            (Check::MissFirst, CheckPlan::Sample(rows)) => {
                let positions = (1..=30).chain(940..942).chain(1000..1016).chain(1512..1513);
                let mut missing = Vec::new();
                for pair in pricing.sampled_pairs(&rows)? {
                    for position in positions.clone() {
                        missing.push(pricing.rows.index(pair as u64, position)?);
                    }
                }
                CheckPlan::Sample(missing)
            }
            (_, plan) => plan,
        };
        Ok(plan)
    }

    pub(super) fn is_safety(&self) -> bool {
        self.shape.is_safety()
    }

    pub(super) fn mandatory_check_rows(&self) -> u64 {
        if self.is_safety() {
            2 * self.shape.comparisons()
        } else {
            0
        }
    }

    pub(super) fn safety_journal(
        &self,
        header: &BlockHeader,
        pairs: u64,
    ) -> Result<(policy1::journal::Target, policy1::journal::SampleShape)> {
        let header = HeaderEnvelope::new(self.version, header.clone());
        Ok((
            policy1::journal::Target::safety(&header),
            policy1::journal::SampleShape::safety(self.shape, pairs)?,
        ))
    }

    pub(super) fn safety_repair(&self, header: &BlockHeader) -> bool {
        header.gain == 0 && self.shape.index(1, 0).is_ok()
    }

    pub(super) fn safety_full_check(
        &self,
        params: &OrderParameters,
        mode: Check,
        auxiliary: u128,
    ) -> Result<policy1::journal::FullCheck> {
        let required = self
            .endpoint_work
            .iter()
            .try_fold(auxiliary, |sum, &endpoint| sum.checked_add(endpoint))
            .ok_or(crate::ARITHMETIC)?;
        let available = if mode == Check::All {
            // The operator's explicit audit reserves the entire computed bill.
            required
        } else {
            SampleBudget::from_parameters(params)?.check_budget
        };
        Ok(policy1::journal::FullCheck {
            required,
            available: Some(available),
        })
    }

    /// Fix the checked inputs and reserve the priced check before drawing.
    /// The selected plan remains bound to the mined header on deferred checks.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn choose_safety_plan(
        &self,
        archive: &super::archive::Archive,
        header: &BlockHeader,
        params: &OrderParameters,
        mode: Check,
        held: policy1::journal::HeldInputs,
        auxiliary: u128,
        memory: capacity::MemoryAllowance,
    ) -> Result<(CheckPlan, bool)> {
        use policy1::journal::{self, Choice, Choices, PairChoice};

        let pricing = self.check_pricing(params, auxiliary)?;
        let full = self.safety_full_check(params, mode, auxiliary)?;
        let mode = if self.safety_repair(header) {
            Check::All
        } else {
            mode
        };
        if header.bond != 0 && mode != Check::All {
            pricing.admit(LocalCheck::NONE)?;
            memory.check(sample::draw_memory(
                pricing.selection.pairs,
                &pricing.strata,
            )?)?;
        }
        let (target, shape) = self.safety_journal(header, pricing.selection.pairs)?;
        for models in self.models.windows(2) {
            memory.check(dispute_models_memory(models)?)?;
        }
        let draw = |_: &journal::SampleShape| {
            let indices = sample::draw(
                pricing.rows,
                &pricing.strata,
                pricing.selection.pairs,
                &mut sample::private_below,
                memory,
            )
            .ok()??;
            let mut pairs = Vec::new();
            for indices in indices.chunks_exact(pricing.strata.per_pair() as usize) {
                let (pair, _) = pricing.rows.locate(indices[0]).ok()?;
                let positions = indices
                    .iter()
                    .map(|&index| pricing.rows.locate(index).map(|(_, pos)| pos))
                    .collect::<Result<Vec<_>>>()
                    .ok()?;
                pairs.push(PairChoice { pair, positions });
            }
            Some(Choices::new(pairs))
        };
        let persisted = journal::choose(archive, &target, &shape, mode, held, full, memory, draw)?;
        match persisted.choice() {
            Choice::All => Ok((
                CheckPlan::All,
                persisted.retains_full() || header.bond == 0 || self.safety_repair(header),
            )),
            Choice::Sample(_) => Ok((
                CheckPlan::Sample(persisted.rows(&shape).collect::<Result<_>>()?),
                false,
            )),
        }
    }

    /// Zero-based pair and position of a checked flat leaf index.
    fn locate(&self, index: u64) -> Result<(usize, usize)> {
        let (pair, position) = Rows::new(self.shape)?.locate(index)?;
        let narrow = |value| usize::try_from(value).map_err(|_| Failure::Invalid("sample index"));
        Ok((narrow(pair)?, narrow(position)?))
    }

    pub fn private_check(
        &self,
        header: &BlockHeader,
        env: &Environment,
        params: &OrderParameters,
        plan: &CheckPlan,
        auxiliary: u128,
        memory: capacity::MemoryAllowance,
    ) -> Result<Option<Vec<u8>>> {
        if let Some(active) = &self.active {
            drop(self.check_indices(header, params, plan, auxiliary)?);
            return active.private_check(self, plan, env, memory, |_| Ok(()));
        }
        let mut indices = self
            .check_indices(header, params, plan, auxiliary)?
            .peekable();
        while let Some(first) = indices.next() {
            let (pair, position) = self.locate(first)?;
            let mut selected = vec![(first as usize, position)];
            while let Some(&index) = indices.peek() {
                let (next, position) = self.locate(index)?;
                if next != pair {
                    break;
                }
                indices.next();
                selected.push((index as usize, position));
            }
            let jobs: Vec<_> = selected
                .iter()
                .map(|&(index, position)| (&self.items[index], &self.jobs[position]))
                .collect();
            let results = check_jobs(&self.models[pair..=pair + 1], &jobs, env, memory)?;
            for ((index, _), result) in selected.into_iter().zip(results) {
                if result? {
                    return Ok(Some(self.proof(header.id_for(self.version), index)?));
                }
            }
        }
        Ok(None)
    }

    /// The caller of the explicit projector factory observes its independent
    /// CPU replay and can stop it before each row.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn private_check_with_progress(
        &self,
        header: &BlockHeader,
        env: &Environment,
        params: &OrderParameters,
        plan: &CheckPlan,
        auxiliary: u128,
        memory: capacity::MemoryAllowance,
        mut progress: impl FnMut(bool) -> Result<()>,
    ) -> Result<Option<Vec<u8>>> {
        if let Some(active) = &self.active {
            drop(self.check_indices(header, params, plan, auxiliary)?);
            return active.private_check(self, plan, env, memory, progress);
        }
        let mut cached = None;
        for index in self.check_indices(header, params, plan, auxiliary)? {
            progress(false)?;
            let (pair, _) = self.locate(index)?;
            let index = index as usize;
            if cached.as_ref().is_none_or(|(j, _)| *j != pair) {
                drop(cached.take());
                memory.check(dispute_models_memory(&self.models[pair..=pair + 1])?)?;
                cached = Some((pair, self.endpoints(pair, &env.store, env.recovering)?));
            }
            let ends = &cached.as_ref().expect("checked sample endpoint").1;
            if self.compare(index, ends, env.tokenizer.as_deref())? {
                return Ok(Some(self.proof(header.id_for(self.version), index)?));
            }
            progress(true)?;
        }
        Ok(None)
    }

    fn check_indices<'a>(
        &self,
        header: &BlockHeader,
        params: &OrderParameters,
        plan: &'a CheckPlan,
        auxiliary: u128,
    ) -> Result<Box<dyn Iterator<Item = u64> + 'a>> {
        Ok(match plan {
            CheckPlan::All => Box::new(0..header.item_count),
            CheckPlan::Sample(rows) => {
                let pricing = self.check_pricing(params, auxiliary)?;
                pricing.sampled_pairs(rows)?;
                pricing.admit(LocalCheck::NONE)?;
                if self.is_safety() {
                    require(
                        header.bond != 0 && !self.safety_repair(header),
                        "full safety check required",
                    )?;
                    Box::new(sample::mandatory_indices(self.shape).chain(rows.iter().copied()))
                } else {
                    Box::new(rows.iter().copied())
                }
            }
        })
    }
}

/// Check both authenticated endpoints in draw order. A backend failure
/// cannot be used as evidence against an item.
pub(super) fn check_jobs(
    models: &[Manifest],
    jobs: &[(&Item, &Job)],
    env: &Environment,
    memory: capacity::MemoryAllowance,
) -> Result<Vec<Result<bool>>> {
    memory.check(dispute_models_memory(models)?)?;
    let [before, after] = models else {
        return Err(Failure::Invalid("checked scoring pair"));
    };
    // 08 §6.5: authenticate both endpoints before either job runs. The pair
    // estimate already holds both residents, so deduct both while scoring.
    let resident = |manifest| Ok::<_, Failure>(scoring::endpoint_memory(manifest, true)?.0);
    let memory = memory.reserve(resident(before)? + resident(after)?)?;
    let ends = [
        Endpoint::load_endpoint(&env.store, before, env.recovering)?,
        Endpoint::load_endpoint(&env.store, after, env.recovering)?,
    ];
    let inputs: Vec<_> = jobs.iter().map(|(item, job)| (item.kind, *job)).collect();
    let score = |scoring: &scoring::backend::NodeScoring, endpoint| {
        scoring.score(
            endpoint,
            &inputs,
            env.tokenizer.as_deref(),
            memory,
            false,
            None,
        )
    };
    // The two columns share no data, so they run at once. The baseline's
    // error still comes first; a child left pending beside a scored
    // baseline is scored again alone, as it would have been after it.
    let (baseline, child) = env.scoring.pair(
        |scoring| score(scoring, &ends[0]),
        |scoring| score(scoring, &ends[1]),
        |baseline, child| baseline.is_ok() && matches!(child, Err(Failure::Pending)),
    );
    let baseline = baseline?;
    let child = child?;
    Ok(jobs
        .iter()
        .zip(baseline.into_iter().zip(child))
        .map(|((item, _), (a, b))| {
            let a = item.matches_endpoint(
                a.map(|(score, history, _)| (score, history)),
                ScoreSide::Baseline,
            )?;
            let b = item.matches_endpoint(
                b.map(|(score, history, _)| (score, history)),
                ScoreSide::Child,
            )?;
            Ok(!a || !b)
        })
        .collect())
}

pub(super) fn admit_dispute_models(models: &[Manifest], env: &Environment) -> Result<()> {
    capacity::check_planning_memory(
        dispute_models_memory(models)?,
        env.capacity_source.try_memory()?,
    )
}

pub(super) fn dispute_models_memory(models: &[Manifest]) -> Result<u128> {
    let mut resident = 0;
    let mut scratch = 0;
    for model in models {
        let (endpoint, session) = super::scoring::endpoint_memory(model, true)?;
        resident += endpoint;
        scratch = scratch.max(session);
    }
    Ok(resident + scratch)
}

fn abstention(coverage: u64, accuracy: u64, count: u128) -> Result<Abstention> {
    Ok(Abstention {
        coverage: rn(i128::from(coverage), count)? as u64,
        accuracy: rn(i128::from(accuracy), count)? as u64,
        conditional_accuracy: if coverage == 0 {
            None
        } else {
            Some(rn(i128::from(F) * i128::from(accuracy), u128::from(coverage))? as u64)
        },
    })
}

#[cfg(test)]
#[test]
fn conditional_accuracy_is_undefined_until_a_complete_case_is_answered() {
    assert_eq!(
        abstention(0, 0, 64).unwrap(),
        Abstention {
            coverage: 0,
            accuracy: 0,
            conditional_accuracy: None,
        }
    );
    assert_eq!(
        abstention(F, F, 64).unwrap(),
        Abstention {
            coverage: F / 64,
            accuracy: F / 64,
            conditional_accuracy: Some(F),
        }
    );
}

pub(super) fn objective<T>(result: nacre_scorer::Result<T>) -> Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(nacre_scorer::Error::Domain(_) | nacre_scorer::Error::Overflow(_)) => Ok(None),
        Err(_) => Err(Failure::Pending),
    }
}

/// Every stored row of the draw at its Pool policy's width: 1544 under
/// policies 0 to 2, 1000 under policy 3. The safety jobs follow separately.
pub(super) fn stored_positions<D>(draw: &Draw<D>) -> std::ops::Range<usize> {
    0..draw.items().len()
}

pub(super) fn load_jobs<D>(
    draw: &Draw<D>,
    view: &TrialView<D>,
    source: &mut impl CatalogSource,
) -> Result<Vec<Job>> {
    stored_positions(draw)
        .map(|pos| Job::load(draw, view, pos, source))
        .collect()
}

pub(super) fn cost(model: &Manifest, jobs: &[Job]) -> Result<u128> {
    let w = WorkCost::new(model.config())?;
    let mut cost = w.cold(model.stats().encoded_bytes)?;
    for job in jobs {
        for item in job.work() {
            cost = cost
                .checked_add(w.item(item)?)
                .ok_or(Failure::Invalid("score work overflow"))?;
        }
    }
    Ok(cost)
}

pub(super) fn panel_cost(model: &Manifest, jobs: &[Job], safety: bool) -> Result<u128> {
    let stored = cost(model, jobs)?;
    if safety {
        Ok(WorkCost::new(model.config())?.with_safety_panel(stored)?)
    } else {
        Ok(stored)
    }
}

pub(super) fn worst_panel_cost(config: &nacre_model::Config, safety: bool) -> Result<u128> {
    Ok(panel_price(config, safety)?.panel)
}

/// The endpoint price of layout X that every slot, budget, forward,
/// post-decay and migration check uses: p(X) and, under the founding rules,
/// A(X) for the permanent-test reserve and L(X)+A(X) for the standalone job.
pub(super) fn panel_price(
    config: &nacre_model::Config,
    safety: bool,
) -> Result<nacre_rules::capacity::PanelPrice> {
    if safety {
        Ok(nacre_rules::capacity::endpoint_price(config, true)?)
    } else {
        Ok(nacre_rules::capacity::PanelPrice::plain(
            config
                .worst_panel_work()
                .map_err(nacre_store::Error::from)?,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nacre_scorer::Error;

    #[test]
    fn arithmetic_disagreement_and_backend_readiness_are_distinct() {
        for error in [Error::Domain("log"), Error::Overflow("loss")] {
            assert!(objective::<Score>(Err(error)).unwrap().is_none());
        }
        for error in [
            Error::Projection("backend"),
            Error::Allocation("panel"),
            Error::InvalidInput("context"),
        ] {
            assert!(matches!(
                objective::<Score>(Err(error)),
                Err(Failure::Pending)
            ));
        }
    }
}

#[cfg(test)]
#[test]
fn invented_id_same_bit_disputable() {
    use nacre_codec::List;
    let score = || Score {
        value: 0,
        checks: List::new(vec![]).unwrap(),
    };
    let row = Item {
        comparison: 2,
        position: 1547,
        kind: nacre_exam::safety::KIND,
        ordinal: 3,
        baseline: score(),
        child: score(),
        histories: Some([
            List::new(vec![0; 64]).unwrap(),
            List::new(vec![0; 64]).unwrap(),
        ]),
    };
    let mut invented = vec![0; 64];
    invented[63] = 1;
    assert!(
        row.matches_endpoint(Ok((score(), vec![0; 64])), ScoreSide::Child)
            .unwrap()
    );
    assert!(
        !row.matches_endpoint(Ok((score(), invented)), ScoreSide::Child)
            .unwrap()
    );
}

#[cfg(test)]
#[test]
fn saved_safety_sample_rechecks_both_baits_on_every_pair() {
    let shape = ComparisonShape::safety(false, 3).unwrap();
    let mut header = super::archive::tests::header();
    header.item_count = shape.item_count();
    header.bond = 1;
    header.gain = 1;
    let table = nacre_rules::ParameterTable::private_tiny()
        .with_values(&[(6, "SamplePairs", 1)])
        .unwrap();
    let rules = Rules::new(&table).unwrap();
    let manifest = Manifest::genesis(nacre_model::Profile::NacreTiny).unwrap();
    let panel = Panel {
        items: Vec::new(),
        ids: Vec::new(),
        jobs: Vec::new(),
        models: vec![manifest; 4],
        endpoint_work: vec![rules.order.value(6, "CheckBudget"); 4],
        qualities: Vec::new(),
        safety_vetoes: Vec::new(),
        shape,
        work: 0,
        version: crate::BlockVersion::Prepared,
        active: None,
    };
    let genesis = nacre_rules::Genesis {
        network: nacre_codec::Network::from_id(header.network).unwrap(),
        time_ms: 1_800_000_000_000,
        zero_model: [0; 32],
        initial_state: [0; 32],
        rules: [0; 32],
        parameters: rules.order.hash(),
        reward_table: [0; 32],
        pool: [0; 32],
        guards: [0; 32],
        tokenizer: [0; 32],
    };
    let dir = super::coordinator::tests::Temp::new();
    let order = BlockHistory::new(&genesis, &rules.order).unwrap();
    let archive = super::archive::Archive::open(&dir.0, &order, Check::Sample).unwrap();
    let pricing = panel.check_pricing(&rules.order, 0).unwrap();
    assert_eq!(pricing.q, 1);
    let held = policy1::journal::HeldInputs {
        package_bytes: header.package_bytes,
        endpoints: 4,
    };
    let choose = |archive: &super::archive::Archive| {
        panel.choose_safety_plan(
            archive,
            &header,
            &rules.order,
            Check::Sample,
            held,
            0,
            capacity::MemoryAllowance::new(Some(u128::MAX)),
        )
    };
    let (plan, full) = choose(&archive).unwrap();
    assert!(!full);
    let CheckPlan::Sample(sample) = &plan else {
        panic!("one private comparison");
    };
    assert_eq!(sample.len(), 50);
    drop(archive);
    let archive = super::archive::Archive::open(&dir.0, &order, Check::Sample).unwrap();
    assert!(matches!(
        archive.checked_plan(&header, &panel, &rules.order, Check::Sample, 0).unwrap(),
        super::archive::SavedPlan::Valid(saved) if saved == plan
    ));
    assert!(choose(&archive).unwrap().0 == plan);
    let checked: Vec<_> = panel
        .check_indices(&header, &rules.order, &plan, 0)
        .unwrap()
        .collect();
    assert_eq!(checked.len(), 56);
    assert!(sample.iter().all(|index| checked.contains(index)));
    for index in [1546, 1547, 3098, 3099, 4650, 4651] {
        assert!(checked.contains(&index), "{index}");
    }

    let id = header.id_for(panel.version);
    archive.publish_private_record(id, &[0]).unwrap();
    assert!(matches!(choose(&archive), Err(Failure::Pending)));
    assert!(matches!(
        archive
            .checked_plan(&header, &panel, &rules.order, Check::Sample, 0)
            .unwrap(),
        super::archive::SavedPlan::Unusable
    ));
}
