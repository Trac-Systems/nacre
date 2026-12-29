use nacre_codec::{Error, exam::DRAW_ROWS};
use nacre_model::Config;
use nacre_scorer::cost::{WorkCost, WorkItem, packed_bytes};

use crate::capacity::{
    Exponents, POSITION_COST, SLOT_BYTES, ScaledLimit, ScoreEnvelope, score_envelope, slot_limit,
};

use super::{Band, FACTORS, FamilyClass, MAX_SCALE, Plan, Registry, Schedule};

const WINDOW: u64 = 144;
const FINALITY: u64 = 24;
const HEIGHTS: u16 = 96;
const PROBES: usize = 16;
const REQUIRED: usize = 12;
const ARITHMETIC: Error = Error::InvalidValue("outcome capacity arithmetic");
const OUT_OF_SEQUENCE: Error = Error::InvalidValue("outcome delivery window out of sequence");

fn next_delivery(height: u64) -> Option<u64> {
    let window = height.saturating_sub(FINALITY) / WINDOW + 1;
    window.checked_mul(WINDOW)?.checked_add(FINALITY)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DifficultyError {
    MissingHistory,
    Invalid(Error),
}

impl From<Error> for DifficultyError {
    fn from(error: Error) -> Self {
        Self::Invalid(error)
    }
}

impl std::fmt::Display for DifficultyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingHistory => f.write_str("missing checked outcome history"),
            Self::Invalid(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for DifficultyError {}

/// Checked verdicts for the first 16 baseline jobs at the current tested band.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Observation {
    pub id: u64,
    pub level: u8,
    pub first_jobs: [bool; PROBES],
}

/// One surviving height, with no observations for idle heights, migrations,
/// transitions or zero-scale landings. Later edits supply no observations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckedHeight {
    pub height: u64,
    pub regular_baseline: Vec<Observation>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Difficulty {
    plan: Plan,
    // Earliest height with the current measurement rules, inclusive. Only
    // windows starting at or after it can qualify a raise.
    comparable_since: u64,
    // Height of the latest prescribed Plan (initial or reset). The delivery
    // boundary at this height, if any, is consumed by that Plan.
    plan_since: u64,
    last_update: Option<u64>,
}

impl Difficulty {
    pub fn new(plan: Plan, comparable_since: u64) -> Self {
        Self {
            plan,
            comparable_since,
            plan_since: comparable_since,
            last_update: None,
        }
    }

    pub fn plan(&self) -> &Plan {
        &self.plan
    }

    /// First height whose checked records can count toward a raise.
    pub fn comparable_since(&self) -> u64 {
        self.comparable_since
    }

    /// Height of the prescribed Plan now held, initial or reset.
    pub fn plan_since(&self) -> u64 {
        self.plan_since
    }

    /// Height of the last ordinary Plan update, if any.
    pub fn last_update(&self) -> Option<u64> {
        self.last_update
    }

    fn accounted_through(&self) -> u64 {
        self.last_update.unwrap_or(0).max(self.plan_since)
    }

    /// The next ordinary update height X = t + 24. A prescribed Plan held
    /// at a boundary consumes it, so the next one is a window later.
    pub fn next_update(&self) -> Option<u64> {
        next_delivery(self.accounted_through())
    }

    /// Whether the ordinary Plan update is due at `height`.
    pub fn due(&self, height: u64) -> bool {
        self.next_update() == Some(height)
    }

    fn check_sequence(&self, old: &Registry, height: u64) -> Result<(), Error> {
        let through = self.accounted_through();
        if height < through
            || (old.enabled_count() != 0 && next_delivery(through).is_some_and(|due| height > due))
        {
            return Err(OUT_OF_SEQUENCE);
        }
        Ok(())
    }

    /// The caller restores the previous value on branch undo.
    pub fn successor(
        &self,
        old: &Registry,
        next: &Registry,
        rules_upgrade: bool,
        height: u64,
    ) -> Result<Self, Error> {
        self.check_sequence(old, height)?;
        let plan = self.plan.successor(old, next, rules_upgrade)?;
        Ok(if old == next {
            Self {
                plan,
                ..self.clone()
            }
        } else {
            Self {
                plan,
                comparable_since: height,
                plan_since: height,
                last_update: self.last_update,
            }
        })
    }

    /// A measurement change on an unchanged registry, such as a scoring
    /// limit or tokenizer. Windows reaching before `height` cannot qualify a
    /// raise. The Plan and the update clock are unchanged, so the scale is
    /// still priced at the next boundary, including one at `height`.
    pub fn break_comparability(&self, registry: &Registry, height: u64) -> Result<Self, Error> {
        self.check_sequence(registry, height)?;
        self.plan.validate(registry)?;
        Ok(Self {
            comparable_since: self.comparable_since.max(height),
            ..self.clone()
        })
    }

    /// Run on the delivery clock at t + 24, after exclusions and resource
    /// updates. Supply exactly the two windows of surviving checked heights
    /// ending at t, including idle heights.
    pub fn update(
        &self,
        registry: &Registry,
        height: u64,
        history: &[CheckedHeight],
        prices: &Price,
    ) -> Result<Self, DifficultyError> {
        self.update_from(registry, height, history.iter(), prices)
    }

    /// [`Self::update`] over retained records in height order, without
    /// copying them into one slice.
    pub fn update_from<'a>(
        &self,
        registry: &Registry,
        height: u64,
        history: impl ExactSizeIterator<Item = &'a CheckedHeight>,
        prices: &Price,
    ) -> Result<Self, DifficultyError> {
        self.plan.validate(registry)?;
        let t = height
            .checked_sub(FINALITY)
            .filter(|t| *t > 0 && t.is_multiple_of(WINDOW))
            .ok_or(Error::InvalidValue("outcome delivery update height"))?;
        let enabled: Vec<_> = registry
            .families()
            .iter()
            .enumerate()
            .filter_map(|(index, family)| family.enabled.then_some(index))
            .collect();
        if enabled.is_empty() {
            if height <= self.accounted_through() {
                return Err(OUT_OF_SEQUENCE.into());
            }
            return Ok(self.clone());
        }
        if next_delivery(self.accounted_through()) != Some(height) {
            return Err(OUT_OF_SEQUENCE.into());
        }
        let mut levels = self.plan.levels().to_vec();
        let mut totals = FactorTotals::new(registry, &levels)?;
        let previous = self.plan.scale();
        let qualifying = self.qualifying(registry, t, history)?;
        let rotation = ((t / WINDOW) % enabled.len() as u64) as usize;
        for &index in enabled[rotation..].iter().chain(&enabled[..rotation]) {
            let level = levels[index];
            if level == 7 || qualifying[index].iter().any(|count| *count < HEIGHTS) {
                continue;
            }
            let class = registry.families()[index].class;
            totals.change(class, level, level + 1);
            if prices.scale(&totals, previous) == 0 {
                totals.change(class, level + 1, level);
            } else {
                levels[index] += 1;
            }
        }
        let scale = prices.scale(&totals, previous);
        let plan = Plan::new(registry, scale, levels)?;
        Ok(Self {
            plan,
            last_update: Some(height),
            ..self.clone()
        })
    }

    fn qualifying<'a>(
        &self,
        registry: &Registry,
        t: u64,
        history: impl ExactSizeIterator<Item = &'a CheckedHeight>,
    ) -> Result<Vec<[u16; 2]>, DifficultyError> {
        let mut qualified = vec![[0, 0]; registry.families().len()];
        let Some(first) = t.checked_sub(2 * WINDOW - 1) else {
            return Ok(qualified);
        };
        if first < self.comparable_since {
            return Ok(qualified);
        }
        if history.len() != (2 * WINDOW) as usize {
            return Err(DifficultyError::MissingHistory);
        }
        for (offset, row) in history.enumerate() {
            if row.height != first + offset as u64 {
                return Err(DifficultyError::MissingHistory);
            }
            if row
                .regular_baseline
                .windows(2)
                .any(|pair| pair[0].id >= pair[1].id)
            {
                return Err(Error::InvalidValue("outcome observation order").into());
            }
            for observation in &row.regular_baseline {
                let index = registry
                    .families()
                    .binary_search_by_key(&observation.id, |f| f.id)
                    .map_err(|_| Error::InvalidValue("unknown outcome observation ID"))?;
                if observation.level >= FACTORS.len() as u8 {
                    return Err(Error::InvalidValue("outcome observation level").into());
                }
                if registry.families()[index].enabled
                    && observation.level == self.plan.levels()[index]
                    && observation
                        .first_jobs
                        .iter()
                        .filter(|&&value| value)
                        .count()
                        >= REQUIRED
                {
                    qualified[index][offset / WINDOW as usize] += 1;
                }
            }
        }
        Ok(qualified)
    }
}

/// Existing 03 layout pricing plus 06's next-plan admission reserves.
#[derive(Clone, Debug)]
pub struct Price {
    base_panel: u128,
    service: u128,
    reveal_bytes: u128,
    score_unit: u128,
    score_exponent: u64,
    jobs: [[Option<u128>; 8]; 2],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PanelCost {
    pub work: u128,
    pub comparison_bytes: u128,
}

impl Price {
    pub fn new(
        config: &Config,
        service: u128,
        reveal_bytes: u128,
        score_unit: u128,
        score_exponent: u64,
    ) -> Result<Self, Error> {
        if score_unit == 0 {
            return Err(ARITHMETIC);
        }
        let cost = WorkCost::new(config).map_err(|_| ARITHMETIC)?;
        // A job whose allowances exceed the layout's context cannot be priced.
        let jobs = [FamilyClass::Short, FamilyClass::Retrieval].map(|class| {
            FACTORS.map(|factor| cost.outcome_job(class.input_ids(factor), factor).ok())
        });
        Ok(Self {
            base_panel: config.worst_panel_work().map_err(|_| ARITHMETIC)?,
            service,
            reveal_bytes,
            score_unit,
            score_exponent,
            jobs,
        })
    }

    /// P₀, the fixed worst stored panel including one load and manifest.
    pub fn base_panel(&self) -> u128 {
        self.base_panel
    }

    /// `A(n,h)` of one generated job by class and level, without the
    /// endpoint load. None if its allowances exceed the layout's context.
    pub fn job(&self, class: FamilyClass, level: u8) -> Option<u128> {
        *self.jobs[class_index(class)].get(usize::from(level))?
    }

    /// Worst per-endpoint work and per-comparison byte reserve.
    pub fn panel(&self, schedule: &Schedule) -> Result<PanelCost, Error> {
        let mut work = self.base_panel;
        let mut bytes = self.base_bytes().ok_or(ARITHMETIC)?;
        for band in schedule.bands() {
            let job = self.jobs[class_index(band.family().class)][usize::from(band.level())]
                .ok_or(ARITHMETIC)?;
            work = add_product(work, job, u128::from(band.quota())).ok_or(ARITHMETIC)?;
            bytes = add_product(bytes, row_bytes(band.factor()), u128::from(band.quota()))
                .ok_or(ARITHMETIC)?;
        }
        Ok(PanelCost {
            work,
            comparison_bytes: bytes,
        })
    }

    /// 06 policy-1 slots with signed subtraction. The byte term can be zero.
    pub fn slots(&self, panel: PanelCost) -> Result<u64, Error> {
        slot_limit(
            self.score_unit,
            self.score_exponent,
            panel.work,
            Some(panel.comparison_bytes),
        )
        .map_err(|_| ARITHMETIC)
    }

    fn base_bytes(&self) -> Option<u128> {
        self.reveal_bytes.checked_add(80_248 + 56)
    }

    /// 06 scale search from `min(OutcomeMaxScale, max(2 previous, m))` down
    /// to m, where m is 2 if any enabled level is positive and 1 otherwise.
    /// Returns the largest fitting power of two, zero if none fits. It reads
    /// only the class and factor totals, never a band or a job.
    pub fn scale(&self, totals: &FactorTotals, previous: u32) -> u32 {
        let minimum: u32 = if totals.has_positive_level() { 2 } else { 1 };
        let limit = MAX_SCALE.min(previous.saturating_mul(2).max(minimum));
        // An installed scale is zero or a power of two, so this keeps `limit`.
        let mut scale = 1 << limit.ilog2();
        while scale >= minimum {
            if self.fits(totals, scale) == Some(true) {
                return scale;
            }
            scale >>= 1;
        }
        0
    }

    // None means an intermediate exceeded u128, which never fits.
    fn fits(&self, totals: &FactorTotals, scale: u32) -> Option<bool> {
        let y = u128::from(scale);
        let mut work = self.base_panel;
        let mut bytes = self.base_bytes()?;
        let mut rows = DRAW_ROWS as u128;
        for (class, counts) in [FamilyClass::Short, FamilyClass::Retrieval]
            .into_iter()
            .zip(&totals.0)
        {
            let per_scale = u128::from(class.jobs());
            for (level, (&count, factor)) in counts.iter().zip(FACTORS).enumerate() {
                if count == 0 {
                    continue;
                }
                let jobs = u128::from(count).checked_mul(per_scale)?.checked_mul(y)? / 2;
                rows = rows.checked_add(jobs)?;
                work = add_product(work, self.jobs[class_index(class)][level]?, jobs)?;
                bytes = add_product(bytes, row_bytes(factor), jobs)?;
            }
        }
        let comparisons = y + 1;
        let needed = (y + 2)
            .checked_mul(work)?
            .checked_add(POSITION_COST)?
            .checked_add(self.service)?;
        let envelope = comparisons.checked_mul(bytes)?;
        // The hypothetical y+1 comparison stream has u64 counts and lengths.
        let stream = u128::from(u64::MAX);
        Some(
            comparisons.checked_mul(rows)? <= stream
                && envelope <= stream
                && ScaledLimit::new(1, self.score_exponent).allows(comparisons)
                && ScaledLimit::new(self.score_unit, self.score_exponent).allows(needed)
                && ScaledLimit::new(SLOT_BYTES, self.score_exponent).allows(envelope),
        )
    }
}

fn add_product(total: u128, value: u128, count: u128) -> Option<u128> {
    total.checked_add(value.checked_mul(count)?)
}

fn row_bytes(factor: u16) -> u128 {
    43 + 1024 * u128::from(factor)
}

fn class_index(class: FamilyClass) -> usize {
    match class {
        FamilyClass::Short => 0,
        FamilyClass::Retrieval => 1,
    }
}

/// Enabled families as half-quota counts by class (short, retrieval) and
/// level. A level-zero family puts both halves at factor 1, a raised family
/// one half at factor 1 and the other at its level.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FactorTotals([[u64; 8]; 2]);

impl FactorTotals {
    pub fn new(registry: &Registry, levels: &[u8]) -> Result<Self, Error> {
        if levels.len() != registry.families().len()
            || levels
                .iter()
                .any(|&level| usize::from(level) >= FACTORS.len())
        {
            return Err(Error::InvalidValue("outcome plan"));
        }
        let mut counts = [[0; 8]; 2];
        for (family, &level) in registry.families().iter().zip(levels) {
            if family.enabled {
                let counts = &mut counts[class_index(family.class)];
                counts[0] += 1;
                counts[usize::from(level)] += 1;
            }
        }
        Ok(Self(counts))
    }

    /// Arithmetic interface for counts no registry can carry.
    pub fn from_counts(counts: [[u64; 8]; 2]) -> Self {
        Self(counts)
    }

    pub fn counts(&self) -> [[u64; 8]; 2] {
        self.0
    }

    fn change(&mut self, class: FamilyClass, from: u8, to: u8) {
        let counts = &mut self.0[class_index(class)];
        counts[usize::from(from)] -= 1;
        counts[usize::from(to)] += 1;
    }

    fn has_positive_level(&self) -> bool {
        self.0
            .iter()
            .any(|counts| counts[1..].iter().any(|&count| count > 0))
    }
}

/// 06 sample size per stratum or band of size z:
/// `min(z, max(SampleMin, ceil(z SampleNumerator / SampleDenominator)))`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SampleRate {
    pub numerator: u64,
    pub denominator: u64,
    pub minimum: u64,
}

impl SampleRate {
    /// The policy-1 joint check fixes 1/32 with minimum 1.
    pub const POLICY_1: Self = Self {
        numerator: 1,
        denominator: 32,
        minimum: 1,
    };

    pub fn quota(self, size: u64) -> Result<u64, Error> {
        if self.denominator == 0 || self.numerator > self.denominator {
            return Err(Error::InvalidValue("sample rate"));
        }
        let drawn = (u128::from(size) * u128::from(self.numerator))
            .div_ceil(u128::from(self.denominator))
            .max(u128::from(self.minimum))
            .min(u128::from(size));
        Ok(drawn as u64)
    }
}

/// Stored strata sizes, short loss, long loss, graded and guards, in 05
/// order. Their sampled lengths are 160, 2048, 256 and 8256 positions.
pub const STORED_STRATA: [u64; 4] = [940, 60, 512, 32];

/// Policy-1 prices of one endpoint layout on one frozen schedule
/// (03:600–652,713–776, 06:1339–1374). Sizing reads the band classes,
/// factors and quotas only. It never derives a generated job.
#[derive(Clone, Debug)]
pub struct LayoutPrice {
    cost: WorkCost,
    manifest_bytes: u128,
    packed_bytes: u128,
    price: Price,
    worst: PanelCost,
    effective: Exponents,
    bands: Vec<Band>,
}

impl LayoutPrice {
    /// Price `config` on `schedule` at the frozen multipliers `effective`:
    /// k(A) at registration, min(k(A), k(P)) at landing.
    pub fn new(
        config: &Config,
        schedule: &Schedule,
        reveal_bytes: u128,
        score_unit: u128,
        effective: Exponents,
    ) -> Result<Self, Error> {
        let price = Price::new(config, 0, reveal_bytes, score_unit, effective.score)?;
        let worst = price.panel(schedule)?;
        // Reveal, fixed suffix and rows share one u64 comparison length.
        if worst.comparison_bytes > u128::from(u64::MAX) {
            return Err(Error::InvalidValue("scheduled comparison bytes"));
        }
        Ok(Self {
            cost: WorkCost::new(config).map_err(scorer_error)?,
            manifest_bytes: config.layout_stats().map_err(|_| ARITHMETIC)?.encoded_bytes,
            packed_bytes: packed_bytes(config).map_err(scorer_error)?,
            price,
            worst,
            effective,
            bands: schedule.bands().to_vec(),
        })
    }

    /// P₀. Keep, promised protection, recovery and decay floors use it.
    pub fn small(&self) -> u128 {
        self.price.base_panel
    }

    /// Pᵣ and Eᵣ: worst work per endpoint and the slot's comparison bytes.
    pub fn worst(&self) -> PanelCost {
        self.worst
    }

    /// `Σ quota A(n,h)` over the bands, zero at r = 0.
    pub fn increment(&self) -> u128 {
        self.worst.work - self.price.base_panel
    }

    /// One endpoint's actual charge: the small draw with the actual stored
    /// graded prefixes plus the full outcome increment. There is no discount
    /// for reuse, early stops, rejection or late failure.
    pub fn actual(&self, graded: impl IntoIterator<Item = usize>) -> Result<u128, Error> {
        self.cost
            .stored_panel(graded, self.manifest_bytes)
            .map_err(scorer_error)?
            .checked_add(self.increment())
            .ok_or(ARITHMETIC)
    }

    /// The same charge from the small draw's actual stored jobs, as the
    /// policy-0 node sums them: one load plus each loss, graded and guard
    /// item at its own length, plus the full outcome increment.
    pub fn actual_items(&self, stored: impl IntoIterator<Item = WorkItem>) -> Result<u128, Error> {
        let mut total = self.cost.cold(self.manifest_bytes).map_err(scorer_error)?;
        for item in stored {
            total = total
                .checked_add(self.cost.item(item).map_err(scorer_error)?)
                .ok_or(ARITHMETIC)?;
        }
        total.checked_add(self.increment()).ok_or(ARITHMETIC)
    }

    /// Sampled positions at one endpoint: the stored strata plus each
    /// nonempty band's own draw.
    pub fn sample_positions(&self, rate: SampleRate) -> Result<u64, Error> {
        let mut total = 0u64;
        for size in STORED_STRATA
            .into_iter()
            .chain(self.bands.iter().map(|band| u64::from(band.quota())))
        {
            total = total.checked_add(rate.quota(size)?).ok_or(ARITHMETIC)?;
        }
        Ok(total)
    }

    /// Local check units for one sampled endpoint: one packed load, the
    /// stored strata and `J(n+g) + Extra(h)` per sampled generated job.
    pub fn sample(&self, rate: SampleRate, check_load: u128) -> Result<u128, Error> {
        let mut quotas = [0; 4];
        for (quota, size) in quotas.iter_mut().zip(STORED_STRATA) {
            *quota = rate.quota(size)?;
        }
        let mut total = self
            .cost
            .check_endpoint(quotas, self.packed_bytes, check_load)
            .map_err(scorer_error)?;
        for band in &self.bands {
            let causal = self
                .cost
                .outcome_causal(band.input_ids(), band.factor())
                .map_err(scorer_error)?;
            total = add_product(total, causal, u128::from(rate.quota(band.quota().into())?))
                .ok_or(ARITHMETIC)?;
        }
        Ok(total)
    }

    /// One generated job at this endpoint, as for a dispute: production
    /// `A(n,h)` with the full load and manifest charge, and the local causal
    /// check `J(n+g) + Extra(h)` with one packed load.
    pub fn single_job(&self, band: Band, check_load: u128) -> Result<(u128, u128), Error> {
        let production = self
            .price
            .job(band.family().class, band.level())
            .ok_or(ARITHMETIC)?
            .checked_add(self.cost.cold(self.manifest_bytes).map_err(scorer_error)?)
            .ok_or(ARITHMETIC)?;
        let local = self
            .cost
            .check_auxiliary([], self.packed_bytes, check_load)
            .and_then(|load| {
                let causal = self.cost.outcome_causal(band.input_ids(), band.factor())?;
                load.checked_add(causal)
                    .ok_or(nacre_scorer::Error::Overflow("outcome check"))
            })
            .map_err(scorer_error)?;
        Ok((production, local))
    }

    /// 06 work ceilings and slots on this schedule. Slots use Pᵣ and Eᵣ.
    /// Keep, promised protection and every other floor stay at P₀.
    pub fn limits(
        &self,
        live: Exponents,
        service: u128,
        promised: u128,
    ) -> Result<ScoreEnvelope, Error> {
        let envelope = score_envelope(
            self.price.score_unit,
            live,
            self.effective,
            self.small(),
            service,
            promised,
        )?;
        Ok(ScoreEnvelope {
            slots: self.price.slots(self.worst)?,
            ..envelope
        })
    }
}

fn scorer_error(error: nacre_scorer::Error) -> Error {
    match error {
        nacre_scorer::Error::Overflow(_) => ARITHMETIC,
        _ => Error::InvalidValue("outcome price input"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::outcome::{Family, job_expansions};

    // The largest launch schedule has 4587520 generated jobs per endpoint.
    // Pricing, slots, samples, single jobs and the scale search read bands.
    #[test]
    fn sizing_never_derives_a_generated_job() {
        let families = Registry::launch()
            .families()
            .iter()
            .map(|&family| Family {
                enabled: true,
                ..family
            })
            .collect();
        let registry = Registry::new(families).unwrap();
        let config = Config::nacre();
        let service = config.service_work().unwrap();
        let unit = 720_000_000_000_000;
        let plan = Plan::new(&registry, 8192, vec![7; 32]).unwrap();
        let schedule = plan.schedule(&registry).unwrap();
        assert_eq!(schedule.rows(), 4_589_064);
        let effective = Exponents {
            score: 34,
            ..Exponents::default()
        };
        let before = job_expansions();
        let quote = LayoutPrice::new(&config, &schedule, 65_536, unit, effective).unwrap();
        assert_eq!(quote.limits(effective, service, 0).unwrap().slots, 15_981);
        quote.actual([256; 512]).unwrap();
        assert_eq!(quote.sample_positions(SampleRate::POLICY_1), Ok(143_409));
        quote.sample(SampleRate::POLICY_1, 500).unwrap();
        for &band in schedule.bands() {
            quote.single_job(band, 500).unwrap();
        }
        let price = Price::new(&config, service, 65_536, unit, 34).unwrap();
        assert_eq!(price.panel(&schedule).unwrap(), quote.worst());
        let totals = FactorTotals::new(&registry, plan.levels()).unwrap();
        assert_eq!(price.scale(&totals, 4096), 8192);
        let next = Difficulty::new(plan.clone(), 0)
            .update(&registry, 168, &[], &price)
            .unwrap();
        assert_eq!(next.plan(), &plan);
        assert_eq!(job_expansions(), before, "sizing expanded a generated job");
        // The counter observes an actual derivation.
        schedule.job([0; 32], 1544).unwrap();
        assert_eq!(job_expansions(), before + 1);
    }

    fn checked(first: u64, last: u64, passes: usize) -> Vec<CheckedHeight> {
        (first..=last)
            .map(|height| CheckedHeight {
                height,
                regular_baseline: vec![Observation {
                    id: 0,
                    level: 0,
                    first_jobs: std::array::from_fn(|i| i < passes),
                }],
            })
            .collect()
    }

    // The node's close sequence from first enablement through a raise,
    // a measurement break and a registry reset prices bands only.
    #[test]
    fn close_sequence_raises_without_deriving_a_job() {
        let launch = Registry::launch();
        let mut families = launch.families().to_vec();
        families[0].enabled = true;
        families[3].enabled = true;
        let active = Registry::new(families.clone()).unwrap();
        let config = Config::nacre();
        let price = Price::new(
            &config,
            config.service_work().unwrap(),
            65_536,
            720_000_000_000_000,
            34,
        )
        .unwrap();
        let before = job_expansions();
        let mut state = Difficulty::new(Plan::initial(&launch), 0)
            .successor(&launch, &active, true, 1)
            .unwrap();
        assert_eq!((state.comparable_since(), state.plan_since()), (1, 1));
        for (close, scale) in [(168, 1), (312, 2), (456, 4), (600, 8)] {
            assert!(state.due(close) && !state.due(close - 1) && !state.due(close + 1));
            let end = close - 24;
            let idle = checked(end.saturating_sub(287).max(1), end, 0);
            let history = if end >= 288 { &idle[..] } else { &[] };
            state = state.update(&active, close, history, &price).unwrap();
            assert_eq!(state.plan().scale(), scale);
        }
        let history = checked(433, 720, 12);
        let raised = state.update(&active, 744, &history, &price).unwrap();
        assert_eq!(raised.plan().levels()[..4], [1, 0, 0, 0]);
        assert_eq!(raised.plan().scale(), 16);
        // A repeated boundary is out of sequence.
        assert!(raised.update(&active, 744, &history, &price).is_err());
        // A break on the same registry keeps the Plan and the clock, so the
        // boundary at the break is still priced, without a raise.
        let broken = state.break_comparability(&active, 744).unwrap();
        assert_eq!(
            (broken.plan(), broken.next_update()),
            (state.plan(), Some(744))
        );
        let priced = broken.update(&active, 744, &history, &price).unwrap();
        assert_eq!(priced.plan().levels()[0], 0);
        assert_eq!(priced.plan().scale(), 16);
        // Records before the break never qualify; two clean windows do.
        let held = priced
            .update(&active, 888, &checked(577, 864, 16), &price)
            .unwrap();
        assert_eq!(held.plan().levels()[0], 0);
        let clean = held
            .update(&active, 1032, &checked(721, 1008, 16), &price)
            .unwrap();
        assert_eq!(
            clean.plan().levels()[0],
            0,
            "721 is before the break at 744"
        );
        let clean = clean
            .update(&active, 1176, &checked(865, 1152, 16), &price)
            .unwrap();
        assert_eq!(clean.plan().levels()[0], 1);
        // A registry change at a boundary holds the reset Plan through it.
        families[3].generator = 2;
        let changed = Registry::new(families).unwrap();
        let reset = raised.successor(&active, &changed, true, 888).unwrap();
        assert_eq!(reset.plan().levels()[0], 1);
        assert_eq!(reset.plan().scale(), 0);
        assert!(!reset.due(888) && reset.due(1032));
        assert!(reset.update(&changed, 888, &[], &price).is_err());
        assert_eq!(job_expansions(), before, "a close derived a generated job");
    }
}
