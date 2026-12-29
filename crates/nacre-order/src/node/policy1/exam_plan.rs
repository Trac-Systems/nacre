//! The exam/plan record and the ordered operator fields
//! (13:52–70,300–335,445–480,680–692).
//!
//! exam/plan resolves one ordinary trial on the checked source branch and
//! returns its Deadline, the anchor's rules and **base** Pool IDs, the 05
//! Plan 2 bytes and R. Policy 0 has no Plan: enabled=false, null bytes and
//! the 1,544 stored rows. Policy 1 returns the frozen Plan bytes, including
//! the level vector at zero scale, and R from the frozen schedule. The Draw
//! ID appears only once the release checks have passed through the source
//! height, and never for a cancelled trial.
//!
//! The operator views list fields in registry order including disabled
//! entries (exam plan), per frozen band (compute/budget) and per band of a
//! checked comparison (work/results). Every row is a 13 Metric: a Label
//! name, an exact integer and a Label unit. Nothing here generates a job.

use std::sync::Arc;

use nacre_codec::{Encode, Hash};
use nacre_rules::{
    capacity::Exponents,
    outcome::{BandStatistics, FACTORS, FamilyClass, Plan, Registry, Schedule},
    trials::{TrainingContext, TrialHeights},
};

use super::{
    price::ScheduledPrice,
    trial::{FrozenTrial, Released},
};
use crate::{node::At, outcome_settlement::PairedStatistics, shape::STORED_ROWS};

/// 13 Deadline in field order: A.id, a, j, c, s, f, b.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Deadline {
    pub(crate) anchor: Hash,
    pub(crate) start: u64,
    pub(crate) trial: u64,
    pub(crate) seal: u64,
    pub(crate) draw_height: u64,
    pub(crate) first: u64,
    pub(crate) last: u64,
}

impl Deadline {
    pub(crate) fn new(context: TrainingContext, heights: TrialHeights) -> Self {
        Self {
            anchor: context.anchor,
            start: context.start,
            trial: context.trial,
            seal: heights.close,
            draw_height: heights.draw_input,
            first: heights.first_use,
            last: heights.landing,
        }
    }
}

/// The checked terms of one start, as the branch recorded them.
pub(crate) enum Terms<'a, D> {
    /// Policy 0: the prepared Draw over the stored rows only. `released`
    /// is the Draw ID that passed the policy-0 release checks.
    Prepared {
        context: TrainingContext,
        heights: TrialHeights,
        rules: Hash,
        pool: Hash,
        released: Option<Hash>,
    },
    /// Policy 1: the terms frozen on A and the release of that same start.
    Active {
        frozen: &'a Arc<FrozenTrial>,
        released: Option<&'a Released<D>>,
    },
}

impl<D> Terms<'_, D> {
    fn context(&self) -> TrainingContext {
        match self {
            Self::Prepared { context, .. } => *context,
            Self::Active { frozen, .. } => frozen.context(),
        }
    }

    fn heights(&self) -> TrialHeights {
        match self {
            Self::Prepared { heights, .. } => *heights,
            Self::Active { frozen, .. } => frozen.heights(),
        }
    }
}

/// The resolved source and the branch facts a read needs.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Source {
    /// The Select resolved once to a checked block.
    pub(crate) at: At,
    /// Highest checked height on this branch.
    pub(crate) verified: u64,
    /// The branch's block at start − 1, if available.
    pub(crate) anchor: Option<Hash>,
    /// The earliest scheduled transition at or after the start through `at`.
    pub(crate) transition: Option<u64>,
}

/// The 13 error a read returns, before any branch-specific work.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PlanError {
    /// No ordinary start at that height on this branch.
    NotFound,
    /// The branch lacks an input this read requires.
    MissingData,
    /// The anchor lies beyond checked history.
    Unverified,
    /// The terms or release belong to another domain or branch.
    WrongBranch,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ExamPlan {
    pub(crate) at: At,
    pub(crate) deadline: Deadline,
    pub(crate) rules: Hash,
    pub(crate) pool: Hash,
    pub(crate) enabled: bool,
    /// Exact 05 Plan 2 bytes, absent under policy 0.
    pub(crate) plan: Option<Vec<u8>>,
    pub(crate) rows: u64,
    pub(crate) draw: Option<Hash>,
    /// A scheduled transition in a+1..=b cancelled the start.
    pub(crate) cancelled: bool,
}

/// Resolve exam/plan for `start` against the checked source. `terms` is
/// None when the branch cannot supply the anchor's frozen inputs.
pub(crate) fn exam_plan<D>(
    source: &Source,
    start: u64,
    terms: Option<Terms<'_, D>>,
) -> Result<ExamPlan, PlanError> {
    let anchor = start.checked_sub(1).ok_or(PlanError::NotFound)?;
    // A transition block opens no start, and a start opens only on A.
    if anchor > source.at.height || source.transition == Some(start) {
        return Err(PlanError::NotFound);
    }
    if anchor > source.verified {
        return Err(PlanError::Unverified);
    }
    let (terms, block) = terms.zip(source.anchor).ok_or(PlanError::MissingData)?;
    let context = terms.context();
    if context.net != (source.at.network, source.at.fork)
        || context.anchor != block
        || context.start != start
    {
        return Err(PlanError::WrongBranch);
    }
    let heights = terms.heights();
    let cancelled = source
        .transition
        .is_some_and(|transition| start < transition && transition <= heights.landing);
    // The release needs burial through s + K on checked history at `at`.
    let buried = heights.buried <= source.at.height.min(source.verified);
    let releasable = buried && !cancelled;
    let (rules, pool, enabled, plan, rows, draw) = match terms {
        Terms::Prepared {
            rules,
            pool,
            released,
            ..
        } => (
            rules,
            pool,
            false,
            None,
            STORED_ROWS,
            released.filter(|_| releasable),
        ),
        Terms::Active { frozen, released } => {
            if released.is_some_and(|released| !Arc::ptr_eq(released.terms(), frozen)) {
                return Err(PlanError::WrongBranch);
            }
            (
                frozen.rules(),
                frozen.pool(),
                true,
                Some(frozen.plan().encode_to_vec()),
                frozen.schedule().rows(),
                released.filter(|_| releasable).map(Released::id),
            )
        }
    };
    Ok(ExamPlan {
        at: source.at,
        deadline: Deadline::new(context, heights),
        rules,
        pool,
        enabled,
        plan,
        rows,
        draw,
        cancelled,
    })
}

/// The next Plan update X = t + 24 after `height`, t a positive multiple of
/// 144 (06:1208–1218). None past u64.
pub(crate) fn next_update(height: u64) -> Option<u64> {
    (height.saturating_sub(24) / 144 + 1)
        .checked_mul(144)?
        .checked_add(24)
}

/// One 13 Metric row.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Metric {
    pub name: String,
    pub value: i128,
    pub unit: &'static str,
}

fn metric(name: impl Into<String>, value: impl Into<i128>, unit: &'static str) -> Metric {
    Metric {
        name: name.into(),
        value: value.into(),
        unit,
    }
}

/// Exam plan header fields, in order.
pub(crate) const PLAN_FIELDS: [(&str, &str); 7] = [
    ("plan/anchor", "height"),
    ("plan/start", "height"),
    ("plan/scale", "scale"),
    ("plan/rows", "rows"),
    ("plan/families", "families"),
    ("plan/enabled", "families"),
    ("plan/next_update", "height"),
];
/// Per family in registry order, disabled entries included.
pub(crate) const FAMILY_FIELDS: [(&str, &str); 11] = [
    ("enabled", "flag"),
    ("generator", "version"),
    ("class", "class"),
    ("weight_numerator", "weight"),
    ("weight_denominator", "weight"),
    ("level", "level"),
    ("factor", "factor"),
    ("rows", "rows"),
    ("quota", "jobs"),
    ("input_ids", "ids"),
    ("generation_ids", "ids"),
];
/// Per frozen band (id, e) of an enabled family at positive scale.
pub(crate) const BAND_FIELDS: [(&str, &str); 5] = [
    ("factor", "factor"),
    ("quota", "jobs"),
    ("first", "position"),
    ("input_ids", "ids"),
    ("generation_ids", "ids"),
];

/// The exam plan view of one frozen start: the header, then every family in
/// registry order with its bands. Shown before registration and again
/// before opening, from the same immutable terms.
pub(crate) fn plan_fields(frozen: &FrozenTrial) -> Vec<Metric> {
    plan_rows(
        Some((frozen.registry(), frozen.plan(), frozen.schedule())),
        frozen.context().start,
    )
}

/// The plan view of the registry, Plan and schedule that `start` freezes on
/// A, as served by exam/plan-view (05 Plan and View reads, 13 §2). Policy 0
/// (`None`) has the header alone: scale 0, the 1,544 stored rows, no
/// families and no Plan update (-1, as past u64).
pub(crate) fn plan_rows(terms: Option<(&Registry, &Plan, &Schedule)>, start: u64) -> Vec<Metric> {
    plan_rows_at(terms, start, STORED_ROWS)
}

/// [`plan_rows`] where a start without a Plan has `unplanned` rows per
/// comparison: the founding Pool policy's width (1008 or 1552) for a
/// founding start, the 1,544 stored rows under policy 0.
pub(crate) fn plan_rows_at(
    terms: Option<(&Registry, &Plan, &Schedule)>,
    start: u64,
    unplanned: u64,
) -> Vec<Metric> {
    let anchor = start.saturating_sub(1);
    let header = match terms {
        Some((registry, plan, schedule)) => [
            i128::from(anchor),
            start.into(),
            plan.scale().into(),
            schedule.rows().into(),
            registry.families().len() as i128,
            registry.enabled_count() as i128,
            next_update(anchor).map_or(-1, i128::from),
        ],
        None => [anchor.into(), start.into(), 0, unplanned.into(), 0, 0, -1],
    };
    let mut rows: Vec<_> = PLAN_FIELDS
        .iter()
        .zip(header)
        .map(|(&(name, unit), value)| metric(name, value, unit))
        .collect();
    let Some((registry, plan, schedule)) = terms else {
        return rows;
    };
    // Bands follow registry order, so one forward pass serves every family.
    let mut scheduled = schedule.bands().iter().peekable();
    for (family, &level) in registry.families().iter().zip(plan.levels()) {
        let mut bands = Vec::new();
        while let Some(band) = scheduled.next_if(|band| band.family().id == family.id) {
            bands.push(*band);
        }
        let (numerator, denominator) = registry.weight(family.id).expect("frozen roster entry");
        let factor = FACTORS[usize::from(level)];
        let quota = bands.iter().map(|band| i128::from(band.quota())).sum();
        let values = [
            i128::from(family.enabled),
            family.generator.into(),
            i128::from(family.class == FamilyClass::Retrieval),
            numerator.into(),
            denominator.into(),
            level.into(),
            factor.into(),
            quota,
            quota,
            family.class.input_ids(factor) as i128,
            FamilyClass::output_ids(factor) as i128,
        ];
        let prefix = format!("family/{}", family.id);
        rows.extend(
            FAMILY_FIELDS
                .iter()
                .zip(values)
                .map(|(&(name, unit), value)| metric(format!("{prefix}/{name}"), value, unit)),
        );
        for band in bands {
            let values = [
                band.factor().into(),
                band.quota().into(),
                band.first().into(),
                band.input_ids() as i128,
                band.output_ids() as i128,
            ];
            let prefix = format!("{prefix}/e{}", band.level());
            rows.extend(
                BAND_FIELDS
                    .iter()
                    .zip(values)
                    .map(|(&(name, unit), value)| metric(format!("{prefix}/{name}"), value, unit)),
            );
        }
    }
    rows
}

/// compute/budget fields of one endpoint layout on the frozen schedule.
pub(crate) const WORKLOAD_FIELDS: [(&str, &str); 8] = [
    ("workload/small", "work"),
    ("workload/worst", "work"),
    ("workload/comparison_bytes", "bytes"),
    ("workload/live_budget", "work"),
    ("workload/landing_budget", "work"),
    ("workload/slots", "slots"),
    ("workload/sample", "work"),
    ("workload/sample_positions", "positions"),
];
/// Per frozen band: production with load and manifest, local causal check.
pub(crate) const BAND_WORK_FIELDS: [(&str, &str); 2] = [("production", "work"), ("check", "work")];

pub(crate) fn workload_fields(
    frozen: &FrozenTrial,
    price: &ScheduledPrice,
    live: Exponents,
    service: u128,
    promised: u128,
) -> Result<Vec<Metric>, nacre_codec::Error> {
    let limits = price.limits(live, service, promised)?;
    let values = [
        price.small(),
        price.worst(),
        price.comparison_bytes(),
        limits.live,
        limits.landing,
        limits.slots.into(),
        price.sample()?,
        price.sample_positions()?.into(),
    ];
    let wide = |value: u128| i128::try_from(value).map_err(|_| nacre_codec::Error::LengthOverflow);
    let mut rows = Vec::new();
    for (&(name, unit), value) in WORKLOAD_FIELDS.iter().zip(values) {
        rows.push(metric(name, wide(value)?, unit));
    }
    for &band in frozen.schedule().bands() {
        let (production, check) = price.single_job(band)?;
        let prefix = format!("workload/{}/e{}", band.family().id, band.level());
        for (&(name, unit), value) in BAND_WORK_FIELDS.iter().zip([production, check]) {
            rows.push(metric(format!("{prefix}/{name}"), wide(value)?, unit));
        }
    }
    Ok(rows)
}

/// work/results fields of one checked comparison, in order.
pub(crate) const OUTCOME_FIELDS: [(&str, &str); 6] = [
    ("outcome/before", "ticks"),
    ("outcome/after", "ticks"),
    ("outcome/gain", "ticks"),
    ("outcome/standard_error", "ticks"),
    ("outcome/variance", "ticks2"),
    ("outcome/guards_pass", "flag"),
];
/// Per band (id, e) in schedule order. Ties are both-pass and both-fail.
pub(crate) const BAND_OUTCOME_FIELDS: [(&str, &str); 6] = [
    ("wins", "jobs"),
    ("losses", "jobs"),
    ("both_pass", "jobs"),
    ("both_fail", "jobs"),
    ("variance", "ticks2"),
    ("veto", "flag"),
];
/// The settled decision, once the landing is checked.
pub(crate) const SETTLED_FIELDS: [(&str, &str); 4] = [
    ("outcome/credit", "ticks"),
    ("outcome/credited_gain", "ticks"),
    ("outcome/demand", "ticks"),
    ("outcome/payment", "base"),
];

/// Credit C, G = D + C, the live demand and the actual award.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Settled {
    pub(crate) credit: u64,
    pub(crate) gain: u64,
    pub(crate) demand: u64,
    pub(crate) payment: u128,
}

pub(crate) fn outcome_fields(
    statistics: &PairedStatistics,
    bands: &[BandStatistics],
    settled: Option<Settled>,
) -> Result<Vec<Metric>, nacre_codec::Error> {
    let wide = |value: u128| i128::try_from(value).map_err(|_| nacre_codec::Error::LengthOverflow);
    let values = [
        statistics.endpoints[0].into(),
        statistics.endpoints[1].into(),
        statistics.quality.into(),
        statistics.se.into(),
        wide(statistics.variance)?,
        statistics.guards_pass.into(),
    ];
    let mut rows: Vec<_> = OUTCOME_FIELDS
        .iter()
        .zip(values)
        .map(|(&(name, unit), value)| metric(name, value, unit))
        .collect();
    for band in bands {
        let values = [
            band.paired.wins.into(),
            band.paired.losses.into(),
            band.paired.both_pass.into(),
            band.both_fail.into(),
            wide(band.variance.ceiling)?,
            (!band.guard_pass).into(),
        ];
        let prefix = format!("outcome/{}/e{}", band.band.family().id, band.band.level());
        rows.extend(
            BAND_OUTCOME_FIELDS
                .iter()
                .zip(values)
                .map(|(&(name, unit), value)| metric(format!("{prefix}/{name}"), value, unit)),
        );
    }
    if let Some(settled) = settled {
        let values = [
            settled.credit.into(),
            settled.gain.into(),
            settled.demand.into(),
            wide(settled.payment)?,
        ];
        rows.extend(
            SETTLED_FIELDS
                .iter()
                .zip(values)
                .map(|(&(name, unit), value)| metric(name, value, unit)),
        );
    }
    Ok(rows)
}

#[cfg(test)]
#[path = "../tests/suite/interface_inventory.rs"]
mod tests;

#[cfg(test)]
#[test]
fn unplanned_founding_rows_follow_the_pool_policy() {
    let value = |rows: &[Metric]| {
        rows.iter()
            .find(|metric| metric.name == "plan/rows")
            .map(|metric| metric.value)
    };
    assert_eq!(value(&plan_rows(None, 3)), Some(1544));
    assert_eq!(value(&plan_rows_at(None, 3, 1008)), Some(1008));
    assert_eq!(value(&plan_rows_at(None, 3, 1552)), Some(1552));
    assert_eq!(plan_rows_at(None, 3, 1008).len(), PLAN_FIELDS.len());
}
