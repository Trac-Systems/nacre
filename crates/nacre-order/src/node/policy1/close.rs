//! The policy-1 window close (06:1208–1218,1260–1337, 10:738–752).
//!
//! Each checked branch carries one outcome clock beside the four delivery
//! exponents. It is absent under policy 0. A successful scheduled
//! transition to an active registry starts it with every level and the
//! scale at zero and no answer observations. The delivery clock, its window
//! origin and the finality lag continue unchanged.
//!
//! Every surviving height appends exactly one checked record after its
//! ordinary updates, an empty list for idle, cancelled, zero-scale,
//! transition and migration heights. At X = t + 24 for a positive multiple
//! t of 144, after the four exponents are updated, the Plan update reads the
//! records of the two windows ending at t and prices the scale on X's
//! installed layout, rules, service history and updated score exponent. A
//! start anchored on A freezes the Plan installed through A.height. The
//! clock never derives a generated job.
//!
//! Transitions and records (06 Policy 1 difficulty and evidence, 05 Policy 1
//! comparability):
//! * A successful enablement or registry change at X holds the
//!   prescribed zero-scale Plan through X and consumes that boundary. Every
//!   other scheduled outcome (membership only, failed, rejected or a lost
//!   migration) keeps the predecessor clock and processes a due update at X
//!   exactly once on the installed terms.
//! * [`Measurement`] lists the fields whose change breaks comparability
//!   without resetting the Plan (05 Policy 1 comparability).
//! * A record is counted whatever the comparison's D. The capture of a
//!   credited D = 0 baseline belongs to the answer observations
//!   (`observations`).

use std::{collections::VecDeque, sync::Arc};

use nacre_codec::Hash;
use nacre_rules::{
    Format, Formats, ParameterRow, ParameterTable, RuleSet,
    outcome::{
        CheckedHeight, Difficulty, DifficultyError, FACTORS, Observation, Plan, Price, Registry,
    },
};

use super::super::{Failure, Result, require};

/// Files whose definitions decide a probe verdict: the model forward pass
/// (01), the scorer (03) and the exam with its generated families (05).
const MEASURED_FORMATS: [u8; 3] = [1, 3, 5];

/// The ordered comparability terms of one installed rule set (05 Policy 1
/// comparability).
///
/// Two consecutive windows can raise a level only if all of these are equal
/// at every height of both windows through X:
/// 1. active policy 1 (05 OutcomeEnabled = 1),
/// 2. the full registry including disabled entries, with generator versions
///    and classes, which fixes the generator and check tables by ID,
/// 3. the format version and definition of files 01, 03 and 05,
/// 4. the tokenizer and the scorer bundle,
/// 5. every 05 table row: margins, outcome job limits (OutcomeBuild,
///    OutcomeCheck, OutcomeJobs, OutcomeLongJobs), the level rule
///    (OutcomeProbes, OutcomePass, OutcomeHeights, OutcomeWindows,
///    OutcomeMaxScale) and the weight and margin ratios.
///
/// Excluded, as 06 and 10 require: the base Pool membership and guard
/// Suites, View, model and layout (including a migration), scale, authors,
/// levels, the live multipliers, the delivery clock settings and every
/// other table row, which only price or admit work.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::node) struct Measurement {
    registry: Registry,
    formats: Vec<Format>,
    tokenizer: Hash,
    scorer: Hash,
    exam: Vec<ParameterRow>,
}

impl Measurement {
    pub(in crate::node) fn new(
        table: &ParameterTable,
        documents: Option<&(RuleSet, Formats)>,
        registry: &Registry,
    ) -> Result<Self> {
        require(table.outcome_enabled(), "policy-1 measurement")?;
        require(registry.enabled_count() > 0, "empty outcome registry")?;
        let (rules, formats) = documents.ok_or(Failure::Invalid("policy-1 rule documents"))?;
        require(rules.parameters == table.hash(), "measurement parameters")?;
        Ok(Self {
            registry: registry.clone(),
            formats: formats
                .catalog()
                .iter()
                .filter(|format| MEASURED_FORMATS.contains(&format.file))
                .copied()
                .collect(),
            tokenizer: rules.tokenizer,
            scorer: rules.scorer,
            exam: table
                .rows()
                .iter()
                .filter(|row| row.file == 5)
                .cloned()
                .collect(),
        })
    }

    pub(in crate::node) fn registry(&self) -> &Registry {
        &self.registry
    }
}

/// The installed terms a scheduled transition leaves at its height, on any
/// outcome: the active registry, if any, and its measurement.
pub(in crate::node) struct Installed<'a> {
    pub(in crate::node) table: &'a ParameterTable,
    pub(in crate::node) documents: Option<&'a (RuleSet, Formats)>,
    pub(in crate::node) registry: Option<&'a Registry>,
}

/// The policy-1 difficulty and evidence clock of one checked branch.
/// Branch clones share it until a height changes it, so undo is a parent.
#[derive(Clone, Debug, Default)]
pub(in crate::node) struct OutcomeClock(Option<Arc<Clock>>);

#[derive(Clone, Debug)]
struct Clock {
    measurement: Arc<Measurement>,
    difficulty: Difficulty,
    /// Checked records from the earliest height a later close can read.
    records: VecDeque<Arc<CheckedHeight>>,
    /// Last recorded height. The next record is exactly one higher.
    through: u64,
}

impl OutcomeClock {
    /// An active clock at `through` with no retained records, for tests that
    /// start from a given Plan and comparability boundary.
    #[cfg(any(test, feature = "fixture-replay"))]
    pub(in crate::node) fn test_state(
        measurement: Measurement,
        difficulty: Difficulty,
        through: u64,
    ) -> Self {
        Self(Some(Arc::new(Clock {
            measurement: Arc::new(measurement),
            difficulty,
            records: VecDeque::new(),
            through,
        })))
    }

    pub(in crate::node) fn is_active(&self) -> bool {
        self.0.is_some()
    }

    /// The registry and Plan installed through the last recorded height.
    /// A start anchored there freezes exactly these terms.
    pub(in crate::node) fn terms(&self) -> Option<(&Registry, &Plan)> {
        self.0
            .as_deref()
            .map(|clock| (clock.measurement.registry(), clock.difficulty.plan()))
    }

    pub(in crate::node) fn difficulty(&self) -> Option<&Difficulty> {
        self.0.as_deref().map(|clock| &clock.difficulty)
    }

    pub(in crate::node) fn measurement(&self) -> Option<&Measurement> {
        self.0.as_deref().map(|clock| &*clock.measurement)
    }

    /// Heights of the retained records, oldest first.
    pub(in crate::node) fn recorded(&self) -> Option<(u64, u64)> {
        let clock = self.0.as_deref()?;
        Some((
            clock
                .records
                .front()
                .map_or_else(|| clock.through.saturating_add(1), |r| r.height),
            clock.through,
        ))
    }

    /// Retained heap bytes for local accounting: two windows, the partial
    /// window and the lag at most, plus the Plan and the roster.
    pub(in crate::node) fn memory_bytes(&self) -> u128 {
        let Some(clock) = self.0.as_deref() else {
            return 0;
        };
        let families = clock.measurement.registry().families().len() as u128;
        let records = clock.records.iter().fold(0u128, |sum, record| {
            sum + (size_of::<CheckedHeight>() + 16) as u128
                + (record.regular_baseline.capacity() * size_of::<Observation>()) as u128
        });
        size_of::<Clock>() as u128
            + records
            + clock.records.capacity() as u128 * size_of::<Arc<CheckedHeight>>() as u128
            + families * (2 + size_of::<nacre_rules::outcome::Family>() as u128)
            + clock.measurement.exam.capacity() as u128 * size_of::<ParameterRow>() as u128
    }

    /// Apply a scheduled transition's outcome at `height`, before the
    /// height's record. Only an enablement or a registry change resets the
    /// Plan, and that reset consumes a coincident boundary. A changed
    /// measurement on the same registry only breaks comparability. Equal
    /// terms, including membership-only and unsuccessful outcomes, keep the
    /// clock as it is.
    pub(in crate::node) fn install(&self, height: u64, installed: Installed<'_>) -> Result<Self> {
        let Some(registry) = installed.registry else {
            require(self.0.is_none(), "outcome policy downgrade")?;
            return Ok(self.clone());
        };
        let parent = height
            .checked_sub(1)
            .ok_or(Failure::Invalid("outcome transition height"))?;
        let measurement = Measurement::new(installed.table, installed.documents, registry)?;
        let Some(clock) = self.0.as_deref() else {
            let launch = Registry::launch();
            let difficulty = Difficulty::new(Plan::initial(&launch), 0)
                .successor(&launch, registry, true, height)?;
            return Ok(Self(Some(Arc::new(Clock {
                measurement: Arc::new(measurement),
                difficulty,
                records: VecDeque::new(),
                through: parent,
            }))));
        };
        require(clock.through == parent, "outcome transition sequence")?;
        if *clock.measurement == measurement {
            return Ok(self.clone());
        }
        let current = clock.measurement.registry();
        let difficulty = if current == registry {
            clock.difficulty.break_comparability(registry, height)?
        } else {
            clock
                .difficulty
                .successor(current, registry, true, height)?
        };
        Ok(Self(Some(Arc::new(Clock {
            measurement: Arc::new(measurement),
            difficulty,
            // No record before `height` can count again.
            records: VecDeque::new(),
            through: parent,
        }))))
    }

    /// Append the checked record of one surviving height after its ordinary
    /// updates, then run the Plan update if it is due there. `observations`
    /// is None where the evidence of a landing is not available locally,
    /// which suspends validation. `price` is called only when an update is
    /// due and must use X's installed layout, rules, service and k_S(X).
    pub(in crate::node) fn check_height(
        &self,
        height: u64,
        observations: Option<Vec<Observation>>,
        price: impl FnOnce() -> Result<Price>,
    ) -> Result<Self> {
        let Some(clock) = self.0.as_deref() else {
            return Ok(self.clone());
        };
        let observations = observations.ok_or(Failure::Unsupported)?;
        require(
            clock.through.checked_add(1) == Some(height),
            "outcome height sequence",
        )?;
        let next = clock.difficulty.next_update();
        require(
            next.is_none_or(|next| height <= next),
            "skipped outcome boundary",
        )?;
        let registry = clock.measurement.registry();
        check_complete(registry, &observations)?;
        let mut clock = clock.clone();
        clock.records.push_back(Arc::new(CheckedHeight {
            height,
            regular_baseline: observations,
        }));
        clock.through = height;
        if next == Some(height) {
            let end = height - 24;
            let first = end.saturating_sub(287);
            let window = clock
                .records
                .iter()
                .filter(|record| (first..=end).contains(&record.height))
                .map(|record| &**record);
            let price = price()?;
            clock.difficulty = clock
                .difficulty
                .update_from(
                    registry,
                    height,
                    window.collect::<Vec<_>>().into_iter(),
                    &price,
                )
                .map_err(|error| match error {
                    DifficultyError::MissingHistory => Failure::Pending,
                    DifficultyError::Invalid(error) => error.into(),
                })?;
        }
        clock.prune();
        Ok(Self(Some(Arc::new(clock))))
    }
}

impl Clock {
    // Keep from the first height of the two windows the next close reads,
    // and never before the comparability boundary.
    fn prune(&mut self) {
        let Some(next) = self.difficulty.next_update() else {
            return;
        };
        let keep = next
            .saturating_sub(24 + 287)
            .max(self.difficulty.comparable_since());
        while self.records.front().is_some_and(|r| r.height < keep) {
            self.records.pop_front();
        }
    }
}

/// A nonempty record holds exactly one observation per enabled family in
/// increasing ID order, each at a level the Plan can carry.
fn check_complete(registry: &Registry, observations: &[Observation]) -> Result<()> {
    if observations.is_empty() {
        return Ok(());
    }
    let enabled = registry
        .families()
        .iter()
        .filter(|family| family.enabled)
        .map(|family| family.id);
    require(
        observations.iter().map(|o| o.id).eq(enabled),
        "incomplete outcome evidence",
    )?;
    require(
        observations
            .iter()
            .all(|o| usize::from(o.level) < FACTORS.len()),
        "outcome observation level",
    )
}
