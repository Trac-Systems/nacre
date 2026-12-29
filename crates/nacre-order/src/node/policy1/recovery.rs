//! Policy-1 recovery (06:2026–2130, 12:236–251,319–392).
//!
//! No State leaf carries a policy-1 level, scale or Plan, a checked height
//! record, the comparability boundary or a frozen trial. A cold start, an
//! import and a read-only inspection rebuild all of them by replaying
//! authenticated history from genesis, so the lookback of an active branch
//! starts at genesis. Nothing is inferred from a short suffix or from
//! imported bytes (12:375–392).
//!
//! [`Extent`] says how far back one checked branch depends on retained
//! history: 06's undo baseline max(Retain, Maturity, Finality+1,
//! TrialBlocks+Finality), the two complete windows, the partial window and
//! the lag that the next Plan update reads, the height where the installed
//! measurement starts and the earliest anchor of a live start.
//! [`check_rebuilt`] binds a rebuilt clock to its branch tip before the
//! branch is published. [`first_hole`] finds the first height whose
//! retained dependency is unavailable. A head never passes it.

use nacre_codec::Hash;
use nacre_rules::{ParameterTable, outcome::Difficulty};

use super::super::{Failure, Result, Snapshot, require};
use super::close::OutcomeClock;
use crate::BlockHistory;

/// The finality lag of the Plan update clock, X = t + 24 (06:1208–1218).
const LAG: u64 = 24;
/// Two complete windows end at t and begin 287 heights earlier.
const WINDOWS: u64 = 2 * 144 - 1;

/// 06's retention baseline terms (06:2121–2123, 12:236–240).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::node) struct Retention {
    pub(in crate::node) retain: u64,
    pub(in crate::node) maturity: u64,
    pub(in crate::node) finality: u64,
    pub(in crate::node) trial_blocks: u64,
}

impl Retention {
    pub(in crate::node) fn from_table(table: &ParameterTable) -> Result<Self> {
        let value = |file, name| {
            table
                .value(file, name)
                .and_then(|value| u64::try_from(value).ok())
                .ok_or(Failure::Invalid("retention parameter"))
        };
        Ok(Self {
            retain: value(6, "Retain")?,
            maturity: value(7, "Maturity")?,
            finality: value(6, "Finality")?,
            trial_blocks: value(6, "TrialBlocks")?,
        })
    }

    /// max(Retain, Maturity, Finality+1, TrialBlocks+Finality) blocks of undo
    /// and full original inputs, initially max(100, 100, 25, 42) = 100.
    pub(in crate::node) fn blocks(&self) -> Result<u64> {
        let pinned = self.finality.checked_add(1);
        let trial = self.trial_blocks.checked_add(self.finality);
        let (Some(pinned), Some(trial)) = (pinned, trial) else {
            return Err(Failure::Invalid("retention arithmetic"));
        };
        Ok(self.retain.max(self.maturity).max(pinned).max(trial))
    }
}

/// The policy-1 history one active branch keeps, by first height.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::node) struct OutcomeExtent {
    /// The first checked record the next Plan update reads: two complete
    /// windows, the partial window and the lag, never before the boundary
    /// where the measurement became comparable. The tip once all
    /// representable updates have closed.
    pub(in crate::node) records: u64,
    /// Where the installed measurement starts. Its rules stay retained.
    pub(in crate::node) measurement: u64,
    /// The earliest anchor A of a live start, whose frozen Plan, registry
    /// and capacity it keeps.
    pub(in crate::node) anchor: Option<u64>,
}

/// How far back one checked branch depends on its retained history.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::node) struct Extent {
    pub(in crate::node) tip: u64,
    /// First height whose undo and full original inputs a reorg of this tip
    /// can still need.
    pub(in crate::node) undo: u64,
    /// Absent under policy 0.
    pub(in crate::node) outcome: Option<OutcomeExtent>,
}

impl Extent {
    /// `anchors` are the anchors A of the branch's live policy-1 starts.
    pub(in crate::node) fn new(
        tip: u64,
        retention: Retention,
        clock: &OutcomeClock,
        anchors: impl IntoIterator<Item = u64>,
    ) -> Result<Self> {
        let blocks = retention.blocks()?;
        let undo = tip
            .checked_add(1)
            .ok_or(Failure::Invalid("retention height"))?
            .saturating_sub(blocks);
        let outcome = match clock.difficulty() {
            None => None,
            Some(difficulty) => {
                let anchor = anchors.into_iter().min();
                require(anchor.is_none_or(|a| a < tip), "live start anchor")?;
                Some(OutcomeExtent {
                    records: records_from(difficulty).unwrap_or(tip),
                    measurement: difficulty.comparable_since(),
                    anchor,
                })
            }
        };
        Ok(Self { tip, undo, outcome })
    }

    /// The extent of a checked branch tip.
    pub(in crate::node) fn of<D>(snapshot: &Snapshot<D>) -> Result<Self> {
        let anchors = snapshot
            .windows
            .iter()
            .filter(|(_, window)| window.outcome().is_some())
            .map(|(&start, _)| start.saturating_sub(1));
        Self::new(
            snapshot.release.point.height,
            Retention::from_table(&snapshot.rules.table)?,
            snapshot.upgrades.outcome(),
            anchors,
        )
    }

    /// The first height the retained branch must cover with full inputs.
    /// The measurement boundary needs only its rule documents.
    pub(in crate::node) fn earliest(&self) -> u64 {
        self.outcome.map_or(self.undo, |outcome| {
            self.undo
                .min(outcome.records)
                .min(outcome.anchor.unwrap_or(u64::MAX))
        })
    }

    /// Where an authenticated replay of this branch must begin. Levels carry
    /// across every window since enablement and have no State leaf, so an
    /// active branch replays from genesis unless trust is imported explicitly.
    pub(in crate::node) fn replay_from(&self) -> u64 {
        if self.outcome.is_some() {
            0
        } else {
            self.earliest()
        }
    }
}

/// First record the next Plan update at X reads: X − 24 − 287, never before
/// the comparability boundary (06:1260–1292).
fn records_from(difficulty: &Difficulty) -> Option<u64> {
    let next = difficulty.next_update()?;
    Some(
        next.saturating_sub(LAG + WINDOWS)
            .max(difficulty.comparable_since()),
    )
}

/// Bind a rebuilt clock to its branch tip. A clock that ends elsewhere is
/// corrupted. A clock without every record the next update reads is a short
/// suffix: replay more authenticated history, never infer a level.
pub(in crate::node) fn check_rebuilt(clock: &OutcomeClock, tip: u64) -> Result<()> {
    let (Some((first, through)), Some(difficulty)) = (clock.recorded(), clock.difficulty()) else {
        return Ok(());
    };
    require(through == tip, "outcome clock height")?;
    if records_from(difficulty).is_some_and(|required| first > required) {
        return Err(Failure::Pending);
    }
    Ok(())
}

/// A retained dependency of a checked height.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::node) enum Dependency {
    /// The journal record holding the block's original inputs.
    Journal,
    /// Active or activating rules and their pinned catalog objects.
    Rule,
    /// A model output the height installed or reads.
    Output,
    /// The checked baseline record of the height.
    Baseline,
}

/// The first unavailable dependency on a branch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::node) struct Hole {
    pub(in crate::node) height: u64,
    pub(in crate::node) block: Hash,
    pub(in crate::node) dependency: Dependency,
}

impl Hole {
    /// The highest head a branch with this hole may publish. Genesis is
    /// pinned, so a hole is never at height zero.
    pub(in crate::node) fn publishable(&self) -> u64 {
        self.height - 1
    }
}

/// Walk `from..=tip` of `order` in height order and return the first height
/// whose dependency `check` cannot verify. `check` returns the unavailable
/// dependency, or an error that is not about availability.
pub(in crate::node) fn first_hole(
    order: &BlockHistory,
    from: u64,
    mut check: impl FnMut(u64, Hash) -> Result<Option<Dependency>>,
) -> Result<Option<Hole>> {
    for height in from.max(1)..=order.height() {
        let block = order.id_at(height).ok_or(Failure::MissingData)?;
        if let Some(dependency) = check(height, block)? {
            return Ok(Some(Hole {
                height,
                block,
                dependency,
            }));
        }
    }
    Ok(None)
}

/// Classify a retained read for [`first_hole`]: missing or damaged bytes
/// are a hole of `dependency`, a local resource shortfall still waits.
pub(in crate::node) fn availability(
    result: Result<()>,
    dependency: Dependency,
) -> Result<Option<Dependency>> {
    match result {
        Ok(()) => Ok(None),
        Err(Failure::Pending | Failure::MissingData) => Ok(Some(dependency)),
        Err(Failure::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {
            Ok(Some(dependency))
        }
        Err(error) => Err(error),
    }
}

#[cfg(test)]
thread_local! {
    static GENESIS_OUTCOME: std::cell::RefCell<Option<OutcomeClock>> =
        const { std::cell::RefCell::new(None) };
}

/// Tests: while held, every node this thread opens starts its
/// genesis state with this clock, as a successful enablement at genesis
/// would leave it. Replay rebuilds every later height.
#[cfg(test)]
pub(in crate::node) struct GenesisOutcome(());

#[cfg(test)]
impl GenesisOutcome {
    pub(in crate::node) fn hold(clock: OutcomeClock) -> Self {
        GENESIS_OUTCOME.with_borrow_mut(|held| *held = Some(clock));
        Self(())
    }
}

#[cfg(test)]
impl Drop for GenesisOutcome {
    fn drop(&mut self) {
        GENESIS_OUTCOME.with_borrow_mut(|held| *held = None);
    }
}

#[cfg(test)]
pub(in crate::node) fn genesis_book(
    mut book: super::super::upgrade::Book,
) -> super::super::upgrade::Book {
    GENESIS_OUTCOME.with_borrow(|held| {
        if let Some(clock) = held {
            book.set_test_outcome(clock.clone());
        }
    });
    book
}
