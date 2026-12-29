//! Production adapters between the daemon's checked branch, its durable
//! obligation records and the recovery owner.
//!
//! `node/stop` reads every edit and exam duty through this module, settles
//! only what the checked branch proves final, and asks the recovery owner
//! for the guard. The exam source reads the durable exam records and checks
//! each seal against the pinned ledger. The landed-opening lookup resolves
//! a reveal by its opening ID in the checked landing block. Nothing here
//! signs, sends or publishes.

use std::{cell::Cell, collections::BTreeSet};

use nacre_codec::{Hash, HashContext, h};
use nacre_exam::CatalogSource;
use nacre_order::{
    Trial,
    node::{At, Coordinator, Failure, ReadPin, Select, TrainingResult},
};
use nacre_rules::trials::{RevealCore, TrainingContext};

use crate::training::{
    Allowance, enroll,
    recovery::{self, Duty, Exam, State},
    reveal::Review,
};

use super::{
    branch::read_code,
    manifest::schema::Code,
    obligations::{Kind, Obligations, Progress, Recorded},
};

/// Registration and ledger lookups one recovery pass may charge.
const LOOKUPS: u64 = 4096;

/// The checked branch at one pinned head, as recovery reads it.
pub(super) struct Checked<'p, 'a, S, D> {
    node: &'a Coordinator<S, D>,
    pin: &'p ReadPin<'a, D>,
    finalized: u64,
    lookups: Cell<u64>,
}

impl<'p, 'a, S: CatalogSource, D: Clone> Checked<'p, 'a, S, D> {
    pub(super) fn new(node: &'a Coordinator<S, D>, pin: &'p ReadPin<'a, D>) -> Result<Self, Code> {
        let finalized = pin.finalized().map_err(|error| read_code(&error))?.height;
        Ok(Self {
            node,
            pin,
            finalized: finalized.min(pin.at().height),
            lookups: Cell::new(LOOKUPS),
        })
    }

    fn with_lookups<T>(&self, read: impl FnOnce(&mut u64) -> T) -> T {
        let mut lookups = self.lookups.get();
        let result = read(&mut lookups);
        self.lookups.set(lookups);
        result
    }

    /// The trial frozen at its own opening block on this branch, so a
    /// Deadline stays reported after the trial leaves the live range.
    fn frozen_trial(&self, start: u64) -> Option<Trial> {
        if start == 0 || start > self.pin.at().height {
            return None;
        }
        self.node
            .read_on(self.pin.snapshot(), Select::Height(start))
            .and_then(|opening| opening.trial(start))
            .ok()
    }

    fn on_branch(&self, at: At) -> bool {
        self.pin
            .ancestor(at.height)
            .is_ok_and(|ancestor| ancestor == at)
    }

    /// The assignment of a recorded duty, re-matched on this branch by its
    /// start, registration close and landing.
    fn assigned(&self, recorded: &Recorded<'_>) -> Option<Trial> {
        let window = recorded.history.assignment?;
        if self.on_branch(window.at) {
            return Some(window.deadline);
        }
        let old = window.deadline.heights;
        self.frozen_trial(old.a).filter(|trial| {
            let new = trial.heights;
            (new.a, new.c, new.b) == (old.a, old.c, old.b)
        })
    }

    /// The edit's registration outcome on this branch, once its landing b
    /// is finalized. A live, missing or unfinalized registration is None.
    fn final_edit(&self, id: Hash) -> Result<Option<At>, Code> {
        let status = match self.with_lookups(|lookups| self.pin.registration(id, lookups)) {
            Ok(status) => status,
            Err(Failure::NotFound) => return Ok(None),
            Err(error) => return Err(read_code(&error)),
        };
        let landing = status.registration.landing;
        // The enrollment journal keeps a cancelled author occupied through b,
        // so a cancelled registration also ends only at a finalized landing.
        if status.attempt == TrainingResult::Live || landing > self.finalized {
            return Ok(None);
        }
        self.pin
            .ancestor(landing)
            .map(Some)
            .map_err(|error| read_code(&error))
    }

    /// The height at which this exam seal left the pinned ledger's escrow:
    /// opened (agreed or not) or burned at its deadline. None while the
    /// seal is still escrowed, and None when its inclusion is not on this
    /// branch, so a reorganized post stays pending.
    fn seal_outcome(&self, id: Hash, included: Option<At>) -> Result<Option<u64>, Code> {
        let Some(included) = included.filter(|at| self.on_branch(*at)) else {
            return Ok(None);
        };
        let head = self.pin.at().height;
        let escrowed = |height: u64| -> Result<bool, Code> {
            self.with_lookups(|lookups| -> Result<(), Code> {
                *lookups = lookups.checked_sub(1).ok_or(Code::LimitExceeded)?;
                Ok(())
            })?;
            let pin = self
                .node
                .read_on(self.pin.snapshot(), Select::Height(height))
                .map_err(|error| read_code(&error))?;
            Ok(pin.ledger().ledger().seal(&id).is_some())
        };
        if !escrowed(included.height)? {
            // The recorded inclusion does not hold this seal. Never settle
            // on an observation the ledger does not confirm.
            return Ok(None);
        }
        first_absent(included.height, head, escrowed)
    }

    /// The trial a seal is assigned to by the pinned ledger itself.
    fn seal_trial(&self, id: Hash) -> Option<Trial> {
        let (attempt, _) = self.pin.ledger().ledger().seal(&id)?.assigned?;
        self.frozen_trial(attempt.start)
    }
}

impl<S: CatalogSource, D: Clone> recovery::Branch for Checked<'_, '_, S, D> {
    fn head(&self) -> (u64, Hash) {
        let at = self.pin.at();
        (at.height, at.block_id)
    }

    fn finalized(&self) -> u64 {
        self.finalized
    }

    fn trial(&self, start: u64) -> Option<Trial> {
        self.frozen_trial(start)
    }

    fn enrollment(
        &self,
        terms: enroll::Terms,
        prior: enroll::Inclusion,
    ) -> Result<enroll::Checked, enroll::Error> {
        self.with_lookups(|lookups| enroll::Checked::read(self.pin, terms, Some(prior), lookups))
    }

    fn landed(&self, review: &Review) -> Result<Option<u64>, recovery::Error> {
        self.with_lookups(|lookups| landed_opening(self.node, self.pin, review, lookups))
            .map_err(|_| recovery::Error::Unavailable)
    }
}

/// The checked landing height of a reveal by its opening ID. The reveal
/// lands only at its trial's b, as an accepted improvement of the bound
/// registration. The landing block must carry signed reveal bytes whose
/// `Reveal` hash is the opening ID. None before b, for a forfeited or
/// cancelled registration, for a registration not on this branch, and when
/// a different opening of the same commitment landed.
pub(super) fn landed_opening<S: CatalogSource, D: Clone>(
    node: &Coordinator<S, D>,
    pin: &ReadPin<'_, D>,
    review: &Review,
    lookups: &mut u64,
) -> Result<Option<u64>, Failure> {
    if pin.at().height < review.landing {
        return Ok(None);
    }
    let status = match pin.registration(review.commit, lookups) {
        Ok(status) => status,
        Err(Failure::NotFound) => return Ok(None),
        Err(error) => return Err(error),
    };
    if status.registration.landing != review.landing || status.attempt != TrainingResult::Landed {
        return Ok(None);
    }
    if status
        .accepted
        .is_none_or(|accepted| accepted.height != review.landing)
    {
        return Err(Failure::Unverified);
    }
    let block = node.read_on(pin.snapshot(), Select::Height(review.landing))?;
    let input = block.inputs()?;
    Ok(carries_opening(&input.body, review).then_some(review.landing))
}

/// The commitment ID's offset inside a signed reveal, from the owner's wire.
fn commit_offset() -> usize {
    const MARK: Hash = [0xa5; 32];
    let wire = RevealCore {
        context: TrainingContext {
            net: (1, 0),
            anchor: [0; 32],
            start: 0,
            trial: 0,
        },
        commit: MARK,
        author: [0; 32],
        draw: [0; 32],
        salt: [0; 32],
        payload: [0; 32],
        length: 0,
        signals: 0,
    }
    .wire();
    wire.windows(MARK.len())
        .position(|window| window == MARK)
        .expect("the reveal core carries its commitment")
}

/// True when `body` carries signed reveal bytes for this commitment whose
/// `Reveal` hash is the opening ID. Each candidate starts at a commitment
/// occurrence and spans the decision's signed length.
fn carries_opening(body: &[u8], review: &Review) -> bool {
    let Ok(length) = usize::try_from(review.signed_length) else {
        return false;
    };
    if length < RevealCore::BYTES {
        return false;
    }
    let offset = commit_offset();
    body.windows(review.commit.len())
        .enumerate()
        .filter(|(_, window)| *window == review.commit)
        .filter_map(|(at, _)| {
            let start = at.checked_sub(offset)?;
            body.get(start..start.checked_add(length)?)
        })
        .any(|signed| h(HashContext::Reveal, signed) == review.opening)
}

/// The least height in (low, high] at which `present` turns false, given
/// that it holds at `low` and never returns once false.
fn first_absent<E>(
    low: u64,
    high: u64,
    mut present: impl FnMut(u64) -> Result<bool, E>,
) -> Result<Option<u64>, E> {
    if high <= low || present(high)? {
        return Ok(None);
    }
    // present(low) holds and present(high) does not.
    let (mut low, mut high) = (low, high);
    while high - low > 1 {
        let middle = low + (high - low) / 2;
        if present(middle)? {
            low = middle;
        } else {
            high = middle;
        }
    }
    Ok(Some(high))
}

/// The production exam obligation source: the daemon's durable exam
/// records checked against the pinned ledger. A record its owner closed
/// before any transmission reports opening height 0, which is final.
pub(super) struct ExamSource<'c, 'p, 'a, S, D> {
    store: &'c Obligations,
    branch: &'c Checked<'p, 'a, S, D>,
}

impl<'c, 'p, 'a, S, D> ExamSource<'c, 'p, 'a, S, D> {
    pub(super) fn new(store: &'c Obligations, branch: &'c Checked<'p, 'a, S, D>) -> Self {
        Self { store, branch }
    }
}

impl<S: CatalogSource, D: Clone> recovery::Exams for ExamSource<'_, '_, '_, S, D> {
    fn duties(&self) -> Result<Vec<Exam>, recovery::Error> {
        if self.store.reopen_required() {
            return Err(recovery::Error::Unavailable);
        }
        self.store
            .recorded()
            .filter(|recorded| recorded.history.enrollment.kind == Kind::Exam)
            .map(|recorded| {
                let id = recorded.history.enrollment.id;
                let opened = match recorded.history.progress {
                    Progress::Settled => {
                        Some(recorded.history.settlement.map_or(0, |at| at.height))
                    }
                    _ => self
                        .branch
                        .seal_outcome(id, recorded.history.inclusion)
                        .map_err(|_| recovery::Error::Unavailable)?,
                };
                Ok(Exam {
                    id,
                    trial: self
                        .branch
                        .seal_trial(id)
                        .or_else(|| self.branch.assigned(&recorded)),
                    opened,
                })
            })
            .collect()
    }
}

/// Project one durable edit record onto a recovery duty. Disclosure
/// decisions live in the decision journal, so an edit record carries none.
fn edit_duty<S: CatalogSource, D: Clone>(
    branch: &Checked<'_, '_, S, D>,
    recorded: &Recorded<'_>,
) -> Duty {
    let history = recorded.history;
    let state = match history.progress {
        Progress::Prepared => State::Unsent,
        Progress::TransmissionUncertain | Progress::Reorganized => State::Uncertain,
        Progress::Included => State::Enrolled,
        Progress::Cancelled => State::Cancelled,
        Progress::Settled => State::Settled,
    };
    Duty {
        id: history.enrollment.id,
        kind: recovery::Kind::Edit,
        trial: branch.assigned(recorded),
        state,
        exposed: recorded.attempted,
        ever_included: history.inclusion.is_some(),
        disclosures: Vec::new(),
        reserved: Allowance {
            work: 0,
            scratch: 0,
        },
        expiry: None,
    }
}

/// The terminal outcome the checked branch proves final for one record: an
/// edit registration past its finalized landing, or an exam seal that left
/// the escrow at a finalized height. Attempted edits are matched by signed
/// ID even if the local inclusion observation was lost or displaced.
fn final_outcome<S: CatalogSource, D: Clone>(
    branch: &Checked<'_, '_, S, D>,
    recorded: &Recorded<'_>,
) -> Result<Option<At>, Code> {
    let history = recorded.history;
    if history.progress == Progress::Settled {
        return Ok(None);
    }
    let id = history.enrollment.id;
    match history.enrollment.kind {
        Kind::Edit if recorded.attempted => branch.final_edit(id),
        Kind::Edit | Kind::Safety => Ok(None),
        Kind::Exam => match branch.seal_outcome(id, history.inclusion)? {
            Some(height) if height <= branch.finalized => branch
                .pin
                .ancestor(height)
                .map(Some)
                .map_err(|error| read_code(&error)),
            _ => Ok(None),
        },
    }
}

/// Persist every terminal outcome the checked branch proves final.
pub(super) fn settle_final<S: CatalogSource, D: Clone>(
    store: &mut Obligations,
    branch: &Checked<'_, '_, S, D>,
) -> Result<Vec<Hash>, Code> {
    let mut outcomes = Vec::new();
    for recorded in store.recorded() {
        if let Some(at) = final_outcome(branch, &recorded)? {
            outcomes.push((recorded.history.enrollment.id, at));
        }
    }
    for &(id, at) in &outcomes {
        store.settle_checked(branch.pin, id, at)?;
    }
    Ok(outcomes.into_iter().map(|(id, _)| id).collect())
}

/// The pending edits whose finalized landing this branch already proves. The
/// next stop settles them through `settle_final`, so status leaves them out and
/// the stop guard agrees with stop (spec 13 §1.1). Exams are not read here:
/// their seal search reads historical ledgers, and staging reconciles them.
pub(super) fn final_edits<S: CatalogSource, D: Clone>(
    store: &Obligations,
    branch: &Checked<'_, '_, S, D>,
) -> Result<BTreeSet<Hash>, Code> {
    let mut proven = BTreeSet::new();
    for recorded in store.recorded() {
        if recorded.history.enrollment.kind == Kind::Edit
            && final_outcome(branch, &recorded)?.is_some()
        {
            proven.insert(recorded.history.enrollment.id);
        }
    }
    Ok(proven)
}

/// Every recovered duty on the pinned branch: the durable edit records and the
/// production exam source. History retains settled duties.
pub(super) fn duties<S: CatalogSource, D: Clone>(
    store: &Obligations,
    branch: &Checked<'_, '_, S, D>,
) -> Result<Vec<Duty>, recovery::Error> {
    if store.reopen_required() {
        return Err(recovery::Error::Unavailable);
    }
    let edits = store
        .recorded()
        .filter(|recorded| recorded.history.enrollment.kind == Kind::Edit)
        .map(|recorded| edit_duty(branch, &recorded))
        .collect();
    recovery::join(edits, &ExamSource::new(store, branch), branch)
}

/// The guarded stop decision under the admission lock: settle what the
/// branch proves final, recover every duty and let the recovery owner
/// recheck the exam source and freeze only when nothing is pending.
pub(super) fn stop<S: CatalogSource, D: Clone>(
    store: &mut Obligations,
    node: &Coordinator<S, D>,
) -> Result<recovery::Stop, Code> {
    if store.reopen_required() {
        return Err(Code::Unavailable);
    }
    let pin = node.read_status().map_err(|error| read_code(&error))?;
    let branch = Checked::new(node, &pin)?;
    settle_final(store, &branch)?;
    // The owner re-reads the exam source under its own lock and joins any
    // exam it has not seen yet, so a duty reported meanwhile still blocks.
    let duties = duties(store, &branch).map_err(code)?;
    recovery::Owner::new(duties)
        .stop(&ExamSource::new(store, &branch))
        .map_err(code)
}

/// Permission for exactly one owner-driven disclosure of this principal's
/// edit duty, after approval, branch, enrollment, draw, window, authority
/// and allowance were checked again on the live branch. Sends nothing.
#[cfg_attr(
    any(not(test), windows),
    allow(
        dead_code,
        reason = "The checked reveal host consumes the permit; the restart suite that calls it drives Unix listeners"
    )
)]
pub(super) fn retry<S: CatalogSource, D: Clone>(
    store: &Obligations,
    node: &Coordinator<S, D>,
    principal: &str,
    id: Hash,
    recheck: recovery::Recheck,
) -> Result<recovery::Permit, Code> {
    let pin = node.read_status().map_err(|error| read_code(&error))?;
    let branch = Checked::new(node, &pin)?;
    if !store
        .history(principal)
        .any(|history| history.enrollment.id == id)
    {
        return Err(Code::NotFound);
    }
    let duties = duties(store, &branch).map_err(code)?;
    recovery::retry(&duties, id, &branch, recheck).map_err(code)
}

/// The shared refusal for each recovery outcome.
pub(super) fn code(error: recovery::Error) -> Code {
    use recovery::Error;

    match error {
        Error::Unavailable => Code::Unavailable,
        Error::NotFound => Code::NotFound,
        Error::Settled | Error::NotEnrolled | Error::Disclosed => Code::StaleReference,
        Error::Branch => Code::WrongBranch,
        Error::Window | Error::Expired => Code::Expired,
        Error::Approval => Code::HumanActionRequired,
        Error::Authority => Code::PermissionDenied,
        Error::Allowance(_) => Code::LimitExceeded,
        Error::Busy => Code::Busy,
        Error::Enrollment(_) | Error::Reveal(_) => Code::Unverified,
    }
}

#[cfg(test)]
mod tests;
