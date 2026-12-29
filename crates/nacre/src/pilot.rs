//! Fixed private-pilot rehearsal. Inputs describe checked observations and
//! inert attempts. The calendar records decisions and never starts a job.
//!
//! The caller supplies an already provisioned private journal file and a
//! clock in seconds on a common epoch across restarts. Replay checks every
//! committed record before returning state. A partial tail requires explicit
//! recovery before any further append.

use std::{
    fs::{File, TryLockError},
    io::{self, Read, Seek, SeekFrom, Write},
    num::NonZeroUsize,
};

use nacre_codec::{Decode, Encode, Hash, impl_nbe_enum, impl_nbe_struct};
use nacre_host::{Budget, Request, Reservation};
use nacre_order::{OrderParameters, TrialHeights};

pub(crate) const ASSIGNMENTS: usize = 84;
const CYCLE: usize = 6;
const SPACING: u64 = 24;
const FIRST_START: u64 = 7;
const FINAL_LANDING: u64 = SPACING * ASSIGNMENTS as u64;
const FINALITY: u64 = 24;
const EARLY_DUE: u64 = 408;
pub(crate) const ELAPSED_CAP: u64 = 21 * 24 * 60 * 60;
pub(crate) const DATA_GRACE: u64 = 2400;
const ZERO: Hash = [0; 32];

#[derive(Debug)]
pub(crate) enum Error {
    Invalid(&'static str),
    Limit(&'static str),
    Busy,
    Corrupt,
    Incomplete,
    Io(io::Error),
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(reason) => write!(out, "invalid calendar input: {reason}"),
            Self::Limit(resource) => write!(out, "calendar allowance exhausted: {resource}"),
            Self::Busy => out.write_str("calendar journal is locked"),
            Self::Corrupt => out.write_str("calendar journal is corrupt or has a different plan"),
            Self::Incomplete => out.write_str("calendar journal requires recovery"),
            Self::Io(error) => error.fmt(out),
        }
    }
}

type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Role {
    Script(u8),
    Outside(u8),
}

/// Wire order 0/1 identifies the scripts and 2–5 the outside profiles.
/// The six slots are frozen by the caller before any observations.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Plan {
    pub(crate) run: Hash,
    pub(crate) genesis: Hash,
    pub(crate) released: u64,
    pub(crate) roles: [u8; CYCLE],
    pub(crate) pace: Pace,
    pub(crate) process_seconds: u64,
    pub(crate) meter: Usage,
}
impl_nbe_struct!(Plan {
    run: Hash,
    genesis: Hash,
    released: u64,
    roles: [u8; CYCLE],
    pace: Pace,
    process_seconds: u64,
    meter: Usage,
});

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Pace {
    Target,
    LearningOnly,
}
impl_nbe_enum!(Pace { 0 => Target, 1 => LearningOnly });

impl Pace {
    fn draw_seconds(self) -> u64 {
        match self {
            Self::Target => 4200,
            Self::LearningOnly => 2400,
        }
    }

    fn preparation_seconds(self) -> u64 {
        match self {
            Self::Target => 480,
            Self::LearningOnly => 3000,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Usage {
    pub(crate) operations: u64,
    pub(crate) requests: u64,
    pub(crate) tokens: u64,
    pub(crate) currency: u64,
    pub(crate) gpu_seconds: u64,
    pub(crate) fees: u64,
}
impl_nbe_struct!(Usage {
    operations: u64,
    requests: u64,
    tokens: u64,
    currency: u64,
    gpu_seconds: u64,
    fees: u64,
});

impl Usage {
    fn add(self, more: Self) -> Option<Self> {
        Some(Self {
            operations: self.operations.checked_add(more.operations)?,
            requests: self.requests.checked_add(more.requests)?,
            tokens: self.tokens.checked_add(more.tokens)?,
            currency: self.currency.checked_add(more.currency)?,
            gpu_seconds: self.gpu_seconds.checked_add(more.gpu_seconds)?,
            fees: self.fees.checked_add(more.fees)?,
        })
    }

    fn fits(self, cap: Self) -> bool {
        self.operations <= cap.operations
            && self.requests <= cap.requests
            && self.tokens <= cap.tokens
            && self.currency <= cap.currency
            && self.gpu_seconds <= cap.gpu_seconds
            && self.fees <= cap.fees
    }

    fn provider_used(self) -> bool {
        self.requests != 0 || self.tokens != 0 || self.currency != 0
    }
}

impl Plan {
    fn check(&self) -> Result<()> {
        let mut roles = self.roles;
        roles.sort_unstable();
        if roles != [0, 1, 2, 3, 4, 5] || self.run == ZERO || self.genesis == ZERO {
            return Err(Error::Invalid("frozen plan"));
        }
        let scripts = self.roles.iter().map(|role| *role < 2);
        if scripts
            .clone()
            .zip(scripts.clone().cycle().skip(1))
            .any(|(left, right)| left && right)
        {
            return Err(Error::Invalid("adjacent scripts"));
        }
        if self.process_seconds > 900
            || !self.meter.fits(Usage {
                operations: 16,
                requests: 4,
                tokens: 32_768,
                currency: u64::MAX,
                gpu_seconds: 900,
                fees: 500_000,
            })
        {
            return Err(Error::Invalid("study envelope"));
        }
        self.released
            .checked_add(ELAPSED_CAP)
            .ok_or(Error::Invalid("elapsed deadline"))?;
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Assignment {
    pub(crate) role: Role,
    pub(crate) trial: TrialHeights,
}

pub(crate) struct Calendar {
    plan: Plan,
    parameters: OrderParameters,
}

impl Calendar {
    pub(crate) fn new(plan: Plan, parameters: OrderParameters) -> Result<Self> {
        plan.check()?;
        // The fixed study uses the default trial, fee and finality terms.
        if parameters != OrderParameters::default() {
            return Err(Error::Invalid("fixed calendar parameters"));
        }
        Ok(Self { plan, parameters })
    }

    pub(crate) fn ordinary(&self, start: u64, last_reset: u64) -> Result<TrialHeights> {
        TrialHeights::new(&self.parameters, last_reset, start)
            .map_err(|_| Error::Invalid("ordinary trial"))
    }

    /// The supplied reset must come from the checked anchor of this start.
    pub(crate) fn assignment(&self, index: usize, last_reset: u64) -> Result<Assignment> {
        if index >= ASSIGNMENTS {
            return Err(Error::Invalid("assignment index"));
        }
        let role = self.plan.roles[(index % CYCLE + index / CYCLE) % CYCLE];
        let role = if role < 2 {
            Role::Script(role)
        } else {
            Role::Outside(role - 2)
        };
        let start = FIRST_START + SPACING * index as u64;
        Ok(Assignment {
            role,
            trial: self.ordinary(start, last_reset)?,
        })
    }
}

/// Frozen registration class for the default pilot parameters.
pub(crate) fn work_only(trial: TrialHeights) -> bool {
    trial.a <= 100 || trial.j >= 3
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Stop {
    InsufficientExecution,
    NoGain,
    ProductAlarm,
    UnknownLineage,
    AccessViolation,
    MissingTelemetry,
    SuspectedDisagreement,
    DataUnavailable,
    ReversibleMismatch,
    PinnedConflict,
    LostInput,
    LostCustody,
    ClockReversal,
    Elapsed,
    Reconciliation,
    MissedReview,
    ProcessDeadline,
    Meter,
}
impl_nbe_enum!(Stop {
    0 => InsufficientExecution,
    1 => NoGain,
    2 => ProductAlarm,
    3 => UnknownLineage,
    4 => AccessViolation,
    5 => MissingTelemetry,
    6 => SuspectedDisagreement,
    7 => DataUnavailable,
    8 => ReversibleMismatch,
    9 => PinnedConflict,
    10 => LostInput,
    11 => LostCustody,
    12 => ClockReversal,
    13 => Elapsed,
    14 => Reconciliation,
    15 => MissedReview,
    16 => ProcessDeadline,
    17 => Meter,
});

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ResultClass {
    InsufficientExecution,
    NoGain,
    Interrupted,
}

impl Stop {
    pub(crate) fn class(self) -> ResultClass {
        match self {
            Self::InsufficientExecution => ResultClass::InsufficientExecution,
            Self::NoGain => ResultClass::NoGain,
            _ => ResultClass::Interrupted,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Reconciliation {
    pub(crate) producer: Hash,
    pub(crate) follower: Hash,
    pub(crate) complete: bool,
}
impl_nbe_struct!(Reconciliation {
    producer: Hash,
    follower: Hash,
    complete: bool
});

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Action {
    Tick,
    CheckedBlock {
        height: u64,
        tip: Hash,
        reset: bool,
    },
    Enroll {
        index: u8,
        prepared_anchor: Hash,
        funded: bool,
        fee: u64,
        deadline: u64,
    },
    Use {
        index: u8,
        demand: Usage,
    },
    CheckedDraw {
        index: u8,
        draw: Hash,
    },
    Exposure {
        index: u8,
        draw: Hash,
    },
    Compared(u8),
    PinnedPositive(u8),
    Review(Option<Reconciliation>),
    Unavailable(bool),
    Alarm(Stop),
}
impl_nbe_enum!(Action {
    0 => Tick,
    1 => CheckedBlock { height: u64, tip: Hash, reset: bool },
    2 => Enroll { index: u8, prepared_anchor: Hash, funded: bool, fee: u64, deadline: u64 },
    3 => Use { index: u8, demand: Usage },
    4 => CheckedDraw { index: u8, draw: Hash },
    5 => Exposure { index: u8, draw: Hash },
    6 => Compared(index: u8),
    7 => PinnedPositive(index: u8),
    8 => Review(reconciliation: Option<Reconciliation>),
    9 => Unavailable(missing: bool),
    10 => Alarm(reason: Stop),
});

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) enum Outcome {
    #[default]
    Scheduled,
    Missed,
    ChangedAnchor,
    Unfunded,
    Enrolled,
    DelayBackup,
    WithheldBackup,
    PreparationBackup,
    Compared,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Turn {
    pub(crate) outcome: Outcome,
    pub(crate) anchor: Hash,
    pub(crate) last_reset: u64,
    pub(crate) deadline: u64,
    pub(crate) draw_input_at: u64,
    pub(crate) parent_at: u64,
    pub(crate) draw: Option<Hash>,
    pub(crate) exposed: bool,
    pub(crate) comparison: Option<u64>,
    pub(crate) prepared: bool,
    pub(crate) positive: bool,
    pub(crate) usage: Usage,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Progress {
    pub(crate) height: u64,
    pub(crate) tip: Hash,
    pub(crate) last_reset: u64,
    pub(crate) last_time: u64,
    pub(crate) outage_since: Option<u64>,
    pub(crate) stop: Option<Stop>,
    pub(crate) chain_halted: bool,
    pub(crate) next_review: usize,
    pub(crate) comparisons: u64,
    pub(crate) comparisons_due: u64,
    pub(crate) pinned_positive: u64,
    pub(crate) pending: Option<usize>,
    pub(crate) fees: u64,
    pub(crate) exposures: u64,
}

impl Progress {
    fn interrupt(&mut self, reason: Stop) {
        self.stop.get_or_insert(reason);
        self.chain_halted |= reason == Stop::PinnedConflict;
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Decision {
    Recorded,
    Blocked,
    Turn(Outcome),
    Reviewed(u64),
    Stopped(Stop),
}

const REVIEWS: [u64; 4] = [144, 168, 312, 432];

struct Update {
    progress: Progress,
    turn: Option<(usize, Turn)>,
    decision: Decision,
}

impl Update {
    fn change(&mut self, index: usize, turn: Turn) {
        self.turn = Some((index, turn));
        self.decision = Decision::Turn(turn.outcome);
    }
}

struct State {
    progress: Progress,
    turns: [Turn; ASSIGNMENTS],
}

impl State {
    fn new(plan: Plan) -> Self {
        Self {
            progress: Progress {
                height: 0,
                tip: plan.genesis,
                last_reset: 0,
                last_time: plan.released,
                outage_since: None,
                stop: None,
                chain_halted: false,
                next_review: 0,
                comparisons: 0,
                comparisons_due: 0,
                pinned_positive: 0,
                pending: None,
                fees: 0,
                exposures: 0,
            },
            turns: [Turn::default(); ASSIGNMENTS],
        }
    }

    fn apply(&mut self, update: Update) -> Decision {
        self.progress = update.progress;
        if let Some((index, turn)) = update.turn {
            self.turns[index] = turn;
        }
        update.decision
    }

    fn observe(&self, calendar: &Calendar, now: u64, action: Action) -> Result<Update> {
        self.plan(calendar, now, action).or_else(|error| {
            // Persist clock and outage interruptions even if the
            // accompanying observation is invalid.
            let tick = self.plan(calendar, now, Action::Tick)?;
            if tick.progress.stop != self.progress.stop {
                Ok(tick)
            } else {
                Err(error)
            }
        })
    }

    fn sample_time(&self, calendar: &Calendar, now: u64) -> Progress {
        let mut progress = self.progress;
        if now < progress.last_time {
            progress.interrupt(Stop::ClockReversal);
        }
        progress.last_time = progress.last_time.max(now);
        if progress.last_time - calendar.plan.released >= ELAPSED_CAP {
            progress.interrupt(Stop::Elapsed);
        }
        if progress
            .outage_since
            .is_some_and(|start| progress.last_time - start > DATA_GRACE)
        {
            progress.interrupt(Stop::DataUnavailable);
        }
        progress
    }

    fn plan(&self, calendar: &Calendar, now: u64, action: Action) -> Result<Update> {
        let progress = self.sample_time(calendar, now);
        let mut update = Update {
            progress,
            turn: None,
            decision: Decision::Recorded,
        };
        match action {
            Action::Tick => {}
            Action::CheckedBlock { height, tip, reset } => {
                self.advance(calendar, &mut update, height, tip, reset)?;
            }
            Action::Enroll {
                index,
                prepared_anchor,
                funded,
                fee,
                deadline,
            } => {
                if Self::blocked(&mut update) {
                    return Ok(update.finish(self.progress));
                }
                let index = usize::from(index);
                let mut turn = self.turn(index)?;
                let trial = calendar.assignment(index, turn.last_reset)?.trial;
                if !trial.registers(progress.height) || turn.outcome != Outcome::Scheduled {
                    return Err(Error::Invalid("scheduled registration window"));
                }
                turn.outcome = if prepared_anchor != turn.anchor {
                    Outcome::ChangedAnchor
                } else if !work_only(trial) && !funded {
                    Outcome::Unfunded
                } else {
                    if (fee == 0) != work_only(trial) {
                        return Err(Error::Invalid("registration fee class"));
                    }
                    if deadline <= now
                        || deadline - now > calendar.plan.process_seconds
                        || deadline - calendar.plan.released > ELAPSED_CAP
                    {
                        update.progress.interrupt(Stop::ProcessDeadline);
                        return Ok(update.finish(self.progress));
                    }
                    if fee > calendar.plan.meter.fees {
                        update.progress.interrupt(Stop::Meter);
                        return Ok(update.finish(self.progress));
                    }
                    turn.usage.fees = fee;
                    turn.deadline = deadline;
                    update.progress.fees =
                        progress.fees.checked_add(fee).ok_or(Error::Limit("fees"))?;
                    update.progress.pending = Some(index);
                    Outcome::Enrolled
                };
                update.change(index, turn);
            }
            Action::Use { index, demand } => {
                if Self::blocked(&mut update) {
                    return Ok(update.finish(self.progress));
                }
                let index = usize::from(index);
                let mut turn = self.turn(index)?;
                let assignment = calendar.assignment(index, turn.last_reset)?;
                if turn.outcome != Outcome::Enrolled || demand.fees != 0 {
                    return Err(Error::Invalid("metered attempt"));
                }
                if now >= turn.deadline {
                    update.progress.interrupt(Stop::ProcessDeadline);
                } else if let Some(total) = turn.usage.add(demand).filter(|total| {
                    total.fits(calendar.plan.meter)
                        && (!matches!(assignment.role, Role::Script(_)) || !total.provider_used())
                }) {
                    turn.usage = total;
                    update.change(index, turn);
                } else {
                    update.progress.interrupt(Stop::Meter);
                }
            }
            Action::CheckedDraw { index, draw } | Action::Exposure { index, draw } => {
                let index = usize::from(index);
                let mut turn = self.turn(index)?;
                let trial = calendar.assignment(index, turn.last_reset)?.trial;
                if turn.outcome != Outcome::Enrolled
                    || !(trial.f - 1..trial.b).contains(&progress.height)
                    || draw == ZERO
                {
                    return Err(Error::Invalid("checked draw window"));
                }
                match action {
                    Action::CheckedDraw { .. } if turn.draw.is_none() => {
                        if progress.last_time - turn.draw_input_at
                            > calendar.plan.pace.draw_seconds()
                        {
                            return Err(Error::Invalid("draw deadline"));
                        }
                        turn.draw = Some(draw);
                    }
                    Action::Exposure { .. } if turn.draw == Some(draw) && !turn.exposed => {
                        turn.exposed = true;
                        update.progress.exposures += 1;
                    }
                    _ => return Err(Error::Invalid("draw or exposure already recorded")),
                }
                update.change(index, turn);
            }
            Action::Compared(index) | Action::PinnedPositive(index) => {
                let index = usize::from(index);
                let mut turn = self.turn(index)?;
                let trial = calendar.assignment(index, turn.last_reset)?.trial;
                match action {
                    Action::Compared(_)
                        if turn.exposed
                            && turn.comparison.is_none()
                            && progress.height >= trial.b - 1 =>
                    {
                        turn.comparison = Some(progress.height);
                        turn.prepared = progress.height == trial.b - 1
                            && progress.last_time - turn.parent_at
                                <= calendar.plan.pace.preparation_seconds();
                        update.progress.comparisons += 1;
                        if trial.b <= EARLY_DUE && progress.height <= EARLY_DUE {
                            update.progress.comparisons_due += 1;
                        }
                    }
                    Action::PinnedPositive(_)
                        if turn.outcome == Outcome::Compared
                            && !turn.positive
                            && progress.height >= trial.b + FINALITY =>
                    {
                        turn.positive = true;
                        update.progress.pinned_positive += 1;
                    }
                    _ => return Err(Error::Invalid("comparison or pin evidence")),
                }
                update.change(index, turn);
            }
            Action::Review(reconciliation) => Self::review(&mut update, reconciliation)?,
            Action::Unavailable(missing) => {
                if missing {
                    update
                        .progress
                        .outage_since
                        .get_or_insert(progress.last_time);
                } else {
                    update.progress.outage_since = None;
                }
            }
            Action::Alarm(reason) => match reason {
                Stop::ProductAlarm
                | Stop::UnknownLineage
                | Stop::AccessViolation
                | Stop::MissingTelemetry
                | Stop::SuspectedDisagreement
                | Stop::ReversibleMismatch
                | Stop::PinnedConflict
                | Stop::LostInput
                | Stop::LostCustody => update.progress.interrupt(reason),
                _ => return Err(Error::Invalid("external alarm")),
            },
        }
        Ok(update.finish(self.progress))
    }

    fn turn(&self, index: usize) -> Result<Turn> {
        self.turns
            .get(index)
            .copied()
            .ok_or(Error::Invalid("assignment index"))
    }

    fn blocked(update: &mut Update) -> bool {
        let progress = &update.progress;
        if progress.stop.is_some()
            || REVIEWS
                .get(progress.next_review)
                .is_some_and(|review| *review <= progress.height)
        {
            update.decision = Decision::Blocked;
            return true;
        }
        false
    }

    fn advance(
        &self,
        calendar: &Calendar,
        update: &mut Update,
        height: u64,
        tip: Hash,
        reset: bool,
    ) -> Result<()> {
        let progress = &mut update.progress;
        if progress.chain_halted {
            update.decision = Decision::Blocked;
            return Ok(());
        }
        if progress.height.checked_add(1) != Some(height) || tip == ZERO {
            return Err(Error::Invalid("next checked height"));
        }
        if REVIEWS
            .get(progress.next_review)
            .is_some_and(|review| *review < height)
        {
            progress.interrupt(Stop::MissedReview);
        }
        progress.height = height;
        progress.tip = tip;
        if reset {
            progress.last_reset = height;
        }
        if height > FINAL_LANDING {
            return Ok(());
        }

        // These updates fall on distinct heights of each 24-height slot.
        let index = ((height - 1) / SPACING) as usize;
        let mut turn = self.turn(index)?;
        let trial = calendar.assignment(index, turn.last_reset)?.trial;
        match height {
            h if h == trial.a - 1 => {
                turn.anchor = tip;
                turn.last_reset = progress.last_reset;
            }
            h if h == trial.c + 1 && turn.outcome == Outcome::Scheduled => {
                turn.outcome = Outcome::Missed;
            }
            h if h == trial.s && turn.outcome == Outcome::Enrolled => {
                turn.draw_input_at = progress.last_time;
            }
            h if h == trial.b - 1 && turn.outcome == Outcome::Enrolled => {
                turn.parent_at = progress.last_time;
            }
            h if h == trial.b && turn.outcome == Outcome::Enrolled => {
                turn.outcome = match (turn.draw, turn.exposed, turn.prepared) {
                    (None, _, _) => Outcome::DelayBackup,
                    (_, false, _) => Outcome::WithheldBackup,
                    (_, true, false) => Outcome::PreparationBackup,
                    (_, true, true) => Outcome::Compared,
                };
                progress.pending = None;
            }
            _ => return Ok(()),
        }
        update.change(index, turn);
        Ok(())
    }

    fn review(update: &mut Update, reconciliation: Option<Reconciliation>) -> Result<()> {
        let progress = &mut update.progress;
        let at = progress.height;
        if REVIEWS.get(progress.next_review) != Some(&at) {
            return Err(Error::Invalid("review height"));
        }
        match (at, reconciliation) {
            (144, None) if progress.comparisons < 4 => {
                progress.interrupt(Stop::InsufficientExecution)
            }
            (432, None) if progress.comparisons_due < 12 => {
                progress.interrupt(Stop::InsufficientExecution)
            }
            (432, None) if progress.pinned_positive == 0 => progress.interrupt(Stop::NoGain),
            (144 | 432, None) => {}
            (168 | 312, Some(check)) => {
                if !check.complete || check.producer == ZERO || check.producer != check.follower {
                    progress.interrupt(Stop::Reconciliation);
                }
            }
            _ => return Err(Error::Invalid("review evidence")),
        }
        progress.next_review += 1;
        update.decision = Decision::Reviewed(at);
        Ok(())
    }
}

impl Update {
    fn finish(mut self, previous: Progress) -> Self {
        if previous.stop != self.progress.stop {
            self.decision = Decision::Stopped(self.progress.stop.expect("new stop"));
        }
        self
    }
}

#[derive(Clone, Copy)]
enum Entry {
    Plan { plan: Plan, parameters: Hash },
    Observed { now: u64, action: Action },
}
impl_nbe_enum!(Entry {
    0 => Plan { plan: Plan, parameters: Hash },
    1 => Observed { now: u64, action: Action },
});

// The versioned frame has a previous-record digest, an NBE entry with zero
// padding, and a digest published only after the body has been synced.
const BODY: usize = ZERO.len() + 1 + Plan::MIN_ENCODED_LEN + ZERO.len();
pub(crate) const RECORD_BYTES: u64 = (BODY + ZERO.len()) as u64;
pub(crate) const MEMORY_BYTES: u64 = size_of::<State>() as u64 + RECORD_BYTES;

#[derive(Clone, Copy)]
pub(crate) struct Limits {
    pub(crate) bytes: u64,
    pub(crate) records: u64,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Meter {
    pub(crate) read: u64,
    pub(crate) write: u64,
    pub(crate) visits: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Boundary {
    BeforeBody,
    BodyWritten,
    BodySynced,
    MarkerWritten,
    MarkerSynced,
}

fn charge(available: &mut u64, demand: u64, resource: &'static str) -> Result<()> {
    *available = available
        .checked_sub(demand)
        .ok_or(Error::Limit(resource))?;
    Ok(())
}

pub(crate) fn journal_end(records: u64, limits: Limits) -> Result<u64> {
    if records > limits.records {
        return Err(Error::Limit("journal records"));
    }
    records
        .checked_mul(RECORD_BYTES)
        .filter(|bytes| *bytes <= limits.bytes)
        .ok_or(Error::Limit("journal bytes"))
}

fn digest(body: &[u8]) -> Hash {
    let mut hasher = blake3::Hasher::new_derive_key("nacre calendar record v1");
    hasher.update(body);
    *hasher.finalize().as_bytes()
}

pub(crate) struct Journal {
    file: File,
    calendar: Calendar,
    state: State,
    limits: Limits,
    records: u64,
    tail: Hash,
    last_observation: Option<(Action, Decision)>,
    incomplete: u64,
    usable: bool,
    buffer: Vec<u8>,
    _capacity: Reservation,
}

impl Journal {
    /// The caller retains responsibility for the file's private namespace.
    /// Use a read/write handle without append mode and with no other users of
    /// its cursor. Hold the OS lock through replay, appends and recovery.
    pub(crate) fn open(
        file: File,
        calendar: Calendar,
        limits: Limits,
        meter: &mut Meter,
        host: &Budget,
    ) -> Result<Self> {
        match file.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => return Err(Error::Busy),
            Err(TryLockError::Error(error)) => return Err(error.into()),
        }
        let metadata = file.metadata()?;
        if !metadata.is_file() {
            return Err(Error::Invalid("journal file"));
        }
        let bytes = metadata.len();
        if bytes > limits.bytes {
            return Err(Error::Limit("journal bytes"));
        }
        let records = bytes / RECORD_BYTES;
        journal_end(records, limits)?;
        let capacity = host
            .try_reserve_with_status(&Request {
                fixed_bytes: MEMORY_BYTES,
                setup_bytes: 0,
                workers: NonZeroUsize::MIN,
                max_buffers: 0,
                bytes_per_buffer: 0,
            })?
            .map_err(|status| match status {
                io::ErrorKind::ResourceBusy => Error::Limit("process workers"),
                io::ErrorKind::OutOfMemory => Error::Limit("resident bytes"),
                kind => Error::Io(kind.into()),
            })?;
        let mut buffer = Vec::new();
        buffer
            .try_reserve_exact(RECORD_BYTES as usize)
            .map_err(|_| Error::Limit("record allocation"))?;
        let mut journal = Self {
            file,
            state: State::new(calendar.plan),
            calendar,
            limits,
            records: 0,
            tail: ZERO,
            last_observation: None,
            incomplete: bytes % RECORD_BYTES,
            usable: true,
            buffer,
            _capacity: capacity,
        };
        journal.file.seek(SeekFrom::Start(0))?;
        for _ in 0..records {
            journal.replay(meter)?;
        }
        if bytes == 0 {
            journal.initialize(meter)?;
        } else {
            // Complete entries visible after ending a process before its final
            // sync become durable before the recovered state is accessible.
            journal.file.sync_all()?;
        }
        Ok(journal)
    }

    pub(crate) fn progress(&self) -> Progress {
        self.state.progress
    }

    pub(crate) fn turn(&self, index: usize) -> Result<Turn> {
        self.state.turn(index)
    }

    pub(crate) fn incomplete_tail(&self) -> u64 {
        self.incomplete
    }

    pub(crate) fn next_position(&self) -> Result<u64> {
        self.records
            .checked_add(1)
            .ok_or(Error::Limit("journal records"))
    }

    pub(crate) fn discard_incomplete(&mut self, meter: &mut Meter) -> Result<u64> {
        if !self.usable {
            return Err(Error::Incomplete);
        }
        let discarded = self.incomplete;
        if discarded != 0 {
            charge(&mut meter.visits, 1, "record visits")?;
            if self.records == 0 {
                self.write_end(meter)?;
            }
            self.usable = false;
            self.file.set_len(journal_end(self.records, self.limits)?)?;
            self.file.sync_all()?;
            if self.records == 0 {
                self.initialize(meter)?;
            }
            self.incomplete = 0;
            self.usable = true;
        }
        Ok(discarded)
    }

    pub(crate) fn record(
        &mut self,
        clock: impl FnOnce() -> u64,
        action: Action,
        meter: &mut Meter,
    ) -> Result<Decision> {
        self.record_at(self.next_position()?, clock, action, meter)
    }

    /// Retry the last acknowledged observation by position and identical
    /// action. This spends no meter and leaves the original timestamp intact.
    pub(crate) fn record_at(
        &mut self,
        position: u64,
        clock: impl FnOnce() -> u64,
        action: Action,
        meter: &mut Meter,
    ) -> Result<Decision> {
        self.record_at_boundary(position, clock, action, meter, |_| {})
    }

    pub(crate) fn record_at_boundary(
        &mut self,
        position: u64,
        clock: impl FnOnce() -> u64,
        action: Action,
        meter: &mut Meter,
        boundary: impl FnMut(Boundary),
    ) -> Result<Decision> {
        if !self.usable || self.incomplete != 0 {
            return Err(Error::Incomplete);
        }
        if position == self.records
            && let Some((last, decision)) = self.last_observation
            && last == action
        {
            return Ok(decision);
        }
        if position != self.next_position()? {
            return Err(Error::Invalid("journal position"));
        }
        charge(&mut meter.visits, 1, "record visits")?;
        self.write_end(meter)?;
        let now = clock();
        let update = self.state.observe(&self.calendar, now, action)?;
        self.publish(Entry::Observed { now, action }, meter, boundary)?;
        let decision = self.state.apply(update);
        self.last_observation = Some((action, decision));
        Ok(decision)
    }

    fn initialize(&mut self, meter: &mut Meter) -> Result<()> {
        self.publish(
            Entry::Plan {
                plan: self.calendar.plan,
                parameters: self.calendar.parameters.hash(),
            },
            meter,
            |_| {},
        )
    }

    fn replay(&mut self, meter: &mut Meter) -> Result<()> {
        charge(&mut meter.visits, 1, "record visits")?;
        if meter.read < RECORD_BYTES {
            return Err(Error::Limit("read"));
        }
        self.buffer.resize(RECORD_BYTES as usize, 0);
        let mut left = self.buffer.as_mut_slice();
        while !left.is_empty() {
            let count = self.file.read(left)?;
            if count == 0 {
                return Err(Error::Corrupt);
            }
            meter.read -= count as u64;
            left = &mut left[count..];
        }
        let (body, marker) = self.buffer.split_at(BODY);
        let tail = digest(body);
        if marker != tail {
            return Err(Error::Corrupt);
        }
        let mut reader = nacre_codec::Reader::new(body);
        if Hash::decode(&mut reader).map_err(|_| Error::Corrupt)? != self.tail {
            return Err(Error::Corrupt);
        }
        let entry = Entry::decode(&mut reader).map_err(|_| Error::Corrupt)?;
        if body[BODY - reader.remaining()..]
            .iter()
            .any(|byte| *byte != 0)
        {
            return Err(Error::Corrupt);
        }
        match entry {
            Entry::Plan { plan, parameters }
                if self.records == 0
                    && plan == self.calendar.plan
                    && parameters == self.calendar.parameters.hash() => {}
            Entry::Observed { now, action } if self.records != 0 => {
                let update = self
                    .state
                    .observe(&self.calendar, now, action)
                    .map_err(|_| Error::Corrupt)?;
                self.last_observation = Some((action, self.state.apply(update)));
            }
            _ => return Err(Error::Corrupt),
        }
        self.tail = tail;
        self.records += 1;
        Ok(())
    }

    fn write_end(&self, meter: &Meter) -> Result<u64> {
        let next = self.next_position()?;
        let end = journal_end(next, self.limits)?;
        if meter.write < RECORD_BYTES {
            return Err(Error::Limit("write"));
        }
        Ok(end)
    }

    fn publish(
        &mut self,
        entry: Entry,
        meter: &mut Meter,
        mut boundary: impl FnMut(Boundary),
    ) -> Result<()> {
        let end = self.write_end(meter)?;
        self.buffer.clear();
        self.tail.encode(&mut self.buffer);
        entry.encode(&mut self.buffer);
        assert!(self.buffer.len() <= BODY, "calendar frame layout");
        self.buffer.resize(BODY, 0);
        let tail = digest(&self.buffer);

        self.usable = false;
        self.file.seek(SeekFrom::Start(end - RECORD_BYTES))?;
        boundary(Boundary::BeforeBody);
        write_metered(&mut self.file, &self.buffer, meter)?;
        boundary(Boundary::BodyWritten);
        self.file.sync_all()?;
        boundary(Boundary::BodySynced);
        write_metered(&mut self.file, &tail, meter)?;
        boundary(Boundary::MarkerWritten);
        self.file.sync_all()?;
        boundary(Boundary::MarkerSynced);
        self.tail = tail;
        self.records += 1;
        self.usable = true;
        Ok(())
    }
}

pub(crate) fn write_metered(
    mut file: impl Write,
    mut bytes: &[u8],
    meter: &mut Meter,
) -> Result<()> {
    if bytes.len() as u64 > meter.write {
        return Err(Error::Limit("write"));
    }
    while !bytes.is_empty() {
        let written = file.write(bytes)?;
        if written == 0 {
            return Err(io::Error::from(io::ErrorKind::WriteZero).into());
        }
        meter.write -= written as u64;
        bytes = &bytes[written..];
    }
    Ok(())
}
