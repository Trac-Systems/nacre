//! Restart recovery of edit and exam obligations, and the stop guard.
//!
//! Each start reloads every local signed commitment from the durable
//! enrollment journal and every opening decision from the decision journal, and
//! reconciles them against the checked branch. Only a checked terminal
//! outcome at a finalized height settles a duty. A timeout, a missing
//! inclusion, a cancellation or a reorganization never does. Recorded
//! disclosures stay visible across reorganizations and restarts. Recovery
//! never grants, signs, sends or publishes. A retry returns a permit only
//! after approval, branch, enrollment, draw, authority, window and
//! remaining allowance were all checked again.

use std::sync::Mutex;

use nacre_codec::Hash;
use nacre_order::Trial;
use serde::Deserialize;

use super::{Allowance, enroll, reveal};

#[derive(Debug)]
pub(crate) enum Error {
    /// A durable record or the exam obligation source could not be read.
    /// Safe shutdown cannot be claimed.
    Unavailable,
    Enrollment(enroll::Error),
    Reveal(reveal::Error),
    NotFound,
    Settled,
    /// The commitment is not enrolled on the current checked branch.
    NotEnrolled,
    /// The trial on the current checked branch no longer matches the terms.
    Branch,
    /// Outside the opening interval for publication.
    Window,
    /// The reserved opening allowance expired (exclusive end).
    Expired,
    /// A decision for this draw is already durable. It cannot be recalled
    /// and another send on the same draw is refused.
    Disclosed,
    Approval,
    Authority,
    Allowance(super::Error),
    Busy,
}

impl From<enroll::Error> for Error {
    fn from(error: enroll::Error) -> Self {
        Self::Enrollment(error)
    }
}

impl From<reveal::Error> for Error {
    fn from(error: reveal::Error) -> Self {
        match error {
            reveal::Error::Storage => Self::Unavailable,
            error => Self::Reveal(error),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Kind {
    Edit,
    Exam,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum State {
    /// The attempt is journaled and no byte escaped (crash before the send).
    Unsent,
    /// A send may have escaped without an acknowledgment, or timed out.
    Uncertain,
    /// The relay acknowledged. No checked inclusion yet.
    Relayed,
    /// Registered on this branch. The opening is still owed.
    Enrolled,
    /// The trial was cancelled after registration. Still occupied until a
    /// finalized outcome.
    Cancelled,
    /// At least one opening decision is durable. No checked landing yet.
    Disclosed,
    /// The opening landed on this branch above the finalized height.
    Landed,
    /// A checked terminal outcome at or below the finalized height.
    Settled,
}

/// The public trial terms recovered from the enrollment journal's `Terms`. The
/// journal persists them with serde, and only this projection is read.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize)]
pub(crate) struct Window {
    pub id: Hash,
    pub fee: u128,
    pub start: u64,
    pub close: u64,
    pub landing: u64,
}

impl Window {
    fn of(terms: enroll::Terms) -> Result<Self, Error> {
        // Bytes rather than a JSON Value keep the full u128 fee range.
        serde_json::to_vec(&terms)
            .and_then(|bytes| serde_json::from_slice(&bytes))
            .map_err(|_| Error::Unavailable)
    }
}

/// One recovered obligation. `disclosures` keeps every durable decision,
/// including those on an abandoned branch.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Duty {
    pub id: Hash,
    pub kind: Kind,
    pub trial: Option<Trial>,
    pub state: State,
    pub exposed: bool,
    pub ever_included: bool,
    pub disclosures: Vec<reveal::Decision>,
    pub reserved: Allowance,
    pub expiry: Option<u64>,
}

impl Duty {
    pub(crate) fn pending(&self) -> bool {
        self.state != State::Settled
    }

    /// Edit openings are due by the landing b. Exam openings are due before
    /// the draw s, matching the obligations store's Deadline rule.
    fn due(&self) -> Option<(u64, u64)> {
        let trial = self.trial?;
        let due = match self.kind {
            Kind::Edit => trial.heights.b,
            Kind::Exam => trial.heights.s.saturating_sub(1),
        };
        Some((due, trial.heights.a))
    }

    /// A disclosure warning stays on the duty for its whole history.
    pub(crate) fn warning(&self) -> bool {
        self.exposed || !self.disclosures.is_empty()
    }
}

/// An exam opening owed by this node, from the exam obligation owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Exam {
    pub id: Hash,
    pub trial: Option<Trial>,
    /// The checked height at which the opening landed on this branch.
    pub opened: Option<u64>,
}

/// The exam obligation source. Unavailability refuses a safe shutdown.
pub(crate) trait Exams {
    fn duties(&self) -> Result<Vec<Exam>, Error>;
}

/// The checked branch the node reads at one pinned head.
pub(crate) trait Branch {
    fn head(&self) -> (u64, Hash);
    fn finalized(&self) -> u64;
    fn trial(&self, start: u64) -> Option<Trial>;
    /// The enrollment journal's positive-index observation for this signed ID.
    fn enrollment(
        &self,
        terms: enroll::Terms,
        prior: enroll::Inclusion,
    ) -> Result<enroll::Checked, enroll::Error>;
    /// The checked landing height of a reveal by its opening ID
    /// (`review.opening`), bound to the decision's commitment and landing.
    /// An error leaves the duty unsettled. Absence alone never settles it.
    fn landed(&self, review: &reveal::Review) -> Result<Option<u64>, Error>;
}

/// The durable local records: enrollment journals and opening decisions.
pub(crate) trait Records {
    /// Every local signed commitment with its reserved opening allowance and
    /// exclusive expiry. Settled ones stay listed so history retains all.
    fn commitments(&self) -> Result<Vec<(Hash, Allowance, u64)>, Error>;
    fn enrollments(&mut self, id: Hash) -> Result<&mut dyn enroll::Journal, Error>;
    fn disclosures(&self) -> &dyn reveal::Journal;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Guard {
    Clear,
    /// The nearest pending Deadline, or None before any assignment.
    Busy(Option<Trial>),
}

/// Recover every duty from durable records and the checked branch.
pub(crate) fn recover(
    records: &mut dyn Records,
    exams: &dyn Exams,
    branch: &dyn Branch,
) -> Result<Vec<Duty>, Error> {
    let (height, _) = branch.head();
    let finalized = branch.finalized().min(height);
    let mut duties = Vec::new();
    for (id, reserved, expiry) in records.commitments()? {
        let disclosures = records.disclosures().decisions(id)?;
        let journal = records.enrollments(id)?;
        let (terms, prior) = journal.state(id)?.ok_or(Error::Unavailable)?;
        let window = Window::of(terms)?;
        if window.id != id {
            return Err(Error::Unavailable);
        }
        let checked = branch.enrollment(terms, prior.inclusion)?;
        let progress = enroll::reconcile(journal, terms, checked)?.ok_or(Error::Unavailable)?;
        let trial = branch.trial(window.start).filter(|trial| {
            let t = trial.heights;
            (t.a, t.c, t.b) == (window.start, window.close, window.landing)
        });
        let mut landed = None;
        let mut known = true;
        for decision in &disclosures {
            match branch.landed(&decision.review) {
                Ok(Some(at)) => landed = Some(landed.map_or(at, |old: u64| old.min(at))),
                Ok(None) => {}
                Err(_) => known = false,
            }
        }
        let state = match (progress.inclusion, landed) {
            (enroll::Inclusion::Registered { .. }, Some(at)) if at <= finalized => State::Settled,
            (enroll::Inclusion::Registered { .. }, Some(_)) => State::Landed,
            (enroll::Inclusion::Registered { occupied, .. }, None) => {
                // A cancelled trial keeps its author occupied through b. A
                // forfeited opening ends only once b is finalized, and only
                // when the landing lookup could prove absence.
                if !occupied && checked.next <= window.landing {
                    State::Cancelled
                } else if known && window.landing <= finalized {
                    State::Settled
                } else if disclosures.is_empty() {
                    State::Enrolled
                } else {
                    State::Disclosed
                }
            }
            // A skip or a proven absence after the registration window
            // closed is terminal once finalized.
            (enroll::Inclusion::Skipped { height, .. }, _) if height <= finalized => State::Settled,
            (enroll::Inclusion::Absent, _)
                if checked.next > window.close && window.close <= finalized =>
            {
                State::Settled
            }
            _ => match progress.delivery {
                enroll::Delivery::Intent if !progress.exposed => State::Unsent,
                enroll::Delivery::Acknowledged => State::Relayed,
                _ => State::Uncertain,
            },
        };
        duties.push(Duty {
            id,
            kind: Kind::Edit,
            trial,
            state,
            exposed: progress.exposed,
            ever_included: progress.ever_included,
            disclosures,
            reserved,
            expiry: Some(expiry),
        });
    }
    for exam in exams.duties()? {
        duties.push(exam_duty(exam, Some(finalized)));
    }
    duties.sort_by_key(|duty| (duty.kind == Kind::Exam, duty.id));
    Ok(duties)
}

/// Join duties another durable owner already projected (the daemon's
/// obligation records) with the exam obligation source on the same checked
/// branch.
/// The same finality rule settles each exam as in `recover`.
pub(crate) fn join(
    mut duties: Vec<Duty>,
    exams: &dyn Exams,
    branch: &dyn Branch,
) -> Result<Vec<Duty>, Error> {
    let (height, _) = branch.head();
    let finalized = branch.finalized().min(height);
    for exam in exams.duties()? {
        duties.push(exam_duty(exam, Some(finalized)));
    }
    duties.sort_by_key(|duty| (duty.kind == Kind::Exam, duty.id));
    Ok(duties)
}

fn exam_duty(exam: Exam, finalized: Option<u64>) -> Duty {
    let state = match (exam.opened, finalized) {
        (Some(at), Some(finalized)) if at <= finalized => State::Settled,
        (Some(_), _) => State::Landed,
        (None, _) => State::Enrolled,
    };
    Duty {
        id: exam.id,
        kind: Kind::Exam,
        trial: exam.trial,
        state,
        exposed: exam.opened.is_some(),
        ever_included: exam.opened.is_some(),
        disclosures: Vec::new(),
        reserved: Allowance {
            work: 0,
            scratch: 0,
        },
        expiry: None,
    }
}

/// Busy with the nearest assigned Deadline while any duty is unresolved.
/// Ties use the earlier trial start.
pub(crate) fn guard(duties: &[Duty]) -> Guard {
    if !duties.iter().any(Duty::pending) {
        return Guard::Clear;
    }
    Guard::Busy(
        duties
            .iter()
            .filter(|duty| duty.pending())
            .filter_map(|duty| Some((duty.due()?, duty.trial?)))
            .min_by_key(|(due, _)| *due)
            .map(|(_, trial)| trial),
    )
}

/// The live facts a retry must check again on the current checked branch.
pub(crate) struct Recheck {
    /// The review freshly prepared on the current branch, and its head.
    pub review: reveal::Review,
    pub prepared_at: (u64, Hash),
    /// The approval shown to the human for that review.
    pub approval: reveal::Approval,
    /// The live authority recheck under the ordinary owner.
    pub authority: bool,
    /// The caller's remaining training allowance.
    pub remaining: Allowance,
    /// The measured opening demand.
    pub demand: Allowance,
}

impl Recheck {
    pub(crate) fn prepared(
        prepared: &reveal::Prepared,
        approval: reveal::Approval,
        authority: bool,
        remaining: Allowance,
        demand: Allowance,
    ) -> Result<Self, Error> {
        prepared.check_approval(approval)?;
        let head = prepared.head();
        Ok(Self {
            review: prepared.review(),
            prepared_at: (head.height, head.block_id),
            approval,
            authority,
            remaining,
            demand,
        })
    }
}

/// Permission for exactly one owner-driven disclosure. It sends nothing.
#[derive(Debug, Eq, PartialEq)]
pub(crate) struct Permit {
    pub id: Hash,
    pub draw: Hash,
    pub fresh: bool,
}

pub(crate) fn retry(
    duties: &[Duty],
    id: Hash,
    branch: &dyn Branch,
    recheck: Recheck,
) -> Result<Permit, Error> {
    let duty = duties
        .iter()
        .find(|duty| duty.id == id && duty.kind == Kind::Edit)
        .ok_or(Error::NotFound)?;
    if !duty.pending() {
        return Err(Error::Settled);
    }
    let review = recheck.review;
    if !recheck.approval.covers(review) {
        return Err(Error::Approval);
    }
    let (height, head) = branch.head();
    if recheck.prepared_at != (height, head) {
        return Err(Error::Branch);
    }
    let trial = duty.trial.ok_or(Error::Branch)?;
    if !matches!(duty.state, State::Enrolled | State::Disclosed) || review.commit != id {
        return Err(Error::NotEnrolled);
    }
    if duty
        .disclosures
        .iter()
        .any(|decision| decision.review.draw == review.draw)
    {
        return Err(Error::Disclosed);
    }
    let next = height.checked_add(1).ok_or(Error::Window)?;
    if next < trial.heights.f || next > trial.heights.b || review.landing != trial.heights.b {
        return Err(Error::Window);
    }
    if duty.expiry.is_some_and(|expiry| next >= expiry) {
        return Err(Error::Expired);
    }
    if !recheck.authority {
        return Err(Error::Authority);
    }
    recheck
        .remaining
        .check(recheck.demand)
        .map_err(Error::Allowance)?;
    duty.reserved
        .check(recheck.demand)
        .map_err(Error::Allowance)?;
    Ok(Permit {
        id,
        draw: review.draw,
        fresh: !duty.disclosures.is_empty(),
    })
}

/// The stop owner: admission, cancellation and stop share one lock.
pub(crate) struct Owner {
    inner: Mutex<Inner>,
}

struct Inner {
    duties: Vec<Duty>,
    frozen: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Stop {
    Accepted,
    Busy(Option<Trial>),
}

impl Owner {
    pub(crate) fn new(duties: Vec<Duty>) -> Self {
        Self {
            inner: Mutex::new(Inner {
                duties,
                frozen: false,
            }),
        }
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Inner>, Error> {
        self.inner.lock().map_err(|_| Error::Unavailable)
    }

    /// Admit a new duty unless a stop already froze the owner.
    pub(crate) fn admit(&self, duty: Duty) -> Result<(), Error> {
        let mut inner = self.lock()?;
        if inner.frozen {
            return Err(Error::Busy);
        }
        inner.duties.push(duty);
        Ok(())
    }

    /// Record a cancellation. The duty stays pending until settled.
    pub(crate) fn cancel(&self, id: Hash) -> Result<(), Error> {
        let mut inner = self.lock()?;
        if inner.frozen {
            return Err(Error::Busy);
        }
        let duty = inner
            .duties
            .iter_mut()
            .find(|duty| duty.id == id)
            .ok_or(Error::NotFound)?;
        if duty.state == State::Settled {
            return Err(Error::Settled);
        }
        duty.state = State::Cancelled;
        Ok(())
    }

    /// Recheck under the admission lock. Freeze only when every duty is
    /// settled and the exam obligation source answered.
    pub(crate) fn stop(&self, exams: &dyn Exams) -> Result<Stop, Error> {
        let mut inner = self.lock()?;
        // An exam opening assigned since recovery joins under the lock.
        // Without a finalized height here a new exam counts as pending.
        for exam in exams.duties()? {
            if !inner.duties.iter().any(|duty| duty.id == exam.id) {
                inner.duties.push(exam_duty(exam, None));
            }
        }
        match guard(&inner.duties) {
            Guard::Busy(deadline) => Ok(Stop::Busy(deadline)),
            Guard::Clear => {
                inner.frozen = true;
                Ok(Stop::Accepted)
            }
        }
    }

    pub(crate) fn duties(&self) -> Result<Vec<Duty>, Error> {
        Ok(self.lock()?.duties.clone())
    }
}

#[cfg(all(test, unix))]
pub(crate) mod tests {
    use std::{
        collections::BTreeMap,
        os::unix::fs::PermissionsExt,
        path::PathBuf,
        sync::{Barrier, Mutex},
    };

    use nacre_order::TrialHeights as OrderHeights;
    use nacre_rules::trials::TrialParameters;

    use super::*;
    use crate::training::{
        enroll::{
            self, Acknowledgment, Inclusion,
            tests::{Disk as Delivery, Fixture, Scratch, intent, observation},
        },
        reveal::{
            self, Attempt, Decision, Journal as _, Review,
            tests::{Disk as Decisions, approved},
        },
    };

    /// The exam obligation owner's reply, or None while it is unavailable.
    pub(crate) struct Source(pub(crate) Mutex<Option<Vec<Exam>>>);

    impl Exams for Source {
        fn duties(&self) -> Result<Vec<Exam>, Error> {
            self.0.lock().unwrap().clone().ok_or(Error::Unavailable)
        }
    }

    impl Source {
        fn set(&self, exams: Option<Vec<Exam>>) {
            *self.0.lock().unwrap() = exams;
        }
    }

    /// The durable records: one intent journal per protected store, and the
    /// shared decision journal.
    struct Local {
        edits: Vec<(Hash, Delivery, Allowance, u64)>,
        decisions: Decisions,
    }

    impl Records for Local {
        fn commitments(&self) -> Result<Vec<(Hash, Allowance, u64)>, Error> {
            Ok(self
                .edits
                .iter()
                .map(|(id, _, reserved, expiry)| (*id, *reserved, *expiry))
                .collect())
        }

        fn enrollments(&mut self, id: Hash) -> Result<&mut dyn enroll::Journal, Error> {
            self.edits
                .iter_mut()
                .find(|edit| edit.0 == id)
                .map(|edit| &mut edit.1 as &mut dyn enroll::Journal)
                .ok_or(Error::Unavailable)
        }

        fn disclosures(&self) -> &dyn reveal::Journal {
            &self.decisions
        }
    }

    /// A checked branch: one fork label, a head height and a finalized
    /// height, with registrations and landed openings on that branch.
    #[derive(Clone)]
    struct Chain {
        fork: u8,
        height: u64,
        finalized: u64,
        registered: BTreeMap<Hash, (u64, bool)>,
        absent: bool,
        landed: BTreeMap<Hash, u64>,
        unknown: bool,
    }

    fn block(fork: u8, height: u64) -> Hash {
        let mut input = [0; 9];
        input[0] = fork;
        input[1..].copy_from_slice(&height.to_le_bytes());
        blake3::hash(&input).into()
    }

    pub(crate) fn trial(fork: u8, start: u64) -> Trial {
        let t = TrialParameters::default().opening(start).unwrap();
        Trial {
            heights: OrderHeights {
                r: 0,
                j: start - 1,
                a: t.start,
                c: t.close,
                s: t.draw_input,
                f: t.first_use,
                b: t.landing,
            },
            anchor: block(fork, start - 1),
        }
    }

    impl Chain {
        fn new(height: u64) -> Self {
            Self {
                fork: 0,
                height,
                finalized: 0,
                registered: BTreeMap::new(),
                absent: false,
                landed: BTreeMap::new(),
                unknown: false,
            }
        }

        fn at(&self, height: u64, finalized: u64) -> Self {
            Self {
                height,
                finalized,
                ..self.clone()
            }
        }
    }

    impl Branch for Chain {
        fn head(&self) -> (u64, Hash) {
            (self.height, block(self.fork, self.height))
        }

        fn finalized(&self) -> u64 {
            self.finalized
        }

        fn trial(&self, start: u64) -> Option<Trial> {
            (start > 0 && start <= self.height).then(|| trial(self.fork, start))
        }

        fn enrollment(
            &self,
            terms: enroll::Terms,
            _: Inclusion,
        ) -> Result<enroll::Checked, enroll::Error> {
            let window = Window::of(terms).unwrap();
            let next = self.height + 1;
            let inclusion = match self.registered.get(&window.id) {
                Some(&(height, cancelled)) if height < next => Inclusion::Registered {
                    block: block(self.fork, height),
                    height,
                    burn: window.fee,
                    occupied: next <= window.landing && !cancelled,
                },
                _ if self.absent && next > window.start => Inclusion::Absent,
                _ => Inclusion::Unindexed,
            };
            Ok(enroll::Checked {
                head: block(self.fork, self.height),
                signed_id: window.id,
                next,
                inclusion,
                // This test chain has no other turn for the author.
                author_occupied: false,
            })
        }

        fn landed(&self, review: &Review) -> Result<Option<u64>, Error> {
            if self.unknown {
                return Err(Error::Unavailable);
            }
            Ok(self
                .landed
                .get(&review.opening)
                .copied()
                .filter(|&height| height <= self.height))
        }
    }

    fn review(commit: Hash, draw: u8, landing: u64) -> Review {
        Review {
            commit,
            opening: [0xa0 ^ draw; 32],
            author: [1; 32],
            seed: [draw; 32],
            view: [2; 32],
            draw: [draw; 32],
            input: [3; 32],
            payload: [4; 32],
            length: 100,
            signed_length: 300,
            signals: 0,
            landing,
            expected: None,
            rebase: false,
        }
    }

    fn decide(decisions: &mut Decisions, review: Review, chain: &Chain) {
        decisions
            .record(Decision {
                review,
                attempt: Attempt {
                    id: [9; 32],
                    grant: [1; 32],
                    job: [2; 32],
                },
                head: chain.head().1,
                checked_through: chain.height,
            })
            .unwrap();
    }

    fn find(duties: &[Duty], id: Hash) -> &Duty {
        duties.iter().find(|duty| duty.id == id).unwrap()
    }

    fn recheck(review: Review, chain: &Chain, demand: Allowance) -> Recheck {
        Recheck {
            review,
            prepared_at: chain.head(),
            approval: approved(review),
            authority: true,
            remaining: demand,
            demand,
        }
    }

    fn opening_file(store: &Scratch, id: Hash) -> PathBuf {
        store.0.join(format!("{}.opening", blake3::Hash::from(id)))
    }

    fn exam(id: u8, trial: Option<Trial>, opened: Option<u64>) -> Exam {
        Exam {
            id: [id; 32],
            trial,
            opened,
        }
    }

    /// Recover and guard the durable intent and decision records on a modelled
    /// checked branch. Returns the pending and the later settled duties.
    pub(crate) fn durable_records() -> (Vec<Duty>, Vec<Duty>) {
        let (pending, settled, _) = durable_records_with_material();
        (pending, settled)
    }

    /// The bytes for each recovered edit duty, read from its protected
    /// store before it closes.
    pub(crate) type Material = BTreeMap<Hash, Vec<u8>>;

    /// `durable_records`, also returning each edit's protected opening
    /// file bytes so a served owner can adopt the exact material.
    pub(crate) fn durable_records_with_material() -> (Vec<Duty>, Vec<Duty>, Material) {
        let first = Fixture::new();
        let second = Fixture::new();
        let (s1, s2) = (&first.prepared, &second.prepared);
        let (id1, id2) = (s1.id(), s2.id());
        assert_ne!(id1, id2);
        let t10 = trial(0, 10);
        let t11 = trial(0, 11);
        assert_eq!(
            (
                t10.heights.a,
                t10.heights.c,
                t10.heights.s,
                t10.heights.f,
                t10.heights.b
            ),
            (10, 11, 14, 17, 27)
        );
        assert_eq!(s1.landing(), 27);
        // The two trials overlap: 11 opens before 10 lands.
        assert!(t11.heights.a <= t10.heights.b);
        let protected = [
            std::fs::read(opening_file(&first.store, id1)).unwrap(),
            std::fs::read(opening_file(&second.store, id2)).unwrap(),
        ];
        let decisions = Scratch::new();
        let mut local = Local {
            edits: Vec::new(),
            decisions: Decisions::new(&decisions.0),
        };
        let source = Source(Mutex::new(Some(Vec::new())));
        let mut chain = Chain::new(10);
        let demand = reveal::opening_demand(300, 400, 100).unwrap();
        // The opening plan expires exclusively one block after b.
        let expiry = s1.landing() + 1;

        // Zero obligations: clear, unless the exam source is unavailable.
        let none = recover(&mut local, &source, &chain).unwrap();
        assert!(none.is_empty());
        assert_eq!(guard(&none), Guard::Clear);
        let owner = Owner::new(none.clone());
        source.set(None);
        assert!(matches!(
            recover(&mut local, &source, &chain),
            Err(Error::Unavailable)
        ));
        assert!(matches!(owner.stop(&source), Err(Error::Unavailable)));
        source.set(Some(Vec::new()));
        assert_eq!(owner.stop(&source).unwrap(), Stop::Accepted);

        // Crash before the inert send: the intent is journaled and nothing
        // escaped. One obligation, with its known Deadline.
        let mut journal = Delivery::open(&first.store.0);
        enroll::begin(
            &mut journal,
            s1,
            intent(1),
            observation(s1, 10, Inclusion::Unindexed),
        )
        .unwrap();
        local.edits.push((id1, journal, demand, expiry));
        let one = recover(&mut local, &source, &chain).unwrap();
        assert_eq!(one.len(), 1);
        assert_eq!(one[0].state, State::Unsent);
        assert!(!one[0].exposed && !one[0].warning());
        assert_eq!(guard(&one), Guard::Busy(Some(t10)));

        // Crash after the inert send: the bytes may have escaped.
        let mut journal = Delivery::open(&second.store.0);
        enroll::begin(
            &mut journal,
            s2,
            intent(2),
            observation(s2, 10, Inclusion::Unindexed),
        )
        .unwrap();
        assert!(matches!(
            enroll::send(&mut journal, s2, intent(2), |_, _, _| Err(
                enroll::Error::Storage
            )),
            Err(enroll::Error::Storage)
        ));
        local.edits.push((id2, journal, demand, expiry));
        let two = recover(&mut local, &source, &chain).unwrap();
        assert_eq!(two.len(), 2);
        assert_eq!(find(&two, id1).state, State::Unsent);
        assert_eq!(find(&two, id2).state, State::Uncertain);
        assert!(find(&two, id2).exposed && find(&two, id2).warning());
        // Tied deadlines: both edits are due at b=27 on trial 10.
        assert_eq!(guard(&two), Guard::Busy(Some(t10)));

        // The checked author turn is the only one occupied here.
        let checked =
            |s: &enroll::Signed| enroll::tests::observation(s, 0, enroll::Inclusion::Absent);
        // A lost acknowledgment: the recovered intent is checked again
        // under the admission lock, then sent once with no reply.
        {
            let journal = local.enrollments(id1).unwrap();
            enroll::check_start(journal, s1.terms(), intent(1), checked(s1)).unwrap();
            enroll::send(journal, s1, intent(1), |_, _, _| {
                Ok(Acknowledgment::Unobserved)
            })
            .unwrap();
            // No blind resend of the same intent.
            assert!(matches!(
                enroll::check_start(journal, s1.terms(), intent(1), checked(s1)),
                Err(enroll::Error::Duplicate)
            ));
        }
        let lost = recover(&mut local, &source, &chain).unwrap();
        assert_eq!(find(&lost, id1).state, State::Uncertain);
        assert!(find(&lost, id1).exposed);

        // Exam openings. Unassigned alone: busy with a null Deadline.
        let empty = Scratch::new();
        let mut alone = Local {
            edits: Vec::new(),
            decisions: Decisions::new(&empty.0),
        };
        source.set(Some(vec![exam(0x51, None, None)]));
        let pending = recover(&mut alone, &source, &chain).unwrap();
        assert_eq!(guard(&pending), Guard::Busy(None));
        // Assigned to the overlapping trial 11: due before its draw at 15.
        source.set(Some(vec![exam(0x51, Some(t11), None)]));
        let assigned = recover(&mut alone, &source, &chain).unwrap();
        assert_eq!(guard(&assigned), Guard::Busy(Some(t11)));
        // With the edits on trial 10 (due 27) the exam on 11 (due 14) is nearer.
        // A tied exam on trial 11 keeps the same Deadline.
        source.set(Some(vec![
            exam(0x51, Some(t11), None),
            exam(0x52, Some(t11), None),
        ]));
        let tied = recover(&mut local, &source, &chain).unwrap();
        assert_eq!(tied.len(), 4);
        assert_eq!(guard(&tied), Guard::Busy(Some(t11)));
        // An exam on trial 10 is due at 13, before 14.
        source.set(Some(vec![
            exam(0x51, Some(t11), None),
            exam(0x52, Some(t11), None),
            exam(0x53, Some(t10), None),
        ]));
        let nearest = recover(&mut local, &source, &chain).unwrap();
        assert_eq!(guard(&nearest), Guard::Busy(Some(t10)));
        // Exam openings settle only once finalized: s−1 at 13 for trial 10.
        for (finalized, settled) in [(12, false), (13, true), (14, true)] {
            source.set(Some(vec![exam(0x53, Some(t10), Some(13))]));
            let at = chain.at(14, finalized);
            let exams = recover(&mut alone, &source, &at).unwrap();
            assert_eq!(exams[0].state == State::Settled, settled, "{finalized}");
            assert_eq!(guard(&exams) == Guard::Clear, settled);
        }
        source.set(Some(Vec::new()));

        // A proven absence through the last carrying block c=11 is terminal
        // only once c is final: c−1 / c / c+1. An earlier pin cannot prove it.
        chain.absent = true;
        for (finalized, settled) in [(10, false), (11, true), (12, true)] {
            let duties = recover(&mut local, &source, &chain.at(12, finalized)).unwrap();
            assert!(
                duties
                    .iter()
                    .all(|duty| (duty.state == State::Settled) == settled)
            );
        }
        let early = recover(&mut local, &source, &chain.at(10, 10)).unwrap();
        assert!(early.iter().all(Duty::pending));
        chain.absent = false;

        // Registrations land at 10 and 11. Both edits now owe an opening.
        chain.registered.insert(id1, (10, false));
        chain.registered.insert(id2, (11, false));
        chain.height = 12;
        let enrolled = recover(&mut local, &source, &chain).unwrap();
        for id in [id1, id2] {
            let duty = find(&enrolled, id);
            assert_eq!(duty.state, State::Enrolled);
            assert!(duty.ever_included);
            assert_eq!(duty.trial, Some(t10));
            assert_eq!(duty.disclosures.len(), 0);
        }

        // One durable disclosure for the first edit at the draw.
        chain.height = 17;
        let r1 = review(id1, 1, 27);
        decide(&mut local.decisions, r1, &chain);
        let disclosed = recover(&mut local, &source, &chain).unwrap();
        assert_eq!(find(&disclosed, id1).state, State::Disclosed);
        assert_eq!(find(&disclosed, id1).disclosures.len(), 1);
        assert!(find(&disclosed, id1).warning());
        assert_eq!(find(&disclosed, id2).disclosures.len(), 0);
        // A failed decision read is not "no disclosure".
        local.decisions.fail = true;
        assert!(matches!(
            recover(&mut local, &source, &chain),
            Err(Error::Unavailable)
        ));
        local.decisions.fail = false;
        // The same draw cannot be sent again. Rollback cannot recall it.
        assert!(matches!(
            retry(&disclosed, id1, &chain, recheck(r1, &chain, demand)),
            Err(Error::Disclosed)
        ));

        // Retry rechecks on the second edit: opening interval ends f and b.
        let r2 = review(id2, 2, 27);
        for (height, ok) in [
            (15, false),
            (16, true),
            (17, true),
            (25, true),
            (26, true),
            (27, false),
        ] {
            let at = chain.at(height, 0);
            let duties = recover(&mut local, &source, &at).unwrap();
            let result = retry(&duties, id2, &at, recheck(r2, &at, demand));
            assert_eq!(result.is_ok(), ok, "next {}: {result:?}", height + 1);
            if !ok {
                assert!(matches!(result, Err(Error::Window)), "{result:?}");
            }
        }
        let at = chain.at(20, 0);
        let duties = recover(&mut local, &source, &at).unwrap();
        // Exclusive expiry of the reserved allowance: live, expired, expired.
        for (expiry, ok) in [(22, true), (21, false), (20, false)] {
            let mut duties = duties.clone();
            duties
                .iter_mut()
                .for_each(|duty| duty.expiry = Some(expiry));
            let result = retry(&duties, id2, &at, recheck(r2, &at, demand));
            assert_eq!(result.is_ok(), ok, "expiry {expiry}: {result:?}");
            if !ok {
                assert!(matches!(result, Err(Error::Expired)));
            }
        }
        // Opening cost: C−1 / C / C+1 remaining.
        let permit = retry(&duties, id2, &at, recheck(r2, &at, demand)).unwrap();
        assert_eq!(
            permit,
            Permit {
                id: id2,
                draw: r2.draw,
                fresh: false
            }
        );
        for (work, ok) in [
            (demand.work - 1, false),
            (demand.work, true),
            (demand.work + 1, true),
        ] {
            let mut check = recheck(r2, &at, demand);
            check.remaining.work = work;
            let result = retry(&duties, id2, &at, check);
            match result {
                Ok(again) => {
                    assert!(ok);
                    assert_eq!(again, permit);
                }
                Err(Error::Allowance(super::super::Error::Capacity {
                    required,
                    available,
                    ..
                })) => {
                    assert!(!ok);
                    assert_eq!((required, available), (demand.work, work));
                }
                Err(error) => panic!("{error:?}"),
            }
        }
        // The reservation must also cover the demand.
        let mut short = duties.clone();
        short
            .iter_mut()
            .for_each(|duty| duty.reserved.work = demand.work - 1);
        assert!(matches!(
            retry(&short, id2, &at, recheck(r2, &at, demand)),
            Err(Error::Allowance(_))
        ));
        // Approval, branch and authority are each checked again.
        let mut check = recheck(r2, &at, demand);
        check.approval = approved(review(id2, 3, 27));
        assert!(matches!(
            retry(&duties, id2, &at, check),
            Err(Error::Approval)
        ));
        let mut check = recheck(r2, &at, demand);
        check.prepared_at = chain.at(19, 0).head();
        assert!(matches!(
            retry(&duties, id2, &at, check),
            Err(Error::Branch)
        ));
        let mut check = recheck(r2, &at, demand);
        check.authority = false;
        assert!(matches!(
            retry(&duties, id2, &at, check),
            Err(Error::Authority)
        ));
        // An unknown commitment cannot be retried.
        assert!(matches!(
            retry(&duties, [0xee; 32], &at, recheck(r2, &at, demand)),
            Err(Error::NotFound)
        ));

        // Repeated restart: the same history and conserved reservations.
        let before: Vec<_> = [id1, id2]
            .map(|id| {
                local
                    .edits
                    .iter()
                    .find(|e| e.0 == id)
                    .unwrap()
                    .1
                    .progress(id)
                    .unwrap()
            })
            .into();
        let restarted = || {
            let mut reopened = Local {
                edits: vec![
                    (id1, Delivery::open(&first.store.0), demand, expiry),
                    (id2, Delivery::open(&second.store.0), demand, expiry),
                ],
                decisions: Decisions::new(&decisions.0),
            };
            recover(&mut reopened, &source, &at).unwrap()
        };
        let once = restarted();
        let twice = restarted();
        assert_eq!(once, twice);
        assert_eq!(once, duties);
        let reserved =
            |duties: &[Duty]| -> u64 { duties.iter().map(|duty| duty.reserved.work).sum() };
        assert_eq!(reserved(&once), 2 * demand.work);
        let after: Vec<_> = [id1, id2]
            .map(|id| {
                Delivery::open(if id == id1 {
                    &first.store.0
                } else {
                    &second.store.0
                })
                .progress(id)
                .unwrap()
            })
            .into();
        assert_eq!(before, after);

        // A changed checked branch before restart: the first registration
        // is gone, the second is re-included. The disclosure stays.
        let mut fork = chain.at(18, 0);
        fork.fork = 1;
        fork.registered.remove(&id1);
        let reorganized = recover(&mut local, &source, &fork).unwrap();
        let restored = find(&reorganized, id1);
        assert_eq!(restored.state, State::Uncertain);
        assert!(restored.ever_included && restored.exposed);
        assert_eq!(restored.disclosures.len(), 1);
        assert_eq!(restored.disclosures[0].review, r1);
        assert_eq!(restored.trial, Some(trial(1, 10)));
        assert_eq!(find(&reorganized, id2).state, State::Enrolled);
        assert_eq!(guard(&reorganized), Guard::Busy(Some(trial(1, 10))));
        assert!(matches!(
            retry(
                &reorganized,
                id1,
                &fork,
                recheck(review(id1, 4, 27), &fork, demand)
            ),
            Err(Error::NotEnrolled)
        ));
        // Re-registered on the new branch with a different draw: the old
        // approval fails, and a fresh approval is required.
        fork.registered.insert(id1, (11, false));
        let r4 = review(id1, 4, 27);
        let back = recover(&mut local, &source, &fork).unwrap();
        assert_eq!(find(&back, id1).state, State::Disclosed);
        let mut stale = recheck(r4, &fork, demand);
        stale.approval = approved(r1);
        assert!(matches!(
            retry(&back, id1, &fork, stale),
            Err(Error::Approval)
        ));
        let fresh = retry(&back, id1, &fork, recheck(r4, &fork, demand)).unwrap();
        assert!(fresh.fresh);
        // The owner records the second decision. Two disclosures remain.
        decide(&mut local.decisions, r4, &fork);
        let both = recover(&mut local, &source, &fork).unwrap();
        assert_eq!(find(&both, id1).disclosures.len(), 2);

        // b and the forfeiture transition ±1: no timeout settles. Only a
        // finalized height at b with a provable absence of landing does.
        for height in [26, 27, 28] {
            let at = fork.at(height, 0);
            let duties = recover(&mut local, &source, &at).unwrap();
            assert_eq!(guard(&duties), Guard::Busy(Some(trial(1, 10))), "{height}");
        }
        for (finalized, settled) in [(26, false), (27, true), (28, true)] {
            let at = fork.at(30, finalized);
            let duties = recover(&mut local, &source, &at).unwrap();
            assert_eq!(
                find(&duties, id2).state == State::Settled,
                settled,
                "{finalized}"
            );
            let mut unknown = at.clone();
            unknown.unknown = true;
            // A disclosed opening whose landing cannot be read never
            // settles. The undisclosed opening needs no landing read because the
            // journal records every decision before its sink.
            let duties = recover(&mut local, &source, &unknown).unwrap();
            assert!(
                find(&duties, id1).pending(),
                "unknown landing at {finalized}"
            );
            assert_eq!(find(&duties, id2).state == State::Settled, settled);
        }
        // A landed opening settles once finalized.
        fork.landed.insert(r4.opening, 24);
        for (finalized, state) in [
            (23, State::Landed),
            (24, State::Settled),
            (25, State::Settled),
        ] {
            let at = fork.at(25, finalized);
            let duties = recover(&mut local, &source, &at).unwrap();
            assert_eq!(find(&duties, id1).state, state, "{finalized}");
        }
        // A checked cancellation of the second trial keeps it occupied
        // through b, even with a final registration. It ends only once b is
        // finalized: b−1 / b / b+1.
        fork.registered.insert(id2, (11, true));
        for height in [12, 25, 26] {
            let duties = recover(&mut local, &source, &fork.at(height, height)).unwrap();
            assert_eq!(find(&duties, id2).state, State::Cancelled, "{height}");
        }
        for (finalized, settled) in [(26, false), (27, true), (28, true)] {
            let duties = recover(&mut local, &source, &fork.at(30, finalized)).unwrap();
            assert_eq!(
                find(&duties, id2).state == State::Settled,
                settled,
                "{finalized}"
            );
        }
        fork.registered.insert(id2, (11, false));
        // The full u128 fee range survives the durable terms projection.
        let text = String::from_utf8(serde_json::to_vec(&s2.terms()).unwrap()).unwrap();
        let fee = format!("\"fee\":{}", s2.fee());
        assert_eq!(text.matches(&fee).count(), 1);
        let wide = text.replace(&fee, &format!("\"fee\":{}", u128::MAX));
        let wide: enroll::Terms = serde_json::from_str(&wide).unwrap();
        assert_eq!(Window::of(wide).unwrap().fee, u128::MAX);
        assert_eq!(Window::of(s2.terms()).unwrap().fee, s2.fee());

        // A cancellation racing stop under the same lock: the duty stays
        // pending, so stop reports the same Deadline in either order.
        let live = recover(&mut local, &source, &fork.at(20, 0)).unwrap();
        let deadline = guard(&live);
        for _ in 0..16 {
            let owner = Owner::new(live.clone());
            let gate = Barrier::new(2);
            let (cancelled, stopped) = std::thread::scope(|scope| {
                let cancel = scope.spawn(|| {
                    gate.wait();
                    owner.cancel(id2)
                });
                let stop = scope.spawn(|| {
                    gate.wait();
                    owner.stop(&source)
                });
                (cancel.join().unwrap(), stop.join().unwrap())
            });
            assert!(cancelled.is_ok());
            assert_eq!(
                stopped.unwrap(),
                Stop::Busy(match deadline {
                    Guard::Busy(deadline) => deadline,
                    Guard::Clear => panic!("pending duties"),
                })
            );
            let after = owner.duties().unwrap();
            assert_eq!(find(&after, id2).state, State::Cancelled);
            assert!(after.iter().all(Duty::pending));
            assert_eq!(owner.stop(&source).unwrap(), Stop::Busy(Some(trial(1, 10))));
        }

        // Concurrent admission and a clear stop: exactly one wins.
        let settled = recover(&mut local, &source, &fork.at(40, 40)).unwrap();
        assert!(settled.iter().all(|duty| !duty.pending()));
        assert_eq!(settled.len(), 2, "history retains all");
        let mut outcomes = [0; 2];
        for _ in 0..32 {
            let owner = Owner::new(settled.clone());
            let gate = Barrier::new(2);
            let late = Duty {
                state: State::Unsent,
                ..live[0].clone()
            };
            let (admitted, stopped) = std::thread::scope(|scope| {
                let admit = scope.spawn(|| {
                    gate.wait();
                    owner.admit(late)
                });
                let stop = scope.spawn(|| {
                    gate.wait();
                    owner.stop(&source)
                });
                (admit.join().unwrap(), stop.join().unwrap())
            });
            match (admitted, stopped.unwrap()) {
                (Err(Error::Busy), Stop::Accepted) => outcomes[0] += 1,
                (Ok(()), Stop::Busy(_)) => outcomes[1] += 1,
                (admitted, stopped) => panic!("{admitted:?} with {stopped:?}"),
            }
        }
        println!("admission/stop outcomes (stop first, admission first): {outcomes:?}");
        assert_eq!(outcomes[0] + outcomes[1], 32);
        // Both orders under the lock, independently of thread scheduling.
        let owner = Owner::new(settled.clone());
        assert_eq!(owner.stop(&source).unwrap(), Stop::Accepted);
        assert!(matches!(owner.admit(live[0].clone()), Err(Error::Busy)));
        assert!(matches!(owner.cancel(id2), Err(Error::Busy)));
        let owner = Owner::new(settled.clone());
        owner.admit(live[0].clone()).unwrap();
        assert_eq!(owner.stop(&source).unwrap(), Stop::Busy(Some(trial(1, 10))));
        // An exam assigned after recovery is rechecked under the stop lock.
        let owner = Owner::new(settled.clone());
        source.set(Some(vec![exam(0x54, Some(trial(1, 11)), None)]));
        assert_eq!(owner.stop(&source).unwrap(), Stop::Busy(Some(trial(1, 11))));
        source.set(Some(Vec::new()));

        // Missing durable records refuse to claim a safe shutdown.
        let missing = Scratch::new();
        let mut lost = Local {
            edits: vec![(id1, Delivery::open(&missing.0), demand, expiry)],
            decisions: Decisions::new(&decisions.0),
        };
        assert!(matches!(
            recover(&mut lost, &source, &fork),
            Err(Error::Unavailable)
        ));

        // Protected material: recovery never rewrote or read out an opening.
        for (store, id, bytes) in [
            (&first.store, id1, &protected[0]),
            (&second.store, id2, &protected[1]),
        ] {
            let path = opening_file(store, id);
            assert_eq!(&std::fs::read(&path).unwrap(), bytes);
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }

        // The duties handed to the served node: both edits and three exams,
        // one unassigned, on the two overlapping trials of the new branch.
        let (e10, e11) = (trial(1, 10), trial(1, 11));
        source.set(Some(vec![
            exam(0x51, None, None),
            exam(0x52, Some(e11), None),
            exam(0x53, Some(e10), None),
        ]));
        let pending = recover(&mut local, &source, &fork.at(20, 0)).unwrap();
        assert_eq!(pending.len(), 5);
        assert!(pending.iter().all(Duty::pending));
        assert_eq!(guard(&pending), Guard::Busy(Some(e10)));
        source.set(Some(vec![
            exam(0x51, Some(e11), Some(14)),
            exam(0x52, Some(e11), Some(14)),
            exam(0x53, Some(e10), Some(13)),
        ]));
        let settled = recover(&mut local, &source, &fork.at(40, 40)).unwrap();
        assert_eq!(settled.len(), 5, "history retains all");
        assert_eq!(guard(&settled), Guard::Clear);
        let material = [(id1, protected[0].clone()), (id2, protected[1].clone())]
            .into_iter()
            .collect();
        (pending, settled, material)
    }

    /// One protected record whose intent was journaled before its
    /// send, recovered from durable storage. The fixture keeps its
    /// protected store alive for the caller.
    pub(crate) fn recovered_edit() -> (Fixture, Duty) {
        let (fixture, duty, _) = recovered_edit_with_material();
        (fixture, duty)
    }

    /// `recovered_edit` with the exact protected opening file bytes.
    pub(crate) fn recovered_edit_with_material() -> (Fixture, Duty, Vec<u8>) {
        let fixture = Fixture::new();
        let signed = &fixture.prepared;
        let mut journal = Delivery::open(&fixture.store.0);
        enroll::begin(
            &mut journal,
            signed,
            intent(1),
            observation(signed, 10, Inclusion::Unindexed),
        )
        .unwrap();
        let decisions = Scratch::new();
        let demand = reveal::opening_demand(300, 400, 100).unwrap();
        let mut local = Local {
            edits: vec![(signed.id(), journal, demand, signed.landing() + 1)],
            decisions: Decisions::new(&decisions.0),
        };
        let source = Source(Mutex::new(Some(Vec::new())));
        let mut duties = recover(&mut local, &source, &Chain::new(10)).unwrap();
        assert_eq!(duties.len(), 1);
        let duty = duties.pop().unwrap();
        assert_eq!(
            (duty.id, duty.kind, duty.state),
            (signed.id(), Kind::Edit, State::Unsent)
        );
        let material = std::fs::read(opening_file(&fixture.store, duty.id)).unwrap();
        (fixture, duty, material)
    }

    /// The served-node join is owned by the binary's shutdown module.
    const SERVED: &str = "shutdown::tests::pilot_recovered_obligations_served_stop";

    #[test]
    fn pilot_obligation_guarded_reopen() {
        let (pending, settled) = durable_records();
        assert_eq!(
            pending.iter().map(|duty| duty.id).collect::<Vec<_>>(),
            settled.iter().map(|duty| duty.id).collect::<Vec<_>>()
        );
        // Integration targets include the pure training cases by path.
        // Only the executable owns the served node and its stop guard.
        if option_env!("CARGO_BIN_NAME") == Some("nacre") {
            served_stop();
        }
    }

    /// Require the binary to join the recovered duties to the served node.
    fn served_stop() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                SERVED,
                "--exact",
                "--ignored",
                "--test-threads=1",
                "--format=pretty",
                "--color=never",
            ])
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        println!("{stdout}");
        assert!(
            output.status.success()
                && stdout
                    .lines()
                    .any(|line| line == format!("test {SERVED} ... ok"))
                && stdout.contains("test result: ok. 1 passed; 0 failed; 0 ignored;"),
            "{stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
