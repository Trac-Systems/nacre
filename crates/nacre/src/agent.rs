//! Supervision of approved script profiles through a trusted host adapter.

use std::{
    io::Read,
    ops::Deref,
    sync::{Arc, Mutex, Weak},
    time::{Duration, Instant},
};

use nacre_codec::Hash;
use nacre_crypto::Net;
use nacre_order::node::{At, ReadPin};
use nacre_store::Release;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Resource {
    Processes,
    Cpus,
    Rss,
    Output,
    Scratch,
    Elapsed,
}

const RESOURCES: [Resource; 5] = [
    Resource::Processes,
    Resource::Cpus,
    Resource::Rss,
    Resource::Output,
    Resource::Scratch,
];

/// Tree-wide peak process count, placed CPU slots, peak resident bytes,
/// cumulative output bytes and peak allocated scratch bytes, in that order.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Resources(pub [u64; 5]);

impl Resources {
    /// Account for a write before allocating a buffer or sending bytes.
    /// Retried transport attempts must supply only their new output bytes.
    pub(crate) fn charge_output(&mut self, additional: u64, limit: u64) -> Result<(), Resource> {
        let output = &mut self.0[3];
        *output = output
            .checked_add(additional)
            .filter(|&next| next <= limit)
            .ok_or(Resource::Output)?;
        Ok(())
    }

    fn check(self, limit: Self) -> Result<(), Resource> {
        for ((used, cap), resource) in self.0.into_iter().zip(limit.0).zip(RESOURCES) {
            if used > cap {
                return Err(resource);
            }
        }
        Ok(())
    }

    fn subtract(self, amount: Self) -> Self {
        Self(std::array::from_fn(|i| self.0[i] - amount.0[i]))
    }

    fn include(&mut self, reached: Self) {
        for (total, sample) in self.0.iter_mut().zip(reached.0) {
            *total = (*total).max(sample);
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Limits {
    pub resources: Resources,
    pub elapsed: Duration,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Refusal {
    Scope,
    Expired,
    Profile,
    Signals,
    Executable,
    Confinement,
    InheritedHandles,
    Limit(Resource),
    Slots,
    Host,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Scope {
    pub principal: Hash,
    pub grant: Hash,
    pub job: Hash,
    pub at: At,
    pub release: Release,
    pub data: Hash,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct Request {
    pub scope: Scope,
    pub profile: Hash,
    pub signals: u32,
    pub limits: Limits,
}

/// Data from the live Admission effect, held by the operation owner. Its
/// allowance belongs to this original grant and is shared by its live jobs.
pub(crate) struct Authorized<'a> {
    pub scope: Scope,
    pub domain: Net,
    pub profile: Profile,
    /// Current checked height from Admission. A historical source pin may
    /// predate this effect, including when a job was queued before expiry.
    pub checked_height: u64,
    pub expires_at: u64,
    pub allowance: &'a Allowance,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct Image {
    pub bytes: u64,
    pub digest: Hash,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct Profile {
    pub id: Hash,
    pub image: Image,
    pub data: Hash,
    pub allowed_signals: u32,
    pub drain: Duration,
}

/// Concurrent resource reservations against a grant or a host account.
/// Elapsed is a per-job allowance; historical charging belongs to Admission.
pub(crate) struct Allowance(Arc<Account>);

struct Account {
    available: Mutex<Resources>,
    elapsed: Duration,
}

impl Allowance {
    pub(crate) fn new(limits: Limits) -> Self {
        Self(Arc::new(Account {
            available: Mutex::new(limits.resources),
            elapsed: limits.elapsed,
        }))
    }

    fn reserve(&self, limits: Limits) -> Result<Reservation, Refusal> {
        if limits.elapsed > self.0.elapsed {
            return Err(Refusal::Limit(Resource::Elapsed));
        }
        let mut available = self.0.available.lock().map_err(|_| Refusal::Host)?;
        limits.resources.check(*available).map_err(Refusal::Limit)?;
        *available = available.subtract(limits.resources);
        Ok(Reservation {
            account: Arc::clone(&self.0),
            resources: limits.resources,
        })
    }
}

struct Reservation {
    account: Arc<Account>,
    resources: Resources,
}

impl Drop for Reservation {
    fn drop(&mut self) {
        let mut available = self
            .account
            .available
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Every returned unit was subtracted from the same account. The
        // balance and all outstanding reservations sum to the initial limit.
        for (balance, amount) in available.0.iter_mut().zip(self.resources.0) {
            *balance += amount;
        }
    }
}

/// Keep both reservations and the job slot until the host proves the tree
/// empty. A host that needs deferred cleanup owns this hold until then.
pub(crate) struct Hold<S> {
    _slot: S,
    _grant: Reservation,
    _host: Reservation,
    /// Dropped after both reservations are back, as [`Released`] observes.
    _held: Arc<()>,
}

#[cfg(all(test, target_os = "macos"))]
#[allow(
    dead_code,
    reason = "The standalone runner harness includes this module without the fixture host tests"
)]
pub(crate) fn test_hold(limits: Limits) -> (Hold<()>, Released) {
    let held = Arc::new(());
    let released = Released(Arc::downgrade(&held));
    let hold = Hold {
        _slot: (),
        _grant: Allowance::new(limits).reserve(limits).unwrap(),
        _host: Allowance::new(limits).reserve(limits).unwrap(),
        _held: held,
    };
    (hold, released)
}

/// Whether the hold of a tree is back: at once after a confirmed drain, or
/// later from the host's deferred cleanup (spec 12 §6). The default holds nothing.
#[derive(Clone, Default)]
pub(crate) struct Released(Weak<()>);

impl Released {
    pub(crate) fn done(&self) -> bool {
        self.0.strong_count() == 0
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Deadline {
    pub run: Instant,
    pub end: Instant,
}

/// The native adapter prepares an immutable executable and scoped filesystem
/// view before creating a process. The image stream must be the same pinned
/// image the adapter executes. The adapter owns executable paths, arguments,
/// environment, filesystem views and child handles.
pub(crate) trait Prepared {
    fn image(&mut self) -> impl Read;
    fn unexpected_handles(&self) -> bool;
}

pub(crate) enum StartFailure<T> {
    Refused(Refusal),
    Started(T),
}

pub(crate) trait Host<S> {
    type Prepared: Prepared;
    type Tree: Tree;

    /// Look up an immutable operator-reviewed script profile.
    fn profile(&self, id: Hash) -> Result<Profile, Refusal>;

    /// Refuse unless a separate OS principal, private roots, isolated stdin,
    /// deny-by-default network and exact handle inheritance are enforceable.
    /// The adapter must also arrange tree-wide native resource enforcement
    /// and lifetime containment, including if the supervisor process dies.
    fn prepare(
        &self,
        request: &Request,
        profile: &Profile,
        deadline: Deadline,
    ) -> Result<Self::Prepared, Refusal>;

    /// The program may run only after the prepared boundary is in force. On
    /// failure return a tree if there may be descendants. A refusal promises
    /// that there is no process left to clean up.
    fn start(
        &self,
        prepared: Self::Prepared,
        deadline: Deadline,
    ) -> Result<Self::Tree, StartFailure<Self::Tree>>;

    /// Arrange immediate tree termination and retain the hold until verified
    /// empty. This also covers a missed drain deadline or a failed OS wait.
    fn defer_cleanup(&self, tree: Self::Tree, hold: Hold<S>);
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Sample {
    pub reached: Resources,
    pub exit_success: Option<bool>,
}

pub(crate) trait Tree {
    /// Bounded and nonblocking. Counters are peaks or cumulative for the
    /// entire tree and may never decrease during the job.
    fn sample(&mut self) -> Result<Sample, ()>;

    /// Initiate tree termination even at a passed deadline. Return final
    /// counters only after confirming that no descendant can still run and
    /// that output and scratch accounting has drained.
    fn terminate_and_drain(&mut self, deadline: Instant) -> Result<Resources, ()>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Control {
    Continue,
    Stop,
    ParentInterrupted,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Cause {
    Complete,
    ChildFailed,
    StartupFailed,
    Timeout,
    Stopped,
    ParentInterrupted,
    Limit(Resource),
    HostFailure,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Report {
    pub cause: Cause,
    pub reached: Resources,
    pub elapsed: Duration,
    pub cleanup_pending: bool,
}

pub(crate) type Started<'a, H, S, C> = StartResult<&'a H, S, C>;
pub(crate) type Running<'a, H, S, C> = Process<&'a H, S, C>;

pub(crate) enum StartResult<A: Deref, S, C: Fn() -> Instant>
where
    A::Target: Host<S>,
{
    Running(Process<A, S, C>),
    /// The tree ended at once. [`Released`] tells when its hold is back.
    Finished(Report, Released),
}

fn verify_image(
    mut reader: impl Read,
    image: Image,
    run_until: Instant,
    now: impl Fn() -> Instant,
) -> Result<(), Refusal> {
    let mut buffer = [0; 8192];
    let mut hash = blake3::Hasher::new();
    let mut left = image.bytes;
    while left != 0 {
        if now() >= run_until {
            return Err(Refusal::Limit(Resource::Elapsed));
        }
        let count = left.min(buffer.len() as u64) as usize;
        reader
            .read_exact(&mut buffer[..count])
            .map_err(|_| Refusal::Executable)?;
        hash.update(&buffer[..count]);
        left -= count as u64;
    }
    if reader
        .read(&mut buffer[..1])
        .map_err(|_| Refusal::Executable)?
        != 0
        || hash.finalize().as_bytes() != &image.digest
    {
        return Err(Refusal::Executable);
    }
    Ok(())
}

pub(crate) struct Supervisor<'a, A, C> {
    pub host: Option<A>,
    pub capacity: &'a Allowance,
    pub now: C,
}

impl<A: Deref, C: Fn() -> Instant> Supervisor<'_, A, C> {
    /// Called within Admission's live effect, using its checked ReadPin. The
    /// slot callback is supplied by the job store and runs before spawn.
    pub(crate) fn start<D, S>(
        self,
        pin: &ReadPin<'_, D>,
        authorized: Authorized<'_>,
        request: Request,
        reserve_slot: impl FnOnce() -> Result<S, Refusal>,
    ) -> Result<StartResult<A, S, C>, Refusal>
    where
        A::Target: Host<S>,
    {
        let began = (self.now)();
        if request.scope != authorized.scope
            || request.scope.at != pin.at()
            || request.scope.release != pin.release()
            || request.scope.at.network != authorized.domain.network_id()
            || request.scope.at.fork != authorized.domain.fork_id()
            || authorized.checked_height < pin.snapshot().head.height
        {
            return Err(Refusal::Scope);
        }
        if authorized.checked_height >= authorized.expires_at {
            return Err(Refusal::Expired);
        }

        let host = self.host.ok_or(Refusal::Confinement)?;
        let profile = host.profile(request.profile)?;
        if profile != authorized.profile
            || profile.id != request.profile
            || profile.data != request.scope.data
            || profile.image.bytes == 0
        {
            return Err(Refusal::Profile);
        }
        if request.signals & !profile.allowed_signals != 0 {
            return Err(Refusal::Signals);
        }
        let limits = request.limits;
        for (count, resource) in limits.resources.0.into_iter().zip(RESOURCES).take(3) {
            if count == 0 {
                return Err(Refusal::Limit(resource));
            }
        }
        let end = began
            .checked_add(limits.elapsed)
            .ok_or(Refusal::Limit(Resource::Elapsed))?;
        let deadline = Deadline {
            run: end
                .checked_sub(profile.drain)
                .filter(|run| *run > began && !profile.drain.is_zero())
                .ok_or(Refusal::Limit(Resource::Elapsed))?,
            end,
        };

        let grant = authorized.allowance.reserve(limits)?;
        let capacity = self.capacity.reserve(limits)?;
        if (self.now)() >= deadline.run {
            return Err(Refusal::Limit(Resource::Elapsed));
        }
        let mut prepared = host.prepare(&request, &profile, deadline)?;
        if prepared.unexpected_handles() {
            return Err(Refusal::InheritedHandles);
        }
        verify_image(prepared.image(), profile.image, deadline.run, &self.now)?;
        if (self.now)() >= deadline.run {
            return Err(Refusal::Limit(Resource::Elapsed));
        }
        let slot = reserve_slot()?;
        if (self.now)() >= deadline.run {
            return Err(Refusal::Limit(Resource::Elapsed));
        }
        let (tree, ready) = match host.start(prepared, deadline) {
            Ok(tree) => (tree, true),
            Err(StartFailure::Refused(cause)) => return Err(cause),
            Err(StartFailure::Started(tree)) => (tree, false),
        };
        let held = Arc::new(());
        let released = Released(Arc::downgrade(&held));
        let mut running = Process {
            host,
            now: self.now,
            began,
            deadline,
            limit: limits.resources,
            reached: Resources::default(),
            released: released.clone(),
            owned: Some((
                tree,
                Hold {
                    _slot: slot,
                    _grant: grant,
                    _host: capacity,
                    _held: held,
                },
            )),
        };
        if !ready {
            let report = running.finish(Cause::StartupFailed);
            return Ok(StartResult::Finished(report, released));
        }
        if (running.now)() >= deadline.run {
            let report = running.finish(Cause::Timeout);
            return Ok(StartResult::Finished(report, released));
        }
        Ok(StartResult::Running(running))
    }
}

type OwnedTree<H, S> = (<H as Host<S>>::Tree, Hold<S>);

pub(crate) struct Process<A: Deref, S, C: Fn() -> Instant>
where
    A::Target: Host<S>,
{
    host: A,
    now: C,
    began: Instant,
    deadline: Deadline,
    limit: Resources,
    reached: Resources,
    released: Released,
    owned: Option<OwnedTree<A::Target, S>>,
}

impl<A: Deref, S, C: Fn() -> Instant> Process<A, S, C>
where
    A::Target: Host<S>,
{
    /// Tells when the hold of this tree is back.
    pub(crate) fn released(&self) -> Released {
        self.released.clone()
    }

    /// The loop driving the runner checks terminal events, including its
    /// absolute run deadline. The OS adapter owns enforcement between polls.
    pub(crate) fn poll(&mut self, control: Control) -> Option<Report> {
        let (tree, _) = self.owned.as_mut()?;
        let cause = match control {
            Control::Stop => Cause::Stopped,
            Control::ParentInterrupted => Cause::ParentInterrupted,
            Control::Continue if (self.now)() >= self.deadline.run => Cause::Timeout,
            Control::Continue => {
                let sampled = tree.sample();
                match sampled {
                    Ok(sample) => {
                        let metered = self.observe(sample.reached);
                        if (self.now)() >= self.deadline.run {
                            Cause::Timeout
                        } else {
                            match (metered, sample.exit_success) {
                                (Err(cause), _) => cause,
                                (Ok(()), Some(true)) => Cause::Complete,
                                (Ok(()), Some(false)) => Cause::ChildFailed,
                                (Ok(()), None) => return None,
                            }
                        }
                    }
                    Err(()) => Cause::HostFailure,
                }
            }
        };
        Some(self.finish(cause))
    }

    fn observe(&mut self, reached: Resources) -> Result<(), Cause> {
        let monotone = self.reached.check(reached).is_ok();
        self.reached.include(reached);
        if !monotone {
            return Err(Cause::HostFailure);
        }
        self.reached.check(self.limit).map_err(Cause::Limit)
    }

    fn finish(&mut self, mut cause: Cause) -> Report {
        let (mut tree, hold) = self.owned.take().expect("live tree");
        let cleanup_pending = match tree.terminate_and_drain(self.deadline.end) {
            Ok(final_counters) => {
                let metered = self.observe(final_counters);
                if cause == Cause::Complete
                    && let Err(final_cause) = metered
                {
                    cause = final_cause;
                }
                drop(hold);
                false
            }
            Err(()) => {
                self.host.defer_cleanup(tree, hold);
                true
            }
        };
        let end = (self.now)();
        if cause == Cause::Complete {
            if end >= self.deadline.end {
                cause = Cause::Timeout;
            } else if cleanup_pending {
                cause = Cause::HostFailure;
            }
        }
        Report {
            cause,
            reached: self.reached,
            elapsed: end.saturating_duration_since(self.began),
            cleanup_pending,
        }
    }
}

impl<A: Deref, S, C: Fn() -> Instant> Drop for Process<A, S, C>
where
    A::Target: Host<S>,
{
    fn drop(&mut self) {
        if self.owned.is_some() {
            self.finish(Cause::ParentInterrupted);
        }
    }
}
