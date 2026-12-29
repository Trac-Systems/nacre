//! Lease policy for one isolated builder/control pair on an operator-owned host.

use std::{
    fs::{File, TryLockError},
    io::{self, Read, Seek, Write},
};

/// All times and intervals are integer milliseconds. Time samples come from
/// the same trusted clock domain across opens of the host journal.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Rolling {
    pub span: u64,
    pub elapsed: u64,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Caps {
    pub jobs: u64,
    pub elapsed: u64,
    pub memory: u64,
    pub cores: u64,
    pub scratch: u64,
    pub rolling: Rolling,
    pub latency: u64,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Grant {
    pub caps: Caps,
    /// Checked remaining allowance device milliseconds after pending opening
    /// holds.
    pub unprotected_elapsed: u64,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Profile {
    pub caps: Caps,
    pub reserve: u64,
    pub precheck: u64,
    pub interval: u64,
    pub baseline: u64,
    pub relative_percent: u64,
    pub consecutive: u64,
    pub drain: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Demand {
    pub elapsed: u64,
    pub memory: u64,
    pub cores: u64,
    pub scratch: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Limit {
    Jobs,
    Elapsed,
    Memory,
    Cores,
    Scratch,
    Rolling,
}

pub(crate) fn check_jobs(jobs: u64, approved: u64) -> Result<(), Error> {
    if jobs > approved {
        return Err(Error::Limit(Limit::Jobs));
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u64)]
pub(crate) enum Outcome {
    Complete = 1,
    Deadline,
    Missing,
    Stale,
    Reserve,
    Memory,
    Swap,
    Throttle,
    Alert,
    Latency,
    Baseline,
    Clock,
    StartFailed,
    JobFailed,
    Interrupted,
}

impl Outcome {
    fn decode(value: u64) -> io::Result<Self> {
        use Outcome::*;
        [
            Complete,
            Deadline,
            Missing,
            Stale,
            Reserve,
            Memory,
            Swap,
            Throttle,
            Alert,
            Latency,
            Baseline,
            Clock,
            StartFailed,
            JobFailed,
            Interrupted,
        ]
        .into_iter()
        .find(|&outcome| outcome as u64 == value)
        .ok_or_else(corrupt)
    }
}

#[derive(Debug)]
pub(crate) enum Error {
    Busy,
    Clearance,
    Profile,
    Precheck,
    Limit(Limit),
    Unsafe(Outcome),
    Overflow,
    CleanupPending,
    Storage(io::Error),
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Storage(error)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Sample {
    pub at: u64,
    pub free_memory: u64,
    pub job_memory: u64,
    pub swap: u64,
    pub throttled: bool,
    pub alert: bool,
    pub latency: u64,
}

#[derive(Default)]
struct Health {
    last: Option<Sample>,
    over_baseline: u64,
}

impl Health {
    fn check(
        &mut self,
        profile: Profile,
        job_memory: u64,
        now: u64,
        sample: Option<Sample>,
        precheck: bool,
    ) -> Result<(), Outcome> {
        let sample = sample.ok_or(Outcome::Missing)?;
        let age = now.checked_sub(sample.at).ok_or(Outcome::Stale)?;
        if age > profile.interval {
            return Err(Outcome::Stale);
        }
        if let Some(last) = self.last {
            let gap = sample.at.checked_sub(last.at).ok_or(Outcome::Stale)?;
            if gap > profile.interval || (gap == 0 && sample != last) {
                return Err(Outcome::Stale);
            }
            if gap == 0 {
                return Ok(());
            }
            if sample.swap > last.swap {
                return Err(Outcome::Swap);
            }
        }

        // Account for memory the supervised group can still allocate.
        let remaining = job_memory
            .checked_sub(sample.job_memory)
            .filter(|_| !precheck || sample.job_memory == 0)
            .ok_or(Outcome::Memory)?;
        let required = profile
            .reserve
            .checked_add(remaining)
            .ok_or(Outcome::Reserve)?;
        if sample.free_memory <= required {
            return Err(Outcome::Reserve);
        }
        if sample.throttled {
            return Err(Outcome::Throttle);
        }
        if sample.alert {
            return Err(Outcome::Alert);
        }
        if sample.latency > profile.caps.latency {
            return Err(Outcome::Latency);
        }

        let rise = u128::from(sample.latency.saturating_sub(profile.baseline))
            .checked_mul(100)
            .ok_or(Outcome::Latency)?;
        let allowed = u128::from(profile.baseline)
            .checked_mul(u128::from(profile.relative_percent))
            .ok_or(Outcome::Latency)?;
        if rise > allowed {
            self.over_baseline = self.over_baseline.checked_add(1).ok_or(Outcome::Baseline)?;
            if precheck || self.over_baseline >= profile.consecutive {
                return Err(Outcome::Baseline);
            }
        } else {
            self.over_baseline = 0;
        }
        self.last = Some(sample);
        Ok(())
    }
}

/// A fresh operator clearance, scoped to one pair and one approved demand.
/// Clearance numbers strictly increase on this host. A clearance that has
/// entered startup is consumed, including when startup fails.
pub(crate) struct Precheck {
    window: u64,
    profile: Profile,
    grant_rolling: Rolling,
    demand: Demand,
    first: Option<u64>,
    health: Health,
}

impl Precheck {
    pub(crate) fn new(
        window: u64,
        mut host: Profile,
        grant: Grant,
        capacity: &nacre_host::Capacity,
        demand: Demand,
    ) -> Result<Self, Error> {
        if window == 0 {
            return Err(Error::Clearance);
        }
        if host.interval == 0
            || host.precheck == 0
            || host.baseline == 0
            || host.consecutive == 0
            || host.drain == 0
            || host.caps.rolling.span == 0
            || grant.caps.rolling.span == 0
        {
            return Err(Error::Profile);
        }
        host.caps.latency = host.caps.latency.min(grant.caps.latency);
        check_jobs(1, host.caps.jobs.min(grant.caps.jobs))?;
        for (used, limit, dimension) in [
            (
                demand.elapsed,
                host.caps
                    .elapsed
                    .min(grant.caps.elapsed)
                    .min(grant.unprotected_elapsed),
                Limit::Elapsed,
            ),
            (
                demand.memory,
                host.caps
                    .memory
                    .min(grant.caps.memory)
                    .min(capacity.byte_limit)
                    .min(capacity.available_bytes),
                Limit::Memory,
            ),
            (
                demand.cores,
                host.caps
                    .cores
                    .min(grant.caps.cores)
                    .min(capacity.parallelism.get() as u64),
                Limit::Cores,
            ),
            (
                demand.scratch,
                host.caps.scratch.min(grant.caps.scratch),
                Limit::Scratch,
            ),
        ] {
            if used > limit {
                return Err(Error::Limit(dimension));
            }
        }
        if demand.elapsed <= host.drain {
            return Err(Error::Limit(Limit::Elapsed));
        }
        if demand.cores == 0 {
            return Err(Error::Limit(Limit::Cores));
        }
        host.reserve
            .checked_add(demand.memory)
            .ok_or(Error::Overflow)?;
        Ok(Self {
            window,
            profile: host,
            grant_rolling: grant.caps.rolling,
            demand,
            first: None,
            health: Health::default(),
        })
    }

    pub(crate) fn observe(&mut self, now: u64, sample: Option<Sample>) -> Result<(), Outcome> {
        let result = self
            .health
            .check(self.profile, self.demand.memory, now, sample, true);
        match result {
            Ok(()) => {
                self.first.get_or_insert(sample.expect("checked sample").at);
            }
            Err(_) => {
                self.first = None;
                self.health = Health::default();
            }
        }
        result
    }

    fn ready(&mut self, now: u64, sample: Option<Sample>) -> Result<(), Error> {
        self.observe(now, sample).map_err(Error::Unsafe)?;
        let duration = self
            .health
            .last
            .zip(self.first)
            .and_then(|(last, first)| last.at.checked_sub(first))
            .ok_or(Error::Precheck)?;
        if duration < self.profile.precheck {
            return Err(Error::Precheck);
        }
        Ok(())
    }
}

/// Lifetime and resource envelope handed to an isolated group runner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Plan {
    pub window: u64,
    pub start: u64,
    pub run_until: u64,
    pub end: u64,
    pub demand: Demand,
}

pub(crate) trait Runner {
    fn now(&self) -> Option<u64>;
    fn telemetry(&self) -> Option<Sample>;

    /// Recheck live authority and reserve the plan as ordinary metered work
    /// without drawing on a protected opening. Bind the whole group to the
    /// admitted resource bounds and an independent watchdog before startup.
    /// The end is exclusive even if the policy loop stalls or exits.
    /// No job effects during arm.
    fn arm(&mut self, plan: Plan) -> Result<(), ()>;
    /// Start within the armed envelope. A partial failure uses the same group.
    fn start(&mut self, plan: Plan) -> Result<(), ()>;
    /// Nonblocking. Success requires both halves to have finished their work,
    /// including checkpointing. Final drain and release happen separately.
    fn complete(&mut self, plan: Plan) -> Result<bool, ()>;
    /// Immediately request termination of both halves, then drain the group
    /// and preserve isolated evidence for the pair. Retry is idempotent.
    /// Ok confirms neither half remains active. Evidence stays private even
    /// if cleanup is pending. This also applies after partial startup or timeout.
    fn stop_and_preserve(&mut self, window: u64, end: u64, cause: Outcome) -> Result<(), ()>;
}

struct Live {
    plan: Plan,
    profile: Profile,
    health: Health,
    observed: u64,
    stopping: Option<Outcome>,
}

pub(crate) struct Supervisor<R: Runner> {
    ledger: Ledger,
    runner: R,
    live: Option<Live>,
}

impl<R: Runner> Supervisor<R> {
    pub(crate) fn new(ledger: Ledger, runner: R) -> Self {
        Self {
            ledger,
            runner,
            live: None,
        }
    }

    pub(crate) fn start(&mut self, mut precheck: Precheck) -> Result<Option<Outcome>, Error> {
        if self.ledger.pending.is_some() {
            return Err(Error::Busy);
        }
        if precheck.window <= self.ledger.window {
            return Err(Error::Clearance);
        }
        let start = self.clock()?;
        precheck.ready(start, self.runner.telemetry())?;
        let demand = precheck.demand;
        let end = start.checked_add(demand.elapsed).ok_or(Error::Overflow)?;
        for rolling in [precheck.profile.caps.rolling, precheck.grant_rolling] {
            // With exclusive intervals, the new charge grows at least as
            // fast as historical overlap shrinks until the window is full.
            // The reservation's end therefore tests the largest overlap.
            let used = self.ledger.used(end, rolling.span)?;
            let requested = demand.elapsed.min(rolling.span);
            if used.checked_add(requested).ok_or(Error::Overflow)? > rolling.elapsed {
                return Err(Error::Limit(Limit::Rolling));
            }
        }
        let plan = Plan {
            window: precheck.window,
            start,
            run_until: end - precheck.profile.drain,
            end,
            demand,
        };
        self.ledger.begin(plan)?;
        self.live = Some(Live {
            plan,
            profile: precheck.profile,
            health: precheck.health,
            observed: start,
            stopping: None,
        });
        let startup = self
            .check_live()
            .and_then(|()| self.runner.arm(plan).map_err(|()| Outcome::StartFailed))
            .and_then(|()| self.check_live())
            .and_then(|()| self.runner.start(plan).map_err(|()| Outcome::StartFailed))
            .and_then(|()| self.check_live());
        match startup {
            Ok(()) => Ok(None),
            Err(cause) => self.finish(cause),
        }
    }

    pub(crate) fn poll(&mut self) -> Result<Option<Outcome>, Error> {
        let Some(live) = &self.live else {
            return if self.ledger.pending.is_some() {
                Err(Error::CleanupPending)
            } else {
                Ok(None)
            };
        };
        if let Some(cause) = live.stopping {
            return self.finish(cause);
        }
        if let Err(cause) = self.check_live() {
            return self.finish(cause);
        }
        let plan = self.live.as_ref().expect("checked live group").plan;
        let complete = self.runner.complete(plan);
        if let Err(cause) = self.check_live() {
            return self.finish(cause);
        }
        match complete {
            Ok(false) => Ok(None),
            Ok(true) => self.finish(Outcome::Complete),
            Err(()) => self.finish(Outcome::JobFailed),
        }
    }

    fn check_live(&mut self) -> Result<(), Outcome> {
        let live = self.live.as_mut().expect("live group");
        let now = self
            .runner
            .now()
            .filter(|&now| now >= live.observed)
            .ok_or(Outcome::Clock)?;
        live.observed = now;
        if now >= live.plan.run_until {
            return Err(Outcome::Deadline);
        }
        live.health.check(
            live.profile,
            live.plan.demand.memory,
            now,
            self.runner.telemetry(),
            false,
        )
    }

    fn clock(&self) -> Result<u64, Error> {
        self.runner
            .now()
            .filter(|&now| now >= self.ledger.floor)
            .ok_or(Error::Unsafe(Outcome::Clock))
    }

    fn finish(&mut self, cause: Outcome) -> Result<Option<Outcome>, Error> {
        let live = self.live.as_mut().expect("live group");
        live.stopping = Some(cause);
        let plan = live.plan;
        self.runner
            .stop_and_preserve(plan.window, plan.end, cause)
            .map_err(|()| Error::CleanupPending)?;

        let (at, charged_end, outcome) = match self.runner.now().filter(|&now| now >= live.observed)
        {
            Some(at) if cause != Outcome::Clock => {
                let drain_health = live.health.check(
                    live.profile,
                    plan.demand.memory,
                    at,
                    self.runner.telemetry(),
                    false,
                );
                let outcome = match cause {
                    Outcome::Complete if at >= plan.end => Outcome::Deadline,
                    Outcome::Complete => drain_health.err().unwrap_or(Outcome::Complete),
                    _ => cause,
                };
                (at, at.min(plan.end), outcome)
            }
            _ => (live.observed, plan.end, Outcome::Clock),
        };
        self.ledger.end(at.max(charged_end), charged_end, outcome)?;
        self.live = None;
        Ok(Some(outcome))
    }

    /// Interrupt a live lease or clean up a lease on reopen. Without a
    /// trusted terminal measurement charge the entire outstanding reservation.
    pub(crate) fn recover(&mut self) -> Result<Option<Outcome>, Error> {
        if let Some(live) = &self.live {
            return self.finish(live.stopping.unwrap_or(Outcome::Interrupted));
        }
        let Some(pending) = self.ledger.pending else {
            return Ok(None);
        };
        let outcome = Outcome::Interrupted;
        self.runner
            .stop_and_preserve(pending.window, pending.end, outcome)
            .map_err(|()| Error::CleanupPending)?;
        let now = self.clock()?;
        self.ledger
            .end(now.max(pending.end), pending.end, outcome)?;
        Ok(Some(outcome))
    }

    pub(crate) fn used(&self, span: u64) -> Result<u64, Error> {
        let now = self.clock()?;
        self.ledger.used(now, span)
    }
}

impl<R: Runner> Drop for Supervisor<R> {
    fn drop(&mut self) {
        if let Some(live) = &self.live {
            let _ = self.finish(live.stopping.unwrap_or(Outcome::Interrupted));
        }
    }
}

const MAGIC: &[u8; 8] = b"NACLES1\0";
const HEADER_BYTES: u64 = 24;
const FRAME_BYTES: u64 = 64;

#[derive(Clone, Copy)]
struct Pending {
    window: u64,
    start: u64,
    end: u64,
}

struct Charge {
    start: u64,
    end: u64,
    total: u64,
}

/// One append-only host ledger. The owner supplies the same pinned, privately
/// opened file to all supervisors for this host and durably publishes its name
/// before permitting startup. The file is never replaced while in service.
pub(crate) struct Ledger {
    file: File,
    charges: Vec<Charge>,
    pending: Option<Pending>,
    window: u64,
    floor: u64,
    writable: bool,
}

impl Ledger {
    pub(crate) fn open(mut file: File, clock_domain: [u8; 16]) -> Result<Self, Error> {
        match file.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => return Err(Error::Busy),
            Err(TryLockError::Error(error)) => return Err(error.into()),
        }
        let metadata = file.metadata()?;
        if !metadata.is_file() {
            return Err(corrupt().into());
        }
        file.rewind()?;
        let mut header = [0; HEADER_BYTES as usize];
        header[..8].copy_from_slice(MAGIC);
        header[8..].copy_from_slice(&clock_domain);
        let length = metadata.len();
        if length == 0 {
            file.write_all(&header)?;
            file.sync_all()?;
        } else {
            let mut observed = [0; HEADER_BYTES as usize];
            file.read_exact(&mut observed)?;
            if observed != header {
                return Err(corrupt().into());
            }
        }

        let mut ledger = Self {
            file,
            charges: Vec::new(),
            pending: None,
            window: 0,
            floor: 0,
            writable: true,
        };
        let body = length.saturating_sub(HEADER_BYTES);
        for _ in 0..body / FRAME_BYTES {
            let mut frame = [0; FRAME_BYTES as usize];
            ledger.file.read_exact(&mut frame)?;
            let (payload, checksum) = frame.split_at(32);
            if blake3::hash(payload).as_bytes() != checksum {
                return Err(corrupt().into());
            }
            let (words, _) = payload.as_chunks::<8>();
            let fields: [u64; 4] = std::array::from_fn(|index| u64::from_le_bytes(words[index]));
            let [kind, window, at, end] = fields;
            if kind == 0 {
                ledger.check_begin(window, at, end)?;
                ledger.reserve_charge()?;
                ledger.remember_begin(window, at, end);
            } else {
                Outcome::decode(kind)?;
                let pending = ledger
                    .pending
                    .filter(|pending| pending.window == window)
                    .ok_or_else(corrupt)?;
                let charge = ledger.charge(pending, at, end)?;
                ledger.remember_end(at, charge);
            }
        }
        if body % FRAME_BYTES != 0 {
            // A torn final frame cannot have authorized startup. A preceding
            // complete begin record still owns the slot until recovery.
            let good = ledger.file.stream_position()?;
            ledger.file.set_len(good)?;
            ledger.file.sync_all()?;
        }
        Ok(ledger)
    }

    fn reserve_charge(&mut self) -> io::Result<()> {
        self.charges
            .try_reserve(1)
            .map_err(|_| io::ErrorKind::OutOfMemory.into())
    }

    fn check_begin(&self, window: u64, start: u64, end: u64) -> io::Result<()> {
        if self.pending.is_some() || window <= self.window || start < self.floor || end <= start {
            return Err(corrupt());
        }
        Ok(())
    }

    fn begin(&mut self, plan: Plan) -> Result<(), Error> {
        self.check_begin(plan.window, plan.start, plan.end)?;
        self.reserve_charge()?;
        self.append([0, plan.window, plan.start, plan.end])?;
        self.remember_begin(plan.window, plan.start, plan.end);
        Ok(())
    }

    fn remember_begin(&mut self, window: u64, start: u64, end: u64) {
        self.window = window;
        self.floor = start;
        self.pending = Some(Pending { window, start, end });
    }

    fn charge(&self, pending: Pending, at: u64, end: u64) -> io::Result<Charge> {
        if !(pending.start..=pending.end).contains(&end) || at < end {
            return Err(corrupt());
        }
        let previous = self.charges.last().map_or(0, |charge| charge.total);
        let total = previous
            .checked_add(end - pending.start)
            .ok_or_else(corrupt)?;
        Ok(Charge {
            start: pending.start,
            end,
            total,
        })
    }

    fn end(&mut self, at: u64, end: u64, outcome: Outcome) -> Result<(), Error> {
        let pending = self.pending.ok_or_else(corrupt)?;
        let charge = self.charge(pending, at, end)?;
        self.append([outcome as u64, pending.window, at, end])?;
        self.remember_end(at, charge);
        Ok(())
    }

    fn remember_end(&mut self, at: u64, charge: Charge) {
        self.charges.push(charge);
        self.floor = at;
        self.pending = None;
    }

    fn append(&mut self, fields: [u64; 4]) -> io::Result<()> {
        if !self.writable {
            return Err(io::Error::other("lease journal needs reopen"));
        }
        let mut frame = [0; FRAME_BYTES as usize];
        for (part, word) in frame[..32].as_chunks_mut::<8>().0.iter_mut().zip(fields) {
            part.copy_from_slice(&word.to_le_bytes());
        }
        let checksum = blake3::hash(&frame[..32]);
        frame[32..].copy_from_slice(checksum.as_bytes());
        self.writable = false;
        self.file.write_all(&frame)?;
        self.file.sync_all()?;
        self.writable = true;
        Ok(())
    }

    fn used(&self, now: u64, span: u64) -> Result<u64, Error> {
        if now < self.floor {
            return Err(Error::Unsafe(Outcome::Clock));
        }
        let cutoff = now.saturating_sub(span);
        let first = self.charges.partition_point(|charge| charge.end <= cutoff);
        let Some(charge) = self.charges.get(first) else {
            return Ok(0);
        };
        let previous = first
            .checked_sub(1)
            .map_or(0, |prior| self.charges[prior].total);
        let before = previous
            .checked_add(cutoff.saturating_sub(charge.start))
            .ok_or(Error::Overflow)?;
        self.charges
            .last()
            .expect("nonempty interval index")
            .total
            .checked_sub(before)
            .ok_or(Error::Overflow)
    }
}

impl Drop for Ledger {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

fn corrupt() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid lease journal")
}
