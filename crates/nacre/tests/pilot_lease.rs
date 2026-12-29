#[path = "../src/agent/lease.rs"]
mod lease;
#[path = "pilot_search/scratch.rs"]
mod scratch;

use std::{
    cell::RefCell,
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{self, Seek, SeekFrom, Write},
    num::NonZeroUsize,
    path::PathBuf,
    rc::Rc,
};

use lease::*;
use nacre_host::Capacity;
use scratch::Scratch;

const MINUTE: u64 = 60_000;
const HOUR: u64 = 60 * MINUTE;
const GIB: u64 = 1 << 30;
const DOMAIN: [u8; 16] = [1; 16];

fn profile(large: bool) -> (Profile, Grant, Demand) {
    let caps = Caps {
        jobs: 1,
        elapsed: if large { 100 } else { 20 } * MINUTE,
        memory: if large { 128 } else { 32 } * GIB,
        cores: if large { 24 } else { 4 },
        scratch: if large { 300 } else { 20 } * GIB,
        rolling: Rolling {
            span: if large { 48 } else { 24 } * HOUR,
            elapsed: if large { 500 } else { 60 } * MINUTE,
        },
        latency: if large { 340 } else { 120 },
    };
    (
        Profile {
            caps,
            reserve: if large { 90 } else { 18 } * GIB,
            precheck: if large { 9 } else { 5 } * MINUTE,
            interval: if large { 11_000 } else { 5_000 },
            baseline: if large { 200 } else { 100 },
            relative_percent: 5,
            consecutive: 2,
            drain: if large { 35_000 } else { 12_000 },
        },
        Grant {
            caps,
            unprotected_elapsed: caps.rolling.elapsed,
        },
        Demand {
            elapsed: caps.elapsed,
            memory: caps.memory,
            cores: caps.cores,
            scratch: caps.scratch,
        },
    )
}

fn capacity() -> Capacity {
    Capacity {
        available_bytes: u64::MAX,
        byte_limit: u64::MAX,
        parallelism: NonZeroUsize::new(1_024).unwrap(),
    }
}

fn healthy(host: Profile, at: u64, latency: u64) -> Sample {
    Sample {
        at,
        free_memory: host.reserve + host.caps.memory + GIB,
        job_memory: 0,
        swap: 2,
        throttled: false,
        alert: false,
        latency,
    }
}

struct State {
    at: u64,
    clock: bool,
    jump_after_clock_read: Option<u64>,
    sample: Sample,
    sample_at: Option<u64>,
    missing: bool,
    watchdog_available: bool,
    grant_balance: u64,
    protected_opening: u64,
    armed: Option<Plan>,
    launch_time: u64,
    partial: bool,
    launches: usize,
    members: u8,
    forced: bool,
    checkpoint: u64,
    done: bool,
    failed: bool,
    drain: u64,
    drain_fault: bool,
    cleanup_blocked: bool,
    evidence: BTreeMap<u64, (u8, Outcome)>,
    polled: usize,
}

impl State {
    fn new(host: Profile) -> Self {
        Self {
            at: 0,
            clock: true,
            jump_after_clock_read: None,
            sample: healthy(host, 0, host.baseline),
            sample_at: None,
            missing: false,
            watchdog_available: true,
            grant_balance: u64::MAX,
            protected_opening: 0,
            armed: None,
            launch_time: 2,
            partial: false,
            launches: 0,
            members: 0,
            forced: false,
            checkpoint: 3,
            done: false,
            failed: false,
            drain: 4,
            drain_fault: false,
            cleanup_blocked: false,
            evidence: BTreeMap::new(),
            polled: 0,
        }
    }

    fn set_time(&mut self, now: u64) {
        self.at = now;
        if self.members != 0 && self.armed.is_some_and(|plan| now >= plan.end) {
            self.forced = true;
            self.members = 0;
        }
    }

    fn sample(&self) -> Option<Sample> {
        (!self.missing).then_some(Sample {
            at: self.sample_at.unwrap_or(self.at),
            ..self.sample
        })
    }
}

#[derive(Clone)]
struct Mock(Rc<RefCell<State>>);

impl Runner for Mock {
    fn now(&self) -> Option<u64> {
        let mut state = self.0.borrow_mut();
        let now = state.clock.then_some(state.at);
        if let Some(after) = state.jump_after_clock_read.take() {
            state.set_time(after);
        }
        now
    }

    fn telemetry(&self) -> Option<Sample> {
        self.0.borrow().sample()
    }

    fn arm(&mut self, plan: Plan) -> Result<(), ()> {
        let mut state = self.0.borrow_mut();
        if !state.watchdog_available {
            return Err(());
        }
        let balance = state
            .grant_balance
            .checked_sub(plan.demand.elapsed)
            .ok_or(())?;
        if balance < state.protected_opening {
            return Err(());
        }
        state.grant_balance = balance;
        assert_eq!(state.armed, None);
        assert!(plan.start <= state.at && state.at < plan.run_until && plan.run_until < plan.end);
        state.armed = Some(plan);
        Ok(())
    }

    fn start(&mut self, plan: Plan) -> Result<(), ()> {
        let mut state = self.0.borrow_mut();
        assert_eq!(state.armed, Some(plan));
        assert_eq!(state.members, 0);
        state.launches += 1;
        state.members = if state.partial { 0b01 } else { 0b11 };
        let now = state.at + state.launch_time;
        state.set_time(now);
        if state.partial { Err(()) } else { Ok(()) }
    }

    fn complete(&mut self, plan: Plan) -> Result<bool, ()> {
        let mut state = self.0.borrow_mut();
        assert_eq!(state.armed, Some(plan));
        state.polled += 1;
        if state.failed {
            return Err(());
        }
        if state.done {
            assert_eq!(state.members, 0b11);
            let now = state.at + state.checkpoint;
            state.set_time(now);
            return Ok(true);
        }
        Ok(false)
    }

    fn stop_and_preserve(&mut self, window: u64, end: u64, cause: Outcome) -> Result<(), ()> {
        let mut state = self.0.borrow_mut();
        if let Some(plan) = state.armed {
            assert_eq!((window, end), (plan.window, plan.end));
        }
        let members = state.members;
        state.evidence.entry(window).or_insert((members, cause));
        if state.cleanup_blocked {
            return Err(());
        }
        let now = state.at + state.drain;
        state.set_time(now);
        if state.drain_fault {
            state.sample.alert = true;
        }
        state.members = 0;
        state.armed = None;
        Ok(())
    }
}

struct Fixture {
    state: Rc<RefCell<State>>,
    path: PathBuf,
    _scratch: Scratch,
}

impl Fixture {
    fn new(host: Profile) -> Self {
        let scratch = Scratch::new();
        let path = scratch.0.join("lease.journal");
        File::create_new(&path).unwrap().sync_all().unwrap();
        Self {
            state: Rc::new(RefCell::new(State::new(host))),
            path,
            _scratch: scratch,
        }
    }

    fn file(&self) -> File {
        OpenOptions::new()
            .read(true)
            .write(true)
            .open(&self.path)
            .unwrap()
    }

    fn open(&self) -> Supervisor<Mock> {
        Supervisor::new(
            Ledger::open(self.file(), DOMAIN).unwrap(),
            Mock(Rc::clone(&self.state)),
        )
    }

    fn edit(&self, edit: impl FnOnce(&mut State)) {
        edit(&mut self.state.borrow_mut());
    }

    fn time(&self) -> u64 {
        self.state.borrow().at
    }

    fn advance(&self, elapsed: u64) {
        self.at(self.time() + elapsed);
    }

    fn at(&self, now: u64) {
        self.edit(|state| state.set_time(now));
    }

    fn precheck(
        &self,
        window: u64,
        host: Profile,
        grant: Grant,
        demand: Demand,
        elapsed: u64,
    ) -> Precheck {
        let mut check = Precheck::new(window, host, grant, &capacity(), demand).unwrap();
        let start = self.time();
        let mut passed = 0;
        loop {
            self.at(start + passed);
            check
                .observe(self.time(), self.state.borrow().sample())
                .unwrap();
            if passed == elapsed {
                return check;
            }
            passed = (passed + host.interval).min(elapsed);
        }
    }

    fn arm(
        &self,
        supervisor: &mut Supervisor<Mock>,
        window: u64,
        host: Profile,
        grant: Grant,
        demand: Demand,
    ) {
        assert_eq!(
            supervisor
                .start(self.precheck(window, host, grant, demand, host.precheck))
                .unwrap(),
            None
        );
        assert_eq!(self.state.borrow().members, 0b11);
    }

    fn stopped(&self, window: u64, members: u8, outcome: Outcome) {
        let state = self.state.borrow();
        assert_eq!(state.members, 0);
        assert_eq!(state.armed, None);
        assert_eq!(state.evidence[&window], (members, outcome));
    }
}

fn limits(host: Profile, grant: Grant, demand: Demand) {
    assert!(check_jobs(0, 1).is_ok());
    assert!(check_jobs(1, 1).is_ok());
    assert!(matches!(check_jobs(2, 1), Err(Error::Limit(Limit::Jobs))));
    for jobs in [0, 1, 2] {
        let result = Precheck::new(
            1,
            host,
            Grant {
                caps: Caps { jobs, ..grant.caps },
                ..grant
            },
            &capacity(),
            demand,
        );
        assert_eq!(result.is_ok(), jobs >= 1);
    }
    for (limit, cap) in [
        (Limit::Elapsed, demand.elapsed),
        (Limit::Memory, demand.memory),
        (Limit::Cores, demand.cores),
        (Limit::Scratch, demand.scratch),
    ] {
        for used in [cap - 1, cap, cap + 1] {
            let mut required = demand;
            match limit {
                Limit::Elapsed => required.elapsed = used,
                Limit::Memory => required.memory = used,
                Limit::Cores => required.cores = used,
                Limit::Scratch => required.scratch = used,
                _ => unreachable!(),
            }
            let slack = Caps {
                elapsed: host.caps.elapsed + 2,
                memory: host.caps.memory + 2,
                cores: host.caps.cores + 2,
                scratch: host.caps.scratch + 2,
                ..grant.caps
            };
            let tight = match limit {
                Limit::Elapsed => Caps {
                    elapsed: cap,
                    ..slack
                },
                Limit::Memory => Caps {
                    memory: cap,
                    ..slack
                },
                Limit::Cores => Caps {
                    cores: cap,
                    ..slack
                },
                Limit::Scratch => Caps {
                    scratch: cap,
                    ..slack
                },
                _ => unreachable!(),
            };
            for (host_caps, grant_caps) in [(tight, slack), (slack, tight)] {
                let result = Precheck::new(
                    1,
                    Profile {
                        caps: host_caps,
                        ..host
                    },
                    Grant {
                        caps: grant_caps,
                        ..grant
                    },
                    &capacity(),
                    required,
                );
                if used > cap {
                    assert!(matches!(result, Err(Error::Limit(value)) if value == limit));
                } else {
                    assert!(result.is_ok());
                }
            }
        }
    }
    for cores in [0, 1, 2] {
        let result = Precheck::new(1, host, grant, &capacity(), Demand { cores, ..demand });
        assert_eq!(result.is_ok(), cores != 0);
    }
    for elapsed in [host.drain - 1, host.drain, host.drain + 1] {
        let result = Precheck::new(1, host, grant, &capacity(), Demand { elapsed, ..demand });
        assert_eq!(result.is_ok(), elapsed > host.drain);
    }
    for bytes in [demand.memory - 1, demand.memory, demand.memory + 1] {
        let measured = Capacity {
            available_bytes: bytes,
            ..capacity()
        };
        let result = Precheck::new(1, host, grant, &measured, demand);
        assert_eq!(result.is_ok(), bytes >= demand.memory);
    }
    for cores in [demand.cores - 1, demand.cores, demand.cores + 1] {
        let measured = Capacity {
            parallelism: NonZeroUsize::new(cores.try_into().unwrap()).unwrap(),
            ..capacity()
        };
        let result = Precheck::new(1, host, grant, &measured, demand);
        assert_eq!(result.is_ok(), cores >= demand.cores);
    }
    assert!(matches!(
        Precheck::new(0, host, grant, &capacity(), demand),
        Err(Error::Clearance)
    ));
    let overflow = Profile {
        reserve: u64::MAX - demand.memory + 1,
        ..host
    };
    assert!(matches!(
        Precheck::new(1, overflow, grant, &capacity(), demand),
        Err(Error::Overflow)
    ));
    for supply in [demand.elapsed - 1, demand.elapsed, demand.elapsed + 1] {
        let available = Grant {
            unprotected_elapsed: supply,
            ..grant
        };
        let result = Precheck::new(1, host, available, &capacity(), demand);
        assert_eq!(result.is_ok(), supply >= demand.elapsed);
    }
}

fn precheck_bounds(host: Profile, grant: Grant, demand: Demand) {
    for elapsed in [host.precheck - 1, host.precheck, host.precheck + 1] {
        let fixture = Fixture::new(host);
        let mut supervisor = fixture.open();
        let check = fixture.precheck(1, host, grant, demand, elapsed);
        let result = supervisor.start(check);
        if elapsed < host.precheck {
            assert!(matches!(result, Err(Error::Precheck)));
            assert_eq!(fixture.state.borrow().launches, 0);
        } else {
            assert_eq!(result.unwrap(), None);
            assert_eq!(fixture.state.borrow().launches, 1);
            assert!(matches!(
                Ledger::open(fixture.file(), DOMAIN),
                Err(Error::Busy)
            ));
            let check = fixture.precheck(2, host, grant, demand, 0);
            assert!(matches!(supervisor.start(check), Err(Error::Busy)));
            assert_eq!(fixture.state.borrow().launches, 1);
        }
    }

    for free in [
        host.reserve + demand.memory - 1,
        host.reserve + demand.memory,
        host.reserve + demand.memory + 1,
    ] {
        let mut check = Precheck::new(1, host, grant, &capacity(), demand).unwrap();
        let sample = Sample {
            free_memory: free,
            ..healthy(host, 0, host.baseline)
        };
        let observed = check.observe(0, Some(sample));
        assert_eq!(
            observed,
            if free > host.reserve + demand.memory {
                Ok(())
            } else {
                Err(Outcome::Reserve)
            }
        );
    }

    for delta in [host.interval - 1, host.interval, host.interval + 1] {
        let mut check = Precheck::new(1, host, grant, &capacity(), demand).unwrap();
        let sample = Some(healthy(host, 0, host.baseline));
        let expected = if delta <= host.interval {
            Ok(())
        } else {
            Err(Outcome::Stale)
        };
        assert_eq!(check.observe(delta, sample), expected);
        let mut check = Precheck::new(1, host, grant, &capacity(), demand).unwrap();
        check.observe(0, sample).unwrap();
        assert_eq!(
            check.observe(delta, Some(healthy(host, delta, host.baseline))),
            expected
        );
    }
    let fixture = Fixture::new(host);
    let mut supervisor = fixture.open();
    let mut check = fixture.precheck(1, host, grant, demand, host.precheck);
    assert_eq!(check.observe(fixture.time(), None), Err(Outcome::Missing));
    assert!(matches!(supervisor.start(check), Err(Error::Precheck)));
    assert_eq!(fixture.state.borrow().launches, 0);

    let fixture = Fixture::new(host);
    let mut supervisor = fixture.open();
    fixture.edit(|state| state.watchdog_available = false);
    let check = fixture.precheck(1, host, grant, demand, host.precheck);
    assert_eq!(supervisor.start(check).unwrap(), Some(Outcome::StartFailed));
    fixture.stopped(1, 0, Outcome::StartFailed);
    assert_eq!(fixture.state.borrow().launches, 0);
}

fn telemetry_stops(host: Profile, grant: Grant, demand: Demand) {
    use Outcome::*;
    for (trigger, expected) in [
        (Missing, Missing),
        (Stale, Stale),
        (Reserve, Reserve),
        (Memory, Memory),
        (Swap, Swap),
        (Throttle, Throttle),
        (Alert, Alert),
        (Latency, Latency),
        (Clock, Clock),
        (JobFailed, JobFailed),
    ] {
        let fixture = Fixture::new(host);
        let mut supervisor = fixture.open();
        fixture.arm(&mut supervisor, 1, host, grant, demand);
        fixture.advance(1);
        fixture.edit(|state| match trigger {
            Missing => state.missing = true,
            Stale => state.sample_at = Some(state.at + 1),
            Reserve => {
                state.sample.job_memory = demand.memory;
                state.sample.free_memory = host.reserve;
            }
            Memory => state.sample.job_memory = demand.memory + 1,
            Swap => state.sample.swap += 1,
            Throttle => state.sample.throttled = true,
            Alert => state.sample.alert = true,
            Latency => state.sample.latency = host.caps.latency + 1,
            Clock => state.clock = false,
            JobFailed => state.failed = true,
            _ => unreachable!(),
        });
        assert_eq!(supervisor.poll().unwrap(), Some(expected));
        fixture.stopped(1, 0b11, expected);
        assert_eq!(supervisor.poll().unwrap(), None);
        let state = fixture.state.borrow();
        assert_eq!(state.launches, 1);
        assert_eq!(state.polled, usize::from(trigger == JobFailed));
    }

    for free in [host.reserve - 1, host.reserve, host.reserve + 1] {
        let fixture = Fixture::new(host);
        let mut supervisor = fixture.open();
        fixture.arm(&mut supervisor, 1, host, grant, demand);
        fixture.advance(1);
        fixture.edit(|state| {
            state.sample.job_memory = demand.memory;
            state.sample.free_memory = free;
        });
        assert_eq!(
            supervisor.poll().unwrap(),
            (free <= host.reserve).then_some(Reserve)
        );
    }

    // Give the absolute ceiling slack from the relative rule in this sweep.
    let mut absolute = host;
    absolute.baseline = host.caps.latency;
    for latency in [
        host.caps.latency - 1,
        host.caps.latency,
        host.caps.latency + 1,
    ] {
        let fixture = Fixture::new(absolute);
        let mut supervisor = fixture.open();
        fixture.arm(&mut supervisor, 1, absolute, grant, demand);
        fixture.advance(1);
        fixture.edit(|state| state.sample.latency = latency);
        assert_eq!(
            supervisor.poll().unwrap(),
            (latency > host.caps.latency).then_some(Latency)
        );
    }
    let fixture = Fixture::new(host);
    let mut supervisor = fixture.open();
    let narrow = Grant {
        caps: Caps {
            latency: host.baseline,
            ..grant.caps
        },
        ..grant
    };
    fixture.arm(&mut supervisor, 1, host, narrow, demand);
    fixture.advance(1);
    fixture.edit(|state| state.sample.latency += 1);
    assert_eq!(supervisor.poll().unwrap(), Some(Latency));

    for delta in [host.interval - 1, host.interval, host.interval + 1] {
        let fixture = Fixture::new(host);
        let mut supervisor = fixture.open();
        fixture.arm(&mut supervisor, 1, host, grant, demand);
        let last = fixture.time();
        fixture.edit(|state| state.sample_at = Some(last));
        fixture.advance(delta);
        assert_eq!(
            supervisor.poll().unwrap(),
            (delta > host.interval).then_some(Stale)
        );
    }
}

fn baseline(host: Profile, grant: Grant, demand: Demand) {
    let edge = host.baseline + host.baseline * host.relative_percent / 100;
    for latency in [edge - 1, edge, edge + 1] {
        for observations in [1, 2, 3] {
            let fixture = Fixture::new(host);
            let mut supervisor = fixture.open();
            fixture.arm(&mut supervisor, 1, host, grant, demand);
            for sample in 1..=observations {
                fixture.advance(host.interval);
                fixture.edit(|state| state.sample.latency = latency);
                let stopped = latency > edge && sample == host.consecutive;
                assert_eq!(
                    supervisor.poll().unwrap(),
                    stopped.then_some(Outcome::Baseline)
                );
                // Polling the same reading a second time cannot create a new sample.
                assert_eq!(supervisor.poll().unwrap(), None);
                if latency > edge && sample >= host.consecutive {
                    fixture.stopped(1, 0b11, Outcome::Baseline);
                    assert_eq!(fixture.state.borrow().launches, 1);
                }
            }
        }
    }

    let fixture = Fixture::new(host);
    let mut supervisor = fixture.open();
    fixture.arm(&mut supervisor, 1, host, grant, demand);
    for latency in [edge + 1, edge, edge + 1] {
        fixture.advance(host.interval);
        fixture.edit(|state| state.sample.latency = latency);
        assert_eq!(supervisor.poll().unwrap(), None);
    }
    fixture.advance(host.interval);
    assert_eq!(supervisor.poll().unwrap(), Some(Outcome::Baseline));

    // Products near u64::MAX still use an exact integer comparison.
    let huge = Profile {
        baseline: u64::MAX - u64::MAX / 10,
        caps: Caps {
            latency: u64::MAX,
            ..host.caps
        },
        ..host
    };
    let grant = Grant {
        caps: Caps {
            latency: u64::MAX,
            ..grant.caps
        },
        ..grant
    };
    let edge = (u128::from(huge.baseline) * 105 / 100) as u64;
    let fixture = Fixture::new(huge);
    let mut supervisor = fixture.open();
    fixture.arm(&mut supervisor, 1, huge, grant, demand);
    for (latency, outcome) in [
        (edge, None),
        (edge + 1, None),
        (edge + 1, Some(Outcome::Baseline)),
    ] {
        fixture.advance(1);
        fixture.edit(|state| state.sample.latency = latency);
        assert_eq!(supervisor.poll().unwrap(), outcome);
    }
}

fn run_to(fixture: &Fixture, supervisor: &mut Supervisor<Mock>, host: Profile, end: u64) {
    while fixture.time() < end {
        fixture.at((fixture.time() + host.interval).min(end));
        assert_eq!(supervisor.poll().unwrap(), None);
    }
}

fn deadlines(host: Profile, grant: Grant, demand: Demand) {
    let fixture = Fixture::new(host);
    let mut supervisor = fixture.open();
    let check = fixture.precheck(1, host, grant, demand, host.precheck);
    fixture.edit(|state| {
        state.sample_at = Some(state.at);
        state.jump_after_clock_read = Some(state.at + demand.elapsed - host.drain);
    });
    assert_eq!(supervisor.start(check).unwrap(), Some(Outcome::Deadline));
    assert_eq!(fixture.state.borrow().grant_balance, u64::MAX);
    assert_eq!(fixture.state.borrow().launches, 0);
    fixture.stopped(1, 0, Outcome::Deadline);

    let fixture = Fixture::new(host);
    let mut supervisor = fixture.open();
    fixture.edit(|state| state.launch_time = demand.elapsed);
    let check = fixture.precheck(1, host, grant, demand, host.precheck);
    assert_eq!(supervisor.start(check).unwrap(), Some(Outcome::Deadline));
    assert!(fixture.state.borrow().forced);
    fixture.stopped(1, 0, Outcome::Deadline);
    assert_eq!(
        supervisor.used(host.caps.rolling.span).unwrap(),
        demand.elapsed
    );

    for offset in [-1, 0, 1] {
        let fixture = Fixture::new(host);
        let mut supervisor = fixture.open();
        fixture.arm(&mut supervisor, 1, host, grant, demand);
        let plan = fixture.state.borrow().armed.unwrap();
        assert_eq!(plan.end - plan.start, demand.elapsed);
        assert_eq!(plan.end - plan.run_until, host.drain);
        run_to(&fixture, &mut supervisor, host, plan.run_until - 2);
        fixture.at(plan.run_until.checked_add_signed(offset).unwrap());
        assert_eq!(
            supervisor.poll().unwrap(),
            (offset >= 0).then_some(Outcome::Deadline)
        );
    }
    for offset in [-1, 0, 1] {
        let fixture = Fixture::new(host);
        let mut supervisor = fixture.open();
        fixture.arm(&mut supervisor, 1, host, grant, demand);
        let plan = fixture.state.borrow().armed.unwrap();
        // The watchdog remains effective without a policy poll.
        fixture.at(plan.end.checked_add_signed(offset).unwrap());
        assert_eq!(fixture.state.borrow().forced, offset >= 0);
        assert_eq!(
            fixture.state.borrow().members,
            if offset < 0 { 0b11 } else { 0 }
        );
        assert_eq!(supervisor.poll().unwrap(), Some(Outcome::Deadline));
        assert_eq!(
            supervisor.used(host.caps.rolling.span).unwrap(),
            demand.elapsed
        );
    }

    for offset in [-1, 0, 1] {
        let host = Profile {
            drain: host.interval / 2,
            ..host
        };
        let fixture = Fixture::new(host);
        let mut supervisor = fixture.open();
        fixture.arm(&mut supervisor, 1, host, grant, demand);
        let plan = fixture.state.borrow().armed.unwrap();
        run_to(&fixture, &mut supervisor, host, plan.run_until - 4);
        fixture.edit(|state| {
            state.done = true;
            state.drain = (host.drain + 1).checked_add_signed(offset).unwrap();
        });
        let cause = if offset < 0 {
            Outcome::Complete
        } else {
            Outcome::Deadline
        };
        assert_eq!(supervisor.poll().unwrap(), Some(cause));
        assert_eq!(fixture.time(), plan.end.checked_add_signed(offset).unwrap());
    }

    let fixture = Fixture::new(host);
    let mut supervisor = fixture.open();
    fixture.arm(&mut supervisor, 1, host, grant, demand);
    let plan = fixture.state.borrow().armed.unwrap();
    fixture.edit(|state| state.done = true);
    assert_eq!(supervisor.poll().unwrap(), Some(Outcome::Complete));
    fixture.stopped(1, 0b11, Outcome::Complete);
    assert_eq!(supervisor.used(host.caps.rolling.span).unwrap(), 2 + 3 + 4);
    assert_eq!(fixture.time() - plan.start, 2 + 3 + 4);

    let fixture = Fixture::new(host);
    let mut supervisor = fixture.open();
    fixture.arm(&mut supervisor, 1, host, grant, demand);
    fixture.edit(|state| {
        state.done = true;
        state.drain_fault = true;
    });
    assert_eq!(supervisor.poll().unwrap(), Some(Outcome::Alert));
    assert_eq!(fixture.state.borrow().members, 0);
}

fn rolling(host: Profile, grant: Grant, demand: Demand) {
    let rolling = host.caps.rolling;
    let full_jobs = rolling.elapsed / demand.elapsed;
    for from_grant in [false, true] {
        for extra in [-1, 0, 1] {
            let fixture = Fixture::new(host);
            let mut supervisor = fixture.open();
            for window in 1..full_jobs {
                fixture.arm(&mut supervisor, window, host, grant, demand);
                let plan = fixture.state.borrow().armed.unwrap();
                fixture.at(plan.end);
                assert_eq!(supervisor.poll().unwrap(), Some(Outcome::Deadline));
                assert_eq!(
                    supervisor.used(rolling.span).unwrap(),
                    window * demand.elapsed
                );
            }
            let spent = supervisor.used(rolling.span).unwrap();
            let measured = spent / (full_jobs - 1);
            assert_eq!(measured, demand.elapsed);
            assert_eq!(spent + measured, rolling.elapsed);
            drop(supervisor);
            let mut supervisor = fixture.open();
            assert_eq!(supervisor.used(rolling.span).unwrap(), spent);

            let supply = (spent + measured).checked_add_signed(extra).unwrap();
            let lower = Rolling {
                elapsed: supply,
                ..rolling
            };
            let (host, grant) = if from_grant {
                (
                    host,
                    Grant {
                        caps: Caps {
                            rolling: lower,
                            ..grant.caps
                        },
                        ..grant
                    },
                )
            } else {
                (
                    Profile {
                        caps: Caps {
                            rolling: lower,
                            ..host.caps
                        },
                        ..host
                    },
                    grant,
                )
            };
            let check = fixture.precheck(full_jobs, host, grant, demand, host.precheck);
            let result = supervisor.start(check);
            if extra < 0 {
                assert!(matches!(result, Err(Error::Limit(Limit::Rolling))));
                assert_eq!(fixture.state.borrow().launches as u64, full_jobs - 1);
            } else {
                assert_eq!(result.unwrap(), None);
                let plan = fixture.state.borrow().armed.unwrap();
                assert_eq!(plan.demand, demand);
                fixture.at(plan.end);
                assert_eq!(supervisor.poll().unwrap(), Some(Outcome::Deadline));
                assert_eq!(supervisor.used(rolling.span).unwrap(), rolling.elapsed);
            }
        }
    }

    let fixture = Fixture::new(host);
    let mut supervisor = fixture.open();
    fixture.arm(&mut supervisor, 1, host, grant, demand);
    let plan = fixture.state.borrow().armed.unwrap();
    fixture.at(plan.end);
    assert_eq!(supervisor.poll().unwrap(), Some(Outcome::Deadline));
    let incurred = supervisor.used(rolling.span).unwrap();
    drop(supervisor);
    let supervisor = fixture.open();
    for (boundary, want) in [
        (plan.start + rolling.span, incurred),
        (plan.end + rolling.span, 0),
    ] {
        for offset in [-1, 0, 1] {
            fixture.at(boundary.checked_add_signed(offset).unwrap());
            let expected = match (want, offset) {
                (0, -1) => 1,
                (0, _) => 0,
                (_, 1) => incurred - 1,
                _ => incurred,
            };
            assert_eq!(supervisor.used(rolling.span).unwrap(), expected);
        }
    }
    assert_eq!(supervisor.used(0).unwrap(), 0);

    // Prior usage exists at admission but ages out during the next lease.
    let fixture = Fixture::new(host);
    let mut supervisor = fixture.open();
    fixture.arm(&mut supervisor, 1, host, grant, demand);
    let plan = fixture.state.borrow().armed.unwrap();
    fixture.at(plan.end);
    assert_eq!(supervisor.poll().unwrap(), Some(Outcome::Deadline));
    let separate_span = Rolling {
        span: demand.elapsed + 1,
        elapsed: demand.elapsed,
    };
    let grant = Grant {
        caps: Caps {
            rolling: separate_span,
            ..grant.caps
        },
        ..grant
    };
    let check = fixture.precheck(2, host, grant, demand, host.precheck);
    assert!(supervisor.used(separate_span.span).unwrap() > 0);
    assert_eq!(supervisor.start(check).unwrap(), None);
}

fn failure_and_reopen(host: Profile, grant: Grant, demand: Demand) {
    let fixture = Fixture::new(host);
    fixture.edit(|state| state.partial = true);
    let mut supervisor = fixture.open();
    let check = fixture.precheck(1, host, grant, demand, host.precheck);
    assert_eq!(supervisor.start(check).unwrap(), Some(Outcome::StartFailed));
    fixture.stopped(1, 0b01, Outcome::StartFailed);
    let spent = supervisor.used(host.caps.rolling.span).unwrap();
    assert_eq!(spent, 6);
    drop(supervisor);

    let mut supervisor = fixture.open();
    assert_eq!(supervisor.used(host.caps.rolling.span).unwrap(), spent);
    assert_eq!(supervisor.poll().unwrap(), None);
    assert_eq!(supervisor.recover().unwrap(), None);
    let same = fixture.precheck(1, host, grant, demand, host.precheck);
    assert!(matches!(supervisor.start(same), Err(Error::Clearance)));
    fixture.edit(|state| state.partial = false);
    fixture.arm(&mut supervisor, 2, host, grant, demand);
    let plan = fixture.state.borrow().armed.unwrap();
    fixture.edit(|state| {
        state.missing = true;
        state.cleanup_blocked = true;
    });
    assert!(matches!(supervisor.poll(), Err(Error::CleanupPending)));
    assert_eq!(fixture.state.borrow().members, 0b11);
    drop(supervisor);
    // A torn final frame cannot resolve the persisted start.
    let mut file = fixture.file();
    file.seek(SeekFrom::End(0)).unwrap();
    let good = file.stream_position().unwrap();
    file.write_all(&[0xAA; 9]).unwrap();
    file.sync_all().unwrap();
    drop(file);
    let mut supervisor = fixture.open();
    assert_eq!(fixture.file().metadata().unwrap().len(), good);
    assert!(matches!(supervisor.poll(), Err(Error::CleanupPending)));
    assert!(matches!(supervisor.recover(), Err(Error::CleanupPending)));
    fixture.edit(|state| state.missing = false);
    let fresh = fixture.precheck(3, host, grant, demand, 0);
    assert!(matches!(supervisor.start(fresh), Err(Error::Busy)));
    fixture.at(plan.end);
    fixture.edit(|state| state.cleanup_blocked = false);
    assert_eq!(supervisor.recover().unwrap(), Some(Outcome::Interrupted));
    fixture.stopped(2, 0b11, Outcome::Missing);
    assert_eq!(
        supervisor.used(host.caps.rolling.span).unwrap(),
        spent + demand.elapsed
    );
    drop(supervisor);

    assert!(matches!(
        Ledger::open(fixture.file(), [2; 16]),
        Err(Error::Storage(error)) if error.kind() == io::ErrorKind::InvalidData
    ));
    let mut supervisor = fixture.open();
    assert_eq!(
        supervisor.used(host.caps.rolling.span).unwrap(),
        spent + demand.elapsed
    );
    assert_eq!(supervisor.recover().unwrap(), None);
    let resumed = fixture.precheck(2, host, grant, demand, host.precheck);
    assert!(matches!(supervisor.start(resumed), Err(Error::Clearance)));
    fixture.arm(&mut supervisor, 3, host, grant, demand);
    assert_eq!(fixture.state.borrow().launches, 3);
    drop(supervisor);
    fixture.stopped(3, 0b11, Outcome::Interrupted);

    // Reopen fails closed on a mutated complete frame.
    let mut bytes = fs::read(&fixture.path).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    fs::write(&fixture.path, bytes).unwrap();
    assert!(matches!(
        Ledger::open(fixture.file(), DOMAIN),
        Err(Error::Storage(error)) if error.kind() == io::ErrorKind::InvalidData
    ));
}

fn protected_balance(host: Profile, grant: Grant, demand: Demand) {
    // The precheck receives the verified surplus. Another ordinary effect
    // can use part of it before startup, so the runner rechecks at arm.
    let protected = demand.elapsed / 2;
    let grant = Grant {
        unprotected_elapsed: demand.elapsed,
        ..grant
    };
    for delta in [-1, 0, 1] {
        let fixture = Fixture::new(host);
        let mut supervisor = fixture.open();
        let check = fixture.precheck(1, host, grant, demand, host.precheck);
        let available = (protected + demand.elapsed)
            .checked_add_signed(delta)
            .unwrap();
        fixture.edit(|state| {
            state.grant_balance = available;
            state.protected_opening = protected;
        });
        let result = supervisor.start(check).unwrap();
        if delta < 0 {
            assert_eq!(result, Some(Outcome::StartFailed));
            assert_eq!(fixture.state.borrow().launches, 0);
            assert_eq!(fixture.state.borrow().grant_balance, available);
        } else {
            assert_eq!(result, None);
            assert_eq!(fixture.state.borrow().launches, 1);
            assert_eq!(
                fixture.state.borrow().grant_balance,
                available - demand.elapsed
            );
        }
        drop(supervisor);
        let mut supervisor = fixture.open();
        assert_eq!(supervisor.recover().unwrap(), None);
        assert_eq!(fixture.state.borrow().protected_opening, protected);
        assert!(fixture.state.borrow().grant_balance >= protected);
    }
}

fn clock_bounds(host: Profile, grant: Grant, demand: Demand) {
    let fixture = Fixture::new(host);
    let mut supervisor = fixture.open();
    let at = u64::MAX - demand.elapsed;
    fixture.at(at - host.precheck);
    let check = fixture.precheck(1, host, grant, demand, host.precheck + 1);
    assert!(matches!(supervisor.start(check), Err(Error::Overflow)));
    assert_eq!(fixture.state.borrow().launches, 0);
    fixture.at(at - host.precheck);
    let check = fixture.precheck(1, host, grant, demand, host.precheck);
    assert_eq!(supervisor.start(check).unwrap(), None);
    assert_eq!(fixture.state.borrow().armed.unwrap().end, u64::MAX);
    assert_eq!(supervisor.recover().unwrap(), Some(Outcome::Interrupted));
    let floor = fixture.time();
    drop(supervisor);

    let supervisor = fixture.open();
    for at in [floor - 1, floor, floor + 1] {
        fixture.at(at);
        let used = supervisor.used(host.caps.rolling.span);
        if at < floor {
            assert!(matches!(used, Err(Error::Unsafe(Outcome::Clock))));
        } else {
            assert_eq!(used.unwrap(), 6);
        }
    }
}

#[test]
fn pilot_lease_telemetry_stop() {
    for large in [false, true] {
        let (host, grant, demand) = profile(large);
        limits(host, grant, demand);
        precheck_bounds(host, grant, demand);
        telemetry_stops(host, grant, demand);
        baseline(host, grant, demand);
        deadlines(host, grant, demand);
        rolling(host, grant, demand);
        failure_and_reopen(host, grant, demand);
        protected_balance(host, grant, demand);
        clock_bounds(host, grant, demand);
    }
}
