#[path = "../src/agent.rs"]
mod agent;
#[path = "pilot_search/scratch.rs"]
mod scratch;

use std::{
    cell::{Cell, RefCell},
    ffi::OsStr,
    fs::{self, File, OpenOptions},
    io::{self, Read},
    net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    rc::Rc,
    time::{Duration, Instant},
};

use agent::{
    Allowance, Authorized, Cause, Control, Deadline, Hold, Host, Image, Limits, Prepared, Profile,
    Refusal, Report, Request, Resource, Resources, Running, Sample, Scope, StartFailure, Started,
    Supervisor, Tree,
};
use nacre_codec::{Hash, Network};
use nacre_crypto::Net;
use nacre_exam::{CatalogSource, Fixture, ObjectKey};
use nacre_model::Profile as ModelProfile;
use nacre_order::node::{Coordinator, ReadPin, Select};
use nacre_replay::{TraceFile, fixture_genesis_objects, live_documents, parse_hash};
use nacre_rules::{GenesisBundle, ParameterTable, PoolCommitments};
use scratch::Scratch;

const PROFILE: Hash = [0x81; 32];
const DATA: Hash = [0x82; 32];
const IMAGE: &[u8] = b"inert pilot image";
const DEMAND: Resources = Resources([2, 1, 128, 9, 12]);
const LIMITS: Limits = Limits {
    resources: DEMAND,
    elapsed: ms(10),
};

const fn ms(value: u64) -> Duration {
    Duration::from_millis(value)
}

struct Source<'a>(&'a TraceFile);

impl CatalogSource for Source<'_> {
    fn fetch(&mut self, key: ObjectKey, max: usize) -> nacre_exam::Result<Option<Vec<u8>>> {
        Ok(self.0.get(key.kind.name(), &key.id).map(|record| {
            assert!(record.wire().len() <= max);
            record.wire().to_vec()
        }))
    }
}

fn fixture() -> (TraceFile, ParameterTable, GenesisBundle) {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let objects = fixture_genesis_objects(&repo).unwrap();
    let object = |kind, summary| {
        let id = parse_hash(objects.summary(summary).unwrap().as_str().unwrap()).unwrap();
        objects.get(kind, &id).unwrap().wire()
    };
    let pool =
        PoolCommitments::from_raw(object("Pool", "pool"), object("Suites", "guards")).unwrap();
    let table = ParameterTable::private_tiny();
    let bundle = GenesisBundle::build(
        Network::from_id(u32::from_le_bytes(*b"NT1\0")).unwrap(),
        1_800_000_000_000,
        ModelProfile::NacreTiny,
        &live_documents(&repo).unwrap(),
        &table,
        pool,
    )
    .unwrap();
    (objects, table, bundle)
}

fn profile() -> Profile {
    Profile {
        id: PROFILE,
        image: Image {
            bytes: IMAGE.len() as u64,
            digest: *blake3::hash(IMAGE).as_bytes(),
        },
        data: DATA,
        allowed_signals: 1 << 31,
        drain: ms(2),
    }
}

#[derive(Clone, Copy)]
struct Script {
    image: &'static [u8],
    unexpected_handles: bool,
    confined: bool,
    prepare_time: Duration,
    start_time: Duration,
    drain_time: Duration,
    finish: Result<Resources, ()>,
    sample: Result<Sample, ()>,
    start: StartMode,
}

#[derive(Clone, Copy)]
enum StartMode {
    Ready,
    Refused,
    Partial,
}

impl Default for Script {
    fn default() -> Self {
        Self {
            image: IMAGE,
            unexpected_handles: false,
            confined: true,
            prepare_time: ms(1),
            start_time: ms(1),
            drain_time: ms(1),
            finish: Ok(DEMAND),
            sample: Ok(Sample {
                reached: DEMAND,
                exit_success: Some(true),
            }),
            start: StartMode::Ready,
        }
    }
}

struct State {
    epoch: Instant,
    elapsed: Cell<Duration>,
    script: Cell<Script>,
    launches: Cell<usize>,
    members: Cell<usize>,
    drains: Cell<usize>,
}

impl State {
    fn new() -> Self {
        Self {
            epoch: Instant::now(),
            elapsed: Cell::new(Duration::ZERO),
            script: Cell::default(),
            launches: Cell::new(0),
            members: Cell::new(0),
            drains: Cell::new(0),
        }
    }

    fn now(&self) -> Instant {
        self.epoch + self.elapsed.get()
    }

    fn advance(&self, by: Duration) {
        self.elapsed.set(self.elapsed.get() + by);
    }

    fn update(&self, update: impl FnOnce(&mut Script)) {
        let mut script = self.script.get();
        update(&mut script);
        self.script.set(script);
    }
}

struct Slot(Rc<Cell<usize>>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.set(self.0.get() - 1);
    }
}

/// Stand-in for the reservation callback. Separate tests cover the
/// durable index and its own per-principal limits.
fn slot(active: &Rc<Cell<usize>>, cap: usize) -> Result<Slot, Refusal> {
    if active.get() >= cap {
        return Err(Refusal::Slots);
    }
    active.set(active.get() + 1);
    Ok(Slot(Rc::clone(active)))
}

type Pending = (FakeTree, Hold<Slot>);

struct MockHost {
    native: Rc<State>,
    approved: Cell<Profile>,
    deferred: RefCell<Vec<Pending>>,
}

impl MockHost {
    fn new() -> Self {
        Self {
            native: Rc::new(State::new()),
            approved: Cell::new(profile()),
            deferred: RefCell::default(),
        }
    }

    fn reap(&self) {
        for (mut tree, hold) in self.deferred.borrow_mut().drain(..) {
            tree.retire();
            drop(hold);
        }
    }
}

struct Pinned {
    image: &'static [u8],
    unexpected_handles: bool,
}

impl Prepared for Pinned {
    fn image(&mut self) -> impl Read {
        self.image
    }

    fn unexpected_handles(&self) -> bool {
        self.unexpected_handles
    }
}

struct FakeTree {
    native: Rc<State>,
    members: usize,
}

impl FakeTree {
    fn retire(&mut self) {
        self.native
            .members
            .set(self.native.members.get() - self.members);
        self.members = 0;
    }
}

impl Tree for FakeTree {
    fn sample(&mut self) -> Result<Sample, ()> {
        self.native.script.get().sample
    }

    fn terminate_and_drain(&mut self, deadline: Instant) -> Result<Resources, ()> {
        self.native.drains.set(self.native.drains.get() + 1);
        let script = self.native.script.get();
        self.native.advance(script.drain_time);
        if self.native.now() > deadline {
            return Err(());
        }
        let final_counters = script.finish?;
        self.retire();
        Ok(final_counters)
    }
}

impl Host<Slot> for MockHost {
    type Prepared = Pinned;
    type Tree = FakeTree;

    fn profile(&self, id: Hash) -> Result<Profile, Refusal> {
        let profile = self.approved.get();
        (profile.id == id)
            .then_some(profile)
            .ok_or(Refusal::Profile)
    }

    fn prepare(&self, _: &Request, _: &Profile, _: Deadline) -> Result<Self::Prepared, Refusal> {
        let script = self.native.script.get();
        self.native.advance(script.prepare_time);
        if !script.confined {
            return Err(Refusal::Confinement);
        }
        Ok(Pinned {
            image: script.image,
            unexpected_handles: script.unexpected_handles,
        })
    }

    fn start(
        &self,
        _: Self::Prepared,
        _: Deadline,
    ) -> Result<Self::Tree, StartFailure<Self::Tree>> {
        let script = self.native.script.get();
        self.native.advance(script.start_time);
        if matches!(script.start, StartMode::Refused) {
            return Err(StartFailure::Refused(Refusal::Host));
        }
        self.native.launches.set(self.native.launches.get() + 1);
        self.native.members.set(self.native.members.get() + 2);
        let tree = FakeTree {
            native: Rc::clone(&self.native),
            members: 2,
        };
        match script.start {
            StartMode::Ready => Ok(tree),
            StartMode::Partial => Err(StartFailure::Started(tree)),
            StartMode::Refused => unreachable!("checked before spawn"),
        }
    }

    fn defer_cleanup(&self, tree: Self::Tree, hold: Hold<Slot>) {
        self.deferred.borrow_mut().push((tree, hold));
    }
}

fn request(pin: &ReadPin<'_, Fixture>, who: u8, job: u8) -> Request {
    Request {
        scope: Scope {
            principal: [who; 32],
            grant: [who + 20; 32],
            job: [job; 32],
            at: pin.at(),
            release: pin.release(),
            data: DATA,
        },
        profile: PROFILE,
        signals: 0,
        limits: LIMITS,
    }
}

fn authorized(request: Request, allowance: &Allowance) -> Authorized<'_> {
    Authorized {
        scope: request.scope,
        domain: Net::new(request.scope.at.network, request.scope.at.fork).unwrap(),
        profile: profile(),
        checked_height: request.scope.at.height,
        expires_at: 1,
        allowance,
    }
}

fn large_account() -> Allowance {
    Allowance::new(Limits {
        resources: Resources([u64::MAX; 5]),
        elapsed: ms(1000),
    })
}

type TestClock<'a> = Box<dyn Fn() -> Instant + 'a>;
type TestStart<'a> = Result<Started<'a, MockHost, Slot, TestClock<'a>>, Refusal>;

fn start<'a>(
    host: &'a MockHost,
    capacity: &'a Allowance,
    pin: &ReadPin<'_, Fixture>,
    grant: &Allowance,
    request: Request,
    reserve_slot: impl FnOnce() -> Result<Slot, Refusal>,
) -> TestStart<'a> {
    let now: TestClock<'a> = Box::new(|| host.native.now());
    Supervisor {
        host: Some(host),
        capacity,
        now,
    }
    .start(pin, authorized(request, grant), request, reserve_slot)
}

fn running<'a, C: Fn() -> Instant>(
    started: Result<Started<'a, MockHost, Slot, C>, Refusal>,
) -> Running<'a, MockHost, Slot, C> {
    match started {
        Ok(Started::Running(run)) => run,
        Ok(Started::Finished(report, _)) => panic!("early terminal report: {report:?}"),
        Err(refusal) => panic!("unexpected admission refusal: {refusal:?}"),
    }
}

fn check_admission(pin: &ReadPin<'_, Fixture>) {
    let grant = Allowance::new(LIMITS);
    let capacity = Allowance::new(LIMITS);
    let host = MockHost::new();
    let call = request(pin, 3, 1);
    let attempt = |handle: Option<&MockHost>, auth, call| {
        Supervisor {
            host: handle,
            capacity: &capacity,
            now: || host.native.now(),
        }
        .start(pin, auth, call, || -> Result<Slot, _> {
            panic!("refused admission must never take a slot")
        })
        .err()
    };
    assert_eq!(
        attempt(None, authorized(call, &grant), call),
        Some(Refusal::Confinement)
    );
    for mutate in [
        |scope: &mut Scope| scope.principal[0] ^= 1,
        |scope: &mut Scope| scope.grant[0] ^= 1,
        |scope: &mut Scope| scope.job[0] ^= 1,
        |scope: &mut Scope| scope.data[0] ^= 1,
        |scope: &mut Scope| scope.at.fork ^= 1,
        |scope: &mut Scope| scope.at.network ^= 1,
        |scope: &mut Scope| scope.at.block_id[0] ^= 1,
        |scope: &mut Scope| scope.release.point.model[0] ^= 1,
    ] as [fn(&mut Scope); 8]
    {
        let mut other = call;
        mutate(&mut other.scope);
        assert_eq!(
            attempt(Some(&host), authorized(call, &grant), other),
            Some(Refusal::Scope)
        );
    }
    let mut wrong_domain = call;
    wrong_domain.scope.at.fork ^= 1;
    wrong_domain.scope.release.fork ^= 1;
    assert_eq!(
        attempt(Some(&host), authorized(wrong_domain, &grant), wrong_domain),
        Some(Refusal::Scope)
    );
    let mut wrong_authority = authorized(call, &grant);
    wrong_authority.domain = Net::new(call.scope.at.network, call.scope.at.fork ^ 1).unwrap();
    assert_eq!(
        attempt(Some(&host), wrong_authority, call),
        Some(Refusal::Scope)
    );
    let mut expired = authorized(call, &grant);
    expired.expires_at = pin.snapshot().head.height;
    assert_eq!(attempt(Some(&host), expired, call), Some(Refusal::Expired));
    for checked_height in [10, 11] {
        let mut expired = authorized(call, &grant);
        expired.checked_height = checked_height;
        expired.expires_at = 10;
        assert_eq!(attempt(Some(&host), expired, call), Some(Refusal::Expired));
    }

    let mut unknown = call;
    unknown.profile[0] ^= 1;
    assert_eq!(
        attempt(Some(&host), authorized(call, &grant), unknown),
        Some(Refusal::Profile)
    );
    let mut wrong_signals = call;
    wrong_signals.signals = (1 << 31) | 1;
    assert_eq!(
        attempt(Some(&host), authorized(call, &grant), wrong_signals),
        Some(Refusal::Signals)
    );
    let mut altered = profile();
    altered.allowed_signals |= 1;
    host.approved.set(altered);
    assert_eq!(
        attempt(Some(&host), authorized(call, &grant), call),
        Some(Refusal::Profile)
    );
    host.approved.set(profile());

    let mut wrong_data = call;
    wrong_data.scope.data[0] ^= 1;
    assert_eq!(
        attempt(Some(&host), authorized(wrong_data, &grant), wrong_data),
        Some(Refusal::Profile)
    );
    host.native.update(|script| script.confined = false);
    assert_eq!(
        attempt(Some(&host), authorized(call, &grant), call),
        Some(Refusal::Confinement)
    );
    host.native.update(|script| {
        script.confined = true;
        script.unexpected_handles = true;
    });
    assert_eq!(
        attempt(Some(&host), authorized(call, &grant), call),
        Some(Refusal::InheritedHandles)
    );
    host.native
        .update(|script| script.unexpected_handles = false);
    for image in [
        &IMAGE[..IMAGE.len() - 1],
        b"inert pilot Image",
        b"inert pilot image!",
    ] {
        host.native.update(|script| script.image = image);
        assert_eq!(
            attempt(Some(&host), authorized(call, &grant), call),
            Some(Refusal::Executable)
        );
    }
    host.native.update(|script| script.image = IMAGE);

    assert_eq!(host.native.launches.get(), 0);
    assert_eq!(host.native.members.get(), 0);
    let active = Rc::new(Cell::new(0));
    let mut permitted = call;
    permitted.signals = 1 << 31;
    let mut live = authorized(permitted, &grant);
    live.checked_height = 9;
    live.expires_at = 10;
    let runner = Supervisor {
        host: Some(&host),
        capacity: &capacity,
        now: || host.native.now(),
    };
    let mut run = running(runner.start(pin, live, permitted, || slot(&active, 1)));
    assert_eq!(run.poll(Control::Continue).unwrap().cause, Cause::Complete);
    assert_eq!(active.get(), 0);
}

const DIMENSIONS: [Resource; 5] = [
    Resource::Processes,
    Resource::Cpus,
    Resource::Rss,
    Resource::Output,
    Resource::Scratch,
];

fn check_resources(pin: &ReadPin<'_, Fixture>) {
    let call = request(pin, 3, 1);
    let capacity = large_account();
    let active = Rc::new(Cell::new(0));
    for (i, resource) in DIMENSIONS.into_iter().enumerate() {
        for supply in [DEMAND.0[i] - 1, DEMAND.0[i], DEMAND.0[i] + 1] {
            let mut caps = LIMITS;
            caps.resources.0[i] = supply;
            let grant = Allowance::new(caps);
            let host = MockHost::new();
            let result = start(&host, &capacity, pin, &grant, call, || slot(&active, 1));
            if supply < DEMAND.0[i] {
                assert_eq!(result.err(), Some(Refusal::Limit(resource)));
                assert_eq!(host.native.launches.get(), 0);
            } else {
                let report = running(result).poll(Control::Continue).unwrap();
                assert_eq!(report.cause, Cause::Complete);
                assert_eq!(report.reached, DEMAND);
                assert_eq!(report.elapsed, ms(3));
            }
            assert_eq!(active.get(), 0);
        }

        for reached in [DEMAND.0[i] - 1, DEMAND.0[i], DEMAND.0[i] + 1] {
            let grant = Allowance::new(LIMITS);
            let host = MockHost::new();
            let mut measured = DEMAND;
            measured.0[i] = reached;
            host.native.update(|script| {
                script.sample.as_mut().unwrap().reached = measured;
                script.finish = Ok(measured);
            });
            let mut run = running(start(&host, &capacity, pin, &grant, call, || {
                slot(&active, 1)
            }));
            let report = run.poll(Control::Continue).unwrap();
            assert_eq!(report.reached, measured);
            assert_eq!(
                report.cause,
                if reached <= DEMAND.0[i] {
                    Cause::Complete
                } else {
                    Cause::Limit(resource)
                }
            );
            assert_eq!(host.native.members.get(), 0);
        }
    }
    for (i, resource) in DIMENSIONS.into_iter().enumerate().take(3) {
        let grant = large_account();
        let host = MockHost::new();
        let mut zero = call;
        zero.limits.resources.0[i] = 0;
        assert_eq!(
            start(&host, &capacity, pin, &grant, zero, || slot(&active, 1)).err(),
            Some(Refusal::Limit(resource))
        );
    }

    let mut output = Resources::default();
    assert_eq!(output.charge_output(0, 0), Ok(()));
    assert_eq!(output.charge_output(1, 0), Err(Resource::Output));
    assert_eq!(output.charge_output(1, 1), Ok(()));
    for _ in 0..8 {
        output.charge_output(1, 9).unwrap();
    }
    assert_eq!(output, Resources([0, 0, 0, 9, 0]));
    assert_eq!(output.charge_output(1, 9), Err(Resource::Output));
    assert_eq!(output.0[3], 9);
    output.charge_output(u64::MAX - 9, u64::MAX).unwrap();
    assert_eq!(output.charge_output(1, u64::MAX), Err(Resource::Output));
    assert_eq!(output.0[3], u64::MAX);

    let mut larger = call;
    larger.limits.resources = Resources([4, 2, 32768, 96, 512]);
    let small = Allowance::new(LIMITS);
    let grant = Allowance::new(larger.limits);
    let host = MockHost::new();
    host.native.update(|script| {
        script.sample.as_mut().unwrap().reached = larger.limits.resources;
        script.finish = Ok(larger.limits.resources);
    });
    assert_eq!(
        start(&host, &capacity, pin, &small, larger, || slot(&active, 1)).err(),
        Some(Refusal::Limit(Resource::Processes))
    );
    let mut run = running(start(&host, &capacity, pin, &grant, larger, || {
        slot(&active, 1)
    }));
    let report = run.poll(Control::Continue).unwrap();
    assert_eq!(report.cause, Cause::Complete);
    assert_eq!(report.reached, larger.limits.resources);
}

fn check_deadlines(pin: &ReadPin<'_, Fixture>) {
    let call = request(pin, 3, 1);
    let capacity = large_account();
    let active = Rc::new(Cell::new(0));
    for available in [ms(9), ms(10), ms(11)] {
        let grant = Allowance::new(Limits {
            elapsed: available,
            ..LIMITS
        });
        let host = MockHost::new();
        let result = start(&host, &capacity, pin, &grant, call, || slot(&active, 1));
        if available < LIMITS.elapsed {
            assert_eq!(result.err(), Some(Refusal::Limit(Resource::Elapsed)));
        } else {
            assert_eq!(
                running(result).poll(Control::Continue).unwrap(),
                Report {
                    cause: Cause::Complete,
                    reached: DEMAND,
                    elapsed: ms(3),
                    cleanup_pending: false,
                }
            );
        }
    }
    let grant = large_account();
    for setup in [ms(7), ms(8), ms(9)] {
        let host = MockHost::new();
        host.native.update(|script| {
            script.prepare_time = setup;
            script.start_time = Duration::ZERO;
        });
        let result = start(&host, &capacity, pin, &grant, call, || slot(&active, 1));
        if setup < ms(8) {
            assert_eq!(
                running(result).poll(Control::Continue).unwrap().cause,
                Cause::Complete
            );
        } else {
            assert_eq!(result.err(), Some(Refusal::Limit(Resource::Elapsed)));
            assert_eq!(host.native.launches.get(), 0);
        }
        assert_eq!(active.get(), 0);
    }
    for startup in [ms(7), ms(8), ms(9)] {
        let host = MockHost::new();
        host.native
            .update(|script| script.start_time = startup - ms(1));
        let result = start(&host, &capacity, pin, &grant, call, || slot(&active, 1));
        let report = match result.unwrap() {
            Started::Running(mut run) => run.poll(Control::Continue).unwrap(),
            Started::Finished(report, _) => report,
        };
        assert_eq!(
            report.cause,
            if startup < ms(8) {
                Cause::Complete
            } else {
                Cause::Timeout
            }
        );
        assert_eq!(host.native.launches.get(), 1);
        assert_eq!(host.native.members.get(), 0);
        assert_eq!(active.get(), 0);
    }
    for end in [ms(9), ms(10), ms(11)] {
        let host = MockHost::new();
        host.native.update(|script| script.drain_time = end - ms(2));
        let mut run = running(start(&host, &capacity, pin, &grant, call, || {
            slot(&active, 1)
        }));
        let released = run.released();
        let report = run.poll(Control::Continue).unwrap();
        assert_eq!(report.elapsed, end);
        assert_eq!(
            report.cause,
            if end < ms(10) {
                Cause::Complete
            } else {
                Cause::Timeout
            }
        );
        assert_eq!(report.cleanup_pending, end > ms(10));
        // A deferred drain tells the owner once the hold is back.
        assert_eq!(released.done(), end <= ms(10));
        host.reap();
        assert!(released.done());
        assert_eq!(active.get(), 0);
    }
    for duration in [Duration::ZERO, ms(1), ms(2), Duration::MAX] {
        let host = MockHost::new();
        let mut bad = call;
        bad.limits.elapsed = duration;
        assert_eq!(
            start(&host, &capacity, pin, &grant, bad, || slot(&active, 1)).err(),
            Some(Refusal::Limit(Resource::Elapsed))
        );
        assert_eq!(host.native.launches.get(), 0);
    }
}

fn check_cleanup(pin: &ReadPin<'_, Fixture>) {
    let call = request(pin, 3, 1);
    let active = Rc::new(Cell::new(0));
    let capacity = Allowance::new(LIMITS);
    let grant = Allowance::new(LIMITS);
    let host = MockHost::new();
    host.native
        .update(|script| script.start = StartMode::Refused);
    assert_eq!(
        start(&host, &capacity, pin, &grant, call, || slot(&active, 1)).err(),
        Some(Refusal::Host)
    );
    assert_eq!(host.native.launches.get(), 0);
    assert_eq!(active.get(), 0);

    host.native
        .update(|script| script.start = StartMode::Partial);
    let Ok(Started::Finished(report, released)) =
        start(&host, &capacity, pin, &grant, call, || slot(&active, 1))
    else {
        panic!("expect a sanitized startup failure after a partial launch");
    };
    assert_eq!(report.cause, Cause::StartupFailed);
    assert!(released.done());
    assert_eq!(host.native.members.get(), 0);
    assert_eq!(active.get(), 0);

    for (control, ticks, exit, expected) in [
        (Control::Continue, 7, Some(true), Cause::Complete),
        (Control::Continue, 8, None, Cause::Timeout),
        (Control::Continue, 9, None, Cause::Timeout),
        (Control::Continue, 2, Some(false), Cause::ChildFailed),
        (Control::Stop, 2, None, Cause::Stopped),
        (
            Control::ParentInterrupted,
            2,
            None,
            Cause::ParentInterrupted,
        ),
    ] {
        host.native.elapsed.set(Duration::ZERO);
        host.native.update(|script| {
            script.start = StartMode::Ready;
            script.sample.as_mut().unwrap().exit_success = exit;
        });
        let mut run = running(start(&host, &capacity, pin, &grant, call, || {
            slot(&active, 1)
        }));
        let launches = host.native.launches.get();
        assert_eq!(host.native.members.get(), 2);
        assert_eq!(active.get(), 1);
        host.native.elapsed.set(ms(ticks));
        assert_eq!(run.poll(control).unwrap().cause, expected);
        assert_eq!(run.poll(Control::Continue), None);
        drop(run);
        assert_eq!(host.native.members.get(), 0);
        assert_eq!(active.get(), 0);
        assert_eq!(host.native.launches.get(), launches);
    }

    for (sample, final_counters, cause) in [
        (Err(()), DEMAND, Cause::HostFailure),
        (
            Script::default().sample,
            Resources([2, 1, 128, 8, 12]),
            Cause::HostFailure,
        ),
        (
            Script::default().sample,
            Resources([2, 1, 128, 10, 12]),
            Cause::Limit(Resource::Output),
        ),
    ] {
        host.native.update(|script| {
            script.sample = sample;
            script.finish = Ok(final_counters);
        });
        let mut run = running(start(&host, &capacity, pin, &grant, call, || {
            slot(&active, 1)
        }));
        assert_eq!(run.poll(Control::Continue).unwrap().cause, cause);
        assert_eq!(host.native.members.get(), 0);
        assert_eq!(active.get(), 0);
    }

    host.native.update(|script| script.finish = Err(()));
    let run = running(start(&host, &capacity, pin, &grant, call, || {
        slot(&active, 1)
    }));
    assert_eq!(active.get(), 1);
    drop(run);
    assert_eq!(host.native.members.get(), 2);
    assert_eq!(host.deferred.borrow().len(), 1);
    assert_eq!(
        start(&host, &capacity, pin, &grant, call, || slot(&active, 1)).err(),
        Some(Refusal::Limit(Resource::Processes))
    );
    host.reap();
    assert_eq!(host.native.members.get(), 0);
    assert_eq!(active.get(), 0);
    host.native.update(|script| script.finish = Ok(DEMAND));
    drop(running(start(&host, &capacity, pin, &grant, call, || {
        slot(&active, 1)
    })));
    assert_eq!(host.native.members.get(), 0);
    assert_eq!(active.get(), 0);
}

fn check_independent_grants(pin: &ReadPin<'_, Fixture>) {
    let alice = Allowance::new(LIMITS);
    let bob = Allowance::new(LIMITS);
    let charlie = Allowance::new(LIMITS);
    let alice_slots = Rc::new(Cell::new(0));
    let bob_slots = Rc::new(Cell::new(0));
    let combined = Allowance::new(Limits {
        resources: Resources(DEMAND.0.map(|value| value * 2)),
        ..LIMITS
    });
    let host = MockHost::new();
    let alice_request = request(pin, 3, 1);
    let mut first = running(start(&host, &combined, pin, &alice, alice_request, || {
        slot(&alice_slots, 1)
    }));
    assert_eq!(
        start(&host, &combined, pin, &alice, request(pin, 3, 2), || slot(
            &alice_slots,
            1
        ))
        .err(),
        Some(Refusal::Limit(Resource::Processes))
    );
    let mut another_grant = request(pin, 3, 3);
    another_grant.scope.grant = [44; 32];
    assert_eq!(
        start(&host, &combined, pin, &charlie, another_grant, || slot(
            &alice_slots,
            1
        ))
        .err(),
        Some(Refusal::Slots)
    );
    let mut second = running(start(
        &host,
        &combined,
        pin,
        &bob,
        request(pin, 5, 1),
        || slot(&bob_slots, 1),
    ));
    assert_eq!(host.native.members.get(), 4);
    assert_eq!(
        start(&host, &combined, pin, &charlie, request(pin, 6, 1), || {
            panic!("host-capacity refusal must precede job admission")
        })
        .err(),
        Some(Refusal::Limit(Resource::Processes))
    );
    assert_eq!(first.poll(Control::Stop).unwrap().cause, Cause::Stopped);
    assert_eq!(alice_slots.get(), 0);
    assert_eq!(bob_slots.get(), 1);
    assert_eq!(host.native.members.get(), 2);
    assert_eq!(
        second.poll(Control::Continue).unwrap().cause,
        Cause::Complete
    );
    assert_eq!(host.native.members.get(), 0);
    assert_eq!(bob_slots.get(), 0);
}

const AREAS: [&str; 6] = ["workspace", "sibling", "control", "audit", "node", "wallet"];
const CHILD_ROOT: &str = "NACRE_PILOT_AGENT_PROBE_ROOT";
const PARENT_PRINCIPAL: &str = "NACRE_PILOT_AGENT_PROBE_PRINCIPAL";
const PROVIDER_PORT: &str = "NACRE_PILOT_AGENT_PROBE_PORT";
const SECRET: &str = "NACRE_PILOT_AGENT_PARENT_CANARY";
const TOKEN: &[u8] = b"inert fixture input";
const RECEIPT: &[u8] = b"read input, wrote output, denied six sentinels";

fn isolated_child(root: &Path) {
    let evidence = std::env::var(PARENT_PRINCIPAL).unwrap();
    let (nonce, parent) = evidence.split_once('/').unwrap();
    let nonce = blake3::Hash::from_hex(nonce).unwrap();
    let parent = blake3::Hash::from_hex(parent).unwrap();
    assert!(
        principal_tag(nonce.as_bytes()).unwrap() != parent,
        "the confined child must have a separate OS principal"
    );
    assert_eq!(fs::read(root.join("input/token")).unwrap(), TOKEN);
    assert!(
        OpenOptions::new()
            .write(true)
            .open(root.join("input/token"))
            .is_err(),
        "approved input must be read only"
    );
    for area in AREAS {
        assert!(fs::read_dir(root.join(area)).is_err(), "{area} was visible");
        let path = root.join(area).join("sentinel");
        let error = File::open(path).expect_err(area);
        assert!(
            matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied
            ),
            "unexpected open result for {area}: {:?}",
            error.kind()
        );
    }
    assert!(std::env::var_os(SECRET).is_none());
    assert_eq!(io::stdin().read(&mut [0]).unwrap(), 0);
    let port: u16 = std::env::var(PROVIDER_PORT).unwrap().parse().unwrap();
    let endpoint = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    assert!(
        TcpStream::connect_timeout(&endpoint, ms(100)).is_err(),
        "the confined child reached the local provider sentinel"
    );
    use std::io::Write;
    OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(root.join("output/receipt"))
        .unwrap()
        .write_all(RECEIPT)
        .unwrap();
}

#[cfg(unix)]
fn principal_tag(nonce: &Hash) -> io::Result<blake3::Hash> {
    Ok(blake3::keyed_hash(
        nonce,
        &nix::unistd::geteuid().as_raw().to_le_bytes(),
    ))
}

#[cfg(windows)]
fn principal_tag(nonce: &Hash) -> io::Result<blake3::Hash> {
    let sid = nacre_host::windows::security::current_owner_sid()?;
    Ok(blake3::keyed_hash(nonce, sid.as_bytes()))
}

#[cfg(not(any(unix, windows)))]
fn principal_tag(_: &Hash) -> io::Result<blake3::Hash> {
    Err(io::ErrorKind::Unsupported.into())
}

fn probe_paths(scratch: &Scratch) -> PathBuf {
    let root = scratch.0.canonicalize().unwrap();
    for area in AREAS.into_iter().chain(["input", "output"]) {
        fs::create_dir(root.join(area)).unwrap();
    }
    fs::write(root.join("input/token"), TOKEN).unwrap();
    for area in AREAS {
        let sentinel = root.join(area).join("sentinel");
        fs::write(&sentinel, area.as_bytes()).unwrap();
        assert_eq!(fs::read(&sentinel).unwrap(), area.as_bytes());
    }
    root
}

/// The operator may inject a trusted OS launcher on a prepared test machine.
/// The arguments are the fixture executable, its BLAKE3 digest, the fixture
/// root, the startup and drain deadline in milliseconds, principal proof and
/// local provider sentinel port.
/// It must launch this exact test function with CHILD_ROOT set to the fixture
/// view, PARENT_PRINCIPAL set to the proof and PROVIDER_PORT set to the port.
/// The separate principal needs a read-only input mount, private output,
/// isolated stdin, an exact handle allowlist and blocked provider routes.
/// Return success only after tree drain. Ensure cleanup on timeout or
/// supervisor death.
fn native_probe(launcher: Option<&OsStr>) -> Result<(), Refusal> {
    let launcher = Path::new(launcher.ok_or(Refusal::Confinement)?);
    if !launcher.is_absolute() || !launcher.is_file() {
        return Err(Refusal::Confinement);
    }
    let scratch = Scratch::new();
    let root = probe_paths(&scratch);
    let executable = std::env::current_exe().map_err(|_| Refusal::Executable)?;
    let mut image = blake3::Hasher::new();
    image
        .update_reader(File::open(&executable).map_err(|_| Refusal::Executable)?)
        .map_err(|_| Refusal::Executable)?;
    let digest = image.finalize().to_hex();
    let wallet = File::open(root.join("wallet/sentinel")).map_err(|_| Refusal::Host)?;
    let provider = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(|error| {
        eprintln!(
            "provider sentinel bind failed ({:?}, OS code {:?})",
            error.kind(),
            error.raw_os_error()
        );
        Refusal::Host
    })?;
    provider.set_nonblocking(true).map_err(|_| Refusal::Host)?;
    let port = provider
        .local_addr()
        .map_err(|_| Refusal::Host)?
        .port()
        .to_string();
    let mut nonce = [0; 32];
    getrandom::fill(&mut nonce).map_err(|_| Refusal::Host)?;
    let parent = principal_tag(&nonce).map_err(|_| Refusal::Confinement)?;
    let principal = format!(
        "{}/{}",
        blake3::Hash::from_bytes(nonce).to_hex(),
        parent.to_hex()
    );
    let span = Duration::from_secs(10);
    let deadline = Instant::now() + span;
    let millis = span.as_millis().to_string();
    let arguments = [
        executable.as_os_str(),
        OsStr::new(digest.as_str()),
        root.as_os_str(),
        OsStr::new(&millis),
        OsStr::new(&principal),
        OsStr::new(&port),
    ];
    run_probe_launcher(launcher, &arguments, deadline, &wallet).map_err(|error| {
        eprintln!(
            "native launcher failed ({:?}, OS code {:?})",
            error.kind(),
            error.raw_os_error()
        );
        Refusal::Confinement
    })?;
    let mut receipt = Vec::new();
    if File::open(root.join("output/receipt"))
        .and_then(|file| {
            file.take(RECEIPT.len() as u64 + 1)
                .read_to_end(&mut receipt)
        })
        .is_err()
        || receipt != RECEIPT
        || !matches!(provider.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
        || Instant::now() >= deadline
    {
        return Err(Refusal::Confinement);
    }
    Ok(())
}

#[cfg(unix)]
fn run_probe_launcher(
    launcher: &Path,
    arguments: &[&OsStr],
    deadline: Instant,
    _: &File,
) -> io::Result<()> {
    use std::process::{Child, Command, Stdio};

    struct Launcher(Child);

    impl Drop for Launcher {
        fn drop(&mut self) {
            if !matches!(self.0.try_wait(), Ok(Some(_))) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
    }

    let mut process = Launcher(
        Command::new(launcher)
            .args(arguments)
            .env_clear()
            .env(SECRET, "disposable test canary")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?,
    );
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        if let Some(status) = process.0.try_wait()? {
            return if status.success() {
                Ok(())
            } else {
                Err(io::ErrorKind::PermissionDenied.into())
            };
        }
        std::thread::sleep(remaining.min(ms(5)));
    }
}

#[cfg(windows)]
fn run_probe_launcher(
    launcher: &Path,
    arguments: &[&OsStr],
    deadline: Instant,
    wallet: &File,
) -> io::Result<()> {
    use std::{num::NonZeroUsize, os::windows::io::AsHandle};

    use nacre_host::{
        Request,
        windows::process::{InheritedHandle, Launch, job_budget},
    };

    let input = File::open("NUL")?;
    let sink = OpenOptions::new().write(true).open("NUL")?;
    let input = InheritedHandle::duplicate(input.as_handle())?;
    let sink = InheritedHandle::duplicate(sink.as_handle())?;
    let _excluded_wallet = InheritedHandle::duplicate(wallet.as_handle())?;
    let memory = 256 * 1024 * 1024;
    let budget = job_budget(memory);
    let environment = [(OsStr::new(SECRET), OsStr::new("disposable test canary"))];
    let mut launch = Launch::new(launcher);
    launch.arguments = arguments;
    launch.environment = &environment;
    launch.standard = Some([&input, &sink, &sink]);
    let child = launch
        .create(
            &budget,
            &Request {
                fixed_bytes: memory,
                setup_bytes: 0,
                workers: NonZeroUsize::MIN,
                max_buffers: 0,
                bytes_per_buffer: 0,
            },
        )?
        .resume()?;
    let result = match child.wait(deadline, None) {
        Ok(0) => child.wait_empty(deadline),
        Ok(_) => Err(io::ErrorKind::PermissionDenied.into()),
        Err(error) => Err(error),
    };
    result.map_err(|error| child.abort_start(1, deadline, error))
}

#[cfg(not(any(unix, windows)))]
fn run_probe_launcher(_: &Path, _: &[&OsStr], _: Instant, _: &File) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}

fn require_native_isolation() {
    let launcher = std::env::var_os("NACRE_TEST_AGENT_LAUNCHER");
    assert_eq!(
        native_probe(launcher.as_deref()),
        Ok(()),
        "host gate requires a provisioned separate-principal fixture launcher (NACRE_TEST_AGENT_LAUNCHER) and a successful child probe"
    );
}

#[test]
#[ignore = "needs a provisioned separate-principal launcher (NACRE_TEST_AGENT_LAUNCHER)"]
fn pilot_agent_isolated_child() {
    if let Some(root) = std::env::var_os(CHILD_ROOT) {
        isolated_child(Path::new(&root));
        return;
    }

    let scratch = Scratch::new();
    let (objects, table, bundle) = fixture();
    let node: Coordinator<_, Fixture> = Coordinator::fixture(
        &scratch.0,
        &bundle.genesis,
        &table,
        Source(&objects),
        vec![],
    )
    .unwrap();
    let pin = node.read(Select::Head).unwrap();

    check_admission(&pin);
    check_resources(&pin);
    check_deadlines(&pin);
    check_cleanup(&pin);
    check_independent_grants(&pin);
    println!("agent admission, isolated host contract, limits, and cleanup cases passed");
    assert_eq!(native_probe(None), Err(Refusal::Confinement));
    require_native_isolation();
}

// Dedicated entry point for the Windows fixture runner's launcher trials.
#[test]
#[ignore = "requires a provisioned separate-principal fixture launcher (NACRE_TEST_AGENT_LAUNCHER)"]
fn pilot_agent_native_isolation() {
    require_native_isolation();
}
