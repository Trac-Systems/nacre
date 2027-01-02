//! The daemon's `node/sync` follow job (12 §3 steps 1, 2 and 5; 13 §1.1).
//!
//! One job per daemon replays from the checked head and then follows the
//! usable direct peers. The durable retry store keeps saved locators,
//! waiters and verified copies across a crash, and the job record resumes
//! on the next start. Transport waits run outside the admission section.
//! Only coordinator steps take the writer, so reads stay responsive while a
//! peer is slow. Selection stays with the coordinator: greatest checked
//! chainwork, then least raw tip ID. Pages and claims only schedule work.

use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    path::{Path, PathBuf},
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use nacre_codec::Hash;
use nacre_crypto::Net;
use nacre_order::node::{At, Coordinator, Select};
use nacre_p2p::{Hello, StagingQuota, transfer::PART_BYTES};
use serde::{Deserialize, Serialize};

use crate::{
    failure::Failure,
    proofs::sync::{
        self, Archive, Budget, Copies, FetchBudget, Peer,
        retry::{Advance, Attempt, Limits, Retry},
    },
    status::Objects,
};

use super::{
    admit::Admission,
    branch::at_value,
    codec::Value,
    daemon::{Node, object},
    jobs::principal_key,
    manifest::schema::Code,
    network, private,
    roots::Root,
    telemetry::TransportEvent,
};

const JOB_FILE: &str = "job.json";
const JOB_BYTES: u64 = 4096;
/// The follower's folders under storage, one name per path component: the
/// Windows walkers refuse a `/` inside one name.
const FOLLOW_DIR: &str = "follow";
const RETRY_DIR: &str = "retry";
const STAGING_DIR: &str = "staging";
/// Locate page size and the bound on scheduled descendants per candidate.
const PAGE: u16 = 128;
const ANCHORS: usize = 4096;
/// One exchange with a peer: a Locate, Find or one part.
const EXCHANGE: Duration = Duration::from_secs(10);
/// The longest pause between rounds that made no progress.
const MAX_IDLE: Duration = Duration::from_secs(8);
/// Round interval once caught up, or while no peer is usable.
const IDLE: Duration = Duration::from_millis(500);
/// Bound the steps of one round so a stop is observed promptly.
const STEPS: usize = 4096;
/// Bad copies tolerated from one peer in one round before trying another.
const WRONG_COPIES: u32 = 2;
/// Complete rounds without any advertisement before an unfinished candidate
/// is dropped. Its data can no longer arrive from a usable peer.
const UNADVERTISED: u32 = 3;

const LIMITS: Limits = Limits {
    record_bytes: 4 * 1024 * 1024,
    waiters: 256,
    distinct_objects: 256,
    cached_objects: 1024,
    cached_bytes: 256 * 1024 * 1024,
};

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum State {
    Queued,
    Running,
    Paused,
    Cancelled,
    Failed,
}

impl State {
    fn active(self) -> bool {
        matches!(self, Self::Queued | Self::Running | Self::Paused)
    }

    fn label(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Running => "running",
            Self::Paused => "paused",
            Self::Cancelled => "cancelled",
            Self::Failed => "failed",
        }
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Record {
    version: u32,
    id: Hash,
    principal: Hash,
    network: u32,
    fork: u32,
    // Older records inherit the genesis of their data directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    genesis: Option<Hash>,
    state: State,
    done: u64,
    total: u64,
    error: Option<String>,
}

impl Record {
    fn check(&self) -> Result<(), Code> {
        if self.version != 1 || self.done > self.total || Net::new(self.network, self.fork).is_err()
        {
            return Err(Code::Unverified);
        }
        if let Some(error) = &self.error
            && Code::parse(error).is_none()
        {
            return Err(Code::Unverified);
        }
        Ok(())
    }

    fn owned(&self, principal: &str, net: Net, genesis: Hash, id: Hash) -> bool {
        self.id == id && self.principal == principal_key(principal) && self.in_domain(net, genesis)
    }

    fn in_domain(&self, net: Net, genesis: Hash) -> bool {
        self.domain(genesis) == (net.network_id(), net.fork_id(), genesis)
    }

    fn domain(&self, genesis: Hash) -> (u32, u32, Hash) {
        (self.network, self.fork, self.genesis.unwrap_or(genesis))
    }
}

fn domain_file((network, fork, genesis): (u32, u32, Hash)) -> String {
    format!(
        "job-{network:08x}-{fork:08x}-{}.json",
        network::hex(&genesis)
    )
}

/// Live peer progress for checked status. Claims only describe scheduled
/// work. They never move a checked value.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct Live {
    /// The highest point any saved candidate advertises.
    pub(super) claimed: Option<u64>,
    /// A candidate is waiting for bytes no usable peer supplied.
    pub(super) waiting: bool,
    /// Candidates excluded by their owner on authenticated invalidity.
    pub(super) rejected: u64,
    /// Copies whose digest failed and were requested again.
    pub(super) invalid_copies: u64,
    /// Candidates the last complete round dropped because their first
    /// block could not be assembled on its checked parent. A later round
    /// without one clears it.
    pub(super) unassembled: u64,
}

impl Live {
    /// Record a finished round. Claims, waiting and dropped forks describe
    /// that round only, so a fork dropped once leaves no lasting warning.
    /// Excluded branches and bad copies are counted for the whole job.
    fn record(&mut self, outcome: &Outcome, claimed: Option<u64>) {
        self.claimed = claimed;
        self.waiting = outcome.waiting;
        self.rejected = self.rejected.saturating_add(outcome.rejected);
        self.invalid_copies = self.invalid_copies.saturating_add(outcome.invalid_copies);
        self.unassembled = outcome.unassembled;
    }
}

struct Signal {
    wake: Mutex<bool>,
    ready: Condvar,
    stop: AtomicBool,
}

impl Signal {
    fn notify(&self) {
        *self
            .wake
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = true;
        self.ready.notify_all();
    }

    fn wait(&self, timeout: Duration) {
        let guard = self
            .wake
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (mut woken, _) = self
            .ready
            .wait_timeout_while(guard, timeout, |woken| {
                !*woken && !self.stop.load(Ordering::Acquire)
            })
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *woken = false;
    }

    fn stopped(&self) -> bool {
        self.stop.load(Ordering::Acquire)
    }
}

/// The follow job owned by the daemon's single writer.
pub(super) struct Follow {
    /// The data root. Its private `follow` directory is opened per use.
    data: Root,
    identity: (u64, u64),
    genesis: Hash,
    job: Option<Record>,
    worker_state: Option<State>,
    live: Live,
    /// The checked head a complete round last found current on its link.
    current: Option<Current>,
    signal: Arc<Signal>,
}

/// A complete round in which a usable peer's page shared a point with the
/// checked history, nothing advanced and no candidate was left: no peer
/// offered a heavier history than `head` while `link` held.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Current {
    pub(super) head: At,
    pub(super) link: network::Link,
}

impl Follow {
    /// `storage` is the path the coordinator's stores use: `.` in the
    /// foreground daemon, whose working directory pins the approved root.
    pub(super) fn open(data: &Root, storage: &Path, genesis: Hash) -> Result<Self, Failure> {
        Ok(Self {
            data: data.clone(),
            identity: sync::directory_identity(storage).map_err(Failure::input_io)?,
            genesis,
            job: None,
            worker_state: None,
            live: Live::default(),
            current: None,
            signal: Arc::new(Signal {
                wake: Mutex::new(false),
                ready: Condvar::new(),
                stop: AtomicBool::new(false),
            }),
        })
    }

    /// Read the saved job so an interrupted follow resumes. The daemon calls
    /// this after its startup descriptor budget has been measured.
    pub(super) fn load(&mut self, net: Net) -> Result<(), Failure> {
        let root = self
            .data
            .follow()
            .map_err(|error| Failure::startup_io(error, Failure::DataRootDenied))?;
        private::check_private_dir(&root)
            .map_err(|error| Failure::startup_io(error, Failure::DataRootDenied))?;
        self.job = read_record(&root, JOB_FILE)?;
        self.retire_other_domain(net)?;
        // A checked head can return to an earlier fork. Recover its saved
        // state before deciding whether startup needs to create a job.
        if !self.has_job(net)
            && let Some(record) = read_record(
                &root,
                &domain_file((net.network_id(), net.fork_id(), self.genesis)),
            )?
        {
            if !record.in_domain(net, self.genesis) {
                return Err(Code::Unverified.into());
            }
            self.save(record)?;
        }
        Ok(())
    }

    pub(super) fn retire_other_domain(&mut self, net: Net) -> Result<(), Code> {
        if let Some(record) = self
            .job
            .clone()
            .filter(|job| job.state.active() && !job.in_domain(net, self.genesis))
        {
            let failed = Record {
                state: State::Failed,
                error: Some(Code::WrongBranch.as_str().to_owned()),
                ..record
            };
            // Disarm the in-memory job even if saving its retirement fails.
            self.job = Some(failed.clone());
            self.live = Live::default();
            self.current = None;
            self.save(failed)?;
        }
        Ok(())
    }

    /// Any saved state in this domain, including an explicit cancellation.
    pub(super) fn has_job(&self, net: Net) -> bool {
        self.job
            .as_ref()
            .is_some_and(|job| job.in_domain(net, self.genesis))
    }

    /// Start following for this principal, or return its running job. One
    /// follow job runs per daemon. Another principal's job makes this busy.
    pub(super) fn start(&mut self, principal: &str, net: Net, id: Hash) -> Result<Value, Code> {
        if let Some(job) = self.job.as_ref().filter(|job| job.state.active()) {
            if job.principal != principal_key(principal) || !job.in_domain(net, self.genesis) {
                return Err(Code::Busy);
            }
            return Ok(job_reply(job.id));
        }
        let record = Record {
            version: 1,
            id,
            principal: principal_key(principal),
            network: net.network_id(),
            fork: net.fork_id(),
            genesis: Some(self.genesis),
            state: State::Queued,
            done: 0,
            total: 0,
            error: None,
        };
        self.save(record)?;
        self.worker_state = None;
        self.live = Live::default();
        self.current = None;
        self.signal.notify();
        Ok(job_reply(id))
    }

    pub(super) fn owns(&self, principal: &str, net: Net, id: Hash) -> bool {
        self.job
            .as_ref()
            .is_some_and(|job| job.owned(principal, net, self.genesis, id))
    }

    /// Progress for the owning principal's job, or None for another ID.
    pub(super) fn status(&self, principal: &str, net: Net, id: Hash, at: At) -> Option<Value> {
        let job = self
            .job
            .as_ref()
            .filter(|job| job.owned(principal, net, self.genesis, id))?;
        Some(object([
            ("job_id", Value::String(network::hex(&job.id))),
            ("operation", Value::String("node/sync".into())),
            ("state", Value::String(job.state.label().into())),
            ("done", Value::String(job.done.to_string())),
            ("total", Value::String(job.total.to_string())),
            ("at", at_value(at)),
            ("result", Value::Null),
            (
                "error",
                job.error
                    .as_ref()
                    .map_or(Value::Null, |code| Value::String(code.clone())),
            ),
        ]))
    }

    /// Cancel the owning principal's active job. Saved locators and copies
    /// stay in the retry store for a later job.
    pub(super) fn cancel(
        &mut self,
        principal: &str,
        net: Net,
        id: Hash,
    ) -> Option<Result<bool, Code>> {
        let job = self
            .job
            .clone()
            .filter(|job| job.owned(principal, net, self.genesis, id))?;
        if !job.state.active() {
            return Some(Ok(false));
        }
        let result = self
            .save(Record {
                state: State::Cancelled,
                ..job
            })
            .map(|()| true);
        self.current = None;
        self.signal.notify();
        Some(result)
    }

    /// The live claims and transport state while a job is active.
    pub(super) fn live(&self) -> Option<Live> {
        self.job
            .as_ref()
            .filter(|job| job.state.active())
            .map(|_| self.live)
    }

    /// The head the last complete round found current, while its job runs.
    pub(super) fn current(&self) -> Option<Current> {
        self.current
            .filter(|_| self.job.as_ref().is_some_and(|job| job.state.active()))
    }

    /// The node itself extended the current head `from` to `to` on the same
    /// link: its own checked child is current as well.
    pub(super) fn advance(&mut self, from: At, to: At) {
        if let Some(current) = self.current.as_mut().filter(|current| current.head == from) {
            current.head = to;
        }
    }

    /// Why the worker is not currently following the checked network.
    pub(super) fn idle_reason(node: &Node) -> Option<&'static str> {
        let follow = &node.17;
        let state = follow.job.as_ref().map(|job| {
            if job.state.active() {
                // A saved running job resumes only after the new worker has
                // opened its retry store and found a usable peer.
                follow.worker_state.unwrap_or(State::Queued)
            } else {
                job.state
            }
        });
        blocked(node).or(match state {
            None => Some("not-started"),
            Some(State::Cancelled) => Some("cancelled"),
            Some(State::Failed) => Some("failed"),
            Some(State::Queued) => Some("starting"),
            Some(State::Paused) => Some("waiting-for-peer"),
            Some(State::Running) => None,
        })
    }

    fn active(&self) -> Option<Hash> {
        self.job
            .as_ref()
            .filter(|job| job.state.active())
            .map(|job| job.id)
    }

    fn update(&mut self, id: Hash, state: State, done: u64, total: u64, error: Option<Code>) {
        let Some(job) = self
            .job
            .clone()
            .filter(|job| job.id == id && job.state.active())
        else {
            return;
        };
        self.worker_state = Some(state);
        if state != State::Running {
            self.current = None;
        }
        let next = Record {
            state,
            done: done.min(total),
            total,
            error: error.map(|code| code.as_str().to_owned()),
            ..job
        };
        if (next.state, next.done, next.total, &next.error)
            != (job.state, job.done, job.total, &job.error)
        {
            // An unsaved change is retried on the next round.
            let _ = self.save(next);
        }
    }

    fn save(&mut self, record: Record) -> Result<(), Code> {
        record.check()?;
        let root = self.data.follow().map_err(|_| Code::Unavailable)?;
        if let Some(previous) = &self.job {
            let domain = previous.domain(self.genesis);
            if domain != record.domain(self.genesis) {
                // Preserve the displaced job before replacing the current
                // slot. A stop between writes leaves that slot authoritative.
                write_record(&root, &domain_file(domain), previous)?;
            }
        }
        write_record(&root, JOB_FILE, &record)?;
        self.job = Some(record);
        Ok(())
    }
}

fn read_record(root: &Root, name: &str) -> Result<Option<Record>, Failure> {
    match private::read(root, name, JOB_BYTES) {
        Ok(raw) => {
            let record: Record = serde_json::from_slice(&raw).map_err(|_| Code::Unverified)?;
            record.check()?;
            Ok(Some(record))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(Failure::input_io(error)),
    }
}

fn write_record(root: &Root, name: &str, record: &Record) -> Result<(), Code> {
    let raw = serde_json::to_vec(record).map_err(|_| Code::Internal)?;
    private::replace_durable(root, name, &raw).map_err(|_| Code::Unavailable)
}

fn job_reply(id: Hash) -> Value {
    object([("job_id", Value::String(network::hex(&id)))])
}

/// The background follower. It holds no reference to the node between
/// coordinator steps.
pub(super) struct Worker {
    signal: Arc<Signal>,
    thread: Option<JoinHandle<()>>,
}

impl Worker {
    /// `session` is the follow store opened beside the transport, or None
    /// when the daemon has no transport.
    pub(super) fn start(
        admission: &Arc<Admission<Node>>,
        session: Option<Result<Session, sync::Error>>,
    ) -> Result<Self, Failure> {
        let signal = admission
            .update(|_, node| Arc::clone(&node.17.signal))
            .map_err(Failure::Interface)?;
        let shared = Arc::clone(&signal);
        let admission = Arc::clone(admission);
        let thread = thread::Builder::new()
            .name("nacre-follow".into())
            .spawn(move || run(&admission, &shared, session))
            .map_err(|error| Failure::required_io(error, Code::Unavailable))?;
        Ok(Self {
            signal,
            thread: Some(thread),
        })
    }

    /// Stop after the current step. Every step leaves durable state.
    pub(super) fn stop(mut self) {
        self.halt();
    }

    /// Whether the worker thread has exited.
    #[cfg(all(test, unix))]
    pub(super) fn finished(&self) -> bool {
        self.thread.as_ref().is_none_or(JoinHandle::is_finished)
    }

    fn halt(&mut self) {
        self.signal.stop.store(true, Ordering::Release);
        self.signal.notify();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.halt();
    }
}

/// The durable retry store and staging quota for the checked domain.
pub(super) struct Session {
    retry: Retry,
    quota: Arc<StagingQuota>,
    staging: PathBuf,
    hello: Hello,
    archive_refusal: Option<([u8; 16], [u8; 16])>,
    discovery_domain_refused: bool,
    /// Consecutive complete rounds in which no usable peer advertised any
    /// block of an unfinished candidate.
    unadvertised: BTreeMap<u64, u32>,
}

impl Session {
    pub(super) fn open(storage: &Path, hello: Hello) -> Result<Self, sync::Error> {
        let follow = storage.join(FOLLOW_DIR);
        let retry = private_dir(&follow.join(RETRY_DIR))?;
        let staging = private_dir(&follow.join(STAGING_DIR))?;
        let quota = Arc::new(StagingQuota::new_recovery(
            staging.clone(),
            64 * PART_BYTES as u64,
            1024 * 1024,
            256,
            16,
            4 * PART_BYTES as u64,
        )?);
        Ok(Self {
            retry: Retry::open(&retry, hello.clone(), LIMITS)?,
            quota,
            staging,
            hello,
            archive_refusal: None,
            discovery_domain_refused: false,
            unadvertised: BTreeMap::new(),
        })
    }
}

fn private_dir(path: &Path) -> io::Result<PathBuf> {
    #[cfg(unix)]
    let created = {
        use std::{fs, os::unix::fs::DirBuilderExt};

        fs::DirBuilder::new().mode(0o700).create(path)
    };
    // An owner-only DACL, as for the other private product directories.
    #[cfg(windows)]
    let created = {
        use nacre_host::windows::files::{Directory, Name};

        let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
        let name = path.file_name().ok_or(io::ErrorKind::InvalidInput)?;
        Directory::open(parent)
            .and_then(|parent| parent.create_private_child(&Name::native(name)?))
            .map(drop)
    };
    match created {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    Ok(path.to_owned())
}

/// Per-round allowances. They leave capacity accounting for sustained use to
/// the storage layer and bound one round of a small private network.
struct Meter {
    budget: Budget,
    ancestry: FetchBudget,
    verification_left: u64,
}

impl Meter {
    fn new() -> Self {
        let fetch = || FetchBudget {
            parts: 65_536,
            requested_bytes: 1 << 32,
            pending_bytes: 4 * PART_BYTES as u64,
            owner_bytes: 256 * 1024 * 1024,
        };
        Self {
            budget: Budget {
                anchors: ANCHORS,
                blocks: 1024,
                read_bytes: 1 << 32,
                retained_bytes: 1 << 30,
                scratch_bytes: 1 << 30,
                fetch: fetch(),
            },
            ancestry: fetch(),
            verification_left: 1 << 34,
        }
    }
}

fn with_attempt<W: sync::Wire, T>(
    peer: Peer,
    wire: &mut W,
    copies: &Copies<'_>,
    meter: &mut Meter,
    run: impl FnOnce(&mut Attempt<'_, W>) -> T,
) -> T {
    run(&mut Attempt {
        peer,
        wire,
        copies,
        budget: &mut meter.budget,
        ancestry: &mut meter.ancestry,
        deadline: Instant::now() + EXCHANGE * 6,
        verification_left: &mut meter.verification_left,
        trusted_range: &mut |_, _, _| Ok(None),
        owner_length: &|_, _, _, _| None,
    })
}

type Daemon<'a> = Archive<Objects, &'a mut Coordinator<Objects>>;

/// The checked domain and the directory identity the retry store pins.
#[derive(Clone, Copy)]
struct Domain {
    hello: (nacre_p2p::Route, Option<Hash>),
    identity: (u64, u64),
}

enum Halt {
    /// The node is stopping or cannot advance its checked history.
    Stop,
    Step(sync::Error),
}

/// The checked head is an activation parent without the rules this software
/// needs. Only a new software version or a restart with a recorded
/// rejection changes that (spec 06 Activation and migration).
const MISSING_RULES: &str = "missing-rules";

/// The shared stop reason of the worker, its steps and status.
fn blocked(node: &Node) -> Option<&'static str> {
    if node.6.check_open().is_err() {
        Some("stopping")
    } else if node.0.conflict().is_some() {
        Some("finality-conflict")
    } else if node.check_writable() == Err(Code::Unsupported) {
        Some(MISSING_RULES)
    } else {
        None
    }
}

/// Run one coordinator step under the writer, unless the node is stopping.
fn with_node<T>(
    admission: &Admission<Node>,
    domain: Domain,
    publishes: bool,
    step: impl FnOnce(&mut Daemon<'_>) -> Result<T, sync::Error>,
) -> Result<T, Halt> {
    with_writer(admission, domain, publishes, |archive, _| step(archive))
}

/// [`with_node`] with the follow job in the same writer section.
fn with_writer<T>(
    admission: &Admission<Node>,
    domain: Domain,
    publishes: bool,
    step: impl FnOnce(&mut Daemon<'_>, &mut Follow) -> Result<T, sync::Error>,
) -> Result<T, Halt> {
    admission
        .update_publishing(|auth, journal, node| {
            if blocked(node).is_some() {
                return Err(Halt::Stop);
            }
            let (route, split) = domain.hello;
            let mut archive = Archive::adopt(&mut node.0, route, split, domain.identity);
            let result = step(&mut archive, &mut node.17).map_err(Halt::Step);
            if publishes {
                // A failed registration is no stop (spec 08 §11.1).
                let _ = node.refresh_domain(auth, journal);
            }
            result
        })
        .map_err(|_| Halt::Stop)?
}

#[derive(Default)]
struct Outcome {
    /// Usable peers whose discovery page shared a point with the query and
    /// was processed. A reply without a shared point is no evidence that
    /// the head is current.
    confirmed: usize,
    progressed: bool,
    waiting: bool,
    rejected: u64,
    invalid_copies: u64,
    unassembled: u64,
    failure: Option<Code>,
}

/// One coordinator step for a candidate.
enum Step {
    More,
    Settled,
    Rejected,
}

impl From<bool> for Step {
    fn from(more: bool) -> Self {
        if more { Self::More } else { Self::Settled }
    }
}

/// A candidate step under the writer, or the private check its next block
/// must score first, with the writer released (spec 03 Backends and node
/// scoring).
enum Checked {
    Step(Step),
    Check(Box<nacre_order::node::PrivateCheck>),
}

impl From<Step> for Checked {
    fn from(step: Step) -> Self {
        Self::Step(step)
    }
}

impl From<Advance> for Checked {
    fn from(advance: Advance) -> Self {
        match advance {
            Advance::Done(more) => Self::Step(more.into()),
            Advance::Check(check) => Self::Check(check),
        }
    }
}

/// The pause before the next round. Rounds that make no progress against
/// the same peers back off from [`IDLE`] to [`MAX_IDLE`]; progress or a
/// changed peer set retries at once.
#[derive(Debug)]
struct Backoff {
    /// Rounds in a row without progress against `peers`.
    failures: u32,
    peers: Vec<(Hash, u64)>,
}

impl Backoff {
    fn new() -> Self {
        Self {
            failures: 0,
            peers: Vec::new(),
        }
    }

    /// The pause after a round against `peers`, none after progress.
    fn after(&mut self, peers: Vec<(Hash, u64)>, progressed: bool) -> Option<Duration> {
        if peers != self.peers {
            self.peers = peers;
            self.failures = 0;
        }
        if progressed {
            self.failures = 0;
            return None;
        }
        let pause = IDLE
            .checked_mul(1 << self.failures.min(16))
            .map_or(MAX_IDLE, |pause| pause.min(MAX_IDLE));
        self.failures = self.failures.saturating_add(1);
        Some(pause)
    }
}

fn run(
    admission: &Admission<Node>,
    signal: &Signal,
    mut session: Option<Result<Session, sync::Error>>,
) {
    let mut backoff = Backoff::new();
    while !signal.stopped() {
        let Ok(Some((id, network, identity))) = admission.update(|_, node| {
            node.6.check_open().ok()?;
            let id = node.17.active()?;
            Some((id, node.16.clone(), node.17.identity))
        }) else {
            if admission
                .update(|_, node| node.6.check_open().is_err())
                .unwrap_or(true)
            {
                return;
            }
            signal.wait(IDLE);
            continue;
        };
        // Missing rules outlast this worker, whatever its session or peers
        // (spec 06 Activation and migration). A restart at the stop keeps the
        // saved reason.
        if admission
            .update(|_, node| pause_missing_rules(node, id))
            .unwrap_or(true)
        {
            return;
        }
        if let Some(Err(error)) = &session {
            // The retry store belongs to another domain or archive, or is
            // damaged. The job fails with that reason.
            let code = failure_code(error);
            let _ = admission.update(|_, node| {
                let (done, total) = progress(node, None);
                node.17.update(id, State::Failed, done, total, Some(code));
            });
            signal.wait(IDLE);
            continue;
        }
        let mut peers = network.usable();
        if let Some(Ok(open)) = &session {
            // Follow only peers that negotiated this session's protocol,
            // route and split: Hello 8 on a founding network.
            peers.retain(|peer| peer.in_domain(&open.hello));
        }
        let (Some(Ok(open)), false) = (session.as_mut(), peers.is_empty()) else {
            // Seed loss: keep the last checked tip and wait for a peer.
            let _ = admission.update(|_, node| {
                node.17.live.waiting = false;
                let claimed = node.17.live.claimed;
                let (done, total) = progress(node, claimed);
                node.17.update(id, State::Paused, done, total, None);
            });
            signal.wait(IDLE);
            continue;
        };
        let domain = Domain {
            hello: (open.hello.route, open.hello.split),
            identity,
        };
        let _ = admission.update(|_, node| {
            let claimed = node.17.live.claimed;
            let (done, total) = progress(node, claimed);
            node.17.update(id, State::Running, done, total, None);
        });
        let link = network.link();
        let mut wire = network.wire(EXCHANGE);
        let Ok(outcome) = round(admission, signal, &mut wire, open, &peers, domain) else {
            let _ = admission.update(|_, node| pause_missing_rules(node, id));
            return;
        };
        // A checked candidate whose selection did not run is not settled.
        let settled = open.retry.jobs().next().is_none();
        let claimed = open
            .retry
            .jobs()
            .filter_map(|job| open.retry.claimed(job))
            .map(|(_, claimed)| claimed)
            .max();
        let stopped =
            admission.update(|_, node| finish_round(node, id, &outcome, claimed, settled, link));
        if stopped.unwrap_or(true) {
            return;
        }
        let mut pins: Vec<_> = peers
            .iter()
            .map(|peer| (peer.key(), peer.generation()))
            .collect();
        pins.sort_unstable();
        if let Some(pause) = backoff.after(pins, outcome.progressed) {
            signal.wait(pause);
        }
    }
}

fn finish_round(
    node: &mut Node,
    id: Hash,
    outcome: &Outcome,
    claimed: Option<u64>,
    settled: bool,
    link: Option<network::Link>,
) -> bool {
    // The writer was released during the round. A cancel and restart
    // can replace the job before its live progress and head are published.
    if node.17.active() != Some(id) {
        return node.6.check_open().is_err();
    }
    node.17.live.record(outcome, claimed);
    // Selection may have published an activation parent. Stop at once if
    // its rules are missing (spec 06 Activation and migration).
    if pause_missing_rules(node, id) {
        return true;
    }
    let (done, total) = progress(node, claimed);
    if let Some(code) = outcome.failure {
        node.17.update(id, State::Failed, done, total, Some(code));
    } else {
        node.17.update(id, State::Running, done, total, None);
        node.17.current = current_after(node, outcome, settled, link);
    }
    node.6.check_open().is_err()
}

/// The head a finished round leaves current: a usable peer confirmed it,
/// nothing advanced, no candidate is left and the link held throughout.
fn current_after(
    node: &Node,
    outcome: &Outcome,
    settled: bool,
    link: Option<network::Link>,
) -> Option<Current> {
    let link = link.filter(|link| node.16.holds(*link))?;
    if outcome.confirmed == 0 || outcome.progressed || !settled {
        return None;
    }
    let head = node.0.read(Select::Head).ok()?.snapshot().head;
    Some(Current { head, link })
}

/// At missing rules, save the job as paused with the `unsupported` reason,
/// so status and the job agree that nothing follows, and return true: the
/// worker must exit (spec 06 Activation and migration).
fn pause_missing_rules(node: &mut Node, id: Hash) -> bool {
    if blocked(node) != Some(MISSING_RULES) {
        return false;
    }
    let (done, total) = progress(node, node.17.live.claimed);
    node.17.live.waiting = false;
    node.17
        .update(id, State::Paused, done, total, Some(Code::Unsupported));
    true
}

/// One follow round against the single peer `remote` answering on `wire`,
/// as the follow worker runs it. Returns whether the round progressed.
#[cfg(test)]
pub(super) fn test_round(
    admission: &Admission<Node>,
    storage: &Path,
    hello: Hello,
    peer: (Hash, &[u8]),
    wire: &mut impl sync::Wire,
) -> Result<bool, ()> {
    test_round_rejected(admission, storage, hello, peer, wire).map(|(progressed, _)| progressed)
}

/// [`test_round`], also returning how many branches the round rejected.
#[cfg(test)]
pub(super) fn test_round_rejected(
    admission: &Admission<Node>,
    storage: &Path,
    hello: Hello,
    (key, remote): (Hash, &[u8]),
    wire: &mut impl sync::Wire,
) -> Result<(bool, u64), ()> {
    // The daemon's follow job creates its private directory on load.
    let identity = admission
        .update(|_, node| node.17.data.follow().map(|_| node.17.identity))
        .expect("an open node")
        .expect("the follow directory");
    let mut session = Session::open(storage, hello.clone()).expect("follow session");
    let domain = Domain {
        hello: (hello.route, hello.split),
        identity,
    };
    let peer = Peer::new(&hello, remote, key, wire.generation()).expect("a usable peer");
    let signal = Signal {
        wake: Mutex::new(false),
        ready: Condvar::new(),
        stop: AtomicBool::new(false),
    };
    round(admission, &signal, wire, &mut session, &[peer], domain)
        .map(|done| (done.progressed, done.rejected))
}

/// One round of the running worker against the usable `peers`, in order,
/// on `wire`: the active job's state, its progress and the current head are
/// recorded as the follow worker records them. Returns whether it progressed.
#[cfg(all(test, unix))]
pub(super) fn test_worker_round(
    admission: &Admission<Node>,
    session: &mut Session,
    peers: &[(Hash, &[u8])],
    wire: &mut impl sync::Wire,
) -> Result<bool, ()> {
    let (identity, network, id) = admission
        .update(|_, node| (node.17.identity, node.16.clone(), node.17.active()))
        .expect("an open node");
    let id = id.expect("an active follow job");
    let hello = session.hello.clone();
    let domain = Domain {
        hello: (hello.route, hello.split),
        identity,
    };
    let peers: Vec<Peer> = peers
        .iter()
        .map(|&(key, remote)| {
            Peer::new(&hello, remote, key, wire.generation()).expect("a usable peer")
        })
        .collect();
    let signal = Signal {
        wake: Mutex::new(false),
        ready: Condvar::new(),
        stop: AtomicBool::new(false),
    };
    let link = network.link();
    admission
        .update(|_, node| {
            let (done, total) = progress(node, None);
            node.17.update(id, State::Running, done, total, None);
        })
        .expect("an open node");
    let outcome = round(admission, &signal, wire, session, &peers, domain)?;
    let settled = session.retry.jobs().next().is_none();
    admission
        .update(|_, node| finish_round(node, id, &outcome, None, settled, link))
        .expect("an open node");
    Ok(outcome.progressed)
}

/// Checked head height, and the highest claim over it.
fn progress(node: &Node, claimed: Option<u64>) -> (u64, u64) {
    let done = node.0.read(Select::Head).map_or(0, |pin| pin.at().height);
    (done, claimed.map_or(done, |claimed| claimed.max(done)))
}

fn round(
    admission: &Admission<Node>,
    signal: &Signal,
    wire: &mut impl sync::Wire,
    session: &mut Session,
    peers: &[Peer],
    domain: Domain,
) -> Result<Outcome, ()> {
    let mut outcome = Outcome::default();
    let staging = session.staging.clone();
    let copies = Copies {
        quota: Arc::clone(&session.quota),
        directory: &staging,
        owner_length: &|_, _| None,
    };
    let retry = &mut session.retry;
    let unadvertised = &mut session.unadvertised;
    let mut meter = Meter::new();
    let mut advertised = BTreeSet::new();
    let mut answered = 0;
    let mut discovery_domain_refused = false;
    // 1. Ask every usable peer for its descendants of the checked head.
    for &peer in peers {
        if signal.stopped() {
            return Err(());
        }
        let query = match with_node(admission, domain, false, |archive| {
            retry.discovery_query(archive, peer, PAGE)
        }) {
            Ok(query) => query,
            Err(Halt::Stop) => return Err(()),
            Err(Halt::Step(error @ sync::Error::ArchiveIdentity { stored, current })) => {
                let refusal = (stored, current);
                if session.archive_refusal.replace(refusal) != Some(refusal) {
                    let _ = admission.update(|_, node| {
                        node.16.record(TransportEvent::FollowArchiveChanged);
                    });
                }
                outcome.failure = Some(failure_code(&error));
                return Ok(outcome);
            }
            // A failed durable write closed the retry store for this session:
            // no peer can be queried again, so the job fails.
            Err(Halt::Step(_)) if retry.failed() => {
                outcome.failure = Some(Code::Unavailable);
                return Ok(outcome);
            }
            Err(Halt::Step(sync::Error::Domain)) => {
                discovery_domain_refused = true;
                continue;
            }
            Err(Halt::Step(_)) => continue,
        };
        session.archive_refusal = None;
        let Ok(page) = with_attempt(peer, wire, &copies, &mut meter, |attempt| {
            retry.locate_page(&query, attempt)
        }) else {
            continue;
        };
        answered += 1;
        // The locator check correlated any shared point with this query.
        // A page without one gives no replay authority and confirms nothing
        // (spec 11 §2).
        let shared = page.common.is_some();
        advertised.extend(page.entries.as_slice().iter().map(|point| point.id));
        // A branch the coordinator already checked or excluded is not
        // fetched again. Only its unknown suffix becomes a candidate.
        match with_writer(admission, domain, false, |archive, follow| {
            let pending = pending_page(retry, archive, &query, &page);
            // A saved candidate waits for data or scoring with the writer
            // released. The head it may extend is no longer confirmed
            // current until a later round settles the queue.
            if retry.jobs().next().is_some() {
                follow.current = None;
            }
            pending
        }) {
            Ok(true) => {
                outcome.rejected += 1;
                outcome.confirmed += usize::from(shared);
            }
            Ok(false) => outcome.confirmed += usize::from(shared),
            Err(Halt::Step(_)) => {}
            Err(Halt::Stop) => return Err(()),
        }
    }
    if discovery_domain_refused && !session.discovery_domain_refused {
        let _ = admission.update(|_, node| {
            node.16.record(TransportEvent::FollowDomainRefused);
        });
    }
    session.discovery_domain_refused = discovery_domain_refused;
    // A candidate that no usable peer advertises in several complete rounds
    // cannot receive its missing data. Drop it so the batch can settle. A
    // returning peer's advertisement schedules it again.
    if answered == peers.len() {
        let unfinished: Vec<u64> = retry.unfinished().collect();
        unadvertised.retain(|job, _| unfinished.contains(job));
        for job in unfinished {
            if retry.overlaps(job, &advertised) {
                unadvertised.remove(&job);
                continue;
            }
            let misses = unadvertised.entry(job).or_default();
            *misses += 1;
            if *misses >= UNADVERTISED && retry.abandon(job, &copies).is_ok() {
                unadvertised.remove(&job);
                outcome.progressed = true;
            }
        }
    }
    // 2. Check each saved candidate with any usable peer. A waiter is
    //    requested by ID, so a replacement source can supply it.
    let mut steps = 0;
    let unfinished: Vec<u64> = retry.unfinished().collect();
    for job in unfinished {
        let mut settled = false;
        'peers: for &peer in peers {
            let mut wrong = 0;
            loop {
                steps += 1;
                if steps > STEPS || signal.stopped() {
                    return Ok(outcome);
                }
                // A reopened candidate can already end at an unsupported
                // activation parent. Settle it under the writer before any
                // peer is asked for its next page (spec 10 §4, Node handling of
                // missing support).
                if retry.next(job).is_none() {
                    match with_node(admission, domain, false, |archive| {
                        retry.settle_boundary(archive, job, &copies)
                    }) {
                        Ok(true) => {
                            settled = true;
                            break 'peers;
                        }
                        Ok(false) => {}
                        Err(Halt::Stop) => return Err(()),
                        Err(Halt::Step(_)) => continue 'peers,
                    }
                }
                let extended = with_attempt(peer, wire, &copies, &mut meter, |attempt| {
                    retry.extend_pending(job, PAGE, attempt)
                });
                if extended.is_err() {
                    continue 'peers;
                }
                retry.defer_copies(true);
                let mut scored = None;
                let step = loop {
                    let step = with_node(admission, domain, false, |archive| {
                        // A block the owner already checked on a retained
                        // branch is not fetched again. An excluded one
                        // settles the candidate as rejected, even if it
                        // stays staged on a declined history (spec 13 §3).
                        if let Some((_, next)) = retry.next(job) {
                            if archive.owner().excluded(next) {
                                retry.abandon(job, &copies)?;
                                return Ok(Step::Rejected.into());
                            }
                            if archive.owner().staged(next) {
                                return retry
                                    .skip_checked(archive, job, &copies)
                                    .map(|more| Step::from(more).into());
                            }
                        }
                        with_attempt(peer, wire, &copies, &mut meter, |attempt| {
                            retry
                                .advance_or_check(archive, job, PAGE, attempt, scored.take())
                                .map(Checked::from)
                        })
                    });
                    match step {
                        Ok(Checked::Step(step)) => break Ok(step),
                        Err(halt) => break Err(halt),
                        // The block's private check scores with the
                        // writer released, so status, reads, serving and
                        // the miner go on meanwhile. The next step stages
                        // it again under the writer with these rows.
                        Ok(Checked::Check(check)) => {
                            if signal.stopped() {
                                retry.defer_copies(false);
                                return Ok(outcome);
                            }
                            scored = Some(check.run());
                        }
                    }
                };
                retry.defer_copies(false);
                match step {
                    Ok(Step::More) => outcome.progressed = true,
                    Ok(Step::Settled) => {
                        settled = true;
                        break 'peers;
                    }
                    Ok(Step::Rejected) => {
                        outcome.rejected += 1;
                        settled = true;
                        break 'peers;
                    }
                    Err(Halt::Stop) => return Err(()),
                    Err(Halt::Step(sync::Error::Archive(
                        nacre_order::node::Failure::StaleCursor,
                    ))) => {
                        // A child of any checked block, interior or leaf,
                        // is assembled from its parent's prefix. Only a child
                        // the staging cursor already passed is stale, and
                        // checked blocks are skipped above. Drop such a
                        // candidate so others can settle.
                        let _ = retry.abandon(job, &copies);
                        outcome.unassembled += 1;
                        settled = true;
                        break 'peers;
                    }
                    Err(Halt::Step(sync::Error::Missing)) => {
                        let fetched = with_attempt(peer, wire, &copies, &mut meter, |attempt| {
                            retry.fetch_waiter(job, attempt)
                        });
                        match fetched {
                            Ok(true) => outcome.progressed = true,
                            Err(sync::Error::WrongCopy { .. }) => {
                                // A bad copy calls for another request,
                                // then another source.
                                outcome.invalid_copies += 1;
                                wrong += 1;
                                if wrong >= WRONG_COPIES {
                                    continue 'peers;
                                }
                            }
                            Ok(false) | Err(_) => continue 'peers,
                        }
                    }
                    Err(Halt::Step(error)) => {
                        if rejected(&error) {
                            // The owner excluded the branch on authenticated
                            // invalidity. The candidate is settled.
                            outcome.rejected += 1;
                            settled = true;
                            break 'peers;
                        }
                        continue 'peers;
                    }
                }
            }
        }
        outcome.waiting |= !settled;
    }
    // 3. Select once every saved candidate has been checked or excluded.
    if retry.jobs().next().is_some() && retry.unfinished().next().is_none() {
        match select(admission, domain, |archive| retry.follow(archive, [])) {
            Ok(selected) => outcome.progressed |= selected,
            Err(Halt::Stop) => return Err(()),
            Err(Halt::Step(_)) => {}
        }
    }
    Ok(outcome)
}

/// Record a discovery page's unknown suffix as a candidate. Returns whether
/// the suffix starts at an excluded block: a rejected branch.
fn pending_page(
    retry: &mut Retry,
    archive: &mut Daemon<'_>,
    query: &nacre_p2p::Locate,
    page: &nacre_p2p::Page,
) -> Result<bool, sync::Error> {
    // A saved candidate already covers this tip.
    if page
        .entries
        .as_slice()
        .last()
        .is_some_and(|tip| retry.contains(tip.id))
    {
        return Ok(false);
    }
    let owner = archive.owner();
    let entries = page.entries.as_slice();
    // A declined history stays staged after a finality stop (spec 06
    // Finality and recovery),
    // so exclusion is checked before a block counts as known.
    let known = entries
        .iter()
        .take_while(|point| owner.staged(point.id) && !owner.excluded(point.id))
        .count();
    if entries
        .get(known)
        .is_some_and(|point| owner.excluded(point.id))
    {
        // The suffix starts at a block that already failed its
        // checks or was declined: a rejected branch (spec 13 §3).
        return Ok(true);
    }
    retry
        .record_page(query, page, known, ANCHORS)
        .map(|_| false)
}

/// Run the selection step under the writer once no admitted dispute relay
/// waits for adjudication, so its proof is processed before the checkpoint
/// moves (spec 06 Finality and recovery; spec 11 §6.3). Returns whether it
/// ran.
fn select<T>(
    admission: &Admission<Node>,
    domain: Domain,
    step: impl FnOnce(&mut Daemon<'_>) -> Result<T, sync::Error>,
) -> Result<bool, Halt> {
    admission
        .update_publishing(|auth, journal, node| {
            if blocked(node).is_some() {
                return Err(Halt::Stop);
            }
            if node.21.holds_checkpoint() {
                return Ok(false);
            }
            let (route, split) = domain.hello;
            let mut archive = Archive::adopt(&mut node.0, route, split, domain.identity);
            let result = step(&mut archive).map(|_| true).map_err(Halt::Step);
            // A selection can activate an upgrade; publish the new domain
            // as the other publishing steps do. A failed registration
            // of its grants is no stop. The switch has already retired the
            // job, the worker stays for later jobs, and those grants refuse
            // until a restart registers them (spec 08 §11.1).
            let _ = node.refresh_domain(auth, journal);
            result
        })
        .map_err(|_| Halt::Stop)?
}

fn rejected(error: &sync::Error) -> bool {
    matches!(error, sync::Error::Archive(failure) if sync::rejects_candidate(failure)
        || matches!(failure, nacre_order::node::Failure::Exam(_)))
}

fn failure_code(error: &sync::Error) -> Code {
    match error {
        sync::Error::Domain | sync::Error::ArchiveIdentity { .. } => Code::WrongBranch,
        sync::Error::Capacity(_) => Code::LimitExceeded,
        sync::Error::Archive(failure) => super::branch::read_code(failure),
        sync::Error::Incomplete | sync::Error::Protocol(_) => Code::Unverified,
        _ => Code::Unavailable,
    }
}

#[cfg(test)]
mod backoff_tests {
    use super::*;

    /// A round that dropped a fork shows it until the next round without
    /// one. Excluded branches and bad copies stay counted for the job.
    #[test]
    fn dropped_forks_describe_the_last_round_only() {
        let mut live = Live::default();
        let dropped = Outcome {
            rejected: 1,
            invalid_copies: 2,
            unassembled: 1,
            waiting: true,
            ..Outcome::default()
        };
        live.record(&dropped, Some(9));
        assert_eq!(
            live,
            Live {
                claimed: Some(9),
                waiting: true,
                rejected: 1,
                invalid_copies: 2,
                unassembled: 1,
            }
        );
        live.record(&Outcome::default(), None);
        assert_eq!(
            live,
            Live {
                claimed: None,
                waiting: false,
                rejected: 1,
                invalid_copies: 2,
                unassembled: 0,
            }
        );
    }

    /// Validated peers that keep failing are retried less and less often,
    /// up to the bound; progress or another peer set retries at once.
    #[test]
    fn unproductive_rounds_back_off_until_progress() {
        let one = vec![([1; 32], 1)];
        let mut backoff = Backoff::new();
        assert_eq!(backoff.after(one.clone(), false), Some(IDLE));
        let pauses: Vec<_> = (0..6).map(|_| backoff.after(one.clone(), false)).collect();
        assert_eq!(
            pauses,
            [1, 2, 4, 8, 8, 8].map(|seconds| Some(Duration::from_secs(seconds)))
        );
        assert_eq!(backoff.after(one.clone(), true), None);
        assert_eq!(backoff.after(one.clone(), false), Some(IDLE));
        assert_eq!(
            backoff.after(one.clone(), false),
            Some(Duration::from_secs(1))
        );
        // A reconnected peer has a new generation: retried at once.
        assert_eq!(backoff.after(vec![([1; 32], 2)], false), Some(IDLE));
    }
}

#[cfg(all(test, unix))]
mod archive_tests {
    use super::*;
    use crate::local::{
        daemon::tests::{fixture, reopen_daemon},
        fixture_daemon::fixture::{copy_node_catalog, copy_tokenizer},
        status,
    };
    use nacre_codec::{Encode, List};
    use nacre_p2p::{Control, DataProtocol, Get, Locate, Route, SidecarMessage};
    use std::fs;

    const PEER: Hash = [7; 32];

    struct Discovery {
        route: Route,
        descendant: Option<Hash>,
        queries: usize,
    }

    impl sync::Wire for Discovery {
        fn generation(&self) -> u64 {
            1
        }

        fn locate(&mut self, _: Peer, query: &Locate) -> Result<SidecarMessage, sync::Error> {
            self.queries += 1;
            let page = query.reply(self.route, |height| match height {
                0 => Some(self.route.genesis),
                1 => self.descendant,
                _ => None,
            })?;
            Ok(SidecarMessage::ReceiveControl {
                route: self.route,
                peer: PEER,
                packet: Control::Page(page),
            })
        }

        fn fetch(&mut self, _: Peer, _: Get) -> Result<SidecarMessage, sync::Error> {
            Err(sync::Error::Missing)
        }

        fn invalid_copy(&mut self, _: Peer) {
            panic!("no copy came from the peer");
        }
    }

    fn connected_peer(node: &mut Node) -> (Net, Hello) {
        let at = node.0.read(Select::Height(0)).unwrap().at();
        let net = Net::new(at.network, at.fork).unwrap();
        let hello = Hello {
            protocol: DataProtocol::Origin,
            route: Route {
                net: nacre_p2p::Net {
                    network: at.network,
                    fork: at.fork,
                },
                genesis: at.block_id,
            },
            split: None,
            kinds: List::new(vec![5, 6]).unwrap(),
        };
        node.16.test_source(hello.clone(), PEER, hello.clone());
        node.16.test_running();
        (net, hello)
    }

    #[test]
    fn late_round_leaves_the_replacement_job_untouched() {
        let (_tree, launcher) = fixture();
        copy_node_catalog(launcher.data_path());
        copy_tokenizer(launcher.data_path());
        let admission = reopen_daemon(&launcher, &["node/status"]);
        admission
            .update(|_, node| {
                let (net, _) = connected_peer(node);
                let link = Some(node.16.link().unwrap());
                let old = [3; 32];
                let new = [4; 32];
                node.17.start("operator", net, old).unwrap();
                node.17.update(old, State::Running, 0, 0, None);
                assert!(node.17.cancel("operator", net, old).unwrap().unwrap());
                node.17.start("operator", net, new).unwrap();

                let late = Outcome {
                    waiting: true,
                    rejected: 2,
                    invalid_copies: 1,
                    ..Outcome::default()
                };
                assert!(!finish_round(node, old, &late, Some(9), false, link));
                assert_eq!(node.17.live(), Some(Live::default()));

                let confirmed = Outcome {
                    confirmed: 1,
                    ..Outcome::default()
                };
                assert!(!finish_round(node, old, &confirmed, None, true, link));
                assert!(node.17.current().is_none());
                assert!(!finish_round(node, new, &confirmed, None, true, link));
                assert!(node.17.current().is_some());
                assert_eq!(node.17.live(), Some(Live::default()));
            })
            .unwrap();
    }

    /// After the archive identity changes, an empty retry store rebinds and
    /// follows. A queued one refuses. A rebind whose rename fails closes the
    /// store, and the job fails even after the disk recovers.
    fn archive_device_change(queued: bool, rename_fails: bool) {
        let (_tree, launcher) = fixture();
        let data = launcher.data_path();
        copy_node_catalog(data);
        copy_tokenizer(data);
        let admission = reopen_daemon(&launcher, &["node/status"]);
        let hello = admission
            .update(|_, node| {
                let (net, hello) = connected_peer(node);
                node.17.identity = (2208, 41);
                node.17.start("operator", net, [3; 32]).unwrap();
                hello
            })
            .unwrap();
        let remote = hello.encode_to_vec();
        let mut wire = Discovery {
            route: hello.route,
            descendant: queued.then_some([9; 32]),
            queries: 0,
        };
        let mut session = Session::open(data, hello.clone()).unwrap();
        test_worker_round(&admission, &mut session, &[(PEER, &remote)], &mut wire).unwrap();
        assert_eq!(wire.queries, 1);
        assert_eq!(session.retry.jobs().count(), usize::from(queued));
        drop(session);

        admission
            .update(|_, node| node.17.identity.0 = 2096)
            .unwrap();
        let store = data.join(FOLLOW_DIR).join(RETRY_DIR);
        let before = fs::read(store.join("archive")).unwrap();
        let mut session = Session::open(data, hello.clone()).unwrap();
        if rename_fails {
            sync::retry::FAIL_RENAME.set(Some("archive"));
        }
        test_worker_round(&admission, &mut session, &[(PEER, &remote)], &mut wire).unwrap();
        let after = fs::read(store.join("archive")).unwrap();
        let status = admission
            .update(|_, node| status::local(node, &node.0.read(Select::Head).unwrap()).unwrap())
            .unwrap();
        let stopped = queued || rename_fails;
        assert_eq!(status.get("following"), Some(&Value::Bool(!stopped)));
        assert_eq!(session.retry.jobs().count(), usize::from(queued));
        if stopped {
            assert_eq!(
                status.get("follow_reason").and_then(Value::as_str),
                Some("failed")
            );
            assert_eq!(wire.queries, 1);
            assert_eq!(before, after);
            // Restarting the job against the same identity does not repeat the
            // warning or reopen a closed store, even after the disk recovers.
            admission
                .update(|_, node| {
                    let net = Net::new(hello.route.net.network, hello.route.net.fork).unwrap();
                    node.17.start("operator", net, [4; 32]).unwrap();
                })
                .unwrap();
            assert_eq!(sync::retry::FAIL_RENAME.get(), None);
            test_worker_round(&admission, &mut session, &[(PEER, &remote)], &mut wire).unwrap();
            assert_eq!(wire.queries, 1);
            let status = admission
                .update(|_, node| status::local(node, &node.0.read(Select::Head).unwrap()).unwrap())
                .unwrap();
            assert_eq!(status.get("following"), Some(&Value::Bool(false)));
            assert_eq!(
                status.get("follow_reason").and_then(Value::as_str),
                Some("failed")
            );
        } else {
            assert_eq!(status.get("follow_reason"), Some(&Value::Null));
            assert_eq!(wire.queries, 2);
            assert_eq!(&after[..8], &2096u64.to_le_bytes());
            assert_eq!(&after[8..], &before[8..]);
            assert!(
                admission
                    .update(|_, node| node.17.current())
                    .unwrap()
                    .is_some()
            );
        }
        let (logs, _) = admission
            .update(|_, node| node.16.logs(None, 32, None).unwrap())
            .unwrap();
        assert_eq!(
            logs.iter().filter(|entry| entry.get("text").and_then(Value::as_str) == Some(
                "Following stopped because the archive directory identity changed while retry work was queued."
            )).count(),
            usize::from(queued)
        );
    }

    #[test]
    fn empty_retry_store_follows_after_a_device_change() {
        archive_device_change(false, false);
    }

    #[test]
    fn empty_retry_store_fails_when_its_rebind_is_not_saved() {
        archive_device_change(false, true);
    }

    #[test]
    fn queued_retry_store_reports_a_device_change_once() {
        archive_device_change(true, false);
    }
}
