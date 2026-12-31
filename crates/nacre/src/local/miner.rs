//! The host-configured mining supervisor beside the served checked node.

use std::{
    io,
    num::NonZeroUsize,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use nacre_codec::Hash;
use nacre_exam::Public;
use nacre_order::{
    CheckedWorkRequest, CheckedWorkTemplate,
    node::{BranchSnapshot, Coordinator, ReadPin, Select},
};

use crate::{
    failure::Failure,
    mining::{
        host::{Activity, Fed, Feed, Host, Mined, Next, Runner, child_time},
        lifecycle::{MiningSigner, WorkFailure},
        signer::{
            IDENTITY, LockedIdentity,
            backing::{GrantPin, HostSigner},
        },
    },
    status::Objects,
};

use self::custody::{Source, Unlock};
use super::{
    admit::Admission,
    branch::read_code,
    codec::{Value, decode_document, encode_document},
    daemon::Node,
    follow::Follow,
    host_state::{self, Warning, publish::Publisher},
    limits::Monitor,
    manifest::schema::Code,
    network::{Link, Network},
    private,
    roots::Root,
    telemetry::{MiningEvent, TransportEvent},
    training_host::{Decided, Hold, Request, Turn, first, record_decisions},
};

/// The protected host mining configuration in the config root. Only the
/// host writes it, like the approvals and grants beside it.
pub(super) const CONFIG: &str = "mining.json";
const SHAPE: &str = "{version:U,payout:H,grant?:H,isolated?:B,threads?:U,start?:B,data?:H}";
const MAX_BYTES: u64 = 4096;
const ARGUMENTS: Failure = Failure::Usage("Invalid operation arguments.");
/// Network IDs below this are the public network definitions.
const PRIVATE_NETWORKS: u32 = 4;
/// How long the miner waits for a transport that is not running before it
/// reports the failure. A transport whose peers are gone keeps it waiting.
pub(super) const TRANSPORT_LOSS: Duration = Duration::from_secs(120);

#[derive(Clone, Copy)]
pub(super) struct MiningConfig {
    pub(super) payout: Hash,
    pub(super) grant: Option<Hash>,
    /// Mine without peers. Only the configuration file of a private network
    /// sets this. Every other miner waits for a current checked parent.
    pub(super) isolated: bool,
}

impl MiningConfig {
    pub(super) fn from_fields(fields: &Value) -> Result<Self, Failure> {
        let read = |value: &Value| value.as_str().and_then(parse_hash).ok_or(ARGUMENTS);
        Ok(Self {
            payout: read(fields.get("payout").ok_or(ARGUMENTS)?)?,
            grant: fields.get("grant").map(read).transpose()?,
            isolated: false,
        })
    }

    #[cfg(test)]
    pub(super) fn check(self, config: &Root) -> Result<Self, Failure> {
        self.checked(config).map(|(config, _)| config)
    }

    /// The configured choice for this payout, with the search threads the
    /// file asks for.
    pub(super) fn checked(self, config: &Root) -> Result<(Self, NonZeroUsize), Failure> {
        let setup = Setup::read(config)?.ok_or(Failure::Interface(Code::PermissionDenied))?;
        if setup.payout != self.payout || self.grant.is_some_and(|id| Some(id) != setup.grant) {
            return Err(Code::PermissionDenied.into());
        }
        Ok((setup.config(), setup.workers()))
    }
}

fn parse_hash(hex: &str) -> Option<Hash> {
    blake3::Hash::from_hex(hex)
        .ok()
        .map(|hash| *hash.as_bytes())
}

/// Mining without peers is a private network's choice only.
pub(super) fn check_isolated(isolated: bool, network: u32) -> Result<(), Code> {
    if isolated && network < PRIVATE_NETWORKS {
        return Err(Code::PermissionDenied);
    }
    Ok(())
}

/// The digest the host signer's custody is bound to: the approved data
/// directory path.
pub(super) fn data_identity(path: &std::path::Path) -> Hash {
    *blake3::hash(path.as_os_str().as_encoded_bytes()).as_bytes()
}

/// The digest the page's saved start is bound to: the approved data
/// directory path and the pin of the directory the node opened there. A
/// start saved for another directory, also one now at the same path, or
/// bound to the path alone, waits for a new confirmation.
pub(super) fn start_identity(path: &std::path::Path, data: &Root) -> io::Result<Hash> {
    let pin = super::launcher::directory_pin(data)?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(path.as_os_str().as_encoded_bytes());
    hasher.update(&[0]);
    hasher.update(pin.as_bytes());
    Ok(*hasher.finalize().as_bytes())
}

/// The whole host mining file. Absent, unreadable or malformed
/// configuration permits no mining. `threads`, `start` and `data` are what
/// the dashboard page sets: the search threads, whether a plain node start
/// mines, and the [`start_identity`] of the data directory that start was
/// confirmed for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Setup {
    pub(super) payout: Hash,
    pub(super) grant: Option<Hash>,
    pub(super) isolated: bool,
    pub(super) threads: Option<u32>,
    pub(super) start: bool,
    pub(super) data: Option<Hash>,
}

impl Setup {
    /// The file in the config root, or `None` when there is none. A file
    /// that cannot be read as written permits no mining.
    pub(super) fn read(config: &Root) -> Result<Option<Self>, Failure> {
        let denied = || Failure::Interface(Code::PermissionDenied);
        let raw = match private::read_config(config, CONFIG, MAX_BYTES) {
            Ok(raw) => raw,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(Failure::startup_io(error, denied())),
        };
        Self::parse(&raw).map(Some).ok_or_else(denied)
    }

    /// The one reading of the file bytes, for the runner and the page alike.
    pub(super) fn parse(raw: &[u8]) -> Option<Self> {
        let Ok(Value::Object(fields)) = decode_document(raw, SHAPE) else {
            return None;
        };
        if fields.get("version") != Some(&Value::Integer(1)) {
            return None;
        }
        let hash = |name| fields.get(name).and_then(Value::as_str).map(parse_hash);
        let flag = |name| match fields.get(name) {
            None => Some(false),
            Some(Value::Bool(value)) => Some(*value),
            Some(_) => None,
        };
        let threads = match fields.get("threads") {
            None => None,
            Some(Value::Integer(threads)) => Some(u32::try_from(*threads).ok().filter(|n| *n > 0)?),
            Some(_) => return None,
        };
        let (payout, grant) = match (hash("payout"), hash("grant")) {
            (Some(Some(payout)), None) => (payout, None),
            (Some(Some(payout)), Some(Some(grant))) => (payout, Some(grant)),
            _ => return None,
        };
        let data = match hash("data") {
            None => None,
            Some(Some(data)) => Some(data),
            Some(None) => return None,
        };
        Some(Self {
            payout,
            grant,
            isolated: flag("isolated")?,
            threads,
            start: flag("start")?,
            data,
        })
    }

    /// The canonical file bytes. [`Setup::parse`] reads them back unchanged.
    pub(super) fn encode(&self) -> Result<Vec<u8>, Code> {
        let hex = |hash: &Hash| Value::String(blake3::Hash::from_bytes(*hash).to_hex().to_string());
        let mut fields = std::collections::BTreeMap::new();
        fields.insert("version".to_owned(), Value::Integer(1));
        fields.insert("payout".to_owned(), hex(&self.payout));
        if let Some(grant) = &self.grant {
            fields.insert("grant".to_owned(), hex(grant));
        }
        if self.isolated {
            fields.insert("isolated".to_owned(), Value::Bool(true));
        }
        if let Some(threads) = self.threads {
            fields.insert("threads".to_owned(), Value::Integer(threads.into()));
        }
        fields.insert("start".to_owned(), Value::Bool(self.start));
        if let Some(data) = &self.data {
            fields.insert("data".to_owned(), hex(data));
        }
        encode_document(&Value::Object(fields), SHAPE).map_err(|_| Code::Internal)
    }

    pub(super) fn config(&self) -> MiningConfig {
        MiningConfig {
            payout: self.payout,
            grant: self.grant,
            isolated: self.isolated,
        }
    }

    /// The search threads this file asks for, within the cores this
    /// process may use.
    pub(super) fn workers(&self) -> NonZeroUsize {
        let cap = workers();
        self.threads
            .and_then(|threads| NonZeroUsize::new(usize::try_from(threads).ok()?))
            .map_or(cap, |threads| threads.min(cap))
    }

    /// Whether a plain node start of the data directory whose
    /// [`start_identity`] is `data` mines: the page confirmed a start for
    /// that directory.
    pub(super) fn starts(&self, data: &Hash) -> bool {
        self.start && self.data.as_ref() == Some(data)
    }
}

/// The saved page start a plain node start of `data` resumes, if any. A
/// start confirmed for another data directory waits for a new one.
pub(super) fn autostart(config: &Root, data: &Hash) -> Option<Setup> {
    Setup::read(config)
        .ok()
        .flatten()
        .filter(|setup| setup.starts(data))
}

/// Half the cores this process may use, at least one: what the page offers
/// first.
pub(super) fn default_threads() -> NonZeroUsize {
    NonZeroUsize::new(workers().get() / 2).unwrap_or(NonZeroUsize::MIN)
}

/// A thread count the page may ask for: at least one, at most [`workers`].
pub(super) fn check_threads(threads: u64) -> Result<u32, Code> {
    let cap = u64::try_from(workers().get()).unwrap_or(u64::MAX);
    if threads == 0 || threads > cap {
        return Err(Code::LimitExceeded);
    }
    u32::try_from(threads).map_err(|_| Code::LimitExceeded)
}

/// Measurements of the current runner. The rate ages out even if the runner
/// has no recent work or exits without a final publication. Without a rate
/// the search is still being set up or its last sample is too old. That is
/// not a rate of zero.
#[derive(Default)]
pub(super) struct Statistics(Mutex<Counters>, Orders, Mutex<Option<Producer>>);

struct Producer {
    payout: Hash,
    grant: Option<Hash>,
    key: Option<Vec<u8>>,
}

/// How long a measured rate describes the running search.
const FRESH: Duration = Duration::from_secs(5);

#[derive(Default)]
struct Counters {
    rate: Option<(Instant, u64)>,
    stale: u64,
}

impl Statistics {
    fn update(&self) -> std::sync::MutexGuard<'_, Counters> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(super) fn has_producer(&self) -> bool {
        self.producer().is_some()
    }

    fn producer(&self) -> std::sync::MutexGuard<'_, Option<Producer>> {
        self.2
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The rate measured within the last [`FRESH`] and the stale searches.
    pub(super) fn values(&self, now: Instant) -> (Option<u64>, u64) {
        let stats = self.update();
        let rate = stats
            .rate
            .filter(|(at, _)| now.saturating_duration_since(*at) < FRESH)
            .map(|(_, rate)| rate);
        (rate, stats.stale)
    }

    /// Keep the rate a sample measured at `now`, or drop the last one.
    pub(super) fn measured(&self, now: Instant, rate: Option<u64>) {
        self.update().rate = rate.map(|rate| (now, rate));
    }
}

/// The dashboard page's way to the host miner of a running node. The node
/// opens it when it starts its mining control thread. Without one, as under
/// a foreground `mining run` or a light node, page orders are unavailable.
#[derive(Default)]
struct Orders(Mutex<Option<Control>>);

struct Control {
    config: Root,
    /// The [`start_identity`] a page start is saved with.
    data: Hash,
    send: std::sync::mpsc::Sender<Order>,
    running: Arc<AtomicBool>,
    failure: Arc<Mutex<Option<Code>>>,
}

/// What the control thread does next. Each order first stops a running
/// miner and waits until it has drained.
pub(super) enum Order {
    Start(MiningConfig, NonZeroUsize),
    Stop,
    End,
}

impl Statistics {
    fn orders(&self) -> std::sync::MutexGuard<'_, Option<Control>> {
        self.1
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The protected config root the page's mining choice is written to.
    pub(super) fn config_root(&self) -> Result<Root, Code> {
        self.orders()
            .as_ref()
            .map(|control| control.config.clone())
            .ok_or(Code::Unavailable)
    }

    /// The [`start_identity`] of the data directory a page start is
    /// confirmed for.
    pub(super) fn data(&self) -> Result<Hash, Code> {
        self.orders()
            .as_ref()
            .map(|control| control.data)
            .ok_or(Code::Unavailable)
    }

    /// Hand an order to the control thread. It runs outside the admission
    /// lock, so this returns before the miner has started or stopped.
    pub(super) fn send(&self, order: Order) -> Result<(), Code> {
        let orders = self.orders();
        let control = orders.as_ref().ok_or(Code::Unavailable)?;
        if matches!(order, Order::Start(..)) {
            *lock(&control.failure) = None;
        }
        control.send.send(order).map_err(|_| Code::Unavailable)
    }

    /// Whether a miner the page started runs now, and why the last one
    /// stopped or did not start.
    pub(super) fn running(&self) -> (bool, Option<Code>) {
        self.orders().as_ref().map_or((false, None), |control| {
            (
                control.running.load(Ordering::Acquire),
                *lock(&control.failure),
            )
        })
    }
}

// The dashboard route tests that read these run on Unix.
#[cfg(all(test, unix))]
impl Statistics {
    /// Take page orders on `config` without a control thread, so a test reads
    /// what the routes ask for instead of starting a miner.
    pub(super) fn take_orders(&self, config: Root, data: Hash) -> std::sync::mpsc::Receiver<Order> {
        let (send, receive) = std::sync::mpsc::channel();
        *self.orders() = Some(Control {
            config,
            data,
            send,
            running: Arc::default(),
            failure: Arc::default(),
        });
        receive
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Clears the running flag when the miner thread ends, also by unwinding.
struct Running(Arc<AtomicBool>);

impl Drop for Running {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// The thread that starts and stops the host miner for the page while the
/// node runs. [`Controller::finish`] stops a running miner and waits for
/// it before the stores are released.
///
/// The page's miner is the node's one producer while it runs, as the host
/// runner of `mining run` is (spec 08 §11.5): it mines the training host's
/// released openings, queued commitments and queued transfers before an
/// empty block, for its own payout. A node with a training payout stops
/// its training producer for that time and resumes it once the miner has
/// stopped or failed.
pub(super) struct Controller {
    send: std::sync::mpsc::Sender<Order>,
    thread: std::thread::JoinHandle<()>,
    turn: Arc<Turn>,
    /// The hold a start through [`Controller::order`] took, until the
    /// thread has taken its own.
    early: Arc<Mutex<Option<Hold>>>,
}

impl Controller {
    /// `data` is the [`data_identity`] the signer's custody is bound to and
    /// `start` the [`start_identity`] the page's starts are saved with.
    pub(super) fn start(
        admission: &Arc<Admission<Node>>,
        monitor: Option<Arc<Monitor>>,
        config: Root,
        (data, start): (Hash, Hash),
        range: u64,
    ) -> Result<Self, Failure> {
        let (send, receive) = std::sync::mpsc::channel();
        let running = Arc::new(AtomicBool::new(false));
        let failure = Arc::new(Mutex::new(None));
        let turn = admission.update(|_, node| {
            *node.22.orders() = Some(Control {
                config,
                data: start,
                send: send.clone(),
                running: Arc::clone(&running),
                failure: Arc::clone(&failure),
            });
            node.13.turn()
        })?;
        let admission = Arc::clone(admission);
        let early = Arc::new(Mutex::new(None::<Hold>));
        let (control_turn, taken) = (Arc::clone(&turn), Arc::clone(&early));
        let thread = std::thread::Builder::new()
            .name("nacre-mining-control".into())
            .spawn(move || {
                let turn = control_turn;
                let mut current = None::<(std::thread::JoinHandle<()>, Halt)>;
                while let Ok(order) = receive.recv() {
                    // A start takes production from the training producer
                    // once its step in flight ends, before a miner it
                    // replaces lets go. The new miner keeps the hold.
                    let hold = matches!(order, Order::Start(..)).then(|| turn.hold());
                    drop(lock(&taken).take());
                    if let Some((thread, halt)) = current.take() {
                        halt.request();
                        let _ = thread.join();
                    }
                    let (config, workers, hold) = match (order, hold) {
                        (Order::Start(config, workers), Some(hold)) => (config, workers, hold),
                        (Order::End, _) => break,
                        _ => continue,
                    };
                    // Nobody answers a terminal prompt here: a stake key
                    // opens only from the host's OS-protected store.
                    let started =
                        start_with(&admission, config, workers, &data, Unlock::Unattended)
                            .map_err(|error| error.details().1);
                    let (mut miner, halt) = match started {
                        Ok(started) => started,
                        Err(code) => {
                            *lock(&failure) = Some(code);
                            continue;
                        }
                    };
                    if let Some(monitor) = &monitor {
                        miner.host_mut().supervise(Arc::clone(monitor));
                    }
                    running.store(true, Ordering::Release);
                    let flag = Running(Arc::clone(&running));
                    let failed = Arc::clone(&failure);
                    let thread = std::thread::Builder::new()
                        .name("nacre-miner".into())
                        .spawn(move || {
                            // Production returns to the training producer
                            // when this miner ends, also by unwinding.
                            let _hold = hold;
                            let _running = flag;
                            let result = miner.run(host_time, range, |_| false);
                            // Drain VM work and publish the stopped state.
                            let drained = miner.drain();
                            if let Err(code) = result.and(drained.map(drop)) {
                                *lock(&failed) = Some(code);
                            }
                        });
                    match thread {
                        Ok(thread) => current = Some((thread, halt)),
                        Err(_) => *lock(&failure) = Some(Code::Unavailable),
                    }
                }
                if let Some((thread, halt)) = current.take() {
                    halt.request();
                    let _ = thread.join();
                }
            })
            .map_err(|error| Failure::required_io(error, Code::Unavailable))?;
        Ok(Self {
            send,
            thread,
            turn,
            early,
        })
    }

    /// Hand the first order to the thread, for a node start that mines. A
    /// start holds production before this returns, so a training producer
    /// started after it makes no block before the miner runs. Never call
    /// this under the admission lock: the hold waits for a producer step.
    pub(super) fn order(&self, order: Order) {
        if matches!(order, Order::Start(..)) {
            let hold = self.turn.hold();
            *lock(&self.early) = Some(hold);
        }
        let _ = self.send.send(order);
    }

    /// Stop a running miner, wait until it has drained and end the thread.
    pub(super) fn finish(self) {
        let _ = self.send.send(Order::End);
        let _ = self.thread.join();
    }
}

/// The served node as the runner's host. Every node access takes the
/// admission lock and refuses after an accepted `node/stop`.
pub(crate) struct Hosted {
    admission: Arc<Admission<Node>>,
    stopping: tokio::sync::watch::Receiver<bool>,
    halt: Arc<AtomicBool>,
    publisher: Publisher,
    grant: Option<Hash>,
    statistics: Arc<Statistics>,
    /// The training owner's producer input generation.
    inputs: Arc<AtomicU64>,
    network: Network,
    isolated: bool,
    /// The service resource caps, once the daemon supervises them.
    monitor: Option<Arc<Monitor>>,
    /// The published reason work waits, while it waits.
    waiting: Option<Warning>,
    /// Since when the transport has been continuously absent, whatever the
    /// published reason work waits for.
    absent_since: Option<Instant>,
}

/// Whether the node may issue mining work on its head now: a running
/// transport with a usable peer, a running sync job, and a complete follow
/// round on that link that found the head current. Otherwise the reason
/// work waits.
pub(super) fn readiness(node: &Node) -> Result<Link, Warning> {
    let Some(link) = node.16.link() else {
        return Err(if node.16.summary().transport {
            Warning::NoPeer
        } else {
            Warning::NoTransport
        });
    };
    if Follow::idle_reason(node).is_some() {
        return Err(Warning::NotFollowing);
    }
    let head = node
        .0
        .read(Select::Head)
        .map_err(|_| Warning::CatchingUp)?
        .snapshot()
        .head;
    match node.17.current() {
        Some(current) if current.link == link && current.head == head => Ok(link),
        _ => Err(Warning::CatchingUp),
    }
}

impl Host for Hosted {
    type Source = Objects;
    type Data = Public;
    type Error = Code;

    fn node<T>(
        &self,
        run: impl FnOnce(&mut Coordinator<Objects>) -> Result<T, Code>,
    ) -> Result<T, Code> {
        self.admission.update(|_, node| {
            node.6.check_open()?;
            run(&mut node.0)
        })?
    }

    fn stopping(&self) -> bool {
        *self.stopping.borrow() || self.halt.load(Ordering::Acquire)
    }

    fn generation(&self) -> u64 {
        self.inputs.load(Ordering::Acquire)
    }

    fn next(&self, payout: Hash, now_ms: u64) -> Result<Option<Next>, Code> {
        self.next_with(now_ms, |node, parent, time_ms| {
            feed(node, parent, payout, time_ms, self.grant, || {
                self.stopping()
            })
        })
    }

    fn stage(
        &self,
        registered: &[Hash],
        stage: impl FnOnce(&mut Coordinator<Objects>) -> Result<Mined, Code>,
    ) -> Result<Mined, Code> {
        self.admission.update_publishing(|auth, journal, node| {
            node.6.check_open()?;
            node.check_writable()?;
            // A halted miner publishes nothing, also on a pass after its
            // check ran with the lock released: a miner that replaces it
            // mines that parent for its own payout.
            if self.stopping() {
                return Ok(Mined::Stale);
            }
            // An admitted dispute relay is adjudicated before a found block
            // can move the checkpoint. The runner rebinds and mines again
            // (spec 06 Finality and recovery).
            if node.21.holds_checkpoint() {
                return Ok(Mined::Stale);
            }
            // A found block is published only on a parent the peers still
            // confirm, under the same lock as the staging. A miner that lost
            // its readiness produces nothing.
            if !self.isolated && readiness(node).is_err() {
                return Ok(Mined::Stale);
            }
            let parent = node
                .0
                .read(Select::Head)
                .map_err(|error| read_code(&error))?
                .snapshot()
                .head;
            let mined = stage(&mut node.0);
            // The stage's selection publishes the best staged branch, this
            // block's or another that won, and that head can be in another
            // domain. Its grants are registered under this lock. A failed
            // registration stops no mining (spec 08 §11.1).
            let _ = node.refresh_domain(auth, journal);
            let mined = mined?;
            if let Mined::Staged(at) = mined {
                // The node's own child of a current parent is current.
                node.17.advance(parent, at);
                if !registered.is_empty() {
                    super::training_host::observe_registered(node, registered, at)?;
                }
                super::exam_post::reconcile(&node.0, &mut node.5)?;
            }
            Ok(mined)
        })?
    }

    fn publish(&mut self, activity: Activity<'_>) -> Result<(), Code> {
        // The publication carries its parent and revision. If selection moves
        // after the check below, readers and the search both discard it.
        // Keep disk writes outside the admission lock.
        match activity {
            Activity::Stopped => self.publisher.activity(host_state::Activity::Stopped),
            Activity::Idle => self.publisher.idle(),
            Activity::Finished(mined) => self.publisher.finish(mined),
            Activity::Candidate(record) => {
                let current = self.node(|node| {
                    let head = node.read(Select::Head).map_err(|error| read_code(&error))?;
                    Ok(record.parent == head.snapshot())
                })?;
                if current {
                    self.publisher.candidate(record)
                } else {
                    self.publisher.idle()
                }
            }
        }
        .map_err(|_| Code::Unavailable)
    }

    fn hash_rate(&self, rate: Option<u64>) {
        self.statistics.measured(Instant::now(), rate);
    }

    fn searched(&self, outcome: &Mined) {
        if *outcome == Mined::Stale {
            let mut stats = self.statistics.update();
            stats.stale = stats.stale.saturating_add(1);
        }
    }

    fn transient(error: &Code) -> bool {
        // Held VM capacity or a work key that is not yet available.
        matches!(error, Code::Busy | Code::MissingData)
    }

    fn ready(&mut self) -> Result<bool, Code> {
        // Every poll checks the transport, also while a resource cap holds
        // work, so no other wait extends the bound. Only a returned
        // transport, or a mode that needs none, clears it. A transport that
        // never returns ends the miner, so the service manager sees it
        // instead of an idle process.
        if self.isolated || self.network.summary().transport {
            self.absent_since = None;
        } else if self.absent_since.get_or_insert_with(Instant::now).elapsed() >= TRANSPORT_LOSS {
            return Err(Code::Unavailable);
        }
        let ready = if self
            .monitor
            .as_ref()
            .is_some_and(|monitor| monitor.holds_work())
        {
            Err(Warning::ResourceLimit)
        } else if self.isolated {
            Ok(())
        } else {
            self.admission.update(|_, node| {
                node.6.check_open()?;
                Ok::<_, Code>(readiness(node).map(drop))
            })??
        };
        match ready {
            Ok(()) => {
                if self.waiting.take().is_some() {
                    self.network
                        .record(TransportEvent::Mining(MiningEvent::Resumed));
                    self.publisher.idle().map_err(|_| Code::Unavailable)?;
                }
                Ok(true)
            }
            Err(warning) => {
                if self.waiting != Some(warning) {
                    self.waiting = Some(warning);
                    self.network
                        .record(TransportEvent::Mining(MiningEvent::Waiting(warning)));
                    self.publisher
                        .activity(host_state::Activity::IdleWarning(warning))
                        .map_err(|_| Code::Unavailable)?;
                }
                Ok(false)
            }
        }
    }

    fn shed(&self) -> bool {
        self.monitor
            .as_ref()
            .is_some_and(|monitor| monitor.sheds_memory())
    }
}

impl Drop for Hosted {
    fn drop(&mut self) {
        *self.statistics.producer() = None;
    }
}

impl Hosted {
    /// Hold new work while the service is at a resource cap.
    pub(super) fn supervise(&mut self, monitor: Arc<Monitor>) {
        self.monitor = Some(monitor);
    }

    /// Why work waits, while it waits.
    #[cfg(all(test, unix))]
    pub(super) fn waiting(&self) -> Option<Warning> {
        self.waiting
    }

    /// The current wait found no running transport since `since`.
    #[cfg(all(test, unix))]
    pub(super) fn test_transport_absent_since(&mut self, since: Instant) {
        self.absent_since = Some(since);
    }

    #[cfg(test)]
    pub(super) fn test_score(
        &self,
        scorer: impl FnOnce() -> Result<(), Code>,
    ) -> Result<bool, Code> {
        self.next_with(host_time(), |node, parent, _| {
            let pin = node
                .0
                .pin_landing(parent)
                .map_err(|error| read_code(&error))?;
            Ok(FeedSnapshot::Score(move |_: &mut Decided| {
                let result = scorer();
                drop(pin);
                result.map(|()| None)
            }))
        })
        .map(|next| next.is_some())
    }

    fn next_with<F: FnOnce(&mut Decided) -> Scored>(
        &self,
        now_ms: u64,
        capture: impl FnOnce(&Node, BranchSnapshot, u64) -> Result<FeedSnapshot<F>, Code>,
    ) -> Result<Option<Next>, Code> {
        let (parent, time_ms, generation, inputs) = self.admission.update(|_, node| {
            node.6.check_open()?;
            node.check_writable()?;
            let parent = node
                .0
                .read(Select::Head)
                .map_err(|error| read_code(&error))?
                .snapshot();
            let time_ms = child_time(&node.0, now_ms).map_err(|error| read_code(&error))?;
            // Inputs queued after this read preempt an empty block.
            let generation = self.generation();
            let inputs = capture(node, parent, time_ms)?;
            Ok::<_, Code>((parent, time_ms, generation, inputs))
        })??;
        let feed = match inputs {
            FeedSnapshot::Ready(feed) => feed,
            FeedSnapshot::Score(score) => {
                let mut decided = Decided::new();
                let result = score(&mut decided);
                let current = self.admission.update(|_, node| {
                    node.6.check_open()?;
                    node.check_writable()?;
                    // The producer's own decision on a released edit is kept
                    // for its contributor before the feed's result is used
                    // (spec 05 Private measurements). Its record names the
                    // parent it was scored on.
                    record_decisions(node, decided)?;
                    let head = node
                        .0
                        .read(Select::Head)
                        .map_err(|error| read_code(&error))?;
                    Ok::<_, Code>(head.snapshot() == parent)
                })??;
                if !current || self.stopping() {
                    return Ok(None);
                }
                result?
            }
        };
        Ok(Some(Next {
            time_ms,
            generation,
            feed,
        }))
    }
}

/// A scored feed's result. The landing decisions it reached go to the
/// pass's list as it scores (spec 05 Private measurements).
type Scored = Result<Option<Feed>, Code>;

enum FeedSnapshot<F> {
    Ready(Option<Feed>),
    Score(F),
}

/// Capture the mining feed's producer inputs (spec 08 §11.5) against one
/// parent. The first ready ordinary result or error is used only if the earlier
/// landings yield no template.
fn feed<F: Fn() -> bool>(
    node: &Node,
    head: BranchSnapshot,
    payout: Hash,
    time_ms: u64,
    grant: Option<Hash>,
    stopping: F,
) -> Result<FeedSnapshot<impl FnOnce(&mut Decided) -> Scored + use<F>>, Code> {
    let code = |error: nacre_order::node::Failure| read_code(&error);
    if node
        .0
        .read(Select::Head)
        .map_err(code)?
        .next_exam_transition()
    {
        let template = CheckedWorkTemplate::prepare(
            &node.0,
            head,
            payout,
            time_ms,
            CheckedWorkRequest::Transactions {
                registrations: &[],
                transactions: &[],
            },
        )
        .map_err(code)?;
        return Ok(FeedSnapshot::Ready(template.map(|template| Feed {
            work: Fed::Checked(template),
            registered: Vec::new(),
        })));
    }
    let mut landings = Vec::new();
    let ordinary = first(node, |node, parent, request| {
        let checked = |request| {
            CheckedWorkTemplate::prepare(&node.0, parent, payout, time_ms, request).map_err(code)
        };
        match request {
            Request::Landing(landing) => {
                landings.push(landing);
                Ok(None)
            }
            Request::Registration { id, signed } => {
                let (_, _, _, registered) = node
                    .0
                    .prepare_registration_block_with_budget(
                        parent,
                        payout,
                        time_ms,
                        [signed],
                        1,
                        signed.len(),
                    )
                    .map_err(code)?;
                Ok(registered.contains(&id).then(|| Feed {
                    work: Fed::Registrations(vec![signed.to_vec()]),
                    registered,
                }))
            }
            Request::Transactions { signed, kind } => {
                let template = checked(CheckedWorkRequest::Transactions {
                    registrations: &[],
                    transactions: signed,
                })?;
                Ok(template
                    .filter(|template| kind.included(template.transactions()))
                    .map(|template| Feed {
                        work: Fed::Checked(template),
                        registered: Vec::new(),
                    }))
            }
        }
    });
    if landings.is_empty() {
        return ordinary.map(FeedSnapshot::Ready);
    }
    let mut pin = node.0.pin_landing(head).map_err(code)?;
    Ok(FeedSnapshot::Score(move |decided: &mut Decided| {
        for landing in landings {
            if stopping() {
                return Ok(None);
            }
            let principal = landing.principal;
            let signed = [landing.signed.as_slice()];
            let mut decision = |decision| decided.push((principal.clone(), decision));
            let prepared = match grant {
                Some(grant) => pin
                    .prepare_backed_explained(
                        payout,
                        time_ms,
                        grant,
                        (&landing.proof, &signed, &landing.payloads),
                        &mut decision,
                    )
                    .map(|work| work.map(Fed::Scored)),
                None => pin
                    .prepare_explained(
                        payout,
                        time_ms,
                        &landing.proof,
                        &signed,
                        &landing.payloads,
                        &mut decision,
                    )
                    .map(|work| work.map(Fed::Checked)),
            }
            .map_err(code)?;
            if let Some(work) = prepared {
                return Ok(Some(Feed {
                    work,
                    registered: Vec::new(),
                }));
            }
        }
        ordinary
    }))
}

impl From<WorkFailure> for Code {
    fn from(error: WorkFailure) -> Self {
        match error {
            WorkFailure::Stale => Code::WrongBranch,
            WorkFailure::ReentrantSearch => Code::Busy,
            WorkFailure::Node(error) => read_code(&error),
        }
    }
}

pub(crate) type Miner = Runner<Hosted>;

/// Stops the runner without the guarded owner, for example when the
/// listeners fail. An accepted `node/stop` also stops it.
pub(super) struct Halt(Arc<AtomicBool>);

impl Halt {
    pub(super) fn request(&self) {
        self.0.store(true, Ordering::Release);
    }
}

/// Open the one host publication and, for an explicitly pinned grant,
/// unlock the dedicated local identity once: from the OS-protected store
/// where the host opted in, else by its password in the terminal. `data`
/// is the [`data_identity`] of the served data directory.
pub(super) fn start(
    admission: &Arc<Admission<Node>>,
    config: MiningConfig,
    workers: NonZeroUsize,
    data: &Hash,
) -> Result<(Miner, Halt), Failure> {
    start_with(admission, config, workers, data, Unlock::Terminal)
}

fn start_with(
    admission: &Arc<Admission<Node>>,
    config: MiningConfig,
    workers: NonZeroUsize,
    data: &Hash,
    unlock: Unlock,
) -> Result<(Miner, Halt), Failure> {
    let MiningConfig {
        payout,
        grant,
        isolated,
    } = config;
    let (publisher, stopping, inputs, statistics, network) = admission.update(|_, node| {
        node.6.check_open()?;
        if isolated {
            let at = node
                .0
                .read(Select::Head)
                .map_err(|error| read_code(&error))?
                .at();
            check_isolated(isolated, at.network)?;
        }
        Ok::<_, Code>((
            Publisher::open(&node.2),
            node.6.subscribe(),
            node.13.inputs(),
            Arc::clone(&node.22),
            node.16.clone(),
        ))
    })??;
    let mut publisher = publisher.map_err(|error| {
        if error.kind() == io::ErrorKind::WouldBlock {
            Code::Busy.into()
        } else {
            Failure::required_io(error, Code::Unavailable)
        }
    })?;
    if publisher.configuration() != Some((payout, grant)) {
        publisher
            .configure(payout, grant)
            .map_err(|error| Failure::required_io(error, Code::Unavailable))?;
    }
    let signer = grant.and_then(|id| {
        admission
            .update(|_, node| unlock_signer(node, payout, id, data, unlock))
            .ok()
            .flatten()
    });
    let missing_signer = if grant.is_some() && signer.is_none() {
        Some(host_state::Warning::Unavailable)
    } else {
        None
    };
    publisher.warn(missing_signer);
    *statistics.producer() = Some(Producer {
        payout,
        grant,
        key: signer
            .as_ref()
            .and_then(MiningSigner::public_key)
            .map(<[u8]>::to_vec),
    });
    *statistics.update() = Counters::default();
    let halt = Arc::new(AtomicBool::new(false));
    let host = Hosted {
        admission: Arc::clone(admission),
        stopping,
        halt: Arc::clone(&halt),
        publisher,
        grant,
        statistics,
        inputs,
        network,
        isolated,
        monitor: None,
        waiting: None,
        absent_since: None,
    };
    let miner = Runner::configured(
        host,
        payout,
        grant,
        signer.map(|signer| Box::new(signer) as Box<dyn crate::mining::lifecycle::MiningSigner>),
        workers,
    )
    .map_err(Failure::Interface)?;
    Ok((miner, Halt(halt)))
}

/// Check the live producer's installed key and the sole edit's score bond
/// against both balances required by settlement.
pub(super) fn preview_backing(
    node: &Node,
    pin: &ReadPin<'_>,
    opening: &nacre_ledger::Ledger,
    height: u64,
) -> Result<bool, Code> {
    use nacre_rules::grants::{GrantAuthorization, GrantSnapshot, ScoreMode, lock_score};

    let producer = node.22.producer();
    let Some(Producer {
        payout,
        grant: Some(grant_id),
        key: Some(key),
    }) = producer.as_ref()
    else {
        return Ok(false);
    };
    let grant = |ledger: &nacre_ledger::Ledger| {
        let grant = ledger.mining_grant(*payout).map_err(|_| Code::Unverified)?;
        let account = ledger.account(*payout).map_err(|_| Code::Unverified)?;
        Ok::<_, Code>(grant.zip(account))
    };
    let Some((parent, parent_owner)) = grant(pin.ledger().ledger())? else {
        return Ok(false);
    };
    let Some((current, current_owner)) = grant(opening)? else {
        return Ok(false);
    };
    let parameters = pin.mining_grant_parameters();
    let reward = pin
        .ledger()
        .next_improvement_subsidy()
        .map_err(|_| Code::Unverified)?;
    let required = parameters
        .required(reward, 0)
        .map_err(|_| Code::Unverified)?;
    Ok(lock_score(
        parameters,
        height,
        Some(GrantSnapshot {
            grant: parent.view(*payout),
            owner_epoch: parent_owner.auth_epoch,
        }),
        Some(GrantSnapshot {
            grant: current.view(*payout),
            owner_epoch: current_owner.auth_epoch,
        }),
        GrantAuthorization {
            producer: *payout,
            grant_id: *grant_id,
            verified_key: key,
        },
        ScoreMode::Backed { amount: required },
    )
    .is_ok())
}

fn unlock_signer(
    node: &Node,
    payout: Hash,
    grant: Hash,
    data: &Hash,
    unlock: Unlock,
) -> Option<HostSigner> {
    use crate::wallet::{PrivateTerminal, Prompt};

    let pin = node.0.read(Select::Head).ok()?;
    let ledger = pin.ledger().ledger();
    let at = pin.at();
    let net = nacre_crypto::Net::new(at.network, at.fork).ok()?;
    let dir = node.2.mining_host(false).ok()?;
    let identity = LockedIdentity::read_locked(private::open(&dir, IDENTITY).ok()?).ok()?;
    let grant_pin = GrantPin::configure(identity.public_key(), net, payout, grant, ledger).ok()?;
    let stored = nacre_host::custody::system()
        .map_err(|_| custody::Refusal::Unavailable)
        .and_then(|store| custody::open(&dir, store, data, identity.public_key()));
    match custody::source(unlock, stored) {
        Source::Sealed(seeds) => {
            return HostSigner::unlock_sealed(identity, grant_pin, seeds.expose(), ledger).ok();
        }
        Source::Locked => return None,
        Source::Ask => {}
    }
    let mut terminal = super::cli::human_terminal().ok()?;
    let memory = nacre_host::available_memory().ok()?;
    terminal.reserve_input_memory(usize::try_from(memory).unwrap_or(usize::MAX));
    let status = super::mining_reads::status_at(node, pin.snapshot(), at, payout).ok()?;
    terminal
        .warn(&super::client::human_result(&status).ok()?)
        .ok()?;
    let password = terminal.secret(Prompt::KeystorePassword).ok()?;
    HostSigner::unlock(identity, grant_pin, password, ledger).ok()
}

/// Record the opt-in of `mining key-create` for the mining host `dir`.
pub(super) fn seal_custody(
    dir: &Root,
    store: &dyn nacre_host::custody::Store,
    data: &Hash,
    key: &[u8],
    seeds: &[u8],
) -> io::Result<()> {
    custody::seal(dir, store, data, key, seeds)
}

/// Remove an earlier opt-in of the mining host `dir`.
pub(super) fn forget_custody(
    dir: &Root,
    store: &dyn nacre_host::custody::Store,
    data: &Hash,
    key: &[u8],
) -> io::Result<()> {
    custody::forget(dir, store, data, key)
}

/// The process allowance for one search: the available cores within the
/// service thread cap. The work account still bounds dataset, cache and VM
/// memory.
pub(super) fn workers() -> NonZeroUsize {
    nacre_host::available_parallelism().unwrap_or(NonZeroUsize::MIN)
}

/// Host wall time in milliseconds. The runner clamps it into the header
/// window of each parent.
pub(super) fn host_time() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|time| u64::try_from(time.as_millis()).ok())
        .unwrap_or(0)
}

mod custody;

#[cfg(test)]
mod tests;
