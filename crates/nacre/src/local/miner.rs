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
    node::{BranchSnapshot, Coordinator, Select},
};

use crate::{
    failure::Failure,
    mining::{
        host::{Activity, Fed, Feed, Host, Mined, Next, Runner, child_time},
        lifecycle::WorkFailure,
        signer::{
            IDENTITY, LockedIdentity,
            backing::{GrantPin, HostSigner},
        },
    },
    status::Objects,
};

use super::{
    admit::Admission,
    branch::read_code,
    codec::{Value, decode_document},
    daemon::Node,
    follow::Follow,
    host_state::{self, Warning, publish::Publisher},
    limits::Monitor,
    manifest::schema::Code,
    network::{Link, Network},
    private,
    roots::Root,
    telemetry::{MiningEvent, TransportEvent},
    training_host::{Decided, Request, first, record_decisions},
};

/// The protected host mining configuration in the config root. Only the
/// host writes it, like the approvals and grants beside it.
pub(super) const CONFIG: &str = "mining.json";
const SHAPE: &str = "{version:U,payout:H,grant?:H,isolated?:B}";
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

    pub(super) fn check(self, config: &Root) -> Result<Self, Failure> {
        let (payout, grant, isolated) = configured(config)?;
        if payout != self.payout || self.grant.is_some_and(|id| Some(id) != grant) {
            return Err(Code::PermissionDenied.into());
        }
        Ok(Self {
            payout,
            grant,
            isolated,
        })
    }
}

fn parse_hash(hex: &str) -> Option<Hash> {
    blake3::Hash::from_hex(hex)
        .ok()
        .map(|hash| *hash.as_bytes())
}

/// The configured payout, grant and isolated choice. Absent, unreadable or
/// malformed configuration permits no mining.
fn configured(config: &Root) -> Result<(Hash, Option<Hash>, bool), Failure> {
    let denied = || Failure::Interface(Code::PermissionDenied);
    let raw = match private::read_config(config, CONFIG, MAX_BYTES) {
        Ok(raw) => raw,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Err(denied()),
        Err(error) => return Err(Failure::startup_io(error, denied())),
    };
    let Ok(Value::Object(fields)) = decode_document(&raw, SHAPE) else {
        return Err(denied());
    };
    if fields.get("version") != Some(&Value::Integer(1)) {
        return Err(denied());
    }
    let hash = |name| fields.get(name).and_then(Value::as_str).map(parse_hash);
    let isolated = match fields.get("isolated") {
        None => false,
        Some(Value::Bool(isolated)) => *isolated,
        Some(_) => return Err(denied()),
    };
    match (hash("payout"), hash("grant")) {
        (Some(Some(payout)), None) => Ok((payout, None, isolated)),
        (Some(Some(payout)), Some(Some(grant))) => Ok((payout, Some(grant), isolated)),
        _ => Err(denied()),
    }
}

/// Measurements of the current foreground runner. The rate ages out even
/// if the runner has no recent work or exits without a final publication.
#[derive(Default)]
pub(super) struct Statistics(Mutex<Counters>);

#[derive(Default)]
struct Counters {
    rate: Option<(std::time::Instant, u64)>,
    won: u64,
    stale: u64,
}

impl Statistics {
    fn update(&self) -> std::sync::MutexGuard<'_, Counters> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(super) fn values(&self) -> (Option<u64>, u64, u64) {
        let stats = self.update();
        let rate = stats
            .rate
            .filter(|(at, _)| at.elapsed().as_secs() < 5)
            .map(|(_, rate)| rate);
        (rate, stats.won, stats.stale)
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
                {
                    let mut stats = self.statistics.update();
                    stats.won = stats.won.saturating_add(1);
                }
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

    fn hash_rate(&self, rate: u64) {
        self.statistics.update().rate = Some((std::time::Instant::now(), rate));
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
/// try to unlock the dedicated local identity once.
pub(super) fn start(
    admission: &Arc<Admission<Node>>,
    config: MiningConfig,
    workers: NonZeroUsize,
) -> Result<(Miner, Halt), Failure> {
    let MiningConfig {
        payout,
        grant,
        isolated,
    } = config;
    let (publisher, stopping, inputs, statistics, network) = admission.update(|_, node| {
        node.6.check_open()?;
        // Mining without peers is a private network's choice only.
        if isolated {
            let at = node
                .0
                .read(Select::Head)
                .map_err(|error| read_code(&error))?
                .at();
            if at.network < PRIVATE_NETWORKS {
                return Err(Code::PermissionDenied);
            }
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
            .update(|_, node| unlock(node, payout, id))
            .ok()
            .flatten()
    });
    let missing_signer = if grant.is_some() && signer.is_none() {
        Some(host_state::Warning::Unavailable)
    } else {
        None
    };
    publisher.warn(missing_signer);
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

fn unlock(node: &Node, payout: Hash, grant: Hash) -> Option<HostSigner> {
    use crate::wallet::{PrivateTerminal, Prompt};

    let pin = node.0.read(Select::Head).ok()?;
    let ledger = pin.ledger().ledger();
    let at = pin.at();
    let net = nacre_crypto::Net::new(at.network, at.fork).ok()?;
    let dir = node.2.mining_host(false).ok()?;
    let identity = LockedIdentity::read_locked(private::open(&dir, IDENTITY).ok()?).ok()?;
    let grant_pin = GrantPin::configure(identity.public_key(), net, payout, grant, ledger).ok()?;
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
