//! Sidecar process supervision. Consensus callers enqueue bounded commands and
//! receive transport events independently of process restart/backoff.

use crate::exchange::PART_TIMEOUT;
use crate::framing::{read_frame, write_frame};
use crate::message::{LogLevel, LogText, decode_sidecar, decode_start, encode_core, encode_ready};
use crate::quota::{PEER_PENDING_BYTES, PendingBudget, Reservation};
use crate::{
    AckStatus, Channel, CoreMessage, Message, RelayLimits, RelayMode, SidecarMessage,
    relay::MAX_RELAYS,
};
use crate::{Control, Data, Exchange, Get, Hello, Net, PeerHints, Route};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
#[cfg(windows)]
use std::ffi::OsStr;
use std::ffi::OsString;
use std::io::{self, Read};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TryRecvError};
use std::sync::{Arc, Condvar, LazyLock, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

#[cfg(unix)]
use std::cell::RefCell;
#[cfg(unix)]
use std::fs::{self, DirBuilder, File, OpenOptions, TryLockError};
#[cfg(unix)]
use std::io::Write;
#[cfg(unix)]
use std::net::Shutdown;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, OpenOptionsExt, PermissionsExt};
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
#[cfg(unix)]
use std::path::Path;
#[cfg(unix)]
use std::process::{Child, Command, Stdio};

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::serve_test_seen_storage;
#[cfg(windows)]
use windows::{LaunchState, Session};

const COMMAND_QUEUE: usize = 16;
const EVENT_QUEUE: usize = 32;
// Fetch replies and peer-down events share wire order with control traffic.
const REPLY_QUEUE: usize = COMMAND_QUEUE + EVENT_QUEUE + 64;
const MAX_CHANNELS: usize = 256;
const AUTH_TIMEOUT: Duration = Duration::from_secs(15);
const POLL: Duration = Duration::from_millis(50);
const WRITE_TIMEOUT: Duration = Duration::from_secs(2);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(3);
const HEALTH_INTERVAL: Duration = Duration::from_secs(5);
const HEALTH_TIMEOUT: Duration = Duration::from_secs(10);
const INITIAL_BACKOFF: Duration = Duration::from_secs(1);
const SUPPLY_INTERVAL: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_secs(60);

const BAN_DURATION: Duration = Duration::from_secs(3_600);
const MAX_INVALID_PEERS: usize = 256;

#[derive(Default)]
struct InvalidPeers(BTreeMap<[u8; 32], (Instant, bool)>);

impl InvalidPeers {
    fn prune(&mut self, now: Instant) {
        self.0.retain(|_, (until, _)| now < *until);
    }

    fn record(&mut self, peer: [u8; 32], now: Instant) {
        self.prune(now);
        if let Some((until, banned)) = self.0.get_mut(&peer) {
            if !*banned {
                *until = now + BAN_DURATION;
                *banned = true;
            }
        } else if self.0.len() < MAX_INVALID_PEERS {
            self.0.insert(peer, (now + BAN_DURATION, false));
        }
    }

    fn banned(&self, peer: [u8; 32], now: Instant) -> bool {
        self.0
            .get(&peer)
            .is_some_and(|(until, banned)| *banned && now < *until)
    }
}

const RESERVED_QUEUE: usize = 4;
const PART_EVENT_QUEUE: usize = 16;

#[derive(Clone, Copy)]
struct QueueDepths {
    calls: [usize; 4],
    events: [usize; 4],
    replies: usize,
}

impl QueueDepths {
    const DEFAULT: Self = Self {
        calls: [COMMAND_QUEUE, COMMAND_QUEUE, RESERVED_QUEUE, RESERVED_QUEUE],
        events: [
            EVENT_QUEUE,
            PART_EVENT_QUEUE,
            RESERVED_QUEUE,
            RESERVED_QUEUE,
        ],
        replies: REPLY_QUEUE,
    };

    const BYTES_PER_SLOT: u64 = 2 * crate::message::MAX_BODY as u64;

    #[cfg(test)]
    fn total_bytes(self) -> u64 {
        (2 * self.calls.iter().sum::<usize>() + self.events.iter().sum::<usize>() + self.replies)
            as u64
            * Self::BYTES_PER_SLOT
    }

    fn from_bytes(bytes: u64) -> io::Result<Self> {
        let slots = usize::try_from(bytes / Self::BYTES_PER_SLOT)
            .map_err(|_| io::ErrorKind::OutOfMemory)?;
        let base = Self::DEFAULT;
        // Both directions of command dispatch have independent queues. Keep
        // at least one slot for each lane, including proof and ancestry.
        let minimum = 2 * base.calls.len() + base.events.len() + 1;
        if slots < minimum {
            return Err(io::Error::new(
                io::ErrorKind::OutOfMemory,
                "sidecar queue allowance",
            ));
        }
        let baseline =
            2 * base.calls.iter().sum::<usize>() + base.events.iter().sum::<usize>() + base.replies;
        let additional = (slots - minimum) as u128;
        let scale = |depth: usize| {
            let proportion = additional * (depth - 1) as u128;
            // Every lane's weight is at most the combined weight, so
            // the combined addressable slot count also bounds this result.
            1 + usize::try_from(proportion / (baseline - minimum) as u128)
                .expect("queue allowance exceeds its slot count")
        };
        Ok(Self {
            calls: base.calls.map(scale),
            events: base.events.map(scale),
            replies: scale(base.replies),
        })
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Work {
    Speculative,
    Parts,
    Ancestry,
    Proof,
}

impl Work {
    const ORDER: [Self; 4] = [Self::Proof, Self::Ancestry, Self::Parts, Self::Speculative];
}

fn same_dispatch_budget(a: Work, b: Work) -> bool {
    a == b
        || matches!(
            (a, b),
            (Work::Speculative, Work::Parts) | (Work::Parts, Work::Speculative)
        )
}

impl QueueDepths {
    fn dispatch_limit(self, work: Work) -> usize {
        match work {
            Work::Speculative | Work::Parts => self.calls[Work::Parts as usize],
            _ => self.calls[work as usize],
        }
    }

    fn find_limit(self, work: Work) -> usize {
        4 * self.dispatch_limit(work)
    }
}

// One process-wide account applies even when owners use different roots.
// The headroom reading already reflects resident pages on some platforms;
// counting the promises as well leaves room for pages not yet committed.
struct QueueMemory {
    used: AtomicU64,
    measure: Box<dyn Fn() -> io::Result<u64> + Send + Sync>,
}

impl QueueMemory {
    fn new(measure: impl Fn() -> io::Result<u64> + Send + Sync + 'static) -> Arc<Self> {
        Arc::new(Self {
            used: AtomicU64::new(0),
            measure: Box::new(measure),
        })
    }

    fn generation(self: &Arc<Self>, priority_bytes: u64) -> io::Result<(QueueDepths, QueueCredit)> {
        let ceiling = (self.measure)()? / 4;
        loop {
            let used = self.used.load(Ordering::Acquire);
            let depths = QueueDepths::from_bytes(
                ceiling.saturating_sub(used.saturating_sub(priority_bytes)),
            )?;
            // One decoded reply held by the reader, one being dispatched,
            // and the frame body during decoding.
            let reply_bytes = (depths.replies as u64 + 3) * (FRAME_MEMORY + METADATA_MEMORY);
            // Health and replay of acknowledged intentions can use their
            // measured slots even while new work is refused under pressure.
            let internal_bytes =
                (depths.dispatch_limit(Work::Speculative) as u64 + 1) * METADATA_MEMORY;
            // The one startup result has a slot in the reader and one in
            // dispatch, independent of the variable reply and event depths.
            let bytes = reply_bytes + internal_bytes + 2 * MODE_SLOT_BYTES;
            if bytes > ceiling.saturating_sub(used) {
                return Err(io::Error::new(
                    io::ErrorKind::OutOfMemory,
                    "sidecar reader allowance",
                ));
            }
            if let Some(credit) = self.try_credit(used, bytes, ceiling) {
                return Ok((depths, credit));
            }
        }
    }

    fn reserve(self: &Arc<Self>, bytes: u64) -> io::Result<QueueCredit> {
        let ceiling = (self.measure)()? / 4;
        loop {
            let used = self.used.load(Ordering::Acquire);
            if bytes > ceiling.saturating_sub(used) {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "sidecar queue memory",
                ));
            }
            if let Some(credit) = self.try_credit(used, bytes, ceiling) {
                return Ok(credit);
            }
        }
    }

    fn try_credit(self: &Arc<Self>, used: u64, bytes: u64, ceiling: u64) -> Option<QueueCredit> {
        let next = used.checked_add(bytes).filter(|next| *next <= ceiling)?;
        self.used
            .compare_exchange_weak(used, next, Ordering::AcqRel, Ordering::Acquire)
            .ok()?;
        Some(QueueCredit {
            account: CreditAccount::Shared(Arc::clone(self)),
            bytes,
        })
    }
}

struct PriorityMemory {
    backing: QueueCredit,
    used: AtomicU64,
}

impl PriorityMemory {
    fn new(memory: &Arc<QueueMemory>, depths: QueueDepths) -> io::Result<[Arc<Self>; 2]> {
        let reserve = |work: Work| -> io::Result<Arc<Self>> {
            let lane = work as usize;
            let calls = depths.calls[lane] as u64;
            let events = depths.events[lane] as u64;
            let bytes = (2 * calls + events) * QueueDepths::BYTES_PER_SLOT
                + (5 * calls + 2 * events) * METADATA_MEMORY;
            Ok(Arc::new(Self {
                backing: memory.reserve(bytes)?,
                used: AtomicU64::new(0),
            }))
        };
        Ok([reserve(Work::Ancestry)?, reserve(Work::Proof)?])
    }

    fn reserve(self: &Arc<Self>, bytes: u64) -> Option<QueueCredit> {
        self.used
            .try_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                used.checked_add(bytes)
                    .filter(|next| *next <= self.backing.bytes)
            })
            .ok()?;
        Some(QueueCredit {
            account: CreditAccount::Priority(Arc::clone(self)),
            bytes,
        })
    }
}

#[derive(Clone)]
enum CreditAccount {
    Shared(Arc<QueueMemory>),
    Priority(Arc<PriorityMemory>),
}

struct QueueCredit {
    account: CreditAccount,
    bytes: u64,
}

impl QueueCredit {
    fn split_off(&mut self, bytes: u64) -> Self {
        self.bytes = self
            .bytes
            .checked_sub(bytes)
            .expect("reserved queue credit");
        Self {
            account: self.account.clone(),
            bytes,
        }
    }

    fn shrink(&mut self, bytes: u64) {
        let used = match &self.account {
            CreditAccount::Shared(memory) => &memory.used,
            CreditAccount::Priority(memory) => &memory.used,
        };
        used.fetch_sub(self.bytes - bytes, Ordering::Release);
        self.bytes = bytes;
    }
}

impl Drop for QueueCredit {
    fn drop(&mut self) {
        self.shrink(0);
    }
}

const FRAME_MEMORY: u64 = crate::message::MAX_BODY as u64;
// Includes queue and map entries, reply notification, channel names,
// control fields and the worst-case peer hint or Find attempt list.
const METADATA_MEMORY: u64 = 8192;
const MODE_SLOT_BYTES: u64 = METADATA_MEMORY;

// A fresh sample is mandatory before every launch. The worker refreshes
// the shared reading while running so enqueue only needs atomic admission.
static QUEUE_SUPPLY: QueueSupply = QueueSupply::new();
static QUEUE_MEMORY: LazyLock<Arc<QueueMemory>> =
    LazyLock::new(|| QueueMemory::new(|| Ok(QUEUE_SUPPLY.bytes.load(Ordering::Acquire))));

struct QueueSupply {
    bytes: AtomicU64,
    sample: Mutex<SupplySample>,
}

#[derive(Default)]
struct SupplySample {
    started: u64,
    published: u64,
    completed: Option<Instant>,
}

impl QueueSupply {
    const fn new() -> Self {
        Self {
            bytes: AtomicU64::new(0),
            sample: Mutex::new(SupplySample {
                started: 0,
                published: 0,
                completed: None,
            }),
        }
    }

    fn refresh(&self, force: bool, measure: impl FnOnce() -> io::Result<u64>) -> io::Result<()> {
        let started = {
            let mut sample = self.sample.lock().expect("sidecar memory sample lock");
            if !force
                && (sample.started != sample.published
                    || sample
                        .completed
                        .is_some_and(|when| when.elapsed() < SUPPLY_INTERVAL))
            {
                return Ok(());
            }
            sample.started = sample
                .started
                .checked_add(1)
                .ok_or_else(|| io::Error::other("sidecar memory sample sequence exhausted"))?;
            sample.started
        };
        let supply = measure();
        let mut sample = self.sample.lock().expect("sidecar memory sample lock");
        // A slow query can finish after a newer launch has refreshed the
        // reading. Keep the newer observation in that case.
        if started > sample.published {
            self.bytes
                .store(supply.as_ref().copied().unwrap_or(0), Ordering::Release);
            sample.published = started;
            sample.completed = Some(Instant::now());
        }
        supply.map(drop)
    }
}

fn refresh_queue_supply(force: bool) -> io::Result<()> {
    QUEUE_SUPPLY.refresh(force, nacre_host::available_memory)
}

fn proof_kind(kind: u8) -> bool {
    matches!(kind, 64 | 70..=72)
}

fn control_kind(packet: &Control) -> Option<u8> {
    match packet {
        Control::Find(find) | Control::Found { query: find, .. } => Some(find.kind),
        _ => None,
    }
}

fn command_work(message: &CoreMessage) -> Work {
    match message {
        CoreMessage::Fetch { get, .. }
        | CoreMessage::Serve {
            data: Data { get, .. },
            ..
        } => {
            if proof_kind(get.kind) {
                Work::Proof
            } else {
                Work::Parts
            }
        }
        CoreMessage::SendControl { packet, .. } if control_kind(packet).is_some_and(proof_kind) => {
            Work::Proof
        }
        CoreMessage::Publish { payload, .. } if proof_kind(payload.inventory().kind) => Work::Proof,
        _ => Work::Speculative,
    }
}

fn event_work(message: &SidecarMessage) -> Work {
    match message {
        SidecarMessage::ServeRequest { get, .. } if proof_kind(get.kind) => Work::Proof,
        SidecarMessage::ServeRequest { get, .. } if matches!(get.kind, 5 | 56) => Work::Ancestry,
        SidecarMessage::ServeRequest { .. } => Work::Parts,
        SidecarMessage::ReceiveControl { packet, .. }
            if control_kind(packet).is_some_and(proof_kind) =>
        {
            Work::Proof
        }
        SidecarMessage::Deliver { payload, .. } if proof_kind(payload.inventory().kind) => {
            Work::Proof
        }
        _ => Work::Speculative,
    }
}

struct Queued<T> {
    item: T,
    credit: QueueCredit,
}

struct Queues<T> {
    lanes: [VecDeque<Queued<T>>; 4],
}

impl<T> Default for Queues<T> {
    fn default() -> Self {
        Self {
            lanes: std::array::from_fn(|_| VecDeque::new()),
        }
    }
}

impl<T> Queues<T> {
    fn push(
        &mut self,
        caps: [usize; 4],
        work: Work,
        item: T,
        bytes: u64,
        shared: &Shared,
    ) -> io::Result<()> {
        let queue = &mut self.lanes[work as usize];
        if queue.len() >= caps[work as usize] {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "sidecar queue full",
            ));
        }
        let credit = shared.reserve(work, bytes)?;
        queue.push_back(Queued { item, credit });
        Ok(())
    }

    fn pop_entry(&mut self, work: Work) -> Option<Queued<T>> {
        self.lanes[work as usize].pop_front()
    }

    fn pop(&mut self, work: Work) -> Option<T> {
        self.pop_entry(work).map(|entry| entry.item)
    }
}

struct Admission {
    generation: u64,
    transport_ready: bool,
    depths: QueueDepths,
    calls: Queues<CommandRequest>,
    serves: Queues<CommandRequest>,
}

impl Admission {
    fn new(generation: u64, depths: QueueDepths) -> Self {
        Self {
            generation,
            transport_ready: false,
            depths,
            calls: Queues::default(),
            serves: Queues::default(),
        }
    }
}

trait EventSink {
    fn push(&self, message: SidecarMessage) -> bool;
    fn push_mode(&self, message: SidecarMessage, credit: QueueCredit);
}

#[cfg(test)]
impl EventSink for SyncSender<SidecarMessage> {
    fn push(&self, message: SidecarMessage) -> bool {
        self.try_send(message).is_ok()
    }

    fn push_mode(&self, message: SidecarMessage, _credit: QueueCredit) {
        self.try_send(message)
            .expect("test event receiver has room");
    }
}

struct DispatchedMode {
    after: [usize; 4],
    entry: Queued<SidecarMessage>,
}

struct Events {
    caps: [usize; 4],
    queues: Queues<SidecarMessage>,
    read: [usize; 4],
    modes: VecDeque<DispatchedMode>,
}

impl Events {
    fn new(caps: [usize; 4]) -> Self {
        Self {
            caps,
            queues: Queues::default(),
            read: [0; 4],
            modes: VecDeque::new(),
        }
    }

    fn reserve_mode_slot(&mut self) -> io::Result<()> {
        self.modes.try_reserve_exact(1).map_err(|_| {
            io::Error::new(io::ErrorKind::OutOfMemory, "sidecar mode announcement slot")
        })
    }

    fn pop(&mut self) -> Option<SidecarMessage> {
        let next_mode = self.modes.front();
        for work in Work::ORDER {
            let lane = work as usize;
            if next_mode.is_some_and(|mode| self.read[lane] == mode.after[lane]) {
                continue;
            }
            if let Some(message) = self.queues.pop(work) {
                self.read[lane] = self.read[lane].wrapping_add(1);
                return Some(message);
            }
        }
        self.modes.pop_front().map(|mode| mode.entry.item)
    }

    fn pop_startup(&mut self) -> Option<SidecarMessage> {
        // All log events share the speculative lane. Limit the search to
        // entries queued before the first reserved mode, when one is present.
        let lane = Work::Speculative as usize;
        let queue = &mut self.queues.lanes[lane];
        let before_mode = self.modes.front().map_or(queue.len(), |mode| {
            mode.after[lane].wrapping_sub(self.read[lane])
        });
        if let Some(position) = queue.iter().take(before_mode).position(|entry| {
            matches!(
                entry.item,
                SidecarMessage::Log {
                    level: LogLevel::Warn | LogLevel::Error,
                    ..
                }
            )
        }) {
            // Removing an entry from the middle does not advance the read
            // counter. Move the later barriers back by the removed slot.
            for mode in &mut self.modes {
                if mode.after[lane].wrapping_sub(self.read[lane]) > position {
                    mode.after[lane] = mode.after[lane].wrapping_sub(1);
                }
            }
            return queue.remove(position).map(|entry| entry.item);
        }
        self.modes.pop_front().map(|mode| mode.entry.item)
    }
}

struct EventFeeds {
    shared: Arc<Shared>,
    wake: SyncSender<()>,
}

impl EventSink for EventFeeds {
    fn push(&self, message: SidecarMessage) -> bool {
        let work = event_work(&message);
        let bytes = if matches!(
            message,
            SidecarMessage::Deliver { .. } | SidecarMessage::FetchResult { .. }
        ) {
            FRAME_MEMORY + METADATA_MEMORY
        } else {
            METADATA_MEMORY
        };
        let mut events = self.shared.events.lock().expect("sidecar event lock");
        let caps = events.caps;
        if events
            .queues
            .push(caps, work, message, bytes, &self.shared)
            .is_err()
        {
            return false;
        }
        let _ = self.wake.try_send(());
        true
    }

    fn push_mode(&self, message: SidecarMessage, credit: QueueCredit) {
        let mut events = self.shared.events.lock().expect("sidecar event lock");
        let after = std::array::from_fn(|lane| {
            events.read[lane].wrapping_add(events.queues.lanes[lane].len())
        });
        // An unread result can outlive its child. Its dedicated credit
        // stays with it through relaunch and is released on receipt.
        debug_assert!(events.modes.len() < events.modes.capacity());
        events.modes.push_back(DispatchedMode {
            after,
            entry: Queued {
                item: message,
                credit,
            },
        });
        let _ = self.wake.try_send(());
    }
}

impl Drop for EventFeeds {
    fn drop(&mut self) {
        self.shared.events_closed.store(true, Ordering::Release);
    }
}

/// Explicit paths allow the installed daemon to use its bundled runtime and
/// the tests to use the prepared local Bare executable.
#[derive(Clone, Debug)]
pub struct SidecarConfig {
    pub bare_binary: PathBuf,
    pub script: PathBuf,
    pub data_dir: PathBuf,
    /// `None` uses HyperDHT defaults; `Some` overrides them (host:port entries).
    pub bootstrap: Option<Vec<String>>,
    /// Require 127.0.0.1 bootstrap entries and bind the DHT to loopback.
    pub local_only: bool,
    /// Locally selected domains and capabilities. With none configured the
    /// child can still run health checks but cannot use any branch channel.
    pub domains: Vec<Hello>,
    /// Per-peer rate for encoded records in both directions.
    pub throughput: u32,
    /// Opt in to reduced swarm limits and disable random-port punching.
    pub home_router: bool,
    /// Global budget for requested parts through staging or cancellation.
    pub pending_bytes: u64,
    /// Blind relay mode at launch (11 §4 SetRelay): direct only, client, or
    /// client and relay. A later SetRelay replaces it for the running child.
    pub relay_mode: RelayMode,
    /// Public Noise/swarm keys of the blind relays a client may use, at
    /// most [`MAX_RELAYS`]. Ignored in direct mode.
    pub relays: Vec<[u8; 32]>,
    /// Limits this node applies while it relays for others (mode 2).
    pub relay_limits: RelayLimits,
    private_peer: Option<[u8; 32]>,
    /// Arguments for the current executable's Windows job-fence keeper mode.
    /// The entry point dispatches these arguments to `FenceKeeper::run()`
    /// before ordinary Core startup.
    #[cfg(windows)]
    pub windows_keeper_arguments: Vec<OsString>,
    /// Optional destination for the Windows sidecar's standard error.
    #[cfg(windows)]
    pub windows_stderr: Option<Arc<std::fs::File>>,
}

impl SidecarConfig {
    pub fn new(bare_binary: PathBuf, script: PathBuf, data_dir: PathBuf) -> Self {
        Self {
            bare_binary,
            script,
            data_dir,
            bootstrap: None,
            local_only: false,
            #[cfg(windows)]
            windows_keeper_arguments: vec![
                nacre_host::windows::fence::FenceKeeper::ARGUMENT.into(),
            ],
            #[cfg(windows)]
            windows_stderr: None,
            domains: Vec::new(),
            throughput: 16_777_216,
            home_router: false,
            pending_bytes: 2 * PEER_PENDING_BYTES,
            relay_mode: RelayMode::Direct,
            relays: Vec::new(),
            relay_limits: RelayLimits::default(),
            private_peer: None,
        }
    }

    /// Validate the socket address without creating the directory or binding.
    #[cfg(unix)]
    pub fn check_socket_path(&self) -> io::Result<()> {
        std::os::unix::net::SocketAddr::from_pathname(SocketFile::path(&self.data_dir)).map(drop)
    }

    /// Configure one participant of a private loopback pair. The remote key
    /// is its Noise/swarm public key, and the Hello pins the full domain.
    pub fn new_private(
        bare_binary: PathBuf,
        script: PathBuf,
        data_dir: PathBuf,
        bootstrap: Vec<String>,
        remote_peer: [u8; 32],
        domain: Hello,
    ) -> io::Result<Self> {
        let mut config = Self::new(bare_binary, script, data_dir);
        config.bootstrap = Some(bootstrap);
        config.local_only = true;
        config.private_peer = Some(remote_peer);
        config.domains = vec![domain];
        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> io::Result<()> {
        if self.throughput == 0
            || self.pending_bytes == 0
            || self.domains.len() > MAX_CHANNELS
            || self.domains.iter().enumerate().any(|(i, hello)| {
                hello.check().is_err()
                    || self.domains[..i]
                        .iter()
                        .any(|other| other.route.net == hello.route.net)
            })
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid or ambiguous sidecar domain",
            ));
        }
        let valid_bootstrap = self.bootstrap.as_ref().is_none_or(|entries| {
            entries.len() <= 64
                && entries.iter().all(|entry| {
                    entry.split_once(':').is_some_and(|(host, port)| {
                        !host.is_empty()
                            && host.len() <= 253
                            && host.bytes().all(|byte| {
                                byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-')
                            })
                            && !port.is_empty()
                            && port.len() <= 5
                            && port.bytes().all(|byte| byte.is_ascii_digit())
                            && port.parse::<u16>().is_ok_and(|port| port != 0)
                            && (!self.local_only || host == "127.0.0.1")
                    })
                })
        });
        // A private pair is pinned to one direct peer and never relays.
        if self.private_peer.is_some()
            && (self.relay_mode != RelayMode::Direct || !self.relays.is_empty())
        {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "a private pair is direct only",
            ));
        }
        if self.relays.len() > MAX_RELAYS || self.relays.contains(&[0; 32]) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid blind relay list",
            ));
        }
        self.relay_limits.check()?;
        if !valid_bootstrap
            || (self.local_only && self.bootstrap.as_ref().is_none_or(Vec::is_empty))
            || self.private_peer.is_some_and(|peer| {
                !self.local_only
                    || peer == [0; 32]
                    || self.domains.len() != 1
                    || self.domains[0].route.net.network < 4
            })
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid sidecar configuration",
            ));
        }
        Ok(())
    }

    fn launch_environment(&self) -> io::Result<Vec<(OsString, OsString)>> {
        self.validate()?;
        let mut environment = vec![
            (
                "NACRE_SIDECAR_THROUGHPUT".into(),
                self.throughput.to_string().into(),
            ),
            (
                "NACRE_SIDECAR_HOME_ROUTER".into(),
                if self.home_router { "1" } else { "0" }.into(),
            ),
            (
                "NACRE_SIDECAR_DATA_DIR".into(),
                self.data_dir.as_os_str().to_owned(),
            ),
            (
                "NACRE_SIDECAR_LOCAL_ONLY".into(),
                if self.local_only { "1" } else { "0" }.into(),
            ),
        ];
        if let Some(bootstrap) = &self.bootstrap {
            environment.push(("NACRE_SIDECAR_BOOTSTRAP".into(), bootstrap.join(",").into()));
        }
        if let Some(peer) = self.private_peer {
            environment.push((
                "NACRE_SIDECAR_PRIVATE_PEER".into(),
                hex::encode(peer).into(),
            ));
        }
        let mode = match self.relay_mode {
            RelayMode::Direct => "0",
            RelayMode::Client => "1",
            RelayMode::Serve => "2",
        };
        environment.push(("NACRE_SIDECAR_RELAY_MODE".into(), mode.into()));
        if self.relay_mode != RelayMode::Direct && !self.relays.is_empty() {
            let keys: Vec<String> = self.relays.iter().map(hex::encode).collect();
            environment.push(("NACRE_SIDECAR_RELAYS".into(), keys.join(",").into()));
        }
        environment.push((
            crate::relay::LIMITS_ENVIRONMENT.into(),
            self.relay_limits.environment().into(),
        ));
        add_domain_environment(&mut environment, &self.domains)?;
        Ok(environment)
    }
}

struct Shared {
    domains: Vec<Hello>,
    private_peer: Option<[u8; 32]>,
    stop: AtomicBool,
    generation: AtomicU64,
    admission: Mutex<Admission>,
    events: Mutex<Events>,
    events_closed: AtomicBool,
    memory: Arc<QueueMemory>,
    priority: Option<[Arc<PriorityMemory>; 2]>,
    dropped_events: AtomicU64,
    manual_peers: Mutex<BTreeSet<[u8; 32]>>,
    part_budget: Arc<PendingBudget>,
    invalid_peers: Arc<Mutex<InvalidPeers>>,
    /// The blind relay mode and list a replacement child starts with.
    relay_launch: Mutex<(RelayMode, Vec<[u8; 32]>)>,
}

impl Shared {
    /// The launch configuration for a replacement child: the first
    /// launch's, with the relay setting the core confirmed since.
    fn relaunch(&self, config: &mut SidecarConfig) {
        let (mode, relays) = self
            .relay_launch
            .lock()
            .expect("sidecar relay launch lock")
            .clone();
        config.relay_mode = mode;
        config.relays = relays;
    }

    fn reserve(&self, work: Work, bytes: u64) -> io::Result<QueueCredit> {
        let bucket = self.priority.as_ref().and_then(|priority| match work {
            Work::Ancestry => Some(&priority[0]),
            Work::Proof => Some(&priority[1]),
            _ => None,
        });
        bucket
            .and_then(|bucket| bucket.reserve(bytes))
            .map_or_else(|| self.memory.reserve(bytes), Ok)
    }

    fn close_admission(&self) {
        let (calls, serves) = {
            let mut admission = self.admission.lock().expect("sidecar admission lock");
            admission.generation = 0;
            admission.transport_ready = false;
            (
                std::mem::take(&mut admission.calls),
                std::mem::take(&mut admission.serves),
            )
        };
        for queue in calls.lanes.into_iter().chain(serves.lanes) {
            for entry in queue {
                entry.item.dispatch.cancel();
            }
        }
    }

    fn open_admission(&self, generation: u64, depths: QueueDepths) {
        {
            let mut events = self.events.lock().expect("sidecar event lock");
            events.caps = depths.events;
            for queue in &mut events.queues.lanes {
                queue.shrink_to_fit();
            }
        }
        let mut admission = self.admission.lock().expect("sidecar admission lock");
        admission.depths = depths;
        admission.generation = generation;
        admission.transport_ready = false;
        self.generation.store(generation, Ordering::Release);
    }

    fn domain(&self, net: Net) -> Option<&Hello> {
        self.domains.iter().find(|hello| hello.route.net == net)
    }

    fn accepts(&self, message: &SidecarMessage) -> bool {
        if let Some(pinned) = self.private_peer {
            let allowed = match message {
                SidecarMessage::PeerEvent {
                    peer, via_relay, ..
                } => *peer == pinned && !via_relay,
                SidecarMessage::ReceiveControl { peer, .. }
                | SidecarMessage::ServeRequest { peer, .. }
                | SidecarMessage::FetchResult { peer, .. } => *peer == pinned,
                SidecarMessage::Deliver { from_peer, .. } => *from_peer == pinned,
                _ => true,
            };
            if !allowed {
                return false;
            }
        }
        match message {
            SidecarMessage::Deliver {
                channel, payload, ..
            } => self
                .domain(channel.net())
                .is_some_and(|hello| admits_payload(hello, payload)),
            SidecarMessage::ServeRequest { route, get, .. } => self
                .domain(route.net)
                .is_some_and(|local| local.route == *route && local.protocol.enabled(get.kind)),
            SidecarMessage::FetchResult { route, .. } => self
                .domain(route.net)
                .is_some_and(|local| local.route == *route),
            SidecarMessage::ReceiveControl { route, packet, .. } => {
                self.domain(route.net).is_some_and(|local| {
                    local.route == *route
                        && match packet {
                            Control::Hello(peer) => local.check_peer(peer).is_ok(),
                            _ => true,
                        }
                })
            }
            _ => true,
        }
    }
}

type Reply = io::Result<Message<SidecarMessage>>;

/// A gossip payload in the domain: its genesis and, on a founding domain,
/// an enabled kind and the founding selector of any inline object.
fn admits_payload(local: &Hello, payload: &crate::Payload) -> bool {
    let inv = payload.inventory();
    payload.matches_genesis(&local.route.genesis)
        && payload.matches_proposal_profile(local.protocol)
        && Control::Inv(inv).check_protocol(local.protocol).is_ok()
        && payload
            .inline()
            .is_none_or(|bytes| local.protocol.check_object(inv.kind, bytes).is_ok())
}

fn first_part_selector(local: &Hello, data: &Data) -> Result<(), nacre_codec::Error> {
    match &data.content {
        Some(part) if data.get.offset == 0 => {
            local
                .protocol
                .check_first_part(data.get.kind, data.total, part.as_slice())
        }
        _ => Ok(()),
    }
}

struct CommandRequest {
    message: CoreMessage,
    dispatch: Dispatch,
}

enum Dispatch {
    Call(SyncSender<Reply>),
    Serve(u64),
}

impl Dispatch {
    fn cancel(self) {
        if let Self::Call(reply) = self {
            let _ = reply.try_send(Err(disconnected()));
        }
    }
}

/// One caller's correlated reply or cancellation. The IPC handle is assigned
/// on dispatch and returned with the reply. Dropping this receiver does not
/// retract an operation already queued for the child.
pub struct PendingRequest(Receiver<Reply>);

impl PendingRequest {
    /// A request the caller answers itself, for a core that stands in for
    /// the child.
    pub fn answered(reply: Reply) -> Self {
        let (send, receive) = mpsc::sync_channel(1);
        let _ = send.send(reply);
        Self(receive)
    }

    pub fn receive(self) -> Reply {
        self.0.recv().unwrap_or_else(|_| Err(disconnected()))
    }

    pub fn receive_timeout(&self, timeout: Duration) -> Result<Reply, RecvTimeoutError> {
        self.0.recv_timeout(timeout)
    }

    pub fn try_receive(&self) -> Result<Reply, TryRecvError> {
        self.0.try_recv()
    }
}

/// Owns one supervised sidecar process and its private socket. Join/Leave
/// intentions are restored after a restart. Publishes are ephemeral.
pub struct Sidecar {
    event_wake: Receiver<()>,
    shared: Arc<Shared>,
    worker: Option<JoinHandle<io::Result<()>>>,
    identity: Identity,
}

/// Where the public swarm key of this transport comes from. A Unix child
/// creates its seed under the private data directory on first start. The
/// Windows Core provisions and pins both seeds before any child starts.
enum Identity {
    #[cfg(unix)]
    Seed(PathBuf),
    #[cfg(windows)]
    Key([u8; 32]),
}

#[cfg(test)]
impl Identity {
    /// A test handle without a started child has no readable seed.
    fn test() -> Self {
        #[cfg(unix)]
        return Self::Seed(PathBuf::from("missing/keys/swarm.key"));
        #[cfg(windows)]
        return Self::Key([0; 32]);
    }
}

/// An I/O error during launch, with the first reader acquisition identified.
#[derive(Debug)]
pub struct SidecarStartError {
    error: io::Error,
    first_reader: bool,
}

impl SidecarStartError {
    fn first_reader(error: io::Error) -> Self {
        Self {
            error,
            first_reader: true,
        }
    }

    pub fn is_first_reader(&self) -> bool {
        self.first_reader
    }

    pub fn into_io_error(self) -> io::Error {
        self.error
    }
}

impl From<io::Error> for SidecarStartError {
    fn from(error: io::Error) -> Self {
        Self {
            error,
            first_reader: false,
        }
    }
}

impl Sidecar {
    /// Parent descriptors to reserve for a live supervisor, including relaunch.
    ///
    /// The lock spans all generations. Launch opens a listener and three
    /// null streams. Off macOS, also allow for the spawn error channel used
    /// by the fork path. The listener and accepted stream overlap only after
    /// spawn, and the reader clone opens after the listener closes.
    #[cfg(unix)]
    pub const RELAUNCH_DESCRIPTORS: usize =
        1 + 1 + 3 + if cfg!(target_os = "macos") { 0 } else { 2 };

    /// Start the child and prepare its first reader before publishing success.
    pub fn spawn(config: SidecarConfig) -> io::Result<Self> {
        Self::spawn_with_start_error(config).map_err(SidecarStartError::into_io_error)
    }

    /// Start the sidecar, preserving the cause of first-reader acquisition failure.
    pub fn spawn_with_start_error(config: SidecarConfig) -> Result<Self, SidecarStartError> {
        Self::spawn_with_counter(config, 0)
    }

    fn spawn_with_counter(
        mut config: SidecarConfig,
        counter: u64,
    ) -> Result<Self, SidecarStartError> {
        config.validate()?;
        let launch = Arc::new(LaunchState::prepare(&mut config)?);
        #[cfg(unix)]
        let identity = Identity::Seed(config.data_dir.join("keys").join(SWARM_SEED));
        #[cfg(windows)]
        let identity = Identity::Key(launch.swarm_key());
        let memory = Arc::clone(&QUEUE_MEMORY);
        refresh_queue_supply(true)?;
        let (depths, reader_credit) = memory.generation(0)?;
        let priority = Some(PriorityMemory::new(&memory, depths)?);
        let mut events = Events::new(depths.events);
        events.reserve_mode_slot()?;
        let shared = Arc::new(Shared {
            domains: config.domains.clone(),
            private_peer: config.private_peer,
            stop: AtomicBool::new(false),
            generation: AtomicU64::new(1),
            admission: Mutex::new(Admission::new(1, depths)),
            events: Mutex::new(events),
            events_closed: AtomicBool::new(false),
            memory,
            priority,
            dropped_events: AtomicU64::new(0),
            manual_peers: Mutex::default(),
            part_budget: PendingBudget::new(config.pending_bytes),
            invalid_peers: Arc::default(),
            relay_launch: Mutex::new((config.relay_mode, config.relays.clone())),
        });
        let session = Session::start(&config, &launch, &shared.stop)?;
        let (wake, event_wake) = mpsc::sync_channel(1);
        let event_tx = EventFeeds {
            shared: Arc::clone(&shared),
            wake,
        };
        let state = Arc::clone(&shared);
        let worker = thread::Builder::new()
            .name("nacre-sidecar".into())
            .spawn(move || {
                supervise(
                    config,
                    launch,
                    (session, reader_credit),
                    counter,
                    &event_tx,
                    &state,
                )
            })?;
        Ok(Self {
            event_wake,
            shared,
            worker: Some(worker),
            identity,
        })
    }

    /// Enqueue a command without waiting for the socket or network. A full
    /// queue reports WouldBlock so the caller can decide whether to retry.
    /// The supervisor assigns Fetch.get.request at dispatch. For the one-way
    /// Serve reply use [Self::serve] with the original child event.
    pub fn send(&self, message: CoreMessage) -> io::Result<PendingRequest> {
        if matches!(message, CoreMessage::Serve { .. }) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Serve requires the child handle",
            ));
        }
        let work = command_work(&message);
        self.send_work(message, work)
    }

    /// The caller has selected this header or ancestry request from checked
    /// chain context, so it can use the separate catch-up dispatch capacity.
    pub fn fetch_checked_ancestry(&self, message: CoreMessage) -> io::Result<PendingRequest> {
        if !matches!(&message, CoreMessage::Fetch { get, .. } if matches!(get.kind, 5 | 56)) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected ancestry fetch",
            ));
        }
        self.send_work(message, Work::Ancestry)
    }

    fn send_work(&self, message: CoreMessage, work: Work) -> io::Result<PendingRequest> {
        let (reply, receiver) = mpsc::sync_channel(1);
        self.enqueue(message, Dispatch::Call(reply), work)?;
        Ok(PendingRequest(receiver))
    }

    /// Enqueue a response without creating a local request or awaiting an Ack.
    /// The child checks the outstanding handle and peer again at dispatch.
    pub fn serve(&self, request: &SidecarMessage, data: Data) -> io::Result<()> {
        let SidecarMessage::ServeRequest {
            handle,
            route,
            peer,
            get,
        } = request
        else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected ServeRequest",
            ));
        };
        if *handle == 0 || data.get != *get {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "mismatched Serve",
            ));
        }
        self.enqueue(
            CoreMessage::Serve {
                route: *route,
                peer: *peer,
                data,
            },
            Dispatch::Serve(*handle),
            event_work(request),
        )
    }

    fn enqueue(&self, message: CoreMessage, dispatch: Dispatch, work: Work) -> io::Result<()> {
        if self.shared.stop.load(Ordering::Acquire) {
            return Err(disconnected());
        }
        message
            .check()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        if let CoreMessage::AddPeer { key } = &message
            && self.shared.private_peer.is_some_and(|peer| peer != *key)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unconfigured private peer",
            ));
        }
        let allowed = match &message {
            CoreMessage::Join { channel } | CoreMessage::Leave { channel } => {
                self.shared.domain(channel.net()).is_some()
            }
            CoreMessage::Publish { channel, payload } => self
                .shared
                .domain(channel.net())
                .is_some_and(|hello| admits_payload(hello, payload)),
            CoreMessage::Fetch { route, get, .. } => self
                .shared
                .domain(route.net)
                .is_some_and(|local| local.route == *route && local.protocol.enabled(get.kind)),
            // A founding node serves only founding selectors.
            CoreMessage::Serve { route, data, .. } => {
                self.shared.domain(route.net).is_some_and(|local| {
                    local.route == *route
                        && local.protocol.enabled(data.get.kind)
                        && first_part_selector(local, data).is_ok()
                })
            }
            CoreMessage::SendControl { route, packet, .. } => {
                self.shared.domain(route.net).is_some_and(|local| {
                    local.route == *route
                        && packet.check_protocol(local.protocol).is_ok()
                        && match packet {
                            Control::Hello(hello) => hello == local,
                            _ => true,
                        }
                })
            }
            _ => true,
        };
        if !allowed {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unconfigured sidecar domain",
            ));
        }
        // Serialize queue insertion with generation closure. The lock
        // covers only local accounting and insertion.
        let mut admission = self.shared.admission.lock().map_err(|_| disconnected())?;
        if admission.generation == 0 {
            return Err(disconnected());
        }
        let caps = admission.depths.calls;
        let bytes = if matches!(
            message,
            CoreMessage::Publish { .. } | CoreMessage::Serve { .. }
        ) {
            QueueDepths::BYTES_PER_SLOT + METADATA_MEMORY
        } else if matches!(
            message,
            CoreMessage::SendControl {
                packet: Control::Find(_),
                ..
            }
        ) {
            2 * METADATA_MEMORY
        } else {
            METADATA_MEMORY
        };
        let queue = if matches!(dispatch, Dispatch::Serve(_)) {
            &mut admission.serves
        } else {
            &mut admission.calls
        };
        queue.push(
            caps,
            work,
            CommandRequest { message, dispatch },
            bytes,
            &self.shared,
        )
    }

    /// Receive an unsolicited event. Operation replies go to PendingRequest.
    pub fn receive(&self) -> Result<SidecarMessage, mpsc::RecvError> {
        loop {
            match self.try_receive() {
                Ok(message) => return Ok(message),
                Err(TryRecvError::Disconnected) => return Err(mpsc::RecvError),
                Err(TryRecvError::Empty) => self.event_wake.recv()?,
            }
        }
    }

    pub fn receive_timeout(&self, timeout: Duration) -> Result<SidecarMessage, RecvTimeoutError> {
        self.receive_event_timeout(timeout, Events::pop)
    }

    /// Receive the reserved mode announcement, or an earlier warning or error.
    /// Other unsolicited events stay charged and queued for ordinary receipt.
    /// The caller checks whether the announced mode matches its configuration.
    pub fn receive_startup_timeout(
        &self,
        timeout: Duration,
    ) -> Result<SidecarMessage, RecvTimeoutError> {
        self.receive_event_timeout(timeout, Events::pop_startup)
    }

    fn receive_event_timeout(
        &self,
        timeout: Duration,
        pop: fn(&mut Events) -> Option<SidecarMessage>,
    ) -> Result<SidecarMessage, RecvTimeoutError> {
        let started = Instant::now();
        loop {
            match self.try_receive_with(pop) {
                Ok(message) => return Ok(message),
                Err(TryRecvError::Disconnected) => return Err(RecvTimeoutError::Disconnected),
                Err(TryRecvError::Empty) => {
                    let remaining = timeout.saturating_sub(started.elapsed());
                    if remaining.is_zero() {
                        return Err(RecvTimeoutError::Timeout);
                    }
                    self.event_wake.recv_timeout(remaining)?;
                }
            }
        }
    }

    pub fn try_receive(&self) -> Result<SidecarMessage, TryRecvError> {
        self.try_receive_with(Events::pop)
    }

    fn try_receive_with(
        &self,
        pop: fn(&mut Events) -> Option<SidecarMessage>,
    ) -> Result<SidecarMessage, TryRecvError> {
        let closed = self.shared.events_closed.load(Ordering::Acquire);
        let mut events = self.shared.events.lock().expect("sidecar event lock");
        if let Some(message) = pop(&mut events) {
            return Ok(message);
        }
        Err(if closed {
            TryRecvError::Disconnected
        } else {
            TryRecvError::Empty
        })
    }

    /// Record a copy the owner has independently established is invalid.
    /// Two such results within an hour exclude the authenticated peer
    /// from transport work for one hour.
    pub fn record_invalid_copy(&self, peer: [u8; 32]) {
        self.shared
            .invalid_peers
            .lock()
            .expect("invalid peers lock poisoned")
            .record(peer, Instant::now());
    }

    /// Starts at one and increments on every subsequent authenticated restart.
    pub fn generation(&self) -> u64 {
        self.shared.generation.load(Ordering::Acquire)
    }

    /// The public Noise/swarm key that remote peers authenticate for this
    /// transport. A Unix child creates its seed before it reports that the
    /// transport started, so the key is readable from then on. Only the
    /// public key leaves this call: the seed buffer is wiped.
    pub fn swarm_key(&self) -> io::Result<[u8; 32]> {
        match &self.identity {
            #[cfg(unix)]
            Identity::Seed(path) => {
                let seed = read_seed(path)?;
                swarm_public_key(&seed)
            }
            #[cfg(windows)]
            Identity::Key(key) => Ok(*key),
        }
    }

    /// The current child announced that its peer transport started.
    /// Use this blind relay mode and list for every later replacement
    /// child, as the core does once the running child applied them. A
    /// private pair stays direct only.
    pub fn set_relay_launch(&self, mode: RelayMode, relays: Vec<[u8; 32]>) -> io::Result<()> {
        if self.shared.private_peer.is_some() && (mode != RelayMode::Direct || !relays.is_empty()) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "a private pair is direct only",
            ));
        }
        if relays.len() > MAX_RELAYS || relays.contains(&[0; 32]) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid blind relay list",
            ));
        }
        *self
            .shared
            .relay_launch
            .lock()
            .expect("sidecar relay launch lock") = (mode, relays);
        Ok(())
    }

    /// Whether a child runs now. Between a child's exit and its
    /// replacement's start no peer is connected.
    pub fn child_running(&self) -> bool {
        self.shared
            .admission
            .lock()
            .expect("sidecar admission lock")
            .generation
            != 0
    }

    pub fn transport_ready(&self) -> bool {
        self.shared
            .admission
            .lock()
            .expect("sidecar admission lock")
            .transport_ready
    }

    /// Count of ephemeral events lost when the receiving core falls behind.
    pub fn dropped_events(&self) -> u64 {
        self.shared.dropped_events.load(Ordering::Relaxed)
    }

    /// Ask the sidecar to shut down, wait briefly for cleanup, then reap it.
    pub fn shutdown(mut self) -> io::Result<()> {
        let result = self.send(CoreMessage::Shutdown).and_then(|pending| {
            match pending.receive_timeout(SHUTDOWN_TIMEOUT) {
                Ok(Ok(Message {
                    message:
                        SidecarMessage::Ack {
                            status: AckStatus::Queued,
                        },
                    ..
                })) => Ok(()),
                Ok(Ok(_)) => Err(io::Error::other("sidecar shutdown refused")),
                Ok(Err(error)) => Err(error),
                Err(RecvTimeoutError::Timeout) => Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "sidecar shutdown timed out",
                )),
                Err(RecvTimeoutError::Disconnected) => Err(disconnected()),
            }
        });
        self.stop_worker()?;
        result
    }

    fn stop_worker(&mut self) -> io::Result<()> {
        self.shared.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            worker
                .join()
                .map_err(|_| io::Error::other("sidecar supervisor failed"))??;
        }
        Ok(())
    }
}

impl Drop for Sidecar {
    fn drop(&mut self) {
        let _ = self.stop_worker();
    }
}

#[cfg(unix)]
struct LaunchState {
    _lock: File,
}

#[cfg(unix)]
impl LaunchState {
    fn prepare(config: &mut SidecarConfig) -> io::Result<Self> {
        config.bare_binary = config.bare_binary.canonicalize()?;
        config.script = config.script.canonicalize()?;
        config.data_dir = prepare_directory(&config.data_dir)?;
        Ok(Self {
            _lock: lock_directory(&config.data_dir)?,
        })
    }
}

/// The swarm identity seed under the transport's private `keys` directory.
#[cfg(unix)]
const SWARM_SEED: &str = "swarm.key";
const SEED_BYTES: usize = 32;

/// The Ed25519 public key of a HyperDHT key pair derived from `seed`.
fn swarm_public_key(seed: &[u8; SEED_BYTES]) -> io::Result<[u8; 32]> {
    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};

    let pair = Ed25519KeyPair::from_seed_unchecked(seed)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid transport seed"))?;
    pair.public_key()
        .as_ref()
        .try_into()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid transport seed"))
}

/// The public swarm key of the transport identity saved under `data_dir`,
/// the directory a sidecar or the relay-only service uses. The identity is
/// created by its first start.
#[cfg(unix)]
pub fn transport_public_key(data_dir: &Path) -> io::Result<[u8; 32]> {
    let seed = read_seed(&data_dir.join("keys").join(SWARM_SEED))?;
    swarm_public_key(&seed)
}

/// Read a private 32-byte seed as the child does: a regular owner-only file,
/// never through a symbolic link.
#[cfg(unix)]
fn read_seed(path: &Path) -> io::Result<Zeroizing<[u8; SEED_BYTES]>> {
    use std::os::unix::fs::MetadataExt;

    let named = fs::symlink_metadata(path)?;
    let mut file = File::open(path)?;
    let stat = file.metadata()?;
    if !named.is_file()
        || (named.dev(), named.ino()) != (stat.dev(), stat.ino())
        || stat.len() != SEED_BYTES as u64
        || stat.permissions().mode() & 0o777 != 0o600
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid transport seed",
        ));
    }
    let mut seed = Zeroizing::new([0; SEED_BYTES]);
    file.read_exact(seed.as_mut())?;
    Ok(seed)
}

#[cfg(unix)]
fn prepare_directory(path: &Path) -> io::Result<PathBuf> {
    let mut builder = DirBuilder::new();
    builder.recursive(true).mode(0o700).create(path)?;
    let stat = fs::symlink_metadata(path)?;
    if !stat.is_dir() || stat.permissions().mode() & 0o777 != 0o700 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "sidecar data directory must be a private directory (0700)",
        ));
    }
    path.canonicalize()
}

#[cfg(unix)]
fn lock_directory(path: &Path) -> io::Result<File> {
    let path = path.join("supervisor.lock");
    match fs::symlink_metadata(&path) {
        Ok(stat) if !stat.is_file() || stat.permissions().mode() & 0o777 != 0o600 => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "invalid sidecar supervisor lock",
            ));
        }
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path)?;
    lock.try_lock().map_err(directory_lock_error)?;
    Ok(lock)
}

#[cfg(unix)]
fn directory_lock_error(error: TryLockError) -> io::Error {
    match error {
        TryLockError::WouldBlock => {
            io::Error::new(io::ErrorKind::WouldBlock, "sidecar data directory in use")
        }
        TryLockError::Error(error) => error,
    }
}

#[cfg(unix)]
struct SocketFile(PathBuf);

#[cfg(unix)]
impl SocketFile {
    fn path(data_dir: &Path) -> PathBuf {
        data_dir.join("sidecar.sock")
    }

    fn bind(data_dir: &Path) -> io::Result<(UnixListener, Self)> {
        let path = Self::path(data_dir);
        let address = std::os::unix::net::SocketAddr::from_pathname(&path)?;
        // The lifetime lock is held, so only a stale socket from a previous
        // supervisor can exist here. Leave all other file types untouched.
        match fs::symlink_metadata(&path) {
            Ok(stat) if stat.file_type().is_socket() => fs::remove_file(&path)?,
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "sidecar socket path occupied",
                ));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        let listener = UnixListener::bind_addr(&address)?;
        let socket = Self(path);
        fs::set_permissions(&socket.0, fs::Permissions::from_mode(0o600))?;
        listener.set_nonblocking(true)?;
        Ok((listener, socket))
    }
}

#[cfg(unix)]
impl Drop for SocketFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

#[cfg(unix)]
struct ChildGuard(Child);

#[cfg(unix)]
impl Drop for ChildGuard {
    fn drop(&mut self) {
        // Also runs when accepting/authenticating the first connection fails.
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[cfg(unix)]
struct Session {
    stream: UnixStream,
    reader: RefCell<Option<UnixStream>>,
    child: RefCell<ChildGuard>,
    _socket: SocketFile,
    _launch: Arc<LaunchState>,
}

#[cfg(unix)]
impl Session {
    fn start(
        config: &SidecarConfig,
        launch: &Arc<LaunchState>,
        stop: &AtomicBool,
    ) -> Result<Self, SidecarStartError> {
        let mut command = Command::new(&config.bare_binary);
        command
            .arg(&config.script)
            .env_clear()
            .envs(config.launch_environment()?)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let (listener, socket) = SocketFile::bind(&config.data_dir)?;
        let mut secret = Zeroizing::new([0u8; 32]);
        getrandom::fill(secret.as_mut()).map_err(|error| {
            error.raw_os_error().map_or_else(
                || io::Error::other("session randomness unavailable"),
                io::Error::from_raw_os_error,
            )
        })?;
        let secret_hex = Zeroizing::new(hex::encode(secret.as_ref()));
        command
            .env("NACRE_SIDECAR_SOCKET", &socket.0)
            .env("NACRE_SIDECAR_SECRET", secret_hex.as_str());
        let mut child = ChildGuard(command.spawn()?);
        drop(command);
        drop(secret_hex);
        let deadline = Instant::now() + AUTH_TIMEOUT;
        let mut stream = loop {
            if stop.load(Ordering::Acquire) || child.0.try_wait()?.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "sidecar exited before Start",
                )
                .into());
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "sidecar connection timed out",
                )
                .into());
            }
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => thread::sleep(POLL),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error.into()),
            }
        };
        // Accept precisely one connection per child, even if it is invalid.
        drop(listener);
        stream.set_nonblocking(false)?;
        let authenticated = authenticate(
            &mut DeadlineReader {
                stream: &mut stream,
                deadline,
                stop,
            },
            &secret,
        );
        drop(secret);
        let authenticated = authenticated.and_then(|()| {
            authorize_ready(deadline, stop, Instant::now, || {
                // The one-use secret belongs to the single launched process.
                if child.0.try_wait()?.is_some() {
                    return Err(authentication_failed());
                }
                reject_premature_data(&mut stream)
            })
        });
        send_ready(
            authenticated,
            deadline,
            Instant::now(),
            |deadline, ready| {
                write_frame(
                    &mut DeadlineWriter {
                        stream: &stream,
                        deadline,
                    },
                    ready,
                )
            },
        )?;
        stream.set_read_timeout(None)?;
        let reader = acquire_reader(&stream)?;
        Ok(Self {
            stream,
            reader: RefCell::new(Some(reader)),
            child: RefCell::new(child),
            _socket: socket,
            _launch: Arc::clone(launch),
        })
    }

    fn send(&self, request: u64, message: &CoreMessage) -> io::Result<()> {
        let body = encode_core(request, message).map_err(|_| invalid_reply())?;
        write_frame(
            &mut DeadlineWriter {
                stream: &self.stream,
                deadline: Instant::now() + WRITE_TIMEOUT,
            },
            &body,
        )
    }

    fn wait_for_exit(&self, deadline: Instant) -> io::Result<()> {
        let mut child = self.child.borrow_mut();
        loop {
            if child.0.try_wait()?.is_some() {
                return Ok(());
            }
            thread::sleep(POLL.min(deadline_remaining(Instant::now(), deadline)?));
        }
    }

    fn finish(&mut self) -> io::Result<Option<u32>> {
        let child = &mut self.child.get_mut().0;
        if child.try_wait()?.is_none() {
            if let Err(error) = child.kill()
                && child.try_wait()?.is_none()
            {
                return Err(error);
            }
            child.wait()?;
        }
        Ok(None)
    }

    fn reader(&self) -> UnixStream {
        self.reader
            .borrow_mut()
            .take()
            .expect("prepared sidecar reader")
    }

    fn cancel_reader(&self) {
        let _ = self.stream.shutdown(Shutdown::Both);
    }
}

#[cfg(unix)]
fn acquire_reader(stream: &UnixStream) -> Result<UnixStream, SidecarStartError> {
    stream.try_clone().map_err(SidecarStartError::first_reader)
}

/// Bound the entire frame write, even if a stalled process consumes bytes
/// slowly enough to avoid a per-write socket timeout.
#[cfg(unix)]
struct DeadlineWriter<'a> {
    stream: &'a UnixStream,
    deadline: Instant,
}

#[cfg(unix)]
impl Write for DeadlineWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let remaining = deadline_remaining(Instant::now(), self.deadline)?;
        self.stream.set_write_timeout(Some(remaining))?;
        self.stream.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

#[cfg(unix)]
impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.stream.shutdown(Shutdown::Both);
    }
}

/// Recompute the read timeout after every partial read so a trickled Start
/// cannot extend the connection deadline. Poll cancellation during startup.
#[cfg(unix)]
struct DeadlineReader<'a> {
    stream: &'a mut UnixStream,
    deadline: Instant,
    stop: &'a AtomicBool,
}

#[cfg(unix)]
impl Read for DeadlineReader<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        loop {
            if self.stop.load(Ordering::Acquire) {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "sidecar stopped",
                ));
            }
            let remaining = deadline_remaining(Instant::now(), self.deadline)?;
            self.stream.set_read_timeout(Some(remaining.min(POLL)))?;
            match self.stream.read(buffer) {
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    continue;
                }
                result => return result,
            }
        }
    }
}

// A child cannot send any application bytes before receiving Ready. Reject
// any bytes already waiting (including a coalesced second Start).
#[cfg(unix)]
fn reject_premature_data(stream: &mut UnixStream) -> io::Result<()> {
    stream.set_nonblocking(true)?;
    let mut byte = Zeroizing::new([0]);
    let result = loop {
        match stream.read(byte.as_mut()) {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => break Ok(()),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Ok(_) => break Err(authentication_failed()),
            Err(error) => break Err(error),
        }
    };
    stream.set_nonblocking(false)?;
    result
}

fn authentication_failed() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "sidecar authentication failed",
    )
}

const MAX_DOMAIN_PACKET: usize = 208;

// Keep each entry within the Windows UTF-16 variable limit. The encoded
// entries are ASCII, and this width also fits in a Unix exec environment string.
const ENV_VARIABLE_UNITS: usize = 32_767;
const DOMAIN_ENV_PREFIX: &str = "NACRE_SIDECAR_DOMAINS_";

fn add_domain_environment(
    environment: &mut Vec<(OsString, OsString)>,
    domains: &[Hello],
) -> io::Result<()> {
    let count = u16::try_from(domains.len()).map_err(|_| io::ErrorKind::ArgumentListTooLong)?;
    let mut payload = Vec::new();
    payload
        .try_reserve_exact(2 + domains.len() * (2 + MAX_DOMAIN_PACKET))
        .map_err(|_| io::ErrorKind::OutOfMemory)?;
    payload.extend_from_slice(&count.to_le_bytes());
    for hello in domains {
        let packet = Control::Hello(hello.clone())
            .encode_packet(hello.route)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        if packet.len() > MAX_DOMAIN_PACKET {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "oversized sidecar domain",
            ));
        }
        payload.extend_from_slice(&(packet.len() as u16).to_le_bytes());
        payload.extend_from_slice(&packet);
    }
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &payload);
    environment.push((
        "NACRE_SIDECAR_DOMAINS_DIGEST".into(),
        hex::encode(digest).into(),
    ));
    let mut offset = 0;
    let mut chunks = 0;
    while offset < payload.len() {
        let key = format!("{DOMAIN_ENV_PREFIX}{chunks}");
        // '=' and NUL also consume one unit apiece.
        let width = (ENV_VARIABLE_UNITS - key.len() - 2) / 2;
        let end = offset.saturating_add(width).min(payload.len());
        environment.push((key.into(), hex::encode(&payload[offset..end]).into()));
        offset = end;
        chunks += 1;
    }
    environment.push((
        "NACRE_SIDECAR_DOMAINS_COUNT".into(),
        chunks.to_string().into(),
    ));
    Ok(())
}

fn authenticate(input: &mut impl Read, expected: &[u8; 32]) -> io::Result<()> {
    let mut prefix = [0; 4];
    input.read_exact(&mut prefix)?;
    // Start is a u16 version followed by the 32-byte one-use secret.
    let mut body = Zeroizing::new([0; 34]);
    if u32::from_le_bytes(prefix) != body.len() as u32 {
        return Err(authentication_failed());
    }
    input.read_exact(body.as_mut())?;
    let secret = decode_start(body.as_ref())
        .map_err(|_| authentication_failed())?
        .0;
    aws_lc_rs::constant_time::verify_slices_are_equal(secret.as_ref(), expected)
        .map_err(|_| authentication_failed())
}

fn authorize_ready(
    deadline: Instant,
    stop: &AtomicBool,
    clock: impl Fn() -> Instant,
    check_peer: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    deadline_remaining(clock(), deadline)?;
    check_peer()?;
    if stop.load(Ordering::Acquire) {
        return Err(io::ErrorKind::ConnectionAborted.into());
    }
    deadline_remaining(clock(), deadline).map(drop)
}

fn send_ready(
    authorized: io::Result<()>,
    deadline: Instant,
    now: Instant,
    write: impl FnOnce(Instant, &[u8]) -> io::Result<()>,
) -> io::Result<()> {
    let written = deadline_remaining(now, deadline).and_then(|_| {
        write(
            deadline.min(now + WRITE_TIMEOUT),
            &encode_ready(authorized.is_ok()),
        )
    });
    authorized?;
    written
}

fn disconnected() -> io::Error {
    io::Error::new(io::ErrorKind::NotConnected, "sidecar disconnected")
}

fn invalid_reply() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid or stale sidecar reply")
}

fn event(sender: &dyn EventSink, message: SidecarMessage, shared: &Shared) -> bool {
    if sender.push(message) {
        return true;
    }
    shared.dropped_events.fetch_add(1, Ordering::Relaxed);
    false
}

fn log(sender: &dyn EventSink, text: &str, shared: &Shared) {
    // Diagnostics are assembled from bounded supervisor-owned values.
    event(
        sender,
        SidecarMessage::Log {
            level: LogLevel::Warn,
            text: LogText::new(text.into()).expect("bounded static log"),
        },
        shared,
    );
}

struct ReceivedReply {
    frame: Message<SidecarMessage>,
    received_at: Instant,
}

// Each generation owns its Hello contexts and child-local Serve handles.
type PeerDomain = ([u8; 32], u32, u32, [u8; 32]);

fn peer_domain(peer: [u8; 32], route: Route) -> PeerDomain {
    (peer, route.net.network, route.net.fork, route.genesis)
}

struct PeerExchange {
    exchange: Exchange,
    serves: BTreeMap<u64, InboundServe>,
}

struct InboundServe {
    deadline: Instant,
    get: Get,
    _reservation: Arc<Reservation>,
    _credit: QueueCredit,
}

#[cfg(test)]
const MAX_FIND_FLIGHTS: usize = 64;
const MAX_FIND_ATTEMPTS: usize = 16;

struct FindFlight {
    route: Route,
    query: crate::Find,
    tried: Vec<[u8; 32]>,
    credit: Option<Arc<QueueCredit>>,
    absent: Option<[u8; 32]>,
    deadline: Instant,
}

impl FindFlight {
    fn message(&self, peer: [u8; 32]) -> CoreMessage {
        CoreMessage::SendControl {
            route: self.route,
            peer,
            packet: Control::Find(self.query),
        }
    }
}

enum FindNext {
    Retry([u8; 32], FindFlight, Work),
    Absent(SidecarMessage),
}

#[derive(Default)]
struct PeerDomains {
    contexts: BTreeMap<PeerDomain, PeerExchange>,
    controls: BTreeMap<u64, (PeerDomain, Control, Instant)>,
    finds: BTreeMap<(PeerDomain, u64), FindFlight>,
    invalid_peers: Arc<Mutex<InvalidPeers>>,
}

impl PeerDomains {
    fn banned(&self, peer: [u8; 32], now: Instant) -> bool {
        self.invalid_peers
            .lock()
            .expect("invalid peers lock poisoned")
            .banned(peer, now)
    }

    fn accept(&mut self, shared: &Shared, message: &SidecarMessage, now: Instant) -> bool {
        if !shared.accepts(message) {
            return false;
        }
        let peer = match message {
            SidecarMessage::ReceiveControl { peer, .. }
            | SidecarMessage::ServeRequest { peer, .. }
            | SidecarMessage::FetchResult { peer, .. } => Some(*peer),
            SidecarMessage::Deliver { from_peer, .. } => Some(*from_peer),
            _ => None,
        };
        // Keep the negotiated Hello while excluded so traffic can resume
        // on this same connection when the exclusion expires.
        if peer.is_some_and(|peer| self.banned(peer, now))
            && !matches!(
                message,
                SidecarMessage::ReceiveControl {
                    packet: Control::Hello(_),
                    ..
                }
            )
        {
            return false;
        }
        match message {
            SidecarMessage::ReceiveControl {
                peer,
                route,
                packet,
            } => {
                let key = peer_domain(*peer, *route);
                if let Some(context) = self.contexts.get_mut(&key) {
                    if context.exchange.receive(packet, now).is_err() {
                        return false;
                    }
                    if let Control::Found { query, item } = packet
                        && let Some(flight) = self.finds.get_mut(&(key, query.request))
                    {
                        if item.is_none() {
                            flight.absent = Some(*peer);
                            flight.deadline = now;
                            return false;
                        }
                        self.finds.remove(&(key, query.request));
                    }
                    return true;
                }
                if !matches!(packet, Control::Hello(_))
                    || self.contexts.len() >= 64 * shared.domains.len()
                {
                    return false;
                }
                let local = shared.domain(route.net).expect("configured route");
                let mut exchange = Exchange::new(local.clone()).expect("validated local hello");
                if exchange.receive(packet, now).is_err() {
                    return false;
                }
                self.contexts.insert(
                    key,
                    PeerExchange {
                        exchange,
                        serves: BTreeMap::new(),
                    },
                );
                true
            }
            SidecarMessage::ServeRequest {
                handle,
                peer,
                route,
                get,
            } => {
                let Some(context) = self.contexts.get_mut(&peer_domain(*peer, *route)) else {
                    return false;
                };
                context.serves.retain(|_, entry| now < entry.deadline);
                let Some(reservation) = shared.part_budget.reserve(
                    *peer,
                    u64::from(get.length),
                    matches!(get.kind, 5 | 56) || proof_kind(get.kind),
                ) else {
                    return false;
                };
                let Ok(credit) = shared.reserve(event_work(message), METADATA_MEMORY) else {
                    return false;
                };
                if context.serves.contains_key(handle)
                    || context.exchange.receive_get(*get, now).is_err()
                {
                    return false;
                }
                context.serves.insert(
                    *handle,
                    InboundServe {
                        deadline: now + PART_TIMEOUT,
                        get: *get,
                        _reservation: reservation,
                        _credit: credit,
                    },
                );
                true
            }
            SidecarMessage::FetchResult { peer, route, data } => {
                let Some(context) = self.contexts.get_mut(&peer_domain(*peer, *route)) else {
                    return false;
                };
                if context.exchange.receive_data(data, now).is_ok() {
                    return true;
                }
                // A first part with an older or mixed founding selector is
                // an invalid copy from this authenticated peer.
                if context.exchange.check_first_part(data).is_err() {
                    self.invalid_peers
                        .lock()
                        .expect("invalid peers lock poisoned")
                        .record(*peer, now);
                }
                false
            }
            SidecarMessage::Deliver {
                from_peer, channel, ..
            } => {
                let local = shared.domain(channel.net()).expect("configured route");
                self.contexts
                    .contains_key(&peer_domain(*from_peer, local.route))
            }
            SidecarMessage::PeerEvent {
                peer, up: false, ..
            } => {
                self.contexts.retain(|(p, _, _, _), _| p != peer);
                self.controls.retain(|_, ((p, _, _, _), _, _)| p != peer);
                true
            }
            _ => true,
        }
    }

    fn track_find(
        &mut self,
        message: &CoreMessage,
        previous: Option<FindFlight>,
        deadline: Instant,
        credit: Option<Arc<QueueCredit>>,
    ) {
        let CoreMessage::SendControl {
            route,
            peer,
            packet: Control::Find(query),
        } = message
        else {
            return;
        };
        let mut flight = previous.unwrap_or_else(|| FindFlight {
            route: *route,
            query: *query,
            tried: Vec::new(),
            credit,
            absent: None,
            deadline,
        });
        flight.tried.push(*peer);
        flight.deadline = deadline;
        self.finds
            .insert((peer_domain(*peer, *route), query.request), flight);
    }

    fn find_has_room(&self, depths: QueueDepths, work: Work) -> bool {
        let proof = work == Work::Proof;
        self.finds
            .values()
            .filter(|flight| proof_kind(flight.query.kind) == proof)
            .count()
            < depths.find_limit(work)
    }

    fn next_find(&mut self, now: Instant, available: impl Fn(Work) -> bool) -> Option<FindNext> {
        loop {
            let (&key, _) = self.finds.iter().find(|((scope, _), flight)| {
                let work = if proof_kind(flight.query.kind) {
                    Work::Proof
                } else {
                    Work::Speculative
                };
                available(work)
                    && (now >= flight.deadline
                        || !self.contexts.contains_key(scope)
                        || self.banned(scope.0, now))
            })?;
            let flight = self.finds.remove(&key).expect("selected find");
            let work = if proof_kind(flight.query.kind) {
                Work::Proof
            } else {
                Work::Speculative
            };
            if flight.tried.len() < MAX_FIND_ATTEMPTS
                && let Some(peer) = self.contexts.iter().find_map(|(scope, context)| {
                    let peer = scope.0;
                    (*scope == peer_domain(peer, flight.route)
                        && !flight.tried.contains(&peer)
                        && !self.banned(peer, now)
                        && context.exchange.remote_supports(flight.query.kind)
                        && !self.finds.contains_key(&(*scope, flight.query.request))
                        && !context
                            .exchange
                            .outgoing_contains(flight.query.request, now))
                    .then_some(peer)
                })
            {
                return Some(FindNext::Retry(peer, flight, work));
            }
            if let Some(peer) = flight.absent {
                return Some(FindNext::Absent(SidecarMessage::ReceiveControl {
                    route: flight.route,
                    peer,
                    packet: Control::Found {
                        query: flight.query,
                        item: None,
                    },
                }));
            }
        }
    }

    fn has_fetch_peer(&self, route: Route, get: Get, hints: &PeerHints) -> bool {
        self.contexts.iter().any(|(key, context)| {
            let peer = key.0;
            *key == peer_domain(peer, route)
                && !self.banned(peer, Instant::now())
                && (hints.as_slice().is_empty() || hints.as_slice().contains(&peer))
                && context.exchange.remote_supports(get.kind)
        })
    }

    fn bind_fetch(
        &mut self,
        counter: &mut u64,
        route: Route,
        get: &mut Get,
        hints: &mut PeerHints,
        now: Instant,
    ) -> io::Result<PeerHints> {
        let eligible = |peer| {
            !self.banned(peer, now)
                && self
                    .contexts
                    .get(&peer_domain(peer, route))
                    .is_some_and(|context| context.exchange.remote_supports(get.kind))
        };
        let mut candidates: Vec<_> = if hints.as_slice().is_empty() {
            self.contexts
                .keys()
                .filter_map(|&(peer, network, fork, genesis)| {
                    (peer_domain(peer, route) == (peer, network, fork, genesis) && eligible(peer))
                        .then_some(peer)
                })
                .take(16)
                .collect()
        } else {
            hints.as_slice().to_vec()
        };
        let Some(peer) = candidates.iter().copied().find(|&peer| eligible(peer)) else {
            return Err(disconnected());
        };
        candidates.retain(|candidate| *candidate != peer);
        let context = self
            .contexts
            .get_mut(&peer_domain(peer, route))
            .expect("eligible peer");
        loop {
            get.request = next_handle(counter)?;
            if !context.exchange.outgoing_contains(get.request, now) {
                break;
            }
        }
        context
            .exchange
            .send_get(*get, now)
            .map_err(|error| io::Error::new(io::ErrorKind::WouldBlock, error))?;
        *hints = PeerHints::new(vec![peer]).expect("single peer");
        Ok(PeerHints::new(candidates).expect("bounded peers"))
    }

    fn send_control(&mut self, handle: u64, message: &CoreMessage, now: Instant) -> io::Result<()> {
        if let CoreMessage::SendControl {
            route,
            peer,
            packet,
        } = message
        {
            // The sidecar automatically sends the pinned local Hello on open.
            if matches!(packet, Control::Hello(_)) {
                return Ok(());
            }
            if self.banned(*peer, now) {
                return Err(disconnected());
            }
            let key = peer_domain(*peer, *route);
            let reply_number = packet.reply_number();
            if reply_number.is_some()
                && self.controls.values().any(|(scope, pending, _)| {
                    *scope == key && pending.reply_number() == reply_number
                })
            {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "control response already queued",
                ));
            }
            let context = self.contexts.get_mut(&key).ok_or_else(disconnected)?;
            context
                .exchange
                .prepare_send(packet, now)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
            if reply_number.is_some() || matches!(packet, Control::Locate(_) | Control::Find(_)) {
                self.controls.insert(handle, (key, packet.clone(), now));
            }
        }
        Ok(())
    }

    fn ack(&mut self, handle: u64, status: AckStatus) {
        if let Some((key, packet, sent_at)) = self.controls.remove(&handle)
            && let Some(context) = self.contexts.get_mut(&key)
        {
            if status != AckStatus::Queued {
                context.exchange.cancel_control(&packet, sent_at);
                if let Control::Find(query) = packet
                    && let Some(flight) = self.finds.get_mut(&(key, query.request))
                {
                    flight.deadline = sent_at;
                }
            } else if packet.reply_number().is_some() {
                // Only consume the query that was outstanding at dispatch.
                let _ = context.exchange.send(&packet, sent_at);
            }
        }
    }

    fn expire_serves(&mut self, now: Instant) {
        for context in self.contexts.values_mut() {
            context.serves.retain(|_, entry| now < entry.deadline);
        }
    }

    fn serve(&mut self, handle: u64, message: &CoreMessage, now: Instant) -> bool {
        let CoreMessage::Serve { route, peer, data } = message else {
            return false;
        };
        if self.banned(*peer, now) {
            return false;
        }
        let Some(context) = self.contexts.get_mut(&peer_domain(*peer, *route)) else {
            return false;
        };
        if !context
            .serves
            .get(&handle)
            .is_some_and(|entry| now < entry.deadline && entry.get == data.get)
            || context.exchange.send_data(data, now).is_err()
        {
            return false;
        }
        context.serves.remove(&handle);
        true
    }
}

fn run_reader(mut stream: impl Read, reader: &ReaderState, shared: &Shared) {
    while reader.running.load(Ordering::Acquire) {
        let Ok(bytes) = read_frame(&mut stream) else {
            break;
        };
        let Ok(frame) = decode_sidecar(&bytes) else {
            break;
        };
        drop(bytes);
        if !reader.publish(frame, shared, Instant::now) {
            break;
        }
    }
    reader.backlog.lock().expect("sidecar reply lock").closed = true;
}

fn ephemeral_reply(message: &SidecarMessage) -> bool {
    matches!(
        message,
        SidecarMessage::Deliver { .. }
            | SidecarMessage::Log { .. }
            | SidecarMessage::PeerEvent { up: true, .. }
            | SidecarMessage::ReceiveControl {
                packet: Control::Inv(_) | Control::Feed { .. },
                ..
            }
    )
}

fn is_mode_announcement(frame: &Message<SidecarMessage>) -> bool {
    frame.request == 0
        && matches!(
            &frame.message,
            SidecarMessage::Log { level: LogLevel::Info, text }
                if matches!(text.as_str(), "Home router mode: on" | "Home router mode: off")
        )
}

enum ExpectedReply {
    Fetch(Route, Get, PeerHints),
    Ack,
    Stats,
}

impl ExpectedReply {
    fn for_command(message: &CoreMessage) -> Self {
        match message {
            CoreMessage::Stats => Self::Stats,
            CoreMessage::Fetch {
                route,
                get,
                peers_hint,
            } => Self::Fetch(*route, *get, peers_hint.clone()),
            _ => Self::Ack,
        }
    }

    fn accepts(&self, message: &SidecarMessage) -> bool {
        if let (
            Self::Fetch(route, get, hints),
            SidecarMessage::FetchResult {
                route: echo,
                peer,
                data,
            },
        ) = (self, message)
        {
            return route == echo
                && data.get == *get
                && (hints.as_slice().is_empty() || hints.as_slice().contains(peer));
        }
        matches!(
            (self, message),
            (Self::Stats, SidecarMessage::StatsReply(_)) | (Self::Ack, SidecarMessage::Ack { .. })
        )
    }
}

struct RestartFetch {
    message: CoreMessage,
    target: Target,
    deadline: Instant,
    work: Work,
    credit: Option<Arc<QueueCredit>>,
}

impl RestartFetch {
    fn live_at(&self, now: Instant) -> bool {
        if now < self.deadline {
            return true;
        }
        if let Target::Caller(sender) = &self.target {
            let _ = sender.try_send(Err(operation_timeout()));
        }
        false
    }
}

enum Target {
    Caller(SyncSender<Reply>),
    Health,
    Rejoin,
    RetryFind(FindFlight),
    Detached,
}

struct Intention {
    channel: Channel,
    join: bool,
}

struct Outstanding {
    expected: ExpectedReply,
    deadline: Instant,
    target: Target,
    intention: Option<Intention>,
    shutdown: bool,
    retry: Option<CoreMessage>,
    peer_intention: Option<[u8; 32]>,
    reservation: Option<Arc<Reservation>>,
    work: Work,
    credit: Option<Arc<QueueCredit>>,
}

fn request_exhausted() -> io::Error {
    io::Error::other("sidecar request numbers exhausted")
}

fn next_handle(counter: &mut u64) -> io::Result<u64> {
    *counter = counter.checked_add(1).ok_or_else(request_exhausted)?;
    Ok(*counter)
}

struct Requests<'a> {
    counter: &'a mut u64,
    budget: &'a Arc<PendingBudget>,
    pending: BTreeMap<u64, Outstanding>,
    shutdown_sent: bool,
    retries: VecDeque<RestartFetch>,
}

enum DispatchCredit {
    Fresh,
    Queued(QueueCredit),
    Retained(Option<Arc<QueueCredit>>),
}

#[derive(Clone, Copy)]
struct DispatchCapacity<'a> {
    memory: &'a Arc<QueueMemory>,
    depths: QueueDepths,
}

impl Requests<'_> {
    fn new<'a>(counter: &'a mut u64, budget: &'a Arc<PendingBudget>) -> Requests<'a> {
        Requests {
            counter,
            budget,
            pending: BTreeMap::new(),
            shutdown_sent: false,
            retries: VecDeque::new(),
        }
    }

    fn can_dispatch(&self, depths: QueueDepths, work: Work, parked: usize) -> bool {
        let occupied = self
            .pending
            .values()
            .filter(|entry| {
                !matches!(entry.target, Target::Health) && same_dispatch_budget(work, entry.work)
            })
            .count();
        occupied + parked < depths.dispatch_limit(work)
    }

    fn schedule_health(
        &mut self,
        next: &mut Instant,
        now: Instant,
        peers: &mut PeerDomains,
        capacity: DispatchCapacity<'_>,
        send: impl FnOnce(u64, &CoreMessage) -> io::Result<()>,
    ) -> io::Result<()> {
        if now >= *next && !self.health_pending() {
            self.send(
                send,
                CoreMessage::Stats,
                Target::Health,
                peers,
                Work::Speculative,
                (capacity, now, DispatchCredit::Fresh),
            )?;
            *next = now + HEALTH_INTERVAL;
        }
        Ok(())
    }

    fn dispatch_call(
        &mut self,
        shared: &Shared,
        parked: usize,
        work: Work,
        peers: &mut PeerDomains,
        now: Instant,
        wire: impl FnOnce(u64, &CoreMessage) -> io::Result<()>,
    ) -> io::Result<bool> {
        let depths = shared
            .admission
            .lock()
            .expect("sidecar admission lock")
            .depths;
        if !self.can_dispatch(depths, work, parked) {
            return Ok(false);
        }
        let command = shared
            .admission
            .lock()
            .expect("sidecar admission lock")
            .calls
            .pop_entry(work);
        let Some(Queued {
            item:
                CommandRequest {
                    message,
                    dispatch: Dispatch::Call(reply),
                },
            credit,
        }) = command
        else {
            return Ok(false);
        };
        let capacity = DispatchCapacity {
            memory: &shared.memory,
            depths,
        };
        self.send(
            wire,
            message,
            Target::Caller(reply),
            peers,
            work,
            (capacity, now, DispatchCredit::Queued(credit)),
        )?;
        Ok(true)
    }

    fn rotation_pending(&self) -> io::Result<bool> {
        if *self.counter != u64::MAX {
            return Ok(false);
        }
        if self.pending.is_empty() {
            return Err(request_exhausted());
        }
        Ok(true)
    }

    fn send(
        &mut self,
        wire: impl FnOnce(u64, &CoreMessage) -> io::Result<()>,
        mut message: CoreMessage,
        target: Target,
        peers: &mut PeerDomains,
        work: Work,
        (capacity, now, credit): (DispatchCapacity<'_>, Instant, DispatchCredit),
    ) -> io::Result<()> {
        let DispatchCapacity { memory, depths } = capacity;
        let is_find = matches!(
            &message,
            CoreMessage::SendControl {
                packet: Control::Find(_),
                ..
            }
        );
        let new_find = is_find && !matches!(target, Target::RetryFind(_));
        if new_find && !peers.find_has_room(depths, work) {
            refuse_before_send(
                target,
                io::Error::new(io::ErrorKind::WouldBlock, "sidecar find queue full"),
            );
            return Ok(());
        }
        let already_sent = matches!(credit, DispatchCredit::Retained(_));
        let dispatch_bytes = if new_find {
            2 * METADATA_MEMORY
        } else {
            METADATA_MEMORY
        };
        let credit = match (&target, credit) {
            (Target::Health | Target::Rejoin, _) => None,
            (Target::RetryFind(flight), _) => flight.credit.clone(),
            (_, DispatchCredit::Queued(credit)) => Some(Arc::new(credit)),
            (_, DispatchCredit::Retained(credit)) => credit,
            (_, DispatchCredit::Fresh) => match memory.reserve(dispatch_bytes) {
                Ok(credit) => Some(Arc::new(credit)),
                Err(error) => {
                    refuse_before_send(target, error);
                    return Ok(());
                }
            },
        };
        let mut retry = None;
        let mut reservation = None;
        let (request, timeout) = if let CoreMessage::Fetch {
            route,
            get,
            peers_hint,
        } = &mut message
        {
            match peers.bind_fetch(self.counter, *route, get, peers_hint, now) {
                Ok(remaining) => {
                    if !remaining.as_slice().is_empty() {
                        retry = Some(CoreMessage::Fetch {
                            route: *route,
                            get: *get,
                            peers_hint: remaining,
                        });
                    }
                    let peer = peers_hint.as_slice()[0];
                    reservation = self.budget.reserve(
                        peer,
                        u64::from(get.length),
                        matches!(work, Work::Ancestry | Work::Proof),
                    );
                    if reservation.is_none() {
                        peers
                            .contexts
                            .get_mut(&peer_domain(peer, *route))
                            .expect("bound peer")
                            .exchange
                            .cancel(get.request);
                        refuse_before_send(
                            target,
                            if already_sent {
                                operation_timeout()
                            } else {
                                io::Error::new(io::ErrorKind::WouldBlock, "pending part quota")
                            },
                        );
                        return Ok(());
                    }
                    (get.request, PART_TIMEOUT)
                }
                Err(error) => {
                    refuse_before_send(
                        target,
                        if already_sent && error.kind() == io::ErrorKind::WouldBlock {
                            operation_timeout()
                        } else {
                            error
                        },
                    );
                    return Ok(());
                }
            }
        } else {
            let request = next_handle(self.counter)?;
            if let Err(error) = peers.send_control(request, &message, now) {
                match target {
                    Target::Caller(sender) => {
                        let _ = sender.try_send(Err(error));
                    }
                    Target::RetryFind(flight) => {
                        peers.track_find(&message, Some(flight), now, None)
                    }
                    _ => {}
                }
                return Ok(());
            }
            (request, HEALTH_TIMEOUT)
        };
        let target = match target {
            Target::RetryFind(flight) => {
                peers.track_find(&message, Some(flight), now + PART_TIMEOUT, None);
                Target::Detached
            }
            target => {
                peers.track_find(&message, None, now + PART_TIMEOUT, credit.clone());
                target
            }
        };
        let peer_intention = match (&message, &target) {
            (CoreMessage::AddPeer { key }, Target::Caller(_)) => Some(*key),
            _ => None,
        };
        let intention = if matches!(target, Target::Caller(_)) {
            match &message {
                CoreMessage::Join { channel } => Some(Intention {
                    channel: channel.clone(),
                    join: true,
                }),
                CoreMessage::Leave { channel } => Some(Intention {
                    channel: channel.clone(),
                    join: false,
                }),
                _ => None,
            }
        } else {
            None
        };
        let shutdown = matches!(message, CoreMessage::Shutdown);
        self.pending.insert(
            request,
            Outstanding {
                expected: ExpectedReply::for_command(&message),
                deadline: now + timeout,
                target,
                intention,
                shutdown,
                retry,
                peer_intention,
                reservation,
                work,
                credit,
            },
        );
        wire(request, &message).map_err(wire_failure)?;
        if let Some(credit) = self
            .pending
            .get_mut(&request)
            .and_then(|pending| pending.credit.as_mut())
            .and_then(Arc::get_mut)
            && credit.bytes > dispatch_bytes
        {
            credit.shrink(dispatch_bytes);
        }
        self.shutdown_sent |= shutdown;
        Ok(())
    }

    fn complete(
        &mut self,
        reply: ReceivedReply,
        desired: &mut BTreeMap<String, Channel>,
        events: &dyn EventSink,
        shared: &Shared,
    ) -> io::Result<()> {
        let received_at = reply.received_at;
        let mut reply = reply.frame;
        if let SidecarMessage::PeerEvent {
            peer, up: false, ..
        } = reply.message
        {
            self.fail_fetches(
                |entry| matches!(&entry.expected, ExpectedReply::Fetch(_, _, hints) if hints.as_slice() == [peer]),
                disconnected,
            );
            return Ok(());
        }
        let Some(pending) = self.pending.get(&reply.request) else {
            // A late network reply can race local expiry. Handles are never
            // reused, so discard it without disrupting unrelated operations.
            if reply.request <= *self.counter
                && matches!(reply.message, SidecarMessage::FetchResult { .. })
            {
                return Ok(());
            }
            return Err(invalid_reply());
        };
        if !pending.expected.accepts(&reply.message) {
            return Err(invalid_reply());
        }
        if received_at >= pending.deadline {
            if matches!(pending.expected, ExpectedReply::Fetch(..)) {
                // check_deadlines reports a timeout to this caller only.
                return Ok(());
            }
            return Err(operation_timeout());
        }
        let queued = matches!(
            reply.message,
            SidecarMessage::Ack {
                status: AckStatus::Queued
            }
        );
        // Validate the bound before completing the operation.
        if queued
            && pending.intention.as_ref().is_some_and(|intent| {
                intent.join
                    && !desired.contains_key(intent.channel.as_str())
                    && desired.len() >= MAX_CHANNELS
            })
        {
            return Err(invalid_reply());
        }
        let pending = self
            .pending
            .remove(&reply.request)
            .expect("matched request");
        if matches!(&reply.message, SidecarMessage::FetchResult { data, .. } if data.content.is_none())
            && let Some(retry) = pending.retry
        {
            self.retries.push_back(RestartFetch {
                message: retry,
                target: pending.target,
                work: pending.work,
                deadline: received_at + PART_TIMEOUT,
                credit: pending.credit,
            });
            return Ok(());
        }
        if queued && let Some(key) = pending.peer_intention {
            let mut peers = shared
                .manual_peers
                .lock()
                .expect("manual peers lock poisoned");
            if peers.len() < 64 {
                peers.insert(key);
            }
        }
        if queued && let Some(intent) = pending.intention {
            // A later successful intent takes precedence if acknowledgments
            // arrive out of order. Older requests still receive their reply.
            for (_, earlier) in self.pending.range_mut(..reply.request) {
                if earlier
                    .intention
                    .as_ref()
                    .is_some_and(|previous| previous.channel == intent.channel)
                {
                    earlier.intention = None;
                }
            }
            if intent.join {
                desired.insert(intent.channel.as_str().into(), intent.channel);
            } else {
                desired.remove(intent.channel.as_str());
            }
        }
        if pending.shutdown {
            if queued {
                shared.stop.store(true, Ordering::Release);
            } else {
                self.shutdown_sent = false;
            }
        }
        if let Some(reservation) = pending.reservation
            && let SidecarMessage::FetchResult { data, .. } = &mut reply.message
            && let Some(part) = &mut data.content
        {
            part.reserve(reservation);
        }
        match pending.target {
            Target::Caller(sender) => {
                let _ = sender.try_send(Ok(reply));
            }
            Target::Rejoin if !queued => log(events, "Sidecar rejoin refused", shared),
            _ => {}
        }
        Ok(())
    }

    fn health_pending(&self) -> bool {
        self.pending
            .values()
            .any(|entry| matches!(entry.target, Target::Health))
    }

    fn check_deadlines(&mut self, now: Instant) -> io::Result<()> {
        // An unavailable remote part does not imply a failed local child.
        self.fail_fetches(
            |entry| now >= entry.deadline && matches!(entry.expected, ExpectedReply::Fetch(..)),
            operation_timeout,
        );
        if self.pending.values().any(|entry| now >= entry.deadline) {
            return Err(operation_timeout());
        }
        Ok(())
    }

    fn fail_fetches(
        &mut self,
        affected: impl Fn(&Outstanding) -> bool,
        reason: impl Fn() -> io::Error,
    ) {
        self.pending.retain(|_, entry| {
            if !affected(entry) {
                return true;
            }
            if let Target::Caller(sender) = &entry.target {
                if let Some(retry) = entry.retry.take() {
                    self.retries.push_back(RestartFetch {
                        message: retry,
                        target: Target::Caller(sender.clone()),
                        work: entry.work,
                        deadline: Instant::now() + PART_TIMEOUT,
                        credit: entry.credit.take(),
                    });
                } else {
                    let _ = sender.try_send(Err(reason()));
                }
            }
            false
        });
    }

    fn suspend_fetches(&mut self, restart: &mut VecDeque<RestartFetch>) {
        for (_, pending) in self.pending.extract_if(.., |_, entry| {
            matches!(entry.expected, ExpectedReply::Fetch(..))
        }) {
            let ExpectedReply::Fetch(route, get, hints) = pending.expected else {
                unreachable!("only fetches extracted");
            };
            let mut candidates = hints.into_inner();
            if let Some(CoreMessage::Fetch { peers_hint, .. }) = pending.retry {
                candidates.extend_from_slice(peers_hint.as_slice());
            }
            restart.push_back(RestartFetch {
                message: CoreMessage::Fetch {
                    route,
                    get,
                    peers_hint: PeerHints::new(candidates).expect("bounded retry peers"),
                },
                target: pending.target,
                deadline: Instant::now() + PART_TIMEOUT,
                work: pending.work,
                credit: pending.credit,
            });
        }
        restart.append(&mut self.retries);
    }

    fn cancel(&mut self, reason: io::ErrorKind) {
        for RestartFetch { target, .. } in self.retries.drain(..) {
            if let Target::Caller(sender) = target {
                let _ = sender.try_send(Err(io::Error::new(reason, "sidecar operation cancelled")));
            }
        }
        for (_, pending) in std::mem::take(&mut self.pending) {
            if let Target::Caller(sender) = pending.target {
                let _ = sender.try_send(Err(io::Error::new(reason, "sidecar operation cancelled")));
            }
        }
    }
}

fn wire_failure(error: io::Error) -> io::Error {
    if error.kind() == io::ErrorKind::WouldBlock {
        operation_timeout()
    } else {
        error
    }
}

fn refuse_before_send(target: Target, error: io::Error) {
    if let Target::Caller(sender) = target {
        let _ = sender.try_send(Err(error));
    }
}

fn deadline_remaining(now: Instant, deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(now)
        .filter(|remaining| !remaining.is_zero())
        .ok_or_else(operation_timeout)
}

fn operation_timeout() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "sidecar operation timed out")
}

fn run_session(
    session: &Session,
    events: &dyn EventSink,
    shared: &Shared,
    desired: &mut BTreeMap<String, Channel>,
    counter: &mut u64,
    restart: &mut VecDeque<RestartFetch>,
    mut reader_credit: QueueCredit,
) -> io::Result<()> {
    let depths = shared
        .admission
        .lock()
        .expect("sidecar admission lock")
        .depths;
    let reader_state = ReaderState::new(
        depths.replies,
        Some(reader_credit.split_off(MODE_SLOT_BYTES)),
    );
    let reader = session.reader();
    let mut requests = Requests::new(counter, &shared.part_budget);
    thread::scope(|scope| {
        let _cancel_reader = CancelReader {
            session,
            reader: &reader_state,
        };
        thread::Builder::new()
            .name("nacre-sidecar-reader".into())
            .spawn_scoped(scope, || run_reader(reader, &reader_state, shared))?;
        let result = session_loop(
            session,
            events,
            shared,
            (desired, restart),
            &mut requests,
            &reader_state,
        );
        shared.close_admission();
        let reason = result
            .as_ref()
            .err()
            .map_or(io::ErrorKind::NotConnected, io::Error::kind);
        if !shared.stop.load(Ordering::Acquire) {
            requests.suspend_fetches(restart);
        }
        requests.cancel(reason);
        if shared.stop.load(Ordering::Acquire) {
            if !requests.shutdown_sent
                && let Ok(handle) = next_handle(requests.counter)
            {
                let _ = session.send(handle, &CoreMessage::Shutdown);
            }
            let _ = session.wait_for_exit(Instant::now() + SHUTDOWN_TIMEOUT);
        }
        result
    })
}

struct CancelReader<'a> {
    session: &'a Session,
    reader: &'a ReaderState,
}

impl Drop for CancelReader<'_> {
    fn drop(&mut self) {
        self.reader.cancel();
        self.session.cancel_reader();
    }
}

#[derive(Default)]
struct ReplyBacklog {
    replies: VecDeque<ReceivedReply>,
    mode: Option<ReceivedReply>,
    mode_after: usize,
    mode_seen: bool,
    duplicate_mode: bool,
    mode_credit: Option<QueueCredit>,
    closed: bool,
}

struct ReaderState {
    depth: usize,
    running: AtomicBool,
    backlog: Mutex<ReplyBacklog>,
    drained: Condvar,
}

impl ReaderState {
    fn new(depth: usize, mode_credit: Option<QueueCredit>) -> Self {
        Self {
            depth,
            running: AtomicBool::new(true),
            backlog: Mutex::new(ReplyBacklog {
                mode_credit,
                ..ReplyBacklog::default()
            }),
            drained: Condvar::new(),
        }
    }

    fn publish(
        &self,
        frame: Message<SidecarMessage>,
        shared: &Shared,
        clock: impl FnOnce() -> Instant,
    ) -> bool {
        let mut backlog = self.backlog.lock().expect("sidecar reply lock");
        if !self.running.load(Ordering::Acquire) {
            return false;
        }
        if is_mode_announcement(&frame) {
            if backlog.mode_seen {
                backlog.duplicate_mode = true;
                return false;
            }
            backlog.mode_seen = true;
            backlog.mode_after = backlog.replies.len();
            backlog.mode = Some(ReceivedReply {
                frame,
                received_at: clock(),
            });
            return true;
        }
        if backlog.replies.len() == self.depth && ephemeral_reply(&frame.message) {
            shared.dropped_events.fetch_add(1, Ordering::Relaxed);
            return true;
        }
        // The extra position is the reader's held reply. Publish it under
        // the same lock as the deadline snapshot before waiting for space.
        backlog.replies.push_back(ReceivedReply {
            frame,
            received_at: clock(),
        });
        let _backlog = self
            .drained
            .wait_while(backlog, |backlog| {
                backlog.replies.len() > self.depth && self.running.load(Ordering::Acquire)
            })
            .expect("sidecar reply lock");
        self.running.load(Ordering::Acquire)
    }

    fn pop(&self) -> (ReceivedReply, Option<QueueCredit>) {
        let mut backlog = self.backlog.lock().expect("sidecar reply lock");
        if backlog.mode_after == 0
            && let Some(mode) = backlog.mode.take()
        {
            return (
                mode,
                Some(backlog.mode_credit.take().expect("reserved mode slot")),
            );
        }
        backlog.mode_after = backlog.mode_after.saturating_sub(1);
        let reply = backlog.replies.pop_front().expect("reply in snapshot");
        self.drained.notify_one();
        (reply, None)
    }

    fn cancel(&self) {
        let _backlog = self.backlog.lock().expect("sidecar reply lock");
        self.running.store(false, Ordering::Release);
        self.drained.notify_one();
    }
}

fn receive_ready_replies(
    reader: &ReaderState,
    desired: &mut BTreeMap<String, Channel>,
    events: &dyn EventSink,
    shared: &Shared,
    requests: &mut Requests<'_>,
    peers: &mut PeerDomains,
    clock: impl FnOnce() -> Instant,
) -> io::Result<Instant> {
    let (now, count, closed, duplicate_mode) = {
        let backlog = reader.backlog.lock().expect("sidecar reply lock");
        (
            clock(),
            backlog.replies.len() + usize::from(backlog.mode.is_some()),
            backlog.closed,
            backlog.duplicate_mode,
        )
    };
    for _ in 0..count {
        let (reply, mode_credit) = reader.pop();
        if let Some(credit) = mode_credit {
            if !closed {
                shared
                    .admission
                    .lock()
                    .expect("sidecar admission lock")
                    .transport_ready = true;
            }
            events.push_mode(reply.frame.message, credit);
        } else {
            dispatch_reply(reply, desired, events, shared, requests, peers)?;
        }
    }
    if !shared.stop.load(Ordering::Acquire) {
        if duplicate_mode {
            return Err(invalid_reply());
        }
        requests.check_deadlines(now)?;
        if closed {
            return Err(disconnected());
        }
    }
    Ok(now)
}

fn session_loop(
    session: &Session,
    events: &dyn EventSink,
    shared: &Shared,
    (desired, restart): (&mut BTreeMap<String, Channel>, &mut VecDeque<RestartFetch>),
    requests: &mut Requests<'_>,
    reader: &ReaderState,
) -> io::Result<()> {
    let depths = shared
        .admission
        .lock()
        .expect("sidecar admission lock")
        .depths;
    let capacity = DispatchCapacity {
        memory: &shared.memory,
        depths,
    };
    let admission = |credit| (capacity, Instant::now(), credit);
    let send = |handle, message: &CoreMessage| session.send(handle, message);
    let mut rejoins = desired.values().cloned().collect::<Vec<_>>().into_iter();
    let mut redials = shared
        .manual_peers
        .lock()
        .expect("manual peers lock poisoned")
        .iter()
        .copied()
        .collect::<Vec<_>>()
        .into_iter();
    let mut next_health = Instant::now();
    let mut peers = PeerDomains {
        invalid_peers: Arc::clone(&shared.invalid_peers),
        ..PeerDomains::default()
    };
    while !shared.stop.load(Ordering::Acquire) {
        let now = receive_ready_replies(
            reader,
            desired,
            events,
            shared,
            requests,
            &mut peers,
            Instant::now,
        )?;
        if shared.stop.load(Ordering::Acquire) {
            break;
        }
        let _ = refresh_queue_supply(false);
        peers.expire_serves(now);
        if requests.rotation_pending()? {
            thread::sleep(POLL);
            continue;
        }
        if requests.shutdown_sent {
            thread::sleep(POLL);
            continue;
        }
        // Health has a separate slot even when all dispatch lanes are full.
        requests.schedule_health(&mut next_health, now, &mut peers, capacity, send)?;
        if *requests.counter == u64::MAX {
            continue;
        }
        restart.retain(|fetch| fetch.live_at(now));
        requests.retries.retain(|fetch| fetch.live_at(now));
        let can_dispatch = |requests: &Requests<'_>, work| requests.can_dispatch(depths, work, 0);
        let ready = restart.iter().position(|fetch| {
            can_dispatch(requests, fetch.work)
                && matches!(&fetch.message, CoreMessage::Fetch { route, get, peers_hint }
                    if peers.has_fetch_peer(*route, *get, peers_hint))
        });
        if let Some(index) = ready {
            let fetch = restart.remove(index).expect("ready to resume");
            requests.send(
                send,
                fetch.message,
                fetch.target,
                &mut peers,
                fetch.work,
                admission(DispatchCredit::Retained(fetch.credit)),
            )?;
            continue;
        }
        if let Some(index) = requests
            .retries
            .iter()
            .position(|fetch| can_dispatch(requests, fetch.work))
        {
            let fetch = requests.retries.remove(index).expect("ready to retry");
            requests.send(
                send,
                fetch.message,
                fetch.target,
                &mut peers,
                fetch.work,
                admission(DispatchCredit::Retained(fetch.credit)),
            )?;
            continue;
        }
        if can_dispatch(requests, Work::Speculative) {
            if let Some(key) = redials.next() {
                requests.send(
                    send,
                    CoreMessage::AddPeer { key },
                    Target::Rejoin,
                    &mut peers,
                    Work::Speculative,
                    admission(DispatchCredit::Fresh),
                )?;
                continue;
            }
            if let Some(channel) = rejoins.next() {
                requests.send(
                    send,
                    CoreMessage::Join { channel },
                    Target::Rejoin,
                    &mut peers,
                    Work::Speculative,
                    admission(DispatchCredit::Fresh),
                )?;
                continue;
            }
        }
        if let Some(next) = peers.next_find(now, |work| can_dispatch(requests, work)) {
            match next {
                FindNext::Retry(peer, flight, work) => {
                    requests.send(
                        send,
                        flight.message(peer),
                        Target::RetryFind(flight),
                        &mut peers,
                        work,
                        admission(DispatchCredit::Fresh),
                    )?;
                }
                FindNext::Absent(absent) => {
                    event(events, absent, shared);
                }
            }
        }
        let mut dispatched = false;
        for work in Work::ORDER {
            if *requests.counter == u64::MAX {
                break;
            }
            let serve = shared
                .admission
                .lock()
                .expect("sidecar admission lock")
                .serves
                .pop_entry(work);
            if let Some(Queued {
                item: command,
                credit: _credit,
            }) = serve
            {
                dispatched = true;
                if let Dispatch::Serve(handle) = command.dispatch
                    && peers.serve(handle, &command.message, Instant::now())
                {
                    session
                        .send(handle, &command.message)
                        .map_err(wire_failure)?;
                }
            }
            let parked = restart
                .iter()
                .filter(|fetch| same_dispatch_budget(work, fetch.work))
                .count();
            dispatched |=
                requests.dispatch_call(shared, parked, work, &mut peers, Instant::now(), send)?;
        }
        if !dispatched {
            thread::sleep(POLL);
        }
    }
    Ok(())
}

fn dispatch_reply(
    reply: ReceivedReply,
    desired: &mut BTreeMap<String, Channel>,
    events: &dyn EventSink,
    shared: &Shared,
    requests: &mut Requests<'_>,
    peers: &mut PeerDomains,
) -> io::Result<()> {
    let Message { request, message } = &reply.frame;
    if !peers.accept(shared, message, reply.received_at) {
        return Ok(());
    }
    if let SidecarMessage::Ack { status } = message {
        peers.ack(*request, *status);
    }
    if matches!(message, SidecarMessage::PeerEvent { up: false, .. }) {
        requests.complete(
            ReceivedReply {
                frame: reply.frame.clone(),
                received_at: reply.received_at,
            },
            desired,
            events,
            shared,
        )?;
    }
    if let SidecarMessage::ServeRequest {
        handle,
        peer,
        route,
        ..
    } = message
    {
        let handle = *handle;
        let key = peer_domain(*peer, *route);
        if !event(events, reply.frame.message, shared)
            && let Some(context) = peers.contexts.get_mut(&key)
        {
            context.serves.remove(&handle);
        }
        Ok(())
    } else if *request == 0 {
        event(events, reply.frame.message, shared);
        Ok(())
    } else {
        requests.complete(reply, desired, events, shared)
    }
}

fn wait_backoff(duration: Duration, stop: &AtomicBool, restart: &mut VecDeque<RestartFetch>) {
    let deadline = Instant::now() + duration;
    wait_until(deadline, stop, Instant::now, |delay| {
        let now = Instant::now();
        restart.retain(|fetch| fetch.live_at(now));
        thread::sleep(delay);
    });
}

fn wait_until(
    deadline: Instant,
    stop: &AtomicBool,
    clock: impl Fn() -> Instant,
    mut sleep: impl FnMut(Duration),
) {
    while !stop.load(Ordering::Acquire)
        && let Ok(remaining) = deadline_remaining(clock(), deadline)
    {
        sleep(POLL.min(remaining));
    }
}

fn disconnect_backoff(delay: Duration, uptime: Duration) -> Duration {
    if uptime >= MAX_BACKOFF {
        INITIAL_BACKOFF
    } else {
        delay
    }
}

fn next_backoff(delay: Duration) -> Duration {
    delay.saturating_mul(2).min(MAX_BACKOFF)
}

fn supervise(
    mut config: SidecarConfig,
    launch: Arc<LaunchState>,
    (mut session, mut reader_credit): (Session, QueueCredit),
    mut counter: u64,
    events: &dyn EventSink,
    shared: &Shared,
) -> io::Result<()> {
    let mut desired = BTreeMap::new();
    let mut backoff = INITIAL_BACKOFF;
    let mut restart = VecDeque::new();
    loop {
        let started = Instant::now();
        let _ = run_session(
            &session,
            events,
            shared,
            &mut desired,
            &mut counter,
            &mut restart,
            reader_credit,
        );
        shared.close_admission();
        let stopping = shared.stop.load(Ordering::Acquire);
        let reaped = session.finish();
        drop(session);
        let exit = match reaped {
            Ok(exit) => exit,
            Err(error) => {
                log(events, "Sidecar cleanup failed.", shared);
                shared.stop.store(true, Ordering::Release);
                return Err(error);
            }
        };
        if stopping {
            return Ok(());
        }
        // A healthy minute resets the delay. Rapid failures double it up to 60s.
        backoff = disconnect_backoff(backoff, started.elapsed());
        if let Some(code) = exit {
            log(
                events,
                &format!("Sidecar disconnected with exit code {code}. Restarting."),
                shared,
            );
        } else {
            log(events, "Sidecar disconnected. Restarting.", shared);
        }
        loop {
            wait_backoff(backoff, &shared.stop, &mut restart);
            if shared.stop.load(Ordering::Acquire) {
                return Ok(());
            }
            backoff = next_backoff(backoff);
            restart.retain(|fetch| fetch.live_at(Instant::now()));
            match start_replacement(shared, || {
                refresh_queue_supply(true)?;
                let (depths, credit) = shared.memory.generation(
                    shared
                        .priority
                        .as_ref()
                        .map_or(0, |lanes| lanes.iter().map(|lane| lane.backing.bytes).sum()),
                )?;
                shared
                    .events
                    .lock()
                    .expect("sidecar event lock")
                    .reserve_mode_slot()?;
                shared.relaunch(&mut config);
                let session = Session::start(&config, &launch, &shared.stop)
                    .map_err(SidecarStartError::into_io_error)?;
                Ok((session, depths, credit))
            })? {
                Ok((next, credit)) => {
                    session = next;
                    reader_credit = credit;
                    if counter == u64::MAX {
                        counter = 0;
                    }
                    break;
                }
                Err(_) => log(events, "Sidecar restart failed. Retrying.", shared),
            }
        }
    }
}

fn start_replacement<T>(
    shared: &Shared,
    launch: impl FnOnce() -> io::Result<(T, QueueDepths, QueueCredit)>,
) -> io::Result<io::Result<(T, QueueCredit)>> {
    let Some(generation) = shared.generation.load(Ordering::Acquire).checked_add(1) else {
        shared.stop.store(true, Ordering::Release);
        return Err(io::Error::other("sidecar generations exhausted"));
    };
    Ok(launch().map(|(session, depths, credit)| {
        shared.open_admission(generation, depths);
        (session, credit)
    }))
}

#[cfg(test)]
mod tests {
    mod capacity;

    use super::*;

    #[test]
    fn swarm_key_is_the_ed25519_public_key_of_the_seed() {
        // RFC 8032 section 7.1, test 1: HyperDHT derives its key pair from
        // the seed with the same Ed25519 construction.
        let seed: [u8; 32] =
            hex::decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
                .unwrap()
                .try_into()
                .unwrap();
        assert_eq!(
            hex::encode(swarm_public_key(&seed).unwrap()),
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        );
    }

    #[cfg(unix)]
    #[test]
    fn swarm_seed_reads_only_a_private_regular_file() {
        let root = std::env::temp_dir().join(format!(
            "nacre-swarm-seed-{:016x}",
            getrandom::u64().unwrap()
        ));
        DirBuilder::new().mode(0o700).create(&root).unwrap();
        let path = root.join(SWARM_SEED);
        let write = |bytes: &[u8], mode: u32| {
            let _ = fs::remove_file(&path);
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(mode)
                .open(&path)
                .unwrap();
            file.write_all(bytes).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        };
        assert_eq!(
            read_seed(&path).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        write(&[7; 32], 0o600);
        assert_eq!(*read_seed(&path).unwrap(), [7; 32]);
        let invalid = |path: &Path| read_seed(path).unwrap_err().kind();
        write(&[7; 32], 0o644);
        assert_eq!(invalid(&path), io::ErrorKind::InvalidData);
        write(&[7; 31], 0o600);
        assert_eq!(invalid(&path), io::ErrorKind::InvalidData);
        write(&[7; 33], 0o600);
        assert_eq!(invalid(&path), io::ErrorKind::InvalidData);
        write(&[7; 32], 0o600);
        let link = root.join("link.key");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert_eq!(invalid(&link), io::ErrorKind::InvalidData);
        fs::remove_dir_all(&root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn directory_lock_preserves_non_contention_error() {
        let error = directory_lock_error(TryLockError::Error(io::Error::from_raw_os_error(5)));
        assert_eq!(error.raw_os_error(), Some(5)); // EIO
        let contention = directory_lock_error(TryLockError::WouldBlock);
        assert_eq!(contention.kind(), io::ErrorKind::WouldBlock);
        assert_eq!(contention.to_string(), "sidecar data directory in use");
    }

    #[test]
    fn relaunch_sample_can_finish_before_an_older_refresh() {
        let supply = QueueSupply::new();
        let (entered, wait) = mpsc::channel();
        let (release, resume) = mpsc::channel();
        thread::scope(|scope| {
            let supply = &supply;
            let older = scope.spawn(move || {
                supply.refresh(false, || {
                    entered.send(()).unwrap();
                    resume.recv().unwrap();
                    Err(io::Error::other("old refresh failed"))
                })
            });
            wait.recv().unwrap();
            supply
                .refresh(false, || panic!("periodic refresh already running"))
                .unwrap();
            supply.refresh(true, || Ok(42)).unwrap();
            release.send(()).unwrap();
            assert!(older.join().unwrap().is_err());
            assert_eq!(supply.bytes.load(Ordering::Acquire), 42);
            supply.refresh(false, || panic!("sample is fresh")).unwrap();
        });
        assert!(
            supply
                .refresh(true, || Err(io::Error::other("query failed")))
                .is_err()
        );
        assert_eq!(supply.bytes.load(Ordering::Acquire), 0);
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn first_reader_preserves_descriptor_pressure_and_recovers() {
        const CHILD: &str = "NACRE_TEST_FIRST_READER_PRESSURE";
        const TEST: &str =
            "supervisor::tests::first_reader_preserves_descriptor_pressure_and_recovers";
        if std::env::var_os(CHILD).is_none() {
            let output = Command::new("/bin/sh")
                .args(["-c", r#"ulimit -n 64 && exec "$@""#, "reader pressure"])
                .arg(std::env::current_exe().unwrap())
                .args([TEST, "--exact", "--nocapture"])
                .env(CHILD, "1")
                .output()
                .unwrap();
            print!("{}", String::from_utf8_lossy(&output.stdout));
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(String::from_utf8_lossy(&output.stdout).contains("free=2 reader acquired"));
            return;
        }

        let (stream, _peer) = UnixStream::pair().unwrap();
        let mut held = Vec::new();
        loop {
            match File::open("/dev/null") {
                Ok(file) => held.push(file),
                Err(error) => {
                    assert_eq!(error.raw_os_error(), Some(24));
                    break;
                }
            }
        }
        let start = acquire_reader(&stream).unwrap_err();
        assert!(start.is_first_reader());
        let error = start.into_io_error();
        assert_eq!(error.raw_os_error(), Some(24));
        println!(
            "free=0 first-reader errno={}",
            error.raw_os_error().unwrap()
        );
        for free in [1, 2] {
            drop(held.pop().unwrap());
            drop(acquire_reader(&stream).unwrap());
            println!("free={free} reader acquired");
        }
    }

    pub(super) fn check_router_mode_across_generations(mut config: SidecarConfig) {
        config.home_router = true;
        config.local_only = true;
        // Let health requests consume the remaining handles. The first
        // generation has time to finish bootstrapping before rotation.
        let sidecar = Sidecar::spawn_with_counter(config, u64::MAX - 8).unwrap();
        for generation in 1..=2 {
            let deadline = Instant::now() + Duration::from_secs(60);
            while sidecar.generation() < generation {
                assert!(
                    Instant::now() < deadline,
                    "generation {generation} did not start"
                );
                thread::sleep(POLL);
            }
            loop {
                let remaining = deadline_remaining(Instant::now(), deadline).unwrap();
                match sidecar.receive_timeout(remaining).unwrap() {
                    SidecarMessage::Log {
                        level: LogLevel::Info,
                        text,
                    } => {
                        assert_eq!(text.as_str(), "Home router mode: on");
                        println!("generation {generation}: {}", text.as_str());
                        break;
                    }
                    SidecarMessage::Log {
                        level: LogLevel::Error,
                        text,
                    } => {
                        panic!("generation {generation}: {}", text.as_str());
                    }
                    _ => {}
                }
            }
        }
        assert_eq!(sidecar.generation(), 2);
        let reply = sidecar
            .send(CoreMessage::Stats)
            .unwrap()
            .receive_timeout(AUTH_TIMEOUT)
            .unwrap()
            .unwrap();
        assert!(matches!(reply.message, SidecarMessage::StatsReply(_)));
        assert!((1..u64::MAX - 1).contains(&reply.request));
        sidecar.shutdown().unwrap();
    }

    pub(super) struct RouterModeTestnet(std::process::Child);

    impl Drop for RouterModeTestnet {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    pub(super) fn router_mode_testnet(bare: &std::path::Path) -> (RouterModeTestnet, Vec<String>) {
        use std::io::{BufRead, BufReader};
        use std::process::{Command, Stdio};

        let script =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../sidecar/test/testnet.js");
        let mut command = Command::new(bare);
        command
            .arg(script)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped());
        #[cfg(windows)]
        if let Some(root) = std::env::var_os("SystemRoot") {
            command.env("SystemRoot", root);
        }
        let mut child = RouterModeTestnet(command.spawn().unwrap());
        let output = child.0.stdout.take().unwrap();
        let (ready, address) = mpsc::channel();
        let reader = thread::spawn(move || {
            let mut line = String::new();
            let result = BufReader::new(output).read_line(&mut line).map(|_| line);
            let _ = ready.send(result);
        });
        let line = match address.recv_timeout(AUTH_TIMEOUT) {
            Ok(Ok(line)) if !line.trim().is_empty() => line,
            result => {
                drop(child);
                reader.join().unwrap();
                panic!("local bootstrap fixture did not start: {result:?}");
            }
        };
        reader.join().unwrap();
        (child, line.trim().split(',').map(str::to_owned).collect())
    }

    fn private_domain() -> Hello {
        let mut hello = domain();
        let mut split = [5; 32];
        split[..4].copy_from_slice(&1u32.to_le_bytes());
        hello.route.net.fork = 1;
        hello.split = Some(split);
        hello
    }

    fn private_config(bootstrap: Vec<String>) -> io::Result<SidecarConfig> {
        SidecarConfig::new_private(
            "bare".into(),
            "main.js".into(),
            "data".into(),
            bootstrap,
            PEER,
            private_domain(),
        )
    }

    #[test]
    fn pilot_private_config_requires_a_private_network() {
        let bootstrap = vec!["127.0.0.1:49737".into()];
        for network in 1..=4 {
            let mut hello = private_domain();
            hello.route.net.network = network;
            let config = SidecarConfig::new_private(
                "bare".into(),
                "main.js".into(),
                "data".into(),
                bootstrap.clone(),
                PEER,
                hello.clone(),
            );
            assert_eq!(config.is_ok(), network == 4, "network {network}");

            let mut config = private_config(bootstrap.clone()).unwrap();
            config.domains = vec![hello];
            assert_eq!(
                config.launch_environment().is_ok(),
                network == 4,
                "network {network}"
            );
            config.private_peer = None;
            assert!(config.launch_environment().is_ok());
        }
    }

    #[test]
    fn pilot_private_config_requires_explicit_loopback_seeds() {
        for invalid in [vec![], vec!["192.0.2.1:49737".into()]] {
            assert_eq!(
                private_config(invalid).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
        }
        let mut config = private_config(vec!["127.0.0.1:49737".into()]).unwrap();
        config.local_only = false;
        assert!(config.launch_environment().is_err());
        config.local_only = true;
        // A private pair never relays.
        for (mode, relays) in [
            (RelayMode::Serve, vec![]),
            (RelayMode::Client, vec![]),
            (RelayMode::Direct, vec![[7; 32]]),
        ] {
            config.relay_mode = mode;
            config.relays = relays;
            assert_eq!(
                config.launch_environment().unwrap_err().kind(),
                io::ErrorKind::Unsupported
            );
        }
        config.relay_mode = RelayMode::Direct;
        config.relays.clear();
        config.bootstrap = None;
        assert_eq!(
            config.launch_environment().unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn pilot_private_config_preserves_launch_options_on_retry() {
        let bootstrap = vec!["127.0.0.1:49737".into(), "127.0.0.1:49738".into()];
        let config = private_config(bootstrap.clone()).unwrap();
        // Session::start uses the same builder for the first child and retries.
        // The seeds are just addresses here. Building a command does no I/O.
        for _ in 0..2 {
            let environment = config.launch_environment().unwrap();
            let env: BTreeMap<_, _> = environment
                .iter()
                .map(|(key, value)| (key.to_str().unwrap(), value.to_str().unwrap()))
                .collect();
            assert_eq!(env["NACRE_SIDECAR_BOOTSTRAP"], bootstrap.join(","));
            assert_eq!(env["NACRE_SIDECAR_HOME_ROUTER"], "0");
            assert_eq!(env["NACRE_SIDECAR_LOCAL_ONLY"], "1");
            assert_eq!(env["NACRE_SIDECAR_PRIVATE_PEER"], hex::encode(PEER));
            let hello = private_domain();
            let bytes = hex::decode(env["NACRE_SIDECAR_DOMAINS_0"]).unwrap();
            assert_eq!(
                Control::decode_packet(hello.route, &bytes[4..]).unwrap(),
                Control::Hello(hello)
            );
        }
        let public = SidecarConfig::new("bare".into(), "main.js".into(), "data".into())
            .launch_environment()
            .unwrap();
        assert!(!public.into_iter().any(|(key, _)| {
            key == "NACRE_SIDECAR_BOOTSTRAP" || key == "NACRE_SIDECAR_PRIVATE_PEER"
        }));
    }

    #[test]
    fn pilot_private_config_checks_identity_and_hello() {
        let hello = private_domain();
        let sidecar = Sidecar {
            event_wake: mpsc::sync_channel(1).1,
            shared: Arc::new(Shared {
                domains: vec![hello.clone()],
                private_peer: Some(PEER),
                ..test_shared()
            }),
            worker: None,
            identity: Identity::test(),
        };
        let check = |peer, remote: Hello| {
            sidecar.shared.accepts(&SidecarMessage::ReceiveControl {
                route: remote.route,
                peer,
                packet: Control::Hello(remote),
            })
        };
        let mut wrong_genesis = hello.clone();
        wrong_genesis.route.genesis[0] ^= 1;
        let mut wrong_split = hello.clone();
        wrong_split.split.as_mut().unwrap()[31] ^= 1;
        assert!(check(PEER, hello.clone()));
        assert!(!check([8; 32], hello));
        assert!(!check(PEER, wrong_genesis));
        assert!(!check(PEER, wrong_split));
        assert!(!sidecar.shared.accepts(&SidecarMessage::PeerEvent {
            peer: PEER,
            up: true,
            via_relay: true,
        }));
        assert!(matches!(
            sidecar.send(CoreMessage::AddPeer { key: [8; 32] }),
            Err(error) if error.kind() == io::ErrorKind::InvalidInput
        ));
        assert!(sidecar.send(CoreMessage::AddPeer { key: PEER }).is_ok());
    }

    #[test]
    fn bootstrap_configuration_is_validated_before_launch() {
        let mut config = SidecarConfig::new("bare".into(), "main.js".into(), "data".into());
        assert!(config.validate().is_ok());
        config.local_only = true;
        assert!(config.validate().is_err());
        for invalid in [
            "127.0.0.1:0",
            "example.com:123",
            "127.0.0.1:65536",
            "127.0.0.1:1,foo:2",
            "127.0.0.1:+1",
        ] {
            config.bootstrap = Some(vec![invalid.into()]);
            assert!(config.validate().is_err());
        }
        config.bootstrap = Some(vec!["127.0.0.1:49737".into()]);
        assert!(config.validate().is_ok());
        config.relays = vec![[0; 32]];
        assert_eq!(
            config.validate().unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        config.relays = vec![[7; 32]; MAX_RELAYS + 1];
        assert_eq!(
            config.validate().unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        config.relays.clear();
        config.relay_limits.max_sessions = 0;
        assert_eq!(
            config.validate().unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        config.relay_limits = RelayLimits::default();
        for mode in [RelayMode::Direct, RelayMode::Client, RelayMode::Serve] {
            config.relay_mode = mode;
            config.relays = vec![[7; 32]; MAX_RELAYS];
            assert!(config.validate().is_ok(), "{mode:?}");
        }
    }

    #[test]
    fn relay_settings_reach_the_launch_environment() {
        let mut config = SidecarConfig::new("bare".into(), "main.js".into(), "data".into());
        let read = |config: &SidecarConfig| -> BTreeMap<String, String> {
            config
                .launch_environment()
                .unwrap()
                .into_iter()
                .map(|(key, value)| (key.into_string().unwrap(), value.into_string().unwrap()))
                .collect()
        };
        let direct = read(&config);
        assert_eq!(direct["NACRE_SIDECAR_RELAY_MODE"], "0");
        assert!(!direct.contains_key("NACRE_SIDECAR_RELAYS"));
        assert_eq!(
            direct["NACRE_SIDECAR_RELAY_LIMITS"],
            RelayLimits::default().environment()
        );
        config.relays = vec![[7; 32], [8; 32]];
        assert!(!read(&config).contains_key("NACRE_SIDECAR_RELAYS"));
        for (mode, value) in [(RelayMode::Client, "1"), (RelayMode::Serve, "2")] {
            config.relay_mode = mode;
            config.relay_limits.idle_timeout_ms = 30_000;
            let environment = read(&config);
            assert_eq!(environment["NACRE_SIDECAR_RELAY_MODE"], value);
            assert_eq!(
                environment["NACRE_SIDECAR_RELAYS"],
                format!("{},{}", hex::encode([7; 32]), hex::encode([8; 32]))
            );
            assert!(environment["NACRE_SIDECAR_RELAY_LIMITS"].ends_with(",30000"));
        }
    }

    #[test]
    fn supervisor_config_boundaries() {
        let verify = |config: &SidecarConfig, value, unit, expected| {
            let observed = config.validate().is_ok();
            println!("{value} {unit}: expected valid={expected}, observed valid={observed}");
            assert_eq!(observed, expected, "{value} {unit}");
        };
        let mut config = SidecarConfig::new("bare".into(), "main.js".into(), "data".into());
        for count in [255, 256, 257] {
            config.domains = (1..=count)
                .map(|network| {
                    let mut hello = domain();
                    hello.route.net.network = network;
                    hello
                })
                .collect();
            verify(&config, count as usize, "domains", count <= 256);
        }
        config.domains.clear();
        for count in [63, 64, 65] {
            config.bootstrap = Some(vec!["127.0.0.1:1".into(); count]);
            verify(&config, count, "bootstrap entries", count <= 64);
        }
        for length in [0, 1, 2, 252, 253, 254] {
            config.bootstrap = Some(vec![format!("{}:1", "a".repeat(length))]);
            verify(&config, length, "host bytes", (1..=253).contains(&length));
        }
        for length in [0, 1, 2, 4, 5, 6] {
            config.bootstrap = Some(vec![format!("localhost:{}", "1".repeat(length))]);
            verify(&config, length, "port digits", (1..=5).contains(&length));
        }
        for port in [0, 1, 2, 65_534, 65_535, 65_536] {
            config.bootstrap = Some(vec![format!("localhost:{port}")]);
            verify(&config, port, "port number", (1..=65_535).contains(&port));
        }
        config.bootstrap = None;
        for value in [0, 1, 2] {
            config.throughput = value as u32;
            verify(&config, value, "bytes per second", value >= 1);
        }
        config.throughput = 1;
        for value in [0, 1, 2] {
            config.pending_bytes = value as u64;
            verify(&config, value, "pending bytes", value >= 1);
        }
        let mut private = private_config(vec!["127.0.0.1:1".into()]).unwrap();
        for count in [0, 1, 2] {
            private.domains = (0..count)
                .map(|offset| {
                    let mut hello = private_domain();
                    hello.route.net.network += offset as u32;
                    hello
                })
                .collect();
            verify(&private, count, "private domains", count == 1);
        }
    }

    #[test]
    fn supervisor_queue_capacity_and_host_supply() {
        let depths = QueueDepths::DEFAULT;
        for (unit, limit) in [
            ("command slots", depths.calls[0]),
            ("event slots", depths.events[0]),
            ("reply slots", depths.replies),
            ("ancestry/proof slots", depths.calls[2]),
            ("part event slots", depths.events[1]),
        ] {
            for count in [limit - 1, limit, limit + 1] {
                let (tx, rx) = mpsc::sync_channel(limit);
                let accepted = (0..count).filter(|_| tx.try_send(()).is_ok()).count();
                println!(
                    "{count} {unit}: expected admitted={}, observed admitted={accepted}",
                    count.min(limit)
                );
                assert_eq!(accepted, count.min(limit));
                assert_eq!(rx.try_iter().count(), accepted);
                assert!(tx.try_send(()).is_ok());
            }
        }
        let total = |depths: QueueDepths| {
            depths.calls.iter().sum::<usize>() * 2
                + depths.events.iter().sum::<usize>()
                + depths.replies
        };
        let minimum = 13 * QueueDepths::BYTES_PER_SLOT;
        for delta in [-1, 0, 1] {
            let bytes = minimum.checked_add_signed(delta).unwrap();
            let observed = QueueDepths::from_bytes(bytes).map(total).ok();
            let expected = (delta >= 0).then_some(13);
            println!("{bytes} queue bytes: expected {expected:?} slots, observed {observed:?}");
            assert_eq!(observed, expected);
        }
        let demand = total(depths) as u64 * QueueDepths::BYTES_PER_SLOT;
        for groups in [1, 2, 3] {
            let measured = demand * groups;
            let observed = total(QueueDepths::from_bytes(measured).unwrap());
            println!(
                "{measured} queue bytes: expected more than {} admitted slots, observed {observed}",
                total(depths) * (groups as usize - 1)
            );
            assert!(observed > total(depths) * (groups as usize - 1));
            assert!(observed as u64 * QueueDepths::BYTES_PER_SLOT <= measured);
        }
        assert_eq!(
            total(QueueDepths::from_bytes(demand).unwrap()),
            total(depths)
        );
    }

    #[test]
    fn supervisor_deadlines_and_retries_use_monotonic_time() {
        let start = Instant::now();
        for (name, limit) in [
            ("authentication", AUTH_TIMEOUT),
            ("poll", POLL),
            ("write", WRITE_TIMEOUT),
            ("shutdown", SHUTDOWN_TIMEOUT),
            ("health interval", HEALTH_INTERVAL),
            ("health expiry", HEALTH_TIMEOUT),
            ("initial retry", INITIAL_BACKOFF),
            ("maximum retry", MAX_BACKOFF),
            ("peer ban", BAN_DURATION),
        ] {
            let deadline = start + limit;
            for now in [
                deadline - Duration::from_nanos(1),
                deadline,
                deadline + Duration::from_nanos(1),
            ] {
                let elapsed = now.duration_since(start);
                let expected = elapsed < limit;
                let observed = deadline_remaining(now, deadline).is_ok();
                println!(
                    "{name} {} ns: expected live={expected}, observed live={observed}",
                    elapsed.as_nanos()
                );
                assert_eq!(observed, expected);
            }
        }
        for seconds in [29, 30, 31] {
            let observed = next_backoff(Duration::from_secs(seconds));
            let expected = [58, 60, 60][seconds as usize - 29];
            println!(
                "{seconds} retry seconds: expected {expected} s, observed {} s",
                observed.as_secs()
            );
            assert_eq!(observed.as_secs(), expected);
        }
        for seconds in [59, 60, 61] {
            let observed = disconnect_backoff(MAX_BACKOFF, Duration::from_secs(seconds));
            let expected = if seconds < 60 {
                MAX_BACKOFF
            } else {
                INITIAL_BACKOFF
            };
            println!(
                "{seconds} seconds uptime: expected retry {expected:?}, observed {observed:?}"
            );
            assert_eq!(observed, expected);
        }
        for offset in [9_999, 10_000, 10_001] {
            let command = CoreMessage::Stats;
            let mut health = outstanding(&command, Target::Health, None);
            health.deadline = start + HEALTH_TIMEOUT;
            let mut counter = 1;
            let mut requests = Requests {
                counter: &mut counter,
                budget: &PendingBudget::new(1),
                pending: BTreeMap::from([(1, health)]),
                shutdown_sent: false,
                retries: VecDeque::new(),
            };
            let observed = requests
                .check_deadlines(start + Duration::from_millis(offset))
                .is_ok();
            println!(
                "{offset} ms health response: expected live={}, observed live={observed}",
                offset < 10_000
            );
            assert_eq!(observed, offset < 10_000);
        }
    }

    #[test]
    fn supervisor_final_request_is_correlated_before_restart() {
        let mut counter = u64::MAX - 2;
        for expected in [
            u128::from(u64::MAX) - 1,
            u128::from(u64::MAX),
            u128::from(u64::MAX) + 1,
        ] {
            let observed = next_handle(&mut counter).ok().map(u128::from);
            println!(
                "request {expected}: expected accepted={}, observed {observed:?}",
                expected <= u128::from(u64::MAX)
            );
            assert_eq!(observed, u64::try_from(expected).ok().map(u128::from));
        }
        let (sender, receiver) = mpsc::sync_channel(1);
        let mut requests = Requests {
            counter: &mut counter,
            budget: &PendingBudget::new(1),
            pending: BTreeMap::from([(
                u64::MAX,
                outstanding(&CoreMessage::Stats, Target::Caller(sender), None),
            )]),
            shutdown_sent: false,
            retries: VecDeque::new(),
        };
        requests
            .complete(
                stats_reply(u64::MAX),
                &mut BTreeMap::new(),
                &mpsc::sync_channel(1).0,
                &test_shared(),
            )
            .unwrap();
        assert!(requests.pending.is_empty());
        assert_eq!(receiver.recv().unwrap().unwrap().request, u64::MAX);
    }

    fn startup_domain_config(count: u32) -> SidecarConfig {
        let mut config = SidecarConfig::new("bare".into(), "main.js".into(), "data".into());
        config.domains = (1..=count)
            .map(|network| {
                let mut hello = private_domain();
                hello.kinds = nacre_codec::List::new(
                    (0..=u8::MAX)
                        .filter(|kind| crate::gossip::enabled(*kind))
                        .collect(),
                )
                .unwrap();
                hello.route.net.network = network;
                hello
            })
            .collect();
        config
    }

    #[test]
    fn supervisor_domain_environment_boundaries() {
        for count in [0, 116, 117, 118, 255, 256, 257] {
            let config = startup_domain_config(count);
            let environment = config.launch_environment();
            if count > MAX_CHANNELS as u32 {
                assert_eq!(environment.unwrap_err().kind(), io::ErrorKind::InvalidInput);
                continue;
            }
            let environment = environment.unwrap();
            let env: BTreeMap<_, _> = environment
                .iter()
                .map(|(key, value)| (key.to_str().unwrap(), value.to_str().unwrap()))
                .collect();
            let chunks: usize = env["NACRE_SIDECAR_DOMAINS_COUNT"].parse().unwrap();
            let mut payload = Vec::new();
            for index in 0..chunks {
                let key = format!("{DOMAIN_ENV_PREFIX}{index}");
                let value = env[key.as_str()];
                assert!(key.len() + value.len() + 2 <= ENV_VARIABLE_UNITS);
                payload.extend(hex::decode(value).unwrap());
            }
            assert_eq!(
                env["NACRE_SIDECAR_DOMAINS_DIGEST"],
                hex::encode(aws_lc_rs::digest::digest(
                    &aws_lc_rs::digest::SHA256,
                    &payload
                ))
            );
            assert_eq!(
                u16::from_le_bytes(payload[..2].try_into().unwrap()),
                count as u16
            );
            let mut packets = &payload[2..];
            for expected in config.domains {
                let length = usize::from(u16::from_le_bytes(packets[..2].try_into().unwrap()));
                let (packet, rest) = packets[2..].split_at(length);
                assert_eq!(
                    Control::decode_packet(expected.route, packet).unwrap(),
                    Control::Hello(expected)
                );
                packets = rest;
            }
            assert!(packets.is_empty());
            println!(
                "{count} domains, {} bytes in {chunks} variables",
                payload.len()
            );
        }

        #[cfg(unix)]
        if let Some(bare) = std::env::var_os("NACRE_TEST_BARE") {
            check_start_socket_pair(bare);
        }
    }

    #[cfg(unix)]
    fn check_start_socket_pair(bare: OsString) {
        use std::os::fd::OwnedFd;

        let script =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../sidecar/test/start-pipe-fixture.js");
        let secret = [7; 32]; // Public dummy fixture.
        for count in [116, 117, 118, 255, 256, 257] {
            let mut config = startup_domain_config(count);
            config.home_router = count % 2 == 0;
            let mode = if config.home_router { "on" } else { "off" };
            let environment = config.launch_environment();
            if count > MAX_CHANNELS as u32 {
                assert_eq!(environment.unwrap_err().kind(), io::ErrorKind::InvalidInput);
                println!("{count} domains rejected by configuration validation");
                continue;
            }
            let (mut core, child) = UnixStream::pair().unwrap();
            core.set_read_timeout(Some(AUTH_TIMEOUT)).unwrap();
            core.set_write_timeout(Some(AUTH_TIMEOUT)).unwrap();
            let child = Command::new(&bare)
                .arg(&script)
                .env_clear()
                .envs(environment.unwrap())
                .env("NACRE_SIDECAR_SOCKET", "socket-pair")
                .env("NACRE_SIDECAR_SECRET", hex::encode(secret))
                .stdin(Stdio::from(OwnedFd::from(child)))
                .spawn()
                .unwrap();
            let mut child = ChildGuard(child);
            let mut start = [0; 38];
            core.read_exact(&mut start).unwrap();
            assert_eq!(
                hex::encode(start),
                format!("220000000200{}", "07".repeat(32))
            );
            core.write_all(&[3, 0, 0, 0, 2, 0, 1]).unwrap();
            write_frame(&mut core, &encode_core(1, &CoreMessage::Stats).unwrap()).unwrap();
            let mut saw_mode = false;
            let mut saw_stats = false;
            while !saw_mode || !saw_stats {
                let reply = decode_sidecar(&read_frame(&mut core).unwrap()).unwrap();
                match (reply.request, reply.message) {
                    (
                        0,
                        SidecarMessage::Log {
                            level: LogLevel::Info,
                            text,
                        },
                    ) if !saw_mode => {
                        assert_eq!(text.as_str(), format!("Home router mode: {mode}"));
                        saw_mode = true;
                    }
                    (1, SidecarMessage::StatsReply(stats)) if !saw_stats => {
                        assert_eq!(u32::from(stats.outbound), count);
                        saw_stats = true;
                    }
                    reply => panic!("unexpected startup frame {reply:?}"),
                }
            }
            write_frame(&mut core, &encode_core(2, &CoreMessage::Shutdown).unwrap()).unwrap();
            let reply = decode_sidecar(&read_frame(&mut core).unwrap()).unwrap();
            assert_eq!(reply.request, 2);
            assert!(matches!(
                reply.message,
                SidecarMessage::Ack {
                    status: AckStatus::Queued
                }
            ));
            assert!(child.0.wait().unwrap().success());
            println!("{count} domains received by Bare with home router mode {mode}");
        }

        // The socket names this test process as the server. An intervening
        // launcher makes that server differ from the actual Bare parent.
        let (mut core, child) = UnixStream::pair().unwrap();
        core.set_read_timeout(Some(AUTH_TIMEOUT)).unwrap();
        let child = Command::new("/bin/sh")
            .args(["-c", r#""$1" "$2"; exit $?"#, "launcher"])
            .arg(bare)
            .arg(script)
            .env_clear()
            .env("NACRE_SIDECAR_SOCKET", "socket-pair")
            .env("NACRE_SIDECAR_SECRET", hex::encode(secret))
            .stdin(Stdio::from(OwnedFd::from(child)))
            .spawn()
            .unwrap();
        let mut child = ChildGuard(child);
        assert_eq!(
            core.read(&mut [0]).unwrap(),
            0,
            "a different process received startup bytes"
        );
        assert_eq!(child.0.wait().unwrap().code(), Some(1));
        println!("wrong server process received zero bytes");
    }

    #[cfg(unix)]
    #[test]
    fn windows_seen_pipe_preserves_binary_id_and_error_kind() {
        use std::os::fd::OwnedFd;

        let Some(bare) = std::env::var_os("NACRE_TEST_BARE") else {
            return;
        };
        let script =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../sidecar/test/seen-recovery.test.js");
        let (mut core, peer) = UnixStream::pair().unwrap();
        core.set_read_timeout(Some(AUTH_TIMEOUT)).unwrap();
        core.set_write_timeout(Some(AUTH_TIMEOUT)).unwrap();
        let mut child = ChildGuard(
            Command::new(bare)
                .arg(script)
                .arg("--pipe")
                .stdin(Stdio::from(OwnedFd::from(peer)))
                .spawn()
                .unwrap(),
        );
        let request = |core: &mut UnixStream, op, name: &[u8], id, offset: u64, size: u64| {
            let mut fields = [0; 42];
            fields[0] = op;
            fields[1] = name.len() as u8;
            fields[2..26].fill(id);
            fields[26..34].copy_from_slice(&offset.to_le_bytes());
            fields[34..].copy_from_slice(&size.to_le_bytes());
            let mut expected = fields.to_vec();
            expected.extend_from_slice(name);
            let mut actual = vec![0; expected.len()];
            core.read_exact(&mut actual).unwrap();
            assert_eq!(actual, expected);
        };
        request(&mut core, b'G', &[], 0, 0, 0);
        let mut generation = vec![0];
        generation.extend([0xfe; 16]);
        generation.extend(9001u32.to_le_bytes());
        generation.extend(0xfedc_ba98_7654_3210u64.to_le_bytes());
        core.write_all(&generation).unwrap();
        request(&mut core, b'S', b"seen-100.bin", 0, 0, 0);
        let stamp = |size: u64| {
            let mut bytes = vec![0];
            bytes.extend([0xef; 24]);
            bytes.extend(size.to_le_bytes());
            bytes
        };
        core.write_all(&stamp(32)).unwrap();
        // Allocation or admission is acknowledged before the child writes
        // a payload. A later Windows sharing refusal is still typed.
        for status in [2, 0] {
            request(&mut core, b'A', b"seen-100.bin", 0xef, 32, 32);
            core.write_all(&[0]).unwrap();
            let mut receipt = [0; 32];
            core.read_exact(&mut receipt).unwrap();
            assert_eq!(receipt, [0x11; 32]);
            if status == 0 {
                core.write_all(&stamp(64)).unwrap();
            } else {
                core.write_all(&[status]).unwrap();
            }
        }
        request(&mut core, b'D', b"seen-100.bin", 0xef, 64, 0);
        core.write_all(&[0]).unwrap();
        assert!(child.0.wait().unwrap().success());
    }

    #[test]
    fn start_authentication_rejects_wrong_secret_version_and_length() {
        let secret = [0u8; 32]; // Public dummy fixture, not a session secret.
        let mut valid = vec![34, 0, 0, 0, 2, 0];
        valid.extend(secret);
        struct ByteReader<'a>(&'a [u8]);
        impl Read for ByteReader<'_> {
            fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
                let size = output.len().min(1);
                self.0.read(&mut output[..size])
            }
        }
        for size in [33u32, 34, 35] {
            let mut input = valid.clone();
            input[..4].copy_from_slice(&size.to_le_bytes());
            let observed = authenticate(&mut ByteReader(&input), &secret).is_ok();
            println!(
                "{size} Start body bytes through short reads: expected accepted={}, observed accepted={observed}",
                size == 34
            );
            assert_eq!(observed, size == 34);
        }
        let other = [1u8; 32];
        assert!(authenticate(&mut valid.as_slice(), &other).is_err());
        for (index, bad) in [(0, 35), (4, 1), (4, 3), (6, 1)] {
            let mut invalid = valid.clone();
            invalid[index] = bad;
            assert!(authenticate(&mut invalid.as_slice(), &secret).is_err());
        }
        assert!(authenticate(&mut &valid[..valid.len() - 1], &secret).is_err());
    }

    fn test_shared() -> Shared {
        Shared {
            domains: Vec::new(),
            private_peer: None,
            stop: AtomicBool::new(false),
            generation: AtomicU64::new(1),
            admission: Mutex::new(Admission::new(1, QueueDepths::DEFAULT)),
            events: Mutex::new(Events::new(QueueDepths::DEFAULT.events)),
            events_closed: AtomicBool::new(false),
            memory: QueueMemory::new(|| Ok(4 * QueueDepths::DEFAULT.total_bytes())),
            priority: None,
            dropped_events: AtomicU64::new(0),
            manual_peers: Mutex::default(),
            part_budget: PendingBudget::new(2 * PEER_PENDING_BYTES),
            invalid_peers: Arc::default(),
            relay_launch: Mutex::new((RelayMode::Direct, Vec::new())),
        }
    }

    #[test]
    fn a_replacement_child_starts_with_the_confirmed_relay_setting() {
        let shared = test_shared();
        let mut config = SidecarConfig::new("bare".into(), "main.js".into(), "data".into());
        config.relay_mode = RelayMode::Serve;
        config.relays = vec![[7; 32]];
        shared.relaunch(&mut config);
        assert_eq!(
            (config.relay_mode, config.relays.len()),
            (RelayMode::Direct, 0)
        );
        *shared.relay_launch.lock().unwrap() = (RelayMode::Client, vec![[8; 32]]);
        shared.relaunch(&mut config);
        let environment = config.launch_environment().unwrap();
        let value = |name: &str| {
            environment
                .iter()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value.to_string_lossy().into_owned())
        };
        assert_eq!(value("NACRE_SIDECAR_RELAY_MODE").as_deref(), Some("1"));
        assert_eq!(value("NACRE_SIDECAR_RELAYS"), Some(hex::encode([8; 32])));
    }

    #[test]
    fn startup_receives_mode_without_consuming_other_events() {
        let shared = Arc::new(test_shared());
        let (wake, event_wake) = mpsc::sync_channel(1);
        let events = EventFeeds {
            shared: Arc::clone(&shared),
            wake,
        };
        let sidecar = Sidecar {
            event_wake,
            shared: Arc::clone(&shared),
            worker: None,
            identity: Identity::test(),
        };
        let log = |level, text: &str| SidecarMessage::Log {
            level,
            text: LogText::new(text.into()).unwrap(),
        };
        let push_mode = |mode: SidecarMessage| {
            shared.events.lock().unwrap().reserve_mode_slot().unwrap();
            events.push_mode(mode, shared.memory.reserve(MODE_SLOT_BYTES).unwrap());
        };
        let peer = SidecarMessage::PeerEvent {
            peer: PEER,
            up: true,
            via_relay: false,
        };
        let ordinary = log(LogLevel::Info, "Listening on loopback");
        let error = log(LogLevel::Error, "Startup failed");
        let warning = log(LogLevel::Warn, "Retrying startup");
        let off = log(LogLevel::Info, "Home router mode: off");
        let on = log(LogLevel::Info, "Home router mode: on");
        assert!(events.push(peer.clone()));
        assert!(events.push(ordinary.clone()));
        assert!(events.push(error.clone()));
        push_mode(off.clone());
        assert!(events.push(warning.clone()));
        push_mode(on.clone());
        let receive_startup = || sidecar.receive_startup_timeout(Duration::from_millis(10));

        assert_eq!(receive_startup(), Ok(error));
        // A caller expecting "on" must see the actual "off" result first.
        assert_eq!(receive_startup(), Ok(off));
        assert_eq!(receive_startup(), Ok(warning));
        assert_eq!(receive_startup(), Ok(on));
        assert_eq!(
            shared.memory.used.load(Ordering::Acquire),
            2 * METADATA_MEMORY
        );
        assert_eq!(receive_startup(), Err(RecvTimeoutError::Timeout));
        assert_eq!(sidecar.try_receive(), Ok(peer));
        assert_eq!(sidecar.try_receive(), Ok(ordinary));
        assert_eq!(shared.memory.used.load(Ordering::Acquire), 0);

        let failed = log(LogLevel::Error, "Exited before mode announcement");
        assert!(events.push(failed.clone()));
        assert_eq!(receive_startup(), Ok(failed));
        drop(events);
        assert_eq!(receive_startup(), Err(RecvTimeoutError::Disconnected));
    }

    fn stats_reply(request: u64) -> ReceivedReply {
        ReceivedReply {
            frame: Message {
                request,
                message: SidecarMessage::StatsReply(crate::StatsReply {
                    peers: 0,
                    outbound: 0,
                    relayed: 0,
                    in_flight: 0,
                    sent: 0,
                    received: 0,
                }),
            },
            received_at: Instant::now(),
        }
    }

    fn ack_reply(request: u64, status: AckStatus) -> ReceivedReply {
        ReceivedReply {
            frame: Message {
                request,
                message: SidecarMessage::Ack { status },
            },
            received_at: Instant::now(),
        }
    }

    fn outstanding(
        message: &CoreMessage,
        target: Target,
        intention: Option<Intention>,
    ) -> Outstanding {
        Outstanding {
            expected: ExpectedReply::for_command(message),
            deadline: Instant::now() + HEALTH_TIMEOUT,
            target,
            intention,
            shutdown: matches!(message, CoreMessage::Shutdown),
            retry: None,
            peer_intention: None,
            reservation: None,
            work: command_work(message),
            credit: None,
        }
    }

    const ROUTE: Route = Route {
        net: Net {
            network: 4,
            fork: 0,
        },
        genesis: [1; 32],
    };
    const GET: Get = Get {
        request: 1,
        kind: 6,
        id: [9; 32],
        offset: 0,
        length: 10,
    };
    const PEER: [u8; 32] = [7; 32];

    fn domain() -> Hello {
        Hello {
            protocol: crate::DataProtocol::Origin,
            route: ROUTE,
            split: None,
            kinds: nacre_codec::List::new(vec![5, 6]).unwrap(),
        }
    }

    /// A founding domain admits only Hello 8, enabled kinds and founding
    /// first parts, in both directions. A peer sending a mixed first part
    /// is recorded as having sent an invalid copy.
    #[test]
    fn founding_domain_admits_only_founding_selectors() {
        let founding = Hello {
            protocol: crate::DataProtocol::Founding,
            kinds: nacre_codec::List::new(vec![5, 6, 20, 71]).unwrap(),
            ..domain()
        };
        let origin = Hello {
            protocol: crate::DataProtocol::Origin,
            ..founding.clone()
        };
        let sidecar = Sidecar {
            event_wake: mpsc::sync_channel(1).1,
            shared: Arc::new(Shared {
                domains: vec![founding.clone()],
                ..test_shared()
            }),
            worker: None,
            identity: Identity::test(),
        };
        let now = Instant::now();
        let control = |packet| SidecarMessage::ReceiveControl {
            route: ROUTE,
            peer: PEER,
            packet,
        };
        assert!(
            sidecar
                .shared
                .accepts(&control(Control::Hello(founding.clone())))
        );
        assert!(
            !sidecar
                .shared
                .accepts(&control(Control::Hello(origin.clone())))
        );
        let mut peers = PeerDomains::default();
        assert!(!peers.accept(&sidecar.shared, &control(Control::Hello(origin)), now));
        assert!(peers.accept(&sidecar.shared, &control(Control::Hello(founding)), now));
        let inv = |kind| {
            Control::Inv(crate::Inv {
                net: ROUTE.net,
                kind,
                id: [3; 32],
                length: 100,
            })
        };
        assert!(!peers.accept(&sidecar.shared, &control(inv(73)), now));
        assert!(peers.accept(&sidecar.shared, &control(inv(6)), now));
        let send = |packet| CoreMessage::SendControl {
            route: ROUTE,
            peer: PEER,
            packet,
        };
        assert!(sidecar.send(send(inv(73))).is_err());
        assert!(sidecar.send(send(inv(6))).is_ok());
        let fetch = |kind| CoreMessage::Fetch {
            route: ROUTE,
            get: Get { kind, ..GET },
            peers_hint: PeerHints::new(vec![PEER]).unwrap(),
        };
        assert!(sidecar.send(fetch(73)).is_err());

        let header = |version: u16| {
            let mut bytes = vec![0; 574];
            bytes[..2].copy_from_slice(&version.to_le_bytes());
            bytes.push(0);
            bytes.extend([0; 16]);
            bytes
        };
        let data = |request, version| {
            let content = header(version);
            let get = Get {
                request,
                kind: 5,
                length: content.len() as u32,
                ..GET
            };
            Data {
                get,
                total: content.len() as u64,
                content: Some(crate::Part::new(content).unwrap()),
            }
        };
        let result = |data| SidecarMessage::FetchResult {
            route: ROUTE,
            peer: PEER,
            data,
        };
        let context = peers.contexts.get_mut(&peer_domain(PEER, ROUTE)).unwrap();
        for request in [1, 2] {
            context
                .exchange
                .send_get(data(request, 8).get, now)
                .unwrap();
        }
        assert!(peers.accept(&sidecar.shared, &result(data(1, 8)), now));
        assert!(!peers.banned(PEER, now));
        assert!(!peers.accept(&sidecar.shared, &result(data(2, 7)), now));
        assert!(peers.invalid_peers.lock().unwrap().0.contains_key(&PEER));

        // Inline gossip: a mixed SignedTx 2 is refused in both directions,
        // SignedTx 3 is the founding selector.
        let channel = Channel::new(format!("nacre/{}/0/txs", ROUTE.net.network)).unwrap();
        let signed = |format: u16| {
            use nacre_codec::Encode as _;
            let mut raw = format.encode_to_vec();
            format.encode(&mut raw);
            ROUTE.net.encode(&mut raw);
            raw.resize(4 + 50, 0);
            raw.extend([0, 1]);
            raw.resize(4 + 106, 0);
            let inv = crate::Inv {
                net: ROUTE.net,
                kind: 13,
                id: crate::gossip::gossip_id(ROUTE.net, 13, &raw).unwrap(),
                length: raw.len() as u64,
            };
            crate::Payload::announce(&channel, inv, Some(&raw), crate::message::MAX_INLINE).unwrap()
        };
        let deliver = |payload| SidecarMessage::Deliver {
            channel: channel.clone(),
            from_peer: PEER,
            payload,
        };
        assert!(!sidecar.shared.accepts(&deliver(signed(2))));
        assert!(sidecar.shared.accepts(&deliver(signed(3))));
        let publish = |payload| CoreMessage::Publish {
            channel: channel.clone(),
            payload,
        };
        assert!(sidecar.send(publish(signed(2))).is_err());
        assert!(sidecar.send(publish(signed(3))).is_ok());
        let earlier = Shared {
            domains: vec![Hello {
                protocol: crate::DataProtocol::Origin,
                ..sidecar.shared.domains[0].clone()
            }],
            ..test_shared()
        };
        assert!(earlier.accepts(&deliver(signed(2))));

        // This node serves only founding first parts.
        let request = |get| SidecarMessage::ServeRequest {
            handle: 5,
            route: ROUTE,
            peer: PEER,
            get,
        };
        let older = data(3, 7);
        assert!(sidecar.serve(&request(older.get), older).is_err());
        let current = data(3, 8);
        assert!(sidecar.serve(&request(current.get), current).is_ok());
    }

    #[test]
    fn proposal_gossip_admits_pool_and_formats_only_on_their_domain() {
        use nacre_codec::{Encode, exam::encode_safety_selector};
        use nacre_rules::{FORMAT_VERSIONS, FOUNDING_FORMAT_VERSION, Format, Formats};

        let origin = domain();
        let founding = Hello {
            protocol: crate::DataProtocol::Founding,
            ..origin.clone()
        };
        let channel = Channel::new(format!("nacre/{}/0/proposals", ROUTE.net.network)).unwrap();
        let pool = include_bytes!("../../nacre-rules/tests/fixtures/pool.nbe");
        let mut founding_pool = vec![4, 0, 0, 2, 0];
        founding_pool.extend_from_slice(&pool[5..]);
        encode_safety_selector(&mut founding_pool);
        let formats = |versions: [u16; 16]| {
            let catalog = versions
                .into_iter()
                .enumerate()
                .map(|(file, version)| Format {
                    file: file as u8,
                    version,
                    definition: [file as u8; 32],
                })
                .collect();
            Formats::new(catalog, None, None).unwrap().encode_to_vec()
        };
        let earlier_formats = formats(FORMAT_VERSIONS);
        let founding_formats = formats([FOUNDING_FORMAT_VERSION; 16]);
        for (kind, earlier, current) in [
            (30, pool.as_slice(), founding_pool.as_slice()),
            (42, earlier_formats.as_slice(), founding_formats.as_slice()),
        ] {
            for (bytes, correct, other) in
                [(earlier, &origin, &founding), (current, &founding, &origin)]
            {
                let inv = crate::Inv {
                    net: ROUTE.net,
                    kind,
                    id: crate::gossip::gossip_id(ROUTE.net, kind, bytes).unwrap(),
                    length: bytes.len() as u64,
                };
                let inline = crate::Payload::announce(&channel, inv, Some(bytes), 1024).unwrap();
                assert!(admits_payload(correct, &inline));
                assert!(!admits_payload(other, &inline));
                let hint = crate::Payload::announce(&channel, inv, None, 1024).unwrap();
                assert!(admits_payload(correct, &hint));
                assert!(admits_payload(other, &hint));
            }
        }
    }

    #[test]
    fn only_a_selected_domain_can_be_used() {
        let mut config = SidecarConfig::new("bare".into(), "main.js".into(), "data".into());
        config.domains.push(domain());
        assert!(config.validate().is_ok());
        let other = Route {
            genesis: [2; 32],
            ..ROUTE
        };
        config.domains.push(Hello {
            route: other,
            ..domain()
        });
        assert!(config.validate().is_err());
        config.domains = vec![Hello {
            split: Some([1; 32]),
            ..domain()
        }];
        assert!(config.validate().is_err());

        let sidecar = Sidecar {
            event_wake: mpsc::sync_channel(1).1,
            shared: Arc::new(Shared {
                domains: vec![domain()],
                ..test_shared()
            }),
            worker: None,
            identity: Identity::test(),
        };
        let get = GET;
        let serve = SidecarMessage::ServeRequest {
            handle: 22,
            route: ROUTE,
            peer: PEER,
            get,
        };
        let mut peers = PeerDomains::default();
        let hello = |peer, route| SidecarMessage::ReceiveControl {
            route,
            peer,
            packet: Control::Hello(Hello { route, ..domain() }),
        };
        assert!(!peers.accept(&sidecar.shared, &serve, Instant::now()));
        assert!(!peers.accept(&sidecar.shared, &hello(PEER, other), Instant::now()));
        assert!(peers.accept(&sidecar.shared, &hello([8; 32], ROUTE), Instant::now()));
        assert!(!peers.accept(&sidecar.shared, &serve, Instant::now()));
        assert!(peers.accept(&sidecar.shared, &hello(PEER, ROUTE), Instant::now()));
        assert!(!peers.accept(&sidecar.shared, &hello(PEER, ROUTE), Instant::now()));
        assert!(peers.accept(&sidecar.shared, &serve, Instant::now()));
        let down = SidecarMessage::PeerEvent {
            peer: PEER,
            up: false,
            via_relay: false,
        };
        assert!(peers.accept(&sidecar.shared, &down, Instant::now()));
        assert!(!peers.accept(&sidecar.shared, &serve, Instant::now()));

        let data = Data {
            get,
            total: 0,
            content: None,
        };
        assert!(
            sidecar
                .send(CoreMessage::Join {
                    channel: Channel::new("nacre/4/1/blocks".into()).unwrap(),
                })
                .is_err()
        );
        assert!(
            sidecar
                .send(CoreMessage::Fetch {
                    route: other,
                    get,
                    peers_hint: PeerHints::new(vec![]).unwrap(),
                })
                .is_err()
        );
        let response = CoreMessage::Serve {
            route: ROUTE,
            peer: PEER,
            data: data.clone(),
        };
        assert!(sidecar.send(response.clone()).is_err());
        assert!(sidecar.serve(&down, data.clone()).is_err());
        let wrong = Data {
            get: Get { request: 0, ..get },
            ..data.clone()
        };
        assert!(sidecar.serve(&serve, wrong).is_err());
        let pop = || {
            sidecar
                .shared
                .admission
                .lock()
                .unwrap()
                .serves
                .pop(Work::Parts)
        };
        assert!(pop().is_none());
        sidecar.serve(&serve, data).unwrap();
        let outgoing = pop().unwrap();
        assert_eq!(outgoing.message, response);
        assert!(matches!(outgoing.dispatch, Dispatch::Serve(22)));
    }

    #[test]
    fn serve_handles_and_control_echoes_are_scoped_to_the_live_peer() {
        use crate::Find;

        let shared = Shared {
            domains: vec![domain()],
            ..test_shared()
        };
        let now = Instant::now();
        let other_peer = [8; 32];
        let hello = |peer| SidecarMessage::ReceiveControl {
            route: ROUTE,
            peer,
            packet: Control::Hello(domain()),
        };
        let mut peers = PeerDomains::default();
        assert!(peers.accept(&shared, &hello(PEER), now));
        assert!(peers.accept(&shared, &hello(other_peer), now));

        let find = Find {
            request: 1,
            kind: 70,
            anchor: [9; 32],
            key: [0; 32],
            index: 0,
        };
        let send = CoreMessage::SendControl {
            route: ROUTE,
            peer: PEER,
            packet: Control::Find(find),
        };
        let found = |peer, query| SidecarMessage::ReceiveControl {
            route: ROUTE,
            peer,
            packet: Control::Found { query, item: None },
        };
        peers.send_control(10, &send, now).unwrap();
        peers.ack(10, AckStatus::Refused);
        assert!(!peers.accept(&shared, &found(PEER, find), now));
        peers.send_control(11, &send, now).unwrap();
        peers.ack(11, AckStatus::Queued);
        assert!(!peers.accept(&shared, &found(other_peer, find), now));
        assert!(!peers.accept(&shared, &found(PEER, Find { index: 1, ..find }), now));
        assert!(peers.accept(&shared, &found(PEER, find), now));
        assert!(!peers.accept(&shared, &found(PEER, find), now));

        let incoming = SidecarMessage::ReceiveControl {
            route: ROUTE,
            peer: PEER,
            packet: Control::Find(find),
        };
        let response = CoreMessage::SendControl {
            route: ROUTE,
            peer: PEER,
            packet: Control::Found {
                query: find,
                item: None,
            },
        };
        assert!(peers.accept(&shared, &incoming, now));
        peers.send_control(12, &response, now).unwrap();
        assert!(peers.send_control(13, &response, now).is_err());
        peers.ack(12, AckStatus::Refused);
        peers.send_control(13, &response, now).unwrap();
        peers.ack(13, AckStatus::Queued);
        assert!(peers.send_control(14, &response, now).is_err());

        let request = |handle| SidecarMessage::ServeRequest {
            handle,
            route: ROUTE,
            peer: PEER,
            get: GET,
        };
        let respond = |peer| CoreMessage::Serve {
            route: ROUTE,
            peer,
            data: Data {
                get: GET,
                total: 0,
                content: None,
            },
        };
        assert!(peers.accept(&shared, &request(22), now));
        assert!(!peers.serve(22, &respond(other_peer), now));
        assert!(peers.serve(22, &respond(PEER), now));
        assert!(!peers.serve(22, &respond(PEER), now));

        assert!(peers.accept(&shared, &request(23), now));
        assert!(!peers.serve(23, &respond(PEER), now + PART_TIMEOUT));
        let down = SidecarMessage::PeerEvent {
            peer: PEER,
            up: false,
            via_relay: false,
        };
        assert!(peers.accept(&shared, &down, now));
        assert!(peers.accept(&shared, &hello(PEER), now));
        assert!(!peers.serve(23, &respond(PEER), now));
        assert!(peers.accept(&shared, &request(24), now));
        assert!(peers.serve(24, &respond(PEER), now));
    }

    #[test]
    fn fetch_checks_echo_and_cancels_only_affected_handles() {
        let caller = CoreMessage::Fetch {
            route: ROUTE,
            get: GET,
            peers_hint: PeerHints::new(vec![PEER]).unwrap(),
        };
        let reply = |route, peer, get| SidecarMessage::FetchResult {
            route,
            peer,
            data: Data {
                get,
                total: 0,
                content: None,
            },
        };
        let expected = ExpectedReply::for_command(&caller);
        assert!(expected.accepts(&reply(ROUTE, PEER, GET)));
        assert!(!expected.accepts(&reply(
            Route {
                genesis: [2; 32],
                ..ROUTE
            },
            PEER,
            GET
        )));
        assert!(!expected.accepts(&reply(ROUTE, [8; 32], GET)));
        assert!(!expected.accepts(&reply(ROUTE, PEER, Get { length: 11, ..GET })));

        let shared = test_shared();
        let (events, _) = mpsc::sync_channel(1);
        let mut desired = BTreeMap::new();
        for disconnected in [true, false] {
            let (tx, rx) = mpsc::sync_channel(1);
            let mut fetch = outstanding(&caller, Target::Caller(tx), None);
            let mut counter = 2;
            if !disconnected {
                fetch.deadline = Instant::now();
            }
            let mut requests = Requests {
                counter: &mut counter,
                budget: &shared.part_budget,
                pending: BTreeMap::from([
                    (1, fetch),
                    (2, outstanding(&CoreMessage::Stats, Target::Health, None)),
                ]),
                shutdown_sent: false,
                retries: VecDeque::new(),
            };
            let late = || ReceivedReply {
                frame: Message {
                    request: 1,
                    message: reply(ROUTE, PEER, GET),
                },
                received_at: Instant::now(),
            };
            let notification = if disconnected {
                ReceivedReply {
                    frame: Message {
                        request: 0,
                        message: SidecarMessage::PeerEvent {
                            peer: PEER,
                            up: false,
                            via_relay: false,
                        },
                    },
                    received_at: Instant::now(),
                }
            } else {
                late()
            };
            requests
                .complete(notification, &mut desired, &events, &shared)
                .unwrap();
            requests.check_deadlines(Instant::now()).unwrap();
            assert_eq!(
                rx.try_recv().unwrap().unwrap_err().kind(),
                if disconnected {
                    io::ErrorKind::NotConnected
                } else {
                    io::ErrorKind::TimedOut
                }
            );
            requests
                .complete(late(), &mut desired, &events, &shared)
                .unwrap();
            assert_eq!(requests.pending.len(), 1);
            assert!(requests.health_pending());
        }
    }

    #[test]
    fn supervised_fetch_binding_skips_control_numbers_and_rotates_after_loss() {
        let alternate = [8; 32];
        let shared = Shared {
            domains: vec![domain()],
            ..test_shared()
        };
        let mut peers = PeerDomains::default();
        let now = Instant::now();
        for peer in [PEER, alternate] {
            assert!(peers.accept(
                &shared,
                &SidecarMessage::ReceiveControl {
                    route: ROUTE,
                    peer,
                    packet: Control::Hello(domain()),
                },
                now
            ));
        }
        let query = CoreMessage::SendControl {
            route: ROUTE,
            peer: PEER,
            packet: Control::Find(crate::Find {
                request: 13,
                kind: 7,
                anchor: [9; 32],
                key: [0; 32],
                index: 0,
            }),
        };
        // Leave an outstanding Find at the next local Fetch number.
        peers.send_control(5, &query, now).unwrap();
        let mut counter = 12;
        let mut get = GET;
        let mut preferred = PeerHints::new(vec![PEER, alternate]).unwrap();
        let remaining = peers
            .bind_fetch(&mut counter, ROUTE, &mut get, &mut preferred, now)
            .unwrap();
        assert_eq!(get.request, 14);
        assert_eq!(preferred.as_slice(), [PEER]);
        assert_eq!(remaining.as_slice(), [alternate]);

        let (sender, receiver) = mpsc::sync_channel(1);
        let mut entry = outstanding(
            &CoreMessage::Fetch {
                route: ROUTE,
                get,
                peers_hint: preferred,
            },
            Target::Caller(sender),
            None,
        );
        entry.retry = Some(CoreMessage::Fetch {
            route: ROUTE,
            get,
            peers_hint: remaining,
        });
        let mut requests = Requests {
            counter: &mut counter,
            budget: &shared.part_budget,
            pending: BTreeMap::from([(get.request, entry)]),
            shutdown_sent: false,
            retries: VecDeque::new(),
        };
        let (events, _) = mpsc::sync_channel(1);
        let mut desired = BTreeMap::new();
        dispatch_reply(
            ReceivedReply {
                received_at: now,
                frame: Message {
                    request: 0,
                    message: SidecarMessage::PeerEvent {
                        peer: PEER,
                        up: false,
                        via_relay: false,
                    },
                },
            },
            &mut desired,
            &events,
            &shared,
            &mut requests,
            &mut peers,
        )
        .unwrap();
        assert!(requests.pending.is_empty());
        assert!(matches!(receiver.try_recv(), Err(TryRecvError::Empty)));
        let RestartFetch {
            message:
                CoreMessage::Fetch {
                    route,
                    mut get,
                    mut peers_hint,
                },
            target,
            ..
        } = requests.retries.pop_front().unwrap()
        else {
            panic!("alternate fetch");
        };
        let none = peers
            .bind_fetch(requests.counter, route, &mut get, &mut peers_hint, now)
            .unwrap();
        assert_eq!(get.request, 15);
        assert!(none.as_slice().is_empty());
        assert_eq!(peers_hint.as_slice(), [alternate]);

        let entry = outstanding(
            &CoreMessage::Fetch {
                route,
                get,
                peers_hint,
            },
            target,
            None,
        );
        requests.pending.insert(get.request, entry);
        let mut restart = VecDeque::new();
        requests.suspend_fetches(&mut restart);
        assert!(requests.pending.is_empty());
        let RestartFetch {
            message:
                CoreMessage::Fetch {
                    route,
                    get,
                    peers_hint,
                },
            ..
        } = restart.pop_front().unwrap()
        else {
            panic!("resume fetch");
        };
        assert_eq!(get.offset, GET.offset);
        assert_eq!(get.id, GET.id);
        let child = PeerDomains::default();
        assert!(!child.has_fetch_peer(route, get, &peers_hint));
        assert!(peers.has_fetch_peer(route, get, &peers_hint));
    }

    #[test]
    fn find_absence_rotates_to_an_eligible_peer_before_completing() {
        let shared = Shared {
            domains: vec![domain()],
            ..test_shared()
        };
        let mut peers = PeerDomains::default();
        let now = Instant::now();
        let alternate = [8; 32];
        for peer in [PEER, alternate] {
            assert!(peers.accept(
                &shared,
                &SidecarMessage::ReceiveControl {
                    route: ROUTE,
                    peer,
                    packet: Control::Hello(domain()),
                },
                now
            ));
        }
        let query = crate::Find {
            request: 9,
            kind: 7,
            anchor: [9; 32],
            key: [0; 32],
            index: 0,
        };
        // Both contexts can serve the proof selector.
        for peer in [PEER, alternate] {
            let context = peers.contexts.get_mut(&peer_domain(peer, ROUTE)).unwrap();
            let remote = Hello {
                kinds: nacre_codec::List::new(vec![5, 6, 7]).unwrap(),
                ..domain()
            };
            context.exchange = Exchange::new(domain()).unwrap();
            context
                .exchange
                .receive(&Control::Hello(remote), now)
                .unwrap();
        }
        let message = CoreMessage::SendControl {
            route: ROUTE,
            peer: PEER,
            packet: Control::Find(query),
        };
        let none = |peer| SidecarMessage::ReceiveControl {
            route: ROUTE,
            peer,
            packet: Control::Found { query, item: None },
        };
        peers.send_control(1, &message, now).unwrap();
        peers.track_find(&message, None, now + PART_TIMEOUT, None);
        assert!(!peers.accept(&shared, &none(PEER), now));
        let FindNext::Retry(peer, previous, _) = peers.next_find(now, |_| true).unwrap() else {
            panic!("expected retry");
        };
        let message = previous.message(peer);
        assert_eq!(
            message,
            CoreMessage::SendControl {
                route: ROUTE,
                peer: alternate,
                packet: Control::Find(query)
            }
        );
        peers.send_control(2, &message, now).unwrap();
        peers.track_find(&message, Some(previous), now + PART_TIMEOUT, None);
        assert!(!peers.accept(&shared, &none(PEER), now));
        assert!(!peers.accept(&shared, &none(alternate), now));
        assert!(
            matches!(peers.next_find(now, |_| true), Some(FindNext::Absent(event)) if event == none(alternate))
        );
        assert!(peers.next_find(now, |_| true).is_none());
    }

    #[test]
    fn supervisor_dispatch_find_and_invalid_peer_boundaries() {
        for (name, work) in [
            ("bulk", Work::Speculative),
            ("parts", Work::Parts),
            ("ancestry", Work::Ancestry),
            ("proof", Work::Proof),
        ] {
            let limit = QueueDepths::DEFAULT.dispatch_limit(work);
            for count in [limit - 1, limit, limit + 1] {
                let observed = count < QueueDepths::DEFAULT.dispatch_limit(work);
                println!(
                    "{count} pending {name} requests: expected dispatch={}, observed dispatch={observed}",
                    count < limit
                );
                assert_eq!(observed, count < limit);
            }
        }
        let now = Instant::now();
        let shared = Shared {
            domains: vec![domain()],
            ..test_shared()
        };
        let query = crate::Find {
            request: 1,
            kind: 5,
            anchor: [9; 32],
            key: [0; 32],
            index: 0,
        };
        let source = peer_domain(PEER, ROUTE);
        let alternate = [8; 32];
        let make_peers = || {
            let mut peers = PeerDomains::default();
            assert!(peers.accept(
                &shared,
                &SidecarMessage::ReceiveControl {
                    route: ROUTE,
                    peer: alternate,
                    packet: Control::Hello(domain()),
                },
                now
            ));
            peers
        };
        for count in [MAX_FIND_FLIGHTS - 1, MAX_FIND_FLIGHTS, MAX_FIND_FLIGHTS + 1] {
            let mut peers = make_peers();
            for request in 1..=count {
                let find = CoreMessage::SendControl {
                    route: ROUTE,
                    peer: PEER,
                    packet: Control::Find(crate::Find {
                        request: request as u64,
                        ..query
                    }),
                };
                if peers.find_has_room(QueueDepths::DEFAULT, Work::Speculative) {
                    peers.track_find(&find, None, now, None);
                }
            }
            let observed = peers.finds.len();
            println!(
                "{count} Find flights: expected retained={}, observed retained={observed}",
                count.min(MAX_FIND_FLIGHTS)
            );
            assert_eq!(observed, count.min(MAX_FIND_FLIGHTS));
            assert!(matches!(
                peers.next_find(now, |_| true),
                Some(FindNext::Retry(..))
            ));
            assert_eq!(peers.finds.len(), observed - 1);
        }
        for attempts in [
            MAX_FIND_ATTEMPTS - 1,
            MAX_FIND_ATTEMPTS,
            MAX_FIND_ATTEMPTS + 1,
        ] {
            let mut peers = make_peers();
            let tried = (0..attempts)
                .map(|id| {
                    let mut peer = PEER;
                    peer[0] = id as u8;
                    peer
                })
                .collect();
            peers.finds.insert(
                (source, 1),
                FindFlight {
                    route: ROUTE,
                    query,
                    tried,
                    credit: None,
                    absent: Some(PEER),
                    deadline: now,
                },
            );
            let observed = matches!(peers.next_find(now, |_| true), Some(FindNext::Retry(..)));
            println!(
                "{attempts} Find attempts: expected retry={}, observed retry={observed}",
                attempts < MAX_FIND_ATTEMPTS
            );
            assert_eq!(observed, attempts < MAX_FIND_ATTEMPTS);
        }
        for count in [
            MAX_INVALID_PEERS - 1,
            MAX_INVALID_PEERS,
            MAX_INVALID_PEERS + 1,
        ] {
            let mut invalid = InvalidPeers::default();
            for id in 0..count {
                let mut peer = [0; 32];
                peer[..2].copy_from_slice(&(id as u16).to_le_bytes());
                invalid.record(peer, now);
            }
            let observed = invalid.0.len();
            println!(
                "{count} invalid peers: expected tracked={}, observed tracked={observed}",
                count.min(MAX_INVALID_PEERS)
            );
            assert_eq!(observed, count.min(MAX_INVALID_PEERS));
            invalid.prune(now + BAN_DURATION);
            assert!(invalid.0.is_empty());
        }
    }

    #[test]
    fn full_speculative_events_keep_proof_and_ancestry_capacity() {
        let shared = Arc::new(test_shared());
        shared.events.lock().unwrap().caps = [1; 4];
        let (wake, _notification) = mpsc::sync_channel(1);
        let sink = EventFeeds {
            shared: Arc::clone(&shared),
            wake,
        };
        log(&sink, "speculative", &shared);
        log(&sink, "rejected", &shared);
        for (kind, work) in [(6, Work::Parts), (5, Work::Ancestry), (71, Work::Proof)] {
            let expected = SidecarMessage::ServeRequest {
                handle: 10,
                route: ROUTE,
                peer: PEER,
                get: Get { kind, ..GET },
            };
            event(&sink, expected.clone(), &shared);
            assert_eq!(
                shared.events.lock().unwrap().queues.pop(work).unwrap(),
                expected
            );
        }
        assert_eq!(shared.dropped_events.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn repeated_confirmed_invalid_copies_expire_without_extending_the_exclusion() {
        let now = Instant::now();
        let mut invalid = InvalidPeers::default();
        invalid.record(PEER, now);
        assert!(!invalid.banned(PEER, now));
        invalid.record(PEER, now);
        assert!(invalid.banned(PEER, now));
        assert!(!invalid.banned([8; 32], now));
        invalid.record(PEER, now + Duration::from_secs(30));
        assert!(!invalid.banned(PEER, now + BAN_DURATION));
        invalid.prune(now + BAN_DURATION);
        assert!(invalid.0.is_empty());
    }

    #[test]
    fn correlated_replies_and_intentions() {
        let mut counter = 0;
        let mut requests = Requests {
            counter: &mut counter,
            budget: &PendingBudget::new(2 * PEER_PENDING_BYTES),
            pending: BTreeMap::new(),
            shutdown_sent: false,
            retries: VecDeque::new(),
        };
        let shared = test_shared();
        let (events, _rx) = mpsc::sync_channel(1);
        let (join_tx, join_rx) = mpsc::sync_channel(1);
        let (stats_tx, stats_rx) = mpsc::sync_channel(1);
        let channel = Channel::new("nacre/1/0/txs".into()).unwrap();
        let mut desired = BTreeMap::new();
        let join = CoreMessage::Join {
            channel: channel.clone(),
        };
        let join_id = next_handle(requests.counter).unwrap();
        requests.pending.insert(
            join_id,
            outstanding(
                &join,
                Target::Caller(join_tx),
                Some(Intention {
                    channel: channel.clone(),
                    join: true,
                }),
            ),
        );
        let health_id = next_handle(requests.counter).unwrap();
        requests.pending.insert(
            health_id,
            outstanding(&CoreMessage::Stats, Target::Health, None),
        );
        let stats_id = next_handle(requests.counter).unwrap();
        requests.pending.insert(
            stats_id,
            outstanding(&CoreMessage::Stats, Target::Caller(stats_tx), None),
        );
        assert_ne!(join_id, stats_id);
        // A StatsReply for a caller, or for a Join, cannot satisfy health.
        assert!(
            requests
                .complete(stats_reply(join_id), &mut desired, &events, &shared)
                .is_err()
        );
        requests
            .complete(stats_reply(stats_id), &mut desired, &events, &shared)
            .unwrap();
        assert_eq!(stats_rx.try_recv().unwrap().unwrap().request, stats_id);
        assert!(requests.health_pending());
        assert!(
            requests
                .complete(stats_reply(stats_id), &mut desired, &events, &shared)
                .is_err()
        );
        assert!(
            requests
                .complete(
                    ack_reply(health_id, AckStatus::Queued),
                    &mut desired,
                    &events,
                    &shared
                )
                .is_err()
        );
        requests
            .complete(stats_reply(health_id), &mut desired, &events, &shared)
            .unwrap();
        assert!(!requests.health_pending());
        requests
            .complete(
                ack_reply(join_id, AckStatus::Queued),
                &mut desired,
                &events,
                &shared,
            )
            .unwrap();
        assert_eq!(join_rx.try_recv().unwrap().unwrap().request, join_id);
        assert_eq!(desired.get(channel.as_str()), Some(&channel));
        assert!(requests.pending.is_empty());

        // A refused Leave preserves the acknowledged intent. A successful
        // later Leave supersedes an earlier Join even with reordered Acks.
        let (sender, receiver) = mpsc::sync_channel(1);
        let leave = CoreMessage::Leave {
            channel: channel.clone(),
        };
        let leave_id = next_handle(requests.counter).unwrap();
        requests.pending.insert(
            leave_id,
            outstanding(
                &leave,
                Target::Caller(sender),
                Some(Intention {
                    channel: channel.clone(),
                    join: false,
                }),
            ),
        );
        requests
            .complete(
                ack_reply(leave_id, AckStatus::Refused),
                &mut desired,
                &events,
                &shared,
            )
            .unwrap();
        assert!(matches!(
            receiver.try_recv().unwrap().unwrap().message,
            SidecarMessage::Ack {
                status: AckStatus::Refused
            }
        ));
        assert!(desired.contains_key(channel.as_str()));
        let (first_tx, first_rx) = mpsc::sync_channel(1);
        let (second_tx, second_rx) = mpsc::sync_channel(1);
        let earlier = next_handle(requests.counter).unwrap();
        requests.pending.insert(
            earlier,
            outstanding(
                &join,
                Target::Caller(first_tx),
                Some(Intention {
                    channel: channel.clone(),
                    join: true,
                }),
            ),
        );
        let later = next_handle(requests.counter).unwrap();
        requests.pending.insert(
            later,
            outstanding(
                &leave,
                Target::Caller(second_tx),
                Some(Intention {
                    channel: channel.clone(),
                    join: false,
                }),
            ),
        );
        requests
            .complete(
                ack_reply(later, AckStatus::Queued),
                &mut desired,
                &events,
                &shared,
            )
            .unwrap();
        requests
            .complete(
                ack_reply(earlier, AckStatus::Queued),
                &mut desired,
                &events,
                &shared,
            )
            .unwrap();
        assert_eq!(first_rx.try_recv().unwrap().unwrap().request, earlier);
        assert_eq!(second_rx.try_recv().unwrap().unwrap().request, later);
        assert!(desired.is_empty());
    }

    #[test]
    fn timeout_disconnect_and_relay_commands_cancel_handles() {
        let mut counter = 0;
        let mut requests = Requests {
            counter: &mut counter,
            budget: &PendingBudget::new(2 * PEER_PENDING_BYTES),
            pending: BTreeMap::new(),
            shutdown_sent: false,
            retries: VecDeque::new(),
        };
        let shared = test_shared();
        let (events, _rx) = mpsc::sync_channel(1);
        let mut desired = BTreeMap::new();
        let (sender, receiver) = mpsc::sync_channel(1);
        let request = next_handle(requests.counter).unwrap();
        let mut expired = outstanding(&CoreMessage::Stats, Target::Caller(sender), None);
        expired.deadline = Instant::now() - Duration::from_secs(1);
        requests.pending.insert(request, expired);
        assert_eq!(
            requests.check_deadlines(Instant::now()).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        assert_eq!(
            requests
                .complete(stats_reply(request), &mut desired, &events, &shared)
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
        requests.cancel(io::ErrorKind::TimedOut);
        assert_eq!(
            receiver.try_recv().unwrap().unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        assert!(requests.pending.is_empty());
        assert!(
            requests
                .complete(stats_reply(request), &mut desired, &events, &shared)
                .is_err()
        );
        // Every relay mode is acknowledged like any other command.
        let command = CoreMessage::SetRelay {
            mode: RelayMode::Serve,
            list: crate::RelayKeys::new(vec![[7; 32]]).unwrap(),
        };
        let (sender, receiver) = mpsc::sync_channel(1);
        let queued = next_handle(requests.counter).unwrap();
        assert!(queued > request);
        requests
            .pending
            .insert(queued, outstanding(&command, Target::Caller(sender), None));
        requests
            .complete(
                ack_reply(queued, AckStatus::Queued),
                &mut desired,
                &events,
                &shared,
            )
            .unwrap();
        assert!(matches!(
            receiver.try_recv().unwrap().unwrap().message,
            SidecarMessage::Ack {
                status: AckStatus::Queued
            }
        ));
        let (sender, receiver) = mpsc::sync_channel(1);
        let next = next_handle(requests.counter).unwrap();
        assert!(next > queued);
        requests
            .pending
            .insert(next, outstanding(&command, Target::Caller(sender), None));
        assert!(
            requests
                .complete(stats_reply(next), &mut desired, &events, &shared)
                .is_err()
        );
        requests.cancel(io::ErrorKind::NotConnected);
        assert_eq!(
            receiver.try_recv().unwrap().unwrap_err().kind(),
            io::ErrorKind::NotConnected
        );
        assert!(requests.pending.is_empty());
        let mut exhausted = u64::MAX;
        assert!(next_handle(&mut exhausted).is_err());
    }

    #[test]
    fn bounded_queues_and_backoff() {
        let shared = test_shared();
        let (events, _rx) = mpsc::sync_channel(EVENT_QUEUE);
        for _ in 0..EVENT_QUEUE + 1 {
            log(&events, "fixture", &shared);
        }
        assert_eq!(shared.dropped_events.load(Ordering::Relaxed), 1);
        let sidecar = Sidecar {
            event_wake: mpsc::sync_channel(1).1,
            shared: Arc::new(shared),
            worker: None,
            identity: Identity::test(),
        };
        let pending: Vec<_> = (0..COMMAND_QUEUE)
            .map(|_| sidecar.send(CoreMessage::Stats).unwrap())
            .collect();
        assert!(
            matches!(sidecar.send(CoreMessage::Stats), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
        );
        sidecar.shared.close_admission();
        for request in pending {
            assert_eq!(
                request.receive().unwrap_err().kind(),
                io::ErrorKind::NotConnected
            );
        }
        assert!(
            matches!(sidecar.send(CoreMessage::Stats), Err(error) if error.kind() == io::ErrorKind::NotConnected)
        );
        let mut delay = INITIAL_BACKOFF;
        for seconds in [1, 2, 4, 8, 16, 32, 60, 60] {
            assert_eq!(delay, Duration::from_secs(seconds));
            delay = next_backoff(delay);
        }
    }
}
