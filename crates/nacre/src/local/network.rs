//! Direct transport for the foreground daemon (11 §§2, 4 and 7).
//!
//! One pump thread owns the supervised sidecar. It records authenticated
//! peer events and Hello records, routes Locate and Find replies to the
//! follower by peer and request number, hands peers' requests to the serving
//! owner and forwards commands, including its answers. The daemon keeps
//! manual peer keys across restarts. A peer whose Hello does not advertise
//! headers and bodies is listed but is no follow source. Kind 74 inventories
//! of pending signed items go to the relay owner (11 §2.2), which fetches,
//! checks and stages them in the bounded pool held here.
//!
//! Blind relays (11 §4 SetRelay): mode 1 dials peers directly first and
//! falls back to a relay of its list, mode 2 also relays for others under
//! local limits, mode 0 is direct only. A relay forwards end-to-end
//! encrypted Noise streams and cannot read them; the node checks everything
//! it receives either way. The list is the built-in default relays plus the
//! node's own keys, saved beside the manual peer keys. Without a saved
//! setting a node is a client.

use std::{
    collections::{BTreeMap, HashMap},
    io,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc::{self, RecvTimeoutError, TryRecvError},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use nacre_codec::{Decode, Encode, Hash};
use nacre_p2p::{
    AckStatus, Control, CoreMessage, Data, DataProtocol, Download, Find, Get, Hello, Inv, Locate,
    Message, PeerHints, PendingRequest, RelayKeys, RelayLimits, RelayMode, Route, Sidecar,
    SidecarMessage,
};
use serde::{Deserialize, Serialize};

use super::{
    codec::Value,
    manifest::schema::Code,
    private, relay,
    roots::Root,
    telemetry::{LogPosition, TransportEvent, TransportLog},
    training_host::Landing,
};
use crate::proofs::{
    Disputes, ItemLocation,
    sync::{self, Peer},
};

const PEERS_FILE: &str = "peers.json";
const PEERS_BYTES: u64 = 16 * 1024;
const RELAY_FILE: &str = "relay.json";
const RELAY_BYTES: u64 = 16 * 1024;
/// The sidecar keeps at most this many explicit peers (11 §4 AddPeer).
pub(super) const MANUAL_PEERS: usize = 64;
/// Bound the resident table of keys observed since startup.
const KNOWN_PEERS: usize = 1024;
const POLL: Duration = Duration::from_millis(20);
const ACK_WAIT: Duration = Duration::from_secs(10);
/// Attempts to bring a replacement child to the current relay setting.
const RELAY_REPLAYS: u32 = 5;
const RELAY_REPLAY_PAUSE: Duration = Duration::from_secs(1);
const SLICE: Duration = Duration::from_millis(50);
/// Owner copies the follower fetches: headers and bodies (11 §6).
const SOURCE_KINDS: [u8; 2] = [5, 6];
/// Peer requests queued for the serving owner. Later ones are dropped and
/// the peer retries after its own timeout.
const INBOUND: usize = 64;
/// Bound the acknowledged relay index for this running daemon.
const RELAYED_DISPUTES: usize = 4096;

/// A peer's request for the serving owner, bound to the child generation
/// that authenticated the peer.
pub(super) enum Inbound {
    Locate {
        generation: u64,
        peer: Hash,
        query: Locate,
    },
    Find {
        generation: u64,
        peer: Hash,
        query: Find,
    },
    Get {
        generation: u64,
        peer: Hash,
        get: Get,
        /// The ServeRequest that the answer echoes.
        request: SidecarMessage,
    },
}

/// One row of `node/peers` and `node/relay-status`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct PeerView {
    pub(super) key: Hash,
    pub(super) up: bool,
    pub(super) via_relay: bool,
    /// The domain of the Hello this child authenticated for the peer.
    pub(super) domain: Option<Domain>,
    /// A follow source on the current child: connected, with an
    /// authenticated Hello that advertises headers and bodies.
    pub(super) usable: bool,
}

/// The protocol and data domain pinned by a Hello.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Domain {
    pub(super) protocol: DataProtocol,
    pub(super) route: Route,
    pub(super) split: Option<Hash>,
}

impl Domain {
    fn of(hello: &Hello) -> Self {
        Self {
            protocol: hello.protocol,
            route: hello.route,
            split: hello.split,
        }
    }
}

/// The local end of `node/transport`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct LocalView {
    /// A transport child is supervised.
    pub(super) running: bool,
    /// The public swarm key peers authenticate for this node.
    pub(super) key: Option<Hash>,
    /// The checked domain this node offers in its Hello.
    pub(super) domain: Option<Domain>,
}

/// Transport counts for checked status.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct Summary {
    pub(super) transport: bool,
    pub(super) known: usize,
    pub(super) up: usize,
    pub(super) usable: usize,
    pub(super) losses: u64,
}

/// A live transport with at least one usable peer, as the miner's readiness
/// binds it. A lost usable peer or a replaced transport child changes it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Link {
    generation: u64,
    usable_losses: u64,
}

#[derive(Clone, Default)]
struct Entry {
    up: bool,
    seen_up: bool,
    via_relay: bool,
    manual: bool,
    /// Encoded Hello and the child generation that authenticated it.
    hello: Option<(u64, Vec<u8>)>,
    /// Whether that Hello advertises the owner copies the follower fetches.
    source: bool,
    /// Whether that Hello advertises pending signed items (11 §2.2).
    relays: bool,
}

#[derive(Default)]
struct State {
    peers: BTreeMap<Hash, Entry>,
    /// Changes on every visible table change. Page cursors bind to it.
    revision: u64,
    losses: u64,
    /// Lost connections of peers that were usable follow sources.
    usable_losses: u64,
    replies: HashMap<(Hash, u64), mpsc::SyncSender<Control>>,
    running: bool,
    logs: TransportLog,
}

impl State {
    fn touch(&mut self) {
        self.revision = self.revision.wrapping_add(1);
    }

    fn entry(&mut self, key: Hash) -> &mut Entry {
        if !self.peers.contains_key(&key) && self.peers.len() >= KNOWN_PEERS {
            // Forget the oldest disconnected key that the operator did not add.
            if let Some(stale) = self
                .peers
                .iter()
                .find(|(_, entry)| !entry.up && !entry.manual)
                .map(|(key, _)| *key)
            {
                self.peers.remove(&stale);
            }
        }
        self.peers.entry(key).or_default()
    }

    fn disconnect_all(&mut self) {
        for entry in self.peers.values_mut() {
            if entry.up {
                self.losses = self.losses.saturating_add(1);
            }
            entry.up = false;
            entry.via_relay = false;
            entry.hello = None;
        }
        self.replies.clear();
        self.touch();
    }

    fn manual(&self) -> Vec<Hash> {
        self.peers
            .iter()
            .filter(|(_, entry)| entry.manual)
            .map(|(key, _)| *key)
            .collect()
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Saved {
    version: u32,
    peers: Vec<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SavedRelay {
    version: u32,
    mode: u8,
    keys: Vec<String>,
}

/// A node's blind relay mode and its own relay keys. The built-in default
/// relays are not saved: a release can replace them.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct RelaySetting {
    pub(super) mode: RelayMode,
    pub(super) keys: Vec<Hash>,
}

impl Default for RelaySetting {
    /// A node without a saved setting, including one saved before relays
    /// existed, is a client of the built-in relays.
    fn default() -> Self {
        Self {
            mode: RelayMode::Client,
            keys: Vec::new(),
        }
    }
}

impl RelaySetting {
    /// The setting saved in the private follow directory, or the default.
    /// A damaged record is `InvalidData`.
    pub(super) fn saved(data: &Root) -> io::Result<Self> {
        let root = data.follow()?;
        private::check_private_dir(&root)?;
        let raw = match private::read(&root, RELAY_FILE, RELAY_BYTES) {
            Ok(raw) => raw,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(error) => return Err(error),
        };
        let saved: SavedRelay = serde_json::from_slice(&raw)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        let mode = match saved.mode {
            0 => RelayMode::Direct,
            1 => RelayMode::Client,
            2 => RelayMode::Serve,
            _ => return Err(io::ErrorKind::InvalidData.into()),
        };
        let keys = saved
            .keys
            .iter()
            .map(|text| {
                parse_key(text)
                    .filter(|key| *key != [0; 32])
                    .ok_or(io::ErrorKind::InvalidData.into())
            })
            .collect::<io::Result<Vec<_>>>()?;
        let setting = Self { mode, keys };
        if saved.version != 1 || setting.own_keys_exceed() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(setting)
    }

    /// This run's setting: `nacre node start --relay` serves for the run.
    pub(super) fn for_run(self, serve: bool) -> Self {
        if serve {
            Self {
                mode: RelayMode::Serve,
                ..self
            }
        } else {
            self
        }
    }

    /// The relays this node may use: the built-in list, then its own keys,
    /// each once. None in direct mode.
    pub(super) fn list(&self) -> Vec<Hash> {
        if self.mode == RelayMode::Direct {
            return Vec::new();
        }
        let mut list = crate::default_relays::keys();
        for key in &self.keys {
            if !list.contains(key) {
                list.push(*key);
            }
        }
        list
    }

    fn own_keys_exceed(&self) -> bool {
        let builtin = crate::default_relays::keys();
        self.keys
            .iter()
            .filter(|key| !builtin.contains(key))
            .count()
            + builtin.len()
            > nacre_p2p::relay::MAX_RELAYS
    }

    /// The sidecar launch fields for this setting.
    pub(super) fn configure(&self, config: &mut nacre_p2p::SidecarConfig, limits: RelayLimits) {
        config.relay_mode = self.mode;
        config.relays = self.list();
        config.relay_limits = limits;
    }

    fn mode_number(&self) -> u8 {
        match self.mode {
            RelayMode::Direct => 0,
            RelayMode::Client => 1,
            RelayMode::Serve => 2,
        }
    }

    fn message(&self) -> Option<CoreMessage> {
        Some(CoreMessage::SetRelay {
            mode: self.mode,
            list: RelayKeys::new(self.list()).ok()?,
        })
    }
}

/// The relay mode, the number of relays it may use and the connected peers
/// reached through a relay.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct Relaying {
    pub(super) mode: u8,
    pub(super) relays: usize,
    pub(super) relayed: usize,
}

enum Command {
    Send(CoreMessage, mpsc::SyncSender<io::Result<PendingRequest>>),
    Ancestry(CoreMessage, mpsc::SyncSender<io::Result<PendingRequest>>),
    Invalid(Hash),
    TransportReady(mpsc::SyncSender<bool>),
    /// A Page or Found answer to a peer's request.
    Reply {
        generation: u64,
        message: CoreMessage,
    },
    /// Data for one ServeRequest.
    Serve {
        generation: u64,
        request: SidecarMessage,
        data: Data,
    },
    /// The relay mode and list a replacement child starts with.
    RelayLaunch(RelayMode, Vec<Hash>),
}

struct Shared {
    /// The data root. Its private `follow` directory is opened per use, so
    /// the daemon holds no extra descriptor for this owner.
    data: Root,
    local: Mutex<Option<Hello>>,
    /// The public swarm key of the attached transport. Only the public key
    /// is kept: the transport owns its seed.
    local_key: Mutex<Option<Hash>>,
    state: Mutex<State>,
    /// This run's blind relay setting, sent again to a replacement child.
    relay_setting: Mutex<RelaySetting>,
    /// Held across one relay change or replay: the child applies them in
    /// the order the setting changes.
    relay_change: Mutex<()>,
    commands: Mutex<Option<mpsc::Sender<Command>>>,
    /// Peer requests for the serving owner, once it runs.
    inbound: Mutex<Option<mpsc::SyncSender<Inbound>>>,
    relayed_disputes: Mutex<BTreeMap<Hash, ItemLocation>>,
    /// Pending signed items staged for relay and inclusion (11 §2.2).
    relay: Mutex<relay::Pool>,
    /// Peers' kind 74 inventories for the relay owner, once it runs.
    offers: Mutex<Option<mpsc::SyncSender<(u64, Hash, Inv)>>>,
    generation: AtomicU64,
    stop: AtomicBool,
    worker: Mutex<Option<JoinHandle<()>>>,
    /// The transport child's shutdown reply, for the Windows run result.
    #[cfg(windows)]
    shutdown: Mutex<Option<io::Result<()>>>,
}

/// A shared handle to the daemon's transport.
#[derive(Clone)]
pub(super) struct Network(Arc<Shared>);

impl Network {
    /// An owner with no transport and no saved keys loaded yet.
    pub(super) fn open(data: Root) -> Self {
        Self(Arc::new(Shared {
            data,
            local: Mutex::new(None),
            local_key: Mutex::new(None),
            state: Mutex::new(State::default()),
            relay_setting: Mutex::new(RelaySetting::default()),
            relay_change: Mutex::new(()),
            commands: Mutex::new(None),
            inbound: Mutex::new(None),
            relayed_disputes: Mutex::new(BTreeMap::new()),
            relay: Mutex::new(relay::Pool::default()),
            offers: Mutex::new(None),
            generation: AtomicU64::new(0),
            stop: AtomicBool::new(false),
            worker: Mutex::new(None),
            #[cfg(windows)]
            shutdown: Mutex::new(None),
        }))
    }

    pub(super) fn record(&self, event: TransportEvent) {
        lock(&self.0.state).logs.record(event);
    }

    pub(super) fn logs(
        &self,
        principal: Option<Hash>,
        limit: u32,
        after: LogPosition,
    ) -> Result<(Vec<Value>, LogPosition), Code> {
        lock(&self.0.state).logs.page(principal, limit, after)
    }

    /// Load the saved manual keys. Without a transport they stay listed as
    /// disconnected and every transport effect is unavailable. A damaged
    /// record is `InvalidData`.
    pub(super) fn load(&self) -> io::Result<()> {
        let root = self.0.data.follow()?;
        private::check_private_dir(&root)?;
        let saved = match private::read(&root, PEERS_FILE, PEERS_BYTES) {
            Ok(raw) => {
                let saved: Saved = serde_json::from_slice(&raw)
                    .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
                if saved.version != 1 || saved.peers.len() > MANUAL_PEERS {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                saved
                    .peers
                    .iter()
                    .map(|text| parse_key(text).ok_or(io::ErrorKind::InvalidData.into()))
                    .collect::<io::Result<Vec<_>>>()?
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(error) => return Err(error),
        };
        let mut state = lock(&self.0.state);
        for key in saved {
            state.entry(key).manual = true;
        }
        state.touch();
        Ok(())
    }

    /// Hand the started sidecar to the pump and redial the saved keys.
    pub(super) fn attach(&self, sidecar: Sidecar, local: Hello) -> io::Result<()> {
        let (send, receive) = mpsc::channel();
        *lock(&self.0.local) = Some(local);
        *lock(&self.0.local_key) = sidecar.swarm_key().ok();
        self.0
            .generation
            .store(sidecar.generation(), Ordering::Release);
        lock(&self.0.state).running = true;
        *lock(&self.0.commands) = Some(send);
        let shared = Arc::clone(&self.0);
        let worker = thread::Builder::new()
            .name("nacre-network".into())
            .spawn(move || pump(sidecar, &shared, &receive))?;
        *lock(&self.0.worker) = Some(worker);
        let manual = lock(&self.0.state).manual();
        for key in manual {
            // A refused redial leaves the key listed and disconnected.
            let _ = self.ack(CoreMessage::AddPeer { key });
        }
        Ok(())
    }

    /// Stop the pump and reap the sidecar. Repeated calls are harmless.
    /// The serving owner observes the closed request queue.
    pub(super) fn shutdown(&self) {
        self.0.stop.store(true, Ordering::Release);
        lock(&self.0.commands).take();
        lock(&self.0.inbound).take();
        lock(&self.0.offers).take();
        if let Some(worker) = lock(&self.0.worker).take() {
            let _ = worker.join();
        }
    }

    /// The transport child's reply to its shutdown, once the worker ended.
    #[cfg(windows)]
    pub(super) fn sidecar_shutdown(&self) -> io::Result<()> {
        lock(&self.0.shutdown).take().unwrap_or(Ok(()))
    }

    pub(super) fn local(&self) -> Option<Hello> {
        lock(&self.0.local).clone()
    }

    /// The local transport key and the domain this node offers.
    pub(super) fn local_view(&self) -> LocalView {
        let running = lock(&self.0.state).running;
        LocalView {
            running,
            key: *lock(&self.0.local_key),
            domain: self.local().as_ref().map(Domain::of),
        }
    }

    /// Every known key with its current state, ordered by key. The domain
    /// and the usable flag come from the Hello this child authenticated:
    /// a restarted child or a redial reports them again only after the
    /// peer's next Hello.
    pub(super) fn peers(&self) -> (u64, Vec<PeerView>) {
        let local = self.local();
        let generation = self.generation();
        let state = lock(&self.0.state);
        let peers = state
            .peers
            .iter()
            .map(|(key, entry)| {
                let hello = entry
                    .hello
                    .as_ref()
                    .filter(|(seen, _)| entry.up && *seen == generation)
                    .and_then(|(_, raw)| Hello::decode_exact(raw).ok());
                let usable = entry.up
                    && local.as_ref().is_some_and(|local| {
                        usable_hello(entry, generation)
                            .is_some_and(|raw| Peer::new(local, raw, *key, generation).is_ok())
                    });
                PeerView {
                    key: *key,
                    up: entry.up,
                    via_relay: entry.via_relay,
                    domain: hello.as_ref().map(Domain::of),
                    usable,
                }
            })
            .collect();
        (state.revision, peers)
    }

    /// Live connections only, with their direct or relayed path.
    pub(super) fn connections(&self) -> (u64, Vec<PeerView>) {
        let (revision, mut peers) = self.peers();
        peers.retain(|peer| peer.up);
        (revision, peers)
    }

    /// [`Self::connections`] with the relaying counts of the same rows, so
    /// that a relay status page never contradicts its own count.
    pub(super) fn connections_relaying(&self) -> (u64, Vec<PeerView>, Relaying) {
        let (revision, peers) = self.connections();
        let relayed = peers.iter().filter(|peer| peer.via_relay).count();
        (revision, peers, self.relaying_with(relayed))
    }

    pub(super) fn summary(&self) -> Summary {
        let generation = self.generation();
        let state = lock(&self.0.state);
        Summary {
            transport: state.running,
            known: state.peers.len(),
            up: state.peers.values().filter(|entry| entry.up).count(),
            usable: state
                .peers
                .values()
                .filter(|entry| entry.up && usable_hello(entry, generation).is_some())
                .count(),
            losses: state.losses,
        }
    }

    /// The current link while the transport runs and at least one connected
    /// peer is usable, or `None`.
    pub(super) fn link(&self) -> Option<Link> {
        let generation = self.generation();
        let state = lock(&self.0.state);
        let usable = state
            .peers
            .values()
            .any(|entry| entry.up && usable_hello(entry, generation).is_some());
        (state.running && usable).then_some(Link {
            generation,
            usable_losses: state.usable_losses,
        })
    }

    /// Whether `link` still holds: the same child, no usable peer lost since
    /// and a usable peer.
    pub(super) fn holds(&self, link: Link) -> bool {
        self.link() == Some(link)
    }

    /// Connected peers whose Hello matches the checked domain on the current
    /// child generation, ordered by key.
    pub(super) fn usable(&self) -> Vec<Peer> {
        let Some(local) = self.local() else {
            return Vec::new();
        };
        let generation = self.generation();
        let state = lock(&self.0.state);
        state
            .peers
            .iter()
            .filter(|(_, entry)| entry.up)
            .filter_map(|(key, entry)| {
                let hello = usable_hello(entry, generation)?;
                Peer::new(&local, hello, *key, generation).ok()
            })
            .collect()
    }

    /// AddPeer for an 11 transport key. The key is saved only after the
    /// sidecar queued the dial.
    pub(super) fn add_peer(&self, key: Hash) -> Result<bool, Code> {
        if key == [0; 32] {
            return Err(Code::InvalidArgument);
        }
        {
            let state = lock(&self.0.state);
            if !state.running {
                return Err(Code::Unavailable);
            }
            if !state.peers.get(&key).is_some_and(|entry| entry.manual)
                && state.manual().len() >= MANUAL_PEERS
            {
                return Err(Code::LimitExceeded);
            }
        }
        match self.ack(CoreMessage::AddPeer { key })? {
            AckStatus::Queued => {}
            AckStatus::Refused => return Ok(false),
            AckStatus::Unavailable => return Err(Code::Unavailable),
        }
        let saved = {
            let mut state = lock(&self.0.state);
            let entry = state.entry(key);
            let added = !entry.manual;
            entry.manual = true;
            if added {
                state.touch();
            }
            state.manual()
        };
        let saved = Saved {
            version: 1,
            peers: saved.iter().map(hex).collect(),
        };
        let raw = serde_json::to_vec(&saved).map_err(|_| Code::Internal)?;
        self.0
            .data
            .follow()
            .and_then(|root| private::replace(&root, PEERS_FILE, &raw))
            .map_err(|_| Code::Unavailable)?;
        Ok(true)
    }

    /// Record the relay setting this run launched its transport with.
    pub(super) fn use_relay(&self, setting: RelaySetting) {
        *lock(&self.0.relay_setting) = setting;
    }

    /// The relay setting in force.
    pub(super) fn relay_setting(&self) -> RelaySetting {
        lock(&self.0.relay_setting).clone()
    }

    /// The relay mode, list size and connected peers reached through a relay.
    pub(super) fn relaying(&self) -> Relaying {
        let relayed = lock(&self.0.state)
            .peers
            .values()
            .filter(|entry| entry.up && entry.via_relay)
            .count();
        self.relaying_with(relayed)
    }

    /// The relaying counts with this number of relayed peers. The node's
    /// own transport key is no relay it can use: the child drops it.
    fn relaying_with(&self, relayed: usize) -> Relaying {
        let setting = self.relay_setting();
        let own = *lock(&self.0.local_key);
        Relaying {
            mode: setting.mode_number(),
            relays: setting
                .list()
                .iter()
                .filter(|key| Some(**key) != own)
                .count(),
            relayed,
        }
    }

    /// SetRelay with this node's own keys: mode 0 direct only, 1 client,
    /// 2 client and relay. The sidecar receives the built-in relays plus
    /// these keys. The setting is saved only after the sidecar queued it.
    pub(super) fn set_relay(&self, mode: RelayMode, keys: Vec<Hash>) -> Result<bool, Code> {
        if keys.contains(&[0; 32]) {
            return Err(Code::InvalidArgument);
        }
        let mut own = Vec::new();
        for key in keys {
            if !own.contains(&key) {
                own.push(key);
            }
        }
        let setting = RelaySetting { mode, keys: own };
        if setting.own_keys_exceed() {
            return Err(Code::LimitExceeded);
        }
        let message = setting.message().ok_or(Code::LimitExceeded)?;
        let _change = lock(&self.0.relay_change);
        if !lock(&self.0.state).running {
            return Err(Code::Unavailable);
        }
        let saved = SavedRelay {
            version: 1,
            mode: setting.mode_number(),
            keys: setting.keys.iter().map(hex).collect(),
        };
        let raw = serde_json::to_vec(&saved).map_err(|_| Code::Internal)?;
        match self.ack(message)? {
            AckStatus::Queued => {}
            AckStatus::Refused => return Ok(false),
            AckStatus::Unavailable => return Err(Code::Unavailable),
        }
        // The child runs the new setting now. One that cannot be saved is
        // taken back: the previous setting runs, stays saved and in force.
        let written = self
            .0
            .data
            .follow()
            .and_then(|root| private::replace(&root, RELAY_FILE, &raw));
        if written.is_err() {
            if let Some(previous) = self.relay_setting().message() {
                let _ = self.ack(previous);
            }
            return Err(Code::Unavailable);
        }
        *lock(&self.0.relay_setting) = setting.clone();
        // A replacement child starts with this setting, not the first launch's.
        let _ = self.command(Command::RelayLaunch(setting.mode, setting.list()));
        Ok(true)
    }

    /// Broadcast a coordinator-admitted mismatch once. A failed sidecar
    /// acknowledgement leaves the proof available for a retry.
    pub(super) fn relay_dispute(&self, proof: &[u8]) -> Result<Hash, Code> {
        use nacre_p2p::message::MAX_BODY;

        let route = self.local().ok_or(Code::Unavailable)?.route;
        let relay = Disputes::new(route).map_err(|_| Code::Internal)?;
        let inv = relay.inventory(proof).map_err(|_| Code::Unverified)?;
        let location = ItemLocation::read(proof).map_err(|_| Code::Unverified)?;
        let mut relayed = lock(&self.0.relayed_disputes);
        if relayed.contains_key(&inv.id) {
            return Ok(inv.id);
        }
        if relayed.len() >= RELAYED_DISPUTES {
            return Err(Code::LimitExceeded);
        }
        let message = relay
            .reply(inv, proof, MAX_BODY, MAX_BODY)
            .map_err(|_| Code::Unverified)?;
        if self.ack(CoreMessage::Join {
            channel: relay.channel().clone(),
        })? != AckStatus::Queued
            || self.ack(message)? != AckStatus::Queued
        {
            return Err(Code::Unavailable);
        }
        relayed.insert(inv.id, location);
        Ok(inv.id)
    }

    pub(super) fn relayed_dispute(&self, id: Hash) -> Option<ItemLocation> {
        lock(&self.0.relayed_disputes).get(&id).copied()
    }

    /// A transport on `local` whose child never answers: a relay reaches
    /// adjudication, then its acknowledgement is unavailable.
    #[cfg(all(test, unix))]
    pub(super) fn test_local(&self, local: Hello) {
        *lock(&self.0.local) = Some(local);
    }

    /// A transport on `local` with one connected `peer` whose `hello` the
    /// child delivered, as a running sidecar reports a usable source.
    #[cfg(all(test, unix))]
    pub(super) fn test_source(&self, local: Hello, peer: Hash, hello: Hello) {
        let route = local.route;
        *lock(&self.0.local) = Some(local);
        let generation = 1;
        self.0.generation.store(generation, Ordering::Release);
        let up = SidecarMessage::PeerEvent {
            peer,
            up: true,
            via_relay: false,
        };
        observe(&self.0, generation, up);
        let packet = Control::Hello(hello);
        let message = SidecarMessage::ReceiveControl {
            route,
            peer,
            packet,
        };
        observe(&self.0, generation, message);
    }

    /// Mark the transport as running, as an attached child does.
    #[cfg(all(test, unix))]
    pub(super) fn test_running(&self) {
        lock(&self.0.state).running = true;
    }

    /// Deliver a connection event for `peer` from the current child. A
    /// reconnected peer is usable again once `hello` arrives.
    #[cfg(all(test, unix))]
    pub(super) fn test_peer(&self, peer: Hash, hello: Option<Hello>) {
        let generation = self.generation();
        let up = SidecarMessage::PeerEvent {
            peer,
            up: hello.is_some(),
            via_relay: false,
        };
        observe(&self.0, generation, up);
        if let (Some(hello), Some(local)) = (hello, self.local()) {
            let message = SidecarMessage::ReceiveControl {
                route: local.route,
                peer,
                packet: Control::Hello(hello),
            };
            observe(&self.0, generation, message);
        }
    }

    /// Record `proof` as acknowledged, as a queued kind-70 publication does.
    #[cfg(all(test, unix))]
    pub(super) fn test_relayed(&self, proof: &[u8]) -> Hash {
        let route = self.local().expect("a local transport").route;
        let inv = Disputes::new(route).unwrap().inventory(proof).unwrap();
        let location = ItemLocation::read(proof).unwrap();
        lock(&self.0.relayed_disputes).insert(inv.id, location);
        inv.id
    }

    /// A transport whose child never answers, counting every command it is
    /// handed. Each command is dropped, so a sender sees it unavailable.
    #[cfg(all(test, unix))]
    pub(super) fn test_probe(&self) -> Arc<std::sync::atomic::AtomicUsize> {
        let (send, receive) = mpsc::channel();
        *lock(&self.0.commands) = Some(send);
        let sent = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = Arc::clone(&sent);
        thread::spawn(move || {
            for _command in receive {
                count.fetch_add(1, Ordering::SeqCst);
            }
        });
        sent
    }

    /// A running transport whose child answers every command with `status`.
    /// The returned receiver sees each command it answered.
    #[cfg(test)]
    pub(super) fn test_answering(&self, status: AckStatus) -> mpsc::Receiver<CoreMessage> {
        self.test_relaunching(status).0
    }

    /// [`Self::test_answering`], also seeing each relay setting handed on
    /// for a replacement child.
    #[cfg(test)]
    pub(super) fn test_relaunching(
        &self,
        status: AckStatus,
    ) -> (
        mpsc::Receiver<CoreMessage>,
        mpsc::Receiver<(RelayMode, Vec<Hash>)>,
    ) {
        let (send, receive) = mpsc::channel();
        let (seen, observed) = mpsc::channel();
        let (relaunch, relaunched) = mpsc::channel();
        *lock(&self.0.commands) = Some(send);
        lock(&self.0.state).running = true;
        thread::spawn(move || {
            for command in receive {
                match command {
                    Command::Send(message, reply) => {
                        let _ = seen.send(message);
                        let _ = reply.send(Ok(PendingRequest::answered(Ok(Message {
                            request: 1,
                            message: SidecarMessage::Ack { status },
                        }))));
                    }
                    Command::RelayLaunch(mode, list) => {
                        let _ = relaunch.send((mode, list));
                    }
                    _ => {}
                }
            }
        });
        (observed, relaunched)
    }

    /// The bounded pool of pending signed items (11 §2.2).
    pub(super) fn relay_pool(&self) -> MutexGuard<'_, relay::Pool> {
        lock(&self.0.relay)
    }

    /// The relayed transactions and commitments the producer tries at `next`.
    pub(super) fn relayed(&self, next: u64) -> relay::Relayed {
        self.relay_pool().relayed(next)
    }

    /// The relayed openings landing at `next`, once per parent.
    pub(super) fn relayed_openings(
        &self,
        pin: &nacre_order::node::ReadPin<'_>,
        next: u64,
    ) -> Vec<Landing> {
        self.relay_pool().openings(pin.at().block_id, next)
    }

    /// Relay counts while a transport runs.
    pub(super) fn relay_counts(&self) -> Option<relay::Counts> {
        let running = lock(&self.0.state).running;
        running.then(|| self.relay_pool().counts())
    }

    /// Hand peers' kind 74 inventories to the relay owner from now on.
    pub(super) fn offers(&self) -> mpsc::Receiver<(u64, Hash, Inv)> {
        let (send, receive) = mpsc::sync_channel(relay::OFFERS);
        *lock(&self.0.offers) = Some(send);
        receive
    }

    /// The child generation that authenticates the current peers.
    pub(super) fn current_generation(&self) -> u64 {
        self.generation()
    }

    /// Connected peers whose Hello on the current child advertises pending
    /// signed items, with that generation.
    pub(super) fn relay_peers(&self) -> (u64, Vec<Hash>) {
        let generation = self.generation();
        let state = lock(&self.0.state);
        let peers = state
            .peers
            .iter()
            .filter(|(_, entry)| {
                entry.up
                    && entry.relays
                    && entry
                        .hello
                        .as_ref()
                        .is_some_and(|(seen, _)| *seen == generation)
            })
            .map(|(key, _)| *key)
            .collect();
        (generation, peers)
    }

    /// Announce one staged item to `peer`, unless its child was replaced.
    pub(super) fn announce_pending(&self, generation: u64, peer: Hash, id: Hash, length: u64) {
        let Some(route) = self.local().map(|local| local.route) else {
            return;
        };
        let packet = Control::Inv(Inv {
            net: route.net,
            kind: relay::KIND,
            id,
            length,
        });
        let message = CoreMessage::SendControl {
            route,
            peer,
            packet,
        };
        let _ = self.command(Command::Reply {
            generation,
            message,
        });
    }

    /// Count one copy from `peer` that its owner confirmed invalid, under
    /// the existing peer exclusion rule (11 Parameters, Ban).
    pub(super) fn invalid_copy(&self, peer: Hash) {
        let _ = self.command(Command::Invalid(peer));
    }

    /// Fetch every part of an announced pending item from `peer` and check
    /// the bytes against its locator and length.
    pub(super) fn fetch_pending(
        &self,
        key: Hash,
        inv: Inv,
        timeout: Duration,
    ) -> Result<Vec<u8>, relay::Fetch> {
        let local = self.local().ok_or(relay::Fetch::Absent)?;
        let generation = self.generation();
        let hello = {
            let state = lock(&self.0.state);
            state
                .peers
                .get(&key)
                .filter(|entry| entry.up && entry.relays)
                .and_then(|entry| entry.hello.clone())
                .filter(|(seen, _)| *seen == generation)
                .map(|(_, raw)| raw)
        }
        .ok_or(relay::Fetch::Absent)?;
        let peer = Peer::new(&local, &hello, key, generation).map_err(|_| relay::Fetch::Absent)?;
        let mut download = Download::new(
            local.route,
            key,
            relay::KIND,
            inv.id,
            Some(inv.length),
            nacre_p2p::gossip::PENDING_BYTES,
        )
        .map_err(|_| relay::Fetch::Invalid)?;
        let mut wire = self.wire(timeout);
        let mut request = 0u64;
        while let Some(offset) = download.missing() {
            request += 1;
            let get = download
                .get(request, offset)
                .map_err(|_| relay::Fetch::Invalid)?;
            let reply =
                sync::Wire::fetch(&mut wire, peer, get).map_err(|_| relay::Fetch::Absent)?;
            match &reply {
                SidecarMessage::FetchResult { data, .. } if data.content.is_some() => {}
                _ => return Err(relay::Fetch::Absent),
            }
            download
                .accept(get, reply)
                .map_err(|_| relay::Fetch::Invalid)?;
        }
        let bytes = download
            .finish()
            .map_err(|_| relay::Fetch::Invalid)?
            .ok_or(relay::Fetch::Absent)?;
        if relay::locator(&bytes) != inv.id {
            return Err(relay::Fetch::Invalid);
        }
        Ok(bytes)
    }

    /// Hand peers' Locate, Find and Get requests to the serving owner from
    /// now on. A full queue drops a request: the peer retries.
    pub(super) fn inbound(&self) -> mpsc::Receiver<Inbound> {
        let (send, receive) = mpsc::sync_channel(INBOUND);
        *lock(&self.0.inbound) = Some(send);
        receive
    }

    /// Check the current child's transport with the serving owner installed.
    /// The pump itself stays up while the supervisor restarts a child.
    pub(super) fn serving(&self) -> bool {
        if lock(&self.0.inbound).is_none() {
            return false;
        }
        let (send, receive) = mpsc::sync_channel(1);
        self.command(Command::TransportReady(send)).is_ok()
            && receive.recv_timeout(Duration::from_secs(1)) == Ok(true)
    }

    /// Send a Page or Found answer, unless the child that delivered the
    /// request has since been replaced.
    pub(super) fn reply(&self, generation: u64, peer: Hash, packet: Control) {
        let Some(route) = self.local().map(|local| local.route) else {
            return;
        };
        let message = CoreMessage::SendControl {
            route,
            peer,
            packet,
        };
        let _ = self.command(Command::Reply {
            generation,
            message,
        });
    }

    /// Answer one ServeRequest from the child that delivered it.
    pub(super) fn serve(&self, generation: u64, request: SidecarMessage, data: Data) {
        let _ = self.command(Command::Serve {
            generation,
            request,
            data,
        });
    }

    /// The follower's transport, bounded by `timeout` per exchange.
    pub(super) fn wire(&self, timeout: Duration) -> Wire<'_> {
        Wire {
            network: self,
            timeout,
        }
    }

    fn generation(&self) -> u64 {
        self.0.generation.load(Ordering::Acquire)
    }

    fn command(&self, command: Command) -> io::Result<()> {
        lock(&self.0.commands)
            .as_ref()
            .ok_or_else(closed)?
            .send(command)
            .map_err(|_| closed())
    }

    fn request(&self, message: CoreMessage, ancestry: bool) -> io::Result<PendingRequest> {
        let (send, receive) = mpsc::sync_channel(1);
        self.command(if ancestry {
            Command::Ancestry(message, send)
        } else {
            Command::Send(message, send)
        })?;
        receive.recv().map_err(|_| closed())?
    }

    fn ack(&self, message: CoreMessage) -> Result<AckStatus, Code> {
        let pending = self
            .request(message, false)
            .map_err(|_| Code::Unavailable)?;
        match pending.receive_timeout(ACK_WAIT) {
            Ok(Ok(Message {
                message: SidecarMessage::Ack { status },
                ..
            })) => Ok(status),
            Ok(Ok(_)) => Err(Code::Internal),
            Ok(Err(_)) | Err(_) => Err(Code::Unavailable),
        }
    }
}

/// The Hello of a follow source on the current child. A peer without the
/// owner-copy capability is no source.
fn usable_hello(entry: &Entry, generation: u64) -> Option<&[u8]> {
    entry
        .hello
        .as_ref()
        .filter(|(seen, _)| *seen == generation && entry.source)
        .map(|(_, hello)| hello.as_slice())
}

/// Send the current relay setting to a replacement child once any change
/// in progress ended, until the child applied it or was itself replaced.
fn replay_relay(shared: &Arc<Shared>, generation: u64) {
    let network = Network(Arc::clone(shared));
    let _ = thread::Builder::new()
        .name("nacre-relay-replay".into())
        .spawn(move || {
            for attempt in 0..RELAY_REPLAYS {
                if attempt > 0 {
                    thread::sleep(RELAY_REPLAY_PAUSE);
                }
                let _change = lock(&network.0.relay_change);
                if network.0.stop.load(Ordering::Acquire) || network.generation() != generation {
                    return;
                }
                let Some(message) = network.relay_setting().message() else {
                    return;
                };
                if let Ok(AckStatus::Queued | AckStatus::Refused) = network.ack(message) {
                    return;
                }
            }
        });
}

/// No peer stays connected while no child runs: forget every connection
/// once the child is lost, without waiting for its replacement.
fn track_child(shared: &Shared, running: bool, was_running: &mut bool) {
    if *was_running && !running {
        lock(&shared.state).disconnect_all();
    }
    *was_running = running;
}

fn pump(sidecar: Sidecar, shared: &Arc<Shared>, commands: &mpsc::Receiver<Command>) {
    let mut generation = sidecar.generation();
    let mut child = true;
    'run: while !shared.stop.load(Ordering::Acquire) {
        loop {
            match commands.try_recv() {
                Ok(Command::Send(message, reply)) => {
                    let _ = reply.send(sidecar.send(message));
                }
                Ok(Command::Ancestry(message, reply)) => {
                    let _ = reply.send(sidecar.fetch_checked_ancestry(message));
                }
                Ok(Command::Invalid(peer)) => sidecar.record_invalid_copy(peer),
                Ok(Command::TransportReady(reply)) => {
                    let _ = reply.send(sidecar.transport_ready());
                }
                Ok(Command::Reply {
                    generation: from,
                    message,
                }) => {
                    // The answer completes the peer's request. Its Ack only
                    // reports whether the child queued it.
                    if from == sidecar.generation() {
                        let _ = sidecar.send(message);
                    }
                }
                Ok(Command::Serve {
                    generation: from,
                    request,
                    data,
                }) => {
                    if from == sidecar.generation() {
                        let _ = sidecar.serve(&request, data);
                    }
                }
                Ok(Command::RelayLaunch(mode, list)) => {
                    let _ = sidecar.set_relay_launch(mode, list);
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => break 'run,
            }
        }
        track_child(shared, sidecar.child_running(), &mut child);
        let current = sidecar.generation();
        if current != generation {
            // A replacement child authenticates every peer again, under the
            // identity it loaded.
            generation = current;
            *lock(&shared.local_key) = sidecar.swarm_key().ok();
            shared.generation.store(current, Ordering::Release);
            {
                let mut state = lock(&shared.state);
                state.disconnect_all();
                state.logs.record(TransportEvent::Restarted);
            }
            // The replacement child may have launched before the latest
            // change reached the supervisor.
            replay_relay(shared, current);
        }
        match sidecar.receive_timeout(POLL) {
            Ok(message) => observe(shared, generation, message),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }
    {
        let mut state = lock(&shared.state);
        state.disconnect_all();
        state.running = false;
    }
    lock(&shared.commands).take();
    lock(&shared.inbound).take();
    lock(&shared.offers).take();
    // A Unix run ignores the child's shutdown reply. A Windows run reports
    // it, as the earlier foreground daemon did.
    let shutdown = sidecar.shutdown();
    #[cfg(windows)]
    {
        *lock(&shared.shutdown) = Some(shutdown);
    }
    #[cfg(unix)]
    let _ = shutdown;
}

fn observe(shared: &Shared, generation: u64, message: SidecarMessage) {
    let mut state = lock(&shared.state);
    if let SidecarMessage::ServeRequest {
        route, peer, get, ..
    } = &message
    {
        let (peer, get) = (*peer, *get);
        if authenticated(shared, &state, generation, *route, peer) {
            forward(
                shared,
                Inbound::Get {
                    generation,
                    peer,
                    get,
                    request: message,
                },
            );
        }
        return;
    }
    match message {
        SidecarMessage::PeerEvent {
            peer,
            up,
            via_relay,
        } => {
            let entry = state.entry(peer);
            let usable = entry.up && usable_hello(entry, generation).is_some();
            let lost = entry.up && !up;
            let connected = !entry.up && up;
            let reconnected = connected && entry.seen_up;
            // A lost peer's route is the one it was connected through.
            let relayed = if lost { entry.via_relay } else { via_relay };
            entry.up = up;
            entry.seen_up |= up;
            entry.via_relay = up && via_relay;
            if !up {
                entry.hello = None;
            }
            if lost {
                state.losses = state.losses.saturating_add(1);
                if usable {
                    state.usable_losses = state.usable_losses.saturating_add(1);
                }
                // The child cancels that peer's operations on disconnect.
                state.replies.retain(|(key, _), _| *key != peer);
                state.logs.record(TransportEvent::Disconnected { relayed });
            } else if connected {
                state.logs.record(if reconnected {
                    TransportEvent::Reconnected { relayed }
                } else {
                    TransportEvent::Connected { relayed }
                });
            }
            state.touch();
        }
        SidecarMessage::ReceiveControl {
            route,
            peer,
            packet,
        } => {
            let request = match &packet {
                Control::Hello(hello) => {
                    let matches = lock(&shared.local).as_ref().is_some_and(|local| {
                        local.route == route && local.check_peer(hello).is_ok()
                    });
                    if matches {
                        let kinds = hello.kinds.as_slice();
                        let entry = state.entry(peer);
                        entry.hello = Some((generation, hello.encode_to_vec()));
                        entry.source = SOURCE_KINDS.iter().all(|kind| kinds.contains(kind));
                        entry.relays = kinds.contains(&relay::KIND);
                        state.touch();
                    }
                    return;
                }
                Control::Page(page) => page.request,
                Control::Found { query, .. } => query.request,
                // A pending signed item is fetched and checked by the relay
                // owner. A full queue drops it until the next announcement.
                Control::Inv(inv) if inv.kind == relay::KIND => {
                    if authenticated(shared, &state, generation, route, peer)
                        && state.peers.get(&peer).is_some_and(|entry| entry.relays)
                        && let Some(queue) = lock(&shared.offers).as_ref()
                    {
                        let _ = queue.try_send((generation, peer, *inv));
                    }
                    return;
                }
                // The serving owner answers retained history.
                Control::Locate(query) => {
                    if authenticated(shared, &state, generation, route, peer) {
                        forward(
                            shared,
                            Inbound::Locate {
                                generation,
                                peer,
                                query: query.clone(),
                            },
                        );
                    }
                    return;
                }
                Control::Find(query) => {
                    if authenticated(shared, &state, generation, route, peer) {
                        forward(
                            shared,
                            Inbound::Find {
                                generation,
                                peer,
                                query: *query,
                            },
                        );
                    }
                    return;
                }
                _ => return,
            };
            if let Some(reply) = state.replies.remove(&(peer, request)) {
                let _ = reply.try_send(packet);
            }
        }
        _ => {}
    }
}

/// A request on the checked domain from a peer whose Hello this child
/// authenticated.
fn authenticated(
    shared: &Shared,
    state: &State,
    generation: u64,
    route: nacre_p2p::Route,
    peer: Hash,
) -> bool {
    lock(&shared.local)
        .as_ref()
        .is_some_and(|local| local.route == route)
        && state
            .peers
            .get(&peer)
            .and_then(|entry| entry.hello.as_ref())
            .is_some_and(|(seen, _)| *seen == generation)
}

fn forward(shared: &Shared, request: Inbound) {
    if let Some(queue) = lock(&shared.inbound).as_ref() {
        let _ = queue.try_send(request);
    }
}

/// [`sync::Wire`] over the daemon's pump.
pub(super) struct Wire<'a> {
    network: &'a Network,
    timeout: Duration,
}

impl Wire<'_> {
    fn bounded(&mut self, deadline: Instant) -> Result<Duration, sync::Error> {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(sync::Error::Deadline);
        }
        Ok(self.timeout.min(left))
    }

    fn control(
        &mut self,
        peer: Peer,
        packet: Control,
        request: u64,
        timeout: Duration,
    ) -> Result<SidecarMessage, sync::Error> {
        let key = (peer.key(), request);
        let (send, receive) = mpsc::sync_channel(1);
        {
            let mut state = lock(&self.network.0.state);
            if state.replies.contains_key(&key) {
                return Err(sync::Error::Reply);
            }
            state.replies.insert(key, send);
        }
        let result = self.exchange(peer, packet, &receive, timeout);
        lock(&self.network.0.state).replies.remove(&key);
        result
    }

    fn exchange(
        &mut self,
        peer: Peer,
        packet: Control,
        receive: &mpsc::Receiver<Control>,
        timeout: Duration,
    ) -> Result<SidecarMessage, sync::Error> {
        let started = Instant::now();
        let route = peer.route();
        let pending = self.network.request(
            CoreMessage::SendControl {
                route,
                peer: peer.key(),
                packet,
            },
            false,
        )?;
        let ack = self.wait(started, timeout, peer, |left| pending.receive_timeout(left))??;
        if ack.message
            != (SidecarMessage::Ack {
                status: AckStatus::Queued,
            })
        {
            return Err(sync::Error::Missing);
        }
        let packet = self.wait(started, timeout, peer, |left| receive.recv_timeout(left))?;
        Ok(SidecarMessage::ReceiveControl {
            route,
            peer: peer.key(),
            packet,
        })
    }

    /// Wait in slices so a replacement child or daemon stop ends the wait.
    fn wait<T>(
        &self,
        started: Instant,
        timeout: Duration,
        peer: Peer,
        mut receive: impl FnMut(Duration) -> Result<T, RecvTimeoutError>,
    ) -> Result<T, sync::Error> {
        loop {
            if self.network.generation() != peer.generation() {
                return Err(sync::Error::Generation);
            }
            if self.network.0.stop.load(Ordering::Acquire) {
                return Err(sync::Error::Missing);
            }
            let left = timeout.saturating_sub(started.elapsed());
            if left.is_zero() {
                return Err(sync::Error::Missing);
            }
            match receive(left.min(SLICE)) {
                Ok(value) => return Ok(value),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return Err(sync::Error::Missing),
            }
        }
    }

    fn fetch_within(
        &mut self,
        peer: Peer,
        get: Get,
        timeout: Duration,
    ) -> Result<SidecarMessage, sync::Error> {
        let started = Instant::now();
        let message = CoreMessage::Fetch {
            route: peer.route(),
            get,
            peers_hint: PeerHints::new(vec![peer.key()])?,
        };
        let pending = self.network.request(message, matches!(get.kind, 5 | 56))?;
        let mut reply =
            self.wait(started, timeout, peer, |left| pending.receive_timeout(left))??;
        match &mut reply.message {
            SidecarMessage::FetchResult { data, .. } if data.get.request == reply.request => {
                data.get.request = get.request;
                Ok(reply.message)
            }
            SidecarMessage::Ack { .. } => Err(sync::Error::Missing),
            _ => Err(sync::Error::Reply),
        }
    }
}

impl sync::Wire for Wire<'_> {
    fn generation(&self) -> u64 {
        self.network.generation()
    }

    fn locate(&mut self, peer: Peer, query: &Locate) -> Result<SidecarMessage, sync::Error> {
        let timeout = self.timeout;
        self.control(peer, Control::Locate(query.clone()), query.request, timeout)
    }

    fn find(&mut self, peer: Peer, query: Find) -> Result<SidecarMessage, sync::Error> {
        let timeout = self.timeout;
        self.control(peer, Control::Find(query), query.request, timeout)
    }

    fn fetch(&mut self, peer: Peer, get: Get) -> Result<SidecarMessage, sync::Error> {
        let timeout = self.timeout;
        self.fetch_within(peer, get, timeout)
    }

    fn invalid_copy(&mut self, peer: Peer) {
        let _ = self.network.command(Command::Invalid(peer.key()));
    }

    fn locate_until(
        &mut self,
        peer: Peer,
        query: &Locate,
        deadline: Instant,
    ) -> Result<SidecarMessage, sync::Error> {
        let timeout = self.bounded(deadline)?;
        self.control(peer, Control::Locate(query.clone()), query.request, timeout)
    }

    fn find_until(
        &mut self,
        peer: Peer,
        query: Find,
        deadline: Instant,
    ) -> Result<SidecarMessage, sync::Error> {
        let timeout = self.bounded(deadline)?;
        self.control(peer, Control::Find(query), query.request, timeout)
    }

    fn fetch_until(
        &mut self,
        peer: Peer,
        get: Get,
        deadline: Instant,
    ) -> Result<SidecarMessage, sync::Error> {
        let timeout = self.bounded(deadline)?;
        self.fetch_within(peer, get, timeout)
    }
}

pub(super) fn parse_key(text: &str) -> Option<Hash> {
    if text.len() != 64 {
        return None;
    }
    blake3::Hash::from_hex(text)
        .ok()
        .map(|hash| *hash.as_bytes())
}

pub(super) fn hex(key: &Hash) -> String {
    blake3::Hash::from_bytes(*key).to_hex().to_string()
}

fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::NotConnected, "transport unavailable")
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // A panicked pump leaves consistent state: every update is one assignment.
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(test)]
mod tests;
