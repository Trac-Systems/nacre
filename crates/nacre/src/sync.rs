//! First sync for a checked private archive. The caller owns peer discovery and
//! the batch boundary. Locator replies schedule copies, and the archive owns
//! work, replay, evidence and publication.

use nacre_codec::{Decode, Hash};
use nacre_p2p::{DataProtocol, Hello, Route};

#[path = "sync/retry.rs"]
#[allow(
    dead_code,
    reason = "Only some builds use the original checked catch-up entry points"
)]
pub(crate) mod retry;

#[derive(Clone, Copy)]
pub(crate) struct RetryLimits {
    pub record_bytes: u64,
    pub waiters: usize,
    pub distinct_objects: usize,
    pub cached_objects: usize,
    pub cached_bytes: u64,
}

#[derive(Debug)]
pub(crate) enum Error {
    Domain,
    #[allow(
        dead_code,
        reason = "Only the daemon uses the identities to deduplicate warnings"
    )]
    ArchiveIdentity {
        stored: [u8; 16],
        current: [u8; 16],
    },
    Generation,
    Protocol(nacre_codec::Error),
    Archive(nacre_order::node::Failure),
    Io(std::io::Error),
    Capacity(&'static str),
    Missing,
    WrongCopy {
        kind: u8,
        id: Hash,
    },
    Reply,
    Incomplete,
    Deadline,
}

impl std::fmt::Display for Error {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Domain => out.write_str("archive transport domain"),
            Self::ArchiveIdentity { .. } => {
                out.write_str("the archive directory identity changed while retry work was queued")
            }
            Self::Generation => out.write_str("archive transport generation"),
            Self::Protocol(error) => write!(out, "archive transport record: {error}"),
            Self::Archive(error) => write!(out, "checked archive: {error}"),
            Self::Io(error) => write!(out, "archive transport I/O: {error}"),
            Self::Capacity(resource) => write!(out, "archive catch-up capacity: {resource}"),
            Self::Missing => out.write_str("archive copy or page unavailable"),
            Self::WrongCopy { kind, id } => {
                write!(out, "archive owner copy kind {kind}, ID {id:02x?}")
            }
            Self::Reply => out.write_str("archive transport reply scope"),
            Self::Incomplete => out.write_str("archive catch-up batch incomplete"),
            Self::Deadline => out.write_str("archive retry deadline"),
        }
    }
}

impl std::error::Error for Error {}

/// The transport pin includes the negotiated data protocol, the entire split
/// digest and the authenticated child lifetime. A replacement child requires
/// a new pin.
#[derive(Clone, Copy)]
pub(crate) struct Peer {
    protocol: DataProtocol,
    route: Route,
    split: Option<Hash>,
    key: Hash,
    generation: u64,
}

impl Peer {
    pub(crate) fn new(
        local: &Hello,
        remote: &[u8],
        key: Hash,
        generation: u64,
    ) -> Result<Self, Error> {
        let remote = Hello::decode_exact(remote).map_err(Error::Protocol)?;
        local.check_peer(&remote).map_err(Error::Protocol)?;
        if key == [0; 32] {
            return Err(Error::Domain);
        }
        if generation == 0 {
            return Err(Error::Generation);
        }
        Ok(Self {
            protocol: local.protocol,
            route: local.route,
            split: local.split,
            key,
            generation,
        })
    }

    /// The data protocol both sides negotiated: Hello 8 on a founding
    /// network, Hello 7 on an earlier one.
    #[allow(dead_code, reason = "Only the daemon follower reads the pin directly")]
    pub(crate) fn protocol(self) -> DataProtocol {
        self.protocol
    }

    /// Whether this pin belongs to the domain of `hello`.
    pub(crate) fn in_domain(self, hello: &Hello) -> bool {
        (self.protocol, self.route, self.split) == (hello.protocol, hello.route, hello.split)
    }

    /// The authenticated transport key of the responding peer.
    #[allow(dead_code, reason = "Only the daemon follower reads the pin directly")]
    pub(crate) fn key(self) -> Hash {
        self.key
    }

    #[allow(dead_code, reason = "Only the daemon follower reads the pin directly")]
    pub(crate) fn route(self) -> Route {
        self.route
    }

    /// The supervised child generation that authenticated this peer.
    #[allow(dead_code, reason = "Only the daemon follower reads the pin directly")]
    pub(crate) fn generation(self) -> u64 {
        self.generation
    }

    fn check_generation(self, generation: u64) -> Result<(), Error> {
        if self.generation == generation {
            Ok(())
        } else {
            Err(Error::Generation)
        }
    }
}

pub(crate) use transport::*;

mod transport {
    use super::*;
    use nacre_codec::{HashContext, Hasher};
    use nacre_exam::CatalogSource;
    use nacre_host::publish::StorageAllowance;
    use nacre_order::{
        Rejection, Switch,
        node::{BranchSnapshot, Check, Coordinator, Failure, ReadPin, Select},
    };
    use nacre_p2p::{
        AckStatus, Control, CoreMessage, Download, Find, Get, Inv, Locate, Page, PeerHints, Point,
        Sidecar, SidecarMessage, StagedDownload, StagingQuota, gossip::possible_length,
    };
    use nacre_rules::{GenesisBundle, ParameterTable};
    use nacre_text::Tokenizer;
    use std::{
        borrow::BorrowMut,
        collections::HashSet,
        fs::{self, File},
        io,
        marker::PhantomData,
        path::Path,
        sync::Arc,
        time::{Duration, Instant},
    };

    impl From<nacre_codec::Error> for Error {
        fn from(error: nacre_codec::Error) -> Self {
            Self::Protocol(error)
        }
    }

    impl From<Failure> for Error {
        fn from(error: Failure) -> Self {
            Self::Archive(error)
        }
    }

    impl From<io::Error> for Error {
        fn from(error: io::Error) -> Self {
            Self::Io(error)
        }
    }

    // One exclusive catch-up stream per peer. In production the supervisor
    // consumes correlated fetch replies and enforces the shared peer meters.
    pub(crate) trait Wire {
        fn generation(&self) -> u64;
        fn locate(&mut self, peer: Peer, query: &Locate) -> Result<SidecarMessage, Error>;
        fn find(&mut self, _: Peer, _: Find) -> Result<SidecarMessage, Error> {
            Err(Error::Missing)
        }
        fn fetch(&mut self, peer: Peer, get: Get) -> Result<SidecarMessage, Error>;
        fn invalid_copy(&mut self, peer: Peer);

        fn locate_until(
            &mut self,
            peer: Peer,
            query: &Locate,
            _: Instant,
        ) -> Result<SidecarMessage, Error> {
            self.locate(peer, query)
        }

        fn find_until(
            &mut self,
            peer: Peer,
            query: Find,
            _: Instant,
        ) -> Result<SidecarMessage, Error> {
            self.find(peer, query)
        }

        fn fetch_until(
            &mut self,
            peer: Peer,
            get: Get,
            _: Instant,
        ) -> Result<SidecarMessage, Error> {
            self.fetch(peer, get)
        }
    }

    pub(crate) struct SidecarWire<'a> {
        pub sidecar: &'a Sidecar,
        pub timeout: Duration,
        /// Drive a co-located publisher while an operation is pending.
        pub pump: Option<&'a mut dyn FnMut() -> Result<(), Error>>,
    }

    impl SidecarWire<'_> {
        fn until<T>(
            &mut self,
            deadline: Instant,
            run: impl FnOnce(&mut Self) -> Result<T, Error>,
        ) -> Result<T, Error> {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(Error::Deadline);
            }
            let original = self.timeout;
            self.timeout = original.min(remaining);
            let result = run(self);
            self.timeout = original;
            result
        }

        fn control(&mut self, peer: Peer, packet: Control) -> Result<SidecarMessage, Error> {
            let since = Instant::now();
            let pending = self.sidecar.send(CoreMessage::SendControl {
                route: peer.route,
                peer: peer.key,
                packet,
            })?;
            let reply = self.wait(since, |timeout| pending.receive_timeout(timeout))??;
            if reply.message
                != (SidecarMessage::Ack {
                    status: AckStatus::Queued,
                })
            {
                return Err(Error::Missing);
            }
            loop {
                peer.check_generation(self.generation())?;
                let sidecar = self.sidecar;
                let message = self.wait(since, |timeout| sidecar.receive_timeout(timeout))?;
                match message {
                    SidecarMessage::PeerEvent { .. } | SidecarMessage::Log { .. } => {}
                    _ => return Ok(message),
                }
            }
        }

        fn wait<T>(
            &mut self,
            since: Instant,
            mut receive: impl FnMut(Duration) -> Result<T, std::sync::mpsc::RecvTimeoutError>,
        ) -> Result<T, Error> {
            loop {
                let left = self.timeout.saturating_sub(since.elapsed());
                if left.is_zero() {
                    return Err(Error::Missing);
                }
                let interval = if let Some(pump) = &mut self.pump {
                    pump()?;
                    left.min(Duration::from_millis(25))
                } else {
                    left
                };
                match receive(interval) {
                    Ok(value) => return Ok(value),
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                        return Err(Error::Missing);
                    }
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                }
            }
        }
    }

    impl Wire for SidecarWire<'_> {
        fn generation(&self) -> u64 {
            self.sidecar.generation()
        }

        fn locate(&mut self, peer: Peer, query: &Locate) -> Result<SidecarMessage, Error> {
            self.control(peer, Control::Locate(query.clone()))
        }

        fn find(&mut self, peer: Peer, query: Find) -> Result<SidecarMessage, Error> {
            self.control(peer, Control::Find(query))
        }

        fn fetch(&mut self, peer: Peer, get: Get) -> Result<SidecarMessage, Error> {
            let message = CoreMessage::Fetch {
                route: peer.route,
                get,
                peers_hint: PeerHints::new(vec![peer.key])?,
            };
            let pending = if matches!(get.kind, 5 | 56) {
                self.sidecar.fetch_checked_ancestry(message)
            } else {
                self.sidecar.send(message)
            }?;
            let mut reply =
                self.wait(Instant::now(), |timeout| pending.receive_timeout(timeout))??;
            match &mut reply.message {
                SidecarMessage::FetchResult { data, .. } if data.get.request == reply.request => {
                    data.get.request = get.request;
                    Ok(reply.message)
                }
                SidecarMessage::Ack { .. } => Err(Error::Missing),
                _ => Err(Error::Reply),
            }
        }

        fn invalid_copy(&mut self, peer: Peer) {
            self.sidecar.record_invalid_copy(peer.key);
        }

        fn locate_until(
            &mut self,
            peer: Peer,
            query: &Locate,
            deadline: Instant,
        ) -> Result<SidecarMessage, Error> {
            self.until(deadline, |wire| wire.locate(peer, query))
        }

        fn find_until(
            &mut self,
            peer: Peer,
            query: Find,
            deadline: Instant,
        ) -> Result<SidecarMessage, Error> {
            self.until(deadline, |wire| wire.find(peer, query))
        }

        fn fetch_until(
            &mut self,
            peer: Peer,
            get: Get,
            deadline: Instant,
        ) -> Result<SidecarMessage, Error> {
            self.until(deadline, |wire| wire.fetch(peer, get))
        }
    }

    /// The pilot opener chooses full checking on both the first open and a
    /// cold reopen. A daemon instead lends its own single writer for one
    /// admission section through [`Archive::adopt`].
    pub(crate) struct Archive<S, O = Coordinator<S>> {
        pub(super) owner: O,
        pub(super) route: Route,
        pub(super) split: Option<Hash>,
        pub(super) identity: (u64, u64),
        next_branch: u64,
        cursor_owner: Arc<()>,
        unfinished: HashSet<u64>,
        source: PhantomData<fn() -> S>,
    }

    impl<S: CatalogSource> Archive<S> {
        #[allow(clippy::too_many_arguments)]
        pub(crate) fn open(
            path: &Path,
            bundle: &GenesisBundle,
            parameters: &ParameterTable,
            tokenizer: Arc<Tokenizer>,
            source: S,
            splits: Vec<Rejection>,
            catalog: StorageAllowance,
            upgrades: StorageAllowance,
        ) -> Result<Self, Error> {
            let split = splits.last().map(|record| record.digest);
            let route = Route {
                net: nacre_p2p::Net {
                    network: bundle.genesis.network.id(),
                    fork: split.map_or(0, |digest| {
                        u32::from_le_bytes(digest[..4].try_into().expect("fork prefix"))
                    }),
                },
                genesis: bundle.genesis.hash(),
            };
            let owner = Coordinator::open_with_storage_allowances(
                path,
                bundle,
                parameters,
                tokenizer,
                source,
                splits,
                Check::All,
                catalog,
                upgrades,
            )?;
            Ok(Self::adopt(owner, route, split, directory_identity(path)?))
        }
    }

    /// The identity of the directory that owns a writer's stores: its device
    /// and inode on Unix, its volume serial and folded file ID on Windows.
    pub(crate) fn directory_identity(path: &Path) -> io::Result<(u64, u64)> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;

            let directory = path.metadata()?;
            Ok((directory.dev(), directory.ino()))
        }
        #[cfg(windows)]
        {
            let identity = nacre_host::windows::files::Directory::open(path)?.identity();
            let (low, high) = identity.id.split_at(8);
            let fold = u64::from_le_bytes(low.try_into().expect("eight bytes"))
                ^ u64::from_le_bytes(high.try_into().expect("eight bytes"));
            Ok((identity.volume_serial, fold))
        }
    }

    impl<S: CatalogSource, O: BorrowMut<Coordinator<S>>> Archive<S, O> {
        /// Follow with a writer the caller already holds. The identity names
        /// the directory that owns its stores, which the retry store pins.
        pub(crate) fn adopt(
            owner: O,
            route: Route,
            split: Option<Hash>,
            identity: (u64, u64),
        ) -> Self {
            Self {
                owner,
                route,
                split,
                identity,
                next_branch: 0,
                cursor_owner: Arc::new(()),
                unfinished: HashSet::new(),
                source: PhantomData,
            }
        }

        pub(crate) fn owner(&self) -> &Coordinator<S> {
            self.owner.borrow()
        }

        pub(super) fn owner_mut(&mut self) -> &mut Coordinator<S> {
            self.owner.borrow_mut()
        }

        pub(crate) fn branch(&mut self, peer: Peer) -> Result<Branch, Error> {
            if (self.route, self.split) != (peer.route, peer.split) {
                return Err(Error::Domain);
            }
            let published = self.owner().read(Select::Head)?.snapshot();
            let serial = next_request(&mut self.next_branch)?;
            Ok(Branch {
                serial,
                cursor_owner: self.cursor_owner.clone(),
                peer,
                published,
                common: published.head.height,
                checked: Vec::new(),
                complete: false,
            })
        }

        /// Requery a checked candidate when its publisher advertises more
        /// history. Across a publication append, the original read still
        /// supplies the checked prefix and the staged leaf stays available.
        pub(crate) fn resume(&self, branch: &mut Branch) -> Result<(), Error> {
            self.check_cursor(branch)?;
            branch.complete = false;
            Ok(())
        }

        fn check_cursor(&self, branch: &Branch) -> Result<(), Error> {
            if !Arc::ptr_eq(&self.cursor_owner, &branch.cursor_owner) {
                return Err(Error::Domain);
            }
            self.owner().read_on(branch.published, Select::Head)?;
            Ok(())
        }

        /// One page at a time. Only checked IDs become subsequent anchors.
        /// Starting at genesis backfills all key and retarget context in order.
        pub(crate) fn stage_page(
            &mut self,
            branch: &mut Branch,
            requests: &mut u64,
            limit: u16,
            wire: &mut impl Wire,
            copies: &Copies<'_>,
            budget: &mut Budget,
        ) -> Result<bool, Error> {
            self.check_cursor(branch)?;
            if branch.complete {
                return Ok(false);
            }
            let peer = branch.peer;
            let (query, page) = {
                let read = self.owner().read_on(branch.published, Select::Head)?;
                let query =
                    Locate::from_history(next_request(requests)?, branch.height(), limit, |h| {
                        branch.id_at(&read, h)
                    })?;
                let page = locate(wire, peer, &query)?;
                (query, page)
            };
            let resume = page.check_for(peer.route, &query)?;
            let Some(mut parent) = page.common else {
                return Err(Error::Missing);
            };
            branch.restart(parent.index);
            for &point in page.entries.as_slice() {
                if point.index <= branch.published.head.height {
                    let read = self.owner().read_on(branch.published, Select::Head)?;
                    if read.ancestor(point.index)?.block_id == point.id && branch.checked.is_empty()
                    {
                        branch.common = point.index;
                        parent = point;
                        continue;
                    }
                }
                branch.reserve_anchor(budget.anchors)?;
                if budget.blocks == 0 {
                    return Err(Error::Capacity("block checks"));
                }
                let mut fetch_error = None;
                let input = self.owner().assemble_package(
                    parent.id,
                    point.id,
                    &mut budget.read_bytes,
                    budget.retained_bytes,
                    budget.scratch_bytes,
                    |context, id| match copies.open(
                        wire,
                        peer,
                        requests,
                        &mut budget.fetch,
                        context,
                        id,
                    ) {
                        Ok(file) => Ok(file),
                        Err(error) => {
                            fetch_error = Some(error);
                            Err(io::Error::other("owner copy unavailable"))
                        }
                    },
                );
                if let Some(error) = fetch_error {
                    return Err(error);
                }
                let input = match input {
                    Ok(input) => input,
                    Err(error) => {
                        if rejects_candidate(&error) {
                            self.finish(branch);
                        }
                        return Err(Error::Archive(error));
                    }
                };
                peer.check_generation(wire.generation())?;
                budget.blocks -= 1;
                // The assembler has checked the ID, height and parent. Stage
                // checks expected work and derives the VM key from that parent.
                self.unfinished
                    .try_reserve(1)
                    .map_err(|_| Error::Capacity("candidate queue"))?;
                let before = self.unfinished.insert(branch.serial);
                let id = match self.owner_mut().stage(input) {
                    Ok(id) => id,
                    Err(error) => {
                        // These owner outcomes occur before a candidate is
                        // ranked, or exclude it as part of recording a verdict.
                        if rejects_candidate(&error) {
                            self.finish(branch);
                        } else if before
                            && matches!(
                                error,
                                Failure::Pending
                                    | Failure::StagingCapacity(_)
                                    | Failure::Unsupported
                                    | Failure::StaleCursor
                            )
                        {
                            self.unfinished.remove(&branch.serial);
                        }
                        return Err(Error::Archive(error));
                    }
                };
                debug_assert_eq!(id, point.id);
                branch.checked.push(id);
                parent = point;
            }
            if resume.is_none() {
                self.finish(branch);
            }
            Ok(!branch.complete)
        }

        fn finish(&mut self, branch: &mut Branch) {
            branch.complete = true;
            self.unfinished.remove(&branch.serial);
        }

        /// Compare the checked candidates together with evidence admitted
        /// by the caller. A partial candidate with a retained prefix keeps
        /// this batch open until it is retried or adjudicated.
        pub(crate) fn follow<'a>(
            &mut self,
            branches: &[&Branch],
            evidence: impl IntoIterator<Item = (Hash, &'a [u8])>,
        ) -> Result<Switch, Error> {
            for branch in branches {
                self.check_cursor(branch)?;
            }
            if !self.unfinished.is_empty()
                || branches
                    .iter()
                    .any(|b| !b.complete && !b.checked.is_empty())
            {
                return Err(Error::Incomplete);
            }
            self.owner_mut().follow(evidence).map_err(Error::Archive)
        }
    }

    pub(crate) fn rejects_candidate(error: &Failure) -> bool {
        matches!(
            error,
            Failure::WrongBranch
                | Failure::Invalid(_)
                | Failure::Encoding(_)
                | Failure::Mismatch(_)
        )
    }

    pub(crate) struct Branch {
        serial: u64,
        cursor_owner: Arc<()>,
        peer: Peer,
        published: BranchSnapshot,
        common: u64,
        checked: Vec<Hash>,
        complete: bool,
    }

    impl Branch {
        /// Resume only the checked cursor. A new generation acquires every
        /// object it needs under a freshly authenticated Hello.
        pub(crate) fn reconnect(&mut self, peer: Peer) -> Result<(), Error> {
            if (peer.protocol, peer.route, peer.split, peer.key)
                != (
                    self.peer.protocol,
                    self.peer.route,
                    self.peer.split,
                    self.peer.key,
                )
            {
                return Err(Error::Domain);
            }
            if peer.generation <= self.peer.generation {
                return Err(Error::Generation);
            }
            self.peer = peer;
            Ok(())
        }

        fn height(&self) -> u64 {
            // Each retained ID came from a checked consecutive Page.
            self.common + self.checked.len() as u64
        }

        fn id_at(&self, read: &ReadPin<'_>, height: u64) -> Option<Hash> {
            if height <= self.common {
                return read.ancestor(height).ok().map(|at| at.block_id);
            }
            let index = usize::try_from(height - self.common - 1).ok()?;
            self.checked.get(index).copied()
        }

        fn restart(&mut self, height: u64) {
            if height < self.common {
                self.common = height;
                self.checked.clear();
            } else {
                self.checked.truncate((height - self.common) as usize);
            }
        }

        fn reserve_anchor(&mut self, allowance: usize) -> Result<(), Error> {
            if self.checked.len() >= allowance {
                return Err(Error::Capacity("checked anchors"));
            }
            if self.checked.len() == self.checked.capacity() {
                let current = self.checked.len();
                let next = current.saturating_mul(2).max(1).min(allowance);
                self.checked
                    .try_reserve_exact(next - current)
                    .map_err(|_| Error::Capacity("checked anchors"))?;
            }
            Ok(())
        }
    }

    pub(crate) fn reply(read: &ReadPin<'_>, route: Route, locate: &Locate) -> Result<Page, Error> {
        if read.at().network != route.net.network || read.genesis().hash() != route.genesis {
            return Err(Error::Domain);
        }
        locate
            .reply(route, |height| {
                read.ancestor(height).ok().map(|at| at.block_id)
            })
            .map_err(Error::Protocol)
    }

    pub(super) fn locate(wire: &mut impl Wire, peer: Peer, query: &Locate) -> Result<Page, Error> {
        peer.check_generation(wire.generation())?;
        let received = wire.locate(peer, query);
        peer.check_generation(wire.generation())?;
        match received? {
            SidecarMessage::ReceiveControl {
                route,
                peer: source,
                packet: Control::Page(page),
            } if (route, source) == (peer.route, peer.key) => Ok(page),
            _ => Err(Error::Reply),
        }
    }

    pub(super) fn next_request(last: &mut u64) -> Result<u64, Error> {
        let request = last
            .checked_add(1)
            .ok_or(Error::Capacity("request numbers"))?;
        *last = request;
        Ok(request)
    }

    pub(crate) struct Budget {
        pub anchors: usize,
        pub blocks: u64,
        pub read_bytes: u64,
        pub retained_bytes: u64,
        pub scratch_bytes: u64,
        pub fetch: FetchBudget,
    }

    pub(crate) struct FetchBudget {
        pub parts: u64,
        pub requested_bytes: u64,
        pub pending_bytes: u64,
        pub owner_bytes: u64,
    }

    impl FetchBudget {
        pub(super) fn check(&self, length: u32) -> Result<(u64, u64), Error> {
            let length = u64::from(length);
            if length > self.pending_bytes {
                return Err(Error::Capacity("pending part bytes"));
            }
            let parts = self
                .parts
                .checked_sub(1)
                .ok_or(Error::Capacity("fetch parts"))?;
            let bytes = self
                .requested_bytes
                .checked_sub(length)
                .ok_or(Error::Capacity("requested bytes"))?;
            Ok((parts, bytes))
        }
    }

    pub(crate) struct Copies<'a> {
        pub quota: Arc<StagingQuota>,
        /// Private directory on the staging filesystem, owned by this batch.
        pub directory: &'a Path,
        /// Optional exact lengths from a checked owner index. Without a local
        /// length the first response supplies a provisional total.
        pub owner_length: &'a dyn Fn(HashContext, Hash) -> Option<u64>,
    }

    impl Copies<'_> {
        pub(crate) fn open(
            &self,
            wire: &mut impl Wire,
            peer: Peer,
            requests: &mut u64,
            budget: &mut FetchBudget,
            context: HashContext,
            id: Hash,
        ) -> Result<File, Error> {
            let kind = owner_kind(context).ok_or(Error::Domain)?;
            self.install(
                wire,
                peer,
                requests,
                budget,
                CopySpec {
                    kind,
                    id,
                    owner_length: (self.owner_length)(context, id),
                    hasher: OwnerDigest::new(context),
                },
            )
        }

        /// Transport authentication is followed by the filing owner in
        /// Coordinator::follow. Use a separate allowance for evidence so
        /// exhausted package fetch credits do not block these copies.
        pub(crate) fn evidence(
            &self,
            wire: &mut impl Wire,
            peer: Peer,
            requests: &mut u64,
            budget: &mut FetchBudget,
            inv: Inv,
        ) -> Result<Evidence, Error> {
            if inv.net != peer.route.net || inv.kind != 70 {
                return Err(Error::Domain);
            }
            Control::Inv(inv).check(peer.route)?;
            let file = self.install(
                wire,
                peer,
                requests,
                budget,
                CopySpec {
                    kind: inv.kind,
                    id: inv.id,
                    owner_length: Some(inv.length),
                    hasher: OwnerDigest::Whole(Box::new(
                        nacre_p2p::gossip::transport_hasher(inv.kind)
                            .expect("item dispute locator"),
                    )),
                },
            )?;
            let length =
                usize::try_from(inv.length).map_err(|_| Error::Capacity("evidence bytes"))?;
            let mut proof = Vec::new();
            proof
                .try_reserve_exact(length)
                .map_err(|_| Error::Capacity("evidence bytes"))?;
            proof.resize(length, 0);
            std::io::Read::read_exact(&mut &file, &mut proof)?;
            Ok(Evidence {
                peer: peer.key,
                proof,
            })
        }

        fn install(
            &self,
            wire: &mut impl Wire,
            peer: Peer,
            requests: &mut u64,
            budget: &mut FetchBudget,
            object: CopySpec,
        ) -> Result<File, Error> {
            self.temporary(wire, peer, budget, object, || next_request(requests))
        }

        pub(super) fn temporary(
            &self,
            wire: &mut impl Wire,
            peer: Peer,
            budget: &mut FetchBudget,
            object: CopySpec,
            request: impl FnMut() -> Result<u64, Error>,
        ) -> Result<File, Error> {
            let mut nonce = [0; 16];
            getrandom::fill(&mut nonce).map_err(|_| io::Error::other("copy name randomness"))?;
            let path = self
                .directory
                .join(format!("{:032x}", u128::from_le_bytes(nonce)));
            self.transfer(wire, peer, budget, object, &path, request, None)?;
            // The assembler reads through the open handle.
            let file = File::open(&path);
            fs::remove_file(path)?;
            Ok(file?)
        }

        #[allow(clippy::too_many_arguments)]
        pub(super) fn transfer(
            &self,
            wire: &mut impl Wire,
            peer: Peer,
            budget: &mut FetchBudget,
            object: CopySpec,
            path: &Path,
            mut request: impl FnMut() -> Result<u64, Error>,
            mut recovery: Option<Recovery<'_>>,
        ) -> Result<(), Error> {
            let CopySpec {
                kind,
                id,
                owner_length,
                mut hasher,
            } = object;
            if budget.owner_bytes == 0 || owner_length.is_some_and(|n| n > budget.owner_bytes) {
                return Err(Error::Capacity("owner copy bytes"));
            }
            // The first request can be priced from the same transfer
            // descriptor before an on-disk reservation or tempfile exists.
            let descriptor = Download::new(
                peer.route,
                peer.key,
                kind,
                id,
                owner_length,
                budget.owner_bytes,
            )?;
            budget.check(descriptor.get(0, 0)?.length)?;
            peer.check_generation(wire.generation())?;
            let mut download = if let Some(recovery) = recovery.as_mut() {
                StagedDownload::open_recovery(
                    self.quota.clone(),
                    recovery.hello,
                    recovery.anchor,
                    descriptor,
                    peer.generation,
                    recovery.verification_left,
                    &mut *recovery.trusted_range,
                )?
            } else {
                StagedDownload::new(
                    self.quota.clone(),
                    peer.route,
                    peer.key,
                    kind,
                    id,
                    owner_length,
                    budget.owner_bytes,
                )?
            };
            while let Some(offset) = download.missing() {
                peer.check_generation(wire.generation())?;
                let get = download.get(0, offset)?;
                let (parts, bytes) = budget.check(get.length)?;
                let local = if recovery.is_some() {
                    download.request_recovery(peer.generation, offset)?
                } else {
                    get
                };
                let get = Get {
                    request: request()?,
                    ..local
                };
                budget.parts = parts;
                budget.requested_bytes = bytes;
                let received = wire.fetch(peer, get);
                peer.check_generation(wire.generation())?;
                let mut received = received?;
                let SidecarMessage::FetchResult {
                    route,
                    peer: source,
                    data,
                } = &mut received
                else {
                    return Err(Error::Reply);
                };
                if (*route, *source) != (peer.route, peer.key) || data.get != get {
                    return Err(Error::Reply);
                }
                // SidecarWire checks the supervisor-assigned request against
                // the correlated IPC reply before returning this object.
                if data.content.is_none() {
                    data.check_for(get, owner_length)?;
                    return Err(Error::Missing);
                }
                if !possible_length(kind, data.total) {
                    return Err(Error::Reply);
                }
                // An older or mixed selector on a founding network is
                // refused before the part is staged or used.
                if get.offset == 0
                    && let Some(part) = &data.content
                    && let Err(error) =
                        peer.protocol
                            .check_first_part(kind, data.total, part.as_slice())
                {
                    wire.invalid_copy(peer);
                    return Err(Error::Protocol(error));
                }
                if data.total > budget.owner_bytes {
                    return Err(Error::Capacity("owner copy bytes"));
                }
                if let Some(recovery) = recovery.as_mut() {
                    data.get = local;
                    download.accept_recovery(
                        peer.generation,
                        local,
                        received,
                        recovery.verification_left,
                        &mut *recovery.trusted_range,
                    )?;
                } else {
                    download.accept(get, received, |_, _, _| Ok(false))?;
                }
            }
            let mut digest = None;
            let installed = download.install(path, |input| {
                io::copy(input, &mut hasher)?;
                // A chunk record that frames no field matches no owner ID.
                let actual = hasher.finalize().unwrap_or_else(|| mismatch(id));
                digest = Some(actual);
                Ok(actual)
            });
            if digest.is_some_and(|actual| actual != id) {
                wire.invalid_copy(peer);
                return Err(Error::WrongCopy { kind, id });
            }
            if let Err(error) = installed {
                // Publication may have reached the link before a directory
                // sync failure. Keep any unrelated pre-existing name intact.
                if error.kind() != io::ErrorKind::AlreadyExists
                    && digest == Some(id)
                    && path.try_exists()?
                {
                    fs::remove_file(path)?;
                }
                return Err(Error::Io(error));
            }
            Ok(())
        }
    }

    pub(super) fn owner_kind(context: HashContext) -> Option<u8> {
        Some(match context {
            HashContext::BlockHeader => 5,
            HashContext::BlockBody => 6,
            // A coverage page supplement: its Chunk records and Manifest.
            HashContext::Chunk => 16,
            HashContext::Manifest => 17,
            HashContext::EditPayload => 20,
            HashContext::ExamBlob => 24,
            HashContext::ExamSource => 25,
            HashContext::ExamDocument => 26,
            HashContext::ExamProblem => 27,
            HashContext::ExamShard => 28,
            HashContext::ExamSuites => 29,
            HashContext::ExamPool => 30,
            HashContext::Parameters => 32,
            _ => return None,
        })
    }

    pub(super) struct CopySpec {
        pub(super) kind: u8,
        pub(super) id: Hash,
        pub(super) owner_length: Option<u64>,
        pub(super) hasher: OwnerDigest,
    }

    /// The owner digest of a copy: its whole bytes under the owner context,
    /// or for a 02 Chunk record only the raw field after its format and byte
    /// count (11 §6). A Chunk record fits one bounded part; a longer copy
    /// is kept as None and authenticates nothing.
    pub(super) enum OwnerDigest {
        Whole(Box<Hasher>),
        Chunk(Option<Vec<u8>>),
    }

    impl OwnerDigest {
        pub(super) fn new(context: HashContext) -> Self {
            match context {
                HashContext::Chunk => Self::Chunk(Some(Vec::new())),
                _ => Self::Whole(Box::new(Hasher::new(context))),
            }
        }

        /// The owner ID the copy authenticates, or None for a Chunk record
        /// that frames no raw field.
        pub(super) fn finalize(self) -> Option<Hash> {
            match self {
                Self::Whole(hasher) => Some(hasher.finalize()),
                Self::Chunk(record) => nacre_p2p::gossip::chunk_id(&record?).ok(),
            }
        }
    }

    impl io::Write for OwnerDigest {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            match self {
                Self::Whole(hasher) => hasher.write(bytes),
                Self::Chunk(slot) => {
                    let limit = nacre_p2p::gossip::object_limit(16).unwrap_or(0);
                    if let Some(record) = slot {
                        if (record.len() + bytes.len()) as u64 > limit {
                            *slot = None;
                        } else {
                            record.extend_from_slice(bytes);
                        }
                    }
                    Ok(bytes.len())
                }
            }
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// An ID that differs from `id`, for a copy that authenticates nothing.
    pub(super) fn mismatch(id: Hash) -> Hash {
        let mut other = id;
        other[0] ^= 1;
        other
    }

    pub(super) struct Recovery<'a> {
        pub(super) hello: &'a Hello,
        pub(super) anchor: Point,
        pub(super) verification_left: &'a mut u64,
        pub(super) trusted_range: &'a mut dyn FnMut(Get, u64) -> io::Result<Option<Hash>>,
    }

    pub(crate) struct Evidence {
        peer: Hash,
        proof: Vec<u8>,
    }

    impl Evidence {
        pub(crate) fn filing(&self) -> (Hash, &[u8]) {
            (self.peer, &self.proof)
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use io::Write as _;

        /// A Chunk record authenticates the digest of its raw field only; a
        /// changed, unframed or oversized record authenticates nothing. Every
        /// other owner digest covers the whole copy.
        #[test]
        fn chunk_records_authenticate_their_field() {
            let field = 2f32.to_bits().to_le_bytes().repeat(16);
            let mut record = vec![1, 0, field.len() as u8];
            record.extend(&field);
            let digest = |bytes: &[u8], context| {
                let mut owner = OwnerDigest::new(context);
                owner.write_all(bytes).unwrap();
                owner.finalize()
            };
            assert_eq!(
                digest(&record, HashContext::Chunk),
                Some(nacre_codec::h(HashContext::Chunk, &field))
            );
            assert_eq!(
                digest(&record, HashContext::Manifest),
                Some(nacre_codec::h(HashContext::Manifest, &record))
            );
            let mut changed = record.clone();
            *changed.last_mut().unwrap() ^= 1;
            assert_ne!(
                digest(&changed, HashContext::Chunk),
                digest(&record, HashContext::Chunk)
            );
            assert_eq!(
                digest(&record[..record.len() - 1], HashContext::Chunk),
                None
            );
            assert_eq!(digest(&field, HashContext::Chunk), None);
            let oversized = vec![1; 300_000];
            assert_eq!(digest(&oversized, HashContext::Chunk), None);
            assert_ne!(
                mismatch(nacre_codec::h(HashContext::Chunk, &field)),
                nacre_codec::h(HashContext::Chunk, &field)
            );
        }
    }
}
