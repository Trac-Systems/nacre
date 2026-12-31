//! Durable catch-up work. Saved locators and waiters schedule reads. Only the
//! coordinator's checked journal can advance the archive or its checkpoint.

use super::{Archive, Budget, Copies, Error, FetchBudget, Peer, Wire, transport};
use nacre_codec::{Hash, HashContext, h};
use nacre_exam::{
    CatalogReadBudget, CatalogSource, CatalogStream, ObjectKey, ObjectKind, StagedObject,
};
use nacre_host::publish::{Directory, sync_directory};
use nacre_order::node::Coordinator;
use nacre_order::{
    HeaderEnvelope, Switch,
    node::{BlockInput, CheckedRows, Failure, PrivateCheck, Select, Staging},
};
use nacre_p2p::{
    Control, DataProtocol, Find, Get, Hello, Locate, Page, Point, SidecarMessage, gossip,
    locator::Points,
};
use nacre_rules::GenesisBundle;
use serde::{Deserialize, Serialize};
use std::{
    borrow::BorrowMut,
    collections::{BTreeMap, BTreeSet, VecDeque},
    fs::{self, File, OpenOptions, TryLockError},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Instant,
};

pub(crate) use super::RetryLimits as Limits;

#[cfg(all(test, unix))]
#[path = "retry/tests.rs"]
mod tests;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub(crate) struct Object {
    pub kind: u8,
    pub id: Hash,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct Anchor {
    height: u64,
    id: Hash,
}

impl From<Point> for Anchor {
    fn from(point: Point) -> Self {
        Self {
            height: point.index,
            id: point.id,
        }
    }
}

impl From<Anchor> for Point {
    fn from(anchor: Anchor) -> Self {
        Self {
            index: anchor.height,
            id: anchor.id,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) struct Waiter {
    pub parent: Hash,
    pub child: Hash,
    pub object: Object,
    pub length: Option<u64>,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
struct CopyLength {
    object: Object,
    length: u64,
}

#[derive(Clone, Serialize, Deserialize)]
struct Prepared {
    header: CopyLength,
    body: CopyLength,
    payloads: Vec<CopyLength>,
    /// The supplement of a BlockBody 8 coverage page, which the input
    /// carries under the page model. It is no edit payload.
    #[serde(default)]
    page: Option<PageRecipe>,
}

/// A page supplement as its owner copies (16 Coverage and availability):
/// the target Manifest (kind 17) under the page model, then each Chunk
/// record (kind 16) in supplement order. Restore concatenates them.
#[derive(Clone, Serialize, Deserialize)]
struct PageRecipe {
    model: Hash,
    copies: Vec<CopyLength>,
}

impl Prepared {
    fn from_input(input: &BlockInput) -> Result<Self, Error> {
        let header = HeaderEnvelope::decode_framed(&input.header)?;
        let page = nacre_order::node::coverage::supplement_copies(input)
            .map(|(page, copies)| -> Result<_, Error> {
                let copies = copies
                    .into_iter()
                    .map(|copy| {
                        let kind = transport::owner_kind(copy.context).ok_or(Error::Domain)?;
                        Ok(CopyLength {
                            object: Object { kind, id: copy.id },
                            length: copy.range.len() as u64,
                        })
                    })
                    .collect::<Result<_, Error>>()?;
                Ok(PageRecipe {
                    model: page.model,
                    copies,
                })
            })
            .transpose()?;
        let model = page.as_ref().map(|page| page.model);
        Ok(Self {
            header: reference(5, h(HashContext::BlockHeader, &input.header), &input.header),
            body: reference(6, header.fields().body_id, &input.body),
            payloads: input
                .payloads
                .iter()
                .filter(|&(&id, _)| Some(id) != model)
                .map(|(&id, raw)| reference(20, id, raw))
                .collect(),
            page,
        })
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct Candidate {
    common: Anchor,
    checked: Vec<Anchor>,
    pending: VecDeque<Anchor>,
    more: bool,
    waiter: Option<Waiter>,
    prepared: Option<Prepared>,
    retained: BTreeSet<Object>,
}

impl Candidate {
    fn parent(&self) -> Anchor {
        self.checked.last().copied().unwrap_or(self.common)
    }

    fn ready(&self) -> bool {
        self.pending.is_empty() && !self.more
    }
}

/// One [`Retry::advance_or_check`] step.
pub(crate) enum Advance {
    /// As [`Retry::advance`]: whether the candidate has more to check.
    Done(bool),
    /// The next block's private check must score first. Nothing was
    /// recorded for it.
    Check(Box<PrivateCheck>),
}

/// How a step stages its block.
enum Stager {
    /// The private check scores in place.
    Inline,
    /// The check is returned, or these are its scored rows.
    Defer(Option<CheckedRows>),
}

#[derive(Clone, Default, Serialize, Deserialize)]
struct Queue {
    candidates: BTreeMap<u64, Candidate>,
    genesis: BTreeMap<u8, GenesisCopy>,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
struct GenesisCopy {
    waiter: Waiter,
    ready: bool,
}

impl Queue {
    fn waiters(&self) -> impl Iterator<Item = Waiter> + '_ {
        self.genesis
            .values()
            .filter(|copy| !copy.ready)
            .map(|copy| copy.waiter)
            .chain(self.candidates.values().filter_map(|job| job.waiter))
    }

    fn retains(&self, object: Object) -> bool {
        self.genesis
            .values()
            .any(|copy| copy.waiter.object == object)
            || self
                .candidates
                .values()
                .any(|job| job.retained.contains(&object))
    }
}

#[cfg(all(test, unix))]
thread_local! {
    /// The next replacement of this record fails at its rename, once.
    pub(crate) static FAIL_RENAME: std::cell::Cell<Option<&'static str>> =
        const { std::cell::Cell::new(None) };
}

// The framing files and cached copies share one exclusively held private
// directory. A failed durable replacement closes this handle to further writes.
struct Store {
    path: PathBuf,
    directory: Directory,
    _lock: File,
    failed: bool,
}

const NEXT_RECORD: &str = ".nacre-retry-next";

impl Store {
    fn open(path: &Path) -> Result<Self, Error> {
        let metadata = path.symlink_metadata()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            if !metadata.is_dir() || metadata.permissions().mode() & 0o077 != 0 {
                return Err(Error::Domain);
            }
        }
        // An owner-only DACL, as for the other private product directories.
        #[cfg(windows)]
        if !metadata.is_dir() || nacre_host::windows::files::Directory::open_private(path).is_err()
        {
            return Err(Error::Domain);
        }
        #[cfg(unix)]
        let path = path.canonicalize()?;
        // A verbatim canonical path is not a native spelling the host opens.
        #[cfg(windows)]
        let path = std::path::absolute(path)?;
        let directory = Directory::open(&path)?;
        let mut options = OpenOptions::new();
        options.write(true).create(true).truncate(false);
        no_follow(&mut options);
        let lock = options.open(path.join("lock"))?;
        // The reparse point itself opens on Windows. Refuse it.
        #[cfg(windows)]
        if !lock.metadata()?.is_file() {
            return Err(Error::Domain);
        }
        match lock.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => return Err(Error::Capacity("retry store in use")),
            Err(TryLockError::Error(error)) => return Err(error.into()),
        }
        Ok(Self {
            path,
            directory,
            _lock: lock,
            failed: false,
        })
    }

    fn reap_temporary(&self) -> Result<(), Error> {
        match fs::remove_file(self.path.join(NEXT_RECORD)) {
            Ok(()) => {
                sync_directory(&self.directory)?;
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        Ok(())
    }

    fn read(&self, name: &str, limit: u64) -> Result<Option<File>, Error> {
        let Some(file) = open_file(&self.path.join(name))? else {
            return Ok(None);
        };
        if file.metadata()?.len() > limit {
            return Err(Error::Capacity("retry record bytes"));
        }
        Ok(Some(file))
    }

    fn replace(
        &mut self,
        name: &str,
        write: impl FnOnce(&mut File) -> Result<(), Error>,
    ) -> Result<(), Error> {
        if self.failed {
            return Err(Error::Incomplete);
        }
        let temp = self.path.join(NEXT_RECORD);
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = options.open(&temp)?;
        let saved = write(&mut file).and_then(|()| Ok(file.sync_all()?));
        if let Err(error) = saved {
            fs::remove_file(&temp)?;
            return Err(error);
        }
        #[cfg(all(test, unix))]
        let renamed = match FAIL_RENAME.get() {
            Some(record) if record == name => {
                FAIL_RENAME.set(None);
                Err(io::Error::other("rename failed"))
            }
            _ => Ok(()),
        };
        #[cfg(not(all(test, unix)))]
        let renamed = Ok(());
        let renamed = renamed
            .and_then(|()| fs::rename(&temp, self.path.join(name)))
            .and_then(|()| sync_directory(&self.directory).map(|_| ()));
        if let Err(error) = renamed {
            self.failed = true;
            return Err(error.into());
        }
        Ok(())
    }
}

/// Open without following a final symlink or reparse point. A Unix lock
/// file is also created owner-only; a Windows file inherits the private
/// directory's owner-only entry.
fn no_follow(options: &mut OpenOptions) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;

        options
            .mode(0o600)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;

        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
}

fn open_file(path: &Path) -> io::Result<Option<File>> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::custom_flags(
        &mut options,
        (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32,
    );
    #[cfg(windows)]
    no_follow(&mut options);
    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "retry file type",
        ));
    }
    Ok(Some(file))
}

impl Object {
    fn name(self) -> String {
        use std::fmt::Write as _;
        let mut name = format!("copy-{:02x}-", self.kind);
        for byte in self.id {
            write!(name, "{byte:02x}").expect("writing to String");
        }
        name
    }
}

// Limits cover staging, complete retained objects and the durable waiter file
// independently. The caller supplies the range commitments and verification work.
struct Cache {
    objects: BTreeMap<String, u64>,
    bytes: u64,
}

impl Cache {
    fn open(store: &Store, queue: &Queue, limits: Limits) -> Result<Self, Error> {
        let mut cache = Self {
            objects: BTreeMap::new(),
            bytes: 0,
        };
        let retained: BTreeSet<_> = queue
            .candidates
            .values()
            .flat_map(|job| job.retained.iter().copied())
            .chain(queue.genesis.values().map(|copy| copy.waiter.object))
            .map(Object::name)
            .collect();
        let mut removed = false;
        for entry in fs::read_dir(&store.path)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            if !name.strip_prefix("copy-").is_some_and(|s| {
                s.split_once('-').is_some_and(|(kind, id)| {
                    kind.len() == 2
                        && id.len() == 64
                        && kind
                            .bytes()
                            .chain(id.bytes())
                            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
                })
            }) {
                continue;
            }
            let file = open_file(&entry.path())?.ok_or(Error::Incomplete)?;
            if !retained.contains(name) {
                fs::remove_file(entry.path())?;
                removed = true;
                continue;
            }
            let size = file.metadata()?.len();
            if size > cache.available(limits)? {
                return Err(Error::Capacity("retained retry bytes"));
            }
            cache.objects.insert(name.to_owned(), size);
            cache.bytes += size;
        }
        if removed {
            sync_directory(&store.directory)?;
        }
        Ok(cache)
    }

    fn available(&self, limits: Limits) -> Result<u64, Error> {
        if self.objects.len() >= limits.cached_objects {
            return Err(Error::Capacity("retained retry objects"));
        }
        limits
            .cached_bytes
            .checked_sub(self.bytes)
            .ok_or(Error::Capacity("retained retry bytes"))
    }

    fn erase(&mut self, store: &Store, name: &str) -> Result<(), Error> {
        if let Some(size) = self.objects.get(name).copied() {
            match fs::remove_file(store.path.join(name)) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
            sync_directory(&store.directory)?;
            self.objects.remove(name);
            self.bytes -= size;
        }
        Ok(())
    }

    fn clear(&mut self, store: &Store) -> Result<(), Error> {
        while let Some(name) = self.objects.keys().next().cloned() {
            self.erase(store, &name)?;
        }
        Ok(())
    }
}

pub(crate) struct Attempt<'a, W> {
    pub peer: Peer,
    pub wire: &'a mut W,
    pub copies: &'a Copies<'a>,
    pub budget: &'a mut Budget,
    pub ancestry: &'a mut FetchBudget,
    pub deadline: Instant,
    pub verification_left: &'a mut u64,
    pub trusted_range: &'a mut dyn FnMut(Point, Get, u64) -> io::Result<Option<Hash>>,
    pub owner_length: &'a OwnerLength<'a>,
}

type OwnerLength<'a> = dyn Fn(Point, Point, HashContext, Hash) -> Option<u64> + 'a;

impl<W: Wire> Attempt<'_, W> {
    fn live(&self) -> Result<(), Error> {
        live(self.peer, self.wire, self.deadline)
    }
}

fn live(peer: Peer, wire: &impl Wire, deadline: Instant) -> Result<(), Error> {
    check_deadline(Instant::now(), deadline)?;
    peer.check_generation(wire.generation())
}

pub(crate) fn check_deadline(now: Instant, deadline: Instant) -> Result<(), Error> {
    if now >= deadline {
        return Err(Error::Deadline);
    }
    Ok(())
}

struct Timed<'a, W>(&'a mut W, Instant);

impl<W: Wire> Wire for Timed<'_, W> {
    fn generation(&self) -> u64 {
        self.0.generation()
    }
    fn locate(&mut self, peer: Peer, query: &Locate) -> Result<SidecarMessage, Error> {
        live(peer, self.0, self.1)?;
        let result = self.0.locate_until(peer, query, self.1);
        live(peer, self.0, self.1)?;
        result
    }
    fn fetch(&mut self, peer: Peer, get: Get) -> Result<SidecarMessage, Error> {
        live(peer, self.0, self.1)?;
        let result = self.0.fetch_until(peer, get, self.1);
        live(peer, self.0, self.1)?;
        result
    }
    fn invalid_copy(&mut self, peer: Peer) {
        self.0.invalid_copy(peer);
    }
}

pub(crate) struct Retry {
    store: Store,
    hello: Hello,
    limits: Limits,
    requests: u64,
    queue: Queue,
    checked: BTreeMap<Hash, (Anchor, u64)>,
    cache: Cache,
    catalog_miss: CatalogMiss,
    /// Bind a missing copy as a waiter instead of fetching it. A daemon sets
    /// this while it holds its writer, then fetches waiters without it.
    deferred: bool,
}

impl Retry {
    pub(crate) fn open(path: &Path, hello: Hello, limits: Limits) -> Result<Self, Error> {
        hello.check()?;
        let mut store = Store::open(path)?;
        use nacre_codec::Encode as _;
        let scope = (
            hello.route.net.network,
            hello.route.net.fork,
            hello.route.genesis,
            hello.split,
        );
        // A founding domain pins its own record: copies saved under an
        // earlier protocol never pass as founding copies after a restart.
        let mut record = match hello.protocol {
            DataProtocol::Origin => b"NACRE-RETRY-1".to_vec(),
            DataProtocol::Founding => b"NACRE-RETRY-8".to_vec(),
        };
        scope.0.encode(&mut record);
        scope.1.encode(&mut record);
        scope.2.encode(&mut record);
        scope.3.encode(&mut record);
        if let Some(mut file) = store.read("domain", record.len() as u64)? {
            let mut stored = Vec::new();
            file.read_to_end(&mut stored)?;
            if stored != record {
                return Err(Error::Domain);
            }
            store.reap_temporary()?;
        } else {
            // A missing pin with existing state is an incomplete store.
            for entry in fs::read_dir(&store.path)? {
                let name = entry?.file_name();
                if matches!(name.to_str(), Some("requests" | "queue" | "archive"))
                    || name.as_encoded_bytes().starts_with(b"copy-")
                {
                    return Err(Error::Incomplete);
                }
            }
            store.reap_temporary()?;
            store.replace("domain", |file| Ok(file.write_all(&record)?))?;
        }
        let requests = match store.read("requests", 8)? {
            Some(mut file) => {
                let mut bytes = [0; 8];
                file.read_exact(&mut bytes)?;
                u64::from_le_bytes(bytes)
            }
            None => 0,
        };
        let queue: Queue = match store.read("queue", limits.record_bytes)? {
            Some(file) => {
                serde_json::from_reader(file.take(limits.record_bytes)).map_err(io::Error::other)?
            }
            None => Queue::default(),
        };
        check_waiters(&queue, limits)?;
        if queue
            .candidates
            .last_key_value()
            .is_some_and(|(&id, _)| id == 0 || id > requests)
        {
            return Err(Error::Incomplete);
        }
        let cache = Cache::open(&store, &queue, limits)?;
        let mut checked = BTreeMap::new();
        for job in queue.candidates.values() {
            let mut parent = job.common;
            for point in &job.checked {
                if parent.height.checked_add(1) != Some(point.height)
                    || checked
                        .insert(point.id, (parent, point.height))
                        .is_some_and(|edge| edge != (parent, point.height))
                {
                    return Err(Error::Incomplete);
                }
                parent = *point;
            }
        }
        Ok(Self {
            store,
            hello,
            limits,
            requests,
            queue,
            checked,
            cache,
            catalog_miss: CatalogMiss::default(),
            deferred: false,
        })
    }

    /// While deferred, a copy missing from the private cache is saved as the
    /// candidate's waiter and the step returns [`Error::Missing`] without any
    /// transport request. [`Retry::fetch_waiter`] then copies it.
    pub(crate) fn defer_copies(&mut self, deferred: bool) {
        self.deferred = deferred;
    }

    fn domain<S: CatalogSource, O: BorrowMut<Coordinator<S>>>(
        &mut self,
        archive: &Archive<S, O>,
        peer: Peer,
    ) -> Result<(), Error> {
        let expected = (self.hello.route, self.hello.split);
        if (archive.route, archive.split) != expected || !peer.in_domain(&self.hello) {
            return Err(Error::Domain);
        }
        self.bind_archive(archive)
    }

    fn bind_archive<S: CatalogSource, O: BorrowMut<Coordinator<S>>>(
        &mut self,
        archive: &Archive<S, O>,
    ) -> Result<(), Error> {
        let mut identity = [0; 16];
        identity[..8].copy_from_slice(&archive.identity.0.to_le_bytes());
        identity[8..].copy_from_slice(&archive.identity.1.to_le_bytes());
        if let Some(mut file) = self.store.read("archive", identity.len() as u64)? {
            let mut stored = [0; 16];
            file.read_exact(&mut stored)?;
            if identity == stored {
                return Ok(());
            }
            if !self.queue.candidates.is_empty() || !self.queue.genesis.is_empty() {
                return Err(Error::ArchiveIdentity {
                    stored,
                    current: identity,
                });
            }
        } else if !self.queue.candidates.is_empty() {
            return Err(Error::Incomplete);
        }
        self.store
            .replace("archive", |file| Ok(file.write_all(&identity)?))
    }

    fn save(&mut self, queue: Queue) -> Result<(), Error> {
        check_waiters(&queue, self.limits)?;
        let limit = self.limits.record_bytes;
        // Serialize to a counting sink first. Refuse before creating a new file.
        serde_json::to_writer(RecordLimit(limit), &queue).map_err(|error| {
            if error.io_error_kind() == Some(io::ErrorKind::StorageFull) {
                Error::Capacity("retry record bytes")
            } else {
                io::Error::other(error).into()
            }
        })?;
        self.store.replace("queue", |file| {
            // One buffered pass. The store syncs the file after this returns.
            let mut writer = io::BufWriter::new(file);
            serde_json::to_writer(&mut writer, &queue).map_err(io::Error::other)?;
            Ok(writer.flush()?)
        })?;
        self.queue = queue;
        Ok(())
    }

    fn update(&mut self, job: u64, change: impl FnOnce(&mut Candidate)) -> Result<(), Error> {
        let mut queue = self.queue.clone();
        change(queue.candidates.get_mut(&job).ok_or(Error::Incomplete)?);
        self.save(queue)
    }

    pub(crate) fn waiters(&self) -> impl Iterator<Item = Waiter> + '_ {
        self.queue.waiters()
    }

    /// Whether a failed durable replacement closed the store to writes for
    /// this session. No later request can be issued.
    pub(crate) fn failed(&self) -> bool {
        self.store.failed
    }

    pub(crate) fn jobs(&self) -> impl Iterator<Item = u64> + '_ {
        self.queue.candidates.keys().copied()
    }

    /// Fetch one of the catalog roots committed by the checked genesis
    /// definition before the follower can open its coordinator.
    pub(crate) fn fetch_genesis_catalog(
        &mut self,
        bundle: &GenesisBundle,
        key: ObjectKey,
        attempt: &mut Attempt<'_, impl Wire>,
    ) -> Result<(), Error> {
        let parent = Anchor {
            height: 0,
            id: bundle.genesis.hash(),
        };
        if !attempt.peer.in_domain(&self.hello)
            || self.hello.route.genesis != parent.id
            || bundle.genesis.rules != bundle.rules.hash()
        {
            return Err(Error::Domain);
        }
        let expected = match key.kind {
            ObjectKind::Pool => bundle.rules.pool,
            ObjectKind::Suites => bundle.rules.guards,
            _ => return Err(Error::Domain),
        };
        if key.id != expected {
            return Err(Error::Domain);
        }
        attempt.live()?;
        let context = key.kind.context();
        let object = Object {
            kind: key.kind as u8,
            id: key.id,
        };
        let waiter = Waiter {
            parent: parent.id,
            child: parent.id,
            object,
            length: (attempt.owner_length)(parent.into(), parent.into(), context, key.id),
        };
        if self
            .cached(object, waiter.length, context, attempt.verification_left)?
            .is_some()
        {
            if self
                .queue
                .genesis
                .get(&object.kind)
                .is_some_and(|copy| copy.ready)
            {
                return Ok(());
            }
        } else {
            let mut queue = self.queue.clone();
            queue.genesis.insert(
                object.kind,
                GenesisCopy {
                    waiter,
                    ready: false,
                },
            );
            self.save(queue)?;
            self.copy(parent, waiter, context, attempt)?;
        }
        let mut queue = self.queue.clone();
        queue.genesis.insert(
            object.kind,
            GenesisCopy {
                waiter,
                ready: true,
            },
        );
        self.save(queue)
    }

    pub(crate) fn discover<S: CatalogSource, O: BorrowMut<Coordinator<S>>>(
        &mut self,
        archive: &Archive<S, O>,
        limit: u16,
        attempt: &mut Attempt<'_, impl Wire>,
    ) -> Result<Option<u64>, Error> {
        attempt.live()?;
        let query = self.discovery_query(archive, attempt.peer, limit)?;
        self.discover_page(&query, attempt)
    }

    /// The archive half of [`Retry::discover`]: sparse anchors from the
    /// published head under a durable request number.
    pub(crate) fn discovery_query<S: CatalogSource, O: BorrowMut<Coordinator<S>>>(
        &mut self,
        archive: &Archive<S, O>,
        peer: Peer,
        limit: u16,
    ) -> Result<Locate, Error> {
        self.domain(archive, peer)?;
        let read = archive.owner().read(Select::Head)?;
        let mut query = Locate::from_history(0, read.at().height, limit, |h| {
            read.ancestor(h).ok().map(|at| at.block_id)
        })?;
        query.request = issue(&mut self.store, &mut self.requests)?;
        Ok(query)
    }

    /// The transport half of [`Retry::discover`]. It needs no archive.
    pub(crate) fn discover_page(
        &mut self,
        query: &Locate,
        attempt: &mut Attempt<'_, impl Wire>,
    ) -> Result<Option<u64>, Error> {
        let page = self.locate_page(query, attempt)?;
        self.record_page(query, &page, 0, attempt.budget.anchors)
    }

    /// Send a discovery query and check the reply. It saves nothing.
    pub(crate) fn locate_page(
        &mut self,
        query: &Locate,
        attempt: &mut Attempt<'_, impl Wire>,
    ) -> Result<Page, Error> {
        if !attempt.peer.in_domain(&self.hello) {
            return Err(Error::Domain);
        }
        query_page(attempt, query)
    }

    /// Save a checked discovery page as a candidate. The first `known`
    /// entries are already checked by the archive's owner: the candidate
    /// starts after them, and an exhausted known page saves nothing.
    pub(crate) fn record_page(
        &mut self,
        query: &Locate,
        page: &Page,
        known: usize,
        anchors: usize,
    ) -> Result<Option<u64>, Error> {
        let Some(common) = page.common else {
            return Err(Error::Missing);
        };
        let entries = page.entries.as_slice();
        if entries.is_empty() {
            return Ok(None);
        }
        if entries.len() > anchors {
            return Err(Error::Capacity("retry descendants"));
        }
        let known = known.min(entries.len());
        let (common, entries) = match known.checked_sub(1) {
            Some(last) => (entries[last], &entries[known..]),
            None => (common, entries),
        };
        if entries.is_empty() && !page.more {
            return Ok(None);
        }
        if let Some((&id, _)) = self.queue.candidates.iter().find(|(_, job)| {
            job.common == common.into()
                && job.more == page.more
                && job
                    .checked
                    .iter()
                    .chain(&job.pending)
                    .map(|p| Point::from(*p))
                    .eq(entries.iter().copied())
        }) {
            return Ok(Some(id));
        }
        let id = query.request;
        let mut queue = self.queue.clone();
        queue.candidates.insert(
            id,
            Candidate {
                common: common.into(),
                checked: Vec::new(),
                pending: entries.iter().copied().map(Anchor::from).collect(),
                more: page.more,
                waiter: None,
                prepared: None,
                retained: BTreeSet::new(),
            },
        );
        self.save(queue)?;
        Ok(Some(id))
    }

    /// Request the next saved page for a candidate whose scheduled
    /// descendants have all been checked. It needs no archive.
    pub(crate) fn extend_pending(
        &mut self,
        id: u64,
        limit: u16,
        attempt: &mut Attempt<'_, impl Wire>,
    ) -> Result<bool, Error> {
        attempt.live()?;
        let job = self.queue.candidates.get(&id).ok_or(Error::Incomplete)?;
        if job.ready() || !job.pending.is_empty() {
            return Ok(false);
        }
        self.extend(id, limit, attempt)?;
        Ok(true)
    }

    /// Copy a candidate's saved waiter into the private cache. It needs no
    /// archive, so a daemon can run it outside its writer section.
    pub(crate) fn fetch_waiter(
        &mut self,
        id: u64,
        attempt: &mut Attempt<'_, impl Wire>,
    ) -> Result<bool, Error> {
        attempt.live()?;
        let job = self.queue.candidates.get(&id).ok_or(Error::Incomplete)?;
        let (Some(waiter), parent) = (job.waiter, job.parent()) else {
            return Ok(false);
        };
        let context = waiter_context(waiter.object.kind).ok_or(Error::Domain)?;
        if self
            .cached(
                waiter.object,
                waiter.length,
                context,
                attempt.verification_left,
            )?
            .is_some()
        {
            return Ok(false);
        }
        self.copy(parent, waiter, context, attempt)?;
        Ok(true)
    }

    /// Whether a saved candidate already schedules or checked this block.
    pub(crate) fn contains(&self, id: Hash) -> bool {
        self.queue.candidates.values().any(|job| {
            job.common.id == id || job.checked.iter().chain(&job.pending).any(|p| p.id == id)
        })
    }

    /// Whether any of these blocks is checked or scheduled by the candidate.
    pub(crate) fn overlaps(&self, id: u64, blocks: &BTreeSet<Hash>) -> bool {
        self.queue.candidates.get(&id).is_some_and(|job| {
            job.checked
                .iter()
                .chain(&job.pending)
                .any(|point| blocks.contains(&point.id))
        })
    }

    /// The checked parent and the next scheduled block of a candidate.
    pub(crate) fn next(&self, id: u64) -> Option<(Hash, Hash)> {
        let job = self.queue.candidates.get(&id)?;
        let point = job.pending.front()?;
        Some((job.parent().id, point.id))
    }

    /// Record the next scheduled block as checked. The archive's owner has
    /// already checked it on a retained branch, so nothing is fetched.
    pub(crate) fn skip_checked<S: CatalogSource, O: BorrowMut<Coordinator<S>>>(
        &mut self,
        archive: &Archive<S, O>,
        id: u64,
        copies: &Copies<'_>,
    ) -> Result<bool, Error> {
        let job = self.queue.candidates.get(&id).ok_or(Error::Incomplete)?;
        let point = *job.pending.front().ok_or(Error::Incomplete)?;
        if job.parent().height.checked_add(1) != Some(point.height) {
            return Err(Error::Incomplete);
        }
        self.record_parent(archive, id, point, copies)
    }

    /// End an unfinished candidate whose checked parent is an unsupported
    /// activation parent (spec 10 §4) before anything more is requested for it: a
    /// page, a child header or its data. Returns whether it ended. A daemon
    /// calls this under its writer before a page request it makes without
    /// one, so a reopened store never waits on such a page.
    pub(crate) fn settle_boundary<S: CatalogSource, O: BorrowMut<Coordinator<S>>>(
        &mut self,
        archive: &Archive<S, O>,
        id: u64,
        copies: &Copies<'_>,
    ) -> Result<bool, Error> {
        let job = self.queue.candidates.get(&id).ok_or(Error::Incomplete)?;
        if job.ready() {
            return Ok(false);
        }
        // A parent this archive holds no staged entry for, or a selection
        // waiting on an excluded tip, decides nothing here.
        match archive.owner().unsupported_boundary(job.parent().id) {
            Ok(true) => {}
            Ok(false) | Err(Failure::Pending) => return Ok(false),
            Err(error) => return Err(error.into()),
        }
        self.end(id, copies)?;
        Ok(true)
    }

    /// Drop a candidate this archive cannot check, keeping no waiter.
    pub(crate) fn abandon(&mut self, id: u64, copies: &Copies<'_>) -> Result<(), Error> {
        let released = self
            .queue
            .candidates
            .get(&id)
            .ok_or(Error::Incomplete)?
            .retained
            .clone();
        self.retire_staged(id, &released, copies)?;
        let mut queue = self.queue.clone();
        queue.candidates.remove(&id);
        self.save(queue)?;
        self.reap(released)
    }

    /// Candidates whose suffix is still scheduled or waiting for data.
    pub(crate) fn unfinished(&self) -> impl Iterator<Item = u64> + '_ {
        self.queue
            .candidates
            .iter()
            .filter(|(_, job)| !job.ready())
            .map(|(&id, _)| id)
    }

    /// The last advertised point of a candidate: its checked suffix and the
    /// scheduled points that remain claims.
    pub(crate) fn claimed(&self, id: u64) -> Option<(u64, u64)> {
        let job = self.queue.candidates.get(&id)?;
        let checked = job.parent().height;
        let claimed = job.pending.back().map_or(checked, |point| point.height);
        Some((checked, claimed))
    }

    fn extend(
        &mut self,
        id: u64,
        limit: u16,
        attempt: &mut Attempt<'_, impl Wire>,
    ) -> Result<(), Error> {
        if self.deferred {
            return Err(Error::Missing);
        }
        let candidate = &self.queue.candidates[&id];
        let parent = candidate.parent();
        let mut query = Locate {
            request: 0,
            anchors: Points::new(vec![parent.into()])?,
            limit,
        };
        Control::Locate(query.clone()).check(attempt.peer.route)?;
        query.request = issue(&mut self.store, &mut self.requests)?;
        let page = query_page(attempt, &query)?;
        if page.common != Some(parent.into()) {
            return Err(Error::Reply);
        }
        let anchors = candidate
            .checked
            .len()
            .checked_add(page.entries.as_slice().len())
            .ok_or(Error::Capacity("retry descendants"))?;
        if anchors > attempt.budget.anchors {
            return Err(Error::Capacity("retry descendants"));
        }
        self.update(id, |job| {
            job.pending
                .extend(page.entries.as_slice().iter().copied().map(Anchor::from));
            job.more = page.more;
        })
    }

    /// Check the next saved descendant. A replacement publisher need only
    /// answer Get for a saved page. It need not advertise or retain that page.
    /// The block's private check scores under the caller's lock.
    pub(crate) fn advance<S: CatalogSource, O: BorrowMut<Coordinator<S>>>(
        &mut self,
        archive: &mut Archive<S, O>,
        id: u64,
        limit: u16,
        attempt: &mut Attempt<'_, impl Wire>,
    ) -> Result<bool, Error> {
        match self.advance_with(archive, id, limit, attempt, Stager::Inline)? {
            Advance::Done(more) => Ok(more),
            Advance::Check(_) => unreachable!("an inline stage scores its own check"),
        }
    }

    /// [`Self::advance`] for a caller that releases its lock while the block's
    /// private check scores (spec 03 Backends and node scoring). A check that
    /// must score is returned before anything is recorded. Pass its rows back
    /// with the same job to finish the step: staging then repeats every check.
    pub(crate) fn advance_or_check<S: CatalogSource, O: BorrowMut<Coordinator<S>>>(
        &mut self,
        archive: &mut Archive<S, O>,
        id: u64,
        limit: u16,
        attempt: &mut Attempt<'_, impl Wire>,
        checked: Option<CheckedRows>,
    ) -> Result<Advance, Error> {
        self.advance_with(archive, id, limit, attempt, Stager::Defer(checked))
    }

    fn advance_with<S: CatalogSource, O: BorrowMut<Coordinator<S>>>(
        &mut self,
        archive: &mut Archive<S, O>,
        id: u64,
        limit: u16,
        attempt: &mut Attempt<'_, impl Wire>,
        stager: Stager,
    ) -> Result<Advance, Error> {
        attempt.live()?;
        self.domain(archive, attempt.peer)?;
        let job = self.queue.candidates.get(&id).ok_or(Error::Incomplete)?;
        if job.ready() || self.settle_boundary(archive, id, attempt.copies)? {
            return Ok(Advance::Done(false));
        }
        let job = &self.queue.candidates[&id];
        if job.pending.is_empty() {
            // A stopped coordinator never schedules a new page.
            archive.owner().read(Select::Head)?;
            self.extend(id, limit, attempt)?;
        }
        let job = &self.queue.candidates[&id];
        let Some(point) = job.pending.front().copied() else {
            return Ok(Advance::Done(false));
        };
        let parent = job.parent();
        if parent.height.checked_add(1) != Some(point.height) {
            return Err(Error::Incomplete);
        }
        if job
            .checked
            .len()
            .checked_add(job.pending.len())
            .is_none_or(|n| n > attempt.budget.anchors)
        {
            return Err(Error::Capacity("retry descendants"));
        }
        let at = archive.owner().read(Select::Head)?;
        if self.checked.get(&point.id) == Some(&(parent, point.height)) {
            return self
                .record_parent(archive, id, point, attempt.copies)
                .map(Advance::Done);
        }
        // Locate's sparse anchors can put already published blocks in a page.
        if at
            .ancestor(point.height)
            .is_ok_and(|at| at.block_id == point.id)
            && at
                .ancestor(parent.height)
                .is_ok_and(|at| at.block_id == parent.id)
            && job.prepared.is_none()
        {
            return self
                .record_parent(archive, id, point, attempt.copies)
                .map(Advance::Done);
        }
        let catalog = self.catalog_miss.clone();
        let staged = match stager {
            // The first pass restored and budgeted this block's copies. Its
            // scored rows carry the same input back.
            Stager::Defer(Some(rows)) if rows.id() == point.id => {
                attempt.live()?;
                catalog.clear();
                archive.owner_mut().stage_checked(rows)
            }
            stager => {
                if attempt.budget.blocks == 0 {
                    return Err(Error::Capacity("block checks"));
                }
                if let Some(waiter) = job
                    .waiter
                    .filter(|waiter| (24..=30).contains(&waiter.object.kind))
                {
                    let context = catalog_context(waiter.object.kind).ok_or(Error::Domain)?;
                    self.load(id, parent, waiter, context, attempt)?;
                }
                let input = match self.queue.candidates[&id].prepared.clone() {
                    Some(prepared) => self.restore(id, parent, point, prepared, attempt)?,
                    None => match self.assemble(archive, id, parent, point, attempt) {
                        Err(Error::Archive(Failure::Unsupported)) => {
                            return self.end_unsupported(archive, id, parent, attempt.copies);
                        }
                        input => input?,
                    },
                };
                attempt.live()?;
                attempt.budget.blocks -= 1;
                catalog.clear();
                match stager {
                    Stager::Inline => archive.owner_mut().stage(input).map(Staging::Staged),
                    Stager::Defer(_) => archive.owner_mut().stage_or_check(input),
                }
            }
        };
        match staged {
            Ok(Staging::Staged(checked)) if checked == point.id => self
                .record_parent(archive, id, point, attempt.copies)
                .map(Advance::Done),
            Ok(Staging::Staged(_)) => Err(Error::Reply),
            Ok(Staging::Check(check)) => Ok(Advance::Check(check)),
            Err(Failure::Unsupported) => self.end_unsupported(archive, id, parent, attempt.copies),
            Err(error) => {
                if matches!(error, Failure::Pending)
                    && let Some(key) = catalog.take()
                {
                    let kind = transport::owner_kind(key.kind.context()).ok_or(Error::Domain)?;
                    self.bind(
                        id,
                        Waiter {
                            parent: parent.id,
                            child: point.id,
                            object: Object { kind, id: key.id },
                            length: None,
                        },
                    )?;
                } else if transport::rejects_candidate(&error) || matches!(error, Failure::Exam(_))
                {
                    self.end(id, attempt.copies)?;
                }
                Err(error.into())
            }
        }
    }

    fn record_checked(
        &mut self,
        job: u64,
        point: Anchor,
        copies: &Copies<'_>,
    ) -> Result<bool, Error> {
        let parent = self.queue.candidates[&job].parent();
        let released = self.queue.candidates[&job].retained.clone();
        self.retire_staged(job, &released, copies)?;
        self.update(job, |candidate| {
            candidate.checked.push(point);
            candidate.pending.pop_front();
            candidate.waiter = None;
            candidate.prepared = None;
            candidate.retained.clear();
        })?;
        self.checked.insert(point.id, (parent, point.height));
        self.reap(released)?;
        Ok(!self.queue.candidates[&job].ready())
    }

    /// [`Self::record_checked`], then end the candidate at once if `point`
    /// is an unsupported activation parent (spec 10 §4). Returns whether the
    /// candidate has more to check.
    fn record_parent<S: CatalogSource, O: BorrowMut<Coordinator<S>>>(
        &mut self,
        archive: &Archive<S, O>,
        job: u64,
        point: Anchor,
        copies: &Copies<'_>,
    ) -> Result<bool, Error> {
        let more = self.record_checked(job, point, copies)?;
        Ok(more && !self.settle_boundary(archive, job, copies)?)
    }

    /// End a candidate before a child no archive running this software can
    /// check: its checked parent schedules an upgrade without local support
    /// (spec 10 §4). The checked prefix stays for selection. Any other unsupported
    /// child keeps the candidate waiting for another source.
    fn end_unsupported<S: CatalogSource, O: BorrowMut<Coordinator<S>>>(
        &mut self,
        archive: &Archive<S, O>,
        job: u64,
        parent: Anchor,
        copies: &Copies<'_>,
    ) -> Result<Advance, Error> {
        if !archive.owner().unsupported_boundary(parent.id)? {
            return Err(Failure::Unsupported.into());
        }
        self.end(job, copies)?;
        Ok(Advance::Done(false))
    }

    /// Schedule nothing more for a candidate. Its checked prefix stays.
    fn end(&mut self, job: u64, copies: &Copies<'_>) -> Result<(), Error> {
        let released = self.queue.candidates[&job].retained.clone();
        self.retire_staged(job, &released, copies)?;
        self.update(job, |candidate| {
            candidate.pending.clear();
            candidate.more = false;
            candidate.waiter = None;
            candidate.prepared = None;
            candidate.retained.clear();
        })?;
        self.reap(released)
    }

    fn retire_staged(
        &self,
        job: u64,
        released: &BTreeSet<Object>,
        copies: &Copies<'_>,
    ) -> Result<(), Error> {
        for &object in released {
            if !self.cache.objects.contains_key(&object.name())
                && !self
                    .queue
                    .genesis
                    .values()
                    .any(|copy| copy.waiter.object == object)
                && !self
                    .queue
                    .candidates
                    .iter()
                    .any(|(&other, candidate)| other != job && candidate.retained.contains(&object))
            {
                copies.quota.discard_recovery(object.kind, object.id)?;
            }
        }
        Ok(())
    }

    fn reap(&mut self, released: BTreeSet<Object>) -> Result<(), Error> {
        for object in released {
            if !self.queue.retains(object) {
                self.cache.erase(&self.store, &object.name())?;
            }
        }
        Ok(())
    }

    fn bind(&mut self, job: u64, waiter: Waiter) -> Result<(), Error> {
        if self.queue.candidates[&job].waiter == Some(waiter) {
            return Ok(());
        }
        self.update(job, |candidate| {
            candidate.waiter = Some(waiter);
            candidate.retained.insert(waiter.object);
        })
    }

    fn assemble<S: CatalogSource, O: BorrowMut<Coordinator<S>>>(
        &mut self,
        archive: &Archive<S, O>,
        job: u64,
        parent: Anchor,
        child: Anchor,
        attempt: &mut Attempt<'_, impl Wire>,
    ) -> Result<BlockInput, Error> {
        let mut remaining = attempt.budget.read_bytes;
        let mut source_error = None;
        let result = archive.owner().assemble_package(
            parent.id,
            child.id,
            &mut remaining,
            attempt.budget.retained_bytes,
            attempt.budget.scratch_bytes,
            |context, id| {
                let result = (|| {
                    let kind = transport::owner_kind(context).ok_or(Error::Domain)?;
                    let waiter = Waiter {
                        parent: parent.id,
                        child: child.id,
                        object: Object { kind, id },
                        length: (attempt.owner_length)(parent.into(), child.into(), context, id)
                            .or_else(|| (attempt.copies.owner_length)(context, id)),
                    };
                    self.load(job, parent, waiter, context, attempt)
                })();
                result.map_err(|error| {
                    source_error = Some(error);
                    io::Error::other("retry owner copy unavailable")
                })
            },
        );
        attempt.budget.read_bytes = remaining;
        if let Some(error) = source_error {
            return Err(error);
        }
        let input = match result {
            Ok(input) => input,
            Err(error) => {
                if transport::rejects_candidate(&error) {
                    self.end(job, attempt.copies)?;
                }
                return Err(error.into());
            }
        };
        // Write the prepared recipe before calling stage. A crash can land
        // between the coordinator's durable block and our next checked cursor.
        // On reopen, stage accepts the same bytes idempotently; reassembling
        // from the old parent could instead hit an advanced staging cursor.
        let prepared = Prepared::from_input(&input)?;
        self.update(job, |candidate| {
            candidate.prepared = Some(prepared);
            candidate.waiter = None;
        })?;
        Ok(input)
    }

    fn restore(
        &mut self,
        job: u64,
        parent: Anchor,
        child: Anchor,
        prepared: Prepared,
        attempt: &mut Attempt<'_, impl Wire>,
    ) -> Result<BlockInput, Error> {
        let mut retained = attempt.budget.retained_bytes;
        let retained_limit = retained;
        let scratch = attempt.budget.scratch_bytes;
        let mut read = |copy: CopyLength, context| {
            retained = retained
                .checked_sub(copy.length)
                .ok_or(Error::Capacity("package retained bytes"))?;
            let needed = copy
                .length
                .checked_add(1)
                .ok_or(Error::Capacity("package read bytes"))?;
            if needed > attempt.budget.read_bytes {
                return Err(Error::Capacity("package read bytes"));
            }
            let waiter = Waiter {
                parent: parent.id,
                child: child.id,
                object: copy.object,
                length: Some(copy.length),
            };
            let file = self.load(job, parent, waiter, context, attempt)?;
            let length = usize::try_from(copy.length)
                .map_err(|_| Error::Capacity("package retained bytes"))?;
            let mut raw = Vec::new();
            raw.try_reserve_exact(length)
                .map_err(|_| Error::Capacity("package retained bytes"))?;
            let read = file.take(copy.length).read_to_end(&mut raw);
            attempt.budget.read_bytes -= raw.len() as u64;
            read?;
            if raw.len() != length {
                return Err(Error::Incomplete);
            }
            attempt.budget.read_bytes -= 1;
            Ok(raw)
        };
        if prepared.header.object
            != (Object {
                kind: 5,
                id: child.id,
            })
            || prepared.body.object.kind != 6
        {
            return Err(Error::Incomplete);
        }
        let header = read(prepared.header, HashContext::BlockHeader)?;
        let envelope = HeaderEnvelope::decode_framed(&header)?;
        let parsed = envelope.fields();
        if parsed
            .package_bytes
            .min(nacre_p2p::transfer::PART_BYTES as u64)
            > scratch
        {
            return Err(Error::Capacity("package scratch bytes"));
        }
        if (
            h(HashContext::BlockHeader, &header),
            parsed.parent,
            parsed.height,
            parsed.body_id,
        ) != (child.id, parent.id, child.height, prepared.body.object.id)
        {
            return Err(Error::Incomplete);
        }
        let body = read(prepared.body, HashContext::BlockBody)?;
        let mut payloads = BTreeMap::new();
        for copy in prepared.payloads {
            if copy.object.kind != 20 || payloads.contains_key(&copy.object.id) {
                return Err(Error::Incomplete);
            }
            payloads.insert(copy.object.id, read(copy, HashContext::EditPayload)?);
        }
        if let Some(page) = prepared.page {
            // Each owner keeps its own kind and digest: the Manifest under
            // the page model, then the Chunk records by their raw fields.
            let mut copies = page.copies.into_iter();
            let manifest = copies
                .next()
                .filter(|copy| {
                    copy.object
                        == Object {
                            kind: 17,
                            id: page.model,
                        }
                })
                .ok_or(Error::Incomplete)?;
            let chunks: Vec<_> = copies.collect();
            if chunks.iter().any(|copy| copy.object.kind != 16) {
                return Err(Error::Incomplete);
            }
            let chunk_bytes = chunks
                .iter()
                .try_fold(0u64, |total, copy| total.checked_add(copy.length))
                .filter(|&total| total <= retained_limit)
                .and_then(|total| usize::try_from(total).ok())
                .ok_or(Error::Capacity("package retained bytes"))?;
            let mut supplement = read(manifest, HashContext::Manifest)?;
            supplement
                .try_reserve_exact(chunk_bytes)
                .map_err(|_| Error::Capacity("package retained bytes"))?;
            for copy in chunks {
                supplement.extend_from_slice(&read(copy, HashContext::Chunk)?);
            }
            if payloads.insert(page.model, supplement).is_some() {
                return Err(Error::Incomplete);
            }
        }
        Ok(BlockInput {
            header,
            body,
            payloads,
        })
    }

    fn load(
        &mut self,
        job: u64,
        parent: Anchor,
        waiter: Waiter,
        context: HashContext,
        attempt: &mut Attempt<'_, impl Wire>,
    ) -> Result<File, Error> {
        if let Some(file) = self.cached(
            waiter.object,
            waiter.length,
            context,
            attempt.verification_left,
        )? {
            if !self.queue.candidates[&job]
                .retained
                .contains(&waiter.object)
            {
                self.update(job, |candidate| {
                    candidate.retained.insert(waiter.object);
                })?;
            }
            return Ok(file);
        }
        self.bind(job, waiter)?;
        if self.deferred {
            return Err(Error::Missing);
        }
        self.copy(parent, waiter, context, attempt)
    }

    fn cached(
        &mut self,
        object: Object,
        length: Option<u64>,
        context: HashContext,
        verification: &mut u64,
    ) -> Result<Option<File>, Error> {
        let name = object.name();
        let Some(&size) = self.cache.objects.get(&name) else {
            return Ok(None);
        };
        if let Some(mut file) = open_file(&self.store.path.join(&name))? {
            if length.is_some_and(|expected| expected != size) {
                // The verified owner may have a different size to the requested
                // extent. Do not remove a copy on an unverified length claim.
                return Err(Error::Reply);
            }
            if file.metadata()?.len() == size {
                use std::io::Seek as _;
                *verification = verification
                    .checked_sub(size)
                    .ok_or(Error::Capacity("retry verification bytes"))?;
                let mut hasher = transport::OwnerDigest::new(context);
                let count = io::copy(&mut (&file).take(size), &mut hasher)?;
                if count == size
                    && (&file).read(&mut [0])? == 0
                    && hasher.finalize() == Some(object.id)
                {
                    file.rewind()?;
                    return Ok(Some(file));
                }
            }
        }
        self.cache.erase(&self.store, &name)?;
        Ok(None)
    }

    fn copy(
        &mut self,
        parent: Anchor,
        waiter: Waiter,
        context: HashContext,
        attempt: &mut Attempt<'_, impl Wire>,
    ) -> Result<File, Error> {
        attempt.live()?;
        if transport::owner_kind(context) != Some(waiter.object.kind) {
            return Err(Error::Domain);
        }
        let available = self.cache.available(self.limits)?;
        let name = waiter.object.name();
        let path = self.store.path.join(&name);
        let spec = transport::CopySpec {
            kind: waiter.object.kind,
            id: waiter.object.id,
            owner_length: waiter.length,
            hasher: transport::OwnerDigest::new(context),
        };
        let anchor = parent.into();
        let mut trust = |get, total| (attempt.trusted_range)(anchor, get, total);
        let recovery = transport::Recovery {
            hello: &self.hello,
            anchor,
            verification_left: attempt.verification_left,
            trusted_range: &mut trust,
        };
        let budget = if waiter.object.kind == 5 {
            &mut *attempt.ancestry
        } else {
            &mut attempt.budget.fetch
        };
        let owner_bytes = budget.owner_bytes;
        budget.owner_bytes = owner_bytes.min(available);
        let result = attempt.copies.transfer(
            &mut Timed(attempt.wire, attempt.deadline),
            attempt.peer,
            budget,
            spec,
            &path,
            || issue(&mut self.store, &mut self.requests),
            Some(recovery),
        );
        budget.owner_bytes = owner_bytes;
        if let Err(error) = result {
            if matches!(error, Error::WrongCopy { .. }) {
                attempt
                    .copies
                    .quota
                    .discard_recovery(waiter.object.kind, waiter.object.id)?;
            }
            return Err(error);
        }
        let file = match open_file(&path) {
            Ok(Some(file)) => file,
            result => {
                // Reopen inventories the installed object before another
                // transfer can spend its retained storage allowance.
                self.store.failed = true;
                return Err(result.err().map_or(Error::Incomplete, Error::Io));
            }
        };
        let size = file.metadata()?.len();
        self.cache.bytes += size;
        self.cache.objects.insert(name, size);
        Ok(file)
    }

    /// Run selection once after each admitted suffix has been checked or
    /// rejected by its owner. Evidence is passed to the coordinator before it
    /// selects, using the caller's independent proof allowance.
    pub(crate) fn follow<'a, S: CatalogSource, O: BorrowMut<Coordinator<S>>>(
        &mut self,
        archive: &mut Archive<S, O>,
        evidence: impl IntoIterator<Item = (Hash, &'a [u8])>,
    ) -> Result<Switch, Error> {
        if (archive.route, archive.split) != (self.hello.route, self.hello.split) {
            return Err(Error::Domain);
        }
        self.bind_archive(archive)?;
        if self.queue.candidates.values().any(|job| !job.ready())
            || self.queue.genesis.values().any(|copy| !copy.ready)
            || self.store.failed
        {
            return Err(Error::Incomplete);
        }
        let result = archive.follow(&[], evidence)?;
        self.save(Queue::default())?;
        self.checked.clear();
        self.cache.clear(&self.store)?;
        Ok(result)
    }

    /// File available evidence while descendants are waiting for data.
    pub(crate) fn dispute<S: CatalogSource, O: BorrowMut<Coordinator<S>>>(
        &mut self,
        archive: &mut Archive<S, O>,
        peer: Peer,
        bytes: &[u8],
    ) -> Result<bool, Error> {
        self.domain(archive, peer)?;
        archive
            .owner_mut()
            .dispute(peer.key, bytes)
            .map_err(Error::Archive)
    }

    /// Find a transport digest for the exact selector, then use its inventory
    /// length for Get. The filing or replay owner verifies the decoded object.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn locate_copy(
        &mut self,
        peer: Peer,
        wire: &mut impl Wire,
        selector: Find,
        copies: &Copies<'_>,
        budget: &mut FetchBudget,
        deadline: Instant,
    ) -> Result<File, Error> {
        if !peer.in_domain(&self.hello) {
            return Err(Error::Domain);
        }
        let hasher = gossip::transport_hasher(selector.kind).ok_or(Error::Domain)?;
        Control::Find(selector).check(peer.route)?;
        live(peer, wire, deadline)?;
        let query = Find {
            request: issue(&mut self.store, &mut self.requests)?,
            ..selector
        };
        let received = wire.find_until(peer, query, deadline);
        live(peer, wire, deadline)?;
        let SidecarMessage::ReceiveControl {
            route,
            peer: source,
            packet,
        } = received?
        else {
            return Err(Error::Reply);
        };
        if (route, source) != (peer.route, peer.key) {
            return Err(Error::Reply);
        }
        packet.check(route)?;
        let Control::Found {
            query: echoed,
            item,
        } = packet
        else {
            return Err(Error::Reply);
        };
        if echoed != query {
            return Err(Error::Reply);
        }
        let item = item.ok_or(Error::Missing)?;
        let spec = transport::CopySpec {
            kind: item.kind,
            id: item.id,
            owner_length: Some(item.length),
            hasher: transport::OwnerDigest::Whole(Box::new(hasher)),
        };
        copies.temporary(&mut Timed(wire, deadline), peer, budget, spec, || {
            issue(&mut self.store, &mut self.requests)
        })
    }

    pub(crate) fn catalog<S: CatalogSource>(&self, fallback: S) -> Catalog<S> {
        Catalog {
            directory: self.store.path.clone(),
            fallback,
            miss: self.catalog_miss.clone(),
        }
    }
}

fn reference(kind: u8, id: Hash, raw: &[u8]) -> CopyLength {
    CopyLength {
        object: Object { kind, id },
        length: raw.len() as u64,
    }
}

fn query_page(attempt: &mut Attempt<'_, impl Wire>, query: &Locate) -> Result<Page, Error> {
    let page = transport::locate(
        &mut Timed(attempt.wire, attempt.deadline),
        attempt.peer,
        query,
    )?;
    page.check_for(attempt.peer.route, query)?;
    Ok(page)
}

fn issue(store: &mut Store, last: &mut u64) -> Result<u64, Error> {
    let mut next = *last;
    let request = transport::next_request(&mut next)?;
    store.replace("requests", |file| Ok(file.write_all(&next.to_le_bytes())?))?;
    *last = next;
    Ok(request)
}

fn check_waiters(queue: &Queue, limits: Limits) -> Result<(), Error> {
    let mut objects = BTreeSet::new();
    for (waiters, waiter) in queue.waiters().enumerate() {
        if waiters == limits.waiters {
            return Err(Error::Capacity("retry waiters"));
        }
        if !objects.contains(&waiter.object) {
            if objects.len() == limits.distinct_objects {
                return Err(Error::Capacity("retry distinct objects"));
            }
            objects.insert(waiter.object);
        }
    }
    Ok(())
}

struct RecordLimit(u64);

impl Write for RecordLimit {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0 = self
            .0
            .checked_sub(bytes.len() as u64)
            .ok_or(io::ErrorKind::StorageFull)?;
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[derive(Clone, Default)]
struct CatalogMiss(Arc<Mutex<Miss>>);

#[derive(Default)]
struct Miss {
    key: Option<ObjectKey>,
    ambiguous: bool,
}

impl CatalogMiss {
    fn clear(&self) {
        self.take();
    }

    fn take(&self) -> Option<ObjectKey> {
        let miss = std::mem::take(&mut *self.0.lock().expect("catalog retry lock"));
        if miss.ambiguous { None } else { miss.key }
    }

    fn mark(&self, key: ObjectKey) {
        let mut miss = self.0.lock().expect("catalog retry lock");
        miss.ambiguous |= miss.key.is_some_and(|previous| previous != key);
        miss.key = Some(key);
    }

    fn observe<T>(&self, key: ObjectKey, result: &nacre_exam::Result<Option<T>>) {
        match result {
            Ok(None) => self.mark(key),
            Err(nacre_exam::Error::Missing(id) | nacre_exam::Error::WrongCopy(id))
                if *id == key =>
            {
                self.mark(key)
            }
            _ => {}
        }
    }
}

pub(crate) struct Catalog<S> {
    directory: PathBuf,
    fallback: S,
    miss: CatalogMiss,
}

impl<S> Catalog<S> {
    fn cached(
        &self,
        key: ObjectKey,
        max: usize,
        mut budget: Option<&mut dyn CatalogReadBudget>,
    ) -> nacre_exam::Result<Option<Vec<u8>>> {
        let path = self.directory.join(
            Object {
                kind: key.kind as u8,
                id: key.id,
            }
            .name(),
        );
        let storage = |error: io::Error| nacre_exam::Error::Storage(error.to_string());
        let Some(file) = open_file(&path).map_err(storage)? else {
            return Ok(None);
        };
        let size = usize::try_from(file.metadata().map_err(storage)?.len())
            .map_err(|_| nacre_exam::Error::WrongCopy(key))?;
        if size > max {
            return Err(nacre_exam::Error::WrongCopy(key));
        }
        if let Some(budget) = &mut budget
            && size > budget.limit(max)?
        {
            return Err(budget.exhausted());
        }
        let mut raw = Vec::new();
        raw.try_reserve_exact(size)
            .map_err(|_| nacre_exam::Error::Storage("catalog retry read capacity".into()))?;
        let read = file.take(size as u64).read_to_end(&mut raw);
        if let Some(budget) = budget {
            budget.charge(raw.len())?;
        }
        read.map_err(storage)?;
        if raw.len() != size || ObjectKey::from_wire(key.kind, &raw) != key {
            return Ok(None);
        }
        Ok(Some(raw))
    }
}

impl<S: CatalogSource> CatalogSource for Catalog<S> {
    fn fetch(&mut self, key: ObjectKey, max: usize) -> nacre_exam::Result<Option<Vec<u8>>> {
        if let Some(raw) = self.cached(key, max, None)? {
            return Ok(Some(raw));
        }
        let result = self.fallback.fetch(key, max);
        self.miss.observe(key, &result);
        result
    }

    fn fetch_metered(
        &mut self,
        key: ObjectKey,
        max: usize,
        budget: &mut dyn CatalogReadBudget,
    ) -> nacre_exam::Result<Option<Vec<u8>>> {
        if let Some(raw) = self.cached(key, max, Some(&mut *budget))? {
            return Ok(Some(raw));
        }
        let result = self.fallback.fetch_metered(key, max, budget);
        self.miss.observe(key, &result);
        result
    }

    fn open_metered<'a>(
        &mut self,
        key: ObjectKey,
        max: usize,
        budget: &'a mut dyn CatalogReadBudget,
    ) -> nacre_exam::Result<Option<CatalogStream<'a>>> {
        if let Some(raw) = self.cached(key, max, Some(&mut *budget))? {
            return Ok(Some(CatalogStream {
                length: raw.len(),
                reader: Box::new(io::Cursor::new(raw)),
            }));
        }
        let result = self.fallback.open_metered(key, max, budget);
        self.miss.observe(key, &result);
        result
    }

    fn admit(&mut self, object: StagedObject) -> nacre_exam::Result<()> {
        self.fallback.admit(object)
    }

    fn retain(&mut self, object: StagedObject, raw: &[u8]) -> nacre_exam::Result<()> {
        self.fallback.retain(object, raw)
    }

    fn edge(&mut self, parent: ObjectKey, child: ObjectKey) -> nacre_exam::Result<()> {
        self.fallback.edge(parent, child)
    }
}

fn waiter_context(kind: u8) -> Option<HashContext> {
    match kind {
        5 => Some(HashContext::BlockHeader),
        6 => Some(HashContext::BlockBody),
        20 => Some(HashContext::EditPayload),
        kind => catalog_context(kind),
    }
}

fn catalog_context(kind: u8) -> Option<HashContext> {
    use nacre_exam::ObjectKind::*;
    [Blob, Source, Document, Problem, Shard, Suites, Pool]
        .into_iter()
        .find(|object| *object as u8 == kind)
        .map(|object| object.context())
}
