use std::cell::Cell;
use std::collections::BTreeMap;
#[cfg(not(windows))]
use std::fs;
#[cfg(not(windows))]
use std::fs::{File, OpenOptions, TryLockError};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
#[cfg(not(windows))]
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use nacre_model::Weights;

use crate::{
    Chunk, Error, Hash, Manifest, Release, Result, StoreCapacity, VerifiedPatch, add, chunk_hash,
    host, mul, validate_scored_bytes, verify_field, zero_hash,
};

#[cfg(windows)]
use windows::{BackingStamp, ReadFile, WindowsStore, Writer};
#[cfg(not(windows))]
type ReadFile = File;
#[cfg(not(windows))]
type Writer = File;
#[cfg(not(windows))]
type BackingStamp = fs::Metadata;

#[cfg(not(windows))]
fn read_stamp(file: &ReadFile) -> io::Result<BackingStamp> {
    file.metadata()
}

#[cfg(not(windows))]
fn stamp_length(stamp: &BackingStamp) -> u64 {
    stamp.len()
}

#[cfg(not(windows))]
fn check_read(file: &ReadFile, stamp: &BackingStamp) -> io::Result<()> {
    #[cfg(unix)]
    if !same_file(&read_stamp(file)?, stamp) {
        return Err(changed_store_file());
    }
    #[cfg(not(unix))]
    let _ = (file, stamp);
    Ok(())
}

#[cfg(any(unix, windows))]
fn changed_store_file() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "store file changed")
}

#[cfg(unix)]
fn check_path(path: &Path, stamp: &BackingStamp) -> io::Result<()> {
    if !same_file(&fs::metadata(path)?, stamp) {
        return Err(changed_store_file());
    }
    Ok(())
}

#[cfg(windows)]
use windows::{check_read, read_stamp, same_file, stamp_length};

mod segment;
#[cfg(test)]
mod tests;

#[cfg(any(test, target_os = "linux", target_os = "macos"))]
fn check_install_headroom(
    capacity: StoreCapacity,
    measured: &crate::FilesystemCapacity,
) -> Result<()> {
    let unit = u128::from(
        measured
            .allocation_unit
            .ok_or(Error::CapacityUnknown)?
            .get(),
    );
    let sizes = [
        capacity
            .new_chunk_bytes
            .saturating_add(capacity.segment_index_bytes),
        capacity.new_manifest_bytes,
        crate::RELEASE_BYTES as u128,
    ];
    let required = sizes
        .into_iter()
        .map(|bytes| bytes.div_ceil(unit).saturating_mul(unit))
        .fold(0u128, u128::saturating_add);
    let files = sizes.into_iter().filter(|&bytes| bytes > 0).count() as u128;
    let available = measured.effective_headroom();
    crate::check_free_bytes(required, available.bytes.ok_or(Error::CapacityUnknown)?)?;
    if files > available.files.ok_or(Error::CapacityUnknown)? {
        return Err(Error::Allocation(
            "not enough file slots in the staging filesystem",
        ));
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn install_needs_space_and_file_slots_for_each_staged_file() {
    let capacity = StoreCapacity {
        new_chunk_bytes: 1000,
        segment_index_bytes: 24,
        new_manifest_bytes: 8,
        ..StoreCapacity::default()
    };
    let mut measured = crate::FilesystemCapacity {
        volume: "fixture".into(),
        mount: "fixture".into(),
        allocation_unit: std::num::NonZeroU64::new(1024),
        available: crate::Headroom {
            bytes: Some(3072),
            files: Some(3),
        },
        quota: None,
        pool: None,
    };
    check_install_headroom(capacity, &measured).unwrap();
    measured.available.bytes = Some(3071);
    assert!(matches!(
        check_install_headroom(capacity, &measured),
        Err(Error::Capacity {
            required: 3072,
            available: 3071
        })
    ));
    measured.available.bytes = Some(3072);
    measured.available.files = Some(2);
    assert!(matches!(
        check_install_headroom(capacity, &measured),
        Err(Error::Allocation(
            "not enough file slots in the staging filesystem"
        ))
    ));
}

/// On-disk immutable content store. Canonical manifests and fields remain
/// available for pinned readers and rollback; abandoned staging is recovered.
/// A field can be stored loose or in a segment depending on write history.
#[derive(Clone, Debug)]
pub struct Store {
    root: PathBuf,
    segments: Arc<Mutex<segment::Catalog>>,
    read_io: Option<Arc<Mutex<Option<io::Error>>>>,
    #[cfg(windows)]
    windows: WindowsStore,
    replay: Option<Arc<Mutex<ReplayWrites>>>,
}

#[derive(Debug, Default)]
struct ReplayWrites {
    fields: BTreeMap<Hash, Vec<u8>>,
    manifests: BTreeMap<Hash, Manifest>,
    memory: u128,
    available: u128,
}

impl ReplayWrites {
    fn charge(&mut self, bytes: u128) -> Result<()> {
        let next = self.memory.saturating_add(bytes);
        if next > self.available {
            return Err(Error::Allocation("replay storage measurement"));
        }
        self.memory = next;
        Ok(())
    }
}

fn hex(digest: Hash) -> String {
    use std::fmt::Write as _;
    let mut name = String::with_capacity(64);
    for byte in digest {
        write!(&mut name, "{byte:02x}").unwrap();
    }
    name
}

fn loose_chunk_path(root: &Path, digest: Hash) -> PathBuf {
    let name = hex(digest);
    root.join("chunks").join(&name[..2]).join(&name[2..])
}

#[cfg(not(windows))]
fn verified_loose_field(path: &Path, digest: Hash) -> Result<Option<Vec<u8>>> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() => metadata,
        Ok(_) => return Ok(None),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let size = u128::from(metadata.len());
    if !(4..=crate::CHUNK_BYTES as u128).contains(&size) || !size.is_multiple_of(4) {
        return Ok(None);
    }
    let mut existing = Vec::new();
    File::open(path)?
        .take(crate::CHUNK_BYTES as u64 + 1)
        .read_to_end(&mut existing)?;
    Ok(chunk_hash(&existing)
        .is_ok_and(|hash| hash == digest)
        .then_some(existing))
}

fn loose_copy_matches(existing: Option<Vec<u8>>, elements: usize) -> Result<bool> {
    let Some(existing) = existing else {
        return Ok(false);
    };
    if existing.len() / 4 != elements {
        return Err(Error::Invalid("chunk digest collision"));
    }
    Ok(true)
}

#[cfg(not(windows))]
fn loose_copy_at(root: &Path, digest: Hash) -> Result<Option<Vec<u8>>> {
    let path = loose_chunk_path(root, digest);
    for dir in [
        root.join("chunks"),
        path.parent().expect("chunk shard").to_owned(),
    ] {
        match fs::symlink_metadata(dir) {
            Ok(meta) if meta.is_dir() => {}
            Ok(_) => return Err(Error::Invalid("chunk directory")),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        }
    }
    verified_loose_field(&path, digest)
}
/// File and directory sync time in one measured patch installation.
#[derive(Clone, Copy, Debug, Default)]
pub struct InstallSync {
    pub elapsed: Duration,
    pub calls: usize,
}

type SyncTiming<'a> = Option<&'a Cell<InstallSync>>;

#[cfg(not(windows))]
fn sync_file(file: &File, timing: SyncTiming<'_>) -> Result<()> {
    if let Some(timing) = timing {
        let started = Instant::now();
        let result = file.sync_all();
        let mut total = timing.get();
        total.elapsed += started.elapsed();
        total.calls += 1;
        timing.set(total);
        result?;
    } else {
        file.sync_all()?;
    }
    #[cfg(test)]
    tests::step("sync")?;
    Ok(())
}

#[cfg(not(windows))]
fn sync_dir(dir: &Path, timing: SyncTiming<'_>) -> Result<()> {
    sync_file(&File::open(dir)?, timing)
}

#[cfg(not(windows))]
fn temp_file(dir: &Path, kind: &str) -> Result<(PathBuf, File)> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    loop {
        let path = dir.join(format!(
            ".tmp-{kind}{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        match OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(file) => {
                #[cfg(test)]
                tests::step("create")?;
                return Ok((path, file));
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.into()),
        }
    }
}
#[cfg(not(windows))]
fn prepare_dir(dir: &Path, timing: SyncTiming<'_>) -> Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)?;
    if let Some(parent) = dir.parent() {
        let parent = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        sync_dir(parent, timing)?;
    }
    Ok(())
}
/// Durability boundaries of a copy-on-write file installation. Renamed
/// reports a live namespace switch. A Windows redo intent can also complete
/// publication during recovery.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteStage {
    Created,
    Written,
    Synced,
    Renamed,
    Durable,
}

/// Patch installation progress, including the atomic current-pointer switch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstallStage {
    Preflight(StoreCapacity),
    Field(Hash, WriteStage),
    FieldChecked(Hash),
    Manifest(WriteStage),
    ManifestChecked,
    Current(WriteStage),
}

/// An authenticated, completely checked model version. The store retains
/// immutable content for the lifetime of every reader (and for rollback).
#[derive(Clone, Debug)]
pub struct PinnedVersion {
    store: Store,
    release: Release,
    manifest: Arc<Manifest>,
}

type BackingFiles = BTreeMap<PathBuf, BackingStamp>;

/// A checked release ready for publication on the local model store.
/// The immutable content is durable. Dropping this value leaves current alone.
pub struct PreparedVersion {
    version: PinnedVersion,
    files: BackingFiles,
}

impl PreparedVersion {
    /// Switch at the caller's branch commit boundary. Recheck backing file
    /// identities immediately before publishing the pointer.
    pub fn activate(self) -> Result<PinnedVersion> {
        let version = self.version;
        let store = &version.store;
        let _lock = store.install_lock(&version.manifest, None)?;
        // Settle an interrupted pointer intent before reading its stamp, as
        // `publish` does.
        #[cfg(windows)]
        store.recover_current(None)?;
        let previous = store.read_current_stamped()?.map(|(_, stamp)| stamp);
        store.publish_checked_current(&version.release, previous, &self.files, |_| Ok(()), None)?;
        Ok(version)
    }
}

/// Verified availability of an exact model in the immutable content store.
pub struct ModelAvailability {
    store: Store,
    id: Hash,
    #[cfg(unix)]
    files: BackingFiles,
}

#[cfg(not(windows))]
fn same_file(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        a.dev() == b.dev()
            && a.ino() == b.ino()
            && a.len() == b.len()
            && (a.mtime(), a.mtime_nsec()) == (b.mtime(), b.mtime_nsec())
            && (a.ctime(), a.ctime_nsec()) == (b.ctime(), b.ctime_nsec())
    }
    #[cfg(not(unix))]
    {
        let _ = (a, b);
        false
    }
}

impl PinnedVersion {
    pub fn store(&self) -> &Store {
        &self.store
    }
    pub fn release(&self) -> &Release {
        &self.release
    }
    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }
}

impl Store {
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Begin a loose replay measurement without opening a store writer.
    #[cfg(not(windows))]
    pub fn measure_replay_at(root: &Path, available: u128) -> Result<Self> {
        let store = Self {
            root: root.to_owned(),
            segments: Arc::default(),
            read_io: None,
            replay: None,
        }
        .measure_replay(available);
        store.refresh_segments()?;
        Ok(store)
    }

    #[cfg(windows)]
    pub fn measure_replay_at(root: &Path, available: u128) -> Result<Self> {
        let (root, windows) = WindowsStore::open_for_measurement(root)?;
        let store = Self {
            root,
            windows,
            segments: Arc::default(),
            read_io: None,
            replay: None,
        }
        .measure_replay(available);
        store.refresh_segments()?;
        Ok(store)
    }

    pub fn open(root: impl AsRef<Path>) -> Result<Self> {
        #[cfg(windows)]
        return Self::open_with_catalog_budget(root, segment::catalog_budget());
        #[cfg(not(windows))]
        {
            let root = std::path::absolute(root)?;
            prepare_dir(&root, None)?;
            Self::open_prepared(fs::canonicalize(root)?)
        }
    }

    /// Open a store in a dedicated writer process with a fixed cwd on Unix.
    /// Pin the cwd before starting threads and keep it fixed for the lifetime
    /// of the store, including all cloned handles. Windows pins its directory
    /// through the ordinary absolute open.
    pub fn open_in_pinned_cwd(root: impl AsRef<Path>) -> Result<Self> {
        #[cfg(windows)]
        return Self::open(root);
        #[cfg(not(windows))]
        {
            let root = Path::new(".").join(root);
            prepare_dir(&root, None)?;
            Self::open_prepared(root)
        }
    }

    /// Open using the node's shared Windows memory budget for catalog growth.
    /// Use a budget that measures physical memory, commit and address space.
    #[cfg(windows)]
    pub fn open_with_catalog_budget(
        root: impl AsRef<Path>,
        budget: &'static nacre_host::Budget,
    ) -> Result<Self> {
        let (root, windows, _lock) = WindowsStore::open(root.as_ref(), budget)?;
        let store = Self {
            root,
            windows,
            segments: Arc::default(),
            read_io: None,
            replay: None,
        };
        store.windows.recover_objects(true, None, None)?;
        store.recover_current(None)?;
        Ok(store)
    }

    #[cfg(not(windows))]
    fn open_prepared(root: PathBuf) -> Result<Self> {
        prepare_dir(&root.join("chunks"), None)?;
        prepare_dir(&root.join("manifests"), None)?;
        prepare_dir(&root.join(".staging"), None)?;
        let store = Self {
            root,
            segments: Arc::default(),
            read_io: None,
            replay: None,
        };
        let _lock = store.write_lock(None)?;
        let segments = store.segment_dir();
        if !segments.try_exists()? {
            // Older versions could leave a loose chunk renamed into any
            // shard without syncing that shard. Establish a durability
            // boundary for all legacy content once, before marking the
            // upgrade by creating and persisting the segment directory.
            let chunks = store.root.join("chunks");
            for entry in fs::read_dir(&chunks)? {
                let entry = entry?;
                if entry.file_type()?.is_dir() {
                    sync_dir(&entry.path(), None)?;
                }
            }
            sync_dir(&chunks, None)?;
            prepare_dir(&segments, None)?;
        }
        store.refresh_segments()?;
        Ok(store)
    }

    /// Bound the decoded segment indexes loaded when opening a local store.
    /// Windows charges catalog growth to the shared `catalog_budget`
    /// reservation as it decodes, so it adds nothing here.
    pub fn opening_memory_at(root: &Path) -> Result<u128> {
        #[cfg(not(windows))]
        return segment::opening_memory(&root.join("segments"));
        #[cfg(windows)]
        {
            let _ = root;
            Ok(0)
        }
    }

    /// Scratch and newly decoded entries for the next segment index refresh.
    pub fn segment_refresh_memory(&self) -> Result<u128> {
        #[cfg(not(windows))]
        return self.catalog().refresh_memory(&self.segment_dir());
        #[cfg(windows)]
        Ok(0)
    }

    /// Bound a manifest read from disk or a replay measurement.
    pub fn manifest_read_memory(&self, digest: Hash) -> Result<u128> {
        if let Some(replay) = &self.replay
            && let Some(manifest) = replay
                .lock()
                .expect("replay measurement lock")
                .manifests
                .get(&digest)
        {
            return Ok(manifest.stats().encoded_bytes * 8);
        }
        let manifest =
            self.stamp(&self.manifest_path(digest))
                .map_err(|error| match error.kind() {
                    io::ErrorKind::NotFound => Error::Unavailable(digest),
                    _ => error.into(),
                })?;
        Ok(u128::from(stamp_length(&manifest)) * 8)
    }

    /// Resolve replay reads against the store and any newly derived content
    /// without installing that content. Use for loose replay writes only.
    pub fn measure_replay(&self, available: u128) -> Self {
        let mut store = self.clone();
        store.replay = Some(Arc::new(Mutex::new(ReplayWrites {
            available,
            ..ReplayWrites::default()
        })));
        store
    }

    pub fn measuring_replay(&self) -> bool {
        self.replay.is_some()
    }

    /// Buffers retained by a read-only replay measurement.
    pub fn replay_memory_usage(&self) -> u128 {
        self.replay.as_ref().map_or(0, |replay| {
            replay.lock().expect("replay measurement lock").memory
        })
    }

    /// The measurement shares memory with its caller's current replay phase.
    pub fn limit_replay_memory(&self, available: u128) -> Result<()> {
        let replay = self
            .replay
            .as_ref()
            .ok_or(Error::Invalid("replay measurement store"))?;
        let mut replay = replay.lock().expect("replay measurement lock");
        if replay.memory > available {
            return Err(Error::Allocation("replay storage measurement"));
        }
        replay.available = available;
        Ok(())
    }

    /// Each loose write is the complete replacement allocation beside any
    /// existing inode. Zero fields and verified reusable files are omitted.
    pub fn replay_writes<E>(
        &self,
        mut write: impl FnMut(Option<Hash>, u128) -> std::result::Result<(), E>,
    ) -> std::result::Result<u128, E> {
        let replay = self.replay.as_ref().expect("replay measurement");
        let replay = replay.lock().expect("replay measurement lock");
        for (&digest, bytes) in &replay.fields {
            write(Some(digest), bytes.len() as u128)?;
        }
        for model in replay.manifests.values() {
            write(None, model.stats().encoded_bytes)?;
        }
        Ok(replay.memory)
    }

    fn segment_dir(&self) -> PathBuf {
        self.root.join("segments")
    }

    fn catalog(&self) -> MutexGuard<'_, segment::Catalog> {
        self.segments.lock().expect("segment catalog lock poisoned")
    }

    fn refresh_segments(&self) -> Result<()> {
        match segment::Catalog::refresh(self) {
            Err(Error::Io(error))
                if self.measuring_replay() && error.kind() == io::ErrorKind::NotFound =>
            {
                *self.catalog() = segment::Catalog::default();
                Ok(())
            }
            other => other,
        }
    }

    fn open_read(&self, path: &Path) -> io::Result<ReadFile> {
        #[cfg(windows)]
        return self
            .windows
            .open_read(path.strip_prefix(&self.root).map_err(io::Error::other)?);
        #[cfg(not(windows))]
        File::open(path)
    }

    fn stamp(&self, path: &Path) -> io::Result<BackingStamp> {
        #[cfg(windows)]
        return self
            .windows
            .stamp(path.strip_prefix(&self.root).map_err(io::Error::other)?);
        #[cfg(not(windows))]
        fs::metadata(path)
    }

    // Serialize writes and compare-and-publish across processes sharing this
    // store. The OS releases the advisory file lock if a process crashes.
    #[cfg(not(windows))]
    fn write_lock(&self, timing: SyncTiming<'_>) -> Result<Writer> {
        if self.measuring_replay() {
            return Err(Error::Invalid("replay measurement store is read-only"));
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(self.root.join(".write-lock"))?;
        file.lock()?;
        let staging = self.root.join(".staging");
        let mut removed = false;
        for entry in fs::read_dir(&staging)? {
            let entry = entry?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if !entry.file_type()?.is_file() || !name.starts_with(".tmp-") {
                continue;
            }
            let path = entry.path();
            if name.starts_with(".tmp-segment-") {
                // Fetch runs without the store lock. A live writer holds
                // this file's lock until it can commit under the store lock.
                let staged = OpenOptions::new().read(true).write(true).open(&path)?;
                match staged.try_lock() {
                    Ok(()) => {}
                    Err(TryLockError::WouldBlock) => continue,
                    Err(TryLockError::Error(err)) => return Err(err.into()),
                }
            } else if let Some(prefix) = name.strip_prefix(".tmp-loose-") {
                // This marker predates the loose-chunk rename and is
                // cleared only after the destination shard has been synced.
                if prefix.len() == 2 && u8::from_str_radix(prefix, 16).is_ok() {
                    let shard = self.root.join("chunks").join(prefix);
                    match fs::metadata(&shard) {
                        Ok(metadata) if metadata.is_dir() => sync_dir(&shard, timing)?,
                        Ok(_) => {}
                        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                        Err(error) => return Err(error.into()),
                    }
                }
            }
            fs::remove_file(path)?;
            removed = true;
        }
        if removed {
            sync_dir(&staging, timing)?;
        }
        Ok(file)
    }

    #[cfg(windows)]
    fn write_lock(&self, timing: SyncTiming<'_>) -> Result<Writer> {
        if self.measuring_replay() {
            return Err(Error::Invalid("replay measurement store is read-only"));
        }
        let writer = self.windows.write_lock()?;
        self.windows.recover_objects(false, timing, None)?;
        Ok(writer)
    }

    fn install_lock(&self, target: &Manifest, timing: SyncTiming<'_>) -> Result<Writer> {
        #[cfg(not(windows))]
        {
            let _ = target;
            self.write_lock(timing)
        }
        #[cfg(windows)]
        {
            let writer = self.windows.write_lock()?;
            self.windows.recover_objects(false, timing, Some(target))?;
            Ok(writer)
        }
    }

    #[cfg(unix)]
    fn check_staging_space(&self, destination: &Path, required: u128) -> Result<()> {
        use std::os::unix::fs::MetadataExt;

        let staging = self.root.join(".staging");
        if fs::metadata(&staging)?.dev() != fs::metadata(destination)?.dev() {
            return Err(io::Error::from(io::ErrorKind::CrossesDevices).into());
        }
        // The staged bytes stay on this volume through the rename.
        crate::check_free_bytes(required, crate::disk_preflight(&staging)?)
    }

    #[cfg(any(unix, windows))]
    fn check_model_stamps(&self, id: Hash, files: &BackingFiles) -> Result<()> {
        if !self.matches_stamps(files)? {
            return Err(Error::Unavailable(id));
        }
        Ok(())
    }

    // Called with the write lock held. Staging and destination are on the
    // same filesystem. The next lock acquisition removes abandoned staging.
    #[cfg(not(windows))]
    fn atomic_write(
        &self,
        path: &Path,
        length: u128,
        previous: Option<BackingStamp>,
        write: impl FnOnce(&mut dyn Write) -> Result<()>,
        mut progress: impl FnMut(WriteStage) -> Result<()>,
        timing: SyncTiming<'_>,
    ) -> Result<()> {
        let dir = path.parent().ok_or(Error::Invalid("store path"))?;
        #[cfg(unix)]
        self.check_staging_space(dir, length)?;
        #[cfg(not(unix))]
        let _ = (length, previous);
        let staging = self.root.join(".staging");
        let (temp, file) = temp_file(&staging, "")?;
        progress(WriteStage::Created)?;
        let mut file = BufWriter::new(file);
        write(&mut file)?;
        file.flush()?;
        #[cfg(test)]
        tests::step("write")?;
        progress(WriteStage::Written)?;
        sync_file(file.get_ref(), timing)?;
        progress(WriteStage::Synced)?;
        drop(file);
        #[cfg(unix)]
        match previous {
            Some(stamp) => check_path(path, &stamp)?,
            None if path.try_exists()? => return Err(changed_store_file().into()),
            None => {}
        }
        fs::rename(&temp, path)?;
        #[cfg(test)]
        tests::step(if path.ends_with("current") {
            "rename current"
        } else {
            "rename"
        })?;
        progress(WriteStage::Renamed)?;
        sync_dir(dir, timing)?;
        sync_dir(&staging, timing)?;
        progress(WriteStage::Durable)
    }

    #[cfg(windows)]
    fn atomic_write(
        &self,
        path: &Path,
        length: u128,
        previous: Option<BackingStamp>,
        write: impl FnOnce(&mut dyn Write) -> Result<()>,
        progress: impl FnMut(WriteStage) -> Result<()>,
        timing: SyncTiming<'_>,
    ) -> Result<()> {
        let mut scratch = self.windows.scratch(length)?;
        {
            let mut out = BufWriter::new(&mut scratch);
            write(&mut out)?;
            out.flush()?;
        }
        self.windows.publish(
            path.strip_prefix(&self.root).map_err(io::Error::other)?,
            scratch,
            previous,
            progress,
            timing,
        )
    }

    /// Path of a loose field. Segment-backed fields are accessed by digest
    /// through `read_field` or `transfer_chunk`.
    pub fn chunk_path(&self, digest: Hash) -> PathBuf {
        loose_chunk_path(&self.root, digest)
    }
    pub fn manifest_path(&self, digest: Hash) -> PathBuf {
        self.root.join("manifests").join(hex(digest))
    }

    /// Store a verified raw field, omitting all-plus-zero chunks. A corrupt
    /// prior local file can be repaired with the verified bytes.
    pub fn put_field(&self, bytes: &[u8]) -> Result<Hash> {
        let digest = chunk_hash(bytes)?;
        let length = bytes.len() / 4;
        verify_field(digest, length, bytes)?;
        if digest == zero_hash(length)? {
            return Ok(digest);
        }
        if let Some(replay) = &self.replay {
            let mut replay = replay.lock().expect("replay measurement lock");
            let stored;
            let existing = match replay.fields.get(&digest) {
                Some(existing) => Some(existing),
                None => {
                    stored = self.loose_copy(digest)?;
                    stored.as_ref()
                }
            };
            if let Some(existing) = existing {
                return if existing == bytes {
                    Ok(digest)
                } else {
                    Err(Error::Invalid("chunk digest collision"))
                };
            }
            replay.charge(bytes.len() as u128 + 128)?;
            replay.fields.insert(digest, bytes.to_vec());
            return Ok(digest);
        }
        let _lock = self.write_lock(None)?;
        let path = self.chunk_path(digest);
        // Validate an existing file at its own length, so even a collision
        // across lengths is distinguished from corrupt local storage.
        let previous = match self.open_read(&path) {
            Ok(file) => {
                let stamp = read_stamp(&file)?;
                let size = u128::from(stamp_length(&stamp));
                if (4..=crate::CHUNK_BYTES as u128).contains(&size) && size.is_multiple_of(4) {
                    let mut existing = Vec::new();
                    (&file)
                        .take(crate::CHUNK_BYTES as u64 + 1)
                        .read_to_end(&mut existing)?;
                    check_read(&file, &stamp)?;
                    if chunk_hash(&existing).is_ok_and(|hash| hash == digest) {
                        if existing == bytes {
                            #[cfg(unix)]
                            check_path(&path, &stamp)?;
                            return Ok(digest);
                        }
                        return Err(Error::Invalid("chunk digest collision"));
                    }
                }
                Some(stamp)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };
        #[cfg(not(windows))]
        let pending = {
            prepare_dir(path.parent().expect("chunk shard"), None)?;
            let pending = self
                .root
                .join(".staging")
                .join(format!(".tmp-loose-{:02x}", digest[0]));
            File::create(&pending)?;
            pending
        };
        #[cfg(windows)]
        self.windows.prepare_shard(&hex(digest)[..2])?;
        self.atomic_write(
            &path,
            bytes.len() as u128,
            previous,
            |out| {
                out.write_all(bytes)?;
                Ok(())
            },
            |_| Ok(()),
            None,
        )?;
        #[cfg(not(windows))]
        fs::remove_file(pending)?;
        Ok(digest)
    }

    /// Check whether replay's loose-field writer can reuse this exact field.
    #[cfg(not(windows))]
    pub fn loose_field_present_at(root: &Path, digest: Hash, elements: usize) -> Result<bool> {
        if digest == zero_hash(elements)? {
            return Ok(true);
        }
        loose_copy_matches(loose_copy_at(root, digest)?, elements)
    }

    /// A verified loose copy of a field, read through the store's own
    /// handles on Windows.
    fn loose_copy(&self, digest: Hash) -> Result<Option<Vec<u8>>> {
        #[cfg(not(windows))]
        return loose_copy_at(&self.root, digest);
        #[cfg(windows)]
        {
            let file = match self.open_read(&self.chunk_path(digest)) {
                Ok(file) => file,
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
                Err(e) => return Err(e.into()),
            };
            let stamp = read_stamp(&file)?;
            let size = u128::from(stamp_length(&stamp));
            if !(4..=crate::CHUNK_BYTES as u128).contains(&size) || !size.is_multiple_of(4) {
                return Ok(None);
            }
            let mut existing = Vec::new();
            (&file)
                .take(crate::CHUNK_BYTES as u64 + 1)
                .read_to_end(&mut existing)?;
            check_read(&file, &stamp)?;
            Ok(chunk_hash(&existing)
                .is_ok_and(|hash| hash == digest)
                .then_some(existing))
        }
    }

    pub fn loose_field_present(&self, digest: Hash, elements: usize) -> Result<bool> {
        if let Some(replay) = &self.replay
            && let Some(field) = replay
                .lock()
                .expect("replay measurement lock")
                .fields
                .get(&digest)
        {
            verify_field(digest, elements, field)?;
            return Ok(true);
        }
        if digest == zero_hash(elements)? {
            return Ok(true);
        }
        loose_copy_matches(self.loose_copy(digest)?, elements)
    }

    pub fn put_chunk(&self, digest: Hash, elements: usize, chunk: &Chunk) -> Result<()> {
        chunk.verify(digest, elements)?;
        self.put_field(chunk.data())?;
        Ok(())
    }

    /// Keep a native manifest or field read error across a callback whose
    /// return type cannot represent I/O. Only reads through its store handle
    /// contribute to the result.
    pub fn with_preserved_read_io<T>(&self, read: impl FnOnce(&Self) -> T) -> std::io::Result<T> {
        let captured = Arc::new(Mutex::new(None));
        let store = Self {
            read_io: Some(Arc::clone(&captured)),
            ..self.clone()
        };
        let result = read(&store);
        match captured.lock().expect("store read error lock").take() {
            Some(error) => Err(error),
            None => Ok(result),
        }
    }

    fn preserve_read_io<T>(&self, result: Result<T>) -> Result<T> {
        let Some(captured) = &self.read_io else {
            return result;
        };
        match result {
            Err(Error::Io(error)) => {
                let forwarded = error
                    .raw_os_error()
                    .map_or_else(|| error.kind().into(), std::io::Error::from_raw_os_error);
                captured
                    .lock()
                    .expect("store read error lock")
                    .get_or_insert(error);
                Err(Error::Io(forwarded))
            }
            other => other,
        }
    }

    /// Read at most one chunk and rehash it. A zero field is synthesized
    /// without touching disk, even when it has a short tail.
    pub fn read_field(&self, digest: Hash, elements: usize) -> Result<Vec<u8>> {
        let zero = zero_hash(elements)?;
        let length = host(mul(elements as u128, 4)?)?;
        let mut bytes = vec![0; length];
        if digest != zero {
            self.read_field_with_refresh(digest, elements, &mut bytes)?;
        }
        Ok(bytes)
    }

    /// Read a verified field into a buffer owned by the caller.
    pub fn read_field_into(&self, digest: Hash, elements: usize, bytes: &mut [u8]) -> Result<()> {
        let zero = zero_hash(elements)?;
        if bytes.len() as u128 != mul(elements as u128, 4)? {
            return Err(Error::Invalid("field buffer length"));
        }
        if digest == zero {
            bytes.fill(0);
            return Ok(());
        }
        self.read_field_with_refresh(digest, elements, bytes)
    }

    fn read_field_with_refresh(
        &self,
        digest: Hash,
        elements: usize,
        bytes: &mut [u8],
    ) -> Result<()> {
        // A replay measurement resolves fields it derived from its overlay.
        if let Some(replay) = &self.replay
            && let Some(field) = replay
                .lock()
                .expect("replay measurement lock")
                .fields
                .get(&digest)
        {
            verify_field(digest, elements, field)?;
            if field.len() != bytes.len() {
                return Err(Error::Invalid("field buffer length"));
            }
            bytes.copy_from_slice(field);
            return Ok(());
        }
        let result = match self.read_nonzero_field_into(digest, elements, bytes, |_, _| Ok(())) {
            Err(Error::Unavailable(_)) => {
                // An independent Store or process may have added a segment.
                self.refresh_segments().and_then(|()| {
                    self.read_nonzero_field_into(digest, elements, bytes, |_, _| Ok(()))
                })
            }
            result => result,
        };
        self.preserve_read_io(result)
    }

    fn read_nonzero_field(&self, digest: Hash, elements: usize) -> Result<Vec<u8>> {
        if let Some(replay) = &self.replay
            && let Some(bytes) = replay
                .lock()
                .expect("replay measurement lock")
                .fields
                .get(&digest)
        {
            verify_field(digest, elements, bytes)?;
            return Ok(bytes.clone());
        }
        self.read_nonzero_field_at(digest, elements, |_, _| Ok(()))
    }

    fn read_nonzero_field_at(
        &self,
        digest: Hash,
        elements: usize,
        observe: impl FnMut(&Path, BackingStamp) -> Result<()>,
    ) -> Result<Vec<u8>> {
        let mut bytes = vec![0; elements * 4];
        self.read_nonzero_field_into(digest, elements, &mut bytes, observe)?;
        Ok(bytes)
    }

    fn read_nonzero_field_into(
        &self,
        digest: Hash,
        elements: usize,
        bytes: &mut [u8],
        mut observe: impl FnMut(&Path, BackingStamp) -> Result<()>,
    ) -> Result<()> {
        let field = self.catalog().field(digest, self);
        if let Some(field) = field {
            match field.read(self, digest, elements, bytes, &mut observe) {
                Err(Error::Unavailable(_)) => {}
                result => return result,
            }
        }
        let length = elements * 4;
        let path = self.chunk_path(digest);
        let file = match self.open_read(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(Error::Unavailable(digest));
            }
            Err(e) => return Err(e.into()),
        };
        let stamp = read_stamp(&file).map_err(|e| match e.kind() {
            io::ErrorKind::NotFound => Error::Unavailable(digest),
            _ => e.into(),
        })?;
        if stamp_length(&stamp) != length as u64 {
            return Err(Error::Unavailable(digest));
        }
        let mut input = &file;
        if let Err(e) = input.read_exact(bytes) {
            if e.kind() == std::io::ErrorKind::UnexpectedEof {
                return Err(Error::Unavailable(digest));
            }
            return Err(e.into());
        }
        if input.read(&mut [0])? != 0 || verify_field(digest, elements, bytes).is_err() {
            return Err(Error::Unavailable(digest));
        }
        let checked = check_read(&file, &stamp);
        #[cfg(unix)]
        let checked = checked.and_then(|()| check_path(&path, &stamp));
        checked.map_err(|e| match e.kind() {
            io::ErrorKind::NotFound => Error::Unavailable(digest),
            _ => e.into(),
        })?;
        observe(&path, stamp)?;
        Ok(())
    }
    pub fn transfer_chunk(&self, digest: Hash, elements: usize) -> Result<Chunk> {
        Chunk::new(self.read_field(digest, elements)?)
    }

    pub fn put_manifest(&self, manifest: &Manifest) -> Result<Hash> {
        if let Some(replay) = &self.replay {
            let id = manifest.model_hash();
            if self.manifest_reusable(manifest)? {
                return Ok(id);
            }
            let mut replay = replay.lock().expect("replay measurement lock");
            replay.charge(
                2 * manifest.stats().encoded_bytes
                    + manifest.tensors().len() as u128 * 512
                    + manifest.fields().len() as u128 * 96,
            )?;
            replay.manifests.insert(id, manifest.clone());
            return Ok(id);
        }
        let _lock = self.write_lock(None)?;
        self.put_manifest_locked(manifest, |_| Ok(()), None)
    }

    fn put_manifest_locked(
        &self,
        manifest: &Manifest,
        progress: impl FnMut(WriteStage) -> Result<()>,
        timing: SyncTiming<'_>,
    ) -> Result<Hash> {
        let digest = manifest.model_hash();
        let path = self.manifest_path(digest);
        let previous = match self.open_read(&path) {
            Ok(file) => {
                let stamp = read_stamp(&file)?;
                match Self::decode_manifest(&file, digest, &stamp) {
                    Ok(ref existing) if existing == manifest => {
                        #[cfg(unix)]
                        check_path(&path, &stamp)?;
                        // The directory sync opens a handle of its own.
                        drop(file);
                        #[cfg(not(windows))]
                        sync_dir(path.parent().expect("manifest directory"), timing)?;
                        return Ok(digest);
                    }
                    Ok(_) => return Err(Error::Invalid("manifest digest collision")),
                    Err(Error::Unavailable(_)) => Some(stamp),
                    Err(e) => return Err(e),
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };
        self.atomic_write(
            &path,
            manifest.stats().encoded_bytes,
            previous,
            |out| manifest.write(out),
            progress,
            timing,
        )?;
        Ok(digest)
    }

    pub fn manifest_reusable(&self, manifest: &Manifest) -> Result<bool> {
        if let Some(replay) = &self.replay
            && let Some(existing) = replay
                .lock()
                .expect("replay measurement lock")
                .manifests
                .get(&manifest.model_hash())
        {
            if existing != manifest {
                return Err(Error::Invalid("manifest digest collision"));
            }
            return Ok(true);
        }
        Self::manifest_reusable_at(&self.root, manifest)
    }

    pub fn manifest_reusable_at(root: &Path, manifest: &Manifest) -> Result<bool> {
        let digest = manifest.model_hash();
        let path = root.join("manifests").join(hex(digest));
        if !path
            .metadata()
            .is_ok_and(|meta| u128::from(meta.len()) == manifest.stats().encoded_bytes)
        {
            return Ok(false);
        }
        match Self::read_manifest_at(root, digest) {
            Ok(existing) if existing == *manifest => Ok(true),
            Ok(_) => Err(Error::Invalid("manifest digest collision")),
            Err(Error::Unavailable(_)) => Ok(false),
            Err(error) => Err(error),
        }
    }
    pub fn read_manifest(&self, digest: Hash) -> Result<Manifest> {
        if let Some(replay) = &self.replay
            && let Some(manifest) = replay
                .lock()
                .expect("replay measurement lock")
                .manifests
                .get(&digest)
        {
            return Ok(manifest.clone());
        }
        self.preserve_read_io(
            self.read_manifest_with_stamp(digest)
                .map(|(manifest, _)| manifest),
        )
    }

    /// Read a content-addressed manifest without creating a store, taking a
    /// writer lease or recovering abandoned writes.
    pub fn read_manifest_at(root: &Path, digest: Hash) -> Result<Manifest> {
        #[cfg(windows)]
        return Self::read_open_manifest(windows::open_manifest_at(root, digest), digest)
            .map(|(manifest, _)| manifest);
        #[cfg(not(windows))]
        {
            let path = std::path::absolute(root)?
                .join("manifests")
                .join(hex(digest));
            let (manifest, stamp) = Self::read_open_manifest(File::open(&path), digest)?;
            #[cfg(unix)]
            check_path(&path, &stamp)?;
            #[cfg(not(unix))]
            let _ = stamp;
            Ok(manifest)
        }
    }

    fn read_manifest_with_stamp(&self, digest: Hash) -> Result<(Manifest, BackingStamp)> {
        let path = self.manifest_path(digest);
        let (manifest, stamp) = Self::read_open_manifest(self.open_read(&path), digest)?;
        #[cfg(unix)]
        check_path(&path, &stamp)?;
        Ok((manifest, stamp))
    }

    fn read_open_manifest(
        file: io::Result<ReadFile>,
        digest: Hash,
    ) -> Result<(Manifest, BackingStamp)> {
        let file = file.map_err(|error| match error.kind() {
            io::ErrorKind::NotFound => Error::Unavailable(digest),
            _ => error.into(),
        })?;
        let stamp = read_stamp(&file)?;
        Ok((Self::decode_manifest(&file, digest, &stamp)?, stamp))
    }

    fn decode_manifest(file: &ReadFile, digest: Hash, stamp: &BackingStamp) -> Result<Manifest> {
        let size = u128::from(stamp_length(stamp));
        let decoded = if size > crate::MAX_MANIFEST_BYTES {
            Err(Error::Unavailable(digest))
        } else {
            Manifest::read_stored(BufReader::new(file), size).map_err(|error| match error {
                Error::Io(ref io) if io.kind() != io::ErrorKind::UnexpectedEof => error,
                Error::Allocation(_) => error,
                _ => Error::Unavailable(digest),
            })
        };
        if matches!(decoded, Err(Error::Io(_))) {
            return decoded;
        }
        check_read(file, stamp)?;
        let manifest = decoded?;
        if manifest.model_hash() != digest {
            return Err(Error::Unavailable(digest));
        }
        Ok(manifest)
    }

    /// Ingest logical fp32 weights one canonical field at a time.
    pub fn ingest(&self, weights: &Weights) -> Result<Manifest> {
        let manifest = Manifest::build(weights.config().clone(), |spec, geometry, j| {
            let values = weights
                .tensor(&spec.name)
                .ok_or(Error::Invalid("missing weight tensor"))?;
            self.put_field(&geometry.gather(j, values)?)
        })?;
        self.put_manifest(&manifest)?;
        Ok(manifest)
    }

    /// Materialize into the caller's full logical model, keeping only one
    /// extra chunk of raw data in memory.
    pub fn materialize(&self, manifest: &Manifest) -> Result<Weights> {
        self.refresh_segments()?;
        let mut weights = Weights::zero(manifest.config().clone())?;
        for t in manifest.tensors() {
            let values = weights
                .tensor_mut(t.name())
                .ok_or(Error::Invalid("missing weight tensor"))?;
            for (j, &digest) in t.chunks().iter().enumerate() {
                let length = t.geometry().chunk_elements(j)?;
                if digest != zero_hash(length)? {
                    let bytes = self.read_nonzero_field(digest, length)?;
                    t.geometry().scatter(j, &bytes, values)?;
                }
            }
        }
        Ok(weights)
    }

    /// Rehash existing target content and measure copy-on-write space before
    /// any new chunks are fetched or reconstructed. This check leaves the
    /// store and its recovery records untouched.
    pub fn preflight_install(&self, manifest: &Manifest) -> Result<StoreCapacity> {
        let (capacity, missing) = self.measure_content(manifest)?;
        self.check_install_space(
            manifest,
            capacity,
            &missing,
            #[cfg(windows)]
            self.windows.read_pointer_redo_size()?,
        )?;
        Ok(capacity)
    }

    fn scan_capacity(
        &self,
        manifest: &Manifest,
        timing: SyncTiming<'_>,
    ) -> Result<(StoreCapacity, Vec<Hash>)> {
        let _lock = self.install_lock(manifest, timing)?;
        self.scan_capacity_locked(manifest, timing)
    }

    fn scan_capacity_locked(
        &self,
        manifest: &Manifest,
        timing: SyncTiming<'_>,
    ) -> Result<(StoreCapacity, Vec<Hash>)> {
        #[cfg(not(windows))]
        let _ = timing;
        let (capacity, missing) = self.measure_content(manifest)?;
        self.check_install_space(
            manifest,
            capacity,
            &missing,
            #[cfg(windows)]
            self.windows.recover_pointer_redo_size(timing)?,
        )?;
        Ok((capacity, missing))
    }

    /// Read-only estimate for a node-wide capacity plan. Existing fields
    /// and manifests are checked using the same accounting as installation.
    pub fn measure_install(&self, manifest: &Manifest) -> Result<StoreCapacity> {
        self.measure_content(manifest).map(|(capacity, _)| capacity)
    }

    fn measure_content(&self, manifest: &Manifest) -> Result<(StoreCapacity, Vec<Hash>)> {
        self.refresh_segments()?;
        let mut capacity = StoreCapacity {
            canonical_bytes: manifest.stats().parameters * 4,
            ..StoreCapacity::default()
        };
        let mut missing = Vec::new();
        for (&digest, &length) in manifest.fields() {
            if digest == zero_hash(length)? {
                continue;
            }
            let bytes = length as u128 * 4;
            capacity.distinct_chunk_bytes = add(capacity.distinct_chunk_bytes, bytes)?;
            match self.read_nonzero_field(digest, length) {
                Ok(field) => validate_scored_bytes(&field)?,
                Err(Error::Unavailable(_)) => {
                    capacity.new_chunk_bytes = add(capacity.new_chunk_bytes, bytes)?;
                    crate::reserve(&mut missing, 1)?;
                    missing.push(digest);
                }
                Err(err) => return Err(err),
            }
        }
        match self.read_manifest(manifest.model_hash()) {
            Ok(ref existing) if existing == manifest => {}
            Ok(_) => return Err(Error::Invalid("manifest digest collision")),
            Err(Error::Unavailable(_)) => {
                capacity.new_manifest_bytes = manifest.stats().encoded_bytes
            }
            Err(err) => return Err(err),
        }
        if !missing.is_empty() {
            capacity.segment_index_bytes = segment::index_bytes(missing.len() as u64);
        }
        Ok((capacity, missing))
    }

    fn check_install_space(
        &self,
        manifest: &Manifest,
        capacity: StoreCapacity,
        missing: &[Hash],
        #[cfg(windows)] pointer_redo: u64,
    ) -> Result<()> {
        #[cfg(not(windows))]
        let _ = manifest;
        #[cfg(unix)]
        {
            let _ = missing;
            let available = crate::disk_preflight(&self.root)?;
            // The logical peak includes the segment index for missing fields.
            crate::check_free_bytes(capacity.checked_peak_extra_bytes()?, available)?;
            // Each staged file also needs whole allocation units and a free
            // file slot on the staging mount, within any quota or pool.
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            {
                let measured = crate::filesystem_capacity(&self.root.join(".staging"))?
                    .ok_or(Error::CapacityUnknown)?;
                check_install_headroom(capacity, &measured)?;
            }
        }
        #[cfg(not(any(unix, windows)))]
        let _ = (capacity, missing);
        #[cfg(windows)]
        {
            let segment = (!missing.is_empty())
                .then(|| {
                    add(
                        capacity.new_chunk_bytes,
                        segment::index_bytes(missing.len() as u64),
                    )
                })
                .transpose()?;
            let manifest = if capacity.new_manifest_bytes == 0 {
                None
            } else {
                let repair = match self.stamp(&self.manifest_path(manifest.model_hash())) {
                    Ok(_) => true,
                    Err(e) if e.kind() == io::ErrorKind::NotFound => false,
                    Err(e) => return Err(e.into()),
                };
                Some((capacity.new_manifest_bytes, repair))
            };
            self.windows
                .check_install(segment, manifest, pointer_redo)?;
        }
        Ok(())
    }

    /// Validate every distinct target field and persist a complete manifest.
    /// `fetch` is invoked only for unavailable nonzero fields, including
    /// source-referenced content lost or corrupted locally. Retried transfers
    /// are keyed by digest and must verify before persistence.
    pub fn apply(
        &self,
        verified: &VerifiedPatch<'_>,
        fetch: impl FnMut(Hash, usize) -> Result<Chunk>,
    ) -> Result<Hash> {
        self.apply_with(verified, fetch, &mut |_| Ok(()), None)
    }

    fn apply_with(
        &self,
        verified: &VerifiedPatch<'_>,
        fetch: impl FnMut(Hash, usize) -> Result<Chunk>,
        progress: &mut impl FnMut(InstallStage) -> Result<()>,
        timing: SyncTiming<'_>,
    ) -> Result<Hash> {
        self.stage_fields(verified.target_manifest(), fetch, progress, timing)
    }

    /// Fetch only absent or damaged nonzero fields from an authenticated
    /// manifest. Fully verify the result before returning a publication pin.
    pub fn prepare_release(
        &self,
        release: Release,
        manifest: &Manifest,
        fetch: impl FnMut(Hash, usize) -> Result<Chunk>,
        mut progress: impl FnMut(InstallStage) -> Result<()>,
    ) -> Result<PreparedVersion> {
        if release.point.model != manifest.model_hash() {
            return Err(Error::Invalid("release model hash"));
        }
        self.stage_fields(manifest, fetch, &mut progress, None)?;
        let (manifest, files) = self.verify_model(release.point.model)?;
        Ok(PreparedVersion {
            version: PinnedVersion {
                store: self.clone(),
                release,
                manifest: Arc::new(manifest),
            },
            files,
        })
    }

    fn stage_fields(
        &self,
        target: &Manifest,
        mut fetch: impl FnMut(Hash, usize) -> Result<Chunk>,
        progress: &mut impl FnMut(InstallStage) -> Result<()>,
        timing: SyncTiming<'_>,
    ) -> Result<Hash> {
        let (capacity, missing) = self.scan_capacity(target, timing)?;
        progress(InstallStage::Preflight(capacity))?;
        self.store_fields(target, &missing, &mut fetch, progress, timing)?;
        for (&digest, &length) in target.fields() {
            if digest != zero_hash(length)? {
                progress(InstallStage::FieldChecked(digest))?;
            }
        }
        let digest = {
            let _lock = self.install_lock(target, timing)?;
            self.put_manifest_locked(
                target,
                |stage| progress(InstallStage::Manifest(stage)),
                timing,
            )?
        };
        progress(InstallStage::ManifestChecked)?;
        if digest != target.model_hash() {
            return Err(Error::Invalid("installed model hash"));
        }
        Ok(digest)
    }

    #[cfg(not(windows))]
    fn store_fields(
        &self,
        target: &Manifest,
        missing: &[Hash],
        fetch: &mut impl FnMut(Hash, usize) -> Result<Chunk>,
        progress: &mut impl FnMut(InstallStage) -> Result<()>,
        timing: SyncTiming<'_>,
    ) -> Result<()> {
        let segments = self.segment_dir();
        if missing.is_empty() {
            // This also makes a segment reused after an interrupted rename
            // durable before the manifest and pointer can refer to it.
            return sync_dir(&segments, timing);
        }

        let index = segment::encode_index(target, missing)?;
        let staging = self.root.join(".staging");
        let (temp, mut file) = {
            let _lock = self.install_lock(target, timing)?;
            #[cfg(unix)]
            self.check_staging_space(&segments, segment_length(target, missing, &index)?)?;
            let (temp, file) = temp_file(&staging, "segment-")?;
            file.lock()?;
            (temp, file)
        };
        write_segment_body(&mut file, &index, target, missing, fetch, progress)?;
        sync_file(&file, timing)?;
        for &digest in missing {
            progress(InstallStage::Field(digest, WriteStage::Synced))?;
        }

        let _lock = self.install_lock(target, timing)?;
        self.refresh_segments()?;
        let id = self.catalog().next_id()?;
        fs::rename(&temp, segment::path(&segments, id, &index))?;
        #[cfg(test)]
        tests::step("rename")?;
        for &digest in missing {
            progress(InstallStage::Field(digest, WriteStage::Renamed))?;
        }
        sync_dir(&segments, timing)?;
        sync_dir(&staging, timing)?;
        for &digest in missing {
            progress(InstallStage::Field(digest, WriteStage::Durable))?;
        }
        Ok(())
    }

    #[cfg(windows)]
    fn store_fields(
        &self,
        target: &Manifest,
        missing: &[Hash],
        fetch: &mut impl FnMut(Hash, usize) -> Result<Chunk>,
        progress: &mut impl FnMut(InstallStage) -> Result<()>,
        timing: SyncTiming<'_>,
    ) -> Result<()> {
        if missing.is_empty() {
            return Ok(());
        }
        // A writer may have flushed a loose intent after preflight released
        // the store lock. Resolve it before budgeting scratch or calling fetch.
        let missing = {
            let _lock = self.install_lock(target, timing)?;
            self.refresh_segments()?;
            let mut needed = Vec::new();
            for &digest in missing {
                match self.read_nonzero_field(digest, target.fields()[&digest]) {
                    Ok(field) => validate_scored_bytes(&field)?,
                    Err(Error::Unavailable(_)) => {
                        crate::reserve(&mut needed, 1)?;
                        needed.push(digest);
                    }
                    Err(error) => return Err(error),
                }
            }
            needed
        };
        let missing = missing.as_slice();
        if missing.is_empty() {
            return Ok(());
        }
        let index = segment::encode_index(target, missing)?;
        let mut scratch = self
            .windows
            .scratch(segment_length(target, missing, &index)?)?;
        write_segment_body(&mut scratch, &index, target, missing, fetch, progress)?;

        let _lock = self.install_lock(target, timing)?;
        self.refresh_segments()?;
        let mut still_missing = false;
        for &digest in missing {
            match self.read_nonzero_field(digest, target.fields()[&digest]) {
                Ok(_) => {}
                Err(Error::Unavailable(_)) => {
                    still_missing = true;
                    break;
                }
                Err(e) => return Err(e),
            }
        }
        if !still_missing {
            return Ok(());
        }
        let id = self.catalog().next_id()?;
        self.windows.publish(
            &segment::path(Path::new("segments"), id, &index),
            scratch,
            None,
            |stage| {
                if matches!(
                    stage,
                    WriteStage::Synced | WriteStage::Renamed | WriteStage::Durable
                ) {
                    for &digest in missing {
                        progress(InstallStage::Field(digest, stage))?;
                    }
                }
                Ok(())
            },
            timing,
        )
    }

    #[cfg(windows)]
    fn recover_current(&self, timing: SyncTiming<'_>) -> Result<()> {
        let established = self.windows.recover_current(timing)?;
        // A previous open can finish replay and then fail dependency
        // validation. Recheck even when there is no new replay event.
        match (established, self.current()?) {
            (true, Some(release)) => self.pin_availability(release.point.model).map(drop),
            (false, None) => self.refresh_segments(),
            _ => Err(Error::Invalid("current pointer disagrees with redo state")),
        }
    }

    pub fn pin_availability(&self, id: Hash) -> Result<ModelAvailability> {
        let (_, files) = self.preserve_read_io(self.verify_model(id))?;
        #[cfg(not(unix))]
        let _ = files;
        Ok(ModelAvailability {
            store: self.clone(),
            id,
            #[cfg(unix)]
            files,
        })
    }

    fn verify_model(&self, id: Hash) -> Result<(Manifest, BackingFiles)> {
        let (manifest, stamp) = self.read_manifest_with_stamp(id)?;
        let mut files = BTreeMap::from([(self.manifest_path(id), stamp)]);
        self.refresh_segments()?;
        for (&digest, &length) in manifest.fields() {
            if digest == zero_hash(length)? {
                continue;
            }
            let bytes = self.read_nonzero_field_at(digest, length, |path, stamp| {
                if let Some(first) = files.get(path) {
                    if !same_file(first, &stamp) {
                        return Err(Error::Unavailable(id));
                    }
                } else {
                    files.insert(path.to_owned(), stamp);
                }
                Ok(())
            })?;
            validate_scored_bytes(&bytes)?;
        }
        #[cfg(any(unix, windows))]
        self.check_model_stamps(id, &files)?;
        Ok((manifest, files))
    }

    #[cfg(any(unix, windows))]
    fn matches_stamps(&self, files: &BackingFiles) -> Result<bool> {
        for (path, prior) in files {
            match self.stamp(path) {
                Ok(current) if same_file(prior, &current) => {}
                Ok(_) => return Ok(false),
                Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
                Err(error) => return Err(error.into()),
            }
        }
        Ok(true)
    }

    /// Resolve an exact release once against the caller's authenticated
    /// header/branch context, then verify every distinct field. No later read
    /// of the mutable current pointer is required by this pin.
    pub fn pin(
        &self,
        release: &Release,
        authenticate: impl FnOnce(&Release) -> Result<()>,
    ) -> Result<PinnedVersion> {
        authenticate(release)?;
        // A replay measurement pins manifests and fields it derived without
        // installing them (spill's overlay); they have no backing stamps.
        if self.measuring_replay() {
            let manifest = self.read_manifest(release.point.model)?;
            self.refresh_segments()?;
            for (&digest, &length) in manifest.fields() {
                if digest != zero_hash(length)? {
                    validate_scored_bytes(&self.read_nonzero_field(digest, length)?)?;
                }
            }
            return Ok(PinnedVersion {
                store: self.clone(),
                release: *release,
                manifest: Arc::new(manifest),
            });
        }
        let (manifest, _) = self.preserve_read_io(self.verify_model(release.point.model))?;
        Ok(PinnedVersion {
            store: self.clone(),
            release: *release,
            manifest: Arc::new(manifest),
        })
    }

    /// Current release pointer. Its immutable manifest and fields are retained
    /// even when another version is published. Callers pin the release ID.
    pub fn current(&self) -> Result<Option<Release>> {
        self.preserve_read_io(
            self.read_current_stamped()
                .map(|current| current.map(|(release, _)| release)),
        )
    }

    /// Make a visible pointer durable after an interrupted activation.
    #[cfg(unix)]
    pub fn sync_current(&self) -> Result<()> {
        sync_dir(&self.root, None)
    }

    /// Make a visible pointer durable after an interrupted activation. The
    /// Windows pointer journal finishes or rolls back its intent under the
    /// store writer.
    #[cfg(windows)]
    pub fn sync_current(&self) -> Result<()> {
        let _writer = self.windows.write_lock()?;
        self.recover_current(None)
    }

    fn read_current_stamped(&self) -> Result<Option<(Release, BackingStamp)>> {
        let path = self.root.join("current");
        match self.open_read(&path) {
            Ok(file) => {
                let stamp = read_stamp(&file)?;
                let release = Release::read(&file)?;
                check_read(&file, &stamp)?;
                #[cfg(unix)]
                check_path(&path, &stamp)?;
                Ok(Some((release, stamp)))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Initialize or switch the current version after all content has been
    /// verified against an authenticated release. The pointer is the sole
    /// publication step. Old versions are kept for rollback and active readers.
    pub fn publish(
        &self,
        release: &Release,
        manifest: &Manifest,
        authenticate: impl FnOnce(&Release) -> Result<()>,
    ) -> Result<()> {
        authenticate(release)?;
        if release.point.model != manifest.model_hash() {
            return Err(Error::Invalid("release model hash"));
        }
        let _lock = self.install_lock(manifest, None)?;
        let (_, missing) = self.scan_capacity_locked(manifest, None)?;
        if let Some(&digest) = missing.first() {
            return Err(Error::Unavailable(digest));
        }
        #[cfg(not(windows))]
        sync_dir(&self.segment_dir(), None)?;
        #[cfg(windows)]
        self.recover_current(None)?;
        self.put_manifest_locked(manifest, |_| Ok(()), None)?;
        let path = self.root.join("current");
        let previous = match self.stamp(&path) {
            Ok(stamp) => Some(stamp),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error.into()),
        };
        self.publish_current(release, previous, |_| Ok(()), None)
    }

    fn publish_current(
        &self,
        release: &Release,
        previous: Option<BackingStamp>,
        progress: impl FnMut(WriteStage) -> Result<()>,
        timing: SyncTiming<'_>,
    ) -> Result<()> {
        let (_, files) = self.verify_model(release.point.model)?;
        self.publish_checked_current(release, previous, &files, progress, timing)
    }

    fn publish_checked_current(
        &self,
        release: &Release,
        previous: Option<BackingStamp>,
        files: &BackingFiles,
        mut progress: impl FnMut(WriteStage) -> Result<()>,
        timing: SyncTiming<'_>,
    ) -> Result<()> {
        #[cfg(not(any(unix, windows)))]
        let _ = files;
        self.atomic_write(
            &self.root.join("current"),
            crate::RELEASE_BYTES as u128,
            previous,
            |out| {
                out.write_all(&release.encode())?;
                Ok(())
            },
            |stage| {
                progress(stage)?;
                #[cfg(any(unix, windows))]
                if stage == WriteStage::Synced {
                    self.check_model_stamps(release.point.model, files)?;
                }
                Ok(())
            },
            timing,
        )
    }

    /// Apply a verified index and atomically switch the local release after
    /// the target has been persisted. A failed transfer leaves the prior
    /// pointer intact. Serialize publication with branch selection in the node.
    pub fn install(
        &self,
        verified: &VerifiedPatch<'_>,
        fetch: impl FnMut(Hash, usize) -> Result<Chunk>,
    ) -> Result<()> {
        self.install_with(verified, fetch, |_| Ok(()))
    }

    /// Observe or interrupt each durable installation stage. After a
    /// publication error, reopen and inspect `current` before retrying.
    /// On Windows, recovery can publish an intent interrupted before rename.
    /// Fields are staged together, so all missing fields are written before
    /// the first field reports `Synced`. Callbacks during segment rename and
    /// publication, and during manifest and pointer writes, run under the
    /// store's write lock and must not acquire it recursively.
    pub fn install_with(
        &self,
        verified: &VerifiedPatch<'_>,
        fetch: impl FnMut(Hash, usize) -> Result<Chunk>,
        progress: impl FnMut(InstallStage) -> Result<()>,
    ) -> Result<()> {
        self.install_inner(verified, fetch, progress, None)
    }

    /// Run the normal installation path and measure its flush calls,
    /// including the final publication of the pointer.
    pub fn install_measured(
        &self,
        verified: &VerifiedPatch<'_>,
        fetch: impl FnMut(Hash, usize) -> Result<Chunk>,
    ) -> Result<InstallSync> {
        let timing = Cell::new(InstallSync::default());
        self.install_inner(verified, fetch, |_| Ok(()), Some(&timing))?;
        Ok(timing.into_inner())
    }

    fn install_inner(
        &self,
        verified: &VerifiedPatch<'_>,
        fetch: impl FnMut(Hash, usize) -> Result<Chunk>,
        mut progress: impl FnMut(InstallStage) -> Result<()>,
        timing: SyncTiming<'_>,
    ) -> Result<()> {
        if self.current()?.as_ref() != Some(verified.patch().source()) {
            return Err(Error::Invalid("current release differs from patch source"));
        }
        #[cfg(not(windows))]
        let source = self.read_manifest(verified.patch().source().point.model)?;
        #[cfg(windows)]
        let source = {
            let source_id = verified.patch().source().point.model;
            match self.read_manifest(source_id) {
                Err(Error::Unavailable(_)) => {
                    // A pending repair can restore the source before preflight.
                    let _lock = self.install_lock(verified.target_manifest(), timing)?;
                    self.read_manifest(source_id)?
                }
                result => result?,
            }
        };
        if &source != verified.source_manifest() {
            return Err(Error::Invalid("local source manifest differs from patch"));
        }
        self.apply_with(verified, fetch, &mut progress, timing)?;
        let _lock = self.install_lock(verified.target_manifest(), timing)?;
        #[cfg(windows)]
        self.recover_current(timing)?;
        let Some((source, previous)) = self.read_current_stamped()? else {
            return Err(Error::Invalid(
                "current release changed during patch installation",
            ));
        };
        if &source != verified.patch().source() {
            return Err(Error::Invalid(
                "current release changed during patch installation",
            ));
        }
        self.publish_current(
            verified.patch().target(),
            Some(previous),
            |stage| progress(InstallStage::Current(stage)),
            timing,
        )
    }
}

#[cfg(any(unix, windows))]
fn segment_length(target: &Manifest, missing: &[Hash], index: &[u8]) -> Result<u128> {
    missing
        .iter()
        .try_fold(index.len() as u128, |length, digest| {
            add(length, target.fields()[digest] as u128 * 4)
        })
}

fn write_segment_body(
    out: &mut impl Write,
    index: &[u8],
    target: &Manifest,
    missing: &[Hash],
    fetch: &mut impl FnMut(Hash, usize) -> Result<Chunk>,
    progress: &mut impl FnMut(InstallStage) -> Result<()>,
) -> Result<()> {
    out.write_all(index)?;
    #[cfg(test)]
    tests::step("write index")?;
    for &digest in missing {
        progress(InstallStage::Field(digest, WriteStage::Created))?;
        let length = target.fields()[&digest];
        let chunk = fetch(digest, length)?;
        chunk.verify(digest, length)?;
        validate_scored_bytes(chunk.data())?;
        out.write_all(chunk.data())?;
        #[cfg(test)]
        tests::step("write field")?;
        progress(InstallStage::Field(digest, WriteStage::Written))?;
    }
    Ok(())
}

impl ModelAvailability {
    /// Recheck that the exact manifest and its verified fields are available.
    pub fn check(&self) -> Result<()> {
        #[cfg(unix)]
        if self
            .store
            .preserve_read_io(self.store.matches_stamps(&self.files))?
        {
            return Ok(());
        }
        self.store.pin_availability(self.id).map(drop)
    }

    /// Memory held by the pinned backing-file identities.
    pub fn retained_memory(&self) -> u128 {
        #[cfg(unix)]
        return self
            .files
            .keys()
            .map(|path| {
                (path.as_os_str().len() + 2 * size_of::<(PathBuf, BackingStamp)>() + 64) as u128
            })
            .sum();
        #[cfg(not(unix))]
        0
    }

    /// Additional workspace to replace a stale pin while the old pin is live.
    pub fn refresh_memory(&self) -> Result<u128> {
        #[cfg(unix)]
        if self.store.matches_stamps(&self.files)? {
            return Ok(0);
        }
        let manifest = self
            .store
            .stamp(&self.store.manifest_path(self.id))
            .map_err(|error| match error.kind() {
                io::ErrorKind::NotFound => Error::Unavailable(self.id),
                _ => error.into(),
            })?;
        Ok(u128::from(stamp_length(&manifest)) * 8
            + 2 * crate::CHUNK_BYTES as u128
            + self.store.segment_refresh_memory()?)
    }

    /// Keep a verified pin across idle carries. A changed backing file must
    /// be authenticated again before the model can take part in replay.
    pub fn refresh(&mut self) -> Result<()> {
        #[cfg(unix)]
        if self
            .store
            .preserve_read_io(self.store.matches_stamps(&self.files))?
        {
            return Ok(());
        }
        // Windows also verifies content across the interval between opens.
        *self = self.store.pin_availability(self.id)?;
        Ok(())
    }
}

#[cfg(windows)]
mod windows {
    use std::fmt;
    use std::io::{ErrorKind, Seek, SeekFrom};

    use nacre_host::windows::{
        capacity::{DiskBudget, DiskGrowth, DiskReservation},
        commit::{
            Barrier, CommitOptions, Journal, Operation, RepairAuthorization, StageRead,
            StorageAllowance, read_verified_current,
        },
        files::{Directory, FileIdentity, Name, PinnedFile, ReaderShare, Stamp},
        lease::{Lease, Mode},
        offset::checked_end,
    };

    use super::*;
    use crate::capacity::windows as capacity;

    pub(super) type Writer = Lease;
    pub(super) type BackingStamp = Stamp;

    struct UnavailableRecord {
        directory: FileIdentity,
        name: Name,
        identity: FileIdentity,
    }

    #[derive(Clone)]
    pub(super) struct WindowsStore {
        root: Directory,
        chunks: Directory,
        manifests: Directory,
        pub(super) segments: Directory,
        pub(super) catalog_budget: &'static nacre_host::Budget,
        staging: Directory,
        disk: Arc<DiskBudget>,
        unavailable: Arc<Mutex<Vec<UnavailableRecord>>>,
    }

    impl fmt::Debug for WindowsStore {
        fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
            out.debug_struct("WindowsStore")
                .field("identity", &self.root.identity())
                .finish_non_exhaustive()
        }
    }

    pub(super) struct ReadFile {
        dir: Directory,
        name: Name,
        file: PinnedFile,
        opened: Stamp,
        position: Cell<u64>,
    }

    impl Read for &ReadFile {
        fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
            let at = self.position.get();
            let remaining = self.opened.length.saturating_sub(at);
            let count = bytes
                .len()
                .min(usize::try_from(remaining).unwrap_or(usize::MAX));
            self.file.io().read_exact_at(at, &mut bytes[..count])?;
            self.position.set(at + count as u64);
            Ok(count)
        }
    }

    impl Seek for &ReadFile {
        fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
            let at = match to {
                SeekFrom::Start(at) => Some(at),
                SeekFrom::Current(delta) => self.position.get().checked_add_signed(delta),
                SeekFrom::End(delta) => self.opened.length.checked_add_signed(delta),
            }
            .ok_or(ErrorKind::InvalidInput)?;
            self.position.set(checked_end(at, 0)?);
            Ok(at)
        }
    }

    pub(super) fn read_stamp(file: &ReadFile) -> io::Result<BackingStamp> {
        let stamp = file.file.stamp()?;
        if stamp.delete_pending {
            return Err(ErrorKind::NotFound.into());
        }
        let stamp = stamp.require_single_link()?;
        if stamp != file.opened {
            return Err(changed_store_file());
        }
        Ok(stamp)
    }

    pub(super) fn stamp_length(stamp: &BackingStamp) -> u64 {
        stamp.length
    }

    pub(super) fn same_file(first: &BackingStamp, second: &BackingStamp) -> bool {
        first == second
    }

    pub(super) fn check_read(file: &ReadFile, stamp: &BackingStamp) -> io::Result<()> {
        let named = named_stamp(&file.dir, &file.name, file.file.identity())?;
        if named != *stamp || read_stamp(file)? != *stamp {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "store file changed during read",
            ));
        }
        Ok(())
    }

    fn child(parent: &Directory, name: &Name) -> io::Result<Directory> {
        match parent.open_private_child(name) {
            Err(e) if e.kind() == ErrorKind::NotFound => match parent.create_private_child(name) {
                Err(e) if e.kind() == ErrorKind::AlreadyExists => parent.open_private_child(name),
                result => result,
            },
            result => result,
        }
    }

    fn create_root(path: &Path) -> io::Result<Directory> {
        match Directory::open_private(path) {
            Err(e) if e.kind() == ErrorKind::NotFound => {
                let name = Name::native(path.file_name().ok_or(ErrorKind::InvalidInput)?)?;
                let parent = path.parent().ok_or(ErrorKind::InvalidInput)?;
                let parent = match Directory::open(parent) {
                    Err(e) if e.kind() == ErrorKind::NotFound => create_root(parent)?,
                    result => result?,
                };
                child(&parent, &name)
            }
            result => result,
        }
    }

    fn journal_name(name: &Name) -> io::Result<Name> {
        let mut workspace = std::ffi::OsString::from("redo-");
        workspace.push(name.to_os_string());
        Name::native(&workspace)
    }

    fn lower_hex(name: &str, width: usize) -> bool {
        name.len() == width && name.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    }

    // NtCreateFile translates STATUS_DELETE_PENDING to this Win32 error.
    const ERROR_DELETE_PENDING: i32 = 303;

    // Preserve the difference between an absent name and a pending delete.
    // The latter cannot accept a replay while a reader still holds it open.
    fn probe_live(dir: &Directory, name: &Name) -> io::Result<Option<Stamp>> {
        match dir.probe(name) {
            Ok(Some(stamp)) if stamp.delete_pending => Err(ErrorKind::NotFound.into()),
            Err(e) if e.raw_os_error() == Some(ERROR_DELETE_PENDING) => {
                Err(ErrorKind::NotFound.into())
            }
            result => result,
        }
    }

    pub(super) fn named_stamp(
        dir: &Directory,
        name: &Name,
        identity: FileIdentity,
    ) -> io::Result<Stamp> {
        let stamp = probe_live(dir, name)?.ok_or(ErrorKind::NotFound)?;
        if stamp.identity != identity {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "file identity changed",
            ));
        }
        stamp.require_single_link()
    }

    fn uses_chunk(manifest: &Manifest, shard: &str, name: &Name) -> bool {
        let name = name.to_os_string();
        let name = name.to_str().expect("validated chunk name");
        let mut digest = [0; 32];
        let (shard, _) = shard.as_bytes().as_chunks::<2>();
        let (name, _) = name.as_bytes().as_chunks::<2>();
        for (byte, pair) in digest.iter_mut().zip(shard.iter().chain(name)) {
            let pair = std::str::from_utf8(pair).expect("validated hex");
            *byte = u8::from_str_radix(pair, 16).expect("validated hex");
        }
        manifest.fields().contains_key(&digest)
    }

    // Called with the store lease held, including across discovery and replay.
    fn recover_directory(
        dir: &Directory,
        canonical: impl Fn(&str) -> bool,
        validate_targets: bool,
        timing: SyncTiming<'_>,
        refetch_missing: impl Fn(&Name) -> bool,
        unavailable: &mut Vec<UnavailableRecord>,
    ) -> Result<()> {
        let mut has_workspace = false;
        dir.entries(|entry| {
            let name = entry.name.to_str().ok_or(ErrorKind::InvalidData)?;
            if entry.reparse {
                return Err(ErrorKind::InvalidData.into());
            }
            if name == ".publish-lease" {
                return Ok(());
            }
            if let Some(target) = name.strip_prefix("redo-") {
                if !canonical(target) {
                    return Err(ErrorKind::InvalidData.into());
                }
                has_workspace = true;
                return Ok(());
            }
            if !canonical(name) {
                return Err(ErrorKind::InvalidData.into());
            }
            if validate_targets {
                let name = Name::native(&entry.name)?;
                let stamp = match named_stamp(dir, &name, entry.identity) {
                    Ok(stamp) => stamp,
                    Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
                    Err(e) => return Err(e),
                };
                if stamp.directory {
                    return Err(ErrorKind::InvalidData.into());
                }
            }
            Ok(())
        })?;
        if !has_workspace {
            return Ok(());
        }

        let mut pending = Vec::new();
        nacre_host::windows::commit::visit_pending(
            dir,
            |entry| {
                let name = entry.name.to_str().ok_or(ErrorKind::InvalidData)?;
                name.strip_prefix("redo-")
                    .map(|target| {
                        if !canonical(target) {
                            return Err(ErrorKind::InvalidData.into());
                        }
                        Name::text(target)
                    })
                    .transpose()
            },
            |workspace, target| {
                pending.try_reserve(1).map_err(|_| ErrorKind::OutOfMemory)?;
                pending.push((workspace.clone(), target.clone()));
                Ok(())
            },
        )?;
        for (workspace, target) in pending {
            let preserve_removal = match probe_live(dir, &target) {
                Err(e) if e.kind() == ErrorKind::NotFound => continue,
                Ok(None) => refetch_missing(&target),
                Ok(Some(_)) => false,
                Err(e) => return Err(e.into()),
            };
            let mut observer = Observer::new(|_| Ok(()), timing, false);
            let hook = &mut |barrier| observer.observe(barrier);
            let result = if preserve_removal {
                // Check the verified redo under its writer lease. A flushed
                // first publication already has the bytes this install needs.
                Journal::recover_preserving_removal(dir, &workspace, &target, hook)
            } else {
                Journal::open_for_recovery(
                    dir,
                    &workspace,
                    &target,
                    StorageAllowance::UNLIMITED,
                    |_| Ok(()),
                    hook,
                )
                .map(drop)
            };
            if let Err(failure) = result {
                if observer.failure.is_none()
                    && let Some(record) = failure.recovery_record()
                {
                    match probe_live(dir, &target) {
                        Ok(Some(stamp)) => {
                            crate::reserve(unavailable, 1)?;
                            unavailable.push(UnavailableRecord {
                                directory: record.directory,
                                name: target,
                                identity: stamp.identity,
                            });
                        }
                        Ok(None) => {}
                        Err(e) if e.kind() == ErrorKind::NotFound => {}
                        Err(e) => return Err(e.into()),
                    }
                } else {
                    observer.finish::<()>(Err(failure.into()))?;
                }
            }
        }
        Ok(())
    }

    pub(super) fn open_manifest_at(root: &Path, digest: Hash) -> io::Result<ReadFile> {
        let root = Directory::open_private(&capacity::absolute_path(root)?)?;
        let dir = root.open_private_child(&Name::text("manifests")?)?;
        open_reader(dir, Name::text(&hex(digest))?)
    }

    fn open_reader(dir: Directory, name: Name) -> io::Result<ReadFile> {
        let file = match dir.open_read(&name, ReaderShare::Replaceable) {
            Ok(file) => file,
            Err(e) if e.raw_os_error() == Some(ERROR_DELETE_PENDING) => {
                return Err(ErrorKind::NotFound.into());
            }
            Err(e) if e.kind() == ErrorKind::InvalidData => {
                return match probe_live(&dir, &name) {
                    Ok(None) => Err(ErrorKind::NotFound.into()),
                    Err(probe) if probe.kind() == ErrorKind::NotFound => Err(probe),
                    _ => Err(e),
                };
            }
            Err(e) => return Err(e),
        };
        let opened = file.stamp()?;
        if opened.delete_pending {
            return Err(ErrorKind::NotFound.into());
        }
        Ok(ReadFile {
            dir,
            name,
            file,
            opened,
            position: Cell::new(0),
        })
    }

    impl WindowsStore {
        pub(super) fn open_for_measurement(path: &Path) -> Result<(PathBuf, Self)> {
            let path = capacity::absolute_path(path)?;
            let root = Directory::open_private(&path)?;
            let chunks = root.open_private_child(&Name::text("chunks")?)?;
            let manifests = root.open_private_child(&Name::text("manifests")?)?;
            let segments = root.open_private_child(&Name::text("segments")?)?;
            let staging = root.open_private_child(&Name::text(".staging")?)?;
            let disk = Arc::new(DiskBudget::new(root.handle().try_clone_to_owned()?)?);
            Ok((
                path,
                Self {
                    root,
                    chunks,
                    manifests,
                    segments,
                    catalog_budget: segment::catalog_budget(),
                    staging,
                    disk,
                    unavailable: Arc::default(),
                },
            ))
        }

        pub(super) fn open(
            path: &Path,
            catalog_budget: &'static nacre_host::Budget,
        ) -> Result<(PathBuf, Self, Writer)> {
            let path = capacity::absolute_path(path)?;
            let root = create_root(&path)?;
            let writer = Lease::acquire(&root, &Name::text(".write-lock")?, Mode::Exclusive)?;
            let chunks = child(&root, &Name::text("chunks")?)?;
            let manifests = child(&root, &Name::text("manifests")?)?;
            let segments = child(&root, &Name::text("segments")?)?;
            let staging = child(&root, &Name::text(".staging")?)?;
            let disk = Arc::new(DiskBudget::new(root.handle().try_clone_to_owned()?)?);
            Ok((
                path,
                Self {
                    root,
                    chunks,
                    manifests,
                    segments,
                    catalog_budget,
                    staging,
                    disk,
                    unavailable: Arc::default(),
                },
                writer,
            ))
        }

        pub(super) fn write_lock(&self) -> Result<Writer> {
            Ok(Lease::acquire(
                &self.root,
                &Name::text(".write-lock")?,
                Mode::Exclusive,
            )?)
        }

        pub(super) fn prepare_shard(&self, name: &str) -> Result<()> {
            child(&self.chunks, &Name::text(name)?)?;
            Ok(())
        }

        fn location(&self, path: &Path) -> io::Result<(Directory, Name)> {
            let components = path.iter().collect::<Vec<_>>();
            let (dir, name) = match components.as_slice() {
                [name] if *name == "current" => (self.root.clone(), *name),
                [base, name] if *base == "manifests" => (self.manifests.clone(), *name),
                [base, name] if *base == "segments" => (self.segments.clone(), *name),
                [base, shard, name] if *base == "chunks" => (
                    self.chunks.open_private_child(&Name::native(shard)?)?,
                    *name,
                ),
                _ => return Err(ErrorKind::InvalidInput.into()),
            };
            Ok((dir, Name::native(name)?))
        }

        pub(super) fn open_read(&self, path: &Path) -> io::Result<ReadFile> {
            let (dir, name) = self.location(path)?;
            let file = open_reader(dir, name)?;
            if self.record_unavailable(&file.dir, &file.name, file.opened.identity) {
                return Err(ErrorKind::NotFound.into());
            }
            Ok(file)
        }

        pub(super) fn stamp(&self, path: &Path) -> io::Result<BackingStamp> {
            let file = self.open_read(path)?;
            let stamp = read_stamp(&file)?;
            check_read(&file, &stamp)?;
            Ok(stamp)
        }

        pub(super) fn record_unavailable(
            &self,
            dir: &Directory,
            name: &Name,
            identity: FileIdentity,
        ) -> bool {
            // A verified replay can replace this ID through another Store.
            self.unavailable
                .lock()
                .expect("store recovery lock poisoned")
                .iter()
                .any(|record| {
                    record.directory == dir.identity()
                        && record.name == *name
                        && record.identity == identity
                })
        }

        pub(super) fn recover_objects(
            &self,
            validate_targets: bool,
            timing: SyncTiming<'_>,
            install_target: Option<&Manifest>,
        ) -> Result<()> {
            let mut recovery_error = None;
            let mut unavailable = Vec::new();
            self.chunks
                .entries(|entry| {
                    let name = entry.name.to_str().ok_or(ErrorKind::InvalidData)?;
                    if entry.reparse || !lower_hex(name, 2) {
                        return Err(ErrorKind::InvalidData.into());
                    }
                    let dir = self.chunks.open_private_child(&Name::text(name)?)?;
                    if dir.identity() != entry.identity {
                        return Err(ErrorKind::InvalidData.into());
                    }
                    recover_directory(
                        &dir,
                        |name| lower_hex(name, 62),
                        validate_targets,
                        timing,
                        |target| {
                            install_target
                                .is_some_and(|manifest| uses_chunk(manifest, name, target))
                        },
                        &mut unavailable,
                    )
                    .map_err(|error| {
                        recovery_error = Some(error);
                        io::Error::other("chunk journal recovery failed")
                    })
                })
                .map_err(|error| recovery_error.unwrap_or_else(|| error.into()))?;
            recover_directory(
                &self.segments,
                |name| segment::parse_name(name).is_some(),
                validate_targets,
                timing,
                |_| false,
                &mut unavailable,
            )?;
            recover_directory(
                &self.manifests,
                |name| lower_hex(name, 64),
                validate_targets,
                timing,
                |_| false,
                &mut unavailable,
            )?;
            *self
                .unavailable
                .lock()
                .expect("store recovery lock poisoned") = unavailable;
            Ok(())
        }

        pub(super) fn recover_current(&self, timing: SyncTiming<'_>) -> Result<bool> {
            let mut observer = Observer::new(|_| Ok(()), timing, true);
            let name = Name::text("current")?;
            let result = Journal::open_with_allowance(
                &self.root,
                &journal_name(&name)?,
                &name,
                StorageAllowance::UNLIMITED,
                pointer_length,
                &mut |barrier| observer.observe(barrier),
            );
            let (journal, _) = observer.finish(result.map_err(Into::into))?;
            Ok(journal.generation().is_some())
        }

        // A verified, acknowledged pointer with no nonempty slots is a
        // legacy generation. Its first replacement records the old length.
        pub(super) fn read_pointer_redo_size(&self) -> Result<u64> {
            let name = Name::text("current")?;
            let workspace = journal_name(&name)?;
            let before = self.pointer_slots(&workspace)?;
            let current = match read_verified_current(&self.root, &workspace, &name, pointer_length)
            {
                Ok(file) => Some(file),
                Err(error) if error.kind() == ErrorKind::NotFound => None,
                Err(error) => return Err(error.into()),
            };
            if before != self.pointer_slots(&workspace)? {
                return Err(io::Error::from(ErrorKind::WouldBlock).into());
            }
            let adopted = current.is_some()
                && before
                    .is_none_or(|(_, slots)| slots.iter().flatten().all(|slot| slot.length == 0));
            let size = Journal::first_redo_size(&name, crate::RELEASE_BYTES as u64)?;
            Ok(size + if adopted { size_of::<u64>() as u64 } else { 0 })
        }

        fn pointer_slots(
            &self,
            workspace: &Name,
        ) -> io::Result<Option<(FileIdentity, [Option<Stamp>; 2])>> {
            let dir = match self.root.open_private_child(workspace) {
                Ok(dir) => dir,
                Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
                Err(error) => return Err(error),
            };
            let first = probe_live(&dir, &Name::text("slot-a")?)?;
            let second = probe_live(&dir, &Name::text("slot-b")?)?;
            Ok(Some((dir.identity(), [first, second])))
        }

        pub(super) fn recover_pointer_redo_size(&self, timing: SyncTiming<'_>) -> Result<u64> {
            let name = Name::text("current")?;
            let mut observer = Observer::new(|_| Ok(()), timing, true);
            let result = Journal::open_for_recovery(
                &self.root,
                &journal_name(&name)?,
                &name,
                StorageAllowance::UNLIMITED,
                pointer_length,
                &mut |barrier| observer.observe(barrier),
            );
            let (journal, _) = observer.finish(result.map_err(Into::into))?;
            Ok(journal.planned_redo_size(crate::RELEASE_BYTES as u64)?)
        }

        pub(super) fn check_install(
            &self,
            segment: Option<u128>,
            manifest: Option<(u128, bool)>,
            pointer_redo: u64,
        ) -> Result<()> {
            capacity::check_install(
                &self.disk,
                segment.map(file_length).transpose()?,
                manifest
                    .map(|(length, repair)| Ok::<_, Error>((file_length(length)?, repair)))
                    .transpose()?,
                pointer_redo,
            )
        }

        pub(super) fn scratch(&self, length: u128) -> Result<Scratch> {
            let length = file_length(length)?;
            let reserved = capacity::reserve(&self.disk, &[length])?;
            let file = self.staging.create_scratch()?;
            #[cfg(test)]
            tests::step("create scratch")?;
            Ok(Scratch {
                file,
                reserved,
                length,
                written: 0,
                #[cfg(test)]
                partial_write: None,
                #[cfg(test)]
                before_stamp: None,
            })
        }

        pub(super) fn publish(
            &self,
            path: &Path,
            scratch: Scratch,
            previous: Option<BackingStamp>,
            progress: impl FnMut(WriteStage) -> Result<()>,
            timing: SyncTiming<'_>,
        ) -> Result<()> {
            scratch.check()?;
            let (dir, name) = self.location(path)?;
            let current = path == Path::new("current");
            let mut observer = Observer::new(progress, timing, current);
            let workspace = journal_name(&name)?;
            let mut hook = |barrier| observer.observe(barrier);
            let result = if previous.is_some() && !current {
                Journal::open_for_recovery(
                    &dir,
                    &workspace,
                    &name,
                    StorageAllowance::UNLIMITED,
                    |_| Ok(()),
                    &mut hook,
                )
                .map(|(journal, _)| journal)
            } else {
                Journal::open_with_progress(&dir, &workspace, &name, &mut hook)
            };
            let mut journal = observer.finish(result.map_err(Into::into))?;
            // Recovery can finish a previous immutable write to this name.
            if previous.is_none() && !current && journal.generation().is_some() {
                let recovered = journal.read(ReaderShare::Replaceable)?;
                let stamp = recovered.stamp()?;
                scratch.compare(stamp.length, |at, bytes| {
                    Ok(recovered.io().read_exact_at(at, bytes)?)
                })?;
                if named_stamp(&dir, &name, stamp.identity)? != stamp || recovered.stamp()? != stamp
                {
                    return Err(changed_store_file().into());
                }
                return Ok(());
            }
            observer.report_progress = true;
            let input = ScratchRead {
                scratch: &scratch,
                offset: 0,
            };
            let validate = |stage: StageRead<'_>| scratch.verify(&stage);
            let mut hook = |barrier| {
                observer.observe(barrier)?;
                if barrier == Barrier::Before(Operation::WriteIntent)
                    && let Some(stamp) = previous
                    && named_stamp(&dir, &name, stamp.identity)? != stamp
                {
                    return Err(changed_store_file());
                }
                Ok(())
            };
            let result = if let Some(stamp) = previous.filter(|_| !current) {
                journal
                    .repair(
                        RepairAuthorization {
                            identity: stamp.identity,
                            length: stamp.length,
                        },
                        input,
                        scratch.length,
                        CommitOptions {
                            sealed: false,
                            allowance: StorageAllowance::UNLIMITED,
                        },
                        validate,
                        &mut hook,
                    )
                    .map(drop)
            } else {
                journal
                    .commit(input, scratch.length, false, validate, &mut hook)
                    .map(drop)
            };
            observer.finish(result.map_err(Into::into))
        }
    }

    fn pointer_length(length: u64) -> io::Result<()> {
        if length == crate::RELEASE_BYTES as u64 {
            Ok(())
        } else {
            Err(ErrorKind::InvalidData.into())
        }
    }

    fn file_length(length: u128) -> Result<u64> {
        checked_end(
            0,
            u64::try_from(length).map_err(|_| Error::Limit("Windows store file length"))?,
        )
        .map_err(|_| Error::Limit("Windows store file length"))
    }

    #[cfg(test)]
    #[test]
    fn win_store_file_offset_width() {
        let max = i64::MAX as u128;
        for (length, expected) in [
            (0, true),
            (1, true),
            (max - 1, true),
            (max, true),
            (max + 1, false),
        ] {
            let observed = file_length(length).is_ok();
            println!("store file length={length} bytes expected={expected} observed={observed}");
            assert_eq!(observed, expected);
        }
    }

    pub(super) struct Scratch {
        file: PinnedFile,
        reserved: DiskReservation,
        length: u64,
        written: u64,
        #[cfg(test)]
        partial_write: Option<usize>,
        #[cfg(test)]
        before_stamp: Option<Box<dyn FnOnce() + Send>>,
    }

    impl Scratch {
        fn check(&self) -> io::Result<()> {
            let stamp = self.file.stamp()?;
            if stamp.identity != self.file.identity()
                || stamp.length != self.length
                || self.written != self.length
            {
                return Err(ErrorKind::InvalidData.into());
            }
            Ok(())
        }

        fn verify(&self, stage: &StageRead<'_>) -> io::Result<()> {
            self.compare(stage.length()?, |at, bytes| stage.read_exact_at(at, bytes))
        }

        fn compare(
            &self,
            length: u64,
            mut read: impl FnMut(u64, &mut [u8]) -> io::Result<()>,
        ) -> io::Result<()> {
            if length != self.length {
                return Err(ErrorKind::InvalidData.into());
            }
            let mut input = ScratchRead {
                scratch: self,
                offset: 0,
            };
            let mut expected = [0; 16 * 1024];
            let mut actual = [0; 16 * 1024];
            loop {
                let at = input.offset;
                let got = input.read(&mut expected)?;
                if got == 0 {
                    return self.check();
                }
                read(at, &mut actual[..got])?;
                if actual[..got] != expected[..got] {
                    return Err(ErrorKind::InvalidData.into());
                }
            }
        }
    }

    impl Write for Scratch {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            let end = checked_end(self.written, bytes.len() as u64)?;
            if end > self.length {
                return Err(ErrorKind::InvalidData.into());
            }
            let physical_limit = self.reserved.bytes();
            self.reserved.account_write(|| {
                let write = |bytes| {
                    self.file
                        .io()
                        .write_all_at(self.written, bytes)
                        .map_err(Into::into)
                };
                #[cfg(not(test))]
                let result = write(bytes);
                #[cfg(test)]
                let result = match self.partial_write.take() {
                    Some(prefix) => write(&bytes[..prefix])
                        .and(Err(io::Error::other("injected partial scratch write"))),
                    None => write(bytes),
                };
                let observed = scratch_growth(
                    &self.file,
                    physical_limit,
                    #[cfg(test)]
                    self.before_stamp.take(),
                );
                (result, observed)
            })?;
            self.written = end;
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn scratch_growth(
        file: &PinnedFile,
        physical_limit: u64,
        #[cfg(test)] before_stamp: Option<Box<dyn FnOnce() + Send>>,
    ) -> io::Result<DiskGrowth> {
        #[cfg(test)]
        if let Some(before_stamp) = before_stamp {
            before_stamp();
        }
        let stamp = file.stamp()?;
        Ok(DiskGrowth {
            physical_bytes: stamp.allocated.min(physical_limit),
            stream_bytes: stamp.length,
        })
    }

    #[cfg(test)]
    pub(super) fn check_partial_scratch_writes(store: &WindowsStore) {
        const PLAN: u64 = 8192;
        const PREFIX: u64 = 2048;
        let disk = &store.disk;
        let capacity = disk.measure().unwrap();
        let allocation = capacity.allocation_bytes([PREFIX]).unwrap();
        let planned_allocation = capacity.allocation_bytes([PLAN]).unwrap();
        let unit = capacity.allocation_unit.get();
        let mut scratch = store.scratch(PLAN.into()).unwrap();
        let bytes = [0x51; PLAN as usize];

        let (start, ready) = std::sync::mpsc::sync_channel(0);
        let (finished, completion) = std::sync::mpsc::channel();
        let other_disk = Arc::clone(disk);
        let sibling_write = std::thread::spawn(move || {
            ready.recv().unwrap();
            let admitted = other_disk.try_reserve(&[unit]).unwrap().is_some();
            let _ = finished.send(());
            admitted
        });
        scratch.before_stamp = Some(Box::new(move || {
            start.send(()).unwrap();
            assert_eq!(
                completion.recv_timeout(Duration::from_millis(100)),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout),
                "sibling admission ran while the scratch stamp was being sampled"
            );
        }));
        scratch.partial_write = Some(PREFIX as usize);
        let failure = scratch.write(&bytes).unwrap_err();
        assert!(sibling_write.join().unwrap());
        assert_eq!(failure.to_string(), "injected partial scratch write");
        let stamp = scratch.file.stamp().unwrap();
        assert_eq!((stamp.length, stamp.allocated), (PREFIX, allocation));
        assert_eq!(scratch.written, 0);
        let pending = DiskGrowth {
            physical_bytes: planned_allocation - allocation,
            stream_bytes: PLAN - PREFIX,
        };
        if unit == 4096 {
            assert_eq!((pending.physical_bytes, pending.stream_bytes), (4096, 6144));
        }
        let sibling = DiskGrowth {
            physical_bytes: unit,
            stream_bytes: unit,
        };
        for physical in [true, false] {
            let limit = if physical {
                pending.physical_bytes + sibling.physical_bytes
            } else {
                pending.stream_bytes + sibling.stream_bytes
            };
            for supply in [limit - 1, limit, limit + 1] {
                let admitted = admit_scratch_sibling(disk, sibling, physical, supply);
                println!(
                    "pending={pending:?}, physical={physical}, supply={supply}, admitted={admitted}"
                );
                assert_eq!(admitted, supply >= limit);
            }
        }

        // Retry through the same stream now that the sibling pressure is gone.
        assert_eq!(
            scratch.write(&bytes[..bytes.len() - 1]).unwrap(),
            bytes.len() - 1
        );
        assert_eq!(scratch.file.stamp().unwrap().length, PLAN - 1);
        assert_eq!(scratch.check().unwrap_err().kind(), ErrorKind::InvalidData);
        assert_eq!(
            scratch.write(&[0x51; 2]).unwrap_err().kind(),
            ErrorKind::InvalidData
        );
        assert_eq!(scratch.file.stamp().unwrap().length, PLAN - 1);
        assert_eq!(scratch.write(&[0x51]).unwrap(), 1);
        assert_eq!(scratch.file.stamp().unwrap().length, PLAN);
        assert_eq!(
            scratch.write(&[0x51]).unwrap_err().kind(),
            ErrorKind::InvalidData
        );
        scratch.check().unwrap();
        drop(scratch);

        // A cancelled, partially written scratch still has pending credit
        // to release. Retry sibling admission at its previous refusal bound.
        let mut scratch = store.scratch(PLAN.into()).unwrap();
        scratch.partial_write = Some(PREFIX as usize);
        assert!(scratch.write(&bytes).is_err());
        let stream_supply = pending.stream_bytes + sibling.stream_bytes - 1;
        assert!(!admit_scratch_sibling(disk, sibling, false, stream_supply));
        drop(scratch);
        assert!(admit_scratch_sibling(disk, sibling, false, stream_supply));
        assert!(admit_scratch_sibling(disk, sibling, true, unit));
    }

    #[cfg(test)]
    fn admit_scratch_sibling(
        disk: &DiskBudget,
        demand: DiskGrowth,
        physical: bool,
        supply: u64,
    ) -> bool {
        // Adjust one measured resource using a sibling reservation and leave the
        // other resource slack. Credit rounding so the supply can vary by one
        // byte even when the underlying volume reports whole allocation units.
        for _ in 0..16 {
            let measured = disk.measure().unwrap();
            let pressure = if physical {
                DiskGrowth {
                    physical_bytes: measured.volume_free_bytes.checked_sub(supply).unwrap(),
                    stream_bytes: 0,
                }
            } else {
                DiskGrowth {
                    physical_bytes: 0,
                    stream_bytes: measured.available_bytes.checked_sub(supply).unwrap(),
                }
            };
            let rounded = measured
                .allocation_bytes([pressure.physical_bytes])
                .unwrap();
            let Some(mut pressure_hold) = disk.try_reserve_growth(&[pressure]).unwrap() else {
                continue;
            };
            pressure_hold
                .set_allocated(rounded - pressure.physical_bytes, 0)
                .unwrap();
            let sibling = disk.try_reserve_growth(&[demand]).unwrap();
            let after = disk.measure().unwrap();
            if after == measured {
                return sibling.is_some();
            }
        }
        panic!("volume supply changed while testing scratch write credit");
    }

    struct ScratchRead<'a> {
        scratch: &'a Scratch,
        offset: u64,
    }

    impl Read for ScratchRead<'_> {
        fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
            let count = bytes
                .len()
                .min(usize::try_from(self.scratch.length - self.offset).unwrap_or(usize::MAX));
            self.scratch
                .file
                .io()
                .read_exact_at(self.offset, &mut bytes[..count])?;
            self.offset += count as u64;
            Ok(count)
        }
    }

    struct Observer<'a, F> {
        progress: F,
        timing: SyncTiming<'a>,
        started: Option<Instant>,
        failure: Option<Error>,
        #[cfg(test)]
        current: bool,
        report_progress: bool,
        synced: bool,
    }

    impl<'a, F: FnMut(WriteStage) -> Result<()>> Observer<'a, F> {
        fn new(progress: F, timing: SyncTiming<'a>, current: bool) -> Self {
            #[cfg(not(test))]
            let _ = current;
            Self {
                progress,
                timing,
                started: None,
                failure: None,
                #[cfg(test)]
                current,
                report_progress: false,
                synced: false,
            }
        }

        fn finish<T>(&mut self, result: io::Result<T>) -> Result<T> {
            match self.failure.take() {
                Some(e) => Err(e),
                None => Ok(result?),
            }
        }

        fn observe(&mut self, barrier: Barrier) -> io::Result<()> {
            if let Err(e) = self.step(barrier) {
                self.failure = Some(e);
                return Err(io::Error::other("store publication interrupted"));
            }
            Ok(())
        }

        fn step(&mut self, barrier: Barrier) -> Result<()> {
            let (operation, after) = match barrier {
                Barrier::Before(operation) => (operation, false),
                Barrier::After(operation) => (operation, true),
            };
            if operation.is_flush()
                && let Some(timing) = self.timing
            {
                if after {
                    let mut total = timing.get();
                    total.calls += 1;
                    total.elapsed += self.started.take().expect("paired flush hook").elapsed();
                    timing.set(total);
                } else {
                    self.started = Some(Instant::now());
                }
            }
            #[cfg(test)]
            tests::step(&if self.current {
                format!("current {barrier:?}")
            } else {
                format!("{barrier:?}")
            })?;
            if self.report_progress {
                let stage = match barrier {
                    Barrier::After(Operation::CreateStage) => WriteStage::Created,
                    Barrier::Before(Operation::FlushStage) if !self.synced => WriteStage::Written,
                    Barrier::After(Operation::FlushStage) if !self.synced => {
                        self.synced = true;
                        WriteStage::Synced
                    }
                    Barrier::After(Operation::Rename) => WriteStage::Renamed,
                    Barrier::After(Operation::FlushCompletion) => WriteStage::Durable,
                    _ => return Ok(()),
                };
                (self.progress)(stage)?;
            }
            Ok(())
        }
    }
}
