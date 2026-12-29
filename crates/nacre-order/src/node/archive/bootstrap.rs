use super::*;
use nacre_exam::ObjectKind;
use std::sync::atomic::{AtomicU64, Ordering};

pub(in crate::node) const COPY_BUFFER_BYTES: usize = 256 << 10;

#[derive(Clone, Copy, Default)]
pub(in crate::node) struct CatalogDemand {
    bytes: u128,
    objects: u128,
    largest: u128,
    pub append: u128,
}

impl CatalogDemand {
    pub(in crate::node) fn visit(&mut self, length: u64, replacement: bool) {
        let bytes = u128::from(length);
        self.bytes += bytes;
        self.objects += 1;
        self.largest = self.largest.max(bytes);
        if replacement {
            self.append += bytes + u128::from(CATALOG_HEADER);
        }
    }

    pub fn memory(self) -> u128 {
        // Decoded wire data, frontier and novelty indexes, the visit list,
        // and the temporary offset index coexist during authentication.
        self.bytes * 4 + self.objects * 512 + self.largest * 8
    }
}

pub(in crate::node) struct TemporaryDirectory(PathBuf);

impl TemporaryDirectory {
    // Windows builds a fresh root in place (12 §2). Tests can create scratch
    // directories on either platform.
    #[cfg(any(test, not(windows)))]
    pub fn new(parent: &Path) -> Result<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        loop {
            let path = parent.join(format!(
                ".nacre-bootstrap-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed),
            ));
            #[cfg_attr(not(unix), allow(unused_mut))]
            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            match builder.create(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error.into()),
            }
        }
    }

    #[cfg(not(windows))]
    pub fn fresh_root(path: &Path) -> Result<(Self, PathBuf, PathBuf)> {
        let path = std::path::absolute(path)?;
        let mut destination = path.as_path();
        let parent = loop {
            let parent = destination.parent().ok_or(Failure::Pending)?;
            match fs::metadata(parent) {
                Ok(metadata) if metadata.is_dir() => break parent,
                Ok(_) => return Err(Failure::Pending),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    destination = parent;
                }
                Err(error) => return Err(error.into()),
            }
        };
        let stage = Self::new(parent)?;
        let tail = path
            .strip_prefix(destination)
            .expect("ancestor of data root");
        let target = stage.path().join(tail);
        if !tail.as_os_str().is_empty() {
            private_dir(&target)?;
            for parent in target
                .ancestors()
                .skip(1)
                .take_while(|p| p.starts_with(stage.path()))
            {
                sync_directory(parent)?;
            }
        }
        Ok((stage, target, destination.to_owned()))
    }

    /// Own an already created private directory. Drop removes it.
    pub fn adopt(path: PathBuf) -> Result<Self> {
        Ok(Self(path))
    }

    pub fn path(&self) -> &Path {
        &self.0
    }

    #[cfg(not(windows))]
    pub fn install(self, destination: &Path) -> Result<()> {
        match fs::symlink_metadata(destination) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
            Ok(_) => return Err(Failure::Pending),
        }
        // Every competing bootstrap installs a nonempty directory. A rename
        // racing with an installer therefore fails without replacing its root.
        sync_directory(&self.0)?;
        fs::rename(&self.0, destination)?;
        sync_directory(
            destination
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new(".")),
        )
    }
}

impl Drop for TemporaryDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Clone, Copy)]
pub(in crate::node) struct CatalogMemory {
    pub base: u128,
    pub available: Option<u128>,
}

impl CatalogMemory {
    pub(in crate::node) fn fits(self, demand: CatalogDemand) -> bool {
        self.available
            .is_some_and(|available| available >= self.base + demand.memory())
    }

    pub fn check(self, demand: CatalogDemand) -> Result<()> {
        capacity::check_planning_memory(self.base + demand.memory(), self.available)
    }
}

struct ReadLimit<'a> {
    base: CatalogDemand,
    memory: CatalogMemory,
    rejected: Option<usize>,
    failure: &'a mut Option<Failure>,
}

impl CatalogReadBudget for ReadLimit<'_> {
    fn limit(&mut self, maximum: usize) -> nacre_exam::Result<usize> {
        // File-backed sources charge their actual length. A source returning
        // owned bytes uses this bound before allocating the returned buffer.
        let mut low = 0;
        let mut high = maximum;
        while low < high {
            let mid = low + (high - low).div_ceil(2);
            let mut demand = self.base;
            demand.visit(mid as u64, false);
            if self.memory.fits(demand) {
                low = mid;
            } else {
                high = mid - 1;
            }
        }
        self.rejected = (low < maximum).then(|| low + 1);
        Ok(low)
    }

    fn charge(&mut self, bytes: usize) -> nacre_exam::Result<()> {
        let mut demand = self.base;
        demand.visit(bytes as u64, false);
        self.memory.check(demand).map_err(|error| {
            *self.failure = Some(error);
            catalog_storage("genesis catalog memory")
        })
    }

    // The demand is recomputed from the base for each charge.
    fn settle(&mut self, _: usize, _: usize) {}

    fn exhausted(&mut self) -> nacre_exam::Error {
        if let Some(size) = self.rejected {
            let _ = self.charge(size);
        }
        catalog_storage("genesis catalog memory")
    }
}

/// The bootstrap memory limit and, when inspecting, the archive read meter
/// applied to the same transfer (12 §6: every inspection read is metered).
struct MeteredLimit<'a, 'b> {
    local: ReadLimit<'a>,
    archive: Option<&'a mut (dyn CatalogReadBudget + 'b)>,
    archive_limit: bool,
    refused: bool,
}

impl CatalogReadBudget for MeteredLimit<'_, '_> {
    fn limit(&mut self, maximum: usize) -> nacre_exam::Result<usize> {
        let limit = self.local.limit(maximum)?;
        let Some(archive) = self.archive.as_deref_mut() else {
            return Ok(limit);
        };
        let shared = archive.limit(limit).inspect_err(|_| self.refused = true)?;
        self.archive_limit = shared < limit;
        Ok(shared)
    }

    fn charge(&mut self, bytes: usize) -> nacre_exam::Result<()> {
        self.local.charge(bytes)?;
        if let Some(archive) = self.archive.as_deref_mut()
            && let Err(error) = archive.charge(bytes)
        {
            self.refused = true;
            self.local.settle(bytes, 0);
            return Err(error);
        }
        Ok(())
    }

    fn settle(&mut self, reserved: usize, consumed: usize) {
        self.local.settle(reserved, consumed);
        if let Some(archive) = self.archive.as_deref_mut() {
            archive.settle(reserved, consumed);
        }
    }

    fn exhausted(&mut self) -> nacre_exam::Error {
        match self.archive.as_deref_mut() {
            Some(archive) if self.archive_limit => {
                self.refused = true;
                archive.exhausted()
            }
            _ => self.local.exhausted(),
        }
    }
}

pub(in crate::node) struct GenesisCatalog<'a, S> {
    source: &'a mut CatalogArchive<S>,
    target: Option<&'a Path>,
    memory: CatalogMemory,
    reads: Option<&'a mut dyn CatalogReadBudget>,
    check_stage: &'a mut dyn FnMut(CatalogDemand) -> Result<()>,
    failure: Option<Failure>,
    demand: CatalogDemand,
    missing: bool,
    stage: GenesisStage,
    pub visits: Vec<StagedObject>,
}

#[cfg(not(windows))]
struct SpoolFile(PathBuf);

#[cfg(windows)]
struct SpoolFile {
    parent: windows::Directory,
    name: windows::Name,
    identity: windows::FileIdentity,
}

fn spool_name() -> String {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    format!(
        ".nacre-catalog-stage-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed),
    )
}

impl SpoolFile {
    #[cfg(not(windows))]
    fn create(dir: &Path) -> Result<(Self, SpoolDisk)> {
        loop {
            let path = dir.join(spool_name());
            match File::options()
                .create_new(true)
                .read(true)
                .write(true)
                .open(&path)
            {
                Ok(file) => {
                    let disk = SpoolDisk {
                        dir: dir.to_owned(),
                        file,
                        objects: BTreeMap::new(),
                        length: 0,
                        space: DiskReservation::default(),
                    };
                    return Ok((Self(path), disk));
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error.into()),
            }
        }
    }

    #[cfg(windows)]
    fn create(dir: &Path) -> Result<(Self, SpoolDisk)> {
        let parent = windows::Directory::open(&windows::absolute_path(dir)?)?;
        loop {
            let name = windows::Name::text(&spool_name())?;
            let directory = match windows::create_private_child(&parent, &name) {
                Err(error) if error.kind() == ErrorKind::AlreadyExists => continue,
                result => result?,
            };
            let guard = Self {
                parent,
                name,
                identity: directory.identity(),
            };
            let file = windows::scratch(&directory);
            drop(directory);
            return Ok((
                guard,
                SpoolDisk {
                    file: file?,
                    objects: BTreeMap::new(),
                    length: 0,
                },
            ));
        }
    }
}

impl Drop for SpoolFile {
    fn drop(&mut self) {
        #[cfg(not(windows))]
        let _ = fs::remove_file(&self.0);
        #[cfg(windows)]
        if let Ok(Some(stamp)) = self.parent.probe(&self.name)
            && stamp.identity == self.identity
        {
            let _ = self.parent.remove_matching_entry(&self.name, stamp);
        }
    }
}

/// Verified objects fetched during bootstrap, in a private temporary file.
/// They are read back only to install them into the archive's catalog.
pub(in crate::node) struct SpoolDisk {
    #[cfg(not(windows))]
    dir: PathBuf,
    file: ReadFile,
    objects: BTreeMap<ObjectKey, (u64, u64)>,
    length: u64,
    #[cfg(not(windows))]
    space: DiskReservation,
}

impl SpoolDisk {
    fn append(&mut self, key: ObjectKey, raw: &[u8]) -> Result<()> {
        let length = raw.len() as u64;
        let record = CATALOG_HEADER.checked_add(length).ok_or(Failure::Pending)?;
        let end = self.length.checked_add(record).ok_or(Failure::Pending)?;
        #[cfg(not(windows))]
        self.space.reserve(&self.dir, record)?;
        self.file.seek(SeekFrom::Start(self.length))?;
        let mut header = vec![key.kind as u8];
        key.id.encode(&mut header);
        length.encode(&mut header);
        self.file.write_all(&header)?;
        self.file.write_all(raw)?;
        self.objects
            .insert(key, (self.length + CATALOG_HEADER, length));
        self.length = end;
        Ok(())
    }

    fn read(&mut self, key: ObjectKey) -> Result<Option<Vec<u8>>> {
        let Some(&(offset, length)) = self.objects.get(&key) else {
            return Ok(None);
        };
        let mut raw = vec![0; usize::try_from(length).map_err(|_| Failure::Pending)?];
        self.file.seek(SeekFrom::Start(offset))?;
        self.file.read_exact(&mut raw)?;
        Ok(Some(raw))
    }
}

#[derive(Default)]
pub(in crate::node) struct GenesisStage {
    // Drop the open file before unlinking it.
    disk: Option<SpoolDisk>,
    _file: Option<SpoolFile>,
    publisher: BTreeSet<ObjectKey>,
}

impl<'a, S> GenesisCatalog<'a, S> {
    pub fn new(
        source: &'a mut CatalogArchive<S>,
        target: Option<&'a Path>,
        memory: CatalogMemory,
        reads: Option<&'a mut dyn CatalogReadBudget>,
        check_stage: &'a mut dyn FnMut(CatalogDemand) -> Result<()>,
    ) -> Self {
        Self {
            source,
            target,
            memory,
            reads,
            check_stage,
            failure: None,
            demand: CatalogDemand::default(),
            missing: false,
            stage: GenesisStage::default(),
            visits: Vec::new(),
        }
    }

    pub fn finish<T>(
        self,
        staged: nacre_exam::Result<T>,
    ) -> Result<(T, CatalogDemand, Vec<StagedObject>, GenesisStage)> {
        if let Some(error) = self.failure {
            return Err(error);
        }
        Ok((staged?, self.demand, self.visits, self.stage))
    }
}

impl<S: CatalogSource> CatalogSource for GenesisCatalog<'_, S> {
    fn fetch(&mut self, key: ObjectKey, max_bytes: usize) -> nacre_exam::Result<Option<Vec<u8>>> {
        let mut budget = MeteredLimit {
            local: ReadLimit {
                base: self.demand,
                memory: self.memory,
                rejected: None,
                failure: &mut self.failure,
            },
            archive: self.reads.as_deref_mut(),
            archive_limit: false,
            refused: false,
        };
        let missing = &mut self.missing;
        let source = &mut *self.source;
        let result = (|| {
            *missing = false;
            source.publisher_copy = None;
            if let Some(disk) = &source.disk
                && let Some(raw) =
                    disk.lock()
                        .expect("catalog archive lock")
                        .read(key, max_bytes, &mut budget)?
            {
                return Ok(Some(raw));
            }
            *missing = true;
            if let Some(raw) =
                upgrade::read_catalog_copy(&source.legacy_upgrades, key, max_bytes, &mut budget)
                    .map_err(CatalogDisk::catalog_failure)?
            {
                return Ok(Some(raw));
            }
            let Some(raw) = source.source.fetch_metered(key, max_bytes, &mut budget)? else {
                return Ok(None);
            };
            // The metered source charged the copy through `budget`.
            let raw = check_whole_copy(key, max_bytes, raw)?;
            source.publisher_copy = Some(key);
            Ok(Some(raw))
        })();
        let refused = budget.refused;
        if refused && result.is_err() && self.failure.is_none() {
            self.failure = Some(Failure::StagingCapacity(INSPECTION_READ_CAPACITY));
        }
        result
    }

    fn retain(&mut self, object: StagedObject, raw: &[u8]) -> nacre_exam::Result<()> {
        let result = (|| {
            let target = self.target.filter(|_| self.missing);
            self.demand.visit(object.bytes, target.is_some());
            if let Some(target) = target {
                (self.check_stage)(self.demand)?;
                if self.stage.disk.is_none() {
                    let exam = target.join("exam");
                    // Windows builds a fresh root in place (12 §2), so the
                    // root may not exist yet while it is admitted. The spool
                    // uses a private scratch directory on that ancestor's
                    // volume. Unix always has the (temporary) root here.
                    let root = std::path::absolute(target)?;
                    let parent = if exam.is_dir() {
                        exam.as_path()
                    } else {
                        root.ancestors()
                            .find(|ancestor| ancestor.is_dir())
                            .unwrap_or(target)
                    };
                    let (file, disk) = SpoolFile::create(parent)?;
                    self.stage.disk = Some(disk);
                    self.stage._file = Some(file);
                }
                self.stage
                    .disk
                    .as_mut()
                    .expect("bootstrap catalog")
                    .append(object.key, raw)?;
                if self.source.publisher_copy.take() == Some(object.key) {
                    self.stage.publisher.insert(object.key);
                }
            }
            self.visits.push(object);
            Ok(())
        })();
        result.map_err(|error| {
            self.failure = Some(error);
            catalog_storage("genesis catalog staging")
        })
    }
}

/// Sources hand over whole copies (`fetch_metered`). A launch inventory
/// refuses to stream its sources and checks each one before returning it;
/// the default `open_metered` is the same fetch in a cursor.
fn check_whole_copy(key: ObjectKey, max_bytes: usize, raw: Vec<u8>) -> nacre_exam::Result<Vec<u8>> {
    if raw.len() > max_bytes || ObjectKey::from_wire(key.kind, &raw) != key {
        return Err(nacre_exam::Error::WrongCopy(key));
    }
    Ok(raw)
}

impl GenesisStage {
    /// Append the verified spool to the archive catalog through its writer,
    /// then record the visits in their original order. The final sync
    /// rereads a published marker through `reads`, like a metered open after
    /// staging (cold genesis plans that read).
    pub fn install<S: CatalogSource>(
        mut self,
        catalog: CatalogArchive<S>,
        path: &Path,
        visits: &[StagedObject],
        established: bool,
        allowance: StorageAllowance,
        reads: &mut Option<&mut dyn CatalogReadBudget>,
    ) -> Result<CatalogArchive<S>> {
        let CatalogArchive { source, disk, .. } = catalog;
        drop(disk);
        let mut writer =
            CatalogArchive::new_with_reads(path, source, true, established, allowance, &mut None)?;
        if let Some(stage) = &mut self.disk {
            let disk = writer.disk.as_mut().expect("writable catalog archive");
            let disk = Arc::get_mut(disk)
                .expect("unshared bootstrap catalog")
                .get_mut()
                .expect("catalog archive lock");
            let mut keys = stage
                .objects
                .iter()
                .map(|(&key, &(offset, _))| (offset, key))
                .collect::<Vec<_>>();
            keys.sort_unstable();
            for (_, key) in keys {
                let raw = stage.read(key)?.ok_or(Failure::Pending)?;
                disk.append(key, &raw)?;
            }
        }
        for &object in visits {
            if self.publisher.contains(&object.key) {
                let raw = self
                    .disk
                    .as_mut()
                    .expect("verified catalog spool")
                    .read(object.key)?
                    .ok_or(Failure::Pending)?;
                writer.source.retain(object, &raw)?;
            } else {
                writer.source.admit(object)?;
            }
        }
        writer.sync_with_reads(reads)?;
        Ok(writer)
    }
}

/// Walk just the authenticated typed links needed at genesis. Policy and
/// tokenizer checks remain in the opening path. A missing verified wire leaves
/// the report incomplete because it may hide both a length and further links.
pub(in crate::node) fn measure_genesis_catalog(
    path: &Path,
    genesis: &nacre_rules::Genesis,
    established: bool,
    mut fallback: Option<&mut dyn CatalogSource>,
    memory: CatalogMemory,
) -> Result<(CatalogDemand, bool)> {
    use ObjectKind as Kind;
    use nacre_exam::{Body, Document, Pool, Problem, SafetyPool, Shard, Source, Suites};
    let mut disk = CatalogDisk::open_with_reads(
        path.join("exam"),
        false,
        established,
        StorageAllowance::UNLIMITED,
        &mut None,
    )?;
    let legacy = path.join("upgrades");
    let mut pending = BTreeSet::from([
        ObjectKey::new(Kind::Pool, genesis.pool),
        ObjectKey::new(Kind::Suites, genesis.guards),
    ]);
    let mut demand = CatalogDemand::default();
    while let Some(key) = pending.pop_last() {
        let mut failure = None;
        let mut budget = ReadLimit {
            base: demand,
            memory,
            rejected: None,
            failure: &mut failure,
        };
        let max = key.kind.max_bytes();
        let raw = (|| {
            if let Some(disk) = &mut disk
                && let Some(raw) = disk.read(key, max, &mut budget)?
            {
                return Ok((Some(raw), false));
            }
            if let Some(raw) = upgrade::read_catalog_copy(&legacy, key, max, &mut budget)
                .map_err(CatalogDisk::catalog_failure)?
            {
                return Ok((Some(raw), true));
            }
            let raw = if let Some(source) = fallback.as_deref_mut() {
                match source.fetch_metered(key, max, &mut budget)? {
                    // The metered source charged the copy through `budget`.
                    Some(raw) => Some(check_whole_copy(key, max, raw)?),
                    None => None,
                }
            } else {
                None
            };
            Ok::<_, nacre_exam::Error>((raw, true))
        })();
        if let Some(error) = failure {
            return Err(error);
        }
        let (raw, replace) = raw?;
        let Some(raw) = raw else {
            return Ok((demand, false));
        };
        demand.visit(raw.len() as u64, replace);
        let mut edges = |kind, ids: &[Hash]| {
            pending.extend(ids.iter().map(|&id| ObjectKey::new(kind, id)));
        };
        match key.kind {
            Kind::Pool => {
                // A founding genesis roots its catalog in Pool 4 (spec 16),
                // whose loss buckets keep their stored form. Either founding
                // policy reads here: the safety base (2) or the text base (3).
                let loss = if raw.starts_with(&4u16.to_le_bytes()) {
                    SafetyPool::decode_policy(&raw)?.1.loss
                } else {
                    Pool::decode_exact(&raw)?.loss
                };
                for bucket in loss.as_slice() {
                    edges(Kind::Shard, bucket.shards.as_slice());
                }
            }
            Kind::Suites => {
                for bucket in Suites::decode_exact(&raw)?.buckets.as_slice() {
                    edges(Kind::Shard, bucket.shards.as_slice());
                }
            }
            Kind::Shard => {
                for entry in Shard::decode_exact(&raw)?.entries.as_slice() {
                    edges(Kind::Problem, &[entry.problem]);
                }
            }
            Kind::Problem => {
                let problem = Problem::decode_exact(&raw)?;
                edges(Kind::Source, problem.sources.as_slice());
                if let Body::Loss(document) = problem.body {
                    edges(Kind::Document, &[document]);
                }
            }
            Kind::Document => {
                let doc = Document::decode_exact(&raw)?;
                edges(Kind::Source, doc.sources.as_slice());
                edges(Kind::Blob, &[doc.rendered]);
            }
            Kind::Source => {
                let source = Source::decode_exact(&raw)?;
                edges(
                    Kind::Blob,
                    &[source.notices, source.provenance, source.original],
                );
            }
            Kind::Blob => {}
        }
    }
    Ok((demand, true))
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use crate::node::archive::tests::Scratch;

    #[test]
    fn win_genesis_catalog_spool_is_private_and_deleted_on_close() {
        let parent = Scratch::new();
        let (guard, mut disk) = SpoolFile::create(&parent.0).unwrap();
        let path = fs::read_dir(&parent.0)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let directory = windows::Directory::open_private(&path).unwrap();
        let volume = windows::Directory::open(&parent.0)
            .unwrap()
            .identity()
            .volume_serial;
        assert_eq!(directory.identity().volume_serial, volume);
        let raw = b"staged catalog bytes";
        let key = ObjectKey::from_wire(ObjectKind::Blob, raw);
        disk.append(key, raw).unwrap();
        assert_eq!(disk.read(key).unwrap().as_deref(), Some(raw.as_slice()));

        // The file disappears when its handle closes, even if directory
        // cleanup never runs. Process exit also closes this handle.
        drop(disk);
        directory
            .entries(|entry| {
                assert!(matches!(entry.name.to_str(), Some("." | "..")));
                Ok(())
            })
            .unwrap();
        drop(directory);
        drop(guard);
        assert!(!path.exists());
    }
}
