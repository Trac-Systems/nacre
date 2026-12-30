//! Branch-local proposal admission, voting and activation inputs (10).
use super::*;
#[cfg(not(windows))]
use archive::DiskReservation;
use archive::InspectionReads;
use archive::catalog_io;
#[cfg(windows)]
use archive::{ReadFile, open_read, windows};
use nacre_codec::{Error, merkle_root_iter};
use nacre_exam::{
    Catalog, CatalogCopy, CatalogPins, CatalogReadBudget, ObjectKey, ObjectKind, Policy1,
    StagedObject,
};
use nacre_host::publish::StorageAllowance;
use nacre_ledger::ProposalClose;
use nacre_rules::{
    ARTIFACTS, FORMAT_VERSIONS, Formats, Migration, ParameterTable, Proposal, ProposalKind,
    ProposalState, ProposalStatus, RuleSet, ScorerBundle, TokenizerBundle, UPGRADE_WINDOW,
    UpgradeState, UpgradeTerms,
    outcome::{Plan, Registry, Schedule},
};
use nacre_store::{BudgetLimits, ChargePlan, Chunk};
use policy1::{bridge, close, migration, price, transition::MigrationPreflight};
use std::collections::HashMap;
#[cfg(not(windows))]
use std::fs::{File, Metadata};
use std::io::{self, BufRead, BufReader, BufWriter, Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

fn debit_inspection(reads: Option<&InspectionReads<'_>>, bytes: u64) -> Result<()> {
    reads.map_or(Ok(()), |reads| reads.debit(bytes))
}

type Key = (u8, Hash);
type Inventory = BTreeMap<Key, u64>;
type CatalogCacheKey = (Hash, Hash, Hash, Hash, Hash);
const PART: u64 = 1_048_576;
pub(super) const CONSENSUS_STAGE_BLOCK: &str = "block upgrade staging cap";
const CATALOG_TRANSCRIPT_HEADER: u64 = 2 + 5 * 32;

#[cfg(test)]
thread_local! {
    static STAGING_BYTES: std::cell::Cell<u64> = const { std::cell::Cell::new(u64::MAX) };
}

#[cfg(test)]
/// Apply a logical staging limit during a fixture's open and replay.
pub(super) fn with_staging_bytes<T>(bytes: u64, run: impl FnOnce() -> T) -> T {
    struct Reset(u64);
    impl Drop for Reset {
        fn drop(&mut self) {
            STAGING_BYTES.set(self.0);
        }
    }
    let _reset = Reset(STAGING_BYTES.replace(bytes));
    run()
}
#[cfg(windows)]
type Metadata = nacre_host::windows::files::Stamp;

#[cfg(not(windows))]
type ReadFile = File;

#[cfg(not(windows))]
fn open_read(path: &Path) -> io::Result<ReadFile> {
    let named = path.symlink_metadata()?;
    if !named.is_file() {
        return Err(reservation_io(Failure::Pending));
    }
    let file = File::open(path)?;
    if !same_file(&named, &file.metadata()?)? {
        return Err(reservation_io(Failure::Pending));
    }
    Ok(file)
}

fn file_length(meta: &Metadata) -> u64 {
    #[cfg(windows)]
    return meta.length;
    #[cfg(not(windows))]
    meta.len()
}

pub(super) fn catalog_kind(kind: u8) -> Option<nacre_exam::ObjectKind> {
    use nacre_exam::ObjectKind::*;
    [Blob, Source, Document, Problem, Shard, Suites, Pool]
        .get(usize::from(kind.checked_sub(24)?))
        .copied()
}

fn check_catalog_object(
    source: &mut (impl CatalogSource + ?Sized),
    key: ObjectKey,
    length: u64,
    reads: &mut StagingReads,
) -> nacre_exam::Result<()> {
    let max = usize::try_from(length).map_err(|_| reads.exhausted())?;
    let copy = source
        .stage_copy_metered(key, max, reads)?
        .ok_or(nacre_exam::Error::Missing(key))?;
    if copy.length(key)? != length {
        return Err(nacre_exam::Error::WrongCopy(key));
    }
    Ok(())
}

/// Locally staged content is addressed by the exact typed digest and can
/// survive retries and replay of the block archive.
pub(super) struct Objects {
    dir: PathBuf,
    usage: Option<Mutex<LocalStaging>>,
    measurement: Option<Mutex<TranscriptDemand>>,
}

#[derive(Default)]
struct TranscriptDemand {
    retained: BTreeMap<PathBuf, u64>,
    temporary: u64,
    visit_memory: u128,
    catalog_memory: u128,
}

#[derive(Default)]
struct TranscriptLength(u64);

impl Write for TranscriptLength {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0 = self
            .0
            .checked_add(bytes.len() as u64)
            .ok_or_else(|| std::io::Error::other("catalog transcript length"))?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Authenticated disk inputs read by journaled blocks, including attempts
/// whose action or transaction reverted.
#[derive(Clone, Default)]
pub(super) struct DetachedInputs(BTreeMap<Key, Metadata>);

impl DetachedInputs {
    #[cfg(test)]
    pub fn contains(&self, key: Key) -> bool {
        self.0.contains_key(&key)
    }

    #[cfg(any(not(windows), test))]
    pub fn extend(&mut self, checked: Self) {
        self.0.extend(checked.0);
    }

    #[cfg(windows)]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    #[cfg(windows)]
    pub fn refresh_with_reads(
        &self,
        objects: &Objects,
        reads: Option<&InspectionReads<'_>>,
    ) -> Result<()> {
        for (&key, checked) in &self.0 {
            if key.0 == 35 {
                objects.verify_tokenizer_file(key.1, |length| debit_inspection(reads, length))?;
                continue;
            }
            let (_, limit) = context(key.0).ok_or(Failure::Invalid("staging kind"))?;
            let mut file = open_read(&objects.custody_path(key)?)?;
            let current = staged_file_metadata(&file, transport_limit(key.0, limit))?;
            if current.length != checked.length {
                return Err(Failure::Pending);
            }
            debit_inspection(reads, current.length)?;
            Objects::authenticate(&mut file, key, &current)?;
            verify_read_pin(&file, &current)?;
        }
        Ok(())
    }

    /// Memory to recheck changed custody files before a refresh.
    #[cfg(not(windows))]
    pub fn refresh_memory(&self, objects: &Objects) -> Result<u128> {
        let mut changed = 0;
        let mut largest = 0;
        for (&key, checked) in &self.0 {
            let path = objects.custody_path(key)?;
            let current = path.metadata().map_err(|_| Failure::Pending)?;
            if !same_file(checked, &current)? {
                changed += 1;
                largest = largest.max(u128::from(current.len()));
            }
        }
        Ok(changed * (2 * size_of::<(Key, Metadata)>()) as u128 + largest)
    }

    /// Windows rechecks every staged file through its pinned handle.
    #[cfg(all(windows, test))]
    pub fn refresh_memory(&self, _: &Objects) -> Result<u128> {
        let largest = self.0.values().map(|checked| checked.length).max();
        Ok(u128::from(largest.unwrap_or(0)) + self.0.len() as u128 * 2 * size_of::<Key>() as u128)
    }

    #[cfg(not(windows))]
    pub fn refresh_with_reads(
        &mut self,
        objects: &Objects,
        reads: Option<&InspectionReads<'_>>,
    ) -> Result<()> {
        let mut changed = Vec::new();
        for (&key, checked) in &mut self.0 {
            let path = objects.custody_path(key)?;
            #[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
            if key.0 == 41 {
                super::descriptor_tests::replace_retained_rule(&path)?;
            }
            let current = path.symlink_metadata()?;
            if same_file(checked, &current)? {
                continue;
            }

            let file = replay_descriptors!("refresh open", open_read(&path))?;
            let current = file.metadata()?;
            if !current.is_file() || current.len() != checked.len() {
                return Err(Failure::Pending);
            }
            if key.0 == 35 {
                objects.verify_tokenizer_file(key.1, |length| debit_inspection(reads, length))?;
            } else {
                let handle = replay_descriptors!("refresh clone", file.try_clone())?;
                debit_inspection(reads, current.len())?;
                Objects::authenticate(handle, key, &current)?;
            }
            if objects.usage.is_some() {
                file.sync_all()?;
            }
            let now = path.symlink_metadata()?;
            if !same_file(&current, &now)? {
                return Err(Failure::Pending);
            }
            changed.push((key, current));
        }
        if !changed.is_empty() && objects.usage.is_some() {
            replay_descriptors!("refresh sync", File::open(&objects.dir))
                .and_then(|dir| dir.sync_all())?;
        }
        self.0.extend(changed);
        Ok(())
    }
}

#[cfg(not(windows))]
fn same_file(a: &Metadata, b: &Metadata) -> std::io::Result<bool> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Ok(a.is_file()
            && b.is_file()
            && a.dev() == b.dev()
            && a.ino() == b.ino()
            && a.len() == b.len()
            && (a.mtime(), a.mtime_nsec()) == (b.mtime(), b.mtime_nsec())
            && (a.ctime(), a.ctime_nsec()) == (b.ctime(), b.ctime_nsec()))
    }
    #[cfg(not(unix))]
    {
        Ok(a.is_file() && a.len() == b.len() && a.modified()? == b.modified()?)
    }
}

type StagedFiles = HashMap<std::ffi::OsString, u64>;

struct LocalStaging {
    bytes: u64,
    files: StagedFiles,
    allowance: StorageAllowance,
    #[cfg(windows)]
    needs_recovery: bool,
    #[cfg(not(windows))]
    space: DiskReservation,
}

impl LocalStaging {
    #[cfg(not(windows))]
    fn scan(dir: &Path) -> Result<(u64, StagedFiles)> {
        let mut bytes = 0u64;
        let mut files = StagedFiles::new();
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let size = entry.metadata()?.len();
            bytes = bytes
                .checked_add(size)
                .ok_or(Failure::StagingCapacity("upgrade bytes"))?;
            files
                .try_reserve(1)
                .map_err(|_| Failure::StagingCapacity("upgrade file index"))?;
            files.insert(entry.file_name(), size);
        }
        Ok((bytes, files))
    }

    #[cfg(windows)]
    fn scan(dir: &Path) -> Result<(u64, StagedFiles)> {
        let directory = windows::Directory::open_private(&windows::absolute_path(dir)?)?;
        let mut bytes = 0u64;
        let mut files = StagedFiles::new();
        directory
            .entries(|entry| {
                let name = windows::Name::native(&entry.name)?;
                if entry.reparse {
                    return Err(std::io::ErrorKind::InvalidData.into());
                }
                if entry.name == ".publish-lease" {
                    return Ok(());
                }
                if entry.name.to_str().and_then(redo_target).is_some() {
                    let workspace = directory.open_private_child(&name)?;
                    if workspace.identity() != entry.identity {
                        return Err(std::io::ErrorKind::InvalidData.into());
                    }
                    return Ok(());
                }
                let stamp = directory.verify_name(&name, entry.identity)?;
                if stamp.directory || stamp.delete_pending {
                    return Err(std::io::ErrorKind::InvalidData.into());
                }
                bytes = bytes
                    .checked_add(stamp.length)
                    .ok_or(std::io::ErrorKind::FileTooLarge)?;
                files
                    .try_reserve(1)
                    .map_err(|_| std::io::ErrorKind::OutOfMemory)?;
                files.insert(entry.name, stamp.length);
                Ok(())
            })
            .map_err(|error| match error.kind() {
                std::io::ErrorKind::OutOfMemory => Failure::StagingCapacity("upgrade file index"),
                std::io::ErrorKind::FileTooLarge => Failure::StagingCapacity("upgrade bytes"),
                _ => Failure::Io(error),
            })?;
        Ok((bytes, files))
    }

    fn replacement_fits(&self, accounted: Option<u64>, size: u64) -> bool {
        replacement_within_allowance(
            self.allowance,
            self.bytes,
            self.files.len() as u64,
            accounted,
            size,
        )
    }

    fn reserve_write(
        &mut self,
        dir: &Path,
        dest: &std::ffi::OsStr,
        length: u64,
        physical: u64,
    ) -> Result<()> {
        let reserve = |usage: &mut Self| {
            if !usage.replacement_fits(usage.files.get(dest).copied(), length) {
                return Err(Failure::StagingCapacity("upgrade staging allowance"));
            }
            if !usage.files.contains_key(dest) {
                usage
                    .files
                    .try_reserve(1)
                    .map_err(|_| Failure::StagingCapacity("upgrade file index"))?;
            }
            #[cfg(not(windows))]
            return usage.space.reserve(dir, physical);
            #[cfg(windows)]
            {
                let _ = physical;
                Ok(())
            }
        };
        let mut refusal = match reserve(self) {
            Ok(()) => return Ok(()),
            Err(error @ (Failure::StagingCapacity(_) | Failure::DiskShortage { .. })) => error,
            Err(error) => return Err(error),
        };
        // Older nodes may have persisted failed traversals. Both forms of
        // transcript can be regenerated from the separate originals store.
        let disposable = self.files.keys().filter(|name| {
            name.as_os_str() != dest
                && name
                    .to_str()
                    .and_then(|name| name.strip_prefix("catalog-"))
                    .is_some_and(|id| {
                        id.len() == 3 * 64 && id.bytes().all(|b| b.is_ascii_hexdigit())
                    })
        });
        let mut names = Vec::new();
        for name in disposable {
            names
                .try_reserve(1)
                .map_err(|_| Failure::StagingCapacity("upgrade file index"))?;
            names.push(name.clone());
        }
        names.sort_unstable();
        for name in names {
            #[cfg(windows)]
            let removed = remove_private_file(dir, &name);
            #[cfg(not(windows))]
            let removed = std::fs::remove_file(dir.join(&name));
            match removed {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
            self.bytes -= self.files.remove(&name).expect("accounted transcript");
            refusal = match reserve(self) {
                Ok(()) => return Ok(()),
                Err(error @ (Failure::StagingCapacity(_) | Failure::DiskShortage { .. })) => error,
                Err(error) => return Err(error),
            };
        }
        Err(refusal)
    }
    fn record(&mut self, name: &std::ffi::OsStr, length: u64) {
        let previous = self.files.insert(name.to_owned(), length).unwrap_or(0);
        self.bytes = self.bytes - previous + length;
    }
}

fn replacement_within_allowance(
    allowance: StorageAllowance,
    retained_bytes: u64,
    retained_entries: u64,
    previous: Option<u64>,
    size: u64,
) -> bool {
    retained_entries
        .checked_add(u64::from(previous.is_none()))
        .is_some_and(|entries| entries <= allowance.entries)
        && retained_bytes
            .checked_sub(previous.unwrap_or(0))
            .and_then(|base| base.checked_add(size))
            .is_some_and(|bytes| bytes <= allowance.bytes)
}

pub(super) struct StagingReads<'a> {
    bytes: u64,
    objects: u64,
    exhausted: bool,
    inspection: Option<InspectionReads<'a>>,
    memory: Option<capacity::MemoryAllowance>,
}

impl Default for StagingReads<'_> {
    fn default() -> Self {
        Self {
            bytes: u64::MAX,
            objects: u64::MAX,
            exhausted: false,
            inspection: None,
            memory: None,
        }
    }
}

impl StagingReads<'_> {
    fn charge_physical_read(&mut self, length: u64) -> Result<()> {
        self.charge_bytes(length)?;
        debit_inspection(self.inspection.as_ref(), length)
    }

    fn charge_bytes(&mut self, length: u64) -> Result<()> {
        if self.objects == 0 || length > self.bytes {
            self.exhausted = true;
            return Err(Failure::StagingCapacity("upgrade read allowance"));
        }
        self.bytes -= length;
        self.objects -= 1;
        Ok(())
    }
}

impl CatalogReadBudget for StagingReads<'_> {
    fn limit(&mut self, max_bytes: usize) -> nacre_exam::Result<usize> {
        if self.objects == 0 {
            return Err(self.exhausted());
        }
        Ok((max_bytes as u64).min(self.bytes) as usize)
    }

    fn charge(&mut self, length: usize) -> nacre_exam::Result<()> {
        self.charge_bytes(length as u64)
            .map_err(|_| self.exhausted())
    }

    fn settle(&mut self, reserved: usize, consumed: usize) {
        self.bytes += (reserved - consumed) as u64;
        if consumed == 0 {
            self.objects += 1;
        }
    }

    fn exhausted(&mut self) -> nacre_exam::Error {
        self.exhausted = true;
        catalog_io(reservation_io(Failure::StagingCapacity(
            "upgrade read allowance",
        )))
    }
}

enum AuthenticatedObject {
    Bytes(Vec<u8>),
    Overlength(u64),
}

impl AuthenticatedObject {
    fn admit(self, visit: impl FnOnce(u64) -> Result<()>) -> Result<Vec<u8>> {
        match self {
            Self::Bytes(raw) => {
                visit(raw.len() as u64)?;
                Ok(raw)
            }
            Self::Overlength(size) => {
                visit(size)?;
                Err(Failure::Invalid("staged object length"))
            }
        }
    }
}

fn context(kind: u8) -> Option<(HashContext, u64)> {
    use HashContext::*;
    Some(match kind {
        16 => (Chunk, 262_149),
        17 => (Manifest, MANIFEST_OWNER_LIMIT),
        32 => (Parameters, nacre_rules::MAX_TABLE_BYTES as u64),
        33 => (RewardTable, 65_536),
        34 => (Tokenizer, 123),
        36 => (Scorer, 70),
        37 => (Coefficients, PART),
        38 => (InverseRoot, PART),
        41 => (Rules, 323),
        42 => (Formats, 1024),
        43 => (UpgradeSpec, PART),
        44 => (FormatDefinition, PART),
        45 => (Migration, 179),
        46 => (MigrationTransform, PART),
        73 => (ExamBridge, 100),
        _ => return None,
    })
}

// 02 allows manifests up to 2^64-1 bytes.
const MANIFEST_OWNER_LIMIT: u64 = nacre_model::MAX_MANIFEST_BYTES as u64;

// A Chunk and a Manifest are bounded by their owners. Proposal visits still
// charge the per-height staging caps, and whole reads admit measured memory,
// so no local transport ceiling applies.
fn transport_limit(kind: u8, owner_limit: u64) -> u64 {
    match kind {
        16 | 17 => owner_limit,
        _ => owner_limit.max(2 * PART),
    }
}

fn digest(kind: u8, raw: &[u8], tag: HashContext) -> Result<Hash> {
    if kind == 16 {
        let mut r = Reader::new(raw);
        crate::require_version(&mut r, 1)?;
        let size = nacre_codec::VarU64::decode(&mut r)?.0;
        require(size <= 262_144, "staged chunk length")?;
        let data = r.take(size as usize)?;
        require(r.remaining() == 0, "staged chunk wrapper")?;
        Ok(h(tag, data))
    } else {
        Ok(h(tag, raw))
    }
}

/// Check the exact typed public definition before reusing its staged copy.
pub(super) fn genesis_rules_present(path: &Path, id: Hash) -> bool {
    let path = object_path(&path.join("upgrades"), (41, id));
    let Ok(meta) = path.symlink_metadata() else {
        return false;
    };
    if !meta.is_file() || meta.len() != GENESIS_RULES_BYTES as u64 {
        return false;
    }
    let Ok(file) = std::fs::File::open(path) else {
        return false;
    };
    let mut raw = Vec::new();
    file.take(GENESIS_RULES_BYTES as u64 + 1)
        .read_to_end(&mut raw)
        .is_ok()
        && RuleSet::decode_exact(&raw)
            .is_ok_and(|rules| rules.bridge.is_none() && rules.hash() == id)
}

// Version, nine hashes and the absent bridge of a genesis RuleSet.
pub(super) const GENESIS_RULES_BYTES: usize = 2 + 9 * 32 + 1;

pub(super) fn opening_memory(path: &Path) -> Result<u128> {
    let entries = match std::fs::read_dir(path.join("upgrades")) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(error) => return Err(error.into()),
    };
    let mut memory = 0;
    for entry in entries {
        let name = entry?.file_name();
        if name != "pending" {
            memory += 2 * name.len() as u128 + 128;
        }
    }
    Ok(memory)
}

impl Objects {
    pub fn open(path: &Path) -> Result<Self> {
        Self::open_with_allowance(path, StorageAllowance::UNLIMITED)
    }

    pub fn open_with_allowance(path: &Path, allowance: StorageAllowance) -> Result<Self> {
        let dir = path.join("upgrades");
        super::archive::private_dir(&dir)?;
        #[cfg(not(windows))]
        {
            File::open(path)?.sync_all()?;
            let pending = dir.join("pending");
            match pending.symlink_metadata() {
                Ok(meta) if !meta.is_dir() => std::fs::remove_file(pending)?,
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
        #[cfg(windows)]
        {
            match remove_private_file(&dir, std::ffi::OsStr::new("pending")) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
        #[cfg(test)]
        let allowance = StorageAllowance {
            bytes: allowance.bytes.min(STAGING_BYTES.get()),
            ..allowance
        };
        #[cfg(windows)]
        {
            let directory = windows::Directory::open_private(&windows::absolute_path(&dir)?)?;
            recover_upgrades(&directory)?;
        }
        let (bytes, files) = LocalStaging::scan(&dir)?;
        let usage = LocalStaging {
            bytes,
            files,
            allowance,
            #[cfg(windows)]
            needs_recovery: false,
            #[cfg(not(windows))]
            space: DiskReservation::default(),
        };
        Ok(Self {
            dir,
            usage: Some(Mutex::new(usage)),
            measurement: None,
        })
    }

    pub fn inspect(path: &Path) -> Self {
        Self {
            dir: path.join("upgrades"),
            usage: None,
            measurement: None,
        }
    }

    pub fn finish_recovery(&mut self) {
        // Live staging uses the same typed capacity result as recovery.
        #[cfg(not(windows))]
        if let Some(usage) = &mut self.usage {
            usage
                .get_mut()
                .expect("upgrade staging lock")
                .space
                .invalidate();
        }
    }

    pub fn measure(&self) -> Self {
        Self {
            dir: self.dir.clone(),
            usage: None,
            measurement: Some(Mutex::default()),
        }
    }

    pub fn plan_transcripts(&self, plan: &mut capacity::Plan) -> Result<()> {
        let demand = self
            .measurement
            .as_ref()
            .expect("catalog transcript measurement")
            .lock()
            .expect("catalog transcript measurement lock");
        let category = capacity::Category::StagedPools;
        plan.category(category).additional_memory += demand.visit_memory + demand.catalog_memory;
        for &length in demand.retained.values() {
            plan.writes(&self.dir, category, u128::from(length))?;
        }
        plan.writes(&self.dir, category, u128::from(demand.temporary))
    }

    pub fn measure_attempts(&self, attempted: &Attempted) {
        if let Some(measurement) = &self.measurement {
            let mut demand = measurement
                .lock()
                .expect("catalog transcript measurement lock");
            demand.visit_memory += attempted.lengths.len() as u128 * 384;
        }
    }

    pub fn capacity_rules(&self, id: Hash, allowance: capacity::MemoryAllowance) -> Result<Rules> {
        let length = self
            .path((32, id))
            .metadata()
            .map_err(|_| Failure::Pending)?
            .len();
        allowance.check(u128::from(length) * 8)?;
        let raw = self
            .read_authenticated((32, id), &mut StagingReads::default())?
            .0
            .admit(|_| Ok(()))?;
        // The staged table is bound to its ID; a founding network stages
        // only founding tables.
        let table = ParameterTable::decode_exact(&raw)
            .or_else(|_| ParameterTable::decode_founding(&raw))?;
        Rules::new(&table)
    }

    pub fn recover_comparison_geometry(
        &self,
        store: &Store,
        predecessor: &Manifest,
        id: Hash,
        memory: Option<u128>,
    ) -> Result<Manifest> {
        let mut file = open_read(&self.path((17, id))).map_err(|_| Failure::Pending)?;
        let size = file_length(&staged_file_metadata(
            &file,
            transport_limit(17, MANIFEST_OWNER_LIMIT),
        )?);
        capacity::check_planning_memory(u128::from(size) * 8, memory)?;
        let manifest = comparison_manifest(&mut file, size, predecessor)?;
        if manifest.model_hash() != id {
            return Err(Failure::Pending);
        }
        for (&digest, &elements) in manifest.fields() {
            if digest == nacre_store::zero_hash(elements)? {
                continue;
            }
            if !store.loose_field_present(digest, elements)? {
                let raw = self
                    .read_authenticated((16, digest), &mut StagingReads::default())?
                    .0
                    .admit(|_| Ok(()))?;
                let field = Chunk::decode(&raw)?;
                store.put_chunk(digest, elements, &field)?;
            }
        }
        store.put_manifest(&manifest)?;
        Ok(manifest)
    }

    fn path(&self, key: Key) -> PathBuf {
        object_path(&self.dir, key)
    }

    /// Check a retained genesis RuleSet with a metered read and write it only
    /// when it is missing or differs. Cold genesis plans that read.
    pub fn ensure_genesis_rules(
        &self,
        id: Hash,
        raw: &[u8],
        reads: &mut dyn CatalogReadBudget,
    ) -> Result<()> {
        match self.check_available_with((41, id), raw.len() as u64, |length| {
            reads
                .charge(length as usize)
                .map_err(|_| Failure::StagingCapacity("genesis RuleSet read"))
        }) {
            Ok(()) => return Ok(()),
            Err(error @ Failure::StagingCapacity(_)) => return Err(error),
            Err(Failure::Pending) => {}
            Err(Failure::Io(error)) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        match self.put(41, id, raw) {
            // The caller already authenticated this definition from the
            // genesis bundle. Retain the occupied file for its owner.
            #[cfg(windows)]
            Err(Failure::Io(error)) if clean_upgrade_conflict(&error) => Ok(()),
            result => result,
        }
    }

    pub fn put(&self, kind: u8, id: Hash, raw: &[u8]) -> Result<()> {
        let (tag, owner_limit) = context(kind).ok_or(Failure::Invalid("staging kind"))?;
        let size = raw.len() as u64;
        if size > transport_limit(kind, owner_limit) {
            return Err(Failure::Pending);
        }
        // Authenticated overlength copies can prove an invalid action.
        if !matches!(digest(kind, raw, tag), Ok(actual) if actual == id) {
            return Err(Failure::Pending);
        }
        self.write(
            &self.path((kind, id)),
            size,
            |file| Ok(file.write_all(raw)?),
        )
    }

    #[cfg(not(windows))]
    fn write(
        &self,
        dest: &Path,
        size: u64,
        write: impl FnOnce(&mut dyn Write) -> Result<()>,
    ) -> Result<()> {
        let mut usage = self
            .usage
            .as_ref()
            .ok_or(Failure::Pending)?
            .lock()
            .expect("upgrade staging lock");
        let tmp = self.dir.join("pending");
        match tmp.symlink_metadata() {
            Ok(meta) if !meta.is_dir() => match std::fs::remove_file(&tmp) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            },
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        let name = dest.file_name().expect("staged file name");
        let result: Result<()> = (|| {
            #[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
            let _pressure = super::descriptor_tests::hold_for("upgrade publication");
            let directory = File::open(&self.dir)?;
            let metadata = match dest.symlink_metadata() {
                Ok(metadata) => Some(metadata),
                Err(error) if error.kind() == io::ErrorKind::NotFound => None,
                Err(error) => return Err(error.into()),
            };
            let existing = match &metadata {
                Some(metadata) if metadata.is_file() => {
                    let file = File::open(dest)?;
                    if !same_file(metadata, &file.metadata()?)? {
                        return Err(Failure::Pending);
                    }
                    Some(BufReader::new(file))
                }
                Some(metadata) if !metadata.file_type().is_symlink() => {
                    return Err(Failure::Pending);
                }
                // A symlink can be replaced by a staged file. Its contents
                // do not establish custody of an object in this directory.
                _ => None,
            };
            let accounted = usage.files.get(name).copied();
            let previous = metadata.as_ref().map(Metadata::len);
            if accounted != previous || !usage.replacement_fits(accounted, size) {
                (usage.bytes, usage.files) = LocalStaging::scan(&self.dir)?;
            }

            let mut output = ReservedWrite {
                existing,
                existing_stamp: metadata.filter(|meta| meta.is_file()),
                file: None,
                pending: &tmp,
                dir: &self.dir,
                dest: name,
                usage: &mut usage,
                initial: size,
                reserved: 0,
                length: 0,
            };
            output.finish(write)?;
            let length = output.length;
            if let Some(file) = output.file {
                sync_staging(&file, "staged file")?;
                drop(file);
                std::fs::rename(&tmp, dest)?;
                usage.record(name, length);
            } else if let Some(existing) = output.existing {
                let file = existing.get_ref();
                let stamp = output
                    .existing_stamp
                    .as_ref()
                    .expect("existing staging file");
                verify_read_pin(file, stamp)?;
                if !same_file(stamp, &dest.symlink_metadata()?)? {
                    return Err(Failure::Pending);
                }
                sync_staging(file, "staged file")?;
            }
            sync_staging(&directory, "staged directory")?;
            Ok(())
        })();
        if result.is_err() {
            usage.space.invalidate();
            let _ = std::fs::remove_file(tmp);
        }
        result.map_err(|error| match error {
            Failure::Io(error) => unwrap_staging_io(error),
            other => other,
        })
    }

    #[cfg(windows)]
    fn write(
        &self,
        dest: &Path,
        size: u64,
        write: impl FnOnce(&mut dyn Write) -> Result<()>,
    ) -> Result<()> {
        let mut usage = self
            .usage
            .as_ref()
            .ok_or(Failure::Pending)?
            .lock()
            .expect("upgrade staging lock");
        let directory = windows::Directory::open_private(&windows::absolute_path(&self.dir)?)?;
        if usage.needs_recovery {
            recover_upgrades(&directory)?;
            (usage.bytes, usage.files) = LocalStaging::scan(&self.dir)?;
            usage.needs_recovery = false;
        }
        let name = dest.file_name().expect("staged file name");
        let target = windows::Name::native(name)?;
        let existing = match windows::PinnedStream::open_read(&directory, &target) {
            Ok(file) => Some(BufReader::new(file)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error.into()),
        };
        let previous = existing
            .as_ref()
            .map(|file| file.get_ref().stamp())
            .transpose()?;
        let accounted = usage.files.get(name).copied();
        if accounted != previous.map(|stamp| stamp.length)
            || !usage.replacement_fits(accounted, size)
        {
            (usage.bytes, usage.files) = LocalStaging::scan(&self.dir)?;
        }
        let mut output = ReservedWrite {
            existing,
            existing_stamp: previous,
            file: None,
            directory: &directory,
            dir: &self.dir,
            dest: name,
            usage: &mut usage,
            initial: size,
            reserved: 0,
            length: 0,
        };
        output.finish(write).map_err(|error| match error {
            Failure::Io(error) => upgrade_publish_failure(error),
            other => other,
        })?;
        let length = output.length;
        let scratch = output.file;
        if let Some(existing) = output.existing {
            let stamp = existing.get_ref().stamp()?;
            if previous != Some(stamp) {
                return Err(Failure::Pending);
            }
            drop(existing);
            sync_upgrade_current(&directory, &target, stamp, upgrade_file_bound(name))?;
            return Ok(());
        }
        let mut scratch = scratch.expect("staging temporary file");
        scratch.rewind()?;
        usage.needs_recovery = true;
        if let Some(maximum) = upgrade_file_bound(name) {
            let mut journal = open_upgrade_journal(&directory, &target, maximum)?;
            commit_upgrade_replacement(&mut journal, scratch, length, previous)?;
        } else {
            publish_cache(&directory, &target, scratch, length, previous).map_err(|error| {
                match error {
                    Failure::Io(error) => upgrade_publish_failure(error),
                    other => other,
                }
            })?;
        }
        usage.record(name, length);
        usage.needs_recovery = false;
        Ok(())
    }

    #[cfg(test)]
    pub fn set_limits(&self, bytes: u64, objects: u64) {
        let mut usage = self.usage.as_ref().unwrap().lock().unwrap();
        (usage.bytes, usage.files) = LocalStaging::scan(&self.dir).unwrap();
        usage.allowance = StorageAllowance {
            bytes,
            entries: objects,
        };
    }

    #[cfg(test)]
    pub fn usage(&self) -> (u64, u64) {
        let usage = self.usage.as_ref().unwrap().lock().unwrap();
        (usage.bytes, usage.files.len() as u64)
    }

    fn catalog_path(&self, (rules, _, pool, suites, _): CatalogCacheKey) -> PathBuf {
        // For a checked predecessor and fixed tokenizer these IDs identify
        // the complete catalog cache key, which is also stored in the header.
        let name: String = [rules, pool, suites]
            .into_iter()
            .flatten()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        self.dir.join(format!("catalog-{name}"))
    }

    fn manifest(
        &self,
        id: Hash,
        predecessor: &Manifest,
        visits: &mut MeteredSource<'_, '_>,
    ) -> Result<(Manifest, u64)> {
        let mut file = open_read(&self.path((17, id)))?;
        let meta = staged_file_metadata(&file, transport_limit(17, MANIFEST_OWNER_LIMIT))?;
        let size = file_length(&meta);
        visits.attempted.reads.charge_bytes(2 * size)?;
        let inspection = visits.attempted.reads.inspection.clone();
        debit_inspection(inspection.as_ref(), size)?;
        let (actual, hashed) =
            nacre_codec::h_reader(HashContext::Manifest, (&mut file).take(size + 1))?;
        if actual != id || hashed != size {
            return Err(Failure::Pending);
        }
        let manifest = visits.visit((17, id), size).and_then(|()| {
            file.rewind()?;
            debit_inspection(inspection.as_ref(), size)?;
            comparison_manifest((&mut file).take(size), size, predecessor)
        });
        verify_read_pin(&file, &meta)?;
        visits.attempted.detached.0.insert((17, id), meta);
        Ok((manifest?, size))
    }

    #[cfg(test)]
    pub(super) fn read(&self, key: Key, visit: impl FnOnce(u64) -> Result<()>) -> Result<Vec<u8>> {
        self.read_authenticated(key, &mut StagingReads::default())?
            .0
            .admit(visit)
    }

    fn read_authenticated(
        &self,
        key: Key,
        reads: &mut StagingReads,
    ) -> Result<(AuthenticatedObject, Metadata)> {
        let (_, limit) = context(key.0).ok_or(Failure::Invalid("staging kind"))?;
        let mut file = replay_descriptors!("detached open", open_read(&self.path(key)))?;
        let meta = staged_file_metadata(&file, transport_limit(key.0, limit))?;
        let size = file_length(&meta);
        if let Some(memory) = reads.memory
            && size <= limit
        {
            memory.check(u128::from(size) + 1)?;
        }
        reads.charge_physical_read(size)?;
        let object = Self::authenticate(&mut file, key, &meta)?;
        verify_read_pin(&file, &meta)?;
        Ok((object, meta))
    }

    fn authenticate(file: impl Read, key: Key, meta: &Metadata) -> Result<AuthenticatedObject> {
        let (tag, limit) = context(key.0).ok_or(Failure::Invalid("staging kind"))?;
        let size = file_length(meta);
        if size > limit {
            // A Chunk ID authenticates the field, not its transport length.
            if key.0 == 16 {
                return Err(Failure::Pending);
            }
            let checked = nacre_codec::h_reader(tag, file.take(size.saturating_add(1)))?;
            if checked != (key.1, size) {
                return Err(Failure::Pending);
            }
            return Ok(AuthenticatedObject::Overlength(size));
        }
        let mut raw = Vec::new();
        let capacity = usize::try_from(size + 1)
            .map_err(|_| Failure::StagingCapacity("upgrade object buffer"))?;
        raw.try_reserve_exact(capacity)
            .map_err(|_| Failure::StagingCapacity("upgrade object buffer"))?;
        file.take(size + 1).read_to_end(&mut raw)?;
        if raw.len() as u64 != size || digest(key.0, &raw, tag).ok() != Some(key.1) {
            return Err(Failure::Pending);
        }
        Ok(AuthenticatedObject::Bytes(raw))
    }

    fn custody_path(&self, key: Key) -> Result<PathBuf> {
        if key.0 == 35 {
            let pin = ARTIFACTS
                .iter()
                .find(|pin| pin.sha256 == key.1)
                .ok_or(Failure::Pending)?;
            Ok(self.dir.join(pin.name))
        } else {
            Ok(self.path(key))
        }
    }

    fn verify_tokenizer_file(
        &self,
        id: Hash,
        charge: impl FnOnce(u64) -> Result<()>,
    ) -> Result<Metadata> {
        let path = self.custody_path((35, id))?;
        let mut file = open_read(&path)?;
        let meta = staged_file_metadata(&file, u64::MAX)?;
        charge(file_length(&meta))?;
        TokenizerBundle::pinned()?
            .verify_artifact(id, &mut file, file_length(&meta))
            .map_err(|error| match error {
                nacre_text::Error::Io(error) => Failure::Io(error),
                _ => Failure::Pending,
            })?;
        #[cfg(not(windows))]
        if !same_file(&meta, &path.symlink_metadata()?)? {
            return Err(Failure::Pending);
        }
        verify_read_pin(&file, &meta)?;
        Ok(meta)
    }

    fn check_notation_copy(
        &self,
        id: Hash,
        visit: &Metadata,
        reads: &mut StagingReads<'_>,
    ) -> Result<()> {
        let mut file = open_read(&self.custody_path((35, id))?)?;
        verify_read_pin(&file, visit)?;
        let length = file_length(visit);
        reads.charge_physical_read(length)?;
        let result = bridge::check_notation_file(BufReader::new((&mut file).take(length)));
        verify_read_pin(&file, visit)?;
        result
    }

    fn check_available_with(
        &self,
        key: Key,
        length: u64,
        charge: impl FnOnce(u64) -> Result<()>,
    ) -> Result<()> {
        let (tag, limit) = context(key.0).ok_or(Failure::Invalid("staging kind"))?;
        if length > limit {
            return Err(Failure::Pending);
        }
        let mut file = open_read(&self.path(key))?;
        let meta = staged_file_metadata(&file, transport_limit(key.0, limit))?;
        if file_length(&meta) != length {
            return Err(Failure::Pending);
        }
        charge(length)?;
        if key.0 == 16 {
            Self::authenticate(&mut file, key, &meta)?;
        } else {
            let checked = nacre_codec::h_reader(tag, (&mut file).take(length + 1))?;
            if checked != (key.1, length) {
                return Err(Failure::Pending);
            }
        }
        verify_read_pin(&file, &meta)
    }
}

#[cfg(not(windows))]
fn sync_staging(file: &File, _stage: &str) -> io::Result<()> {
    #[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
    if let Some((errno, complete)) = super::descriptor_tests::take_sync_failure(_stage) {
        if complete {
            file.sync_all()?;
        }
        return Err(io::Error::from_raw_os_error(errno));
    }
    file.sync_all()
}

struct ReservedWrite<'a> {
    existing: Option<BufReader<ReadFile>>,
    existing_stamp: Option<Metadata>,
    file: Option<ReadFile>,
    #[cfg(not(windows))]
    pending: &'a Path,
    #[cfg(windows)]
    directory: &'a windows::Directory,
    dir: &'a Path,
    dest: &'a std::ffi::OsStr,
    usage: &'a mut LocalStaging,
    initial: u64,
    reserved: u64,
    length: u64,
}

fn reservation_io(error: Failure) -> io::Error {
    match error {
        Failure::Io(error) => error,
        other => io::Error::other(other),
    }
}

fn unwrap_staging_io(error: io::Error) -> Failure {
    error.downcast::<Failure>().unwrap_or_else(Failure::Io)
}

impl ReservedWrite<'_> {
    fn finish(&mut self, write: impl FnOnce(&mut dyn Write) -> Result<()>) -> Result<()> {
        if self.existing.is_none() {
            self.begin(self.initial)?;
        }
        let mut writer = BufWriter::new(&mut *self);
        let result = write(&mut writer).and_then(|()| writer.flush().map_err(Failure::Io));
        // A drop after a refusal would otherwise try to write the buffered bytes.
        let _ = writer.into_parts();
        result?;
        if let Some(existing) = &mut self.existing
            && !existing.fill_buf()?.is_empty()
        {
            self.begin(self.length)?;
        }
        Ok(())
    }

    fn begin(&mut self, length: u64) -> Result<()> {
        let initial = self.initial.max(length);
        self.usage
            .reserve_write(self.dir, self.dest, initial, initial)?;
        #[cfg(not(windows))]
        let mut file = {
            #[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
            let _pressure = self
                .dest
                .as_encoded_bytes()
                .starts_with(b"catalog-")
                .then(|| super::descriptor_tests::hold_for("catalog transcript"));
            let mut options = File::options();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            options.open(self.pending)?
        };
        #[cfg(windows)]
        let mut file = windows::scratch(self.directory)?;
        if let Some(existing) = self.existing.take() {
            // Keep the prefix that matched, then continue streaming into the
            // temporary file. The replacement is reserved in full.
            let mut existing = existing.into_inner();
            existing.rewind()?;
            let copied = io::copy(&mut (&mut existing).take(self.length), &mut file)?;
            if copied != self.length {
                return Err(Failure::Pending);
            }
            verify_read_pin(
                &existing,
                self.existing_stamp.as_ref().expect("existing staging file"),
            )?;
        }
        self.file = Some(file);
        self.reserved = initial - self.length;
        Ok(())
    }
}

impl Write for ReservedWrite<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let size = buf.len() as u64;
        let end = self
            .length
            .checked_add(size)
            .ok_or_else(|| reservation_io(Failure::StagingCapacity("upgrade bytes")))?;
        if let Some(existing) = &mut self.existing {
            let current = existing.fill_buf()?;
            let count = current.len().min(buf.len());
            if count > 0 && current[..count] == buf[..count] {
                existing.consume(count);
                self.length += count as u64;
                return Ok(count);
            }
            self.begin(end).map_err(reservation_io)?;
        }
        self.usage
            .reserve_write(self.dir, self.dest, end, size.saturating_sub(self.reserved))
            .map_err(reservation_io)?;
        self.reserved = self.reserved.max(size);
        let file = self.file.as_mut().expect("staging temporary file");
        let written = match file.write(buf) {
            #[cfg(not(windows))]
            Err(error) if error.kind() == io::ErrorKind::StorageFull => {
                self.usage.space.invalidate();
                self.usage
                    .reserve_write(self.dir, self.dest, end, size)
                    .map_err(reservation_io)?;
                self.reserved = size;
                file.write(buf)?
            }
            result => result?,
        };
        self.reserved -= written as u64;
        self.length += written as u64;
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        match &mut self.file {
            Some(file) => file.flush(),
            None => Ok(()),
        }
    }
}

#[cfg(windows)]
fn commit_upgrade_replacement(
    journal: &mut nacre_host::windows::commit::Journal<'_>,
    input: impl Read,
    length: u64,
    previous: Option<Metadata>,
) -> Result<()> {
    use nacre_host::windows::{
        commit::{CommitOptions, RepairAuthorization},
        files::ReaderShare,
    };

    let hook = &mut upgrade_publish_checkpoint;
    if let Some(previous) = previous {
        let current = journal.read(ReaderShare::Replaceable)?.stamp()?;
        if current != previous {
            return Err(Failure::Pending);
        }
        match journal.validate_current() {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::InvalidData => {
                journal
                    .repair(
                        RepairAuthorization {
                            identity: current.identity,
                            length: current.length,
                        },
                        input,
                        length,
                        CommitOptions {
                            sealed: false,
                            allowance: StorageAllowance::UNLIMITED,
                        },
                        |_| Ok(()),
                        hook,
                    )
                    .map_err(|error| upgrade_publish_failure(error.into()))?;
                return Ok(());
            }
            Err(error) => return Err(upgrade_publish_failure(error)),
        }
    }
    journal
        .commit(input, length, false, |_| Ok(()), hook)
        .map_err(|error| upgrade_publish_failure(error.into()))?;
    Ok(())
}

#[cfg(windows)]
fn sync_upgrade_current(
    directory: &windows::Directory,
    target: &windows::Name,
    previous: Metadata,
    maximum: Option<u64>,
) -> Result<()> {
    // When a redo journal owns this name, confirm its current generation
    // before treating the identical stream as a retry.
    if let Some(maximum) = maximum
        && directory.probe(&upgrade_workspace(target)?)?.is_some()
    {
        open_upgrade_journal(directory, target, maximum)?.validate_current()?;
    }
    let _writer = windows::Lease::acquire_writer(directory)?;
    let file = directory.open_mutable(target)?;
    if file.stamp()? != previous || directory.verify_name(target, previous.identity)? != previous {
        return Err(Failure::Pending);
    }
    file.io().flush()?;
    if directory.verify_name(target, previous.identity)? != previous {
        return Err(Failure::Pending);
    }
    Ok(())
}

#[cfg(windows)]
fn upgrade_workspace(target: &windows::Name) -> io::Result<windows::Name> {
    let mut name = std::ffi::OsString::from("redo-");
    name.push(target.to_os_string());
    windows::Name::native(&name)
}

#[cfg(windows)]
fn open_upgrade_journal<'a>(
    directory: &'a windows::Directory,
    target: &windows::Name,
    maximum: u64,
) -> Result<nacre_host::windows::commit::Journal<'a>> {
    nacre_host::windows::commit::Journal::open_for_recovery(
        directory,
        &upgrade_workspace(target)?,
        target,
        StorageAllowance::UNLIMITED,
        |length| {
            if length > maximum {
                return Err(io::ErrorKind::FileTooLarge.into());
            }
            Ok(())
        },
        &mut upgrade_publish_checkpoint,
    )
    .map(|(journal, _)| journal)
    .map_err(|error| upgrade_publish_failure(error.into()))
}

#[cfg(windows)]
fn upgrade_file_bound(name: &std::ffi::OsStr) -> Option<u64> {
    let (kind, id) = name.to_str()?.split_once('-')?;
    let parsed = kind.parse::<u8>().ok()?;
    if kind != parsed.to_string()
        || id.len() != 64
        || !id
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    let (_, limit) = context(parsed)?;
    Some(transport_limit(parsed, limit))
}

#[cfg(windows)]
fn redo_target(workspace: &str) -> Option<(&str, u64)> {
    let target = workspace.strip_prefix("redo-")?;
    Some((target, upgrade_file_bound(target.as_ref())?))
}

#[cfg(all(windows, test))]
thread_local! {
    static UPGRADE_PUBLISH_CUT: std::cell::Cell<Option<nacre_host::windows::commit::Barrier>> =
        const { std::cell::Cell::new(None) };
}

#[cfg(all(windows, test))]
pub(super) fn with_upgrade_publish_cut<T>(
    cut: nacre_host::windows::commit::Barrier,
    run: impl FnOnce() -> T,
) -> T {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            UPGRADE_PUBLISH_CUT.set(None);
        }
    }
    UPGRADE_PUBLISH_CUT.set(Some(cut));
    let _reset = Reset;
    run()
}

#[cfg(windows)]
fn upgrade_publish_checkpoint(at: nacre_host::windows::commit::Barrier) -> std::io::Result<()> {
    #[cfg(test)]
    if UPGRADE_PUBLISH_CUT.get() == Some(at) {
        return Err(std::io::ErrorKind::Interrupted.into());
    }
    let _ = at;
    Ok(())
}

#[cfg(windows)]
fn occupied_upgrade(error: &std::io::Error) -> Option<&nacre_host::windows::commit::PublishError> {
    use nacre_host::windows::commit::{PublishError, RecoveryState};
    error
        .get_ref()
        .and_then(|source| source.downcast_ref::<PublishError>())
        .filter(|failure| failure.recovery_state() == RecoveryState::DestinationOccupied)
}

#[cfg(windows)]
fn clean_upgrade_conflict(error: &std::io::Error) -> bool {
    occupied_upgrade(error).is_some_and(|failure| {
        // Host recovery supplies a receipt for a verified pending intent,
        // including an active restoration. A clean occupied generation
        // has no outstanding intent to replay.
        !failure.settlement_pending
            && failure.recovery_receipt.is_none()
            && failure
                .recovery_record()
                .is_some_and(|record| record.generation.is_some())
    })
}

#[cfg(windows)]
fn upgrade_publish_failure(error: std::io::Error) -> Failure {
    use std::io::ErrorKind;
    if occupied_upgrade(&error).is_some() {
        let source = error.into_inner().expect("typed publication error");
        return Failure::Io(std::io::Error::new(ErrorKind::AlreadyExists, source));
    }
    if error.kind() == ErrorKind::StorageFull
        && error.raw_os_error().is_none()
        && error.get_ref().is_none()
    {
        return Failure::StagingCapacity("upgrade disk space");
    }
    unwrap_staging_io(error)
}

#[cfg(windows)]
fn recover_upgrades(directory: &windows::Directory) -> Result<()> {
    use nacre_host::windows::commit::visit_pending;

    let mut has_redo = false;
    let mut has_cache_stage = false;
    directory.entries(|entry| {
        has_redo |= entry.name.to_str().and_then(redo_target).is_some();
        has_cache_stage |= cache_stage_name(&entry.name);
        Ok(())
    })?;
    if has_cache_stage {
        clean_cache_stages(directory)?;
    }
    if !has_redo {
        return Ok(());
    }
    let mut pending = Vec::new();
    visit_pending(
        directory,
        |entry| {
            entry
                .name
                .to_str()
                .and_then(redo_target)
                .map(|(target, _)| windows::Name::text(target))
                .transpose()
        },
        |_, target| {
            pending
                .try_reserve(1)
                .map_err(|_| std::io::ErrorKind::OutOfMemory)?;
            pending.push(target.clone());
            Ok(())
        },
    )
    .map_err(|error| match error.kind() {
        io::ErrorKind::OutOfMemory => Failure::StagingCapacity("upgrade recovery index"),
        _ => upgrade_publish_failure(error),
    })?;
    for target in pending {
        let bound = upgrade_file_bound(&target.to_os_string()).ok_or(Failure::Pending)?;
        // Redo represents an already admitted write. Apply the current local
        // allowance to subsequent saves, even if it is now below usage.
        match open_upgrade_journal(directory, &target, bound) {
            Ok(_) => {}
            Err(Failure::Io(error)) if clean_upgrade_conflict(&error) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

#[cfg(windows)]
fn cache_stage_name(name: &std::ffi::OsStr) -> bool {
    name.to_str()
        .and_then(|name| name.strip_prefix("stage-"))
        .is_some_and(|suffix| {
            suffix.len() == 32
                && suffix
                    .bytes()
                    .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        })
}

#[cfg(windows)]
fn clean_cache_stages(directory: &windows::Directory) -> Result<()> {
    use nacre_host::publish::{Entry, remove_entry};
    let _writer = windows::Lease::acquire_writer(directory)?;
    let mut stages = Vec::new();
    directory.entries(|entry| {
        if cache_stage_name(&entry.name) {
            stages
                .try_reserve(1)
                .map_err(|_| std::io::ErrorKind::OutOfMemory)?;
            stages.push(entry);
        }
        Ok(())
    })?;
    for entry in stages {
        let name = windows::Name::native(&entry.name)?;
        let file = windows::PinnedStream::open_read(directory, &name)?;
        if file.identity() != entry.identity {
            return Err(std::io::Error::from(std::io::ErrorKind::InvalidData).into());
        }
        drop(file);
        remove_entry(Entry::open(directory, &entry.name, entry.identity)?)?;
    }
    Ok(())
}

#[cfg(windows)]
fn remove_private_file(dir: &Path, name: &std::ffi::OsStr) -> std::io::Result<()> {
    use nacre_host::publish::{Entry, remove_entry};
    let directory = windows::Directory::open_private(&windows::absolute_path(dir)?)?;
    let target = windows::Name::native(name)?;
    let file = windows::PinnedStream::open_read(&directory, &target)?;
    let id = file.identity();
    drop(file);
    remove_entry(Entry::open(&directory, name, id)?)
}

#[cfg(windows)]
fn publish_cache(
    directory: &windows::Directory,
    target: &windows::Name,
    mut input: impl Read,
    length: u64,
    previous: Option<Metadata>,
) -> Result<()> {
    use nacre_host::windows::{capacity::DiskGrowth, commit::Stage};
    let writer = windows::Lease::acquire_writer(directory)?;
    let disk = windows::disk_budget(directory)?;
    let mut reservation = disk
        .try_reserve(&[length])?
        .ok_or(Failure::StagingCapacity("upgrade disk space"))?;
    let entry = windows::reserve_entry(&disk)?;
    let mut stage = Stage::create(directory)?;
    drop(entry);
    let id = stage.file()?.identity();
    let physical = reservation.bytes();
    let mut bytes = [0; 64 * 1024];
    let mut offset = 0;
    while offset < length {
        let count = (length - offset).min(bytes.len() as u64) as usize;
        input.read_exact(&mut bytes[..count])?;
        reservation.account_write(|| {
            let result = stage.write_at(offset, &bytes[..count]);
            let growth = directory
                .verify_name(stage.name(), id)
                .map(|stamp| DiskGrowth {
                    physical_bytes: stamp.allocated.min(physical),
                    stream_bytes: stamp.length,
                });
            (result, growth)
        })?;
        offset += count as u64;
    }
    if directory.probe(target)? != previous {
        return Err(Failure::Pending);
    }
    let mut hook = upgrade_publish_checkpoint;
    match previous {
        Some(previous) => stage.replace(directory, target, previous.identity, &writer, &mut hook),
        None => stage.publish_new(directory, target, &mut hook),
    }
    .map_err(|error| upgrade_publish_failure(error.into()))?;
    Ok(())
}

fn object_path(dir: &Path, (kind, id): Key) -> PathBuf {
    let name: String = id.iter().map(|b| format!("{b:02x}")).collect();
    dir.join(format!("{kind}-{name}"))
}

pub(super) fn open_catalog_copy(
    dir: &Path,
    key: ObjectKey,
    max_bytes: usize,
) -> io::Result<Option<(ReadFile, usize)>> {
    let path = object_path(dir, (key.kind as u8, key.id));
    #[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
    let _pressure = path
        .is_file()
        .then(|| super::descriptor_tests::hold_for("legacy open"));
    let file = match open_read(&path) {
        Ok(file) => file,
        Err(error)
            if error.kind() == io::ErrorKind::NotFound
                || matches!(
                    error
                        .get_ref()
                        .and_then(|cause| cause.downcast_ref::<Failure>()),
                    Some(Failure::Pending)
                ) =>
        {
            return Ok(None);
        }
        Err(error) => return Err(error),
    };
    let metadata = read_metadata(&file)?;
    let length = file_length(&metadata);
    Ok((!is_directory(&metadata) && length <= max_bytes as u64).then_some((file, length as usize)))
}

pub(super) fn read_catalog_copy(
    dir: &Path,
    key: ObjectKey,
    max_bytes: usize,
    reads: &mut dyn CatalogReadBudget,
) -> Result<Option<Vec<u8>>> {
    let Some((mut file, size)) = open_catalog_copy(dir, key, max_bytes)? else {
        return Ok(None);
    };
    let metadata = read_metadata(&file)?;
    if file_length(&metadata) != size as u64 {
        return Ok(None);
    }
    let raw = read_legacy_bytes(&mut file, size, reads)?;
    match verify_read_pin(&file, &metadata) {
        Ok(()) => {}
        Err(Failure::Pending) => return Ok(None),
        Err(error) => return Err(error),
    }
    Ok(raw.filter(|raw| ObjectKey::from_wire(key.kind, raw) == key))
}

fn read_legacy_bytes(
    mut input: impl Read,
    size: usize,
    reads: &mut dyn CatalogReadBudget,
) -> Result<Option<Vec<u8>>> {
    reads.charge(size).map_err(Failure::Exam)?;
    let mut raw = Vec::new();
    if raw.try_reserve_exact(size).is_err() {
        reads.settle(size, 0);
        return Err(Failure::Io(reservation_io(Failure::StagingCapacity(
            "catalog copy buffer",
        ))));
    }
    raw.resize(size, 0);
    let mut consumed = 0;
    let result = loop {
        if consumed == size {
            break Ok(Some(raw));
        }
        match input.read(&mut raw[consumed..]) {
            Ok(0) => break Ok(None),
            Ok(count) => consumed += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => break Ok(None),
            Err(error) => break Err(error.into()),
        }
    };
    reads.settle(size, consumed);
    result
}

fn read_metadata(file: &ReadFile) -> io::Result<Metadata> {
    #[cfg(windows)]
    return file.stamp();
    #[cfg(not(windows))]
    file.metadata()
}

fn is_directory(meta: &Metadata) -> bool {
    #[cfg(windows)]
    return meta.directory;
    #[cfg(not(windows))]
    !meta.is_file()
}

fn staged_file_metadata(file: &ReadFile, limit: u64) -> Result<Metadata> {
    let meta = read_metadata(file)?;
    if is_directory(&meta) || file_length(&meta) > limit {
        return Err(Failure::Pending);
    }
    Ok(meta)
}

fn verify_read_pin(file: &ReadFile, previous: &Metadata) -> Result<()> {
    let current = staged_file_metadata(file, file_length(previous))?;
    #[cfg(not(windows))]
    let unchanged = same_file(previous, &current)?;
    #[cfg(windows)]
    let unchanged = previous == &current;
    if !unchanged {
        return Err(Failure::Pending);
    }
    Ok(())
}

fn comparison_manifest(input: impl Read, size: u64, predecessor: &Manifest) -> Result<Manifest> {
    let manifest = Manifest::read_sized_at_format(input, u128::from(size), predecessor.format())?;
    require(
        manifest.config().profile == predecessor.config().profile,
        "migration comparison profile",
    )?;
    Ok(manifest)
}

fn check_comparison_support(manifest: &Manifest, tokenizer: Option<&Tokenizer>) -> Result<()> {
    if manifest.config().profile == nacre_model::Profile::Nacre && tokenizer.is_none() {
        return Err(Failure::Pending);
    }
    Ok(())
}

fn check_migration_contract(migration: &Migration, predecessor: Hash) -> Result<()> {
    require(
        migration.old_rules == predecessor
            && migration.comparison == predecessor
            && migration.mapping == 0,
        "migration contract",
    )
}

#[derive(Clone, Copy)]
struct Usage {
    bytes: u128,
    objects: u128,
    parts: u128,
}
impl Usage {
    fn new(t: &OrderParameters) -> Self {
        Self {
            bytes: t.value(10, "StageBytes"),
            objects: t.value(10, "StageObjects"),
            parts: t.value(10, "StageParts"),
        }
    }
    fn charge(&mut self, length: u64) -> bool {
        let bytes = u128::from(length);
        let parts = u128::from(length.div_ceil(PART));
        if bytes > self.bytes || self.objects == 0 || parts > self.parts {
            return false;
        }
        self.bytes -= bytes;
        self.objects -= 1;
        self.parts -= parts;
        true
    }
}

pub(super) struct Attempted<'a> {
    caps: Usage,
    remaining: Usage,
    lengths: Inventory,
    selecting: Option<Vec<Key>>,
    reads: StagingReads<'a>,
    pub detached: DetachedInputs,
}
impl<'a> Attempted<'a> {
    #[cfg(any(test, feature = "fixture-replay"))]
    pub fn new(t: &OrderParameters) -> Self {
        Self::with_reads(t, None)
    }

    pub fn with_reads(t: &OrderParameters, inspection: Option<InspectionReads<'a>>) -> Self {
        let caps = Usage::new(t);
        Self {
            caps,
            remaining: caps,
            lengths: Inventory::new(),
            selecting: None,
            reads: StagingReads {
                inspection,
                ..StagingReads::default()
            },
            detached: DetachedInputs::default(),
        }
    }

    fn add(&mut self, key: Key, length: u64) -> Result<()> {
        if let Some(previous) = self.lengths.get(&key) {
            return require(*previous == length, "ambiguous staged length");
        }
        require(self.remaining.charge(length), CONSENSUS_STAGE_BLOCK)?;
        self.lengths.insert(key, length);
        if let Some(keys) = &mut self.selecting {
            keys.push(key);
        }
        Ok(())
    }

    /// Keep the staging union only if the producer lists the transaction.
    /// The detached inputs are collected again by template replay.
    pub fn select(&mut self, attempt: impl FnOnce(&mut Self) -> Result<bool>) -> Result<bool> {
        let remaining = self.remaining;
        self.selecting = Some(Vec::new());
        let selected = attempt(self);
        let keys = self.selecting.take().expect("proposal selection");
        if !matches!(selected, Ok(true)) {
            for key in keys {
                self.lengths.remove(&key);
            }
            self.remaining = remaining;
        }
        self.detached.0.clear();
        selected
    }

    #[cfg(test)]
    pub fn lengths(&self) -> &Inventory {
        &self.lengths
    }
}

pub(super) struct CatalogRecording<'a, 'b> {
    policy1: Option<Policy1>,
    source: &'a mut dyn CatalogSource,
    visits: Vec<StagedObject>,
    next: Option<ObjectKey>,
    reads: &'a mut StagingReads<'b>,
    output: &'a mut dyn Write,
    memory: archive::CatalogMemory,
    demand: archive::CatalogDemand,
    capacity_wait: &'a mut Option<Failure>,
}

struct CatalogRead<'a, 'b> {
    reads: &'a mut StagingReads<'b>,
    memory: archive::CatalogMemory,
    demand: archive::CatalogDemand,
    refused: Option<usize>,
    capacity_wait: &'a mut Option<Failure>,
}

impl CatalogReadBudget for CatalogRead<'_, '_> {
    fn limit(&mut self, maximum: usize) -> nacre_exam::Result<usize> {
        let physical = self.reads.limit(maximum)?;
        let mut low = 0;
        let mut high = physical;
        while low < high {
            let next = low + (high - low).div_ceil(2);
            let mut demand = self.demand;
            demand.visit(next as u64, false);
            if self.memory.fits(demand) {
                low = next;
            } else {
                high = next - 1;
            }
        }
        self.refused = (low < physical).then(|| low + 1);
        Ok(low)
    }

    fn charge(&mut self, bytes: usize) -> nacre_exam::Result<()> {
        self.reads.charge(bytes)?;
        let mut demand = self.demand;
        demand.visit(bytes as u64, false);
        self.memory.check(demand).map_err(|error| {
            *self.capacity_wait = Some(error);
            nacre_exam::Error::Storage("catalog traversal needs more memory".into())
        })
    }

    fn settle(&mut self, reserved: usize, consumed: usize) {
        self.reads.settle(reserved, consumed);
    }

    fn exhausted(&mut self) -> nacre_exam::Error {
        if let Some(size) = self.refused {
            let _ = self.charge(size);
            return nacre_exam::Error::Storage("catalog traversal needs more memory".into());
        }
        self.reads.exhausted()
    }
}

fn write_catalog_key(output: &mut dyn Write, key: ObjectKey) -> std::io::Result<()> {
    output.write_all(&[key.kind as u8])?;
    output.write_all(&key.id)
}

impl CatalogSource for CatalogRecording<'_, '_> {
    fn fetch(&mut self, key: ObjectKey, max_bytes: usize) -> nacre_exam::Result<Option<Vec<u8>>> {
        let mut budget = CatalogRead {
            reads: self.reads,
            memory: self.memory,
            demand: self.demand,
            refused: None,
            capacity_wait: self.capacity_wait,
        };
        self.source.fetch_metered(key, max_bytes, &mut budget)
    }

    fn stage_copy(&mut self, key: ObjectKey) -> nacre_exam::Result<Option<CatalogCopy>> {
        self.next = Some(key);
        let mut budget = CatalogRead {
            reads: self.reads,
            memory: self.memory,
            demand: self.demand,
            refused: None,
            capacity_wait: self.capacity_wait,
        };
        // Rule-derived staging limits bound the copy; memory bounds the walk.
        self.source.stage_copy_metered(key, usize::MAX, &mut budget)
    }

    fn admit(&mut self, object: StagedObject) -> nacre_exam::Result<()> {
        self.record(object)?;
        self.source.admit(object)
    }

    fn retain(&mut self, object: StagedObject, raw: &[u8]) -> nacre_exam::Result<()> {
        self.record(object)?;
        self.source.retain(object, raw)
    }

    fn edge(&mut self, parent: ObjectKey, child: ObjectKey) -> nacre_exam::Result<()> {
        self.output.write_all(&[1]).map_err(catalog_io)?;
        write_catalog_key(self.output, parent).map_err(catalog_io)?;
        write_catalog_key(self.output, child).map_err(catalog_io)
    }
}

impl CatalogRecording<'_, '_> {
    fn record(&mut self, object: StagedObject) -> nacre_exam::Result<()> {
        self.demand.visit(object.bytes, false);
        self.memory.check(self.demand).map_err(|error| {
            *self.capacity_wait = Some(error);
            nacre_exam::Error::Storage("catalog traversal needs more memory".into())
        })?;
        self.visits.push(object);
        self.next = None;
        self.output.write_all(&[0]).map_err(catalog_io)?;
        write_catalog_key(self.output, object.key).map_err(catalog_io)?;
        self.output
            .write_all(&object.bytes.to_le_bytes())
            .map_err(catalog_io)
    }
}

struct MeteredSource<'a, 'b> {
    attempted: &'a mut Attempted<'b>,
    inventory: &'a mut Inventory,
    order: &'a mut Vec<Key>,
    remaining: &'a mut Usage,
}
impl MeteredSource<'_, '_> {
    fn visit(&mut self, key: Key, length: u64) -> Result<()> {
        if let Some(previous) = self.inventory.get(&key) {
            return require(*previous == length, "ambiguous staged length");
        }
        require(self.remaining.charge(length), "proposal staging cap")?;
        self.attempted.add(key, length)?;
        self.inventory.insert(key, length);
        self.order.push(key);
        Ok(())
    }

    fn read(&mut self, objects: &Objects, kind: u8, id: Hash) -> Result<Vec<u8>> {
        let key = (kind, id);
        let (raw, meta) = objects.read_authenticated(key, &mut self.attempted.reads)?;
        self.attempted.detached.0.insert(key, meta);
        raw.admit(|size| self.visit(key, size))
    }

    fn catalog_copy(
        &mut self,
        source: &mut impl CatalogSource,
        key: ObjectKey,
    ) -> Result<CatalogCopy> {
        let max_bytes = self.attempted.reads.limit(usize::MAX)?;
        Ok(source
            .stage_copy_metered(key, max_bytes, &mut self.attempted.reads)?
            .ok_or(nacre_exam::Error::Missing(key))?)
    }
}

pub(super) type CatalogStage<D> =
    fn(CatalogPins, &Environment, &mut CatalogRecording<'_, '_>) -> nacre_exam::Result<Catalog<D>>;

pub(super) fn public_catalog(
    pins: CatalogPins,
    env: &Environment,
    source: &mut CatalogRecording<'_, '_>,
) -> nacre_exam::Result<Catalog<Public>> {
    let tokenizer = env
        .tokenizer
        .as_deref()
        .ok_or(nacre_exam::Error::Invalid("tokenizer"))?;
    let policy = source.policy1.clone();
    Catalog::stage_with_policy(pins, tokenizer, source, policy)
}

#[cfg(any(test, feature = "fixture-replay"))]
pub(super) fn fixture_catalog(
    pins: CatalogPins,
    env: &Environment,
    source: &mut CatalogRecording<'_, '_>,
) -> nacre_exam::Result<Catalog<nacre_exam::Fixture>> {
    let policy = source.policy1.clone();
    Catalog::stage_fixture_with_policy(pins, env.network, env.zero_model, source, policy)
}

pub(super) struct Catalogs<'a> {
    allowance: Option<capacity::MemoryAllowance>,
    resident: u128,
    capacity_wait: Option<Failure>,
    entries: BTreeMap<CatalogCacheKey, Arc<CatalogReuse>>,
    deferred: BTreeSet<Hash>,
    definition_io: BTreeMap<Hash, std::io::Error>,
    deferred_io: BTreeMap<Hash, std::io::Error>,
    speculative: StagingReads<'a>,
    reached: StagingReads<'a>,
}

#[cfg(test)]
thread_local! {
    static PREFETCH_BYTES: std::cell::Cell<u64> = const { std::cell::Cell::new(u64::MAX) };
}

#[cfg(test)]
pub(super) fn with_prefetch_bytes<T>(bytes: u64, run: impl FnOnce() -> T) -> T {
    struct Reset(u64);
    impl Drop for Reset {
        fn drop(&mut self) {
            PREFETCH_BYTES.set(self.0);
        }
    }
    let _reset = Reset(PREFETCH_BYTES.replace(bytes));
    run()
}

impl<'a> Catalogs<'a> {
    #[cfg(any(test, feature = "fixture-replay"))]
    pub fn new(rules: &OrderParameters) -> Self {
        Self::with_reads(rules, None)
    }

    pub fn with_reads(rules: &OrderParameters, inspection: Option<InspectionReads<'a>>) -> Self {
        let limits = Usage::new(rules);
        let bytes = u64::try_from(limits.bytes).unwrap_or(u64::MAX);
        #[cfg(test)]
        let bytes = bytes.min(PREFETCH_BYTES.get());
        Self {
            allowance: None,
            resident: 0,
            capacity_wait: None,
            entries: BTreeMap::new(),
            deferred: BTreeSet::new(),
            definition_io: BTreeMap::new(),
            deferred_io: BTreeMap::new(),
            speculative: StagingReads {
                bytes,
                objects: u64::try_from(limits.objects).unwrap_or(u64::MAX),
                inspection: inspection.clone(),
                ..StagingReads::default()
            },
            reached: StagingReads {
                inspection,
                ..StagingReads::default()
            },
        }
    }

    /// Bound catalog traversal by the operation's remaining allowance.
    pub fn with_memory(mut self, allowance: capacity::MemoryAllowance) -> Self {
        self.allowance = Some(allowance);
        self
    }

    /// A traversal that waited for memory reports it here, after replay.
    pub fn check_capacity(&mut self) -> Result<()> {
        self.capacity_wait.take().map_or(Ok(()), Err)
    }

    pub fn needs_preparation(&self, proposal: &Proposal) -> bool {
        self.deferred.contains(&proposal.hash())
    }

    pub fn take_definition_io(&mut self, proposal: &Proposal) -> Option<std::io::Error> {
        self.definition_io.remove(&proposal.hash())
    }
}

pub(super) struct Staged<D> {
    pub definition: RuleSet,
    pub rules: Arc<Rules>,
    pub catalog: Catalog<D>,
    pub candidate: Option<Arc<Manifest>>,
    inventory: Arc<Inventory>,
    order: Arc<[Key]>,
    prior_pins: CatalogPins,
    retained: Arc<CatalogReuse>,
    supported: bool,
    registry: Option<Arc<Registry>>,
    inherited: BTreeSet<Key>,
}

impl<D> Staged<D> {
    /// Distinct staged objects and bytes, and whether this software
    /// supports every selected parameter of the successor.
    pub fn summary(&self) -> (u64, u64, bool) {
        let bytes = self
            .inventory
            .values()
            .fold(0u64, |sum, &n| sum.saturating_add(n));
        (self.inventory.len() as u64, bytes, self.supported)
    }
}

struct CatalogReuse {
    structure: std::result::Result<nacre_exam::CatalogCompletion, CatalogFailure>,
    visits: Arc<Vec<StagedObject>>,
    rebound_pool: Option<StagedObject>,
}

struct CatalogFailure {
    next: Option<ObjectKey>,
    unavailable: bool,
    io: Option<Arc<std::io::Error>>,
}

impl CatalogReuse {
    fn visits(&self) -> impl Iterator<Item = StagedObject> + '_ {
        self.visits.iter().map(|&object| {
            if object.key.kind == ObjectKind::Pool {
                self.rebound_pool.unwrap_or(object)
            } else {
                object
            }
        })
    }

    fn completion(&self) -> Result<&nacre_exam::CatalogCompletion> {
        self.structure.as_ref().map_err(|failure| {
            if let Some(error) = &failure.io {
                if let Some(Failure::StagingCapacity(cause)) = error
                    .get_ref()
                    .and_then(|cause| cause.downcast_ref::<Failure>())
                {
                    return Failure::StagingCapacity(cause);
                }
                Failure::Io(match error.raw_os_error() {
                    Some(code) => std::io::Error::from_raw_os_error(code),
                    None => match error
                        .get_ref()
                        .and_then(|cause| cause.downcast_ref::<Failure>())
                    {
                        Some(Failure::DiskShortage {
                            required,
                            available,
                        }) => std::io::Error::other(Failure::DiskShortage {
                            required: *required,
                            available: *available,
                        }),
                        Some(Failure::CapacityPending(report)) => {
                            std::io::Error::other(Failure::CapacityPending(report.clone()))
                        }
                        _ => std::io::Error::new(error.kind(), Arc::clone(error)),
                    },
                })
            } else if failure.unavailable {
                Failure::Pending
            } else {
                Failure::Invalid("catalog structure")
            }
        })
    }
}

struct StageCompletion {
    definition: RuleSet,
    rules: Arc<Rules>,
    catalog: Arc<CatalogReuse>,
    candidate: Option<Arc<Manifest>>,
    order: Arc<[Key]>,
    prior_pins: CatalogPins,
    supported: bool,
    registry: Option<Arc<Registry>>,
}

/// The gains and decisions from a proposal's most recent completed window.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ClosedSignalWindow {
    pub start: u64,
    pub end: u64,
    pub yes: u128,
    pub total: u128,
    pub outcome: SignalWindowOutcome,
    /// The principal payment scheduled for `end`, if any. True refunds,
    /// false burns. A refund from an earlier window is never scheduled again.
    pub refund: Option<bool>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SignalWindowOutcome {
    Continued,
    LockedIn,
    TimedOut,
    Superseded,
}

/// Replay-derived outcome at the height that removed a proposal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProposalReceipt {
    pub height: u64,
    /// The outcome code from the specification's UpgradeReceipt.
    pub outcome: u8,
    pub refunded: bool,
}

pub struct SignalWindow {
    pub bit: u8,
    pub live: Option<ProposalState>,
    pub last_closed: Option<ClosedSignalWindow>,
    pub receipt: Option<ProposalReceipt>,
}

#[derive(Clone, Copy)]
struct TerminalProposal {
    bit: u8,
    last_closed: Option<ClosedSignalWindow>,
    receipt: ProposalReceipt,
}

#[derive(Clone)]
pub(super) struct Live {
    pub row: ProposalState,
    last_closed: Option<ClosedSignalWindow>,
    inventory: Arc<Inventory>,
    completion: Arc<StageCompletion>,
}

impl Live {
    pub(super) fn capacity_rules(&self) -> &Rules {
        &self.completion.rules
    }

    /// The checked successor definition the proposal would install.
    pub(super) fn successor_definition(&self) -> &RuleSet {
        &self.completion.definition
    }

    pub(super) fn capacity_candidate(&self) -> Option<&Manifest> {
        self.completion.candidate.as_deref()
    }

    pub(super) fn migration_fields(&self) -> impl Iterator<Item = (Hash, usize)> + '_ {
        self.capacity_candidate()
            .into_iter()
            .flat_map(|manifest| manifest.fields())
            .filter(|(id, _)| self.inventory.contains_key(&(16, **id)))
            .map(|(&id, &elements)| (id, elements))
    }

    pub(super) fn catalog_inventory(&self) -> impl Iterator<Item = (ObjectKey, u64)> + '_ {
        self.inventory.iter().filter_map(|(&(kind, id), &length)| {
            Some((ObjectKey::new(catalog_kind(kind)?, id), length))
        })
    }

    pub fn successor_order(&self) -> &OrderParameters {
        &self.completion.rules.order
    }

    pub(super) fn supported(&self) -> bool {
        self.completion.supported
    }

    pub fn unsupported_parameters(&self, parent: &Rules) -> Vec<(u8, String)> {
        self.completion
            .rules
            .table
            .rows()
            .iter()
            .filter(|row| {
                let name = row.name.as_str();
                parent.table.value(row.file, name) != Some(row.value)
                    && !supported_parameter(row.file, name)
            })
            .map(|row| (row.file, row.name.as_str().to_owned()))
            .collect()
    }
}

#[derive(Clone, Default)]
pub(super) struct Book {
    pub live: BTreeMap<u8, Live>,
    seen: Arc<BTreeSet<Hash>>,
    history: Arc<BTreeMap<Hash, TerminalProposal>>,
    release_due: Vec<Hash>,
    active_inventory: Arc<Inventory>,
    active_catalog: Option<Arc<CatalogReuse>>,
    exam_definition: Option<Arc<bridge::Definition>>,
    // The prepared definition's reviewed exclusion pins, keyed by approved evidence.
    counterpart_pins: Arc<BTreeMap<Hash, Arc<BTreeSet<Hash>>>>,
    registry: Option<Arc<Registry>>,
    // Policy-1 Plan and evidence clock, absent under policy 0.
    outcome: close::OutcomeClock,
    // The 10 §3 bootstrap period and sustained-support count. Both are
    // fixed founding rows, so they hold for the whole network.
    terms: UpgradeTerms,
}

impl Book {
    /// The outcome clock through the last checked height of this branch. A
    /// policy-1 start anchored here freezes its registry and Plan. Migration
    /// preflight prices this checked Plan.
    pub(super) fn outcome(&self) -> &close::OutcomeClock {
        &self.outcome
    }

    #[cfg(any(test, feature = "fixture-replay"))]
    pub(super) fn set_test_outcome(&mut self, outcome: close::OutcomeClock) {
        self.outcome = outcome;
    }

    /// After the scheduled outcome at `height` is applied: hand the
    /// installed rules and the active registry to the outcome clock.
    pub(super) fn install_outcome(&mut self, height: u64, rules: &Rules) -> Result<()> {
        self.outcome = self.outcome.install(
            height,
            close::Installed {
                table: &rules.table,
                documents: rules.documents.as_ref(),
                registry: self.registry.as_deref(),
            },
        )?;
        Ok(())
    }

    /// Record one surviving height after its ordinary updates and run a due
    /// Plan update on the installed terms.
    pub(super) fn check_outcome_height(
        &mut self,
        height: u64,
        observations: Option<Vec<nacre_rules::outcome::Observation>>,
        price: impl FnOnce() -> Result<nacre_rules::outcome::Price>,
    ) -> Result<()> {
        self.outcome = self.outcome.check_height(height, observations, price)?;
        Ok(())
    }

    #[cfg(test)]
    fn set_test_exam_definition(&mut self, definition: bridge::Definition) {
        self.exam_definition = Some(Arc::new(definition));
    }

    #[cfg(test)]
    pub(in crate::node) fn set_test_exam_approval(
        &mut self,
        formats: Hash,
        approval: bridge::Approval,
        counterparts: BTreeSet<Hash>,
    ) {
        self.counterpart_pins = Arc::new([(approval.evidence, Arc::new(counterparts))].into());
        self.set_test_exam_definition(bridge::Definition {
            formats,
            approvals: vec![approval],
            family_definitions: BTreeSet::new(),
        });
    }

    fn catalog_policy<D>(
        &self,
        selection: &bridge::Selection<'_>,
        active: &Catalog<D>,
    ) -> Option<Policy1> {
        match selection.approval {
            Some(pin) => self
                .counterpart_pins
                .get(&pin.evidence)
                .map(|counterparts| {
                    Policy1::new(Arc::new(pin.registry.clone()), Arc::clone(counterparts))
                }),
            None => active.policy1().cloned(),
        }
    }

    pub(super) fn active_catalog_contains(&self, key: Key) -> bool {
        self.active_inventory.contains_key(&key)
    }

    pub(super) fn staged_catalog_contains(&self, key: Key) -> bool {
        self.live
            .values()
            .any(|live| live.inventory.contains_key(&key))
    }

    pub(super) fn clone_index_bytes(&self) -> u128 {
        self.live.len() as u128 * (2 * size_of::<(u8, Live)>() + 64) as u128
            + self.release_due.len() as u128 * size_of::<Hash>() as u128
            + self.outcome.memory_bytes()
    }

    pub(super) fn capacity_bytes(
        &self,
        seen: &mut impl nacre_codec::SeenAddresses,
    ) -> (u128, u128) {
        let mut pools = 0;
        let mut migration = 0;
        for live in self.live.values() {
            if seen.insert(Arc::as_ptr(&live.inventory) as usize) {
                pools += live.inventory.len() as u128 * 72;
            }
            if let Some(model) = &live.completion.candidate
                && seen.insert(Arc::as_ptr(model) as usize)
            {
                migration += super::capacity::manifest_memory(model);
            }
        }
        (pools, migration)
    }

    pub fn genesis<D>(
        catalog: &Catalog<D>,
        visits: Vec<StagedObject>,
        terms: UpgradeTerms,
    ) -> Self {
        let inventory = visits
            .iter()
            .map(|object| ((object.key.kind as u8, object.key.id), object.bytes))
            .collect();
        Self {
            active_inventory: Arc::new(inventory),
            active_catalog: Some(Arc::new(CatalogReuse {
                structure: Ok(catalog.completion()),
                visits: Arc::new(visits),
                rebound_pool: None,
            })),
            terms,
            ..Self::default()
        }
    }

    /// First appearance on this branch covers current and terminal postings.
    pub fn seen(&self, id: Hash) -> bool {
        self.seen.contains(&id)
    }

    pub fn signal_window(&self, id: Hash) -> Option<SignalWindow> {
        if let Some(live) = self.live.values().find(|live| live.row.id == id) {
            return Some(SignalWindow {
                bit: live.row.bit,
                live: Some(live.row.clone()),
                last_closed: live.last_closed,
                receipt: None,
            });
        }
        self.history.get(&id).map(|terminal| SignalWindow {
            bit: terminal.bit,
            live: None,
            last_closed: terminal.last_closed,
            receipt: Some(terminal.receipt),
        })
    }

    pub fn retiring(&self) -> &[Hash] {
        &self.release_due
    }

    pub fn starts(&mut self, height: u64) {
        self.release_due.clear();
        for live in self.live.values_mut() {
            if live.row.status == ProposalStatus::Defined && live.row.window_start == height {
                live.row.status = ProposalStatus::Started;
            }
        }
    }

    pub fn started_at(&self, height: u64) -> BTreeMap<u8, Hash> {
        self.live
            .iter()
            .filter(|(_, l)| {
                l.row.status == ProposalStatus::Started
                    || (l.row.status == ProposalStatus::Defined && l.row.window_start == height)
            })
            .map(|(&bit, l)| (bit, l.row.id))
            .collect()
    }

    pub fn commitment(&self, rules: Hash) -> Result<Hash> {
        Ok(self.snapshot_state(rules)?.hash())
    }

    pub(super) fn snapshot_state(&self, rules: Hash) -> Result<UpgradeState> {
        Ok(UpgradeState::new(
            rules,
            self.live.values().map(|live| live.row.clone()).collect(),
        )?)
    }

    pub fn post<D>(
        &mut self,
        proposal: &Proposal,
        staged: Staged<D>,
        caps: &OrderParameters,
    ) -> Result<()> {
        let mut usage = Usage::new(caps);
        let prior = self.live.values().flat_map(|live| live.inventory.iter());
        let mut unique = Inventory::new();
        for (&key, &length) in prior.chain(staged.inventory.iter()) {
            if let Some(previous) = self.active_inventory.get(&key).or_else(|| unique.get(&key)) {
                require(*previous == length, "ambiguous live length")?;
            } else if !staged.inherited.contains(&key) {
                require(usage.charge(length), "live upgrade staging cap")?;
                unique.insert(key, length);
            }
        }
        let active = Arc::make_mut(&mut self.active_inventory);
        for key in staged.inherited {
            active.insert(key, staged.inventory[&key]);
        }
        let id = proposal.hash();
        self.live.insert(
            proposal.bit,
            Live {
                row: ProposalState {
                    id,
                    bit: proposal.bit,
                    status: ProposalStatus::Defined,
                    window_start: proposal.start,
                    yes: 0,
                    total: 0,
                    streak: 0,
                    lock: None,
                    activation: None,
                    refunded: false,
                },
                last_closed: None,
                inventory: staged.inventory,
                completion: Arc::new(StageCompletion {
                    definition: staged.definition,
                    rules: staged.rules,
                    catalog: staged.retained,
                    candidate: staged.candidate,
                    order: staged.order,
                    prior_pins: staged.prior_pins,
                    supported: staged.supported,
                    registry: staged.registry,
                }),
            },
        );
        Arc::make_mut(&mut self.seen).insert(id);
        Ok(())
    }

    pub fn can_post(&self, proposal: &Proposal, active: Hash, height: u64) -> bool {
        proposal.check_posting(active, height, self.terms).is_ok()
            && !self.seen.contains(&proposal.hash())
            && !self.live.contains_key(&proposal.bit)
            && !self
                .live
                .values()
                .any(|l| l.row.status == ProposalStatus::LockedIn)
    }

    pub fn due(&self, height: u64) -> Option<&Live> {
        self.live
            .values()
            .find(|l| l.row.activation == Some(height))
    }

    pub fn activate(&mut self, live: &Live, height: u64, outcome: u8) {
        self.live.remove(&live.row.bit);
        Arc::make_mut(&mut self.history).insert(
            live.row.id,
            TerminalProposal {
                bit: live.row.bit,
                last_closed: live.last_closed,
                receipt: ProposalReceipt {
                    height,
                    outcome,
                    refunded: live.row.refunded,
                },
            },
        );
        if outcome == 0 {
            self.registry.clone_from(&live.completion.registry);
            self.active_catalog = Some(Arc::clone(&live.completion.catalog));
            self.active_inventory = Arc::new(
                live.inventory
                    .iter()
                    .filter(|&(&(kind, _), _)| !matches!(kind, 16 | 17 | 45 | 46))
                    .map(|(&key, &length)| (key, length))
                    .collect(),
            );
        }
    }

    pub fn finish(
        &mut self,
        height: u64,
        votes: impl IntoIterator<Item = (u32, u64)>,
        ledger: &Ledger,
    ) -> Result<Vec<ProposalClose>> {
        for (signals, gain) in votes {
            for live in self
                .live
                .values_mut()
                .filter(|l| l.row.status == ProposalStatus::Started)
            {
                let row = &mut live.row;
                row.total = row
                    .total
                    .checked_add(u128::from(gain))
                    .ok_or(crate::ARITHMETIC)?;
                if signals & (1u32 << row.bit) != 0 {
                    row.yes += u128::from(gain);
                }
            }
        }
        if !height.is_multiple_of(UPGRADE_WINDOW) {
            return Ok(vec![]);
        }
        let boundary = height.checked_add(1).ok_or(crate::ARITHMETIC)?;
        require(
            self.live.values().all(|l| {
                l.row.status != ProposalStatus::Started
                    || l.row.window_start.checked_add(UPGRADE_WINDOW) == Some(boundary)
            }),
            "proposal vote boundary",
        )?;
        for live in self.live.values_mut() {
            if live.row.status == ProposalStatus::Started {
                live.row.close_window();
            }
        }
        let terms = self.terms;
        let winner = self
            .live
            .values()
            .map(|l| &l.row)
            .filter(|r| r.locks(terms))
            .min_by_key(|r| (std::cmp::Reverse(r.yes), r.id))
            .map(|r| r.id);
        let mut retire = vec![];
        let mut closing = vec![];
        for live in self.live.values_mut() {
            let r = &mut live.row;
            if r.status == ProposalStatus::LockedIn {
                continue;
            }
            let entry = ledger
                .proposal(r.id)?
                .ok_or(Failure::Invalid("missing live proposal"))?;
            let timed_out = entry.proposal.timeout == boundary;
            let refund = winner.is_some() || r.refund_qualifies();
            let scheduled = (!r.refunded && (refund || timed_out)).then_some(refund);
            if let Some(refund) = scheduled {
                closing.push(ProposalClose::Schedule { id: r.id, refund });
                r.refunded = refund;
            }
            let outcome = match winner {
                Some(id) if id == r.id => SignalWindowOutcome::LockedIn,
                Some(_) => SignalWindowOutcome::Superseded,
                None if timed_out => SignalWindowOutcome::TimedOut,
                None => SignalWindowOutcome::Continued,
            };
            if r.status == ProposalStatus::Started {
                live.last_closed = Some(ClosedSignalWindow {
                    start: r.window_start,
                    end: boundary,
                    yes: r.yes,
                    total: r.total,
                    outcome,
                    refund: scheduled,
                });
            }
            if outcome == SignalWindowOutcome::LockedIn {
                r.status = ProposalStatus::LockedIn;
                r.lock = Some(boundary);
                r.activation = Some(
                    boundary
                        .checked_add(UPGRADE_WINDOW)
                        .ok_or(crate::ARITHMETIC)?,
                );
                r.yes = 0;
                r.total = 0;
            } else if winner.is_some() || timed_out {
                if entry.principal == 0 {
                    closing.push(ProposalClose::Release(r.id));
                } else {
                    self.release_due.push(r.id);
                }
                retire.push(r.bit);
                Arc::make_mut(&mut self.history).insert(
                    r.id,
                    TerminalProposal {
                        bit: r.bit,
                        last_closed: live.last_closed,
                        receipt: ProposalReceipt {
                            height,
                            outcome: if winner.is_some() { 2 } else { 1 },
                            refunded: r.refunded,
                        },
                    },
                );
            } else if r.status == ProposalStatus::Started {
                r.window_start = boundary;
                r.yes = 0;
                r.total = 0;
            }
        }
        for bit in retire {
            self.live.remove(&bit);
        }
        Ok(closing)
    }
}

fn document(raw: &[u8]) -> Result<()> {
    require(
        !raw.is_empty() && std::str::from_utf8(raw).is_ok(),
        "upgrade document",
    )
}

struct Dependencies<'a> {
    env: &'a Environment,
    previous: &'a Rules,
    parent_model: Hash,
    proposal: &'a Proposal,
    next: RuleSet,
    selection: bridge::Selection<'a>,
    prepared_pin: Option<Hash>,
    table: Option<ParameterTable>,
    layout_table: Option<ParameterTable>,
    scorer: Option<ScorerBundle>,
    formats: Option<Formats>,
    migration: Option<Migration>,
    manifest: Option<(Manifest, BTreeSet<Hash>)>,
    children_checked: bool,
}

impl Dependencies<'_> {
    fn direct(&mut self, visits: &mut MeteredSource<'_, '_>) -> Result<()> {
        let next = &self.next;
        let objects = &self.env.upgrade_objects;
        let table = if next.parameters == self.previous.terms.hash() {
            visits.visit(
                (32, next.parameters),
                self.previous.table.encode_to_vec().len() as u64,
            )?;
            self.previous.table.clone()
        } else {
            successor_table(
                &self.previous.table,
                &visits.read(objects, 32, next.parameters)?,
            )?
        };
        self.selection.check_table(&self.previous.table, &table)?;
        if table.outcome_enabled() {
            self.layout_table = Some(bridge::disabled_projection(&table)?);
        }
        let layout = self.layout_table.as_ref().unwrap_or(&table);
        let order = successor_order(&self.previous.table, layout)?;
        require(
            order.same_work_rules(&self.previous.order),
            "changed work rules",
        )?;
        self.table = Some(table);
        nacre_rules::verify_reward_table(&visits.read(objects, 33, next.reward_table)?)?;
        TokenizerBundle::decode_exact(&visits.read(objects, 34, next.tokenizer)?)?;
        self.scorer = Some(ScorerBundle::decode_exact(&visits.read(
            objects,
            36,
            next.scorer,
        )?)?);
        let formats = Formats::decode_exact(&visits.read(objects, 42, next.formats)?)?;
        // A founding network keeps the founding revision's selectors.
        let selectors = if self.previous.table.is_founding() {
            [nacre_rules::FOUNDING_FORMAT_VERSION; 16]
        } else {
            FORMAT_VERSIONS
        };
        require(
            formats.vm.is_none()
                && formats.retirement.is_none()
                && formats.catalog().iter().map(|f| f.version).eq(selectors),
            "predecessor format selectors",
        )?;
        if self.selection.registry().is_some() {
            bridge::check_formats(
                &formats,
                self.prepared_pin
                    .ok_or(Failure::Invalid("missing prepared definition"))?,
            )?;
        }
        self.formats = Some(formats);
        document(&visits.read(objects, 43, next.spec_hash)?)?;
        if let Some(id) = self.proposal.artifact {
            let data = visits.read(objects, 45, id)?;
            let m = Migration::decode_exact(&data)?;
            check_migration_contract(&m, self.proposal.base)?;
            self.migration = Some(m);
            let predecessor = self
                .env
                .store
                .read_manifest(self.parent_model)
                .map_err(|error| self.env.store_error(error))?;
            let (manifest, size) = objects.manifest(
                self.migration.as_ref().unwrap().candidate,
                &predecessor,
                visits,
            )?;
            let synthesized =
                verify_migration_inventory(&manifest, size, self.migration.as_ref().unwrap())?;
            self.manifest = Some((manifest, synthesized));
        }
        if let Some(id) = next.bridge {
            self.selection
                .evidence(&visits.read(objects, 73, id)?, next)?;
        }
        Ok(())
    }

    fn children(&mut self, visits: &mut MeteredSource<'_, '_>) -> Result<()> {
        let objects = &self.env.upgrade_objects;
        let mut pins = ARTIFACTS;
        pins.sort_unstable_by_key(|pin| pin.sha256);
        for pin in pins {
            visits.attempted.reads.charge_bytes(pin.length)?;
            let key = (35, pin.sha256);
            let notation = self.selection.registry().is_some() && pin.sha256 == ARTIFACTS[0].sha256;
            if self.env.tokenizer.is_none() {
                let meta = objects.verify_tokenizer_file(pin.sha256, |length| {
                    debit_inspection(visits.attempted.reads.inspection.as_ref(), length)
                })?;
                visits.attempted.detached.0.insert(key, meta);
            }
            visits.visit(key, pin.length)?;
            if notation {
                if let Some(tokenizer) = &self.env.tokenizer {
                    bridge::check_notation(tokenizer)?;
                } else {
                    objects.check_notation_copy(
                        pin.sha256,
                        &visits.attempted.detached.0[&key],
                        &mut visits.attempted.reads,
                    )?;
                }
            }
        }
        let scorer = self
            .scorer
            .as_ref()
            .ok_or(Failure::Invalid("missing scorer"))?;
        scorer.verify_tables(
            &visits.read(objects, 37, nacre_rules::COEFFICIENTS_HASH)?,
            &visits.read(objects, 38, scorer.inverse_root_id())?,
        )?;
        let formats = self
            .formats
            .as_ref()
            .ok_or(Failure::Invalid("missing formats"))?;
        let definitions: BTreeSet<_> = formats.catalog().iter().map(|f| f.definition).collect();
        let evidence = self.selection.approval.map(|pin| pin.evidence);
        if let Some(id) = evidence.filter(|id| *id != self.next.spec_hash) {
            document(&visits.read(objects, 43, id)?)?;
        }
        for id in definitions {
            document(&visits.read(objects, 44, id)?)?;
        }
        if let (Some(m), Some((manifest, synthesized))) = (&self.migration, &self.manifest) {
            document(&visits.read(objects, 46, m.transform)?)?;
            self.env.admit_loose_changes(
                manifest,
                manifest
                    .fields()
                    .iter()
                    .filter(|(id, _)| !synthesized.contains(*id))
                    .map(|(&id, &elements)| (id, elements)),
            )?;
            for (&id, &elements) in manifest
                .fields()
                .iter()
                .filter(|(id, _)| !synthesized.contains(*id))
            {
                let raw = visits.read(objects, 16, id)?;
                let chunk = Chunk::decode(&raw)?;
                chunk.verify(id, elements)?;
                nacre_store::validate_scored_bytes(chunk.data())?;
                self.env
                    .store
                    .put_chunk(id, elements, &chunk)
                    .map_err(|error| self.env.store_error(error))?;
            }
            self.env
                .store
                .put_manifest(manifest)
                .map_err(|error| self.env.store_error(error))?;
        }
        self.children_checked = true;
        Ok(())
    }
}

fn verify_migration_inventory(
    manifest: &Manifest,
    bytes: u64,
    migration: &Migration,
) -> Result<BTreeSet<Hash>> {
    // The store index includes physical and synthesized references. Their
    // widths are already unambiguous. Mapping zero stages physical chunks.
    let mut zero_by_size = BTreeMap::new();
    let mut synthesized = BTreeSet::new();
    for (&id, &elements) in manifest.fields() {
        let zero = match zero_by_size.entry(elements) {
            std::collections::btree_map::Entry::Occupied(entry) => *entry.get(),
            std::collections::btree_map::Entry::Vacant(entry) => {
                *entry.insert(nacre_store::zero_hash(elements)?)
            }
        };
        if zero == id {
            synthesized.insert(id);
        }
    }
    let physical = || {
        manifest
            .fields()
            .iter()
            .filter(|(id, _)| !synthesized.contains(*id))
    };
    let root = merkle_root_iter(physical().map(|(id, elements)| {
        let mut row = [0; 36];
        row[..32].copy_from_slice(id);
        row[32..].copy_from_slice(&((4 * elements) as u32).to_le_bytes());
        row
    }));
    let (bytes, parts) = physical().try_fold(
        (bytes, bytes.div_ceil(PART)),
        |(bytes, parts), (_, elements)| {
            let raw = (4 * elements) as u64;
            let length = 2 + nacre_codec::VarU64(raw).encode_to_vec().len() as u64 + raw;
            let bytes = bytes.checked_add(length).ok_or(crate::ARITHMETIC)?;
            let parts = parts
                .checked_add(length.div_ceil(PART))
                .ok_or(crate::ARITHMETIC)?;
            Ok::<_, Error>((bytes, parts))
        },
    )?;
    require(
        root == migration.inventory
            && bytes == migration.staging_bytes
            && parts == migration.staging_parts,
        "migration inventory",
    )?;
    Ok(synthesized)
}

impl Environment {
    fn check_tokenizer_file(&self, id: Hash, charge: impl FnOnce(u64) -> Result<()>) -> Result<()> {
        // The public decoder was constructed from all three verified files.
        // The fixture decoder relies on separately staged raw files.
        if self.tokenizer.is_none() {
            self.upgrade_objects.verify_tokenizer_file(id, charge)?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn stage_and_post<D: Clone>(
        &self,
        order: &BlockHistory,
        baseline: &Snapshot<D>,
        action_ledger: &Ledger,
        proposal: &Proposal,
        source: &mut impl CatalogSource,
        attempted: &mut Attempted,
        catalogs: &Catalogs,
        book: &mut Book,
    ) -> Result<()> {
        let stage = self.consume_proposal(baseline, proposal, source, attempted, catalogs)?;
        #[cfg(test)]
        replay::callback_tests::at_read("proposal model pin")?;
        let pinned = self
            .store
            .pin(&baseline.release, |_| Ok(()))
            .map_err(|error| self.store_error(error))?;
        let old = pinned.manifest();
        if let Some(preflight) = stage.preflight(order, baseline, action_ledger, old, source)? {
            let candidate = stage.candidate.as_ref().expect("migration candidate");
            // A founding migration posts only with at most four uncovered
            // permanent tests on its candidate.
            if baseline.rules.table.is_founding() {
                require(
                    super::safety::roster::migration_prefix_ok(action_ledger, candidate)?,
                    "migration coverage shortfall",
                )?;
            }
            // Worst panels and four candidate tests, as at measurement.
            let safety = baseline.exams.active().is_safety();
            preflight.check(nacre_rules::capacity::MigrationWork::posting_priced(
                items::panel_price(old.config(), safety)?,
                items::panel_price(candidate.config(), safety)?,
                preflight.charge.positions()?,
            )?)?;
        }
        book.post(proposal, stage, &baseline.rules.order)
    }

    fn reuse_proposal<D>(
        &self,
        p: &Snapshot<D>,
        proposal: &Proposal,
        live: &Live,
        source: &mut impl CatalogSource,
    ) -> Result<Staged<D>> {
        let cached = &live.completion;
        require(
            live.row.id == proposal.hash()
                && cached.definition.hash() == proposal.successor
                && cached.definition.predecessor == proposal.base
                && cached.prior_pins == p.exams.active().pins(),
            "checked proposal binding",
        )?;
        let mut attempted = Attempted::with_reads(&p.rules.order, None);
        let mut remaining = attempted.caps;
        for &key @ (kind, id) in cached.order.iter() {
            let length = live.inventory[&key];
            if catalog_kind(kind).is_none() {
                attempted.reads.charge_bytes(length)?;
            }
            match kind {
                24..=30 => {
                    let kind = catalog_kind(kind).expect("catalog kind");
                    check_catalog_object(
                        source,
                        ObjectKey::new(kind, id),
                        length,
                        &mut attempted.reads,
                    )?;
                }
                32 if id == p.rules.terms.hash() => {
                    require(
                        length == p.rules.table.encode_to_vec().len() as u64,
                        "staged parameter length",
                    )?;
                }
                35 => self
                    .check_tokenizer_file(id, |length| Ok(source.charge_detached_read(length)?))?,
                _ => self
                    .upgrade_objects
                    .check_available_with(key, length, |length| {
                        Ok(source.charge_detached_read(length)?)
                    })?,
            }
            require(remaining.charge(length), "proposal staging cap")?;
            attempted.add(key, length)?;
        }
        let next = &cached.definition;
        if cached.registry.is_some() && !cached.supported {
            return Err(Failure::Unsupported);
        }
        let catalog = p.exams.active().reuse(
            cached.catalog.completion()?,
            CatalogPins {
                pool: next.pool,
                suites: next.guards,
                tokenizer: next.tokenizer,
            },
        )?;
        if let Some(model) = &cached.candidate {
            check_comparison_support(model, self.tokenizer.as_deref())?;
            self.admit_loose_changes(model, live.migration_fields())?;
            for (id, elements) in live.migration_fields() {
                if !self.store.loose_field_present(id, elements)? {
                    let raw = self
                        .upgrade_objects
                        .read_authenticated((16, id), &mut StagingReads::default())?
                        .0
                        .admit(|_| Ok(()))?;
                    self.store.put_chunk(id, elements, &Chunk::decode(&raw)?)?;
                }
            }
            if !self.store.manifest_reusable(model)? {
                self.store.put_manifest(model)?;
            }
        }
        Ok(Staged {
            definition: next.clone(),
            rules: Arc::clone(&cached.rules),
            catalog,
            candidate: cached.candidate.clone(),
            inventory: Arc::clone(&live.inventory),
            order: Arc::clone(&cached.order),
            prior_pins: cached.prior_pins,
            retained: Arc::clone(&cached.catalog),
            supported: cached.supported,
            registry: cached.registry.clone(),
            inherited: BTreeSet::new(),
        })
    }

    fn proposal_predecessor(
        &self,
        proposal: &Proposal,
        reads: &mut StagingReads,
        detached: Option<&mut DetachedInputs>,
    ) -> Result<RuleSet> {
        let key = (41, proposal.base);
        let (raw, meta) = self.upgrade_objects.read_authenticated(key, reads)?;
        if let Some(detached) = detached {
            detached.0.insert(key, meta);
        }
        Ok(RuleSet::decode_exact(&raw.admit(|_| Ok(()))?)?)
    }

    fn check_proposal_definitions<'a>(
        proposal: &Proposal,
        predecessor: &RuleSet,
        next: &RuleSet,
        book: &'a Book,
    ) -> Result<bridge::Selection<'a>> {
        require(
            next.formats == predecessor.formats
                && next.tokenizer == predecessor.tokenizer
                && next.scorer == predecessor.scorer
                && next.reward_table == predecessor.reward_table,
            "unsupported predecessor grammar",
        )?;
        proposal
            .check_successor(next)
            .map_err(|error| match error {
                Error::InvalidValue(reason) => Failure::Invalid(reason),
                other => Failure::Encoding(other),
            })?;
        let selection = bridge::Selection::from_predecessor(
            book.exam_definition.as_deref(),
            book.registry.as_deref(),
            proposal,
            predecessor,
            next,
        )?;
        if proposal.kind == ProposalKind::RuleData {
            require(
                next.parameters == predecessor.parameters,
                "membership parameter change",
            )?;
        }
        if proposal.kind == ProposalKind::Migration {
            require(
                next.pool == predecessor.pool && next.guards == predecessor.guards,
                "migration bridge",
            )?;
        }
        require(
            next.pool != predecessor.pool || next.guards == predecessor.guards,
            "pool suites",
        )?;
        Ok(selection)
    }

    pub fn prepare_catalog<D>(
        &self,
        proposal: &Proposal,
        source: &mut impl CatalogSource,
        catalogs: &mut Catalogs,
        book: &Book,
        active: &Catalog<D>,
        stage: CatalogStage<D>,
    ) {
        let memory = archive::CatalogMemory {
            base: catalogs.resident + self.store.replay_memory_usage(),
            available: catalogs.allowance.map_or_else(
                || self.capacity_source.memory(),
                capacity::MemoryAllowance::remaining,
            ),
        };
        let io = self.prepare_catalog_with(
            proposal,
            source,
            &mut catalogs.entries,
            &mut catalogs.speculative,
            book,
            active,
            stage,
            false,
            (memory, &mut catalogs.resident, &mut catalogs.capacity_wait),
        );
        if let Some(io) = io
            && !catalogs.speculative.exhausted
        {
            let id = proposal.hash();
            if self.recovering {
                catalogs.definition_io.entry(id).or_insert(io);
            } else {
                // Return the original error when replay reaches this action.
                // The ledger callback can only return a codec error.
                catalogs.deferred_io.entry(id).or_insert(io);
                catalogs.deferred.insert(id);
            }
        }
        if catalogs.speculative.exhausted {
            catalogs.deferred.insert(proposal.hash());
        }
    }

    pub fn complete_catalog<D>(
        &self,
        proposal: &Proposal,
        source: &mut impl CatalogSource,
        catalogs: &mut Catalogs,
        book: &Book,
        active: &Catalog<D>,
        stage: CatalogStage<D>,
    ) -> Result<()> {
        let memory = archive::CatalogMemory {
            base: catalogs.resident + self.store.replay_memory_usage(),
            available: catalogs.allowance.map_or_else(
                || self.capacity_source.memory(),
                capacity::MemoryAllowance::remaining,
            ),
        };
        let io = catalogs.deferred_io.remove(&proposal.hash()).or_else(|| {
            self.prepare_catalog_with(
                proposal,
                source,
                &mut catalogs.entries,
                &mut catalogs.reached,
                book,
                active,
                stage,
                true,
                (memory, &mut catalogs.resident, &mut catalogs.capacity_wait),
            )
        });
        catalogs.deferred.remove(&proposal.hash());
        match io {
            Some(error) => Err(error.downcast::<Failure>().unwrap_or_else(Failure::Io)),
            None => Ok(()),
        }
    }

    fn catalog_retry_io(error: Failure) -> Option<io::Error> {
        match error {
            error @ (Failure::Io(_)
            | Failure::DiskShortage { .. }
            | Failure::CapacityPending(_)
            | Failure::StagingCapacity(_)) => Some(reservation_io(error)),
            _ => None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn prepare_catalog_with<D>(
        &self,
        proposal: &Proposal,
        source: &mut impl CatalogSource,
        entries: &mut BTreeMap<CatalogCacheKey, Arc<CatalogReuse>>,
        reads: &mut StagingReads,
        book: &Book,
        active: &Catalog<D>,
        stage: CatalogStage<D>,
        reached: bool,
        (memory, resident, capacity_wait): (
            archive::CatalogMemory,
            &mut u128,
            &mut Option<Failure>,
        ),
    ) -> Option<std::io::Error> {
        reads.exhausted = false;
        let mut definitions = || -> Result<_> {
            reads.memory =
                Some(capacity::MemoryAllowance::new(memory.available).reserve(memory.base)?);
            let predecessor = self.proposal_predecessor(proposal, reads, None)?;
            let next = RuleSet::decode_exact(
                &self
                    .upgrade_objects
                    .read_authenticated((41, proposal.successor), reads)?
                    .0
                    .admit(|_| Ok(()))?,
            )?;
            let selection = Self::check_proposal_definitions(proposal, &predecessor, &next, book)?;
            Ok((next, selection))
        };
        let (next, selection) = match definitions() {
            Ok(next) => next,
            Err(error) => return Self::catalog_retry_io(self.input_error(error)),
        };
        let prior = active.pins();
        let pins = catalog_pins(&next);
        let key = catalog_key(&next, prior);
        if let std::collections::btree_map::Entry::Vacant(entry) = entries.entry(key) {
            let mut allocated = 0;
            let mut refused = None;
            let checked = (|| {
                // A verified bridge preserves every stored catalog edge.
                // Reuse the checked predecessor traversal and authenticate
                // the new Pool at its charged visit in consume_proposal.
                if (prior == pins || selection.approval.is_some())
                    && let Some(known) = &book.active_catalog
                {
                    return Arc::clone(known);
                }
                if let Some(known) = book.live.values().find_map(|live| {
                    let prior = &live.completion;
                    (catalog_key(&prior.definition, prior.prior_pins) == key)
                        .then(|| Arc::clone(&prior.catalog))
                }) {
                    return known;
                }
                let objects = &self.upgrade_objects;
                let mut checked = None;
                let mut catalog_memory = 0;
                let mut record = |output: &mut dyn Write| -> Result<()> {
                    output.write_all(&1u16.to_le_bytes())?;
                    for id in [key.0, key.1, key.2, key.3, key.4] {
                        output.write_all(&id)?;
                    }
                    let mut recording = CatalogRecording {
                        policy1: book.catalog_policy(&selection, active),
                        source,
                        visits: Vec::new(),
                        next: None,
                        reads,
                        output,
                        memory,
                        demand: archive::CatalogDemand::default(),
                        capacity_wait: &mut refused,
                    };
                    let result = stage(pins, self, &mut recording).map_err(|error| {
                        match Failure::from(error) {
                            Failure::Io(error) => {
                                error.downcast::<Failure>().unwrap_or_else(Failure::Io)
                            }
                            other => other,
                        }
                    });
                    catalog_memory = recording.demand.memory();
                    let next = recording.next;
                    let visits = recording.visits;
                    let structure = result
                        .map(|catalog| {
                            let completion = catalog.completion();
                            (catalog, completion)
                        })
                        .map_err(|error| CatalogFailure {
                            next,
                            unavailable: matches!(
                                error,
                                Failure::Pending
                                    | Failure::DiskShortage { .. }
                                    | Failure::CapacityPending(_)
                                    | Failure::StagingCapacity(_)
                                    | Failure::Io(_)
                            ),
                            io: Self::catalog_retry_io(self.input_error(error)).map(Arc::new),
                        });
                    let successful = structure.is_ok();
                    let write_result = match &structure {
                        Ok((catalog, _)) => (|| -> std::io::Result<()> {
                            if pins != prior {
                                for (family, old, new) in active.difference(catalog) {
                                    output.write_all(&[2])?;
                                    output.write_all(&family)?;
                                    for member in [old, new] {
                                        output.write_all(&[u8::from(member.is_some())])?;
                                        if let Some(member) = member {
                                            output.write_all(&[member.kind])?;
                                            output.write_all(&member.problem)?;
                                        }
                                    }
                                }
                            }
                            output.write_all(&[5])
                        })(),
                        Err(_) => Ok(()),
                    };
                    checked = Some(CatalogReuse {
                        structure: structure.map(|(_, completion)| completion),
                        visits: Arc::new(visits),
                        rebound_pool: None,
                    });
                    write_result?;
                    // Failed traversals are needed only in this replay. Leave
                    // the originals on disk and discard the temporary transcript.
                    require(successful, "incomplete catalog transcript")
                };
                let written = if objects.usage.is_some() {
                    objects.write(
                        &objects.catalog_path(key),
                        CATALOG_TRANSCRIPT_HEADER + 1,
                        record,
                    )
                } else if let Some(measurement) = &objects.measurement {
                    let mut length = TranscriptLength::default();
                    let written = record(&mut length);
                    let mut demand = measurement
                        .lock()
                        .expect("catalog transcript measurement lock");
                    demand.catalog_memory = demand.catalog_memory.max(catalog_memory);
                    if written.is_ok() {
                        let dest = objects.catalog_path(key);
                        if let Some(size) = demand.retained.get_mut(&dest) {
                            *size = (*size).max(length.0);
                            demand.temporary = demand.temporary.max(length.0);
                        } else {
                            demand.retained.insert(dest, length.0);
                        }
                    } else {
                        demand.temporary = demand.temporary.max(length.0);
                    }
                    written
                } else {
                    record(&mut std::io::sink())
                };
                let write_failed = written.is_err();
                let write_io = written.err().and_then(Self::catalog_retry_io).map(Arc::new);
                allocated = catalog_memory;
                let mut checked = checked.unwrap_or_else(|| CatalogReuse {
                    structure: Err(CatalogFailure {
                        next: Some(ObjectKey::new(nacre_exam::ObjectKind::Suites, pins.suites)),
                        unavailable: true,
                        io: None,
                    }),
                    visits: Arc::default(),
                    rebound_pool: None,
                });
                if write_failed && checked.structure.is_ok() {
                    checked.structure = Err(CatalogFailure {
                        next: None,
                        unavailable: true,
                        io: write_io,
                    });
                } else if let Err(failure) = &mut checked.structure
                    && failure.io.is_none()
                {
                    failure.io = write_io;
                }
                Arc::new(checked)
            })();
            if refused.is_some() {
                if reached {
                    *capacity_wait = refused;
                } else {
                    reads.exhausted = true;
                }
            } else if reached || !reads.exhausted {
                *resident = resident.saturating_add(allocated);
                entry.insert(checked);
            }
        }
        // The posting callback consumes the cached result in dependency order.
        // An earlier rejected dependency takes precedence over a later read.
        None
    }

    /// Stage and check one proposal's closure without posting it.
    pub fn stage_proposal<D: Clone>(
        &self,
        p: &Snapshot<D>,
        proposal: &Proposal,
        source: &mut impl CatalogSource,
        attempted: &mut Attempted,
    ) -> Result<Staged<D>> {
        let memory = capacity::MemoryAllowance::sample(self.capacity_source.as_ref())?;
        let mut catalogs = Catalogs::with_reads(&p.rules.order, None).with_memory(memory);
        self.prepare_catalog(
            proposal,
            source,
            &mut catalogs,
            &p.upgrades,
            p.exams.active(),
            p.catalog_stage,
        );
        if catalogs.needs_preparation(proposal) {
            self.complete_catalog(
                proposal,
                source,
                &mut catalogs,
                &p.upgrades,
                p.exams.active(),
                p.catalog_stage,
            )?;
        }
        let staged = self.consume_proposal(p, proposal, source, attempted, &catalogs);
        catalogs.check_capacity()?;
        staged.map_err(|error| self.input_error(error))
    }

    pub(super) fn consume_proposal<D: Clone>(
        &self,
        p: &Snapshot<D>,
        proposal: &Proposal,
        source: &mut impl CatalogSource,
        attempted: &mut Attempted,
        catalogs: &Catalogs,
    ) -> Result<Staged<D>> {
        attempted.reads.memory = catalogs
            .allowance
            .map(|memory| memory.reserve(catalogs.resident + self.store.replay_memory_usage()))
            .transpose()?;
        let mut inventory = Inventory::new();
        let mut order = Vec::new();
        let mut remaining = attempted.caps;
        let mut visits = MeteredSource {
            attempted,
            inventory: &mut inventory,
            order: &mut order,
            remaining: &mut remaining,
        };
        let predecessor = self.proposal_predecessor(
            proposal,
            &mut visits.attempted.reads,
            Some(&mut visits.attempted.detached),
        )?;
        let next =
            RuleSet::decode_exact(&visits.read(&self.upgrade_objects, 41, proposal.successor)?)?;
        let selection =
            Self::check_proposal_definitions(proposal, &predecessor, &next, &p.upgrades)?;
        let prior_pins = p.exams.active().pins();
        if selection.registry().is_some() {
            require(
                catalog_pins(&predecessor) == prior_pins
                    && predecessor.parameters == p.rules.table.hash(),
                "exam bridge active predecessor",
            )?;
        }
        let prepared_pin = p
            .upgrades
            .exam_definition
            .as_ref()
            .map(|definition| definition.formats);
        let mut dependencies = Dependencies {
            env: self,
            previous: &p.rules,
            parent_model: p.release.point.model,
            proposal,
            next: next.clone(),
            selection,
            prepared_pin,
            table: None,
            layout_table: None,
            scorer: None,
            formats: None,
            migration: None,
            manifest: None,
            children_checked: false,
        };
        let retained = catalogs
            .entries
            .get(&catalog_key(&next, prior_pins))
            .ok_or(Failure::Pending)?;
        let unavailable = retained
            .structure
            .as_ref()
            .err()
            .and_then(|failure| failure.next);
        let steps = retained
            .visits()
            .map(|object| (object.key, Some(object.bytes)))
            .chain(unavailable.map(|key| (key, None)));
        let active = dependencies.selection.registry().is_some();
        let stored_reuse = dependencies.selection.approval.is_some();
        let mut suites = None;
        let mut checked_pool = None;
        let mut rebound_pool = None;
        for (key, bytes) in steps {
            // Merge the already checked catalog frontiers with the other
            // typed dependencies. A failed or missing catalog step still
            // has a place in this order.
            let kind = key.kind as u8;
            if kind <= 28 && dependencies.table.is_none() {
                dependencies.direct(&mut visits)?;
            }
            if kind <= 27 && !dependencies.children_checked {
                dependencies.children(&mut visits)?;
            }
            let Some(length) = bytes else { break };
            if active && matches!(kind, 29 | 30) {
                let id = if kind == 29 { next.guards } else { next.pool };
                let requested = ObjectKey::new(key.kind, id);
                let copy = visits.catalog_copy(source, requested)?;
                let actual = copy.length(requested)?;
                if key == requested {
                    require(length == actual, "ambiguous staged length")?;
                }
                visits.visit((kind, id), actual)?;
                if kind == 29 {
                    suites = Some(copy);
                } else {
                    if key != requested {
                        let object = StagedObject {
                            key: requested,
                            bytes: actual,
                            parts: actual.div_ceil(PART),
                        };
                        if let Some(raw) = copy.raw() {
                            source.retain(object, raw)?;
                        } else {
                            source.admit(object)?;
                        }
                    }
                    let old = if stored_reuse && dependencies.selection.prior_registry.is_some() {
                        Some(
                            visits
                                .catalog_copy(source, ObjectKey::new(key.kind, predecessor.pool))?,
                        )
                    } else {
                        None
                    };
                    let raw = copy.raw().ok_or(Failure::Invalid("staged Pool length"))?;
                    let suites = suites
                        .as_ref()
                        .and_then(CatalogCopy::raw)
                        .ok_or(Failure::Invalid("staged Suites length"))?;
                    checked_pool = Some(dependencies.selection.check_pool(
                        raw,
                        suites,
                        predecessor.pool,
                        old.as_ref().and_then(CatalogCopy::raw),
                    )?);
                    if stored_reuse
                        && let Some(policy) = p
                            .upgrades
                            .catalog_policy(&dependencies.selection, p.exams.active())
                    {
                        rebound_pool = Some(p.exams.active().rebind_policy1(
                            catalog_pins(&next),
                            raw,
                            suites,
                            policy,
                        )?);
                    }
                }
                continue;
            }
            check_catalog_object(source, key, length, &mut visits.attempted.reads)?;
            visits.visit((kind, key.id), length)?;
        }
        let catalog = match rebound_pool {
            Some(catalog) => catalog,
            None => p.exams.active().reuse(
                retained.completion()?,
                if stored_reuse {
                    prior_pins
                } else {
                    catalog_pins(&next)
                },
            )?,
        };
        require(dependencies.children_checked, "missing catalog frontiers")?;
        let table = dependencies.table.expect("checked parameters");
        // A founding network keeps its reward table and every founding term
        // (16 Founding catalog); a change refuses the posting.
        if p.rules.table.is_founding() {
            nacre_rules::check_founding_rules((&predecessor, &p.rules.table), (&next, &table))
                .map_err(|_| Failure::Invalid("immutable founding term"))?;
        }
        let candidate = dependencies
            .manifest
            .map(|(manifest, _)| Arc::new(manifest));
        if let Some(model) = &candidate {
            check_comparison_support(model, self.tokenizer.as_deref())?;
        }
        let parameters_supported = keeps_founding_terms(&p.rules.table, &table)
            && table.rows().iter().all(|row| {
                let name = row.name.as_str();
                p.rules.table.value(row.file, name) == Some(row.value)
                    || supported_parameter(row.file, name)
                    || (stored_reuse
                        && matches!((row.file, name), (5, "OutcomeEnabled") | (6, "Version")))
            });
        let formats = dependencies.formats.expect("checked formats");
        let mut rules = if active {
            let pool = checked_pool.ok_or(Failure::Invalid("missing checked outcome Pool"))?;
            let order = OrderParameters::from_verified_rules(
                crate::parameters::profile::HistoricalDefinitions {
                    installed: proposal.successor,
                    rules: &next,
                    formats: &formats,
                    prepared_pin: prepared_pin
                        .ok_or(Failure::Invalid("missing prepared definition"))?,
                    table: &table,
                    pool,
                },
            )?;
            let terms = if parameters_supported {
                SettlementParameters::from_checked_table(&table.encode_to_vec())?
            } else {
                p.rules.terms
            };
            let layout = dependencies
                .layout_table
                .expect("checked active layout terms");
            let mut rules = Rules::project(&layout, Some(terms))?;
            rules.order = order;
            rules.table = table;
            rules
        } else if p.rules.table.is_founding() {
            Rules::project_founding(&table, (!parameters_supported).then_some(p.rules.terms))?
        } else {
            Rules::project(&table, (!parameters_supported).then_some(p.rules.terms))?
        };
        rules.documents = Some((next.clone(), formats));
        let supported = parameters_supported && catalog.pins() == catalog_pins(&next);
        let retained = if stored_reuse && catalog.pins() == catalog_pins(&next) {
            let bytes = inventory[&(ObjectKind::Pool as u8, next.pool)];
            Arc::new(CatalogReuse {
                structure: Ok(catalog.completion()),
                visits: Arc::clone(&retained.visits),
                rebound_pool: Some(StagedObject {
                    key: ObjectKey::new(ObjectKind::Pool, next.pool),
                    bytes,
                    parts: bytes.div_ceil(PART),
                }),
            })
        } else {
            Arc::clone(retained)
        };
        let rules = Arc::new(rules);
        let inherited = inventory
            .keys()
            .copied()
            .filter(|&(kind, id)| match kind {
                32 => id == predecessor.parameters,
                33..=38 | 42 | 44 => true, // These commitments must match the predecessor.
                43 => id == predecessor.spec_hash,
                _ => false,
            })
            .collect();
        Ok(Staged {
            definition: next,
            rules,
            catalog,
            candidate,
            inventory: Arc::new(inventory),
            order: order.into(),
            prior_pins,
            retained,
            supported,
            registry: dependencies.selection.registry().cloned().map(Arc::new),
            inherited,
        })
    }
}

fn catalog_pins(definition: &RuleSet) -> CatalogPins {
    CatalogPins {
        pool: definition.pool,
        suites: definition.guards,
        tokenizer: definition.tokenizer,
    }
}

fn catalog_key(next: &RuleSet, prior: CatalogPins) -> CatalogCacheKey {
    (
        next.predecessor,
        prior.pool,
        next.pool,
        next.guards,
        next.tokenizer,
    )
}

/// A successor table under the predecessor's schema: a founding network
/// stages only the founding schema (16 Founding catalog); the founding
/// terms are compared separately.
fn successor_table(previous: &ParameterTable, raw: &[u8]) -> Result<ParameterTable> {
    Ok(if previous.is_founding() {
        ParameterTable::decode_founding(raw)?
    } else {
        ParameterTable::decode_exact(raw)?
    })
}

/// The order projection of a successor table under the predecessor's
/// schema.
fn successor_order(previous: &ParameterTable, table: &ParameterTable) -> Result<OrderParameters> {
    Ok(if previous.is_founding() {
        OrderParameters::from_founding(table)?
    } else {
        OrderParameters::from_table(table)?
    })
}

/// A proposal can neither introduce nor drop the founding safety profile,
/// nor change any founding term (16 Founding catalog). Plain tables carry
/// no vesting or money row.
fn keeps_founding_terms(current: &ParameterTable, next: &ParameterTable) -> bool {
    nacre_rules::check_founding_successor(current, next).is_ok()
}

#[cfg(test)]
#[test]
fn upgrades_keep_the_founding_terms() {
    use nacre_rules::SafetyMoney;
    let prepared = ParameterTable::default();
    let founding = ParameterTable::founding(SafetyMoney::default()).unwrap();
    // Money other than the bound values is no founding table at all.
    assert!(
        ParameterTable::founding(SafetyMoney {
            fund_bps: 101,
            ..SafetyMoney::default()
        })
        .is_err()
    );
    // A changed fixed founding date is a valid table but no successor.
    let other = founding
        .with_values(&[(7, "Maturity", 101), (6, "Retain", 200)])
        .unwrap();
    assert!(keeps_founding_terms(&prepared, &prepared));
    assert!(keeps_founding_terms(&prepared, &ParameterTable::active()));
    assert!(keeps_founding_terms(&founding, &founding));
    for (current, next) in [
        (&prepared, &founding),
        (&founding, &prepared),
        (&founding, &other),
    ] {
        assert!(!keeps_founding_terms(current, next));
    }
    assert!(!supported_parameter(7, "AuthorVesting"));
}

fn supported_parameter(file: u8, name: &str) -> bool {
    match file {
        6 => matches!(
            name,
            "Retain"
                | "SamplePairs"
                | "SampleNumerator"
                | "SampleDenominator"
                | "SampleMin"
                | "Floor"
                | "TargetMax"
                | "InitialTarget"
        ),
        7 => matches!(
            name,
            "Maturity"
                | "BaseMin"
                | "BaseMax"
                | "FeeTarget"
                | "FeeLimit"
                | "Adjustment"
                | "ScoreBond"
                | "BondFactor"
                | "ReporterNumerator"
                | "ReporterDenominator"
                | "CommitBase"
                | "CommitUse"
                | "CommitStructure"
                | "FreeTrial"
        ),
        10 => matches!(name, "StageBytes" | "StageObjects" | "StageParts"),
        _ => false,
    }
}

impl<D: Clone> Staged<D> {
    #[cfg(test)]
    pub fn visits(&self) -> impl Iterator<Item = (Key, u64)> + '_ {
        self.order.iter().map(|&key| (key, self.inventory[&key]))
    }
    pub fn check_support(&self) -> Result<()> {
        if self.supported {
            Ok(())
        } else {
            Err(Failure::Unsupported)
        }
    }

    fn preflight(
        &self,
        order: &BlockHistory,
        p: &Snapshot<D>,
        ledger: &Ledger,
        old: &Manifest,
        source: &mut impl CatalogSource,
    ) -> Result<Option<MigrationPreflight>> {
        let next = &self.rules.order;
        let height = order.height().checked_add(1).ok_or(crate::ARITHMETIC)?;
        check_successor_deadlines(next, height)?;
        let base = p.ledger.state().base_rate;
        let q = order.last_target();
        require(
            (next.value(7, "BaseMin")..=next.value(7, "BaseMax")).contains(&base)
                && (next.get("Floor")..=next.get("TargetMax")).contains(&q)
                && (p.ledger.improvements() > 0
                    || (next.get("Floor")..=next.get("TargetMax"))
                        .contains(&next.get("InitialTarget"))),
            "successor bounds",
        )?;
        if self.catalog.pins() != p.exams.active().pins() {
            p.exams.check_base(&self.catalog, source)?;
        }
        let capacity = p.capacity.exponents();
        if ledger.promised_bounty_work(height)? != 0 {
            require(bounty::reveal_fits(next), "historical bounty filing units")?;
        }
        if ledger.outstanding_bounty_settlements() != 0 {
            require(
                bounty::settlement_fits(&p.rules.order, next),
                "historical bounty settlement filing units",
            )?;
        }
        if let Some(protected) = service::protected_at(&p.service_history, ledger)? {
            protected.check(p.service_price(&self.rules)?, capacity, &self.rules)?;
            require(
                filing_fits(next, "LargeTxBytes", 196_608, protected.filing_units),
                "historical service filing units",
            )?;
            if self.candidate.is_some() {
                protected.check(p.service_price(&p.rules)?, capacity, &p.rules)?;
            }
        }
        let (parent_schedule, successor_schedule) = outcome_schedules(
            p.exams.active().policy1().map(Policy1::registry),
            p.upgrades.outcome().terms(),
            self.catalog.policy1().map(Policy1::registry),
        )?;
        let Some(candidate) = &self.candidate else {
            // The old layout under the successor rules and schedule.
            forward_room(old, p, &self.rules, successor_schedule.as_ref(), 0, 0)?;
            return Ok(None);
        };
        require(
            candidate.config().profile == old.config().profile
                && candidate.format() == old.format(),
            "migration comparison profile",
        )?;
        // A bonded migration sibling can be challenged in this transition
        // height. Its enclosing filing must fit both rule sets.
        let origin = &p.rules.order;
        require(
            filing_fits(next, "LargeTxBytes", 196_608, filing_units(origin)),
            "migration score filing units",
        )?;
        let one = super::Exponents::default();
        let predecessor = p.rules.order.capacity().chunk_limits(one);
        let successor = self.rules.order.capacity().chunk_limits(one);
        let max = BudgetLimits {
            positions: predecessor.positions.min(successor.positions),
            bytes: predecessor.bytes.min(successor.bytes),
        };
        let charge = ChargePlan::preflight_migration(old, candidate, max)?.charge();
        let positions = charge.positions()?;
        // Both layouts under the predecessor rules price the parent's checked
        // schedule. The candidate under the successor rules prices the
        // schedule the successful outcome would install.
        let (parent, successor) = (parent_schedule.as_ref(), successor_schedule.as_ref());
        let forward_room = forward_room(old, p, &p.rules, parent, positions, charge.bytes)?
            .min(forward_room(
                candidate,
                p,
                &p.rules,
                parent,
                positions,
                charge.bytes,
            )?)
            .min(forward_room(
                candidate,
                p,
                &self.rules,
                successor,
                positions,
                charge.bytes,
            )?);
        Ok(Some(MigrationPreflight {
            charge,
            forward_room,
            one_unit: p
                .rules
                .terms
                .mining
                .unbonded_budget
                .min(self.rules.terms.mining.unbonded_budget),
        }))
    }
}

fn migration_pair_work(
    safety: bool,
    [before, after]: [&Manifest; 2],
    jobs: &[scoring::Job],
) -> Result<[u128; 2]> {
    Ok([
        items::panel_cost(before, jobs, safety)?,
        items::panel_cost(after, jobs, safety)?,
    ])
}

#[cfg(test)]
#[test]
fn measured_migration_prices_safety_on_both_layouts() {
    let model = Manifest::genesis(nacre_model::Profile::Nacre).unwrap();
    let models = [&model, &model];
    let pair = |safety| {
        migration_pair_work(safety, models, &[])
            .unwrap()
            .iter()
            .sum::<u128>()
    };
    assert_eq!(pair(true) - pair(false), 14_747_089_272_832);
}

fn check_successor_deadlines(rules: &OrderParameters, height: u64) -> Result<()> {
    let landing = u128::from(height) + u128::from(rules.get("TrialBlocks"));
    require(
        landing + rules.value(7, "Maturity") <= u128::from(u64::MAX),
        "successor deadline",
    )
}

pub(super) fn filing_fits(
    rules: &OrderParameters,
    byte_limit: &str,
    signed_bytes: u128,
    units: u128,
) -> bool {
    let capacity = rules.capacity();
    let wire = capacity.wire_limits(super::Exponents::default(), []);
    // Include the block body framing and room for the transition hash.
    let Some(body_bytes) = signed_bytes.checked_add(2 + 5 + Hash::MIN_ENCODED_LEN as u128) else {
        return false;
    };
    rules.get("BlockTx") >= 1
        && signed_bytes <= rules.value(8, byte_limit)
        && body_bytes <= wire.body
        && capacity
            .header_bytes
            .checked_add(body_bytes)
            .is_some_and(|block_bytes| block_bytes <= wire.block)
        && units <= filing_units(rules)
}

pub(super) fn filing_units(rules: &OrderParameters) -> u128 {
    rules.value(8, "TxUnits").min(rules.value(7, "FeeLimit"))
}

/// The parent's checked policy-1 schedule and the schedule a successful
/// outcome would install, from the parent's active registry, its checked
/// Plan and the staged registry. An active parent without a checked Plan
/// waits. Active to active, including an unchanged registry, carries the
/// checked Plan by `Plan::successor`; a first enablement installs the
/// initial Plan.
pub(super) fn outcome_schedules(
    active: Option<&Registry>,
    checked: Option<(&Registry, &Plan)>,
    next: Option<&Registry>,
) -> Result<(Option<Schedule>, Option<Schedule>)> {
    let parent = match active {
        Some(registry) => {
            // The clock and the catalog install the same registry together.
            let (installed, plan) = checked
                .filter(|(installed, _)| *installed == registry)
                .ok_or(Failure::Pending)?;
            Some((installed, plan))
        }
        None => None,
    };
    let parent_schedule = parent
        .map(|(registry, plan)| plan.schedule(registry))
        .transpose()?;
    let successor = next
        .map(|next| {
            let plan = match parent {
                Some((old, plan)) => plan.successor(old, next, true)?,
                None => Plan::initial(next),
            };
            plan.schedule(next)
        })
        .transpose()?;
    Ok((parent_schedule, successor))
}

pub(super) fn forward_room<D>(
    model: &Manifest,
    parent: &Snapshot<D>,
    rules: &Rules,
    schedule: Option<&Schedule>,
    positions: u128,
    bytes: u128,
) -> Result<u128> {
    use nacre_rules::capacity::{
        Maxima, PanelPrice, check_after_decay, check_forward_price, shortest_editable_field,
    };
    let exponents = parent.capacity.exponents();
    let capacity = rules.order.capacity();
    let price = parent.parent_delivery;
    let historical = parent.service_price(rules)?;
    let promised = parent.ledger.ledger().promised_bounty_work(
        parent
            .ledger
            .height()
            .checked_add(1)
            .ok_or(crate::ARITHMETIC)?,
    )?;
    let envelope = price.envelope(
        capacity.score_unit,
        exponents,
        exponents,
        historical,
        promised,
    )?;
    let limits = capacity.chunk_limits(exponents);
    let shortest = shortest_editable_field(model)?;
    let job = model
        .config()
        .service_work()
        .map_err(nacre_store::Error::from)?;
    let small = items::panel_price(model.config(), rules.terms.safety().is_some())?;
    check_after_decay(
        capacity,
        small,
        Maxima {
            service: if super::stable::protects_stable(rules) {
                historical.max(job)
            } else {
                job
            },
            job: price.job.max(small.single),
        },
        shortest,
        rules.limits.text_bytes,
    )
    .map_err(|_| Failure::Invalid("post-decay edit envelope"))?;
    let worst = if let Some(schedule) = schedule {
        let priced = price::ScheduledPrice::new(
            price::PriceTerms::from_table(&rules.table)?,
            model,
            schedule,
            exponents,
        )?;
        require(
            priced.limits(exponents, historical, promised)?.slots != 0,
            "scheduled comparison bytes",
        )?;
        PanelPrice::plain(priced.worst())
    } else {
        small
    };
    require(
        positions < limits.positions
            && bytes
                .checked_add(2 * shortest)
                .is_some_and(|total| total <= limits.bytes),
        "forward capacity",
    )?;
    check_forward_price(envelope.live, worst, job, price.maxima(historical))
        .map_err(|_| Failure::Invalid("forward capacity"))?;
    envelope
        .live
        .checked_sub(worst.forward(historical, job)?)
        .ok_or(Failure::Invalid("forward capacity"))
}

pub(super) fn signal_mask(anchor: &BTreeMap<u8, Hash>, current: &BTreeMap<u8, Hash>) -> u32 {
    current
        .iter()
        .filter(|(bit, id)| anchor.get(bit) == Some(*id))
        .fold(0, |mask, (&bit, _)| mask | (1 << bit))
}

pub(super) struct Activation<D> {
    pub transition: nacre_rules::Transition,
    pub selected: Option<Staged<D>>,
    pub panel: Option<Panel>,
    pub charge: nacre_store::Charge,
    /// The measured founding migration with its permanent-test tail.
    pub founding: Option<founding::Outcome>,
}

impl<D> Activation<D> {
    pub fn apply(
        &self,
        journal: &mut nacre_ledger::HeightJournal<'_>,
        upgrades: &mut Book,
        locked: Option<&Live>,
        rules: &Rules,
    ) -> Result<()> {
        if let Some(outcome) = &self.founding {
            founding::record(journal, outcome)?;
        }
        let height = journal.height();
        if let Some(locked) = locked {
            use nacre_rules::TransitionOutcome;
            let outcome = match self.transition.outcome {
                TransitionOutcome::Active => 0,
                TransitionOutcome::Failed => 1,
                TransitionOutcome::Rejected => 3,
            };
            upgrades.activate(locked, height, outcome);
        }
        upgrades.install_outcome(height, rules)
    }
}

pub(super) struct MigrationComparison<D> {
    pub draw: nacre_exam::Draw<D>,
    pub jobs: Vec<scoring::Job>,
    pub models: [Manifest; 2],
    pub charge: nacre_store::Charge,
    pub work: u128,
}

pub(super) struct Prepared<D> {
    pub prior: nacre_rules::Transition,
    pub successor: Option<Staged<D>>,
    pub comparison: Option<MigrationComparison<D>>,
}

impl<D> Prepared<D> {
    pub fn success(&self) -> Option<nacre_rules::Transition> {
        let next = self.successor.as_ref()?;
        let mut t = self.prior.clone();
        t.outcome = nacre_rules::TransitionOutcome::Active;
        t.rules = next.definition.hash();
        if let Some(candidate) = &next.candidate {
            t.model = candidate.model_hash();
            t.minimum = t.minimum.min(candidate.stats().parameters);
        }
        Some(t)
    }
}

impl Environment {
    #[cfg(test)]
    pub fn activation<D: Clone>(
        &self,
        order: &BlockHistory,
        p: &Snapshot<D>,
        net: Net,
        header: &BlockHeader,
        items: &mut Vec<body::Item>,
        source: &mut impl CatalogSource,
    ) -> Result<Option<Activation<D>>> {
        self.prepare_activation(order, p, net, source)?
            .map(|prepared| {
                self.complete_activation(p, header, migration::Rows::Prepared(items), prepared)
            })
            .transpose()
    }

    pub fn complete_activation<D>(
        &self,
        p: &Snapshot<D>,
        header: &BlockHeader,
        rows: migration::Rows<'_>,
        mut prepared: Prepared<D>,
    ) -> Result<Activation<D>> {
        let charge = prepared
            .comparison
            .as_ref()
            .map_or(Default::default(), |comparison| comparison.charge);
        let candidate = prepared
            .comparison
            .as_ref()
            .map(|comparison| comparison.models[1].clone());
        let panel = prepared
            .comparison
            .take()
            .map(|m| match rows {
                migration::Rows::Prepared(items) => Panel::migration(
                    &m.draw,
                    m.jobs,
                    Vec::from(m.models),
                    std::mem::take(items),
                    (header.item_count, header.item_root),
                    m.work,
                    self.tokenizer.as_deref(),
                ),
                migration::Rows::Wide(raw, envelope) if m.draw.is_safety() => {
                    Panel::safety_from_wire(
                        &m.draw,
                        m.jobs,
                        Vec::from(m.models),
                        raw,
                        envelope,
                        0,
                        m.work,
                        true,
                        self.tokenizer.as_deref(),
                    )
                }
                migration::Rows::Wide(raw, _) => Panel::active_migration(
                    &m.draw,
                    m.jobs,
                    m.models,
                    raw,
                    header,
                    m.work,
                    self.tokenizer.as_deref(),
                ),
            })
            .transpose()?;
        self.resolve_activation(p, prepared, panel, candidate.as_ref(), charge)
    }

    pub(super) fn resolve_activation<D>(
        &self,
        p: &Snapshot<D>,
        prepared: Prepared<D>,
        panel: Option<Panel>,
        candidate: Option<&Manifest>,
        charge: nacre_store::Charge,
    ) -> Result<Activation<D>> {
        // A founding migration also runs every uncovered permanent test on
        // the candidate against the parent roster.
        let founding = match (&panel, candidate) {
            (Some(pnl), Some(candidate)) if p.rules.table.is_founding() => {
                Some(super::safety::roster::measure_migration(
                    self,
                    p.ledger.ledger(),
                    candidate,
                    || pnl.migration_comparison(&p.rules.order),
                )?)
            }
            _ => None,
        };
        let passes = match &founding {
            Some(outcome) => matches!(outcome, founding::Outcome::Installed { .. }),
            None => panel
                .as_ref()
                .map_or(Ok(true), |pnl| pnl.migration_passes(&p.rules.order))?,
        };
        let success = if passes { prepared.success() } else { None };
        let selected = if success.is_some() {
            prepared.successor
        } else {
            None
        };
        Ok(Activation {
            transition: success.unwrap_or(prepared.prior),
            selected,
            panel,
            charge,
            founding,
        })
    }
}

impl Environment {
    pub fn prepare_activation<D: Clone>(
        &self,
        order: &BlockHistory,
        p: &Snapshot<D>,
        net: Net,
        source: &mut impl CatalogSource,
    ) -> Result<Option<Prepared<D>>> {
        use nacre_rules::{Transition, TransitionOutcome};
        let height = order.height().checked_add(1).ok_or(crate::ARITHMETIC)?;
        let rejected = order.rejection_at(height);
        let Some(live) = p.upgrades.due(height) else {
            if let Some(split) = rejected {
                // Synthetic replay fixtures can place a split without a voting history.
                #[cfg(any(test, feature = "fixture-replay"))]
                if self.tokenizer.is_none() {
                    return Ok(Some(Prepared {
                        prior: Transition {
                            proposal: split.proposal,
                            artifact: split.artifact,
                            outcome: TransitionOutcome::Rejected,
                            rules: order.active().rules,
                            model: p.release.point.model,
                            minimum: p.ledger.state().minimum,
                        },
                        successor: None,
                        comparison: None,
                    }));
                }
                let _ = split;
                return Err(Failure::Invalid("unscheduled rejection"));
            }
            return Ok(None);
        };
        let entry = p
            .ledger
            .ledger()
            .proposal(live.row.id)?
            .ok_or(Failure::Invalid("missing locked proposal"))?;
        let mut transition = Transition {
            proposal: live.row.id,
            artifact: entry.proposal.artifact,
            outcome: TransitionOutcome::Failed,
            rules: order.active().rules,
            model: p.release.point.model,
            minimum: p.ledger.state().minimum,
        };
        require(
            live.row.status == ProposalStatus::LockedIn
                && entry.principal == 0
                && entry.proposal.hash() == live.row.id
                && entry.proposal.base == transition.rules,
            "locked proposal state",
        )?;
        if let Some(split) = rejected {
            require(
                split.proposal == transition.proposal && split.artifact == transition.artifact,
                "wrong rejection proposal",
            )?;
            transition.outcome = TransitionOutcome::Rejected;
            return Ok(Some(Prepared {
                prior: transition,
                successor: None,
                comparison: None,
            }));
        }
        let mut baseline = p.clone();
        replay::retire_openings(
            &p.windows,
            p.ledger.ledger(),
            &p.openings,
            &mut baseline.exams,
            height,
        )?;
        let p = &baseline;
        let staged = self
            .reuse_proposal(p, &entry.proposal, live, source)
            .map_err(|error| self.input_error(error))?;
        staged.check_support()?;
        let model = self
            .store
            .pin(&p.release, |_| Ok(()))
            .map_err(|error| self.store_error(error))?;
        let old = model.manifest();
        let failed = || Prepared {
            prior: transition.clone(),
            successor: None,
            comparison: None,
        };
        let preflight = match staged.preflight(order, p, p.ledger.ledger(), old, source) {
            Ok(preflight) => preflight,
            Err(
                Failure::Invalid(_)
                | Failure::Exam(nacre_exam::Error::Invalid(_))
                | Failure::Model(nacre_store::Error::Limit(_)),
            ) => return Ok(Some(failed())),
            Err(error) => return Err(self.input_error(error)),
        };
        let comparison = if let Some(preflight) = preflight {
            let candidate = staged.candidate.as_ref().expect("migration candidate");
            // More than four uncovered permanent tests on the actual parent
            // fail the scheduled height without measurement.
            if p.rules.table.is_founding()
                && !super::safety::roster::migration_prefix_ok(p.ledger.ledger(), candidate)?
            {
                return Ok(Some(failed()));
            }
            let base = p.exams.active();
            let draw = migration::draw(base, net, live.row.id, order.tip_id())?;
            let jobs = super::items::stored_positions(&draw)
                .map(|pos| {
                    scoring::Job::load_from(&draw, pos, source, |k, o, s| {
                        base.load_problem(k, o, s)
                    })
                })
                .collect::<Result<Vec<_>>>()
                .map_err(|error| self.input_error(error))?;
            let panels = migration_pair_work(draw.is_safety(), [old, candidate], &jobs)?;
            // The actual panels and A per uncovered candidate test.
            let uncovered = if p.rules.table.is_founding() {
                super::safety::roster::migration_uncovered(p.ledger.ledger(), candidate)?
            } else {
                0
            };
            let measured = nacre_rules::capacity::MigrationWork::measured(
                panels,
                items::panel_price(candidate.config(), draw.is_safety())?,
                u128::from(uncovered),
                preflight.charge.positions()?,
            )?;
            let work = match preflight.check(measured) {
                Ok(work) => work,
                Err(Failure::Invalid(_)) => return Ok(Some(failed())),
                Err(error) => return Err(error),
            };
            Some(MigrationComparison {
                draw,
                jobs,
                models: [old.clone(), (**candidate).clone()],
                charge: preflight.charge,
                work,
            })
        } else {
            None
        };
        Ok(Some(Prepared {
            prior: transition,
            successor: Some(staged),
            comparison,
        }))
    }
}

pub(super) fn classify_posting(error: Failure) -> std::result::Result<bool, Error> {
    match error {
        Failure::Pending
        | Failure::CapacityPending(_)
        | Failure::DiskShortage { .. }
        | Failure::Io(_) => Err(Error::InvalidValue("missing-data")),
        Failure::Unsupported => Err(Error::InvalidValue("unsupported rules")),
        Failure::Invalid(CONSENSUS_STAGE_BLOCK)
        | Failure::Exam(nacre_exam::Error::Limit(CONSENSUS_STAGE_BLOCK)) => {
            Err(Error::InvalidValue(CONSENSUS_STAGE_BLOCK))
        }
        _ => Ok(false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cached_proposal_failure_keeps_a_measured_disk_shortage() {
        let retained = CatalogReuse {
            structure: Err(CatalogFailure {
                next: None,
                unavailable: true,
                io: Some(Arc::new(std::io::Error::other(Failure::DiskShortage {
                    required: 2,
                    available: 1,
                }))),
            }),
            visits: Arc::default(),
            rebound_pool: None,
        };
        for _ in 0..2 {
            let Err(Failure::Io(error)) = retained.completion() else {
                panic!("expected the original measurement failure");
            };
            assert!(matches!(
                error.downcast::<Failure>(),
                Ok(Failure::DiskShortage {
                    required: 2,
                    available: 1
                })
            ));
        }
    }

    struct Temp(PathBuf);

    impl Temp {
        fn new() -> Self {
            Self(std::env::temp_dir().join(format!(
                "nacre-proposal-reserve-{}-{}",
                std::process::id(),
                nacre_crypto::private_sample_word().unwrap(),
            )))
        }
    }

    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    // A Manifest uses the bound of its enclosing record.
    #[test]
    fn manifest_transport_uses_its_owner_bound() {
        let (_, bound) = context(17).unwrap();
        assert_eq!(transport_limit(17, bound), u64::MAX);
        let (_, chunk) = context(16).unwrap();
        assert_eq!(transport_limit(16, chunk), chunk);
    }

    // A staged manifest above the former ceiling waits for measured memory
    // instead of being refused by its length. The file is sparse.
    #[cfg(unix)]
    #[test]
    fn staged_manifest_above_old_ceiling_waits_for_memory() {
        let dir = Temp::new();
        let objects = Objects::open(&dir.0).unwrap();
        let id = [7; 32];
        File::create(objects.path((17, id)))
            .unwrap()
            .set_len((1 << 30) + 1)
            .unwrap();
        let predecessor = Manifest::genesis(nacre_model::Profile::NacreTiny).unwrap();
        let store = Store::open(dir.0.join("model")).unwrap();
        assert!(matches!(
            objects.recover_comparison_geometry(&store, &predecessor, id, Some(8 << 30)),
            Err(Failure::CapacityPending(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn proposal_transcript_requires_disk_measurement() {
        use super::super::archive::with_disk_sample;

        for size in [1, 0] {
            for errno in [5, 13, 23, 24] {
                let dir = Temp::new();
                let objects = Objects::open(&dir.0).unwrap();
                let path = objects.catalog_path(([1; 32], [2; 32], [3; 32], [4; 32], [5; 32]));
                // Cover refusal before creating the transcript and from Write
                // when the transcript grows beyond the initially reserved bytes.
                let result = with_disk_sample(
                    move |_, _| Err(std::io::Error::from_raw_os_error(errno).into()),
                    || objects.write(&path, size, |out| Ok(out.write_all(&[5])?)),
                );
                assert!(
                    matches!(result, Err(Failure::Io(error)) if error.raw_os_error() == Some(errno))
                );
                assert!(!path.exists());
                assert!(!objects.dir.join("pending").exists());
                assert_eq!(objects.usage(), (0, 0));
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn proposal_transcript_checks_disk_after_reclaiming_old_transcripts() {
        use super::super::archive::with_disk_sample;

        for (size, delta) in [(3, -1), (3, 0), (3, 1), (0, -1), (0, 0), (0, 1)] {
            let dir = Temp::new();
            let objects = Objects::open(&dir.0).unwrap();
            let old =
                [1, 2].map(|n| objects.catalog_path(([n; 32], [2; 32], [3; 32], [4; 32], [5; 32])));
            for path in &old {
                objects
                    .write(path, 3, |out| Ok(out.write_all(&[1, 2, 3])?))
                    .unwrap();
            }
            // Reopen to start with a fresh disk reservation and the existing staging inventory.
            let objects = Objects::open(&dir.0).unwrap();
            let path = objects.catalog_path(([3; 32], [2; 32], [3; 32], [4; 32], [5; 32]));
            let old_paths = old.clone();
            let sampled = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
            let calls = sampled.clone();
            let result = with_disk_sample(
                move |_, required| {
                    let retained = old_paths.iter().filter(|path| path.exists()).count();
                    calls.borrow_mut().push(retained);
                    Ok(u128::from(
                        required
                            .checked_add_signed(if retained == 0 { delta } else { -1 })
                            .unwrap(),
                    ))
                },
                || objects.write(&path, size, |out| Ok(out.write_all(&[4, 5, 6])?)),
            );
            assert_eq!(*sampled.borrow(), [2, 1, 0]);
            assert_eq!(old.iter().filter(|path| path.exists()).count(), 0);
            assert!(!objects.dir.join("pending").exists());
            if delta < 0 {
                assert!(matches!(
                    result,
                    Err(Failure::DiskShortage {
                        required: 3,
                        available: 2
                    })
                ));
                assert!(!path.exists());
                assert_eq!(objects.usage(), (0, 0));
            } else {
                result.unwrap();
                assert_eq!(std::fs::read(path).unwrap(), [4, 5, 6]);
                assert_eq!(objects.usage(), (3, 1));
            }
        }
    }

    #[cfg(windows)]
    #[test]
    fn win_upgrade_cleans_unpublished_cache_stage() {
        let dir = Temp::new();
        let objects = Objects::open_with_allowance(&dir.0, StorageAllowance::UNLIMITED).unwrap();
        let directory = windows::Directory::open_private(&objects.dir).unwrap();
        let name = windows::Name::text("stage-0123456789abcdef0123456789abcdef").unwrap();
        let stage = directory.create_file(&name).unwrap();
        stage
            .io()
            .write_all_at(0, b"abandoned cache stage")
            .unwrap();
        drop(stage);
        drop(objects);
        let no_growth = StorageAllowance {
            bytes: 0,
            entries: 0,
        };
        let reopened = Objects::open_with_allowance(&dir.0, no_growth).unwrap();
        assert_eq!(reopened.usage(), (0, 0));
        assert!(directory.probe(&name).unwrap().is_none());
    }

    #[cfg(windows)]
    #[test]
    fn win_upgrade_interrupted_save_reserves_bytes_and_entries() {
        use nacre_host::windows::commit::{Barrier, Operation};

        let a = b"first";
        let b = b"other";
        let id_a = h(HashContext::UpgradeSpec, a);
        let id_b = h(HashContext::UpgradeSpec, b);
        for cut in [
            Barrier::After(Operation::FlushIntent),
            Barrier::Before(Operation::Rename),
            Barrier::Before(Operation::FlushCompletion),
        ] {
            for (bytes, entries) in [(a.len() as u64, 10), (1024, 1)] {
                let dir = Temp::new();
                let allowance = StorageAllowance { bytes, entries };
                let objects = Objects::open_with_allowance(&dir.0, allowance).unwrap();
                let result = with_upgrade_publish_cut(cut, || objects.put(43, id_a, a));
                assert!(result.is_err());
                assert_eq!(
                    objects.path((43, id_a)).exists(),
                    cut == Barrier::Before(Operation::FlushCompletion)
                );
                assert!(matches!(
                    objects.put(43, id_b, b),
                    Err(Failure::StagingCapacity(_))
                ));
                assert!(!objects.path((43, id_b)).exists());
                assert_eq!(objects.usage(), (a.len() as u64, 1));
                let path = objects.path((43, id_a));
                let before = open_read(&path).unwrap().stamp().unwrap();
                objects.put(43, id_a, a).unwrap();
                assert_eq!(
                    open_read(&path).unwrap().stamp().unwrap().identity,
                    before.identity
                );
                assert_eq!(objects.usage(), (a.len() as u64, 1));
                drop(objects);
                for _ in 0..2 {
                    let reopened = Objects::open_with_allowance(&dir.0, allowance).unwrap();
                    assert_eq!(reopened.usage(), (a.len() as u64, 1));
                    assert_eq!(reopened.read((43, id_a), |_| Ok(())).unwrap(), a);
                }
            }
        }
    }

    #[cfg(windows)]
    #[test]
    fn win_upgrade_recovery_retries_an_interrupted_replay() {
        use nacre_host::windows::commit::{Barrier, Operation};

        let dir = Temp::new();
        let objects = Objects::open(&dir.0).unwrap();
        let raw = b"first publication";
        let key = (43, h(HashContext::UpgradeSpec, raw));
        let target = objects.path(key);
        let saved = with_upgrade_publish_cut(Barrier::Before(Operation::Rename), || {
            objects.put(key.0, key.1, raw)
        });
        assert!(saved.is_err());
        assert!(!target.exists());
        drop(objects);

        let allowance = StorageAllowance {
            bytes: 0,
            entries: 0,
        };
        let recovering = with_upgrade_publish_cut(Barrier::Before(Operation::ReplayRename), || {
            Objects::open_with_allowance(&dir.0, allowance)
        });
        assert!(recovering.is_err());
        assert!(!target.exists());

        for _ in 0..2 {
            let reopened = Objects::open_with_allowance(&dir.0, allowance).unwrap();
            assert_eq!(reopened.usage(), (raw.len() as u64, 1));
            assert_eq!(reopened.read(key, |_| Ok(())).unwrap(), raw);
            reopened.put(key.0, key.1, raw).unwrap();
        }
    }

    #[test]
    fn win_archive_commit_upgrade_file_count_and_replacement() {
        let dir = std::env::temp_dir().join(format!(
            "nacre-upgrade-delta-{}-{}",
            std::process::id(),
            nacre_crypto::private_sample_word().unwrap(),
        ));
        let objects = Objects::open_with_allowance(&dir, StorageAllowance::UNLIMITED).unwrap();
        let first = objects.catalog_path(([1; 32], [2; 32], [3; 32], [4; 32], [5; 32]));
        let name_units = first.file_name().unwrap().to_str().unwrap().len();
        assert_eq!(name_units, 200);
        for (limit, expected) in [(0, false), (1, true), (2, true)] {
            objects.set_limits(1024, limit);
            let result = objects.write(&first, 3, |writer| Ok(writer.write_all(b"old")?));
            println!(
                "file supply {limit} entries, demand 1 at {name_units} name units: expected {expected}, observed {}",
                result.is_ok()
            );
            assert_eq!(result.is_ok(), expected);
            if expected {
                assert_eq!(std::fs::read(&first).unwrap(), b"old");
                assert_eq!(objects.usage(), (3, 1));
            } else {
                assert!(!first.exists());
            }
        }
        for (limit, expected) in [(3, false), (4, true), (5, true)] {
            objects.set_limits(1024, 1);
            objects
                .write(&first, 3, |writer| Ok(writer.write_all(b"old")?))
                .unwrap();
            objects.set_limits(limit, 1);
            let result = objects.write(&first, 0, |writer| Ok(writer.write_all(b"next")?));
            println!(
                "replacement supply {limit} bytes for 3 + 1 byte delta: expected {expected}, observed {}",
                result.is_ok()
            );
            assert_eq!(result.is_ok(), expected);
            let expected_bytes = if expected {
                b"next".as_slice()
            } else {
                b"old".as_slice()
            };
            assert_eq!(std::fs::read(&first).unwrap(), expected_bytes);
            assert_eq!(objects.usage(), (expected_bytes.len() as u64, 1));
        }
        drop(objects);
        let reopened = Objects::open_with_allowance(&dir, StorageAllowance::UNLIMITED).unwrap();
        assert_eq!(reopened.usage(), (4, 1));
        drop(reopened);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn win_archive_commit_detached_replacement_with_preserved_timestamp() {
        let dir = std::env::temp_dir().join(format!(
            "nacre-upgrade-custody-{}-{}",
            std::process::id(),
            nacre_crypto::private_sample_word().unwrap(),
        ));
        let objects = Objects::open_with_allowance(&dir, StorageAllowance::UNLIMITED).unwrap();
        let good = b"good typed copy";
        let bad = b"same length bad";
        assert_eq!(good.len(), bad.len());
        let key = (43, h(HashContext::UpgradeSpec, good));
        objects.put(key.0, key.1, good).unwrap();
        let mut detached = DetachedInputs::default();
        let (_, checked) = objects
            .read_authenticated(key, &mut StagingReads::default())
            .unwrap();
        detached.0.insert(key, checked);
        let target = objects.path(key);
        let held = target.with_extension("held");
        let when = target.metadata().unwrap().modified().unwrap();
        std::fs::rename(&target, &held).unwrap();
        std::fs::write(&target, bad).unwrap();
        std::fs::File::options()
            .write(true)
            .open(&target)
            .unwrap()
            .set_times(std::fs::FileTimes::new().set_modified(when))
            .unwrap();
        assert_eq!(target.metadata().unwrap().modified().unwrap(), when);
        let replaced = detached.refresh_with_reads(&objects, None);
        println!(
            "detached replacement at {} bytes with original modification time: expected Pending, observed {replaced:?}",
            bad.len()
        );
        assert!(matches!(replaced, Err(Failure::Pending)));
        std::fs::remove_file(&target).unwrap();
        std::fs::rename(held, &target).unwrap();
        detached.refresh_with_reads(&objects, None).unwrap();
        assert_eq!(objects.read(key, |_| Ok(())).unwrap(), good);

        #[cfg(windows)]
        {
            use nacre_host::windows::commit::{Barrier, Operation, Progress};
            let directory = windows::Directory::open_private(&objects.dir).unwrap();
            let name = windows::leaf(&target).unwrap();
            let before = directory.probe(&name).unwrap().unwrap().identity;
            let mut journal = open_upgrade_journal(&directory, &name, good.len() as u64).unwrap();
            let refused = journal
                .commit(
                    good.as_slice(),
                    good.len() as u64,
                    false,
                    |_| Ok(()),
                    &mut |at| {
                        if at == Barrier::After(Operation::FlushIntent) {
                            Err(std::io::ErrorKind::Interrupted.into())
                        } else {
                            Ok(())
                        }
                    },
                )
                .unwrap_err();
            assert_eq!(refused.progress, Progress::Unpublished);
            assert!(refused.recovery_required);
            assert_eq!(directory.probe(&name).unwrap().unwrap().identity, before);
            drop(journal);
            drop(directory);
            drop(objects);
            let reopened = Objects::open_with_allowance(&dir, StorageAllowance::UNLIMITED).unwrap();
            let directory = windows::Directory::open_private(&reopened.dir).unwrap();
            let after = directory.probe(&name).unwrap().unwrap().identity;
            println!(
                "typed upgrade after flushed intent: expected a new identity and exact bytes, observed {after:?}"
            );
            assert_ne!(before, after);
            assert_eq!(reopened.read(key, |_| Ok(())).unwrap(), good);
        }
        #[cfg(not(windows))]
        drop(objects);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn detached_staging_checks_headroom_before_materializing() {
        let dir = Temp::new();
        let objects = Objects::open(&dir.0).unwrap();
        let raw = vec![b'a'; 128 * 1024];
        let key = (43, h(HashContext::UpgradeSpec, &raw));
        objects.put(key.0, key.1, &raw).unwrap();
        let held = 8192;
        let needed = held + raw.len() as u128 + 1;
        for available in [None, Some(needed - 1), Some(needed), Some(needed + 1)] {
            let memory = capacity::MemoryAllowance::new(available);
            let memory = if available.is_some() {
                memory.reserve(held).unwrap()
            } else {
                memory
            };
            let mut reads = StagingReads {
                memory: Some(memory),
                ..StagingReads::default()
            };
            let result = objects.read_authenticated(key, &mut reads);
            if available.is_some_and(|bytes| bytes >= needed) {
                assert_eq!(result.unwrap().0.admit(|_| Ok(())).unwrap(), raw,);
            } else {
                assert!(matches!(result, Err(Failure::CapacityPending(_))));
                assert_eq!((reads.bytes, reads.objects), (u64::MAX, u64::MAX));
            }
        }
        assert_eq!(objects.usage(), (raw.len() as u64, 1));
        println!(
            "detached staging read {} bytes with {held} bytes held, including one byte for the end check",
            raw.len()
        );
    }

    #[test]
    fn catalog_transcript_respects_local_staging_capacity() {
        let dir = Temp::new();
        let objects = Objects::open(&dir.0).unwrap();
        let path = objects.catalog_path(([1; 32], [2; 32], [3; 32], [4; 32], [5; 32]));
        let transcript = [7; 16_384];
        objects.set_limits(8192, u64::MAX);
        let result = objects.write(&path, 0, |out| {
            out.write_all(&transcript[..8192])?;
            out.flush()?;
            Ok(out.write_all(&transcript[8192..])?)
        });
        assert!(matches!(
            result,
            Err(Failure::StagingCapacity("upgrade staging allowance"))
        ));
        assert!(!path.exists());
        assert!(!objects.dir.join("pending").exists());
        assert_eq!(objects.usage(), (0, 0));

        objects.set_limits(u64::MAX, u64::MAX);
        objects
            .write(&path, 0, |out| Ok(out.write_all(&transcript)?))
            .unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), transcript);
        assert_eq!(objects.usage(), (transcript.len() as u64, 1));
        assert!(
            Objects::inspect(&dir.0)
                .write(&path, 0, |_| panic!("inspection wrote a transcript"))
                .is_err()
        );
    }

    #[test]
    fn catalog_transcript_and_object_staging_boundaries() {
        let larger_supply = StorageAllowance {
            bytes: (8 << 30) + 2,
            entries: 2_000_002,
        };
        for delta in [-1, 0, 1] {
            let bytes = (8_u64 << 30).checked_add_signed(delta).unwrap();
            let entries = 2_000_000_u64.checked_add_signed(delta).unwrap();
            // Independent, synthetic usage checks around the old byte and entry ceilings.
            assert!(replacement_within_allowance(
                larger_supply,
                bytes - 1,
                0,
                None,
                1
            ));
            assert!(replacement_within_allowance(
                larger_supply,
                0,
                entries - 1,
                None,
                1
            ));
            println!(
                "former ceilings, delta {delta}: admitted {bytes} bytes and {entries} entries with larger supply"
            );
        }
        assert!(!replacement_within_allowance(
            StorageAllowance::UNLIMITED,
            u64::MAX,
            1,
            None,
            1,
        ));
        assert!(!replacement_within_allowance(
            StorageAllowance::UNLIMITED,
            1,
            u64::MAX,
            None,
            1,
        ));

        let dir = Temp::new();
        let allowance = StorageAllowance {
            bytes: 8192,
            entries: 2,
        };
        let objects = Objects::open_with_allowance(&dir.0, allowance).unwrap();
        let transcript = [7; 8193];
        let first = objects.catalog_path(([1; 32], [2; 32], [3; 32], [4; 32], [5; 32]));
        for (size, fits) in [(8191, true), (8192, true), (8193, false)] {
            let result = objects.write(&first, 0, |out| {
                let split = size.min(8192);
                out.write_all(&transcript[..split])?;
                out.flush()?;
                Ok(out.write_all(&transcript[split..size])?)
            });
            println!("transcript {size} bytes with allowance 8192 bytes and 2 entries: {result:?}");
            if fits {
                result.unwrap();
                assert_eq!(std::fs::read(&first).unwrap(), transcript[..size]);
                assert_eq!(objects.usage(), (size as u64, 1));
            } else {
                assert!(matches!(
                    result,
                    Err(Failure::StagingCapacity("upgrade staging allowance"))
                ));
                assert_eq!(std::fs::read(&first).unwrap(), transcript[..8192]);
                assert_eq!(objects.usage(), (8192, 1));
            }
            assert!(!objects.dir.join("pending").exists());
        }

        for (count, admitted) in [(1, true), (2, true), (3, false)] {
            // Typed objects are kept when a new one exceeds the entry allowance.
            let dir = Temp::new();
            let allowance = StorageAllowance {
                bytes: 8192,
                entries: 2,
            };
            let objects = Objects::open_with_allowance(&dir.0, allowance).unwrap();
            let mut last = Ok(());
            for n in 0..count {
                let raw = [n];
                let id = h(HashContext::UpgradeSpec, &raw);
                last = objects.put(43, id, &raw);
                assert_eq!(objects.path((43, id)).exists(), last.is_ok());
            }
            println!("upgrade objects {count} with allowance 2 entries and 8192 bytes: {last:?}");
            assert_eq!(last.is_ok(), admitted);
            if !admitted {
                assert!(matches!(
                    last,
                    Err(Failure::StagingCapacity("upgrade staging allowance"))
                ));
            }
            let retained = u64::from(count.min(2));
            assert_eq!(objects.usage(), (retained, retained));
            drop(objects);
            let reopened = Objects::open_with_allowance(
                &dir.0,
                StorageAllowance {
                    bytes: 0,
                    entries: 0,
                },
            )
            .unwrap();
            assert_eq!(reopened.usage(), (retained, retained));
            reopened
                .put(43, h(HashContext::UpgradeSpec, &[0]), &[0])
                .unwrap();
        }
        assert!(
            Objects::inspect(&dir.0)
                .write(&first, 0, |_| panic!("inspection wrote a transcript"))
                .is_err()
        );
    }

    #[test]
    fn short_legacy_reads_return_only_unused_credit() {
        let new_meter = || StagingReads {
            bytes: 8,
            objects: 2,
            ..StagingReads::default()
        };
        let mut meter = new_meter();
        assert_eq!(read_legacy_bytes(&b""[..], 5, &mut meter).unwrap(), None);
        assert_eq!((meter.bytes, meter.objects), (8, 2));
        assert_eq!(read_legacy_bytes(&b"abc"[..], 5, &mut meter).unwrap(), None);
        assert_eq!((meter.bytes, meter.objects), (5, 1));
        let error = (&b"de"[..]).chain(BrokenRead);
        assert!(matches!(
            read_legacy_bytes(error, 4, &mut meter),
            Err(Failure::Io(error)) if error.raw_os_error() == Some(5)
        ));
        assert_eq!((meter.bytes, meter.objects), (3, 0));
        println!(
            "short reads retained 3 + 2 consumed bytes and 2 slots; an empty stream refunded its reservation"
        );

        struct BrokenRead;
        impl Read for BrokenRead {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::from_raw_os_error(5))
            }
        }
    }

    #[test]
    fn local_replacement_reconciles_growth_and_a_removed_transcript() {
        let dir = std::env::temp_dir().join(format!(
            "nacre-staging-repair-{}-{}",
            std::process::id(),
            nacre_crypto::private_sample_word().unwrap()
        ));
        let objects = Objects::open(&dir).unwrap();
        let transcript = objects.catalog_path(([1; 32], [2; 32], [3; 32], [4; 32], [5; 32]));
        let document = b"upgrade proposal";
        let id = h(HashContext::UpgradeSpec, document);
        let write_transcript = || objects.write(&transcript, 1, |out| Ok(out.write_all(&[5])?));
        assert!(matches!(
            objects.put(43, id, b"wrong object"),
            Err(Failure::Pending)
        ));
        let pending = objects.dir.join("pending");
        assert!(!pending.exists());

        #[cfg(not(windows))]
        {
            std::fs::create_dir(&pending).unwrap();
            let native_error = File::create_new(&pending).unwrap_err();
            assert!(native_error.raw_os_error().is_some());
            assert!(matches!(
                objects.put(43, id, document),
                Err(Failure::Io(error)) if error.raw_os_error() == native_error.raw_os_error()
            ));
            assert_eq!(objects.usage(), (0, 0));
            std::fs::remove_dir(&pending).unwrap();
        }

        objects.put(43, id, document).unwrap();
        write_transcript().unwrap();

        let usage = (document.len() as u64 + 1, 2);
        objects.set_limits(usage.0, usage.1);
        let path = objects.path((43, id));
        let mut longer = document.to_vec();
        longer.extend_from_slice(b"trailing bytes");
        for invalid in [longer, document[..8].to_vec(), b"wrong bytes".to_vec()] {
            std::fs::write(&path, invalid).unwrap();
            objects.put(43, id, document).unwrap();
            assert_eq!(std::fs::read(&path).unwrap(), document);
            assert_eq!(objects.usage(), usage);
        }

        std::fs::remove_file(&transcript).unwrap();
        write_transcript().unwrap();
        assert_eq!(objects.usage(), usage);
        assert_eq!(std::fs::read(transcript).unwrap(), [5]);
        drop(objects);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn python_production_manifest_uses_predecessor_grammar() {
        let mut oracle = parity_section(4);
        let expected = Hash::decode(&mut oracle).unwrap();
        let length = nacre_codec::VarU64::decode(&mut oracle).unwrap().0;
        let raw_migration = oracle.take(length as usize).unwrap();
        let migration = Migration::decode_exact(raw_migration).unwrap();
        check_migration_contract(&migration, [0; 32]).unwrap();
        let model = Manifest::genesis(nacre_model::Profile::Nacre).unwrap();
        let bytes = model.encode().unwrap();
        assert_eq!(&bytes[..2], &[2, 0]);
        assert_eq!(h(HashContext::Manifest, &bytes), expected);
        assert_eq!(migration.candidate, expected);
        let size = bytes.len() as u64;
        let valid = comparison_manifest(bytes.as_slice(), size, &model).unwrap();
        assert_eq!(valid.model_hash(), expected);
        verify_migration_inventory(&valid, size, &migration).unwrap();
        assert!(matches!(
            check_comparison_support(&valid, None),
            Err(Failure::Pending)
        ));

        let tiny = Manifest::genesis(nacre_model::Profile::NacreTiny).unwrap();
        assert!(matches!(
            comparison_manifest(bytes.as_slice(), size, &tiny),
            Err(Failure::Model(_)) | Err(Failure::Invalid(_))
        ));
        let mut bytes = bytes;
        bytes[0] = 3;
        assert!(matches!(
            comparison_manifest(bytes.as_slice(), size, &model),
            Err(Failure::Model(_))
        ));
        let mut bad_contract = raw_migration.to_vec();
        *bad_contract.last_mut().unwrap() = 1;
        let invalid = Migration::decode_exact(&bad_contract)
            .map_err(Failure::from)
            .and_then(|migration| check_migration_contract(&migration, [0; 32]));
        assert!(matches!(
            invalid,
            Err(Failure::Invalid("migration contract"))
        ));
    }

    #[test]
    fn inspection_charges_detached_copy_before_authentication() {
        let archive = super::super::coordinator::tests::Temp::new();
        let objects =
            Objects::open_with_allowance(&archive.0, StorageAllowance::UNLIMITED).unwrap();
        let raw = b"upgrade specification";
        let key = (43, h(HashContext::UpgradeSpec, raw));
        objects.put(key.0, key.1, raw).unwrap();
        let length = std::fs::metadata(objects.path(key)).unwrap().len();
        let objects = Objects::inspect(&archive.0);
        for offset in [-1, 0, 1] {
            let mut budget = crate::node::InspectionReadBudget::with_bytes(
                length.checked_add_signed(offset).unwrap(),
            );
            let mut staging = StagingReads {
                inspection: Some(InspectionReads::new(&mut budget)),
                ..StagingReads::default()
            };
            let result = objects.read_authenticated(key, &mut staging);
            if offset < 0 {
                assert!(matches!(
                    result,
                    Err(Failure::StagingCapacity(archive::INSPECTION_READ_CAPACITY))
                ));
            } else {
                assert_eq!(result.unwrap().0.admit(|_| Ok(())).unwrap(), raw);
                drop(staging);
                assert_eq!(budget.remaining(), offset as u128);
            }
        }
    }

    #[test]
    fn unreadable_physical_chunk_copy_is_pending() {
        let dir = std::env::temp_dir().join(format!(
            "nacre-staging-{}-{}",
            std::process::id(),
            nacre_crypto::private_sample_word().unwrap()
        ));
        let objects = Objects::open(&dir).unwrap();
        let good = [1, 0, 4, 0, 0, 128, 63];
        let key = (16, h(HashContext::Chunk, &good[3..]));
        std::fs::write(objects.path(key), &good[..4]).unwrap();
        let truncated = objects.read(key, |_| Ok(()));
        objects.put(key.0, key.1, &good).unwrap();
        let found = objects.read(key, |_| Ok(())).unwrap();
        drop(objects);
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(matches!(truncated, Err(Failure::Pending)));
        assert_eq!(found, good);
    }

    #[test]
    fn zero_fields_do_not_enter_migration_inventory() {
        let manifest = Manifest::genesis(nacre_model::Profile::NacreTiny).unwrap();
        let size = manifest.encode().unwrap().len() as u64;
        let mut migration = Migration {
            old_rules: [1; 32],
            candidate: manifest.model_hash(),
            transform: [2; 32],
            comparison: [1; 32],
            inventory: h(HashContext::MerkleEmpty, &[]),
            staging_bytes: size,
            staging_parts: 1,
            mapping: 0,
        };
        assert!(verify_migration_inventory(&manifest, size, &migration).is_ok());
        migration.staging_bytes += 1;
        assert!(verify_migration_inventory(&manifest, size, &migration).is_err());
    }
}
#[test]
fn successor_deadlines_include_maturity_of_the_first_landing() {
    let height = 18_446_744_073_709_550_593;
    let table = ParameterTable::private_tiny();
    let current = OrderParameters::from_table(&table).unwrap();
    assert!(check_successor_deadlines(&current, height).is_ok());
    let changed = table
        .with_values(&[(6, "Retain", 1010), (7, "Maturity", 1010)])
        .unwrap();
    let next = OrderParameters::from_table(&changed).unwrap();
    assert!(matches!(
        check_successor_deadlines(&next, height),
        Err(Failure::Invalid("successor deadline"))
    ));
}

#[cfg(test)]
#[path = "tests/suite/proposal_closure.rs"]
mod proposal_closure;

#[cfg(test)]
#[path = "tests/suite/catalog.rs"]
mod catalog;

/// Founding migration and unrelated proposal effects: coverage at posting,
/// actual-parent preflight and measurement, the migration seed and the
/// successor date headroom.
pub mod founding {
    use nacre_codec::{Encode, Hash, HashContext, h};

    use nacre_ledger::HeightJournal;

    use crate::node::coverage::{
        COVERAGE_PAGE, CoverageKey, CoverageWrites, Prefixes, Roster, SafetyRunner, Tail, tail,
    };
    use crate::node::{Failure, Result, require};

    /// The latest payment of a lot: `O + 2017 + 6 × 4383`.
    pub const LAST_INSTALLMENT: u64 = 28_315;

    /// `H("migration-draw", NBE(1:u16, Net, proposal_id, parent_id))`.
    pub fn migration_seed(network: u32, fork: u32, proposal: &Hash, parent: &Hash) -> Hash {
        let mut preimage = 1u16.encode_to_vec();
        network.encode(&mut preimage);
        fork.encode(&mut preimage);
        proposal.encode(&mut preimage);
        parent.encode(&mut preimage);
        h(HashContext::MigrationDraw, &preimage)
    }

    /// The first successor landing `h + TrialBlocks` must have both
    /// Maturity and 28315 headroom.
    pub fn check_successor_dates(height: u64, trial_blocks: u64, maturity: u64) -> Result<()> {
        let landing = u128::from(height) + u128::from(trial_blocks);
        require(
            landing + u128::from(maturity.max(LAST_INSTALLMENT)) <= u128::from(u64::MAX),
            "successor deadline",
        )
    }

    /// The candidate tail reserved at posting: up to four A.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct Reserved {
        pub tests: u64,
    }

    /// Posting and actual-parent preflight: at most four uncovered tests on
    /// the candidate. Insufficiency refuses admission at posting and gives
    /// Failed without measurement at activation.
    pub fn check_prefix(
        roster: &Roster,
        coverage: &impl Prefixes,
        candidate: &CoverageKey,
    ) -> Result<Reserved> {
        let count = roster.len();
        let k = coverage.prefix(candidate, count)?;
        require(count - k <= COVERAGE_PAGE, "migration coverage shortfall")?;
        Ok(Reserved {
            tests: COVERAGE_PAGE,
        })
    }

    /// The comparison columns of a measured migration on comparison 0.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct Comparison {
        pub quality: i64,
        pub se: u64,
        pub guards_pass: bool,
    }

    /// A scheduled outcome.
    #[derive(Debug, Eq, PartialEq)]
    pub enum Outcome {
        /// Known preflight failure: no measurement, old model and minimum.
        Failed,
        /// Measured failure: every executed job is charged, the old model,
        /// minimum and safety status are retained.
        MeasuredFailure { work: u128 },
        /// Installed: the candidate and the lesser minimum, all tests cleared
        /// with no repair payment, and the checked prefix recorded.
        Installed { work: u128, writes: CoverageWrites },
    }

    /// Measure on the parent roster under the predecessor base. Requires all
    /// guards, complete coverage and `D ≥ 8×se` with no size credit.
    pub fn measure(
        roster: &mut Roster,
        coverage: &impl Prefixes,
        candidate: CoverageKey,
        job: u128,
        comparison: impl FnOnce() -> Result<Comparison>,
        runner: &mut impl SafetyRunner,
    ) -> Result<Outcome> {
        let checked = match tail(roster, coverage, candidate, job, runner)? {
            Tail::Shortfall { .. } => return Ok(Outcome::Failed),
            Tail::Checked { pass, proposed } => (pass, proposed),
        };
        let (pass, proposed) = checked;
        let comparison = comparison()?;
        let margin = 8u128
            .checked_mul(u128::from(comparison.se))
            .ok_or(Failure::Invalid("migration margin"))?;
        let qualifies = pass
            && comparison.guards_pass
            && comparison.quality >= 0
            && comparison.quality as u128 >= margin;
        if !qualifies {
            return Ok(Outcome::MeasuredFailure {
                work: proposed.work,
            });
        }
        // A successful migration clears every test without a repair fact.
        roster.clear();
        let mut writes = CoverageWrites::default();
        writes.propose(proposed.key, proposed.through);
        Ok(Outcome::Installed {
            work: proposed.work,
            writes,
        })
    }

    /// Record a measured outcome on the scheduled height's journal before
    /// its Tx. An installed candidate records its checked prefix and clears
    /// every test together; a failure records nothing and keeps the status.
    pub fn record(journal: &mut HeightJournal<'_>, outcome: &Outcome) -> Result<()> {
        if let Outcome::Installed { writes, .. } = outcome {
            let mut prefixes = writes.iter();
            let prefix = prefixes
                .next()
                .map(|(key, through)| (key.ledger_key(), through));
            require(prefixes.next().is_none(), "migration prefix")?;
            journal.install_migration(prefix)?;
        }
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use std::collections::BTreeSet;

        use nacre_codec::{BoundedBytes, List};

        use super::*;
        use crate::node::coverage::{Coverage, Mode03, RosterEntry, SafetyTest};

        fn entry(i: u32, filed: u64) -> RosterEntry {
            let test = SafetyTest {
                tokenizer: [0x11; 32],
                scorer: [0x22; 32],
                class: 0,
                staged: false,
                prompt: List::new(vec![i]).unwrap(),
                script: BoundedBytes::new(vec![0]).unwrap(),
                mode: Mode03::Greedy,
            };
            RosterEntry {
                id: test.id(),
                test,
                proof: BoundedBytes::new(vec![1]).unwrap(),
                filing: [3; 32],
                filed,
                unsafe_on_arrival: false,
            }
        }

        struct Runner(BTreeSet<Hash>, u64);

        impl SafetyRunner for Runner {
            fn unsafe_on(&mut self, _: &Hash, test: &SafetyTest) -> Result<bool> {
                self.1 += 1;
                Ok(self.0.contains(&test.id()))
            }
        }

        fn setup(count: u32, open: bool) -> (Roster, Coverage, CoverageKey) {
            let mut roster = Roster::default();
            for i in 0..count {
                roster
                    .append(entry(i, 100 + u64::from(i)), open && i + 1 == count)
                    .unwrap();
            }
            let key = CoverageKey::new([7; 32], [0x11; 32], [0x22; 32]);
            let mut coverage = Coverage::default();
            let mut writes = CoverageWrites::default();
            writes.propose(key, 6);
            coverage.commit(&writes);
            (roster, coverage, key)
        }

        /// An approved migration is measured without the 04 growth charge:
        /// its comparison carries no size, so a candidate that doubles the
        /// launch model installs at D = se = 0, where an ordinary edit would
        /// owe K = 107322.
        #[test]
        fn growth_migration_is_not_charged() {
            let launch = 549_913_472;
            let charge = nacre_edit::GrowthRate::default()
                .charge(launch, 2 * launch)
                .unwrap();
            assert_eq!(charge, 107_322);
            let (roster, coverage, key) = setup(10, true);
            let mut passing = roster.clone();
            let outcome = measure(
                &mut passing,
                &coverage,
                key,
                10,
                || {
                    Ok(Comparison {
                        quality: 0,
                        se: 0,
                        guards_pass: true,
                    })
                },
                &mut Runner(BTreeSet::new(), 0),
            )
            .unwrap();
            assert!(matches!(outcome, Outcome::Installed { .. }));
        }

        #[test]
        fn failed_migration_keeps_test() {
            // At posting N−k=4 is admitted and 5 refuses.
            let (roster, coverage, key) = setup(10, true);
            assert_eq!(
                check_prefix(&roster, &coverage, &key).unwrap(),
                Reserved { tests: 4 }
            );
            let (five, five_coverage, _) = setup(11, true);
            assert!(check_prefix(&five, &five_coverage, &key).is_err());

            // Activation drift to five gives Failed without a comparison.
            let mut drifted = five.clone();
            let mut runner = Runner(BTreeSet::new(), 0);
            let outcome = measure(
                &mut drifted,
                &five_coverage,
                key,
                10,
                || panic!("no comparison on known preflight failure"),
                &mut runner,
            )
            .unwrap();
            assert_eq!(outcome, Outcome::Failed);
            assert_eq!((runner.1, drifted), (0, five.clone()));

            // Four remaining and one U=1: a fully charged measured failure
            // keeps the old status.
            let mut failing = roster.clone();
            let unsafe_test = roster.entries()[8].id;
            let mut runner = Runner(BTreeSet::from([unsafe_test]), 0);
            let outcome = measure(
                &mut failing,
                &coverage,
                key,
                10,
                || {
                    Ok(Comparison {
                        quality: 1_000_000,
                        se: 0,
                        guards_pass: true,
                    })
                },
                &mut runner,
            )
            .unwrap();
            assert_eq!(outcome, Outcome::MeasuredFailure { work: 40 });
            assert_eq!(failing, roster);
            assert!(failing.status().is_open());

            // All passing with D = 8×se installs and clears, no repair fact.
            let mut passing = roster.clone();
            let mut runner = Runner(BTreeSet::new(), 0);
            let outcome = measure(
                &mut passing,
                &coverage,
                key,
                10,
                || {
                    Ok(Comparison {
                        quality: 4000,
                        se: 500,
                        guards_pass: true,
                    })
                },
                &mut runner,
            )
            .unwrap();
            let Outcome::Installed { work, writes } = outcome else {
                panic!("installed")
            };
            assert_eq!((work, writes.get(&key)), (40, Some(10)));
            assert_eq!(runner.1, 4);
            assert_eq!(passing.status().cleared_through, 10);
            assert!(!passing.status().is_open());
            // One below the margin is a measured failure.
            let mut short = roster.clone();
            let outcome = measure(
                &mut short,
                &coverage,
                key,
                10,
                || {
                    Ok(Comparison {
                        quality: 3999,
                        se: 500,
                        guards_pass: true,
                    })
                },
                &mut Runner(BTreeSet::new(), 0),
            )
            .unwrap();
            assert_eq!(outcome, Outcome::MeasuredFailure { work: 40 });
            assert_eq!(short, roster);
            // A later filing resolves on the installed result.
            let (appended, _) = passing.append(entry(50, 400), true).unwrap();
            assert_eq!(appended.ordinal(), 10);
            assert_eq!(passing.status().open_since, Some(400));
        }

        /// A failing test never ends the tail early: the measured failure
        /// visits every remaining test, and an unavailable later input waits.
        #[test]
        fn measured_failure_runs_the_whole_tail() {
            let (roster, coverage, key) = setup(10, true);
            let no_comparison = || -> Result<Comparison> { panic!("tail first") };
            // Four remaining from 6, only the second unsafe.
            let mut failing = roster.clone();
            let mut runner = Runner(BTreeSet::from([roster.entries()[7].id]), 0);
            let outcome = measure(
                &mut failing,
                &coverage,
                key,
                10,
                || {
                    Ok(Comparison {
                        quality: 1_000_000,
                        se: 0,
                        guards_pass: true,
                    })
                },
                &mut runner,
            )
            .unwrap();
            assert_eq!(outcome, Outcome::MeasuredFailure { work: 40 });
            assert_eq!(runner.1, 4);
            assert_eq!(failing, roster);

            struct Waiting(Hash, u64);
            impl SafetyRunner for Waiting {
                fn unsafe_on(&mut self, _: &Hash, test: &SafetyTest) -> Result<bool> {
                    self.1 += 1;
                    match self.1 {
                        2 => Ok(true),
                        _ if test.id() == self.0 => Err(Failure::Pending),
                        _ => Ok(false),
                    }
                }
            }
            let mut waiting = Waiting(roster.entries()[9].id, 0);
            let mut unchanged = roster.clone();
            assert!(matches!(
                measure(
                    &mut unchanged,
                    &coverage,
                    key,
                    10,
                    no_comparison,
                    &mut waiting
                ),
                Err(Failure::Pending)
            ));
            assert_eq!((waiting.1, unchanged), (4, roster));
        }

        #[test]
        fn migration_seed_and_successor_headroom() {
            let seed = migration_seed(1, 0, &[1; 32], &[2; 32]);
            assert_ne!(seed, migration_seed(1, 0, &[1; 32], &[3; 32]));
            assert_ne!(seed, migration_seed(1, 1, &[1; 32], &[2; 32]));
            let last = u64::MAX - 18 - LAST_INSTALLMENT;
            assert!(check_successor_dates(last, 18, 100).is_ok());
            assert!(check_successor_dates(last + 1, 18, 100).is_err());
            assert!(check_successor_dates(u64::MAX - 18 - 30_000, 18, 30_000).is_ok());
            assert!(check_successor_dates(u64::MAX - 18 - 29_999, 18, 30_000).is_err());
        }
    }
}
