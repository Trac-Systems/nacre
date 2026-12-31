//! Single-writer local replay journal. A durable inventory commits the
//! numbered records. A Head is the publication marker; earlier inputs are both
//! the undo log and the archive for never-selected candidates.
mod bootstrap;
mod inventory;
pub(super) use bootstrap::{
    COPY_BUFFER_BYTES, CatalogDemand, CatalogMemory, GenesisCatalog, TemporaryDirectory,
    measure_genesis_catalog,
};

use super::*;
use crate::{BlockVersion, Conflict, HeaderEnvelope};
use inventory::Inventory;
use items::CheckPlan;
use nacre_codec::{Hasher, VarU64};
use nacre_exam::{CatalogCopy, CatalogReadBudget, CatalogStream, ObjectKey, StagedObject};
use nacre_host::publish::StorageAllowance;
use nacre_rules::admission::Registration;
use std::fs::{self, File};
use std::{
    collections::HashMap,
    io::{self, BufReader, BufWriter, ErrorKind, Read, Seek, SeekFrom, Take, Write},
    path::{Path, PathBuf},
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

const LEGACY_MAGIC: &[u8] = b"D21-NODE-1";
const SEALED_MAGIC: &[u8] = b"D21-NODE-2";
const MAGIC: &[u8] = b"D21-NODE-3";
pub(super) const SEAL_BYTES: u64 = 32;
#[cfg(not(windows))]
const IDENTITY_PENDING: &str = "identity-pending";
const BOUND_SAMPLE: u8 = 2;
// Record zero carries the whole split history. Its only fixed bound is the
// journal's signed-offset format edge, as for numbered records; reading it
// is admitted against measured memory instead.
const IDENTITY_BYTES: u64 = i64::MAX as u64;
pub(super) const BLOCK_BYTES: u64 = 8 << 30;
#[cfg(any(windows, test))]
// The native journal seeks with signed offsets. Historical package limits
// and available capacity are checked separately.
const RECORD_BYTES: u64 = i64::MAX as u64;
const CATALOG_FORMAT_END: u64 = i64::MAX as u64;
pub(super) const REGISTRATION_DIR: &str = "registrations-v1";
const REGISTRATION_PREFIX_BYTES: u64 = 8 + 32;
// Tag 1 has the same block inputs but omits the checked registration summary.
const CHECKED_BLOCK: u8 = 6;
/// An operator's explicit choice after a finality stop. It has the
/// encoded length of Head and Stop.
pub(super) const RECOVERY: u8 = 7;
const REGISTRATION_SUMMARY_BYTES: u64 = 8 + 32;
const MIN_REGISTRATION_BYTES: u64 = 244;

fn registration_path(dir: &Path, block: Hash) -> PathBuf {
    let name: String = block.iter().map(|byte| format!("{byte:02x}")).collect();
    dir.join(name)
}

fn registration_length(count: u64) -> Option<u64> {
    32u64
        .checked_mul(count)?
        .checked_add(REGISTRATION_PREFIX_BYTES)
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) struct RegistrationSummary {
    count: u64,
    digest: Hash,
}

fn registration_hasher() -> Hasher {
    let mut hasher = Hasher::new(HashContext::RegistrationOrder);
    hasher.update(b"NACRE-LOCAL-REGISTRATION-INDEX-1");
    hasher
}

impl RegistrationSummary {
    pub(super) fn checked(height: u64, block: Hash, registered: &[Registration]) -> Self {
        let mut hasher = registration_hasher();
        hasher.update(&height.to_le_bytes());
        hasher.update(&block);
        for row in registered {
            hasher.update(&row.id);
        }
        Self {
            count: registered.len() as u64,
            digest: hasher.finalize(),
        }
    }

    fn read<R: Read>(reader: &mut RecordReader<R>) -> Result<Self> {
        Ok(Self {
            count: reader.fixed::<u64, 8>()?,
            digest: reader.fixed::<Hash, 32>()?,
        })
    }

    fn write(self, out: &mut (impl Write + ?Sized)) -> io::Result<()> {
        out.write_all(&self.count.to_le_bytes())?;
        out.write_all(&self.digest)
    }
}

pub(super) const INSPECTION_READ_CAPACITY: &str = "archive inspection reads";

/// A byte allowance based on the available capacity of the inspection volume.
pub struct InspectionReadBudget(u128);

impl InspectionReadBudget {
    pub fn from_volume(path: &Path) -> Result<Self> {
        nacre_store::available_disk_bytes(path)?
            .map(Self)
            .ok_or(Failure::Unsupported)
    }

    #[cfg(test)]
    pub(super) fn with_bytes(bytes: u64) -> Self {
        Self(u128::from(bytes))
    }

    #[cfg(test)]
    pub(super) fn remaining(&self) -> u128 {
        self.0
    }
}

impl CatalogReadBudget for InspectionReadBudget {
    fn limit(&mut self, max_bytes: usize) -> nacre_exam::Result<usize> {
        Ok(self.0.min(max_bytes as u128) as usize)
    }

    fn charge(&mut self, bytes: usize) -> nacre_exam::Result<()> {
        self.0 = self
            .0
            .checked_sub(bytes as u128)
            .ok_or_else(|| self.exhausted())?;
        Ok(())
    }

    fn settle(&mut self, reserved: usize, consumed: usize) {
        self.0 += (reserved - consumed) as u128;
    }

    fn exhausted(&mut self) -> nacre_exam::Error {
        nacre_exam::Error::Storage(INSPECTION_READ_CAPACITY.into())
    }
}

/// A short-lived meter shared by the archive readers during replay.
#[derive(Clone)]
pub(super) struct InspectionReads<'a>(std::rc::Rc<InspectionMeter<'a>>);

struct InspectionMeter<'a> {
    budget: std::cell::RefCell<&'a mut dyn CatalogReadBudget>,
    refused: std::cell::Cell<bool>,
}

impl<'a> InspectionReads<'a> {
    pub fn new(budget: &'a mut dyn CatalogReadBudget) -> Self {
        Self(std::rc::Rc::new(InspectionMeter {
            budget: std::cell::RefCell::new(budget),
            refused: std::cell::Cell::new(false),
        }))
    }

    pub fn check(&self) -> Result<()> {
        if self.0.refused.get() {
            Err(Failure::StagingCapacity(INSPECTION_READ_CAPACITY))
        } else {
            Ok(())
        }
    }

    pub fn debit(&self, bytes: u64) -> Result<()> {
        let mut meter = self.clone();
        let bytes = usize::try_from(bytes).map_err(|_| {
            meter.exhausted();
            Failure::StagingCapacity(INSPECTION_READ_CAPACITY)
        })?;
        meter
            .charge(bytes)
            .map_err(|_| Failure::StagingCapacity(INSPECTION_READ_CAPACITY))
    }
}

impl CatalogReadBudget for InspectionReads<'_> {
    fn limit(&mut self, max_bytes: usize) -> nacre_exam::Result<usize> {
        if self.0.refused.get() {
            return Err(self.exhausted());
        }
        let result = self.0.budget.borrow_mut().limit(max_bytes);
        if result.is_err() {
            self.0.refused.set(true);
        }
        result
    }

    fn charge(&mut self, bytes: usize) -> nacre_exam::Result<()> {
        if self.0.refused.get() {
            return Err(self.exhausted());
        }
        let result = self.0.budget.borrow_mut().charge(bytes);
        if result.is_err() {
            self.0.refused.set(true);
        }
        result
    }

    fn settle(&mut self, reserved: usize, consumed: usize) {
        self.0.budget.borrow_mut().settle(reserved, consumed);
    }

    fn exhausted(&mut self) -> nacre_exam::Error {
        self.0.refused.set(true);
        self.0.budget.borrow_mut().exhausted()
    }
}

/// Apply the archive allowance as well as a catalog staging attempt's own
/// allowance. Those account for different limits on the same transfer.
struct ReadBudgets<'a, 'b> {
    local: &'a mut dyn CatalogReadBudget,
    archive: InspectionReads<'b>,
    archive_limit: bool,
}

impl CatalogReadBudget for ReadBudgets<'_, '_> {
    fn limit(&mut self, max_bytes: usize) -> nacre_exam::Result<usize> {
        let limit = self.local.limit(max_bytes)?;
        let shared = self.archive.limit(limit)?;
        self.archive_limit = shared < limit;
        Ok(shared)
    }

    fn charge(&mut self, length: usize) -> nacre_exam::Result<()> {
        self.local.charge(length)?;
        if let Err(error) = self.archive.charge(length) {
            self.local.settle(length, 0);
            return Err(error);
        }
        Ok(())
    }

    fn settle(&mut self, reserved: usize, consumed: usize) {
        self.local.settle(reserved, consumed);
        self.archive.settle(reserved, consumed);
    }

    fn exhausted(&mut self) -> nacre_exam::Error {
        if self.archive_limit {
            self.archive.exhausted()
        } else {
            self.local.exhausted()
        }
    }
}

// Directory listings and file metadata are outside the read budget.
fn charge_read(reads: &mut Option<&mut dyn CatalogReadBudget>, bytes: u64) -> Result<()> {
    if let Some(reads) = reads {
        let bytes = usize::try_from(bytes)
            .map_err(|_| Failure::StagingCapacity(INSPECTION_READ_CAPACITY))?;
        reads
            .charge(bytes)
            .map_err(|_| Failure::StagingCapacity(INSPECTION_READ_CAPACITY))?;
    }
    Ok(())
}

#[derive(Clone, Copy)]
pub(super) struct RegistrationEstimate {
    candidates: u64,
    checked: Option<RegistrationSummary>,
}

impl RegistrationEstimate {
    pub fn count(self) -> u64 {
        self.candidates
    }

    #[cfg(test)]
    pub(super) fn unchecked(candidates: u64) -> Self {
        Self {
            candidates,
            checked: None,
        }
    }
}

/// Budget a replacement unless the journal establishes the full index record.
pub(super) fn registration_rebuild(
    dir: &Path,
    block: Hash,
    estimate: RegistrationEstimate,
) -> Result<Option<u64>> {
    if estimate.candidates == 0 {
        return Ok(None);
    }
    let Some(checked) = estimate.checked else {
        return Ok(Some(
            registration_length(estimate.candidates).ok_or(Failure::Pending)?,
        ));
    };
    if checked.count == 0 {
        return Ok(None);
    }
    let bytes = registration_length(checked.count).ok_or(Failure::Pending)?;
    let path = registration_path(dir, block);
    let mut file = match open_read(&path) {
        Ok(file) => file,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Some(bytes)),
        Err(error) => return Err(error.into()),
    };
    if read_length(&file)? != bytes {
        return Ok(Some(bytes));
    }
    let mut hasher = registration_hasher();
    let length = io::copy(&mut (&mut file).take(bytes + 1), &mut hasher)?;
    Ok((length != bytes || hasher.finalize() != checked.digest).then_some(bytes))
}
pub(super) const RECORD_BUFFER_BYTES: usize = 8 << 10;
pub(super) const BODY_STREAM_BYTES: u128 =
    (2 * RECORD_BUFFER_BYTES + 2 * BlockHeader::MAX_ENCODED_LEN + 2 * size_of::<Hasher>()) as u128;
pub(super) const PROOF_BYTES: u64 = 2648;
pub(super) const ACTIVE_PROOF_BYTES: u64 =
    nacre_p2p::sample::SINGLE_ROW_BYTES - nacre_p2p::sample::COMPARISON_PAGE_PREFIX;
pub(super) const CATALOG_HEADER: u64 = 41;

pub(super) fn proof_limit(version: crate::BlockVersion) -> u64 {
    match version {
        crate::BlockVersion::Prepared => PROOF_BYTES,
        crate::BlockVersion::Active => ACTIVE_PROOF_BYTES,
        // ItemDispute 4: one wide row and at most 64 siblings.
        crate::BlockVersion::Founding => nacre_codec::exam::SAFETY_DISPUTE_BYTES as u64,
    }
}

fn check_verdict_proof(raw: &[u8]) -> Result<()> {
    let maximum = if raw.starts_with(&3u16.to_le_bytes()) {
        ACTIVE_PROOF_BYTES
    } else if raw.starts_with(&nacre_codec::exam::SAFETY_DISPUTE_VERSION.to_le_bytes()) {
        proof_limit(crate::BlockVersion::Founding)
    } else {
        PROOF_BYTES
    };
    require(
        raw.len() as u128 <= u128::from(maximum),
        "journal proof length",
    )
}

pub(super) enum Record {
    Block(BlockInput, Option<Vec<u8>>, Option<RegistrationSummary>),
    Sibling(BlockInput),
    Proof(Verdict),
    Head(Hash, (u64, Hash)),
    Stop(Conflict),
    Recover(Recovery),
}

/// The pin kept or lowered by an explicit recovery, and the first block
/// of the declined history. Replay applies it after the recorded stop.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Recovery {
    pub pin: (u64, Hash),
    pub declined: Hash,
}

pub(super) type LocatedRecord = (Record, InputLocation, Option<Vec<Hash>>);

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub(super) struct InputLocation {
    pub number: u64,
    pub bytes: u64,
    pub body_bytes: u64,
    pub payload_count: u64,
    pub kind: u8,
    sealed: bool,
    digest: Hash,
}

pub(super) struct RepairInput {
    pub location: InputLocation,
    /// The original tag 6 summary. Repair never relabels a record.
    pub checked: Option<RegistrationSummary>,
    pub payloads: Option<Vec<Hash>>,
    pub proof: Option<Vec<u8>>,
    pub models: Option<Vec<Hash>>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) struct FileStamp {
    device: u64,
    inode: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}

fn file_stamp(metadata: &fs::Metadata) -> Option<FileStamp> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Some(FileStamp {
            device: metadata.dev(),
            inode: metadata.ino(),
            modified: (metadata.mtime(), metadata.mtime_nsec()),
            changed: (metadata.ctime(), metadata.ctime_nsec()),
        })
    }
    #[cfg(not(unix))]
    {
        let _ = metadata;
        None
    }
}

fn record_digest(number: u64) -> Hasher {
    // The slot and exact frame bind its kind and identity-bearing bytes,
    // including the complete input header or the target ID in a proof.
    const TYPE: &[u8] = b"NacreLocalChainRecord";
    let mut digest = Hasher::new(HashContext::ApiObject);
    digest.update(&[TYPE.len() as u8]);
    digest.update(TYPE);
    digest.update(&number.to_le_bytes());
    digest
}

#[cfg(test)]
pub(super) fn seal_fixture(number: u64, content: &mut Vec<u8>) {
    let mut digest = record_digest(number);
    digest.update(content);
    content.extend_from_slice(&digest.finalize());
}

#[cfg(test)]
pub(super) fn replace_fixture_inventory_row(data: &Path, number: u64) {
    let dir = data.join("chain");
    let path = record_path(&dir, number);
    let row = fingerprint_record(&path, number, true).unwrap();
    let index_path = dir.join(inventory::INDEX);
    let mut index = std::io::Cursor::new(fs::read(&index_path).unwrap());
    Inventory::write_row(&mut index, row).unwrap();
    write_journal_fixture(&index_path, &index.into_inner());
}

/// Fixtures: replace the bytes of a journal file. On Windows the identity,
/// the commit inventory and the plans have redo journals; they are
/// republished through them so verified reads still match.
#[cfg(test)]
pub(super) fn write_journal_fixture(path: &Path, bytes: &[u8]) {
    #[cfg(not(windows))]
    fs::write(path, bytes).unwrap();
    #[cfg(windows)]
    {
        let path = windows::absolute_path(path).unwrap();
        let directory = windows::Directory::open_private(path.parent().unwrap()).unwrap();
        let name = windows::leaf(&path).unwrap();
        windows::replace_bytes(&directory, &name, bytes, |_| true, &mut |_| Ok(())).unwrap();
    }
}

/// Fixtures: remove a journal file and, on Windows, its redo journal, so
/// recovery does not publish it again.
#[cfg(test)]
pub(super) fn remove_journal_fixture(path: &Path) {
    fs::remove_file(path).unwrap();
    #[cfg(windows)]
    {
        let mut name = std::ffi::OsString::from("redo-");
        name.push(path.file_name().unwrap());
        match fs::remove_dir_all(path.with_file_name(name)) {
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            result => result.unwrap(),
        }
    }
}

/// Fixtures: replace committed record `number` with `content` sealed for
/// its slot and update its commit-inventory row, so injected damage reaches
/// the record grammar instead of stopping at the seal.
#[cfg(all(feature = "fixture-replay", not(windows)))]
pub fn fixture_replace_journal_record(data: &Path, number: u64, content: &[u8]) -> Result<()> {
    let dir = data.join("chain");
    let path = record_path(&dir, number);
    let mut sealed = content.to_vec();
    let mut digest = record_digest(number);
    digest.update(content);
    sealed.extend_from_slice(&digest.finalize());
    fs::write(&path, &sealed)?;
    let row = fingerprint_record(&path, number, true)?;
    let mut index = File::options()
        .write(true)
        .open(dir.join(inventory::INDEX))?;
    Inventory::write_row(&mut index, row)?;
    index.sync_all()?;
    Ok(())
}

/// Fixtures: bind the commit inventory (committed end and index header) to
/// the journal identity `raw`, as a writer that created the journal with that
/// identity would have. The caller replaces the identity file itself; the
/// committed end keeps its record count.
#[cfg(all(feature = "fixture-replay", not(windows)))]
pub fn fixture_bind_journal_inventory(data: &Path, raw: &[u8]) -> Result<()> {
    let dir = data.join("chain");
    let current = Archive::read_identity(data)?;
    let (_, current) = Archive::identity_content(&current)?;
    let last = Inventory::read_end(
        &dir.join(inventory::END),
        inventory::binding(current.remaining_bytes()),
    )?
    .last;
    let (_, content) = Archive::identity_content(raw)?;
    let inventory = Inventory::new(inventory::binding(content.remaining_bytes()), last);
    fs::write(dir.join(inventory::END), inventory.end_bytes())?;
    let mut index = File::options()
        .write(true)
        .open(dir.join(inventory::INDEX))?;
    inventory.write_header(&mut index)?;
    index.sync_all()?;
    File::open(&dir)?.sync_all()?;
    Ok(())
}

pub(super) enum SavedPlan {
    Missing,
    Unusable,
    Valid(CheckPlan),
}

/// Raw private record bytes, bounded by the reader's checked shape.
pub(in crate::node) enum PrivateRecord {
    Missing,
    Oversized,
    Bytes(Vec<u8>),
    /// Windows: bytes of a target that does not match its redo copy, with
    /// the integrity error of the verified open.
    #[cfg(windows)]
    Changed(Vec<u8>, io::Error),
}

/// The start marker written before any private draw.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::node) enum PrivateMarker {
    Absent,
    Started,
    Corrupt,
}
pub(super) struct Archive {
    dir: PathBuf,
    // Read through the pinned directory on Windows and by tests.
    #[cfg_attr(not(any(windows, test)), allow(dead_code))]
    journal: JournalDirectory,
    // Unix: a file lock on `chain/writer` (or the vacant root). Windows:
    // `windows::Lease` on `chain/writer` in the pinned directory.
    #[cfg(not(windows))]
    owner: Option<WriterLease>,
    #[cfg(windows)]
    owner: Option<windows::Lease>,
    // Unix: the writer keeps `chain/commit` open and flocks it per commit.
    // Windows: the exclusive lease on `chain/commit` held during a commit.
    #[cfg(not(windows))]
    commit_gate: Option<File>,
    #[cfg(windows)]
    commit_gate: Option<windows::Lease>,
    uncertain: Option<InputLocation>,
    commit_locked: bool,
    inventory: Option<Inventory>,
    identity_binding: Hash,
    inventory_identity: bool,
    unreadable_slot: Option<u64>,
    verified_tail: Option<(InputLocation, FileStamp)>,
    // Unix: `commit-index-pending`. Windows: a scratch stream in the pinned
    // directory, published through the index's redo journal.
    converting_index: Option<ReadFile>,
    repair_dirty: bool,
    next: u64,
    read_through: Option<u64>,
    bytes: u64,
    prefix: JournalPrefix,
    sealed_from: Option<u64>,
    new_identity: Option<Vec<u8>>,
    identity_bytes: u64,
    #[cfg(not(windows))]
    space: DiskReservation,
    #[cfg(not(windows))]
    registrations: DiskReservation,
    #[cfg(test)]
    interrupt: Option<CommitPhase>,
    #[cfg(test)]
    commit_trace: Vec<CommitPhase>,
    #[cfg(test)]
    trace_commits: bool,
    #[cfg(all(test, not(windows)))]
    buffer_fixture_commits: bool,
}

// The archive creates the writer lease with `create_new` and `try_lock`
// or acquires it with `open` and `try_lock`. A held lease returns `Pending`.
// Windows uses `windows::{create_writer_lease, try_lease_writer}`.
#[cfg(not(windows))]
struct WriterLease(File);

#[cfg(not(windows))]
impl WriterLease {
    fn acquire(dir: &Path) -> Result<Self> {
        let file = File::options().write(true).open(dir.join("writer"))?;
        file.try_lock().map_err(lock_error)?;
        Ok(Self(file))
    }
}

#[cfg(not(windows))]
impl Drop for WriterLease {
    fn drop(&mut self) {
        // A concurrent fork can briefly inherit this descriptor before exec.
        // Release the lease even while that descriptor is still open.
        let _ = self.0.unlock();
    }
}

fn read_registration_ids(
    file: ReadFile,
    release: Release,
    registered: &[Registration],
) -> std::io::Result<Option<Vec<Hash>>> {
    let mut file = BufReader::new(file);
    let mut height = [0; 8];
    let mut block = [0; 32];
    file.read_exact(&mut height)?;
    file.read_exact(&mut block)?;
    if u64::from_le_bytes(height) != release.point.height || block != release.block_id {
        return Ok(None);
    }
    let mut ids = Vec::new();
    for row in registered {
        let mut commit = [0; 32];
        file.read_exact(&mut commit)?;
        if commit != row.id {
            return Ok(None);
        }
        ids.push(commit);
    }
    let mut tail = [0];
    Ok((file.read(&mut tail)? == 0).then_some(ids))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CommitPhase {
    FileSync,
    Rename,
    DirectorySync,
    IndexSync,
    // Unix only: the pending end's sync and the hard-link recovery fence.
    // A Windows redo publication covers both.
    #[cfg(not(windows))]
    EndFileSync,
    #[cfg(not(windows))]
    FenceSync,
    EndRename,
    EndDirectorySync,
}

pub(super) struct InspectionSnapshot {
    identity: Vec<u8>,
    pub prefix: JournalPrefix,
}

impl InspectionSnapshot {
    pub fn capture(path: &Path, available: Option<u128>) -> Result<Self> {
        let dir = path.join("chain");
        inspect_commit(&dir, || {
            if dir.join(inventory::END_PREVIOUS).try_exists()? {
                return Err(Failure::Pending);
            }
            #[cfg(not(windows))]
            let identity = Archive::read_identity_bounded(path, available)?;
            // Windows: record zero's redo verification reads are charged
            // with the captured identity. Inspection meters every read.
            #[cfg(windows)]
            let (identity, verified) = Archive::read_identity_counted(path, available)?;
            #[cfg_attr(not(windows), allow(unused_mut))]
            let mut prefix =
                JournalPrefix::capture_identity(path, available, Some(&identity), &mut None)?;
            #[cfg(windows)]
            {
                prefix.inventory_reads = prefix.inventory_reads.saturating_add(verified);
            }
            Ok(Self { identity, prefix })
        })
    }

    pub fn identity_memory(&self) -> u128 {
        self.identity.len() as u128 * 6
    }

    /// Charge the identity and the inventory reads the capture made.
    pub fn charge_identity(&self, reads: &mut dyn CatalogReadBudget) -> Result<()> {
        let bytes = (self.identity.len() as u64)
            .checked_add(self.prefix.inventory_reads)
            .ok_or(Failure::StagingCapacity(INSPECTION_READ_CAPACITY))?;
        charge_read(&mut Some(reads), bytes)
    }

    pub fn selected_rejections(&self, genesis: Hash) -> Result<Vec<Rejection>> {
        Archive::identity_rejections(&self.identity, genesis)
    }
}

#[derive(Clone, Copy)]
struct CapturedRecord {
    bytes: u64,
    stamp: Option<FileStamp>,
    expected: Option<InputLocation>,
}

impl CapturedRecord {
    fn open(self, path: &Path) -> Result<File> {
        let (file, metadata) = open_numbered(path)?;
        if metadata.len() != self.bytes || file_stamp(&metadata) != self.stamp {
            return Err(Failure::Pending);
        }
        Ok(file)
    }

    #[cfg(windows)]
    fn open_verified(
        self,
        directory: &windows::Directory,
        path: &Path,
        reads: &mut Option<&mut dyn CatalogReadBudget>,
    ) -> Result<ReadFile> {
        let file = windows::open_verified_entry_metered(
            directory,
            &windows::leaf(path)?,
            |bytes| bytes <= RECORD_BYTES,
            reads,
        )?
        .map_err(windows::inventory_error)?;
        if read_length(&file)? != self.bytes {
            return Err(Failure::Pending);
        }
        Ok(file)
    }
}

#[derive(Clone, Default)]
pub(super) struct JournalPrefix {
    last: u64,
    records: Vec<CapturedRecord>,
    sealed_from: Option<u64>,
    inventory: Option<Inventory>,
    identity_budget: (u128, u128),
    identity_digest: Option<Hash>,
    // Bytes of `committed-end`, the index header and rows read by capture.
    inventory_reads: u64,
}

impl JournalPrefix {
    pub fn capture(data: &Path, available: Option<u128>) -> Result<Self> {
        let raw = match Archive::read_identity_bounded(data, available) {
            Ok(raw) => Some(raw),
            Err(Failure::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(error),
        };
        Self::capture_identity(data, available, raw.as_deref(), &mut None)
    }

    /// With `reads`, the inventory reads (`committed-end`, the index header
    /// and one row per captured record) are charged like the journal's.
    fn capture_identity(
        data: &Path,
        available: Option<u128>,
        raw: Option<&[u8]>,
        reads: &mut Option<&mut dyn CatalogReadBudget>,
    ) -> Result<Self> {
        let dir = data.join("chain");
        let mut inventory_reads = 0;
        let (sealed_from, inventory) = match raw {
            Some(raw) => {
                let (sealed, content) = Archive::identity_content(raw)?;
                let binding = inventory::binding(content.remaining_bytes());
                let inventory =
                    Inventory::open_counted(&dir, binding, reads, &mut inventory_reads)?;
                if raw.starts_with(MAGIC) && inventory.is_none() {
                    return Err(Failure::Pending);
                }
                if inventory.is_some() {
                    inventory_reads += inventory::END_BYTES;
                    charge_read(reads, inventory::END_BYTES)?;
                }
                (sealed, inventory)
            }
            None => (None, None),
        };
        let last = match inventory {
            Some(commit) => commit.last,
            None => match journal_end(&dir) {
                Err(Failure::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => 0,
                other => other?,
            },
        };
        if last != 0 && raw.is_none() {
            return Err(Failure::Pending);
        }
        // A damaged index leaves the prefix empty for replay to report; an
        // I/O failure (EMFILE) is not damage and keeps its error.
        // A refused inspection charge for the index is not damage.
        let mut index = inventory
            .map(|inventory| inventory.open_index_counted(&dir, reads, &mut inventory_reads))
            .transpose()
            .or_else(|error| match error {
                Failure::StagingCapacity(_) => Err(error),
                error => keep_io_error(error),
            })?;
        if inventory.is_some() && last == 0 && index.is_none() {
            return Err(Failure::Pending);
        }
        if index.is_some() {
            inventory_reads += inventory::INDEX_HEADER_BYTES;
            charge_read(reads, inventory::INDEX_HEADER_BYTES)?;
        }
        let empty_identity = (MAGIC.len() + 8 + 32 + 1) as u128;
        let identity_budget = raw.map_or((empty_identity, empty_identity * 6), |raw| {
            let bytes = raw.len() as u128;
            let replacement = if raw.starts_with(MAGIC) {
                0
            } else {
                bytes + if sealed_from.is_none() { 8 } else { 0 }
            };
            (replacement, bytes * 6)
        });
        let mut records = Vec::new();
        for number in 1..=last {
            let path = record_path(&dir, number);
            // Leave an unreadable slot for inspection to report during replay.
            let Some((_, metadata)) = open_numbered(&path).map(Some).or_else(keep_io_error)? else {
                break;
            };
            let bytes = metadata.len();
            let expected = if inventory.is_some() {
                let sealed = sealed_from.is_some_and(|first| number >= first);
                if index.is_some() {
                    inventory_reads += inventory::ROW_BYTES;
                    charge_read(reads, inventory::ROW_BYTES)?;
                }
                let Some(row) = index
                    .as_mut()
                    .map(|file| Inventory::row(file, number, sealed))
                    .transpose()
                    .or_else(keep_io_error)?
                    .filter(|row| row.bytes == bytes)
                else {
                    break;
                };
                Some(row)
            } else {
                None
            };
            if records.len() == records.capacity() {
                let growth = records.len().max(1);
                let slots = records.len() as u128 + growth as u128;
                capacity::check_planning_memory(
                    (slots + records.capacity() as u128) * size_of::<CapturedRecord>() as u128
                        + identity_budget.1,
                    available,
                )?;
                records
                    .try_reserve_exact(growth)
                    .map_err(|_| Failure::Pending)?;
            }
            records.push(CapturedRecord {
                bytes,
                stamp: file_stamp(&metadata),
                expected,
            });
        }
        Ok(Self {
            last,
            records,
            sealed_from,
            inventory,
            identity_budget,
            identity_digest: raw.map(inventory::binding),
            inventory_reads,
        })
    }

    pub fn load_capacity_input(
        &self,
        data: &Path,
        number: u64,
        allowance: capacity::MemoryAllowance,
    ) -> Result<(BlockInput, u128)> {
        let captured = self
            .records
            .get(usize::try_from(number - 1).map_err(|_| Failure::Pending)?)
            .ok_or(Failure::Pending)?;
        let path = record_path(&data.join("chain"), number);
        let file = captured.open(&path)?;
        let bytes = u128::from(captured.bytes) * 3 + RECORD_BUFFER_BYTES as u128;
        allowance.check(bytes)?;
        let sealed = self.sealed_from.is_some_and(|first| number >= first);
        let (record, actual, _) = Archive::decode_record(file, number, captured.bytes, sealed)?;
        if captured
            .expected
            .is_some_and(|expected| !same_record(expected, actual))
        {
            return Err(Failure::Pending);
        }
        match record {
            Record::Block(input, _, _) | Record::Sibling(input) => Ok((input, bytes)),
            _ => Err(Failure::Pending),
        }
    }

    pub fn record_count(&self) -> u128 {
        self.records.len() as u128
    }

    pub fn identity_budget(&self) -> (u128, u128) {
        self.identity_budget
    }

    pub fn has_records(&self) -> bool {
        self.last != 0
    }

    pub fn seals(&self, number: u64) -> bool {
        self.sealed_from.is_some_and(|first| number >= first)
    }

    /// The slot of the first commit after the captured prefix.
    pub fn next_slot(&self) -> u64 {
        self.last.saturating_add(1)
    }

    pub fn complete(&self) -> bool {
        self.records.len() as u64 == self.last
    }

    pub fn plan_inventory_install(&self, plan: &mut capacity::Plan, chain: &Path) -> Result<()> {
        if self.inventory.is_none() {
            plan.writes(
                chain,
                capacity::Category::Lookback,
                u128::from(Inventory::index_end(self.last)?),
            )?;
            plan.writes(
                chain,
                capacity::Category::Lookback,
                u128::from(inventory::END_BYTES),
            )?;
        }
        Ok(())
    }

    pub fn memory_bytes(&self) -> u128 {
        (self.records.capacity() * size_of::<CapturedRecord>()) as u128
    }

    pub fn inspect(data: &Path, available: Option<u128>) -> Result<Self> {
        let dir = data.join("chain");
        inspect_commit(&dir, || {
            // Preflight plans the writer that opens next, not a reader. A
            // recovery fence left by an interrupted commit is planned at the
            // current committed end: every record and index row up to it is
            // already synced, and the writer resolves the fence at open
            // without new allocations. Inspection still waits.
            match Self::capture(data, available) {
                Ok(prefix) if prefix.complete() => Ok(prefix),
                // Inspection and writer open both return `Pending` when a
                // committed record is missing.
                Ok(_) => Err(Failure::Pending),
                Err(Failure::CapacityPending(mut report)) => {
                    report.inventory_complete = false;
                    Err(Failure::CapacityPending(report))
                }
                Err(error) => Err(error),
            }
        })
    }
}

fn blob(raw: &[u8], out: &mut Vec<u8>) {
    VarU64(raw.len() as u64).encode(out);
    out.extend_from_slice(raw);
}

fn write_blob(out: &mut (impl Write + ?Sized), raw: &[u8]) -> io::Result<()> {
    out.write_all(&VarU64(raw.len() as u64).encode_to_vec())?;
    out.write_all(raw)
}

#[cfg(not(windows))]
fn unix_stage_name(name: &std::ffi::OsStr) -> bool {
    fn canonical_decimal<T: std::str::FromStr + ToString>(value: &str) -> bool {
        value
            .parse::<T>()
            .is_ok_and(|number| number.to_string() == value)
    }

    name.to_str()
        .and_then(|name| name.strip_prefix("pending-"))
        .and_then(|suffix| suffix.split_once('-'))
        .is_some_and(|(pid, word)| canonical_decimal::<u32>(pid) && canonical_decimal::<u64>(word))
}

#[cfg(not(windows))]
fn clean_unix_stages(dir: &Path) -> std::io::Result<()> {
    let mut removed = false;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if unix_stage_name(&entry.file_name()) && entry.file_type()?.is_file() {
            fs::remove_file(entry.path())?;
            removed = true;
        }
    }
    if removed {
        File::open(dir)?.sync_all()?;
    }
    Ok(())
}

/// The immutable journal prefix selected by one inspection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InspectionExtent {
    /// Highest record number captured when the archive was opened.
    pub last_record: u64,
    /// Decoded records, including the identity at record zero.
    pub decoded_records: u64,
    pub decoded_bytes: u64,
}

/// Barriers of the Windows journal publications that tests reached, and
/// the one at which the next publication fails (`Interrupted`).
#[cfg(all(test, windows))]
#[derive(Default)]
pub(super) struct WindowsBarriers {
    /// Each barrier reached, with the name it published.
    pub seen: Vec<(&'static str, nacre_host::windows::commit::Barrier)>,
    /// Fail at this position of `seen`.
    pub fail_at: Option<usize>,
    /// Fail at the first occurrence of this barrier for this name.
    pub fail_on: Option<(&'static str, nacre_host::windows::commit::Barrier)>,
    /// Runs at the failing barrier first (power-cut fixtures park here).
    pub at_failure: Option<Box<dyn Fn()>>,
}

#[cfg(all(test, windows))]
thread_local! {
    pub(super) static WINDOWS_BARRIERS: std::cell::RefCell<WindowsBarriers> =
        std::cell::RefCell::default();
}

/// The publication hook of the Windows journal: the record stage
/// (`RECORD_STAGE`), the commit index, the committed end and record zero.
/// Tests interrupt a commit at each of its barriers.
#[cfg(windows)]
fn journal_publish_checkpoint(
    _target: &'static str,
) -> impl FnMut(nacre_host::windows::commit::Barrier) -> io::Result<()> {
    move |_at| {
        #[cfg(test)]
        {
            let failing = WINDOWS_BARRIERS.with_borrow_mut(|barriers| {
                let position = barriers.seen.len();
                barriers.seen.push((_target, _at));
                let failing =
                    barriers.fail_at == Some(position) || barriers.fail_on == Some((_target, _at));
                if failing {
                    barriers.fail_at = None;
                    barriers.fail_on = None;
                }
                failing.then(|| barriers.at_failure.take())
            });
            if let Some(at_failure) = failing {
                if let Some(at_failure) = at_failure {
                    at_failure();
                }
                return Err(ErrorKind::Interrupted.into());
            }
        }
        Ok(())
    }
}

/// The name a record stage publishes under, for the barrier hook.
#[cfg(windows)]
const RECORD_STAGE: &str = "record";

#[cfg(all(test, windows))]
pub(super) fn inventory_end_name() -> &'static str {
    inventory::END
}

#[cfg(not(windows))]
fn remove_pending(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

#[cfg(not(windows))]
fn rename_synced(
    mut file: BufWriter<File>,
    pending: &Path,
    destination: &Path,
    write: impl FnOnce(&mut dyn Write) -> io::Result<()>,
) -> io::Result<()> {
    let result = write(&mut file).and_then(|()| file.flush());
    // Discard the buffer on failure. Drop must not try the failed write again.
    let (file, _) = file.into_parts();
    let result = result.and_then(|()| file.sync_all());
    drop(file);
    let result = result.and_then(|()| fs::rename(pending, destination));
    if result.is_err() {
        // The next attempt also clears the temporary name before sampling.
        // Preserve the original failure if cleanup itself fails.
        let _ = remove_pending(pending);
    }
    result
}

#[cfg(not(windows))]
fn sync_publication(dir: &File, _record: &str) -> io::Result<()> {
    #[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
    if let Some((errno, complete)) = super::descriptor_tests::take_sync_failure(_record) {
        if complete {
            dir.sync_all()?;
        }
        return Err(io::Error::from_raw_os_error(errno));
    }
    dir.sync_all()
}

fn record_io(error: std::io::Error) -> Failure {
    if error.kind() == ErrorKind::UnexpectedEof {
        Failure::Pending
    } else {
        error.into()
    }
}

#[cfg(windows)]
pub(super) use windows::{PinnedStream as ReadFile, open_read};

#[cfg(not(windows))]
pub(super) type ReadFile = File;

#[cfg(not(windows))]
pub(super) fn open_read(path: &Path) -> io::Result<ReadFile> {
    let named = fs::symlink_metadata(path)?;
    if !named.is_file() {
        return Err(ErrorKind::InvalidData.into());
    }
    let file = File::open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let opened = file.metadata()?;
        if (opened.dev(), opened.ino()) != (named.dev(), named.ino()) {
            return Err(ErrorKind::InvalidData.into());
        }
    }
    Ok(file)
}

fn read_length(file: &ReadFile) -> io::Result<u64> {
    #[cfg(windows)]
    return Ok(file.stamp()?.length);
    #[cfg(not(windows))]
    return Ok(file.metadata()?.len());
}

fn plan_row_limit() -> u64 {
    64 * crate::wire::ROWS_PER_COMPARISON
}

fn plan_byte_limit() -> u64 {
    1 + 32 + 1 + 10 + 8 * plan_row_limit()
}

fn check_plan_count(bond: u128, rows: u64, remaining: u64) -> Result<()> {
    require(
        bond > 0 && (1..=plan_row_limit()).contains(&rows) && rows <= remaining / 8,
        "sample plan count",
    )
}

#[cfg(test)]
fn check_record_capacity(index: u64, previous_bytes: u64, length: u64) -> Result<()> {
    if index == u64::MAX || length > RECORD_BYTES || previous_bytes.checked_add(length).is_none() {
        return Err(Failure::StagingCapacity("block journal"));
    }
    Ok(())
}

// The optional hasher accumulates a sealed record's framed bytes.
struct RecordReader<R = ReadFile>(Take<BufReader<R>>, Option<Hasher>);

impl<R: Read> RecordReader<R> {
    #[cfg(test)]
    fn new(input: R, length: u64) -> Self {
        Self(
            BufReader::with_capacity(CAPACITY_SCAN_BUFFER_BYTES, input).take(length),
            None,
        )
    }

    fn fixed<T: Decode, const N: usize>(&mut self) -> Result<T> {
        let mut bytes = [0; N];
        self.0.read_exact(&mut bytes).map_err(record_io)?;
        if let Some(digest) = &mut self.1 {
            digest.update(&bytes);
        }
        Ok(T::decode_exact(&bytes)?)
    }

    fn count(&mut self) -> Result<u64> {
        let mut bytes = [0; 10];
        for i in 0..bytes.len() {
            bytes[i] = self.fixed::<u8, 1>()?;
            if bytes[i] < 128 {
                return Ok(VarU64::decode_exact(&bytes[..=i])?.0);
            }
        }
        Err(Failure::Invalid("journal varint"))
    }

    fn blob_length(&mut self, limit: u64) -> Result<u64> {
        let length = self.count()?;
        if length > limit || length > self.0.limit() {
            return Err(Failure::Pending);
        }
        Ok(length)
    }

    fn bytes(&mut self, length: u64) -> Result<Vec<u8>> {
        let length =
            usize::try_from(length).map_err(|_| Failure::StagingCapacity("record bytes"))?;
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(length)
            .map_err(|_| Failure::StagingCapacity("record bytes"))?;
        bytes.resize(length, 0);
        self.0.read_exact(&mut bytes).map_err(record_io)?;
        if let Some(digest) = &mut self.1 {
            digest.update(&bytes);
        }
        Ok(bytes)
    }

    fn blob(&mut self, limit: u64) -> Result<Vec<u8>> {
        let length = self.blob_length(limit)?;
        self.bytes(length)
    }

    fn verdict_proof(&mut self) -> Result<Vec<u8>> {
        let proof = self.blob(ACTIVE_PROOF_BYTES)?;
        check_verdict_proof(&proof)?;
        Ok(proof)
    }

    fn input_blob(&mut self, limit: u64) -> Result<Vec<u8>> {
        #[cfg(test)]
        return super::coordinator::raw_buffer(|| self.blob(limit));
        #[cfg(not(test))]
        self.blob(limit)
    }

    fn payload_count(&mut self, header: &BlockHeader, version: BlockVersion) -> Result<u64> {
        let count = self.count()?;
        // A framing upper bound. Each comparison has at least the stored
        // positions; a BlockBody 8 may add one coverage supplement. Replay
        // checks the exact shape and detached occurrences.
        let supplement = u64::from(version == BlockVersion::Founding);
        require(
            count <= header.item_count / crate::shape::min_comparison_rows(version) + supplement
                && count <= self.0.limit() / 33,
            "archive payload count",
        )?;
        Ok(count)
    }

    fn models(&mut self, header: &BlockHeader, version: BlockVersion) -> Result<Vec<Hash>> {
        let count = self.model_count(header, version)?;
        let mut models = Vec::new();
        models
            .try_reserve_exact(count as usize)
            .map_err(|_| Failure::Pending)?;
        for _ in 0..count {
            models.push(self.fixed::<Hash, 32>()?);
        }
        Ok(models)
    }

    fn model_count(&mut self, header: &BlockHeader, version: BlockVersion) -> Result<u64> {
        let count = self.count()?;
        require(
            count <= 1 + header.item_count / crate::shape::min_comparison_rows(version)
                && count <= self.0.limit() / 32,
            "journal model inventory",
        )?;
        Ok(count)
    }

    #[cfg(test)]
    fn finish(self) -> Result<R> {
        require(self.0.limit() == 0, "journal trailing bytes")?;
        let mut reader = self.0.into_inner();
        require(reader.read(&mut [0])? == 0, "journal trailing bytes")?;
        Ok(reader.into_inner())
    }
}

impl<R: Read + Seek> RecordReader<R> {
    fn skip(&mut self, length: u64) -> Result<()> {
        if length > 0 {
            // A declared length beyond the record's own extent is a short
            // record. The checked skip rejects offset overflow.
            let remaining = self
                .0
                .limit()
                .checked_sub(length - 1)
                .ok_or(Failure::Pending)?;
            let offset = i64::try_from(length - 1).map_err(|_| Failure::Pending)?;
            self.0.get_mut().seek_relative(offset)?;
            self.0.set_limit(remaining);
            // Reading the last byte also detects a short file after a seek.
            self.fixed::<u8, 1>()?;
        }
        Ok(())
    }

    #[cfg(test)]
    fn record(&mut self, materialize: bool) -> Result<JournalRecord> {
        let tag = self.fixed::<u8, 1>()?;
        Ok(match tag {
            1 | 5 | CHECKED_BLOCK => JournalRecord::Block(self.block(tag, materialize)?),
            2 => JournalRecord::Other(Record::Proof(Verdict {
                upheld: self.fixed::<bool, 1>()?,
                local: self.fixed::<bool, 1>()?,
                proof: self.verdict_proof()?,
            })),
            3 => JournalRecord::Other(Record::Head(
                self.fixed::<Hash, 32>()?,
                (self.fixed::<u64, 8>()?, self.fixed::<Hash, 32>()?),
            )),
            4 => JournalRecord::Other(Record::Stop(Conflict::SuperiorHistory {
                checkpoint: self.fixed::<Hash, 32>()?,
                candidate: self.fixed::<Hash, 32>()?,
                common_height: self.fixed::<u64, 8>()?,
            })),
            RECOVERY => JournalRecord::Other(Record::Recover(Recovery {
                pin: (self.fixed::<u64, 8>()?, self.fixed::<Hash, 32>()?),
                declined: self.fixed::<Hash, 32>()?,
            })),
            _ => return Err(Failure::Invalid("journal record")),
        })
    }

    #[cfg(test)]
    fn block(&mut self, tag: u8, materialize: bool) -> Result<JournalBlock> {
        let raw_header = self.blob(BlockHeader::MAX_ENCODED_LEN as u64)?;
        let envelope = HeaderEnvelope::decode_framed(&raw_header)?;
        let header = envelope.fields();
        let checked = (tag == CHECKED_BLOCK)
            .then(|| RegistrationSummary::read(self))
            .transpose()?;
        let mut room = header.package_bytes;
        let body_bytes = self.blob_length(room)?;
        room -= body_bytes;

        // Version and canonical varint fit in this prefix. Reads stay inside
        // the body even if the following payload or proof could complete it.
        let mut prefix = [0; 2 + 10];
        let body = if materialize {
            self.bytes(body_bytes)?
        } else {
            let count = body_bytes.min(prefix.len() as u64) as usize;
            self.0.read_exact(&mut prefix[..count]).map_err(record_io)?;
            self.skip(body_bytes - count as u64)?;
            Vec::new()
        };
        let registrations = if tag != 5 {
            let prefix = if materialize {
                body.as_slice()
            } else {
                &prefix[..body_bytes.min(prefix.len() as u64) as usize]
            };
            Some(registration_estimate(
                &envelope, body_bytes, prefix, checked,
            )?)
        } else {
            None
        };
        let count = self.payload_count(header, envelope.version())?;
        let mut payloads = BTreeMap::new();
        // A founding record may hold one coverage supplement under its
        // target model ID; replay verifies it against the page.
        let mut supplement = envelope.version() == BlockVersion::Founding;
        for _ in 0..count {
            let id = self.fixed::<Hash, 32>()?;
            let length = self.blob_length(room)?;
            room -= length;
            if materialize {
                let raw = self.bytes(length)?;
                if h(HashContext::EditPayload, &raw) != id && !std::mem::take(&mut supplement) {
                    return Err(Failure::Pending);
                }
                require(payloads.insert(id, raw).is_none(), "archive payload")?;
            } else {
                self.skip(length)?;
            }
        }
        let proof_length = self.blob_length(proof_limit(envelope.version()))?;
        require(tag != 5 || proof_length == 0, "sibling record")?;
        let proof = if materialize {
            self.bytes(proof_length)?
        } else {
            self.skip(proof_length)?;
            Vec::new()
        };
        let input = materialize.then(|| {
            let input = BlockInput {
                header: raw_header,
                body,
                payloads,
            };
            if tag == 5 {
                Record::Sibling(input)
            } else {
                Record::Block(input, (!proof.is_empty()).then_some(proof), checked)
            }
        });
        Ok(JournalBlock {
            header: envelope,
            body_bytes,
            registrations,
            input,
        })
    }
}

#[allow(
    clippy::large_enum_variant,
    reason = "The bounded scan keeps its decoded header on the stack."
)]
#[cfg(test)]
#[allow(dead_code)]
enum JournalRecord {
    Block(JournalBlock),
    Other(Record),
}

#[cfg(test)]
#[allow(dead_code)]
struct JournalBlock {
    header: HeaderEnvelope,
    body_bytes: u64,
    registrations: Option<RegistrationEstimate>,
    input: Option<Record>,
}

#[cfg(not(windows))]
#[derive(Default)]
pub(super) struct DiskReservation {
    remaining: u64,
}

#[cfg(not(windows))]
impl DiskReservation {
    pub fn invalidate(&mut self) {
        self.remaining = 0;
    }

    pub fn reserve(&mut self, path: &Path, bytes: u64) -> Result<()> {
        if self.remaining < bytes {
            self.invalidate();
            let available = reservation_available(path, bytes)
                .map_err(Failure::opening_store)?
                .ok_or_else(|| capacity::unmeasured_disk(path, bytes))?;
            if available < u128::from(bytes) {
                return Err(Failure::DiskShortage {
                    required: u128::from(bytes),
                    available,
                });
            }
            self.remaining = available.min(u128::from(bytes.max(64 << 20))) as u64;
        }
        self.remaining -= bytes;
        Ok(())
    }
}

#[cfg(not(windows))]
fn reservation_available(path: &Path, _bytes: u64) -> nacre_store::Result<Option<u128>> {
    #[cfg(all(test, unix))]
    if let Some(result) =
        DISK_SAMPLE.with_borrow(|sample| sample.as_ref().map(|sample| sample(path, _bytes)))
    {
        return result;
    }
    nacre_store::available_disk_bytes(path)
}

#[cfg(all(test, unix))]
type DiskSample = Box<dyn Fn(&Path, u64) -> nacre_store::Result<Option<u128>>>;

#[cfg(all(test, unix))]
thread_local! {
    static DISK_SAMPLE: std::cell::RefCell<Option<DiskSample>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(all(test, unix))]
pub(super) fn with_disk_sample<T>(
    sample: impl Fn(&Path, u64) -> nacre_store::Result<u128> + 'static,
    test: impl FnOnce() -> T,
) -> T {
    with_disk_reading(move |path, bytes| sample(path, bytes).map(Some), test)
}

#[cfg(all(test, unix))]
pub(super) fn with_disk_reading<T>(
    sample: impl Fn(&Path, u64) -> nacre_store::Result<Option<u128>> + 'static,
    test: impl FnOnce() -> T,
) -> T {
    struct Reset(Option<DiskSample>);
    impl Drop for Reset {
        fn drop(&mut self) {
            DISK_SAMPLE.replace(self.0.take());
        }
    }
    let _reset = Reset(DISK_SAMPLE.replace(Some(Box::new(sample))));
    test()
}

#[cfg(not(windows))]
pub(super) fn private_dir(path: &Path) -> Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)?;
    let metadata = fs::symlink_metadata(path)?;
    require(metadata.is_dir(), "archive directory")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o777 != 0o700 {
            fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
        }
    }
    Ok(())
}

#[cfg(windows)]
pub(super) fn private_dir(path: &Path) -> Result<()> {
    Ok(windows::private_directory(path).map(drop)?)
}

#[cfg(test)]
pub(super) fn write_mutable_fixture(path: &Path, bytes: &[u8]) {
    #[cfg(not(windows))]
    fs::write(path, bytes).unwrap();
    #[cfg(windows)]
    {
        let path = windows::absolute_path(path).unwrap();
        let directory = windows::Directory::open_private(path.parent().unwrap()).unwrap();
        let file = directory
            .open_mutable(&windows::leaf(&path).unwrap())
            .unwrap();
        file.io().write_all_at(0, bytes).unwrap();
        file.io().set_len(bytes.len() as u64).unwrap();
    }
}

#[cfg(test)]
pub(super) fn write_inspection_fixture(path: &Path, bytes: &[u8]) {
    #[cfg(not(windows))]
    fs::write(path, bytes).unwrap();
    #[cfg(windows)]
    {
        let path = windows::absolute_path(path).unwrap();
        let directory = windows::Directory::open_private(path.parent().unwrap()).unwrap();
        let file = directory
            .create_file(&windows::leaf(&path).unwrap())
            .unwrap();
        file.io().write_all_at(0, bytes).unwrap();
    }
}

/// An unsealed legacy record of an ambiguous role (Head, Stop, plain
/// candidate or sibling) is trusted only with prior evidence for its slot,
/// which the trusted-copy repair path records.
#[cfg(test)]
pub(super) fn trust_legacy_fixture_slot(data: &Path, content: &[u8], number: u64) {
    let chain = data.join("chain");
    let location = fingerprint_record(&record_path(&chain, number), number, false).unwrap();
    Inventory::new(inventory::binding(content), 0)
        .remember_prior(&chain, location)
        .unwrap();
}

pub(super) fn inspection_model_dir(source: &Path, scratch: &Path) -> Result<PathBuf> {
    with_inspection_model_dir(source, scratch, Ok)
}

pub(super) fn with_inspection_model_dir<T>(
    source: &Path,
    scratch: &Path,
    open: impl FnOnce(PathBuf) -> Result<T>,
) -> Result<T> {
    #[cfg(windows)]
    let scratch_path = scratch;
    #[cfg(windows)]
    let (source, scratch) = windows::inspection_roots(source, scratch)?;
    #[cfg(not(windows))]
    let scratch = {
        let source = source.canonicalize()?;
        if !scratch.try_exists()? {
            let parent = scratch
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            require(
                !parent.canonicalize()?.starts_with(&source),
                "inspection scratch directory",
            )?;
            private_dir(scratch)?;
        }
        let scratch = scratch.canonicalize()?;
        require(
            !scratch.starts_with(&source),
            "inspection scratch directory",
        )?;
        scratch
    };
    static NEXT: AtomicU64 = AtomicU64::new(0);
    loop {
        let name = format!(
            "model-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
        );
        #[cfg(not(windows))]
        let path = scratch.join(&name);
        #[cfg(not(windows))]
        let builder = fs::DirBuilder::new();
        #[cfg(unix)]
        let builder = {
            use std::os::unix::fs::DirBuilderExt;
            let mut builder = builder;
            builder.mode(0o700);
            builder
        };
        #[cfg(not(windows))]
        let created = builder.create(&path).map(|()| path);
        #[cfg(windows)]
        let created = windows::create_private_child(&scratch, &windows::Name::text(&name)?);
        match created {
            #[cfg(not(windows))]
            Ok(path) => return open(path),
            #[cfg(windows)]
            Ok(child) => {
                let result = open(windows::absolute_path(scratch_path)?.join(name))?;
                source.revalidate()?;
                child.revalidate()?;
                return Ok(result);
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error.into()),
        }
    }
}

/// Exact typed originals are retained for the life of this journal, including
/// catalogs replaced on any branch. Inspection only reads the archive.
#[derive(Clone)]
pub(super) struct CatalogArchive<S> {
    disk: Option<Arc<Mutex<CatalogDisk>>>,
    source: S,
    legacy_upgrades: PathBuf,
    writable: bool,
    publisher_copy: Option<ObjectKey>,
    measured_appends: Option<BTreeMap<ObjectKey, u64>>,
}

struct CatalogDisk {
    #[cfg(not(windows))]
    dir: PathBuf,
    #[cfg(not(windows))]
    file: File,
    #[cfg(windows)]
    directory: windows::Directory,
    #[cfg(windows)]
    identity: windows::FileIdentity,
    objects: HashMap<ObjectKey, (u64, u64)>,
    committed: u64,
    publishing: Option<u64>,
    length: u64,
    count: u64,
    allowance: StorageAllowance,
    #[cfg(not(windows))]
    space: DiskReservation,
}

/// A metered scan charges each framed header before reading it, one read per
/// header. Object bytes are charged when the replay catalog reads them.
fn visit_catalog(
    file: impl Read + Seek,
    committed: u64,
    reads: &mut Option<&mut dyn CatalogReadBudget>,
    mut visit: impl FnMut(ObjectKey, u64, u64) -> Result<()>,
) -> Result<()> {
    if committed > CATALOG_FORMAT_END {
        return Err(Failure::Invalid("catalog length"));
    }
    let mut reader = BufReader::new(file);
    let mut at = 0;
    while at < committed {
        if committed - at < CATALOG_HEADER {
            return Err(Failure::Pending);
        }
        charge_read(reads, CATALOG_HEADER)?;
        let mut header = [0; CATALOG_HEADER as usize];
        reader.read_exact(&mut header).map_err(record_io)?;
        let mut r = Reader::new(&header);
        let kind = upgrade::catalog_kind(u8::decode(&mut r)?)
            .ok_or(Failure::Invalid("catalog archive kind"))?;
        let key = ObjectKey::new(kind, Hash::decode(&mut r)?);
        let length = u64::decode(&mut r)?;
        at += CATALOG_HEADER;
        if length > committed - at {
            return Err(Failure::Pending);
        }
        visit(key, at, length)?;
        reader.seek_relative(i64::try_from(length).map_err(|_| Failure::Pending)?)?;
        at += length;
    }
    Ok(())
}

pub(super) fn catalog_capacity(path: &Path) -> Result<(u64, u128)> {
    let path = path.join("exam");
    #[cfg(windows)]
    let directory = match windows::Directory::open_private(&windows::absolute_path(&path)?) {
        Ok(directory) => directory,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok((0, 0)),
        Err(error) => return Err(error.into()),
    };
    #[cfg(windows)]
    let marker =
        match windows::open_verified_entry(&directory, &windows::Name::text("length.v1")?, |size| {
            size == 8
        }) {
            // A pending redo publication of the marker is the writer's to
            // finish. Readers wait as they do for a pending commit inventory.
            Err(error) if error.kind() == ErrorKind::WouldBlock => return Err(Failure::Pending),
            marker => marker,
        };
    #[cfg(not(windows))]
    let marker = open_read(&path.join("length.v1"));
    let committed = read_catalog_marker(marker)?.unwrap_or(0);
    if committed == 0 {
        return Ok((0, 0));
    }
    #[cfg(windows)]
    let opened = windows::PinnedStream::open_read(&directory, &windows::Name::text("objects.v1")?);
    #[cfg(not(windows))]
    let opened = open_read(&path.join("objects.v1"));
    // Committed objects that are gone are a hole, as for a short file and
    // for the catalog open itself: wait for the exact local copy.
    let mut file = match opened {
        Err(error) if error.kind() == ErrorKind::NotFound => return Err(Failure::Pending),
        opened => opened?,
    };
    if read_length(&file)? < committed {
        return Err(Failure::Pending);
    }
    let mut count = 0;
    let mut max_job = 0;
    visit_catalog(&mut file, committed, &mut None, |key, _, len| {
        count += 1;
        if matches!(
            key.kind,
            nacre_exam::ObjectKind::Problem | nacre_exam::ObjectKind::Document
        ) {
            max_job = max_job.max(u128::from(len));
        }
        Ok(())
    })?;
    // A seek alone cannot establish that the committed body bytes exist.
    file.seek(SeekFrom::Start(committed - 1))?;
    file.read_exact(&mut [0]).map_err(record_io)?;
    require(read_length(&file)? >= committed, "catalog prefix")?;
    Ok((count, max_job))
}

fn read_catalog_marker(file: io::Result<impl Read>) -> Result<Option<u64>> {
    let mut file = match file {
        Ok(file) => file,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let mut bytes = [0; 8];
    file.read_exact(&mut bytes).map_err(record_io)?;
    require(file.read(&mut [0])? == 0, "catalog length marker")?;
    Ok(Some(u64::from_le_bytes(bytes)))
}

impl CatalogDisk {
    #[cfg(test)]
    fn open(
        dir: PathBuf,
        writable: bool,
        established: bool,
        allowance: StorageAllowance,
    ) -> Result<Option<Self>> {
        Self::open_with_reads(dir, writable, established, allowance, &mut None)
    }

    fn open_with_reads(
        dir: PathBuf,
        writable: bool,
        established: bool,
        allowance: StorageAllowance,
        reads: &mut Option<&mut dyn CatalogReadBudget>,
    ) -> Result<Option<Self>> {
        #[cfg(windows)]
        let directory = if writable {
            windows::private_directory(&dir)?
        } else {
            match windows::Directory::open_private(&windows::absolute_path(&dir)?) {
                Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
                result => result?,
            }
        };
        #[cfg(windows)]
        if writable {
            windows::recover_named(&directory, "length.v1", |size| size == 8)?;
        }
        #[cfg(windows)]
        let marker = read_catalog_marker(windows::open_verified_entry_metered(
            &directory,
            &windows::Name::text("length.v1")?,
            |size| size == 8,
            reads,
        )?)?;
        #[cfg(not(windows))]
        let marker = {
            let marker = read_catalog_marker(open_read(&dir.join("length.v1")))?;
            if writable {
                clean_unix_stages(&dir)?;
                if marker.is_some() {
                    sync_publication(&File::open(&dir)?, "exam marker")?;
                }
            }
            marker
        };
        if marker.is_some() {
            charge_read(reads, 8)?;
        }
        let committed = marker.unwrap_or(0);
        if committed > CATALOG_FORMAT_END {
            return Err(Failure::Pending);
        }
        #[cfg(not(windows))]
        let opened = Self::open_unix_objects(&dir, writable, committed == 0);
        #[cfg(windows)]
        let opened = windows::PinnedStream::open_catalog(&directory, writable, committed == 0);
        let mut file = match opened {
            Ok(file) => file,
            Err(error) if error.kind() == ErrorKind::NotFound && !writable && committed == 0 => {
                return Ok(None);
            }
            Err(error) if error.kind() == ErrorKind::NotFound && committed != 0 => {
                return Err(Failure::Pending);
            }
            Err(error) => return Err(error.into()),
        };
        let size = read_length(&file)?;
        if size < committed || (established && marker.is_none() && size != 0) {
            return Err(Failure::Pending);
        }

        let mut objects = HashMap::new();
        let mut count = 0;
        visit_catalog(&mut file, committed, reads, |key, offset, length| {
            Self::reserve_index(&mut objects, key)?;
            objects.insert(key, (offset, length));
            count += 1;
            Ok(())
        })?;
        if committed != 0 {
            file.seek(SeekFrom::Start(committed - 1))?;
            file.read_exact(&mut [0]).map_err(record_io)?;
            require(read_length(&file)? >= committed, "catalog prefix")?;
        }
        if writable && size != committed {
            file.set_len(committed)?;
            flush_writable(&file)?;
        }
        Ok(Some(Self {
            #[cfg(not(windows))]
            dir,
            #[cfg(not(windows))]
            file,
            #[cfg(windows)]
            identity: file.identity(),
            #[cfg(windows)]
            directory,
            objects,
            committed,
            publishing: None,
            length: committed,
            count,
            allowance,
            #[cfg(not(windows))]
            space: DiskReservation::default(),
        }))
    }

    #[cfg(not(windows))]
    fn open_unix_objects(dir: &Path, writable: bool, create: bool) -> io::Result<File> {
        let path = dir.join("objects.v1");
        match fs::symlink_metadata(&path) {
            Ok(named) if named.is_file() => {
                let file = File::options().read(true).write(writable).open(&path)?;
                Self::named_length(&file, &named)?;
                Ok(file)
            }
            Ok(_) => Err(ErrorKind::InvalidData.into()),
            Err(error) if writable && create && error.kind() == ErrorKind::NotFound => {
                let mut options = File::options();
                options.read(true).write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    options.mode(0o600);
                }
                options.open(path)
            }
            Err(error) => Err(error),
        }
    }

    #[cfg(not(windows))]
    fn named_length(file: &File, named: &fs::Metadata) -> io::Result<u64> {
        if !named.is_file() {
            return Err(ErrorKind::InvalidData.into());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let opened = file.metadata()?;
            if (named.dev(), named.ino()) != (opened.dev(), opened.ino()) {
                return Err(ErrorKind::InvalidData.into());
            }
        }
        Ok(named.len())
    }

    #[cfg(windows)]
    fn native_marker(directory: &windows::Directory) -> Result<Option<u64>> {
        let file =
            windows::open_verified_entry(directory, &windows::Name::text("length.v1")?, |size| {
                size == 8
            });
        // A pending redo publication (a removed target whose redo
        // copy remains) reads as `Pending`, as on the writer path.
        if file
            .as_ref()
            .is_err_and(|error| error.kind() == ErrorKind::WouldBlock)
        {
            return Err(Failure::Pending);
        }
        read_catalog_marker(file)
    }

    #[cfg(windows)]
    fn open_objects(&self, writable: bool) -> io::Result<ReadFile> {
        let file = windows::PinnedStream::open_catalog(&self.directory, writable, false)?;
        if file.identity() != self.identity || file.stamp()?.length < self.length {
            return Err(ErrorKind::InvalidData.into());
        }
        Ok(file)
    }

    fn check_commit(&self) -> Result<()> {
        #[cfg(not(windows))]
        self.check_objects()?;
        // Opening the pinned stream checks the committed length.
        #[cfg(windows)]
        self.open_objects(false)?;
        Ok(())
    }

    #[cfg(not(windows))]
    fn check_objects(&self) -> Result<u64> {
        let actual = fs::symlink_metadata(self.dir.join("objects.v1"))?;
        let size = Self::named_length(&self.file, &actual)?;
        if size < self.length {
            return Err(Failure::Pending);
        }
        Ok(size)
    }

    #[cfg(not(windows))]
    fn read_objects(&mut self) -> io::Result<&mut File> {
        let named = fs::symlink_metadata(self.dir.join("objects.v1"))?;
        Self::named_length(&self.file, &named)?;
        Ok(&mut self.file)
    }

    fn reserve_index(objects: &mut HashMap<ObjectKey, (u64, u64)>, key: ObjectKey) -> Result<()> {
        if !objects.contains_key(&key) {
            objects
                .try_reserve(1)
                .map_err(|_| Failure::StagingCapacity("catalog archive index"))?;
        }
        Ok(())
    }

    fn append_size(&self, length: u64) -> Result<u64> {
        let record = CATALOG_HEADER.checked_add(length).ok_or(Failure::Pending)?;
        let end = self
            .length
            .checked_add(record)
            .filter(|&end| end <= CATALOG_FORMAT_END)
            .ok_or(Failure::Pending)?;
        if end > self.allowance.bytes || self.count >= self.allowance.entries {
            return Err(Failure::StagingCapacity("catalog archive storage"));
        }
        Ok(record)
    }

    // Windows verifies through the pinned stream, as `read` does, so the
    // estimate counts the same objects as reused on both platforms.
    #[cfg(windows)]
    fn verified(&mut self, key: ObjectKey, length: u64) -> bool {
        let Some(&(offset, bytes)) = self.objects.get(&key) else {
            return false;
        };
        bytes == length
            && self.open_objects(false).is_ok_and(|mut file| {
                file.seek(SeekFrom::Start(offset)).is_ok()
                    && nacre_codec::h_reader(
                        key.kind.context(),
                        Read::by_ref(&mut file).take(length),
                    )
                    .is_ok_and(|hash| hash == (key.id, length))
            })
    }

    #[cfg(not(windows))]
    fn verified(&mut self, key: ObjectKey, length: u64) -> bool {
        let Some(&(offset, bytes)) = self.objects.get(&key) else {
            return false;
        };
        bytes == length
            && self.file.seek(SeekFrom::Start(offset)).is_ok()
            && nacre_codec::h_reader(
                key.kind.context(),
                Read::by_ref(&mut self.file).take(length),
            )
            .is_ok_and(|hash| hash == (key.id, length))
    }

    fn read(
        &mut self,
        key: ObjectKey,
        max_bytes: usize,
        budget: &mut dyn CatalogReadBudget,
    ) -> nacre_exam::Result<Option<Vec<u8>>> {
        let Some(&(offset, length)) = self.objects.get(&key) else {
            return Ok(None);
        };
        if length > max_bytes as u64 {
            return Ok(None);
        }
        let raw = self.read_bytes(offset, length, budget)?;
        Ok(raw.filter(|raw| ObjectKey::from_wire(key.kind, raw) == key))
    }

    fn read_bytes(
        &mut self,
        offset: u64,
        length: u64,
        budget: &mut dyn CatalogReadBudget,
    ) -> nacre_exam::Result<Option<Vec<u8>>> {
        let length = usize::try_from(length).map_err(catalog_storage)?;
        #[cfg(windows)]
        let file = &mut self.open_objects(false).map_err(catalog_io)?;
        #[cfg(not(windows))]
        let file = self.read_objects().map_err(catalog_io)?;
        metered_catalog_read(file, length, budget, |file| {
            let mut raw = Vec::new();
            raw.try_reserve_exact(length).map_err(|_| {
                Self::catalog_failure(Failure::StagingCapacity("catalog archive read buffer"))
            })?;
            file.input
                .seek(SeekFrom::Start(offset))
                .map_err(catalog_io)?;
            raw.resize(length, 0);
            match file.read_exact(&mut raw) {
                Ok(()) => Ok(Some(raw)),
                Err(error) if error.kind() == ErrorKind::UnexpectedEof => Ok(None),
                Err(error) => Err(catalog_io(error)),
            }
        })
    }

    fn catalog_failure(error: Failure) -> nacre_exam::Error {
        match error {
            Failure::Io(error) => catalog_io(error),
            error @ (Failure::DiskShortage { .. }
            | Failure::CapacityPending(_)
            | Failure::StagingCapacity(_)) => catalog_io(io::Error::other(error)),
            other => catalog_storage(other),
        }
    }

    fn append(&mut self, key: ObjectKey, raw: &[u8]) -> Result<()> {
        let length = raw.len() as u64;
        self.write_object(key, length, |file| -> Result<()> {
            Ok(file.write_all(raw)?)
        })?;
        Ok(())
    }

    fn append_for_catalog(&mut self, key: ObjectKey, raw: &[u8]) -> nacre_exam::Result<()> {
        let result = replay_descriptors!("ordinary exam append", self.append(key, raw));
        result.map_err(Self::catalog_failure)
    }

    fn write_object<T, E: From<Failure>>(
        &mut self,
        key: ObjectKey,
        length: u64,
        write: impl FnOnce(&mut ReadFile) -> std::result::Result<T, E>,
    ) -> std::result::Result<T, E> {
        if self.publishing.is_some() {
            self.sync()?;
        }
        let record = self.append_size(length)?;
        Self::reserve_index(&mut self.objects, key)?;

        #[cfg(not(windows))]
        {
            if self.check_objects()? > self.length {
                self.space.invalidate();
                self.file.set_len(self.length).map_err(Failure::from)?;
            }
            self.space.reserve(&self.dir, record)?;
        }
        #[cfg(not(windows))]
        let file = &mut self.file;
        #[cfg(windows)]
        let file = &mut self.open_objects(true).map_err(Failure::from)?;
        let result = (|| {
            file.seek(SeekFrom::Start(self.length))
                .map_err(Failure::from)?;
            #[cfg(windows)]
            {
                if read_length(file).map_err(Failure::from)? > self.length {
                    file.set_len(self.length).map_err(Failure::from)?;
                }
                file.reserve_append(self.length + record)
                    .map_err(Failure::from)?;
            }
            let mut header = vec![key.kind as u8];
            key.id.encode(&mut header);
            length.encode(&mut header);
            file.write_all(&header).map_err(Failure::from)?;
            let output = write(file)?;
            if file.stream_position().map_err(Failure::from)? != self.length + record {
                return Err(Failure::from(io::Error::from(ErrorKind::UnexpectedEof)).into());
            }
            Ok(output)
        })();
        if result.is_err() {
            #[cfg(not(windows))]
            self.space.invalidate();
            // The original failure determines whether the caller can retry.
            // If cleanup fails, the next append or sync discards the tail.
            let _ = file.set_len(self.length);
        } else {
            self.finish_append(key, length);
        }
        result
    }

    fn finish_append(&mut self, key: ObjectKey, length: u64) {
        self.objects
            .insert(key, (self.length + CATALOG_HEADER, length));
        self.length += CATALOG_HEADER + length;
        self.count += 1;
    }

    fn read_staged(
        &mut self,
        key: ObjectKey,
        max_bytes: usize,
        budget: &mut dyn CatalogReadBudget,
    ) -> nacre_exam::Result<Option<CatalogCopy>> {
        let Some(&(offset, length)) = self.objects.get(&key) else {
            return Ok(None);
        };
        if length > max_bytes as u64 {
            return Ok(None);
        }
        if length <= key.kind.max_bytes() as u64 {
            let Some(raw) = self.read_bytes(offset, length, budget)? else {
                return Ok(None);
            };
            return checked_catalog_copy(CatalogCopy::from_wire(key, raw));
        }
        #[cfg(windows)]
        let file = &mut self.open_objects(false).map_err(catalog_io)?;
        #[cfg(not(windows))]
        let file = self.read_objects().map_err(catalog_io)?;
        metered_catalog_read(file, length as usize, budget, |file| {
            file.input
                .seek(SeekFrom::Start(offset))
                .map_err(catalog_io)?;
            let (result, io) = verify_oversized(key, length, file.take(length));
            match io {
                Some(error) => Err(catalog_io(error)),
                None => checked_catalog_copy(result),
            }
        })
    }

    fn append_oversized(
        &mut self,
        key: ObjectKey,
        length: u64,
        input: &mut impl Read,
    ) -> nacre_exam::Result<CatalogCopy> {
        let result = replay_descriptors!(
            "oversized exam append",
            self.write_object(key, length, |file| {
                let reader = CatalogAppend {
                    input: Read::by_ref(input).take(length),
                    output: file,
                };
                let (result, io) = verify_oversized(key, length, reader);
                let copy = match io {
                    Some(error) => return Err(CatalogWriteError::Exam(catalog_io(error))),
                    None => result?,
                };
                if input.read(&mut [0]).map_err(Failure::from)? != 0 {
                    return Err(nacre_exam::Error::WrongCopy(key).into());
                }
                Ok(copy)
            })
        );
        result.map_err(|error| match error {
            CatalogWriteError::Archive(error) => Self::catalog_failure(error),
            CatalogWriteError::Exam(error) => error,
        })
    }

    fn sync(&mut self) -> Result<()> {
        self.sync_with_reads(&mut None)
    }

    /// Charge the eight-byte marker when the sync rereads a published one.
    /// The first sync of a new catalog has no marker to read.
    fn sync_with_reads(&mut self, reads: &mut Option<&mut dyn CatalogReadBudget>) -> Result<()> {
        let result = self.sync_marker(reads);
        #[cfg(not(windows))]
        if result.is_err() {
            self.space.invalidate();
        }
        result
    }

    fn sync_marker(&mut self, reads: &mut Option<&mut dyn CatalogReadBudget>) -> Result<()> {
        #[cfg(not(windows))]
        if self.check_objects()? > self.length {
            self.space.invalidate();
            self.file.set_len(self.length)?;
        }
        #[cfg(windows)]
        let file = self.open_objects(true)?;
        #[cfg(windows)]
        if read_length(&file)? > self.length {
            file.set_len(self.length)?;
        }
        #[cfg(windows)]
        if self.publishing.is_some() {
            windows::recover_named(&self.directory, "length.v1", |size| size == 8)?;
        }
        #[cfg(windows)]
        let marker = Self::native_marker(&self.directory)?;
        #[cfg(not(windows))]
        let marker = read_catalog_marker(open_read(&self.dir.join("length.v1")))?;
        if marker.is_some() {
            charge_read(reads, 8)?;
        }
        if let Some(length) = marker.filter(|length| Some(*length) == self.publishing) {
            #[cfg(not(windows))]
            sync_publication(&File::open(&self.dir)?, "exam marker")?;
            self.committed = length;
            self.publishing = None;
        } else if marker.unwrap_or(0) != self.committed {
            return Err(Failure::Pending);
        }
        if self.length == self.committed {
            return Ok(());
        }
        #[cfg(not(windows))]
        {
            let pending = self.dir.join("length.pending");
            remove_pending(&pending)?;
            self.space.reserve(&self.dir, 8)?;
            let dir = File::open(&self.dir)?;
            flush_writable(&self.file)?;
            self.check_objects()?;
            self.publishing = Some(self.length);
            rename_synced(
                BufWriter::new(File::create(&pending)?),
                &pending,
                &self.dir.join("length.v1"),
                |file| file.write_all(&self.length.to_le_bytes()),
            )?;
            sync_publication(&dir, "exam marker")?;
        }
        #[cfg(windows)]
        {
            flush_writable(&file)?;
            self.publishing = Some(self.length);
            windows::publish_bytes(
                &self.directory,
                &windows::Name::text("length.v1")?,
                &self.length.to_le_bytes(),
            )?;
            file.stamp()?;
        }
        self.committed = self.length;
        self.publishing = None;
        Ok(())
    }
}

enum CatalogWriteError {
    Archive(Failure),
    Exam(nacre_exam::Error),
}

impl From<Failure> for CatalogWriteError {
    fn from(error: Failure) -> Self {
        Self::Archive(error)
    }
}

impl From<nacre_exam::Error> for CatalogWriteError {
    fn from(error: nacre_exam::Error) -> Self {
        Self::Exam(error)
    }
}

struct CatalogAppend<'a, R> {
    input: R,
    output: &'a mut ReadFile,
}

impl<R: Read> Read for CatalogAppend<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.input.read(buf)?;
        self.output.write_all(&buf[..n])?;
        Ok(n)
    }
}

struct CatalogRead<R> {
    input: R,
    consumed: usize,
}

impl<R: Read> Read for CatalogRead<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.input.read(buf)?;
        self.consumed += n;
        Ok(n)
    }
}

fn metered_catalog_read<R: Read, T>(
    input: R,
    length: usize,
    budget: &mut dyn CatalogReadBudget,
    read: impl FnOnce(&mut CatalogRead<R>) -> nacre_exam::Result<T>,
) -> nacre_exam::Result<T> {
    budget.charge(length)?;
    let mut input = CatalogRead { input, consumed: 0 };
    let result = read(&mut input);
    budget.settle(length, input.consumed.min(length));
    result
}

fn flush_writable(file: &ReadFile) -> io::Result<()> {
    #[cfg(windows)]
    return file.flush_data();
    #[cfg(not(windows))]
    file.sync_all()
}

fn verify_oversized(
    key: ObjectKey,
    length: u64,
    mut input: impl Read,
) -> (nacre_exam::Result<CatalogCopy>, Option<std::io::Error>) {
    struct Capture<'a, R>(&'a mut R, &'a mut Option<std::io::Error>);

    impl<R: Read> Read for Capture<'_, R> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.0.read(buf).map_err(|error| {
                if error.kind() == ErrorKind::Interrupted {
                    return error;
                }
                let kind = error.kind();
                self.1.get_or_insert(error);
                kind.into()
            })
        }
    }

    let mut io = None;
    let result = CatalogCopy::verify_overlength(key, length, Capture(&mut input, &mut io));
    (result, io)
}

fn checked_catalog_copy(
    result: nacre_exam::Result<CatalogCopy>,
) -> nacre_exam::Result<Option<CatalogCopy>> {
    match result {
        Err(nacre_exam::Error::WrongCopy(_)) => Ok(None),
        result => result.map(Some),
    }
}

impl<S> CatalogArchive<S> {
    /// Fetch by authenticated object ID without participating in publication.
    pub fn preview(&self) -> Self
    where
        S: Clone,
    {
        Self {
            disk: self.disk.clone(),
            source: self.source.clone(),
            legacy_upgrades: self.legacy_upgrades.clone(),
            writable: false,
            publisher_copy: None,
            measured_appends: None,
        }
    }

    #[cfg(test)]
    pub fn new(path: &Path, source: S, writable: bool, established: bool) -> Result<Self> {
        Self::new_with_allowance(
            path,
            source,
            writable,
            established,
            StorageAllowance::UNLIMITED,
        )
    }

    #[cfg(test)]
    pub fn new_with_allowance(
        path: &Path,
        source: S,
        writable: bool,
        established: bool,
        allowance: StorageAllowance,
    ) -> Result<Self> {
        Self::new_with_reads(path, source, writable, established, allowance, &mut None)
    }

    pub fn new_with_reads(
        path: &Path,
        source: S,
        writable: bool,
        established: bool,
        allowance: StorageAllowance,
        reads: &mut Option<&mut dyn CatalogReadBudget>,
    ) -> Result<Self> {
        let dir = path.join("exam");
        #[cfg(not(windows))]
        if writable {
            private_dir(&dir)?;
            File::open(path)?.sync_all()?;
        }
        Ok(Self {
            disk: CatalogDisk::open_with_reads(dir, writable, established, allowance, reads)?
                .map(|disk| Arc::new(Mutex::new(disk))),
            source,
            legacy_upgrades: path.join("upgrades"),
            writable,
            publisher_copy: None,
            measured_appends: None,
        })
    }

    #[cfg(test)]
    pub fn publisher_mut(&mut self) -> &mut S {
        &mut self.source
    }

    pub(super) fn capacity_catalog_bytes(&self, book: &upgrade::Book) -> (u128, u128) {
        let Some(disk) = &self.disk else {
            return (0, 0);
        };
        let disk = disk.lock().expect("catalog archive lock");
        let mut staged = 0;
        let mut historical = 0;
        for (key, &(_, length)) in &disk.objects {
            let object = (key.kind as u8, key.id);
            let bytes = u128::from(length + CATALOG_HEADER);
            if book.active_catalog_contains(object) {
                continue;
            }
            if book.staged_catalog_contains(object) {
                staged += bytes;
            } else {
                historical += bytes;
            }
        }
        (staged, historical)
    }

    pub(super) fn capacity_index(&self) -> (u128, u128) {
        let Some(disk) = &self.disk else {
            return (0, 0);
        };
        let disk = disk.lock().expect("catalog archive lock");
        let memory = disk.objects.len() as u128 * 80;
        let largest_job = disk
            .objects
            .iter()
            .filter(|(key, (_, length))| {
                *length <= key.kind.max_bytes() as u64
                    && matches!(
                        key.kind,
                        nacre_exam::ObjectKind::Problem | nacre_exam::ObjectKind::Document
                    )
            })
            .map(|(_, (_, len))| u128::from(*len))
            .max()
            .unwrap_or(0);
        (memory, largest_job)
    }

    pub(super) fn catalog_writes(&self, inventory: impl Iterator<Item = (ObjectKey, u64)>) -> u128 {
        if !self.writable {
            return 0;
        }
        self.missing_catalog_bytes(inventory)
    }

    pub fn missing_catalog_bytes(&self, inventory: impl Iterator<Item = (ObjectKey, u64)>) -> u128 {
        let mut disk = self
            .disk
            .as_ref()
            .map(|disk| disk.lock().expect("catalog archive lock"));
        let missing: u128 = inventory
            .filter(|(key, bytes)| {
                disk.as_mut()
                    .is_none_or(|disk| !disk.verified(*key, *bytes))
            })
            .map(|(_, bytes)| u128::from(bytes) + u128::from(CATALOG_HEADER))
            .sum();
        if missing == 0 { 0 } else { missing + 8 }
    }

    pub fn sync(&mut self) -> Result<()> {
        self.sync_with_reads(&mut None)
    }

    pub fn sync_with_reads(
        &mut self,
        reads: &mut Option<&mut dyn CatalogReadBudget>,
    ) -> Result<()> {
        if self.writable
            && let Some(disk) = &self.disk
        {
            disk.lock()
                .expect("catalog archive lock")
                .sync_with_reads(reads)?;
        }
        Ok(())
    }

    pub fn sync_measured(&mut self) -> Result<()> {
        self.sync()
    }

    /// Preserve the node's recovery boundary. Catalog disk reservations
    /// use the same error contract throughout the writer's lifetime.
    pub fn finish_recovery(&mut self) {}

    /// The journal commits only after the catalog prefix it names is present.
    pub fn check_commit(&self) -> Result<()> {
        if self.writable
            && let Some(disk) = &self.disk
        {
            disk.lock().expect("catalog archive lock").check_commit()?;
        }
        Ok(())
    }
}

pub(super) fn catalog_io(error: std::io::Error) -> nacre_exam::Error {
    nacre_exam::Error::Text(nacre_text::Error::Io(error))
}

fn catalog_storage(error: impl std::fmt::Display) -> nacre_exam::Error {
    nacre_exam::Error::Storage(error.to_string())
}

impl<S: CatalogSource> CatalogArchive<S> {
    pub fn measure<T>(&mut self, run: impl FnOnce(&mut Self) -> Result<T>) -> Result<(T, u128)> {
        let writable = self.begin_measurement();
        let result = run(self);
        let bytes = self.end_measurement(writable);
        Ok((result?, bytes))
    }

    pub fn begin_measurement(&mut self) -> bool {
        assert!(self.measured_appends.is_none());
        self.measured_appends = Some(BTreeMap::new());
        std::mem::replace(&mut self.writable, false)
    }

    pub fn end_measurement(&mut self, writable: bool) -> u128 {
        let appends = self.measured_appends.take().expect("catalog measurement");
        self.writable = writable;
        self.publisher_copy = None;
        let bytes = appends
            .values()
            .map(|&len| u128::from(len) + u128::from(CATALOG_HEADER))
            .sum::<u128>();
        if bytes == 0 { 0 } else { bytes + 8 }
    }

    fn measure_append(&mut self, key: ObjectKey, length: u64) -> nacre_exam::Result<()> {
        if let Some(appends) = &mut self.measured_appends {
            if appends.get(&key).is_some_and(|&old| old != length) {
                return Err(nacre_exam::Error::WrongCopy(key));
            }
            appends.insert(key, length);
        }
        Ok(())
    }

    fn stage_stream(
        &mut self,
        key: ObjectKey,
        length: usize,
        mut input: impl Read,
    ) -> nacre_exam::Result<CatalogCopy> {
        let length = length as u64;
        if length > key.kind.max_bytes() as u64 {
            return if self.writable {
                self.disk
                    .as_ref()
                    .expect("writable catalog archive")
                    .lock()
                    .expect("catalog archive lock")
                    .append_oversized(key, length, &mut input)
            } else {
                let (result, io) = verify_oversized(key, length, input);
                match io {
                    Some(error) => Err(catalog_io(error)),
                    None => result,
                }
            };
        }
        let mut raw = Vec::new();
        input
            .take(length + 1)
            .read_to_end(&mut raw)
            .map_err(catalog_io)?;
        if raw.len() as u64 != length {
            return Err(nacre_exam::Error::WrongCopy(key));
        }
        let copy = CatalogCopy::from_wire(key, raw)?;
        if self.writable
            && let Some(raw) = copy.raw()
        {
            self.disk
                .as_ref()
                .expect("writable catalog archive")
                .lock()
                .expect("catalog archive lock")
                .append_for_catalog(key, raw)?;
        }
        self.measure_append(key, length)?;
        Ok(copy)
    }
}

impl<S: CatalogSource> CatalogArchive<S> {
    /// Distinguish an unavailable object from a retained copy that fails
    /// its authenticated length or content address.
    pub(super) fn contributor_copy(&mut self, key: ObjectKey, max: usize) -> Result<Vec<u8>> {
        let retained_length = self.disk.as_ref().and_then(|disk| {
            disk.lock()
                .expect("catalog archive lock")
                .objects
                .get(&key)
                .map(|&(_, length)| length)
        });
        if retained_length.is_some_and(|length| length > key.kind.max_bytes() as u64) {
            return Err(Failure::Unverified);
        }
        if retained_length.is_some_and(|length| length > max as u64) {
            return Err(Failure::StagingCapacity("catalog Document buffer"));
        }
        match self.fetch(key, max) {
            Ok(Some(raw)) => Ok(raw),
            Ok(None) if retained_length.is_some() => Err(Failure::Unverified),
            Ok(None) => Err(Failure::MissingData),
            Err(nacre_exam::Error::WrongCopy(_)) => Err(Failure::Unverified),
            Err(nacre_exam::Error::Text(nacre_text::Error::Io(error)))
                if error.kind() == ErrorKind::NotFound =>
            {
                Err(Failure::MissingData)
            }
            Err(error) => Err(error.into()),
        }
    }
}

impl<S: CatalogSource> CatalogSource for CatalogArchive<S> {
    fn fetch(&mut self, key: ObjectKey, max_bytes: usize) -> nacre_exam::Result<Option<Vec<u8>>> {
        self.fetch_metered(key, max_bytes, &mut upgrade::StagingReads::default())
    }

    fn fetch_metered(
        &mut self,
        key: ObjectKey,
        max_bytes: usize,
        budget: &mut dyn CatalogReadBudget,
    ) -> nacre_exam::Result<Option<Vec<u8>>> {
        use nacre_exam::Error;
        self.publisher_copy = None;
        if let Some(disk) = &self.disk
            && let Some(raw) = disk
                .lock()
                .expect("catalog archive lock")
                .read(key, max_bytes, budget)?
        {
            return Ok(Some(raw));
        }
        let raw = match upgrade::read_catalog_copy(&self.legacy_upgrades, key, max_bytes, budget) {
            Err(Failure::Exam(error)) => return Err(error),
            Err(error) => return Err(CatalogDisk::catalog_failure(error)),
            Ok(None) => {
                let Some(raw) = self.source.fetch_metered(key, max_bytes, budget)? else {
                    return Ok(None);
                };
                if raw.len() > max_bytes || ObjectKey::from_wire(key.kind, &raw) != key {
                    return Err(Error::WrongCopy(key));
                }
                self.publisher_copy = Some(key);
                raw
            }
            Ok(Some(raw)) => raw,
        };
        if self.writable {
            self.disk
                .as_ref()
                .expect("writable catalog archive")
                .lock()
                .expect("catalog archive lock")
                .append_for_catalog(key, &raw)?;
        }
        self.measure_append(key, raw.len() as u64)?;
        Ok(Some(raw))
    }

    fn stage_copy_metered(
        &mut self,
        key: ObjectKey,
        max_bytes: usize,
        budget: &mut dyn CatalogReadBudget,
    ) -> nacre_exam::Result<Option<CatalogCopy>> {
        self.publisher_copy = None;
        if let Some(disk) = &self.disk
            && let Some(copy) = disk
                .lock()
                .expect("catalog archive lock")
                .read_staged(key, max_bytes, budget)?
        {
            return Ok(Some(copy));
        }
        let legacy = upgrade::open_catalog_copy(&self.legacy_upgrades, key, max_bytes)
            .map_err(catalog_io)?;
        if let Some((file, length)) = legacy {
            match metered_catalog_read(file, length, budget, |file| {
                self.stage_stream(key, length, file)
            }) {
                Ok(copy) => return Ok(Some(copy)),
                Err(nacre_exam::Error::WrongCopy(_)) => {}
                Err(error) => return Err(error),
            }
        }
        let Some(CatalogStream { length, reader }) =
            self.source.open_metered(key, max_bytes, budget)?
        else {
            return Ok(None);
        };
        if length > max_bytes {
            return Err(nacre_exam::Error::WrongCopy(key));
        }
        let copy = self.stage_stream(key, length, reader)?;
        self.publisher_copy = Some(key);
        Ok(Some(copy))
    }

    fn admit(&mut self, object: StagedObject) -> nacre_exam::Result<()> {
        if self.writable {
            self.source.admit(object)?;
        }
        Ok(())
    }

    fn retain(&mut self, object: StagedObject, raw: &[u8]) -> nacre_exam::Result<()> {
        if self.writable && self.publisher_copy.take() == Some(object.key) {
            self.source.retain(object, raw)
        } else {
            self.admit(object)
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct Publication {
    pub tip: Hash,
    pub finalized_height: u64,
}

fn registration_estimate(
    header: &HeaderEnvelope,
    body_bytes: u64,
    prefix: &[u8],
    checked: Option<RegistrationSummary>,
) -> Result<RegistrationEstimate> {
    let mut reader = Reader::new(prefix);
    let count: Result<u64> = (|| {
        crate::require_version(&mut reader, header.version() as u16)?;
        let count = VarU64::decode(&mut reader)?.0;
        let used = prefix.len() - reader.remaining();
        require(
            count <= (body_bytes - used as u64) / MIN_REGISTRATION_BYTES,
            "journal registration count",
        )?;
        Ok(count)
    })();
    let candidates = if checked.is_some() {
        count?
    } else {
        count.unwrap_or(body_bytes / MIN_REGISTRATION_BYTES)
    };
    if let Some(summary) = checked {
        require(
            summary.count <= candidates
                && (summary.count != 0
                    || summary
                        == RegistrationSummary::checked(header.fields().height, header.id(), &[])),
            "journal registration summary",
        )?;
    }
    Ok(RegistrationEstimate {
        candidates,
        checked,
    })
}

#[cfg(test)]
const CAPACITY_SCAN_BUFFER_BYTES: usize = 8 * 1024;
// Include the decoded header, its re-encoding for IDs, the largest proof
// and the namespace discovery state. Full bodies and payloads are skipped.

struct JournalDirectory {
    #[cfg(not(windows))]
    path: PathBuf,
    #[cfg(windows)]
    pinned: windows::Directory,
}

impl JournalDirectory {
    fn open(data: &Path) -> io::Result<Self> {
        #[cfg(windows)]
        let pinned =
            windows::Directory::open_private(&windows::absolute_path(data)?.join("chain"))?;
        #[cfg(not(windows))]
        let path = std::path::absolute(data)?.join("chain");
        #[cfg(not(windows))]
        if !fs::symlink_metadata(&path)?.is_dir() {
            return Err(ErrorKind::NotADirectory.into());
        }
        Ok(Self {
            #[cfg(not(windows))]
            path,
            #[cfg(windows)]
            pinned,
        })
    }

    fn last_record(&self) -> io::Result<Option<u64>> {
        let mut last = None;
        let mut count = 0u64;
        let mut visit = |number| {
            last = Some(last.map_or(number, |previous: u64| previous.max(number)));
            count += 1;
        };
        #[cfg(windows)]
        self.pinned.entries(|entry| {
            if entry.reparse {
                return Err(ErrorKind::InvalidData.into());
            }
            if let Some(number) = entry.name.to_str().and_then(record_number) {
                let name = windows::Name::native(&entry.name)?;
                let stamp = self.pinned.probe(&name)?.ok_or(ErrorKind::UnexpectedEof)?;
                if stamp.directory || stamp.identity != entry.identity {
                    return Err(ErrorKind::InvalidData.into());
                }
                visit(number);
            }
            Ok(())
        })?;
        #[cfg(not(windows))]
        for entry in fs::read_dir(&self.path)? {
            let entry = entry?;
            if let Some(number) = entry.file_name().to_str().and_then(record_number) {
                if !entry.file_type()?.is_file() {
                    return Err(ErrorKind::InvalidData.into());
                }
                visit(number);
            }
        }
        if last.is_some_and(|last| last.checked_add(1) != Some(count)) {
            return Err(ErrorKind::UnexpectedEof.into());
        }
        Ok(last)
    }

    fn entry(&self, sequence: u64) -> io::Result<ReadFile> {
        #[cfg(windows)]
        {
            let name = windows::Name::text(&format!("{sequence:020}.nbe"))?;
            match windows::open_verified_entry(&self.pinned, &name, |length| {
                length
                    <= if sequence == 0 {
                        IDENTITY_BYTES
                    } else {
                        RECORD_BYTES
                    }
            }) {
                // Only tests read numbered records here; the writer and
                // readers use the fingerprinted record readers.
                #[cfg(test)]
                Err(error) if sequence != 0 && error.kind() == ErrorKind::InvalidData => {
                    let file = windows::PinnedStream::open_read(&self.pinned, &name)?;
                    match read_record(file, sequence, 0, false) {
                        Err(Failure::Pending) => Err(ErrorKind::UnexpectedEof.into()),
                        Err(Failure::Io(io)) => Err(io),
                        _ => Err(error),
                    }
                }
                result => result,
            }
        }
        #[cfg(not(windows))]
        open_read(&self.path.join(format!("{sequence:020}.nbe")))
    }

    /// As entry, charging an inspection's verification reads on Windows. A
    /// refused charge is the outer error.
    fn entry_with_reads(
        &self,
        sequence: u64,
        reads: &mut Option<&mut dyn CatalogReadBudget>,
    ) -> Result<io::Result<ReadFile>> {
        #[cfg(windows)]
        {
            let name = match windows::Name::text(&format!("{sequence:020}.nbe")) {
                Ok(name) => name,
                Err(error) => return Ok(Err(error)),
            };
            let opened = windows::open_verified_entry_metered(
                &self.pinned,
                &name,
                |length| {
                    length
                        <= if sequence == 0 {
                            IDENTITY_BYTES
                        } else {
                            RECORD_BYTES
                        }
                },
                reads,
            )?;
            Ok(match opened {
                #[cfg(test)]
                Err(error) if sequence != 0 && error.kind() == ErrorKind::InvalidData => {
                    let file = match windows::PinnedStream::open_read(&self.pinned, &name) {
                        Ok(file) => file,
                        Err(error) => return Ok(Err(error)),
                    };
                    // Classifying a short record reads it; charge that too.
                    match read_length(&file) {
                        Ok(length) => charge_read(reads, length)?,
                        Err(error) => return Ok(Err(error)),
                    }
                    match read_record(file, sequence, 0, false) {
                        Err(Failure::Pending) => Err(ErrorKind::UnexpectedEof.into()),
                        Err(Failure::Io(io)) => Err(io),
                        _ => Err(error),
                    }
                }
                result => result,
            })
        }
        #[cfg(not(windows))]
        {
            let _ = reads;
            Ok(self.entry(sequence))
        }
    }
}

#[cfg(test)]
fn read_record(
    file: ReadFile,
    index: u64,
    prior: u64,
    materialize: bool,
) -> Result<(JournalRecord, u64)> {
    let length = read_length(&file)?;
    check_record_capacity(index, prior, length)?;
    let mut reader = RecordReader::new(file, length);
    let record = reader.record(materialize)?;
    let file = reader.finish()?;
    require(read_length(&file)? == length, "journal record changed")?;
    Ok((record, length))
}

// Windows builds a fresh root in place, so nothing is relocated there.
#[cfg(not(windows))]
impl<S> CatalogArchive<S> {
    pub fn relocate(&mut self, root: &Path) -> Result<()> {
        self.legacy_upgrades = root.join("upgrades");
        if let Some(disk) = &mut self.disk {
            let disk = Arc::get_mut(disk)
                .expect("unshared bootstrap catalog")
                .get_mut()
                .expect("catalog archive lock");
            disk.dir = root.join("exam");
        }
        Ok(())
    }
}

pub(super) enum CapacityRecord<'a> {
    Input {
        number: u64,
        file: u64,
        body: u64,
        header: Option<&'a HeaderEnvelope>,
        sibling: bool,
        models: Option<&'a [Hash]>,
        transaction_body: Option<&'a [u8]>,
        /// Tags 1 and 6. Tag 6 also carries the checked summary.
        registrations: Option<RegistrationEstimate>,
    },
    Proof(u64, Option<(Hash, u64)>),
    Head(u64, Publication),
    Stop(u64),
    Other(u64),
}

/// Inspect immutable record lengths and bounded headers before allocating any
/// full input. Authentication still belongs to replay of the exact records.
pub(super) fn capacity_records(
    data: &Path,
    prefix: &JournalPrefix,
    allowance: capacity::MemoryAllowance,
    retained_models: &std::cell::Cell<u128>,
    mut record: impl FnMut(CapacityRecord<'_>, capacity::MemoryAllowance) -> Result<()>,
) -> Result<()> {
    let dir = data.join("chain");
    let allowance = allowance
        .reserve(RECORD_BUFFER_BYTES as u128 + BlockHeader::MAX_ENCODED_LEN as u128 * 2)?;
    for (index, &captured) in prefix.records.iter().enumerate() {
        let allowance = allowance.reserve(retained_models.get())?;
        let number = index as u64 + 1;
        let path = record_path(&dir, number);
        let file = captured.open(&path)?;
        let len = captured.bytes;
        let sealed = prefix.sealed_from.is_some_and(|first| number >= first);
        // Read only the content that replay decodes. The seal frames a
        // sealed record and never completes a short one. A sealed file
        // shorter than its seal has no content; replay reports that slot.
        let content = record_content_bytes(len, sealed).unwrap_or(0);
        let mut reader = RecordReader(BufReader::new(file).take(content), None);
        match reader.fixed::<u8, 1>() {
            Ok(kind @ (1 | 5 | CHECKED_BLOCK)) => {
                let header = reader
                    .blob(BlockHeader::MAX_ENCODED_LEN as u64)
                    .and_then(|raw| Ok(HeaderEnvelope::decode_framed(&raw)?))
                    .ok();
                // Tag 6 has the checked summary between header and body.
                // Content that ends inside it leaves the body framing
                // unknown.
                let summary = kind == CHECKED_BLOCK && header.is_some();
                let framed = !summary || reader.0.limit() >= REGISTRATION_SUMMARY_BYTES;
                let checked = (summary && framed)
                    .then(|| RegistrationSummary::read(&mut reader))
                    .transpose()?;
                let body = header
                    .as_ref()
                    .filter(|_| framed)
                    .and_then(|header| {
                        reader
                            .count()
                            .ok()
                            .filter(|&n| n <= header.fields().package_bytes)
                    })
                    .unwrap_or(content)
                    .min(content);
                // A body that the content cuts short is not read whole.
                let (transaction_body, allowance) = if let Some(header) = header
                    .as_ref()
                    .map(HeaderEnvelope::fields)
                    .filter(|header| kind != 5 && header.tx_count != 0)
                    .filter(|_| body <= reader.0.limit())
                {
                    let allowance = allowance.reserve(
                        u128::from(body) * 3
                            + u128::from(header.tx_count)
                                * size_of::<nacre_ledger::SignedTx<'_>>() as u128,
                    )?;
                    let mut raw = vec![0; usize::try_from(body).map_err(|_| Failure::Pending)?];
                    reader.0.read_exact(&mut raw).map_err(record_io)?;
                    (Some(raw), allowance)
                } else {
                    (None, allowance)
                };
                // Version and canonical varint fit in this prefix.
                let mut body_prefix = [0; 2 + 10];
                let mut consumed = 0;
                let registrations = match &header {
                    Some(header) if kind != 5 => {
                        let (start, checked) = match &transaction_body {
                            Some(raw) => (raw.as_slice(), checked),
                            None => {
                                let wanted = body.min(body_prefix.len() as u64);
                                let count = if framed {
                                    wanted.min(reader.0.limit())
                                } else {
                                    0
                                };
                                reader
                                    .0
                                    .read_exact(&mut body_prefix[..count as usize])
                                    .map_err(record_io)?;
                                consumed = count;
                                // Content that ends inside the summary or
                                // the body prefix gives neither a count nor
                                // a checked summary: the unchecked bound
                                // from the body length alone.
                                if framed && count == wanted {
                                    (&body_prefix[..count as usize], checked)
                                } else {
                                    (&[][..], None)
                                }
                            }
                        };
                        // A summary that does not match its own header is
                        // local damage. Replay rejects the record and leaves
                        // the slot missing; planning keeps the unchecked
                        // bound until then.
                        Some(
                            registration_estimate(header, body, start, checked)
                                .or_else(|_| registration_estimate(header, body, start, None))?,
                        )
                    }
                    _ => None,
                };
                let models = if sealed && let Some(envelope) = header.as_ref() {
                    let header = envelope.fields();
                    let measured = (|| {
                        if transaction_body.is_none() {
                            reader.skip(body - consumed)?;
                        }
                        let count = reader.payload_count(header, envelope.version())?;
                        for _ in 0..count {
                            reader.skip(32)?;
                            let bytes = reader.count()?;
                            reader.skip(bytes)?;
                        }
                        let limit = reader.0.limit() / 32;
                        let maximum = limit.min(
                            1 + header.item_count
                                / crate::shape::min_comparison_rows(envelope.version()),
                        );
                        allowance.check(u128::from(maximum) * 32)?;
                        reader.models(header, envelope.version())
                    })();
                    match measured {
                        Err(error @ Failure::CapacityPending(_)) => return Err(error),
                        outcome => outcome.ok(),
                    }
                } else {
                    None
                };
                let allowance = allowance.reserve(
                    models
                        .as_ref()
                        .map_or(0, |ids| ids.capacity() as u128 * size_of::<Hash>() as u128),
                )?;
                record(
                    CapacityRecord::Input {
                        number,
                        file: len,
                        body,
                        header: header.as_ref(),
                        sibling: kind == 5,
                        models: models.as_deref(),
                        transaction_body: transaction_body.as_deref(),
                        registrations,
                    },
                    allowance,
                )?;
            }
            Ok(2) => {
                let allowance = allowance.reserve(2 * u128::from(len.min(ACTIVE_PROOF_BYTES)))?;
                let proof = reader
                    .skip(2)
                    .and_then(|()| reader.verdict_proof())
                    .ok()
                    .and_then(|proof| capacity_proof_target(&proof));
                record(CapacityRecord::Proof(len, proof), allowance)?;
            }
            Ok(3) => {
                let tip = reader.fixed::<Hash, 32>();
                let finalized_height = reader.fixed::<u64, 8>();
                match (tip, finalized_height) {
                    (Ok(tip), Ok(finalized_height)) => record(
                        CapacityRecord::Head(
                            len,
                            Publication {
                                tip,
                                finalized_height,
                            },
                        ),
                        allowance,
                    )?,
                    _ => record(CapacityRecord::Other(len), allowance)?,
                }
            }
            Ok(4 | RECOVERY) => record(CapacityRecord::Stop(len), allowance)?,
            _ => record(CapacityRecord::Other(len), allowance)?,
        }
    }
    Ok(())
}

pub(super) fn capacity_proof_target(raw: &[u8]) -> Option<(Hash, u64)> {
    if raw.starts_with(&3u16.to_le_bytes()) {
        let mut reader = Reader::new(raw.get(2..)?);
        let id = Hash::decode(&mut reader).ok()?;
        let comparison = u64::decode(&mut reader).ok()?;
        // Only a workspace hint. The owner authenticates the row, shape and
        // path during replay.
        return Some((id, comparison));
    }
    let (id, item, path) = super::filing::read_proof(raw).ok()?;
    super::filing::evidence_bounds(&item, &path).then_some((id, item.comparison))
}

/// Find the first unavailable committed entry in the local journal.
pub fn journal_recovery_slot(data: &Path) -> Result<Option<u64>> {
    let dir = data.join("chain");
    inspect_commit(&dir, || recovery_slot(&dir, data).map(|(slot, _)| slot))
}

fn recovery_slot(dir: &Path, data: &Path) -> Result<(Option<u64>, Option<Inventory>)> {
    if dir.join(inventory::END_PREVIOUS).try_exists()? {
        return Err(Failure::Pending);
    }
    let identity = Archive::read_identity(data)?;
    let (sealed_from, content) = Archive::identity_content(&identity)?;
    let binding = inventory::binding(content.remaining_bytes());
    let inventory = Inventory::open(dir, binding)?;
    if identity.starts_with(MAGIC) && inventory.is_none() {
        return Err(Failure::Pending);
    }
    let last = match inventory {
        Some(inventory) => inventory.last,
        None => journal_end(dir)?,
    };
    let mut index = inventory.and_then(|inventory| inventory.open_index(dir).ok());
    let prior = Inventory::new(binding, 0);
    for number in 1..=last {
        let sealed = sealed_from.is_some_and(|first| number >= first);
        let path = record_path(dir, number);
        let checked = if inventory.is_some() {
            index
                .as_mut()
                .ok_or(Failure::Pending)
                .and_then(|file| Inventory::row(file, number, sealed))
                .and_then(|expected| verify_record(&path, expected).map(drop))
        } else {
            check_legacy_frame(&path, number, sealed).and_then(|(actual, ambiguous)| {
                let expected = if sealed {
                    None
                } else {
                    prior.prior_row(dir, number, &mut None)?
                };
                verify_legacy_role(expected, actual, ambiguous)
            })
        };
        if checked.is_err() {
            return Ok((Some(number), inventory));
        }
    }
    Ok((None, inventory))
}

/// For a caller that already holds the data root exclusively (the daemon's
/// start lock). After that caller's own capacity admission, create the
/// writer lease file so the archive leases `chain/writer` instead of taking
/// the vacant lease on the root, which the caller's lock would block.
#[cfg(not(windows))]
pub fn prepare_writer_lease(data: &Path) -> Result<()> {
    let dir = data.join("chain");
    private_dir(&dir)?;
    match File::options()
        .create_new(true)
        .write(true)
        .open(dir.join("writer"))
    {
        Ok(file) => file.sync_all()?,
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error.into()),
    }
    sync_directory(&dir)?;
    File::open(data)?.sync_all()?;
    Ok(())
}

/// Restore a numbered record from an exact, trusted local journal backup.
/// A private journal contains publication markers and local decisions and
/// must never be sourced from peers. Reopening still verifies the replay.
/// Windows: the verified copy is published atomically in the
/// pinned directory, through the slot's redo journal if it has one.
pub fn restore_journal_copy(data: &Path, number: u64, copy: impl Read) -> Result<()> {
    restore_journal_copy_measured(data, number, copy, &capacity::Host)
}

/// As `restore_journal_copy`, measuring the record's filesystem through
/// `source`.
pub(super) fn restore_journal_copy_measured(
    data: &Path,
    number: u64,
    copy: impl Read,
    source: &dyn capacity::Source,
) -> Result<()> {
    let dir = data.join("chain");
    #[cfg(not(windows))]
    let _owner = WriterLease::acquire(&dir)?;
    #[cfg(windows)]
    let chain = windows::chain_directory(&dir)?;
    #[cfg(windows)]
    let _owner = {
        let owner = windows::try_lease_writer(&chain)?.ok_or(Failure::Pending)?;
        windows::recover_chain(&chain)?;
        owner
    };
    #[cfg(not(windows))]
    let path = record_path(&dir, number);
    require(number > 0, "journal repair number")?;
    let (slot, inventory) = recovery_slot(&dir, data)?;
    // A legacy frame can pass the framing scan and still fail replay. Accept
    // an operator's trusted copy for that slot before any later framing gap.
    let admissible = slot == Some(number)
        || (inventory.is_none()
            && slot.is_none_or(|first| number < first)
            && number <= journal_end(&dir)?);
    require(admissible, "journal repair slot")?;
    let identity = Archive::read_identity(data)?;
    let (sealed_from, content) = Archive::identity_content(&identity)?;
    let sealed = sealed_from.is_some_and(|first| number >= first);
    let prior = Inventory::new(inventory::binding(content.remaining_bytes()), 0);
    let expected = match inventory {
        Some(inventory) => Some(Inventory::row(inventory.open_index(&dir)?, number, sealed)?),
        None if !sealed => prior.prior_row(&dir, number, &mut None)?,
        None => None,
    };
    // The copy is a new file on the record's filesystem: it needs a file
    // slot and whole allocation units. An unknown figure waits.
    let filesystem = source
        .try_filesystem(&dir)
        .map_err(|_| Failure::Pending)?
        .ok_or(Failure::Pending)?;
    let unit = u128::from(filesystem.allocation_unit.ok_or(Failure::Pending)?.get());
    let headroom = filesystem.effective_headroom();
    if headroom.files.ok_or(Failure::Pending)? == 0 {
        return Err(Failure::Pending);
    }
    let available = headroom.bytes.ok_or(Failure::Pending)? / unit * unit;
    if expected.is_some_and(|row| u128::from(row.bytes).div_ceil(unit) * unit > available) {
        return Err(Failure::Pending);
    }
    let limit = expected.map_or(available.min(u128::from(u64::MAX)) as u64, |row| row.bytes);
    #[cfg(not(windows))]
    let temp = dir.join("repair-pending");
    let result = (|| {
        #[cfg(not(windows))]
        let mut file = File::create(&temp).map_err(commit_error)?;
        #[cfg(windows)]
        let mut stage = nacre_host::windows::commit::Stage::create(&chain).map_err(commit_error)?;
        #[cfg(windows)]
        let temp = windows::stage_path(&dir, &stage);
        #[cfg(windows)]
        let mut file = BufWriter::new(windows::StageWriter::new(&stage));
        let mut copy = copy.take(limit);
        let len = std::io::copy(&mut copy, &mut file).map_err(commit_error)?;
        #[cfg(windows)]
        {
            file.flush().map_err(commit_error)?;
            drop(file);
        }
        if len == 0 || copy.into_inner().read(&mut [0]).map_err(commit_error)? != 0 {
            return Err(Failure::Pending);
        }
        let actual = if let Some(expected) = expected {
            verify_record(&temp, expected)?;
            expected
        } else {
            check_legacy_frame(&temp, number, sealed)?.0
        };
        let trusted = (expected.is_none() && !sealed).then_some(actual);
        if trusted.is_some() {
            let mut plan = capacity::Plan::default();
            plan.writes(
                &dir,
                capacity::Category::Lookback,
                u128::from(inventory::INDEX_HEADER_BYTES + inventory::ROW_BYTES),
            )?;
            plan.report(&capacity::Host)?.admit()?;
        }
        #[cfg(not(windows))]
        {
            file.sync_all().map_err(commit_error)?;
            fs::rename(&temp, path).map_err(commit_error)?;
            sync_directory(&dir)?;
        }
        #[cfg(windows)]
        {
            windows::publish_repaired_record(&mut stage, &dir, &chain, actual)
                .map_err(commit_error)?;
            windows::sync(&chain).map_err(commit_error)?;
        }
        if let Some(row) = trusted {
            prior.remember_prior(&dir, row)?;
        }
        Ok(())
    })();
    // Windows: a stage that was not published is discarded when dropped.
    #[cfg(not(windows))]
    if result.is_err() {
        let _ = fs::remove_file(temp);
    }
    result
}

impl Drop for Archive {
    fn drop(&mut self) {
        // Windows: dropping the gate's lease releases it.
        #[cfg(not(windows))]
        if self.commit_locked
            && let Some(gate) = &self.commit_gate
        {
            let _ = gate.unlock();
        }
    }
}

pub(super) struct ReplayCatalog<'a, 'b, S> {
    pub source: &'a mut CatalogArchive<S>,
    pub reads: Option<InspectionReads<'b>>,
}

impl<S: CatalogSource> CatalogSource for ReplayCatalog<'_, '_, S> {
    fn fetch(&mut self, key: ObjectKey, max_bytes: usize) -> nacre_exam::Result<Option<Vec<u8>>> {
        match &mut self.reads {
            Some(reads) => self.source.fetch_metered(key, max_bytes, reads),
            None => self.source.fetch(key, max_bytes),
        }
    }

    fn fetch_metered(
        &mut self,
        key: ObjectKey,
        max_bytes: usize,
        local: &mut dyn CatalogReadBudget,
    ) -> nacre_exam::Result<Option<Vec<u8>>> {
        match &self.reads {
            Some(reads) => self.source.fetch_metered(
                key,
                max_bytes,
                &mut ReadBudgets {
                    local,
                    archive: reads.clone(),
                    archive_limit: false,
                },
            ),
            None => self.source.fetch_metered(key, max_bytes, local),
        }
    }

    fn stage_copy_metered(
        &mut self,
        key: ObjectKey,
        max_bytes: usize,
        local: &mut dyn CatalogReadBudget,
    ) -> nacre_exam::Result<Option<CatalogCopy>> {
        match &self.reads {
            Some(reads) => self.source.stage_copy_metered(
                key,
                max_bytes,
                &mut ReadBudgets {
                    local,
                    archive: reads.clone(),
                    archive_limit: false,
                },
            ),
            None => self.source.stage_copy_metered(key, max_bytes, local),
        }
    }

    fn charge_detached_read(&mut self, length: u64) -> nacre_exam::Result<()> {
        if let Some(reads) = &self.reads {
            reads.debit(length).map_err(catalog_storage)?;
        }
        Ok(())
    }

    fn admit(&mut self, object: StagedObject) -> nacre_exam::Result<()> {
        self.source.admit(object)
    }

    fn retain(&mut self, object: StagedObject, raw: &[u8]) -> nacre_exam::Result<()> {
        self.source.retain(object, raw)
    }
}

impl Archive {
    fn identity(order: &BlockHistory, mode: Check) -> Vec<u8> {
        let mut identity = Vec::new();
        order.genesis_id().encode(&mut identity);
        (mode == Check::All).encode(&mut identity);
        for split in order.splits.iter() {
            split.activation.encode(&mut identity);
            split.proposal.encode(&mut identity);
            split.parent.encode(&mut identity);
            split.digest.encode(&mut identity);
            split.artifact.encode(&mut identity);
        }
        identity
    }

    pub fn new_identity_bytes(order: &BlockHistory) -> u128 {
        let splits = order
            .splits
            .iter()
            .map(|split| 8 + 3 * 32 + 1 + if split.artifact.is_some() { 32 } else { 0 })
            .sum::<u128>();
        (MAGIC.len() + 8 + 32 + 1) as u128 + splits
    }

    pub fn selected_rejections(path: &Path, genesis: Hash) -> Result<Vec<Rejection>> {
        Self::selected_rejections_with_reads(path, genesis, &mut None)
    }

    pub fn selected_rejections_with_reads(
        path: &Path,
        genesis: Hash,
        reads: &mut Option<&mut dyn CatalogReadBudget>,
    ) -> Result<Vec<Rejection>> {
        let journal = JournalDirectory::open(path)?;
        let file = journal.entry_with_reads(0, reads)??;
        Self::admit_unplanned_identity(&file)?;
        let raw = Self::read_identity_metered(file, reads)?;
        let splits = Self::identity_rejections(&raw, genesis)?;
        // An inventory bounds the committed prefix; a suffix past it is not
        // damage (see `open_admitted`).
        if !path.join("chain").join(inventory::END).try_exists()? {
            journal.last_record().map_err(record_io)?;
        }
        Ok(splits)
    }

    fn identity_rejections(raw: &[u8], genesis: Hash) -> Result<Vec<Rejection>> {
        let (_, mut r) = Self::identity_content(raw)?;
        if Hash::decode(&mut r)? != genesis {
            return Err(Failure::WrongBranch);
        }
        bool::decode(&mut r)?;
        let mut splits = Vec::new();
        while r.remaining() != 0 {
            splits.push(Rejection {
                activation: u64::decode(&mut r)?,
                proposal: Hash::decode(&mut r)?,
                parent: Hash::decode(&mut r)?,
                digest: Hash::decode(&mut r)?,
                artifact: Option::<Hash>::decode(&mut r)?,
            });
        }
        Ok(splits)
    }

    pub fn startup_rejections(path: &Path, genesis: Hash) -> Result<Vec<Rejection>> {
        match Self::selected_rejections(path, genesis) {
            Err(Failure::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {}
            result => return result,
        }
        let journal = match JournalDirectory::open(path) {
            Ok(journal) => journal,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(vec![]),
            Err(error) => return Err(error.into()),
        };
        match journal.last_record() {
            Ok(None) => Ok(vec![]),
            Ok(Some(_)) => Err(Failure::MissingData),
            Err(error) if error.kind() == ErrorKind::UnexpectedEof => Err(Failure::MissingData),
            Err(error) => Err(error.into()),
        }
    }

    /// Admit an identity read that no caller planned against the host's
    /// measured memory: the bytes and their decoded splits, as planned
    /// reads charge them. Unknown or short memory waits before the read.
    fn admit_unplanned_identity(file: &ReadFile) -> Result<()> {
        capacity::check_planning_memory(
            u128::from(read_length(file)?) * 6,
            capacity::Source::try_memory(&capacity::Host)?,
        )
    }

    /// A metered read charges the identity's length before reading it and
    /// stops at that length, so it never reads more than it was charged.
    fn read_identity_metered(
        file: ReadFile,
        reads: &mut Option<&mut dyn CatalogReadBudget>,
    ) -> Result<Vec<u8>> {
        if reads.is_none() {
            return Self::read_identity_bytes(file);
        }
        let length = read_length(&file)?;
        if length > IDENTITY_BYTES {
            return Err(Failure::Pending);
        }
        charge_read(reads, length)?;
        Self::read_identity_exact(file, length)
    }

    fn read_identity_bounded(path: &Path, available: Option<u128>) -> Result<Vec<u8>> {
        Self::read_identity_bounded_metered(path, available, &mut None)
    }

    fn read_identity_bounded_metered(
        path: &Path,
        available: Option<u128>,
        reads: &mut Option<&mut dyn CatalogReadBudget>,
    ) -> Result<Vec<u8>> {
        let file = JournalDirectory::open(path)?.entry(0)?;
        capacity::check_planning_memory(u128::from(read_length(&file)?) * 6, available)?;
        Self::read_identity_metered(file, reads)
    }

    /// As `read_identity_bounded`, also returning the bytes that the
    /// verification of record zero's redo journal read.
    #[cfg(windows)]
    fn read_identity_counted(path: &Path, available: Option<u128>) -> Result<(Vec<u8>, u64)> {
        let mut counted = 0;
        let file = {
            let mut none = None;
            let mut counting = windows::CountedReads {
                inner: &mut none,
                bytes: &mut counted,
            };
            let mut metered: Option<&mut dyn CatalogReadBudget> = Some(&mut counting);
            JournalDirectory::open(path)?.entry_with_reads(0, &mut metered)??
        };
        capacity::check_planning_memory(u128::from(read_length(&file)?) * 6, available)?;
        Ok((Self::read_identity_bytes(file)?, counted))
    }

    fn read_identity(path: &Path) -> Result<Vec<u8>> {
        let file = JournalDirectory::open(path)?.entry(0)?;
        Self::admit_unplanned_identity(&file)?;
        Self::read_identity_bytes(file)
    }

    fn read_identity_bytes(file: ReadFile) -> Result<Vec<u8>> {
        let length = read_length(&file)?;
        if length > IDENTITY_BYTES {
            return Err(Failure::Pending);
        }
        Self::read_identity_exact(file, length)
    }

    /// Reserve the measured length without aborting and read exactly that
    /// much. A file that changes length during the read is not this record.
    fn read_identity_exact(mut file: ReadFile, length: u64) -> Result<Vec<u8>> {
        let mut raw = Vec::new();
        usize::try_from(length)
            .ok()
            .and_then(|length| raw.try_reserve_exact(length).ok())
            .ok_or(Failure::StagingCapacity("journal identity buffer"))?;
        (&mut file).take(length).read_to_end(&mut raw)?;
        require(
            raw.len() as u64 == length && read_length(&file)? == length,
            "journal identity size",
        )?;
        Ok(raw)
    }

    #[cfg(test)]
    pub fn open(path: &Path, order: &BlockHistory, mode: Check) -> Result<Self> {
        Self::open_with_reads(path, order, mode, &mut None)
    }

    #[cfg(test)]
    pub fn open_with_reads(
        path: &Path,
        order: &BlockHistory,
        mode: Check,
        reads: &mut Option<&mut dyn CatalogReadBudget>,
    ) -> Result<Self> {
        let (mut archive, ()) = Self::open_admitted(
            path,
            order,
            mode,
            || Some(u128::MAX),
            reads,
            |_, _, _, _| Ok(()),
        )?;
        archive.initialize()?;
        Ok(archive)
    }

    fn sealed_identity(first: u64, content: &[u8]) -> Vec<u8> {
        let mut raw = MAGIC.to_vec();
        first.encode(&mut raw);
        raw.extend_from_slice(content);
        raw
    }

    fn identity_content(raw: &[u8]) -> Result<(Option<u64>, Reader<'_>)> {
        let mut reader = Reader::new(raw);
        let sealed_from = match reader.take(MAGIC.len())? {
            LEGACY_MAGIC => None,
            MAGIC | SEALED_MAGIC => {
                let first = u64::decode(&mut reader)?;
                require(first > 0, "journal format boundary")?;
                Some(first)
            }
            _ => return Err(Failure::Invalid("journal identity")),
        };
        Ok((sealed_from, reader))
    }

    #[cfg(not(windows))]
    fn open_lease(path: &Path) -> Result<File> {
        File::options().write(true).open(path).map_err(Failure::Io)
    }

    #[cfg(not(windows))]
    fn try_lease(file: File) -> Result<File> {
        file.try_lock().map_err(|error| match error {
            std::fs::TryLockError::WouldBlock => Failure::WriterBusy,
            std::fs::TryLockError::Error(error) => Failure::Io(error),
        })?;
        Ok(file)
    }

    /// On Windows, finish interrupted publications of the identity, commit
    /// inventory, records and catalog marker under the existing writer
    /// lease. Read-only preflight then measures a settled root. The committed identity must name `genesis` before
    /// anything is recovered for it. A live writer, a root without a lease
    /// and a missing or pending identity are left as they are: the writer
    /// open and the preflight report them.
    #[cfg(windows)]
    pub fn recover_startup(path: &Path, genesis: Hash, available: Option<u128>) -> Result<()> {
        let path = windows::absolute_path(path)?;
        let chain = match windows::chain_directory(&path.join("chain")) {
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
            result => result?,
        };
        let _lease = match windows::try_lease_writer(&chain) {
            Ok(Some(lease)) => lease,
            Ok(None) => return Ok(()),
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error.into()),
        };
        let raw = match Self::read_identity_bounded(&path, available) {
            Ok(raw) => raw,
            // Nothing committed yet, or record zero is itself mid-replacement:
            // the writer open recovers it against the expected identity.
            Err(Failure::Pending) => return Ok(()),
            Err(Failure::Io(error))
                if matches!(error.kind(), ErrorKind::NotFound | ErrorKind::WouldBlock) =>
            {
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        Self::identity_rejections(&raw, genesis)?;
        let (_, content) = Self::identity_content(&raw)?;
        windows::recover_identity(&chain, content.remaining_bytes())?;
        windows::recover_chain(&chain)?;
        match windows::Directory::open_private(&path.join("exam")) {
            Ok(directory) => windows::recover_named(&directory, "length.v1", |size| size == 8)?,
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        Ok(())
    }

    /// Open the writer after `admit` has accepted the measured prefix.
    /// The current identity format contains magic, `u64 sealed_from`, and content.
    /// Windows: the lease, the commit gate, the identity and the
    /// commit inventory live in the pinned private `chain` directory.
    pub fn open_admitted<T>(
        path: &Path,
        order: &BlockHistory,
        mode: Check,
        memory: impl Fn() -> Option<u128>,
        reads: &mut Option<&mut dyn CatalogReadBudget>,
        admit: impl FnOnce(
            &JournalPrefix,
            u128,
            Option<u128>,
            &mut Option<&mut dyn CatalogReadBudget>,
        ) -> Result<T>,
    ) -> Result<(Self, T)> {
        let identity_bytes = Self::new_identity_bytes(order);
        require(
            identity_bytes <= u128::from(IDENTITY_BYTES),
            "journal identity size",
        )?;
        #[cfg(not(windows))]
        let path = std::path::absolute(path)?;
        #[cfg(windows)]
        let path = windows::absolute_path(path)?;
        let path = path.as_path();
        let dir = path.join("chain");
        #[cfg(not(windows))]
        let mut vacant = None;
        #[cfg(not(windows))]
        let mut owner = match fs::symlink_metadata(dir.join("writer")) {
            Ok(meta) if meta.is_file() => Some(WriterLease(Self::try_lease(Self::open_lease(
                &dir.join("writer"),
            )?)?)),
            Ok(_) => return Err(Failure::Pending),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                if path.try_exists()? {
                    vacant = Some(WriterLease(Self::try_lease(File::open(path)?)?));
                }
                match fs::symlink_metadata(dir.join("writer")) {
                    Ok(meta) if meta.is_file() => Some(WriterLease(Self::try_lease(
                        Self::open_lease(&dir.join("writer"))?,
                    )?)),
                    Ok(_) => return Err(Failure::Pending),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                    Err(error) => return Err(error.into()),
                }
            }
            Err(error) => return Err(error.into()),
        };
        // Windows: lease an existing `chain/writer` in the pinned directory.
        // A missing lease file is created only after admission (below);
        // Windows has no vacant lease on a directory.
        #[cfg(windows)]
        let mut chain = match windows::chain_directory(&dir) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            result => Some(result?),
        };
        #[cfg(windows)]
        let mut owner = match &chain {
            Some(chain) => match windows::try_lease_writer(chain) {
                Ok(Some(lease)) => Some(lease),
                Ok(None) => return Err(Failure::WriterBusy),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                Err(error) => return Err(error.into()),
            },
            None => None,
        };
        let memory = memory();
        let allowance = capacity::MemoryAllowance::new(memory).reserve(identity_bytes * 6)?;
        let identity = Self::identity(order, mode);
        // Windows: finish the redo publications that an interrupted writer
        // left (identity, commit inventory, samples) under the writer lease
        // before the prefix is measured. They complete writes already made;
        // the Unix fence is resolved after admission without new growth.
        #[cfg(windows)]
        if let (Some(chain), Some(_)) = (&chain, &owner) {
            windows::recover_identity(chain, &identity)?;
            windows::recover_chain(chain)?;
        }
        let identity_binding = inventory::binding(&identity);
        let identity_path = record_path(&dir, 0);
        // Refuse a damaged prefix before creating a lease file. With a commit
        // inventory, records past the committed end are an uncommitted
        // suffix that `reconcile_suffix` removes; the prefix capture below
        // verifies the committed records.
        if dir.try_exists()? && !dir.join(inventory::END).try_exists()? {
            JournalDirectory::open(path)?
                .last_record()
                .map_err(record_io)?;
        }
        // A metered writer charges the retained identity before reading it
        // during cold genesis planning.
        let raw = match Self::read_identity_bounded_metered(path, allowance.remaining(), reads) {
            Ok(raw) => Some(raw),
            Err(Failure::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(error),
        };
        let prefix = JournalPrefix::capture_identity(
            path,
            allowance.remaining(),
            raw.as_deref(),
            &mut None,
        )?;
        let needs_identity = raw.as_ref().is_none_or(|raw| !raw.starts_with(MAGIC));
        if let Some(raw) = &raw {
            let (_, content) = Self::identity_content(raw)?;
            require(
                content.remaining_bytes() == identity,
                "archive network or split",
            )?;
            #[cfg(windows)]
            if owner.is_some() {
                // Capacity measurement opens the catalog read-only. Complete
                // an interrupted length publication under the writer lease first.
                match windows::Directory::open_private(&path.join("exam")) {
                    Ok(directory) => {
                        windows::recover_named(&directory, "length.v1", |size| size == 8)?;
                    }
                    Err(error) if error.kind() == ErrorKind::NotFound => {}
                    Err(error) => return Err(error.into()),
                }
            }
        }
        if !prefix.complete() {
            return Err(Failure::Pending);
        }
        let admitted = admit(
            &prefix,
            if needs_identity { identity_bytes } else { 0 },
            memory,
            reads,
        )?;
        let fresh = !path.try_exists()?;
        private_dir(path)?;
        if fresh {
            let parent = path.parent().unwrap_or(Path::new("."));
            #[cfg(not(windows))]
            File::open(parent)?.sync_all()?;
            #[cfg(windows)]
            sync_directory(parent)?;
        }
        private_dir(&dir)?;
        #[cfg(windows)]
        let chain = match chain.take() {
            Some(chain) => chain,
            None => windows::chain_directory(&dir)?,
        };
        if owner.is_none() {
            #[cfg(not(windows))]
            {
                let lease = File::options()
                    .create_new(true)
                    .write(true)
                    .open(dir.join("writer"))
                    .map_err(|error| match error.kind() {
                        std::io::ErrorKind::AlreadyExists => Failure::Pending,
                        _ => commit_error(error),
                    })?;
                owner = Some(WriterLease(Self::try_lease(lease)?));
            }
            #[cfg(windows)]
            {
                let lease =
                    windows::create_writer_lease(&chain).map_err(|error| match error.kind() {
                        std::io::ErrorKind::AlreadyExists => Failure::Pending,
                        _ => commit_error(error),
                    })?;
                owner = Some(lease.ok_or(Failure::WriterBusy)?);
                // Another writer may have used the new lease between its
                // creation and acquisition. Never reconcile using its predecessor.
                let current = Inventory::open(&dir, identity_binding)?;
                if current.map(|end| end.last) != prefix.inventory.map(|end| end.last) {
                    return Err(Failure::Pending);
                }
            }
        }
        #[cfg(not(windows))]
        drop(vacant);
        private_dir(&path.join(REGISTRATION_DIR))?;
        #[cfg(not(windows))]
        File::open(path)?.sync_all()?;
        #[cfg(windows)]
        sync_directory(path)?;
        #[cfg(not(windows))]
        {
            // `pending` stays: the writer reuses it only if it fingerprints as
            // the next record, so an interrupted commit resumes without a
            // second allocation. Other stage names are disposable.
            clean_unix_stages(&dir)?;
            remove_pending(&dir.join("sample-pending"))?;
            sync_directory(&dir)?;
        }
        // Windows: a record stage never outlives its writer's attempt, so
        // every `stage-*` name left in the directory is disposable. The
        // commit gate file is created here, as on Unix; it is locked only
        // while a commit runs.
        #[cfg(windows)]
        {
            windows::clean_stages(&chain)?;
            drop(windows::commit_gate(&chain, windows::Mode::Shared)?);
            windows::sync(&chain)?;
        }
        #[cfg(not(windows))]
        let commit_gate = Some(
            File::options()
                .create(true)
                .truncate(false)
                .read(true)
                .write(true)
                .open(dir.join("commit"))?,
        );
        #[cfg(windows)]
        let commit_gate = None;
        #[cfg(not(windows))]
        let journal = JournalDirectory::open(path)?;
        #[cfg(windows)]
        let journal = JournalDirectory { pinned: chain };
        let mut out = Self {
            journal,
            dir,
            owner,
            commit_gate,
            uncertain: None,
            commit_locked: false,
            inventory: prefix.inventory,
            identity_binding,
            inventory_identity: !needs_identity,
            unreadable_slot: None,
            verified_tail: None,
            converting_index: None,
            repair_dirty: false,
            next: 0,
            read_through: None,
            bytes: 0,
            prefix,
            sealed_from: None,
            new_identity: None,
            identity_bytes: 0,
            #[cfg(not(windows))]
            space: DiskReservation::default(),
            #[cfg(not(windows))]
            registrations: DiskReservation::default(),
            #[cfg(test)]
            interrupt: None,
            #[cfg(test)]
            commit_trace: Vec::new(),
            #[cfg(test)]
            trace_commits: false,
            #[cfg(all(test, not(windows)))]
            buffer_fixture_commits: false,
        };
        if let Some(raw) = raw {
            let (sealed_from, _) = Self::identity_content(&raw)?;
            out.sealed_from = sealed_from;
            out.next = 1;
            out.identity_bytes = raw.len() as u64;
            out.bytes = raw.len() as u64;
        } else {
            if fs::symlink_metadata(identity_path).is_ok() {
                return Err(Failure::Pending);
            }
            out.new_identity = Some(Self::sealed_identity(1, &identity));
        }
        if let Some(inventory) = out.inventory {
            out.reconcile_suffix(inventory)?;
        }
        Ok((out, admitted))
    }

    /// Journal records are immutable after rename. Capture a finite prefix
    /// and verify its Head records while the writer remains free to advance.
    #[cfg(test)]
    pub fn inspect(
        path: &Path,
        order: &BlockHistory,
        available: Option<u128>,
    ) -> Result<(Self, Check)> {
        Self::inspect_captured(path, order, InspectionSnapshot::capture(path, available)?)
    }

    /// Capture a finite prefix while the writer remains free to advance.
    /// The identity is charged before it is read; records are charged when
    /// they are replayed.
    #[cfg(test)]
    pub fn inspect_with_reads(
        path: &Path,
        order: &BlockHistory,
        available: Option<u128>,
        reads: &mut Option<&mut dyn CatalogReadBudget>,
    ) -> Result<(Self, Check)> {
        // Same gate and recovery fence as `InspectionSnapshot::capture`; the
        // identity read is metered. A capture retried after the gate appears
        // charges the identity again.
        let dir = path.join("chain");
        let reads = std::cell::RefCell::new(reads);
        let snapshot = inspect_commit(&dir, || {
            if dir.join(inventory::END_PREVIOUS).try_exists()? {
                return Err(Failure::Pending);
            }
            let mut reads = reads.borrow_mut();
            let reads: &mut Option<&mut dyn CatalogReadBudget> = &mut reads;
            let journal = JournalDirectory::open(path)?;
            let identity =
                Self::read_identity_metered(journal.entry_with_reads(0, reads)??, reads)?;
            capacity::check_planning_memory(identity.len() as u128 * 6, available)?;
            let prefix = JournalPrefix::capture_identity(path, available, Some(&identity), reads)?;
            Ok(InspectionSnapshot { identity, prefix })
        })?;
        Self::inspect_captured(path, order, snapshot)
    }

    pub fn inspect_captured(
        path: &Path,
        order: &BlockHistory,
        snapshot: InspectionSnapshot,
    ) -> Result<(Self, Check)> {
        let InspectionSnapshot { identity, prefix } = snapshot;
        let (sealed_from, content) = Self::identity_content(&identity)?;
        let mode = [Check::Sample, Check::All]
            .into_iter()
            .find(|&mode| Self::identity(order, mode) == content.remaining_bytes())
            .ok_or(Failure::Invalid("archive network or split"))?;
        let journal = JournalDirectory::open(path)?;
        Ok((
            Self {
                dir: path.join("chain"),
                journal,
                owner: None,
                commit_gate: None,
                uncertain: None,
                commit_locked: false,
                inventory: prefix.inventory,
                identity_binding: inventory::binding(content.remaining_bytes()),
                inventory_identity: identity.starts_with(MAGIC),
                unreadable_slot: None,
                verified_tail: None,
                converting_index: None,
                repair_dirty: false,
                next: 1,
                read_through: Some(prefix.last),
                bytes: identity.len() as u64,
                sealed_from,
                new_identity: None,
                identity_bytes: identity.len() as u64,
                prefix,
                #[cfg(not(windows))]
                space: DiskReservation::default(),
                #[cfg(not(windows))]
                registrations: DiskReservation::default(),
                #[cfg(test)]
                interrupt: None,
                #[cfg(test)]
                commit_trace: Vec::new(),
                #[cfg(test)]
                trace_commits: false,
                #[cfg(all(test, not(windows)))]
                buffer_fixture_commits: false,
            },
            mode,
        ))
    }

    /// Reuse the planner's capture, including its legacy file stamps.
    pub fn inspect_planned(
        path: &Path,
        prefix: &JournalPrefix,
        genesis: &nacre_rules::Genesis,
        rules: &OrderParameters,
        allowance: capacity::MemoryAllowance,
    ) -> Result<(Self, Check, BlockHistory)> {
        let allowance = allowance.reserve(prefix.memory_bytes())?;
        let identity = Self::read_identity_bounded(path, allowance.remaining())?;
        if prefix.identity_digest != Some(inventory::binding(&identity)) {
            return Err(Failure::Pending);
        }
        let snapshot = InspectionSnapshot {
            identity,
            prefix: prefix.clone(),
        };
        let order = BlockHistory::new(genesis, rules)?
            .with_rejections(snapshot.selected_rejections(genesis.hash())?)?;
        let (archive, mode) = Self::inspect_captured(path, &order, snapshot)?;
        Ok((archive, mode, order))
    }

    pub fn reserve_planned_record(
        &self,
        allowance: capacity::MemoryAllowance,
    ) -> Result<capacity::MemoryAllowance> {
        let index = usize::try_from(self.next - 1).map_err(|_| Failure::Pending)?;
        let record = self.prefix.records.get(index).ok_or(Failure::Pending)?;
        allowance.reserve(3 * u128::from(record.bytes) + RECORD_BUFFER_BYTES as u128)
    }

    pub fn read_only(&self) -> bool {
        self.owner.is_none()
    }

    pub(super) fn inspection_extent(&self) -> Option<InspectionExtent> {
        Some(InspectionExtent {
            last_record: self.read_through?,
            decoded_records: self.next,
            decoded_bytes: self.bytes,
        })
    }

    #[cfg(test)]
    pub(super) fn last_record(&self) -> Result<u64> {
        self.journal
            .last_record()
            .map_err(record_io)?
            .ok_or(Failure::Pending)
    }

    /// Replay clears the captured prefix. Appended records still count.
    pub fn has_records(&self) -> bool {
        self.prefix.last > 0 || self.next > 1
    }

    /// The next numbered slot already holds an attempted write. Unix can
    /// also reuse a pending record by renaming it into place.
    pub fn next_slot_exists(&self) -> Result<bool> {
        if self.path().try_exists()? {
            return Ok(true);
        }
        #[cfg(not(windows))]
        return Ok(self.dir.join("pending").try_exists()?);
        #[cfg(windows)]
        Ok(false)
    }

    pub fn inspection_gap(&self) -> Option<u64> {
        self.unreadable_slot
    }

    pub fn verify_committed_location(&self, location: InputLocation) -> Result<()> {
        let inventory = self.inventory.ok_or(Failure::Pending)?;
        if location.number > inventory.last {
            return Err(Failure::Pending);
        }
        let expected = Inventory::row(
            inventory.open_index(&self.dir)?,
            location.number,
            location.sealed,
        )?;
        if !same_record(expected, location) {
            return Err(Failure::Pending);
        }
        Ok(())
    }

    #[cfg(all(test, not(windows)))]
    pub fn duplicate_owner(&self) -> File {
        self.owner
            .as_ref()
            .expect("writer lock")
            .0
            .try_clone()
            .unwrap()
    }

    pub fn prefix(&self) -> &JournalPrefix {
        &self.prefix
    }

    pub fn directory(&self) -> &Path {
        &self.dir
    }

    pub fn initialize(&mut self) -> Result<()> {
        if let Some(raw) = self.new_identity.take() {
            self.lock_commit()?;
            let result = (|| {
                self.install_inventory(0)?;
                self.install_identity(&raw)
            })();
            self.unlock_commit()?;
            result?;
            self.next = 1;
            self.sealed_from = Some(1);
            self.bytes = raw.len() as u64;
        }
        Ok(())
    }

    /// Follow an installed fresh root. The journal directory is reopened at
    /// its final name. Windows builds a fresh root in place.
    #[cfg(not(windows))]
    pub fn relocate(&mut self, root: &Path) -> Result<()> {
        self.dir = root.join("chain");
        self.journal = JournalDirectory::open(root)?;
        Ok(())
    }

    pub fn plan_open(path: &Path, plan: &mut capacity::Plan) -> Result<()> {
        use capacity::Category::Lookback;
        let absolute = std::path::absolute(path)?;
        for ancestor in absolute.ancestors() {
            match fs::metadata(ancestor) {
                Ok(meta) if meta.is_dir() => break,
                Ok(_) => return Err(Failure::Pending),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    plan.directory(ancestor, Lookback)?;
                }
                Err(error) => return Err(error.into()),
            }
        }
        let chain = path.join("chain");
        plan.new_directory(&chain, Lookback)?;
        for name in ["writer", "commit"] {
            plan.new_lock(&chain.join(name), Lookback)?;
        }
        Ok(())
    }

    fn path(&self) -> PathBuf {
        record_path(&self.dir, self.next)
    }

    pub fn finish_replay(&mut self) -> Result<()> {
        if !self.read_only() && self.next <= self.prefix.last {
            return Err(Failure::Pending);
        }
        self.prefix = JournalPrefix::default();
        if self.read_only() || self.inventory_identity {
            return Ok(());
        }
        let identity = Self::read_identity(self.dir.parent().expect("journal root"))?;
        let (sealed_from, content) = Self::identity_content(&identity)?;
        let first = sealed_from.unwrap_or(self.next);
        let raw = Self::sealed_identity(first, content.remaining_bytes());
        require(raw.len() as u64 <= IDENTITY_BYTES, "journal identity size")?;
        self.lock_commit()?;
        let result = (|| {
            if self.inventory.is_none() {
                self.install_inventory(self.next - 1)?;
            }
            self.install_identity(&raw)
        })();
        self.unlock_commit()?;
        result?;
        self.sealed_from = Some(first);
        Ok(())
    }

    #[cfg(not(windows))]
    fn lock_commit(&mut self) -> Result<()> {
        if !self.commit_locked {
            self.commit_gate
                .as_ref()
                .expect("writer commit gate")
                .try_lock()
                .map_err(lock_error)?;
            self.commit_locked = true;
        }
        Ok(())
    }

    /// Windows: take the exclusive `chain/commit` lease for this commit. A
    /// reader holding it shared is a held lock (`Pending`).
    #[cfg(windows)]
    fn lock_commit(&mut self) -> Result<()> {
        if !self.commit_locked {
            self.owner.as_ref().expect("writer commit gate");
            let gate = windows::commit_gate(&self.journal.pinned, windows::Mode::Exclusive)
                .map_err(commit_error)?
                .ok_or(Failure::Pending)?;
            self.commit_gate = Some(gate);
            self.commit_locked = true;
        }
        Ok(())
    }

    #[cfg(not(windows))]
    fn unlock_commit(&mut self) -> Result<()> {
        self.commit_gate
            .as_ref()
            .expect("writer commit gate")
            .unlock()?;
        self.commit_locked = false;
        Ok(())
    }

    #[cfg(windows)]
    fn unlock_commit(&mut self) -> Result<()> {
        self.commit_gate = None;
        self.commit_locked = false;
        Ok(())
    }

    #[cfg(not(windows))]
    fn install_identity(&mut self, raw: &[u8]) -> Result<()> {
        // A failed identity publication keeps its real I/O error. The next
        // writer rewrites the temporary name before renaming it.
        let temp = self.dir.join(IDENTITY_PENDING);
        // The byte-exact reservation for the journal's first record.
        self.space.reserve(&self.dir, raw.len() as u64)?;
        let mut file = File::create(&temp)?;
        file.write_all(raw)?;
        sync_publication(&file, "journal file")?;
        drop(file);
        fs::rename(temp, record_path(&self.dir, 0))?;
        sync_publication(&File::open(&self.dir)?, "journal")?;
        self.identity_bytes = raw.len() as u64;
        self.inventory_identity = true;
        Ok(())
    }

    /// Windows: record zero is published (or a legacy identity replaced)
    /// through its redo journal on the pinned directory, as common did.
    /// The journal reserves its own growth; a failure keeps its I/O error.
    #[cfg(windows)]
    fn install_identity(&mut self, raw: &[u8]) -> Result<()> {
        let target = windows::Name::text(&format!("{:020}.nbe", 0))?;
        windows::replace_bytes(
            &self.journal.pinned,
            &target,
            raw,
            |size| size <= IDENTITY_BYTES,
            &mut journal_publish_checkpoint("identity"),
        )?;
        self.identity_bytes = raw.len() as u64;
        self.inventory_identity = true;
        Ok(())
    }

    #[cfg(not(windows))]
    fn begin_inventory_conversion(&self) -> Result<ReadFile> {
        let path = self.dir.join(inventory::INDEX_PENDING);
        let mut index = File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)
            .map_err(commit_error)?;
        Inventory::new(self.identity_binding, 0).write_header(&mut index)?;
        Ok(index)
    }

    /// Windows: the conversion index is a scratch stream in the pinned
    /// directory (removed when closed) until the index's redo journal
    /// publishes it.
    #[cfg(windows)]
    fn begin_inventory_conversion(&self) -> Result<ReadFile> {
        let mut index = windows::scratch(&self.journal.pinned).map_err(commit_error)?;
        Inventory::new(self.identity_binding, 0).write_header(&mut index)?;
        Ok(index)
    }

    #[cfg(windows)]
    fn install_inventory(&mut self, last: u64) -> Result<()> {
        let inventory = Inventory::new(self.identity_binding, last);
        let mut index = match self.converting_index.take() {
            Some(index) => index,
            None if last == 0 => self.begin_inventory_conversion()?,
            None => return Err(Failure::Pending),
        };
        self.verify_install_index(inventory, &mut index)?;
        index.rewind().map_err(commit_error)?;
        let length = Inventory::index_end(last)?;
        let directory = self.journal.pinned.clone();
        // The index is complete before the end that commits it.
        self.commit_io(CommitPhase::IndexSync, || {
            windows::install_index(
                &directory,
                index,
                length,
                &mut journal_publish_checkpoint(inventory::INDEX),
            )
        })?;
        self.commit_io(CommitPhase::EndRename, || {
            windows::replace_bytes(
                &directory,
                &windows::Name::text(inventory::END)?,
                &inventory.end_bytes(),
                |size| size == inventory::END_BYTES,
                &mut journal_publish_checkpoint(inventory::END),
            )
        })?;
        self.inventory = Some(inventory);
        Ok(())
    }

    #[cfg(not(windows))]
    fn install_inventory(&mut self, last: u64) -> Result<()> {
        let inventory = Inventory::new(self.identity_binding, last);
        let mut index = match self.converting_index.take() {
            Some(index) => index,
            None if last == 0 => self.begin_inventory_conversion()?,
            None => return Err(Failure::Pending),
        };
        self.verify_install_index(inventory, &mut index)?;
        self.commit_sync(&index, CommitPhase::IndexSync)?;
        let end_temp = self.dir.join(inventory::END_PENDING);
        let mut end = File::create(&end_temp).map_err(commit_error)?;
        end.write_all(&inventory.end_bytes())
            .map_err(commit_error)?;
        self.commit_sync(&end, CommitPhase::EndFileSync)?;
        self.install_index_file()?;
        self.commit_rename(
            &end_temp,
            &self.dir.join(inventory::END),
            CommitPhase::EndRename,
        )?;
        self.commit_directory(CommitPhase::EndDirectorySync)?;
        self.inventory = Some(inventory);
        Ok(())
    }

    fn verify_install_index(&self, inventory: Inventory, index: &mut ReadFile) -> Result<()> {
        if read_length(index)? != Inventory::index_end(inventory.last)? {
            return Err(Failure::Pending);
        }
        for number in 1..=inventory.last {
            let sealed = self.sealed_from.is_some_and(|first| number >= first);
            let record = Inventory::row(&mut *index, number, sealed)?;
            verify_input(&self.dir, record)?;
        }
        Ok(())
    }

    #[cfg(not(windows))]
    fn install_index_file(&mut self) -> Result<()> {
        self.commit_rename(
            &self.dir.join(inventory::INDEX_PENDING),
            &self.dir.join(inventory::INDEX),
            CommitPhase::Rename,
        )?;
        self.commit_directory(CommitPhase::DirectorySync)
    }

    /// Windows: the index and the end are atomic redo publications, so
    /// there is no pending index or recovery fence to resolve. An
    /// uncommitted suffix is removed by checked identity and the index is
    /// shortened by replacement, never by path.
    #[cfg(windows)]
    fn reconcile_suffix(&mut self, inventory: Inventory) -> Result<()> {
        self.lock_commit()?;
        let directory = self.journal.pinned.clone();
        let result = (|| {
            // Preserve a tentative next record for exact redelivery. A
            // restart never replays it until the committed end advances.
            let next = inventory.last.checked_add(1).ok_or(Failure::Pending)?;
            let mut stale = Vec::new();
            directory.entries(|entry| {
                if entry
                    .name
                    .to_str()
                    .and_then(record_number)
                    .is_some_and(|n| n > next)
                {
                    if entry.reparse {
                        return Err(ErrorKind::InvalidData.into());
                    }
                    stale
                        .try_reserve(1)
                        .map_err(|_| io::ErrorKind::OutOfMemory)?;
                    stale.push(windows::Name::native(&entry.name)?);
                }
                Ok(())
            })?;
            for name in &stale {
                windows::remove_entry(&directory, name).map_err(windows::inventory_error)?;
            }
            let limit = Inventory::index_end(next)?;
            if record_size(&self.dir.join(inventory::INDEX))? > limit {
                windows::replace_index(
                    &directory,
                    limit,
                    None,
                    &mut journal_publish_checkpoint(inventory::INDEX),
                )
                .map_err(windows::inventory_error)?;
            }
            if !stale.is_empty() {
                windows::sync(&directory).map_err(commit_error)?;
            }
            Ok(())
        })();
        self.unlock_commit()?;
        result
    }

    #[cfg(not(windows))]
    fn reconcile_suffix(&mut self, inventory: Inventory) -> Result<()> {
        self.lock_commit()?;
        let result = (|| {
            // Resume older installations whose end rename reached disk
            // while the index still had its temporary name.
            if let Some(mut pending) = inventory.pending_install(&self.dir)? {
                self.verify_install_index(inventory, &mut pending)?;
                self.commit_sync(&pending, CommitPhase::IndexSync)?;
                self.install_index_file()?;
            }
            let previous = self.dir.join(inventory::END_PREVIOUS);
            if previous.try_exists()? {
                let prior = Inventory::read_end(&previous, self.identity_binding)?;
                if prior.last != inventory.last {
                    if prior.last.checked_add(1) != Some(inventory.last) {
                        return Err(Failure::Pending);
                    }
                    let number = inventory.last;
                    let sealed = self.sealed_from.is_some_and(|first| number >= first);
                    let index = inventory.open_index(&self.dir)?;
                    Inventory::row(index, number, sealed)?;
                }
                sync_directory(&self.dir)?;
                fs::remove_file(previous).map_err(commit_error)?;
            }

            // Preserve a tentative next record for exact redelivery. A
            // restart never replays it until the committed end advances.
            let next = inventory.last.checked_add(1).ok_or(Failure::Pending)?;
            let mut changed = false;
            for entry in fs::read_dir(&self.dir)? {
                let entry = entry?;
                if entry
                    .file_name()
                    .to_str()
                    .and_then(record_number)
                    .is_some_and(|n| n > next)
                {
                    if !entry.file_type()?.is_file() {
                        return Err(Failure::Pending);
                    }
                    fs::remove_file(entry.path()).map_err(commit_error)?;
                    changed = true;
                }
            }
            let index = File::options()
                .write(true)
                .open(self.dir.join(inventory::INDEX))
                .map_err(commit_error)?;
            let limit = Inventory::index_end(next)?;
            if index.metadata()?.len() > limit {
                index.set_len(limit).map_err(commit_error)?;
                index.sync_all().map_err(commit_error)?;
            }
            if changed {
                sync_directory(&self.dir)?;
            }
            Ok(())
        })();
        self.unlock_commit()?;
        result
    }

    /// The slot the next journal commit takes.
    pub fn next_slot(&self) -> u64 {
        self.next
    }

    /// Plan a journal commit of `bytes` at slot `number` of a batch, as the
    /// append charges it, including the record and its commit metadata.
    pub fn plan_commit(
        plan: &mut capacity::Plan,
        chain: &Path,
        category: capacity::Category,
        number: u64,
        bytes: u128,
    ) -> Result<()> {
        plan.writes(chain, category, bytes)?;
        Self::plan_commit_metadata(plan, chain, category, number, 1)
    }

    /// `(bytes, files)` of the commit metadata that `commits` journal
    /// commits from the next slot write besides their records: the
    /// inventory rows, then the committed ends. This is what
    /// `plan_commit_metadata` and `plan_next` charge.
    pub fn commit_metadata_growth(&self, commits: u64) -> Result<[(u128, u128); 2]> {
        let Some(count) = commits.checked_sub(1) else {
            return Ok([(0, 0); 2]);
        };
        #[cfg(not(windows))]
        {
            let _ = count;
            Ok([
                (u128::from(commits) * u128::from(inventory::ROW_BYTES), 1),
                (u128::from(inventory::END_BYTES), 1),
            ])
        }
        #[cfg(windows)]
        {
            let last = self.next.checked_add(count).ok_or(Failure::Pending)?;
            let (index, end) = windows::commit_metadata_bytes(last)?;
            let commits = u128::from(commits);
            Ok([(commits * index, commits * 3), (commits * end, commits * 2)])
        }
    }

    /// Plan the commit metadata of `commits` consecutive journal commits
    /// from slot `first`. Unix writes one inventory row per commit
    /// and reuses one pending committed end. Windows replaces
    /// `commit-index` and `committed-end` through their redo journals at
    /// every commit, as `plan_next` charges it; a batch charges each commit
    /// at its last slot, which has the largest index.
    pub fn plan_commit_metadata(
        plan: &mut capacity::Plan,
        chain: &Path,
        category: capacity::Category,
        first: u64,
        commits: u128,
    ) -> Result<()> {
        if commits == 0 {
            return Ok(());
        }
        #[cfg(not(windows))]
        {
            let _ = first;
            plan.writes(
                chain,
                category,
                commits.saturating_mul(u128::from(inventory::ROW_BYTES)),
            )?;
            plan.writes(chain, category, u128::from(inventory::END_BYTES))
        }
        #[cfg(windows)]
        {
            let count = u64::try_from(commits - 1).map_err(|_| Failure::Pending)?;
            let last = first.checked_add(count).ok_or(Failure::Pending)?;
            windows::plan_commits_metadata(plan, chain, category, last, commits)
        }
    }

    /// The append path checks an occupied slot for an exact match and
    /// charges only the allocations still needed by that attempt.
    pub fn plan_next(
        &self,
        plan: &mut capacity::Plan,
        category: capacity::Category,
        bytes: u128,
    ) -> Result<()> {
        if self.next_slot_exists()? {
            return Ok(());
        }
        // Windows: the record and `windows::plan_append_metadata` for a new
        // index row, the same charge as a one-commit batch.
        Self::plan_commit(plan, &self.dir, category, self.next, bytes)
    }

    fn append(
        &mut self,
        bytes: &[u8],
        category: capacity::Category,
        source: &dyn capacity::Source,
    ) -> Result<()> {
        self.append_record(bytes[0], bytes.len() as u64, category, source, |file| {
            file.write_all(bytes)
        })
        .map(drop)
    }

    fn append_record(
        &mut self,
        kind: u8,
        content_bytes: u64,
        category: capacity::Category,
        source: &dyn capacity::Source,
        write: impl Fn(&mut dyn Write) -> std::io::Result<()>,
    ) -> Result<Hash> {
        require(!self.read_only(), "read-only chain journal")?;
        let number = self.next;
        let next = number.checked_add(1).ok_or(Failure::Pending)?;
        let inventory = self.inventory.ok_or(Failure::Pending)?;
        #[cfg(windows)]
        if self.uncertain.is_some() {
            self.lock_commit()?;
            let directory = &self.journal.pinned;
            windows::recover_named(directory, inventory::INDEX, windows::index_fits)?;
            windows::recover_named(directory, inventory::END, |size| {
                size == inventory::END_BYTES
            })?;
        }
        self.verify_tail(inventory)?;
        if inventory.last.checked_add(1) != Some(number) {
            return Err(Failure::Pending);
        }
        let sealed = self.sealed_from.is_some_and(|first| number >= first);
        let len = content_bytes
            .checked_add(if sealed { SEAL_BYTES } else { 0 })
            .ok_or(Failure::Pending)?;
        let path = self.path();
        let occupied = path.try_exists()?;
        let existing = occupied.then_some(&path);
        #[cfg(not(windows))]
        let temp = self.dir.join("pending");
        #[cfg(not(windows))]
        let existing = existing.or(temp.try_exists()?.then_some(&temp));
        let mut matched = None;
        if let Some(existing) = existing {
            let mut digest = record_digest(number);
            let mut counted = DigestSize {
                digest: &mut digest,
                bytes: 0,
            };
            write(&mut counted).map_err(commit_error)?;
            if counted.bytes != content_bytes {
                return Err(Failure::Pending);
            }
            let expected = InputLocation {
                number,
                bytes: len,
                kind,
                sealed,
                digest: digest.finalize(),
                body_bytes: 0,
                payload_count: 0,
            };
            match fingerprint_record(existing, number, sealed) {
                Ok(found) if found == expected => matched = Some(expected),
                Err(Failure::Io(error)) => return Err(Failure::Io(error)),
                _ if self.uncertain.is_some() => return Err(Failure::Pending),
                _ => {}
            }
        }

        #[cfg(windows)]
        if self.uncertain.is_some() && self.uncertain != matched {
            return Err(Failure::Pending);
        }

        let end = Inventory::open(&self.dir, self.identity_binding)?.ok_or(Failure::Pending)?;
        #[cfg(not(windows))]
        let end_temp = self.dir.join(inventory::END_PENDING);
        #[cfg(not(windows))]
        let index_file = self.dir.join(inventory::INDEX);
        if end.last != inventory.last {
            let expected = matched
                .filter(|_| occupied && end.last == number)
                .ok_or(Failure::Pending)?;
            if Inventory::row(inventory.open_index(&self.dir)?, number, sealed)? != expected {
                return Err(Failure::Pending);
            }
            self.lock_commit()?;
            self.finish_end()?;
            return self.finish_append(end, next, expected);
        }

        let mut plan = capacity::Plan::default();
        if matched.is_none() {
            plan.writes(&self.dir, category, u128::from(len))?;
        }
        #[cfg(not(windows))]
        {
            if record_size(&index_file)? < Inventory::index_end(number)? {
                plan.writes(&self.dir, category, u128::from(inventory::ROW_BYTES))?;
            }
            if record_size(&end_temp).ok() != Some(inventory::END_BYTES) {
                plan.writes(&self.dir, category, u128::from(inventory::END_BYTES))?;
            }
        }
        #[cfg(windows)]
        {
            let needs_index = if let Some(expected) = matched {
                let mut index = inventory.open_index(&self.dir)?;
                read_length(&index)? != Inventory::index_end(number)?
                    || !Inventory::row(&mut index, number, sealed).is_ok_and(|row| row == expected)
            } else {
                true
            };
            windows::plan_append_metadata(&mut plan, &self.dir, category, number, needs_index)?;
        }
        plan.report(source)?.admit()?;
        // The byte-exact reservation for a new record still applies on
        // the journal's own volume, after the planned allocations fit.
        #[cfg(not(windows))]
        if matched.is_none() {
            self.space.reserve(&self.dir, len)?;
        }

        #[cfg(windows)]
        {
            self.commit_windows(
                number, next, inventory, kind, sealed, len, occupied, matched, write,
            )
        }
        #[cfg(not(windows))]
        {
            let (file, expected) = if let Some(expected) = matched {
                let file =
                    File::open(existing.expect("matched record path")).map_err(commit_error)?;
                (file, expected)
            } else {
                // A stale journal suffix from an earlier writer is disposable.
                // Keep the committed prefix and any matching tentative record.
                if occupied {
                    self.lock_commit()?;
                    let removed = fs::remove_file(&path).map_err(commit_error);
                    self.unlock_commit()?;
                    removed?;
                }
                let mut file = BufWriter::with_capacity(
                    RECORD_BUFFER_BYTES,
                    File::create(&temp).map_err(commit_error)?,
                );
                let mut digest = record_digest(number);
                write(&mut RecordWriter {
                    file: &mut file,
                    digest: &mut digest,
                })
                .map_err(commit_error)?;
                let digest = digest.finalize();
                if sealed {
                    file.write_all(&digest).map_err(commit_error)?;
                }
                file.flush().map_err(commit_error)?;
                let file = file
                    .into_inner()
                    .map_err(|error| commit_error(error.into_error()))?;
                let expected = InputLocation {
                    number,
                    bytes: len,
                    kind,
                    sealed,
                    digest,
                    body_bytes: 0,
                    payload_count: 0,
                };
                if file.metadata()?.len() != len {
                    return Err(Failure::Pending);
                }
                (file, expected)
            };

            // The index row and the pending end are written
            // before the record's first sync, so a retry after any fault reuses
            // them without a new allocation. Besides the record, only one
            // file is open at a time (each is reopened for
            // its sync), and the directory is opened before the rename, so a
            // descriptor shortage leaves no new journal name.
            {
                let mut index = File::options()
                    .write(true)
                    .open(&index_file)
                    .map_err(commit_error)?;
                Inventory::write_row(&mut index, expected)?;
            }
            let end = inventory.at(number);
            {
                let mut end_file = File::options()
                    .create(true)
                    .write(true)
                    .truncate(false)
                    .open(&end_temp)
                    .map_err(commit_error)?;
                end_file.write_all(&end.end_bytes()).map_err(commit_error)?;
                if end_file.metadata()?.len() != inventory::END_BYTES {
                    end_file
                        .set_len(inventory::END_BYTES)
                        .map_err(commit_error)?;
                }
            }
            self.commit_record_sync(&file, CommitPhase::FileSync, "journal file")?;
            let directory = File::open(&self.dir).map_err(commit_error)?;
            self.lock_commit()?;
            if (matched.is_none() || !occupied)
                && let Err(error) = self.commit_rename(&temp, &path, CommitPhase::Rename)
            {
                self.unlock_commit()?;
                return Err(error);
            }
            self.uncertain = Some(expected);
            self.commit_record_sync(&directory, CommitPhase::DirectorySync, "journal")?;
            drop(directory);
            drop(file);
            let index = File::open(&index_file).map_err(commit_error)?;
            self.commit_sync(&index, CommitPhase::IndexSync)?;
            drop(index);
            let end_file = File::open(&end_temp).map_err(commit_error)?;
            self.commit_sync(&end_file, CommitPhase::EndFileSync)?;
            drop(end_file);
            let end_path = self.dir.join(inventory::END);
            let previous = self.dir.join(inventory::END_PREVIOUS);
            if !previous.try_exists()? {
                fs::hard_link(&end_path, &previous).map_err(commit_error)?;
            }
            self.commit_directory(CommitPhase::FenceSync)?;
            self.commit_rename(&end_temp, &end_path, CommitPhase::EndRename)?;
            self.finish_end()?;
            self.finish_append(end, next, expected)
        }
    }

    /// Windows: the record is staged with `Stage::create`, written
    /// with `write_at`, flushed and published at its vacant slot name with
    /// `publish_new` under the commit gate. The index row and the end are
    /// then atomic redo replacements (`commit_replacement`) on the pinned
    /// directory; the end is the commit point. An index that already holds
    /// the row is kept, so a retry after a later fault needs no new index.
    /// The redo journal stands in for the Unix pending end and hard-link
    /// fence. Besides the record stage, the redo journal open for the index
    /// or the end is the only other file of the commit.
    #[cfg(windows)]
    #[allow(clippy::too_many_arguments)]
    fn commit_windows(
        &mut self,
        number: u64,
        next: u64,
        inventory: Inventory,
        kind: u8,
        sealed: bool,
        len: u64,
        occupied: bool,
        matched: Option<InputLocation>,
        write: impl Fn(&mut dyn Write) -> std::io::Result<()>,
    ) -> Result<Hash> {
        let directory = self.journal.pinned.clone();
        let target = windows::Name::text(&format!("{number:020}.nbe"))?;
        let expected = match matched {
            Some(expected) => {
                // The record at its slot was flushed before its publication;
                // the sync point stays in the phase order, as on Unix.
                self.commit_record_sync(CommitPhase::FileSync, || Ok(()))?;
                self.lock_commit()?;
                expected
            }
            None => {
                // A stale journal suffix from an earlier writer is
                // disposable. Remove it by its checked identity.
                if occupied {
                    self.lock_commit()?;
                    let removed = windows::remove_entry(&directory, &target).map_err(commit_error);
                    self.unlock_commit()?;
                    removed?;
                }
                // The byte-exact reservation, held while the stage is
                // written, after the planned allocations fit.
                let _space = windows::reserve_record(&directory, len)?;
                let mut stage =
                    nacre_host::windows::commit::Stage::create(&directory).map_err(commit_error)?;
                let mut digest = record_digest(number);
                let mut file = BufWriter::with_capacity(
                    RECORD_BUFFER_BYTES,
                    windows::StageWriter::new(&stage),
                );
                write(&mut RecordWriter {
                    file: &mut file,
                    digest: &mut digest,
                })
                .map_err(commit_error)?;
                let digest = digest.finalize();
                if sealed {
                    file.write_all(&digest).map_err(commit_error)?;
                }
                file.flush().map_err(commit_error)?;
                drop(file);
                if stage.file()?.length()? != len {
                    return Err(Failure::Pending);
                }
                let expected = InputLocation {
                    number,
                    bytes: len,
                    kind,
                    sealed,
                    digest,
                    body_bytes: 0,
                    payload_count: 0,
                };
                self.commit_record_sync(CommitPhase::FileSync, || stage.flush())?;
                self.lock_commit()?;
                if let Err(error) = self.commit_io(CommitPhase::Rename, || {
                    windows::publish_stage(
                        &mut stage,
                        &directory,
                        &target,
                        &mut journal_publish_checkpoint(RECORD_STAGE),
                    )
                }) {
                    // A publication that failed after its rename leaves the
                    // record at its slot. As after the Unix rename, a retry
                    // must match it and the gate stays held.
                    if directory.probe(&target).ok().flatten().is_some() {
                        self.uncertain = Some(expected);
                    } else {
                        self.unlock_commit()?;
                    }
                    return Err(error);
                }
                expected
            }
        };
        self.uncertain = Some(expected);
        self.commit_record_sync(CommitPhase::DirectorySync, || windows::sync(&directory))?;
        let row = Inventory::row_bytes(expected);
        let keep = Inventory::index_end(number - 1)?;
        self.commit_inventory(CommitPhase::IndexSync, || {
            windows::replace_index(
                &directory,
                keep,
                Some(&row),
                &mut journal_publish_checkpoint(inventory::INDEX),
            )
        })?;
        let end = inventory.at(number);
        self.commit_inventory(CommitPhase::EndRename, || {
            windows::replace_bytes(
                &directory,
                &windows::Name::text(inventory::END)?,
                &end.end_bytes(),
                |size| size == inventory::END_BYTES,
                &mut journal_publish_checkpoint(inventory::END),
            )
        })?;
        self.finish_end()?;
        self.finish_append(end, next, expected)
    }

    /// A redo publication of the commit inventory. Damage to the current
    /// index or end is local state (`Pending`), as on Unix.
    #[cfg(windows)]
    fn commit_inventory(
        &mut self,
        phase: CommitPhase,
        operation: impl FnOnce() -> std::io::Result<()>,
    ) -> Result<()> {
        let mut failure = None;
        let result = self.commit_io(phase, || {
            operation().inspect_err(|error| {
                if matches!(
                    error.kind(),
                    ErrorKind::InvalidData | ErrorKind::FileTooLarge
                ) {
                    failure = Some(Failure::Pending);
                }
            })
        });
        match (result, failure) {
            (Err(_), Some(failure)) => Err(failure),
            (result, _) => result,
        }
    }

    fn finish_end(&mut self) -> Result<()> {
        self.commit_directory(CommitPhase::EndDirectorySync)?;
        // Windows never creates the Unix recovery fence.
        #[cfg(not(windows))]
        {
            let previous = self.dir.join(inventory::END_PREVIOUS);
            match fs::remove_file(previous) {
                Ok(()) => Ok(()),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(error) => Err(commit_error(error)),
            }
        }
        #[cfg(windows)]
        Ok(())
    }

    fn verify_tail(&mut self, inventory: Inventory) -> Result<()> {
        let number = inventory.last;
        if number == 0 {
            return Ok(());
        }
        let sealed = self.sealed_from.is_some_and(|first| number >= first);
        let expected = Inventory::row(inventory.open_index(&self.dir)?, number, sealed)?;
        let stamp = input_stamp(&self.dir, expected)?;
        if stamp.is_some_and(|stamp| self.verified_tail == Some((expected, stamp))) {
            return Ok(());
        }
        self.verified_tail = verify_input(&self.dir, expected)?.map(|stamp| (expected, stamp));
        Ok(())
    }

    fn finish_append(
        &mut self,
        end: Inventory,
        next: u64,
        expected: InputLocation,
    ) -> Result<Hash> {
        let stamp = input_stamp(&self.dir, expected)?;
        self.unlock_commit()?;
        self.uncertain = None;
        self.verified_tail = stamp.map(|stamp| (expected, stamp));
        self.inventory = Some(end);
        self.next = next;
        Ok(expected.digest)
    }

    /// Buffer numbered journal writes for a clean-restart test.
    #[cfg(all(test, not(windows)))]
    pub(super) fn buffer_fixture_commits(&mut self, buffer: bool) {
        self.buffer_fixture_commits = buffer;
    }

    #[cfg(not(windows))]
    fn commit_sync(&mut self, file: &File, phase: CommitPhase) -> Result<()> {
        #[cfg(test)]
        if self.buffer_fixture_commits {
            return self.commit_io(phase, || Ok(()));
        }
        self.commit_io(phase, || file.sync_all())
    }

    /// The record's own file and directory syncs are the publication
    /// sync points. They keep their names, and a failed sync keeps its real
    /// I/O error; the retry reuses the matching record.
    #[cfg(not(windows))]
    fn commit_record_sync(&mut self, file: &File, phase: CommitPhase, point: &str) -> Result<()> {
        #[cfg(test)]
        if self.interrupt == Some(phase) {
            self.interrupt = None;
            return Err(Failure::Pending);
        }
        #[cfg(test)]
        if self.buffer_fixture_commits {
            return self.commit_io(phase, || Ok(()));
        }
        sync_publication(file, point)?;
        self.commit_io(phase, || Ok(()))
    }

    /// Windows: the stage flush and the directory flush are the record's
    /// sync points. A failed flush keeps its real I/O error.
    #[cfg(windows)]
    fn commit_record_sync(
        &mut self,
        phase: CommitPhase,
        sync: impl FnOnce() -> std::io::Result<()>,
    ) -> Result<()> {
        #[cfg(test)]
        if self.interrupt == Some(phase) {
            self.interrupt = None;
            return Err(Failure::Pending);
        }
        sync()?;
        self.commit_io(phase, || Ok(()))
    }

    #[cfg(not(windows))]
    fn commit_directory(&mut self, phase: CommitPhase) -> Result<()> {
        let dir = File::open(&self.dir).map_err(commit_error)?;
        self.commit_sync(&dir, phase)
    }

    #[cfg(windows)]
    fn commit_directory(&mut self, phase: CommitPhase) -> Result<()> {
        let directory = self.journal.pinned.clone();
        self.commit_io(phase, || windows::sync(&directory))
    }

    #[cfg(not(windows))]
    fn commit_rename(&mut self, from: &Path, to: &Path, phase: CommitPhase) -> Result<()> {
        self.commit_io(phase, || fs::rename(from, to))
    }

    fn commit_io(
        &mut self,
        phase: CommitPhase,
        operation: impl FnOnce() -> std::io::Result<()>,
    ) -> Result<()> {
        #[cfg(test)]
        {
            if self.interrupt == Some(phase) {
                self.interrupt = None;
                return Err(Failure::Pending);
            }
        }
        operation().map_err(commit_error)?;
        #[cfg(test)]
        if self.trace_commits {
            self.commit_trace.push(phase);
        }
        let _ = phase;
        Ok(())
    }

    #[cfg(test)]
    pub fn interrupt_at(&mut self, phase: CommitPhase) {
        self.interrupt = Some(phase);
    }

    #[cfg(test)]
    pub fn trace_commits(&mut self) {
        self.trace_commits = true;
        self.commit_trace.clear();
    }

    #[cfg(test)]
    pub fn commit_trace(&self) -> &[CommitPhase] {
        &self.commit_trace
    }

    pub fn block(
        &mut self,
        input: &BlockInput,
        proof: Option<&[u8]>,
        checked: RegistrationSummary,
        models: &[Hash],
        source: &dyn capacity::Source,
        apply: impl FnOnce() -> Result<()>,
    ) -> Result<InputLocation> {
        let location = self.input(input, proof, models, CHECKED_BLOCK, Some(checked), source)?;
        // The commit inventory has advanced. The caller prepares the
        // history push before the append (`BlockHistory::prepare_push`), so
        // `apply` cannot fail here for want of a link or an allocation.
        apply()?;
        Ok(location)
    }

    pub(super) fn registration_path(&self, block: Hash) -> PathBuf {
        registration_path(&self.dir.with_file_name(REGISTRATION_DIR), block)
    }

    /// One immutable index record per enrolling block. The published journal
    /// heads determine which records contribute to the lookup. Compare every
    /// record against checked replay before using it, including its length.
    pub(super) fn registration_ids(
        &mut self,
        release: Release,
        registered: &[Registration],
    ) -> Result<Vec<Hash>> {
        let checked_ids = || registered.iter().map(|row| row.id);
        if self.read_only() {
            return Ok(checked_ids().collect());
        }
        let path = self.registration_path(release.block_id);
        let dir = path.parent().expect("registration index directory");
        let length = registration_length(registered.len() as u64).ok_or(Failure::Pending)?;
        #[cfg(windows)]
        let (directory, target) = (
            windows::Directory::open_private(&windows::absolute_path(dir)?)?,
            windows::leaf(&path)?,
        );
        #[cfg(windows)]
        let fits = |size: u64| {
            size >= REGISTRATION_PREFIX_BYTES
                && (size - REGISTRATION_PREFIX_BYTES).is_multiple_of(32)
        };
        #[cfg(windows)]
        let file = {
            windows::reconcile_named(&directory, &target, fits)?;
            windows::PinnedStream::open_read(&directory, &target)
        };
        #[cfg(not(windows))]
        let file = open_read(&path);
        match file.and_then(|file| read_registration_ids(file, release, registered)) {
            Ok(Some(ids)) => {
                #[cfg(not(windows))]
                self.sync_registration(dir)?;
                #[cfg(windows)]
                windows::recover_named(&directory, &windows::leaf_text(&path)?, |size| {
                    size == length
                })?;

                return Ok(ids);
            }
            Ok(None) => {}
            Err(error)
                if matches!(error.kind(), ErrorKind::NotFound | ErrorKind::UnexpectedEof) => {}
            Err(error) => return Err(error.into()),
        }
        let write = |file: &mut dyn Write| -> io::Result<()> {
            file.write_all(&release.point.height.to_le_bytes())?;
            file.write_all(&release.block_id)?;
            for commit in checked_ids() {
                file.write_all(&commit)?;
            }
            Ok(())
        };
        #[cfg(windows)]
        {
            let mut file = windows::scratch(&directory)?;
            write(&mut file)?;
            file.rewind()?;
            let mut journal = windows::journal(&directory, &target, fits)?;
            windows::commit_replacement(&mut journal, file, length, &mut |_| Ok(()))?;
        }
        #[cfg(not(windows))]
        {
            let result: Result<()> = (|| {
                let pending = dir.join("pending");
                remove_pending(&pending)?;
                replay_descriptors!(
                    "registration reserve",
                    self.registrations.reserve(dir, length)
                )?;
                let directory = replay_descriptors!("registration sync", File::open(dir))?;
                let file = BufWriter::new(replay_descriptors!(
                    "registration create",
                    File::create(&pending)
                )?);
                rename_synced(file, &pending, &path, write)?;
                sync_publication(&directory, "registration")?;
                Ok(())
            })();
            if result.is_err() {
                self.registrations.invalidate();
            }
            result?;
        }
        Ok(checked_ids().collect())
    }

    #[cfg(not(windows))]
    fn sync_registration(&self, dir: &Path) -> Result<()> {
        let directory = replay_descriptors!("registration sync", File::open(dir))?;
        Ok(sync_publication(&directory, "registration")?)
    }

    fn plan_path(&self, header: &BlockHeader) -> PathBuf {
        self.private_path(header.id())
    }

    /// Every private check record is named by the complete mined ID
    /// under its own header version. The policy-0 plan keeps its v6 ID, so
    /// a v7 record never shares a name with it. The version byte inside the
    /// record selects the grammar (12:188–192).
    fn private_path(&self, id: Hash) -> PathBuf {
        let name: String = id.iter().map(|byte| format!("{byte:02x}")).collect();
        self.dir.join(format!("{name}.sample"))
    }

    // Read-only inspection charges each verified Windows read before its I/O.
    // A refused charge is the outer error; the inner keeps the I/O outcome.
    fn open_private_file(
        &self,
        path: &Path,
        _reads: &mut Option<&mut dyn CatalogReadBudget>,
    ) -> Result<io::Result<ReadFile>> {
        #[cfg(windows)]
        return if self.read_only() {
            windows::open_verified_entry_metered(
                &self.journal.pinned,
                &windows::leaf(path)?,
                |_| true,
                _reads,
            )
        } else {
            Ok(self.open_plan_file(path, |_| true))
        };
        #[cfg(not(windows))]
        Ok(replay_descriptors!("scoring plan open", open_read(path)))
    }

    #[cfg(windows)]
    fn open_plan_file(&self, path: &Path, fits: impl Fn(u64) -> bool) -> io::Result<ReadFile> {
        let directory = &self.journal.pinned;
        let name = windows::leaf(path)?;
        match windows::open_verified_entry(directory, &name, &fits) {
            Err(error) if !self.read_only() && error.kind() == ErrorKind::WouldBlock => {
                if path.extension().is_some_and(|ext| ext == "sample") {
                    windows::recover_sample(directory, &name)?;
                    if directory.probe(&name)?.is_none() {
                        return Err(ErrorKind::NotFound.into());
                    }
                } else {
                    windows::reconcile_named(directory, &name, &fits)?;
                }
                windows::open_verified_entry(directory, &name, fits)
            }
            result => result,
        }
    }

    #[cfg(test)]
    pub(super) fn read_plan(&self, header: &BlockHeader) -> Result<Option<CheckPlan>> {
        self.read_plan_with_reads(header, &mut None)
    }

    fn read_plan_with_reads(
        &self,
        header: &BlockHeader,
        reads: &mut Option<&mut dyn CatalogReadBudget>,
    ) -> Result<Option<CheckPlan>> {
        let file = match self.open_private_file(&self.plan_path(header), reads)? {
            Ok(file) => file,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        charge_read(reads, read_length(&file)?.min(plan_byte_limit() + 1))?;
        Self::decode_plan(header, file).map(Some)
    }

    /// The bytes of the private record for mined `id`, at most `limit`.
    /// The caller derives `limit` from the checked historical shape and has
    /// admitted that much memory first. A longer file is never read.
    pub(in crate::node) fn read_private_record(
        &self,
        id: Hash,
        limit: u64,
        reads: &mut Option<&mut dyn CatalogReadBudget>,
    ) -> Result<PrivateRecord> {
        let file = match self.open_private_file(&self.private_path(id), reads)? {
            Ok(file) => file,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(PrivateRecord::Missing),
            // Windows: a target that differs from or is shorter
            // than its redo copy is read natively. The caller treats bytes
            // that do not decode as damage and waits on usable ones.
            #[cfg(windows)]
            Err(error)
                if matches!(
                    error.kind(),
                    ErrorKind::InvalidData | ErrorKind::UnexpectedEof
                ) =>
            {
                let name = windows::leaf(&self.private_path(id))?;
                let file = match windows::PinnedStream::open_read(&self.journal.pinned, &name) {
                    Err(open) if open.kind() == ErrorKind::NotFound => return Err(error.into()),
                    opened => opened?,
                };
                return Ok(match Self::bounded_private_record(file, limit, reads)? {
                    PrivateRecord::Bytes(raw) => PrivateRecord::Changed(raw, error),
                    other => other,
                });
            }
            Err(error) => return Err(error.into()),
        };
        Self::bounded_private_record(file, limit, reads)
    }

    fn bounded_private_record(
        file: ReadFile,
        limit: u64,
        reads: &mut Option<&mut dyn CatalogReadBudget>,
    ) -> Result<PrivateRecord> {
        let length = read_length(&file)?;
        charge_read(reads, length.min(limit.saturating_add(1)))?;
        if length > limit {
            return Ok(PrivateRecord::Oversized);
        }
        let mut raw = Vec::new();
        raw.try_reserve_exact(usize::try_from(length).map_err(|_| Failure::Pending)?)
            .map_err(|_| Failure::Pending)?;
        file.take(limit.saturating_add(1)).read_to_end(&mut raw)?;
        if raw.len() as u64 > limit {
            return Ok(PrivateRecord::Oversized);
        }
        Ok(PrivateRecord::Bytes(raw))
    }

    /// The start marker for mined `id`. Only an empty marker is a
    /// usable record of a started draw. Any content is damage.
    pub(in crate::node) fn private_marker(&self, id: Hash) -> Result<PrivateMarker> {
        let marker = self.private_path(id).with_extension("checking");
        #[cfg(windows)]
        let opened = self.open_plan_file(&marker, |_| true);
        #[cfg(not(windows))]
        let opened = open_read(&marker);
        match opened {
            Ok(file) if read_length(&file)? == 0 => Ok(PrivateMarker::Started),
            Ok(_) => Ok(PrivateMarker::Corrupt),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(PrivateMarker::Absent),
            // A replaced, unverifiable or shortened entry cannot attest the
            // start (Windows: it differs from its redo copy).
            Err(error)
                if matches!(
                    error.kind(),
                    ErrorKind::InvalidData | ErrorKind::UnexpectedEof
                ) =>
            {
                Ok(PrivateMarker::Corrupt)
            }
            Err(error) => Err(error.into()),
        }
    }

    /// Durably record that a draw for mined `id` may have started,
    /// before any private randomness is consumed.
    pub(in crate::node) fn begin_private_check(&self, id: Hash) -> Result<()> {
        require(!self.read_only(), "read-only sample journal")?;
        let marker = self.private_path(id).with_extension("checking");
        self.publish_private(&marker, &[], "sample marker")
    }

    /// Durably replace the private record for mined `id`.
    pub(in crate::node) fn publish_private_record(&self, id: Hash, raw: &[u8]) -> Result<()> {
        require(!self.read_only(), "read-only sample journal")?;
        self.publish_private(&self.private_path(id), raw, "sample record")
    }

    /// Make a reused record's directory entry durable before scoring.
    /// Windows publication is already durable when the entry verifies.
    pub(in crate::node) fn sync_private_records(&self) -> Result<()> {
        if self.read_only() {
            return Ok(());
        }
        #[cfg(not(windows))]
        sync_publication(&File::open(&self.dir)?, "sample record")?;
        Ok(())
    }

    fn decode_plan(header: &BlockHeader, file: ReadFile) -> Result<CheckPlan> {
        let mut raw = Vec::new();
        file.take(plan_byte_limit() + 1).read_to_end(&mut raw)?;
        let mut reader = Reader::new(&raw);
        require(
            u8::decode(&mut reader)? == BOUND_SAMPLE,
            "unbound sample plan",
        )?;
        require(
            Hash::decode(&mut reader)? == header.id(),
            "sample plan block",
        )?;
        let tag = u8::decode(&mut reader)?;
        let plan = match tag {
            0 => CheckPlan::All,
            1 => {
                let count = VarU64::decode(&mut reader)?.0;
                check_plan_count(header.bond, count, reader.remaining() as u64)?;
                let mut rows = Vec::with_capacity(count as usize);
                for _ in 0..count {
                    let index = u64::decode(&mut reader)?;
                    require(
                        index < header.item_count && rows.last().is_none_or(|last| *last < index),
                        "sample plan index",
                    )?;
                    rows.push(index);
                }
                CheckPlan::Sample(rows)
            }
            _ => return Err(Failure::Invalid("sample plan tag")),
        };
        require(reader.remaining() == 0, "sample plan suffix")?;
        Ok(plan)
    }

    fn check_started(&self, header: &BlockHeader) -> Result<bool> {
        let marker = self.plan_path(header).with_extension("checking");
        #[cfg(windows)]
        let opened = self.open_plan_file(&marker, |size| size == 0);
        #[cfg(not(windows))]
        let opened = open_read(&marker);
        match opened {
            Ok(_) => Ok(true),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    pub fn checked_plan(
        &self,
        header: &BlockHeader,
        panel: &Panel,
        rules: &OrderParameters,
        mode: Check,
        auxiliary: u128,
    ) -> Result<SavedPlan> {
        self.checked_plan_with_reads(header, panel, rules, mode, auxiliary, &mut None)
    }

    pub fn checked_plan_with_reads(
        &self,
        header: &BlockHeader,
        panel: &Panel,
        rules: &OrderParameters,
        mode: Check,
        auxiliary: u128,
        reads: &mut Option<&mut dyn CatalogReadBudget>,
    ) -> Result<SavedPlan> {
        if let Some(active) = &panel.active {
            use super::policy1::journal::{self, Saved};

            let (target, shape) = active.private_journal()?;
            return Ok(match journal::saved_full(self, &target, &shape, reads)? {
                Saved::Valid(_) => SavedPlan::Valid(CheckPlan::All),
                Saved::Missing => SavedPlan::Missing,
                Saved::Unusable(_) => SavedPlan::Unusable,
            });
        }
        if panel.is_safety() {
            use super::policy1::journal::{self, Choice, Saved};

            let pricing = panel.check_pricing(rules, auxiliary)?;
            let (target, shape) = panel.safety_journal(header, pricing.selection.pairs)?;
            let memory = capacity::MemoryAllowance::sample(&capacity::Host)?;
            return Ok(
                match journal::saved(self, &target, &shape, memory, reads)? {
                    Saved::Valid(Choice::All) => {
                        panel.safety_full_check(rules, mode, auxiliary)?.admit()?;
                        SavedPlan::Valid(CheckPlan::All)
                    }
                    Saved::Valid(choice @ Choice::Sample(_))
                        if mode != Check::All
                            && header.bond != 0
                            && !panel.safety_repair(header) =>
                    {
                        pricing.admit(super::policy1::sample::LocalCheck::NONE)?;
                        SavedPlan::Valid(CheckPlan::Sample(
                            choice.rows(&shape).collect::<Result<_>>()?,
                        ))
                    }
                    Saved::Missing => SavedPlan::Missing,
                    Saved::Valid(_) | Saved::Unusable(_) => SavedPlan::Unusable,
                },
            );
        }
        let saved = self.read_plan_with_reads(header, reads);
        #[cfg(windows)]
        let (saved, integrity_error) = match saved {
            // Check whether the bytes represent a damaged or short plan, as
            // on Unix. A changed but usable plan still needs a verified
            // native read.
            Err(Failure::Io(error))
                if matches!(
                    error.kind(),
                    ErrorKind::InvalidData | ErrorKind::UnexpectedEof
                ) =>
            {
                let name = windows::leaf(&self.plan_path(header))?;
                let file = match windows::PinnedStream::open_read(&self.journal.pinned, &name) {
                    Err(open) if open.kind() == ErrorKind::NotFound => return Err(error.into()),
                    opened => opened?,
                };
                (Self::decode_plan(header, file).map(Some), Some(error))
            }
            saved => (saved, None),
        };
        let plan = match saved {
            Ok(Some(CheckPlan::All)) => SavedPlan::Valid(CheckPlan::All),
            Ok(Some(CheckPlan::Sample(rows)))
                if mode != Check::All
                    && panel
                        .check_pricing(rules, auxiliary)?
                        .sampled_pairs(&rows)
                        .is_ok() =>
            {
                SavedPlan::Valid(CheckPlan::Sample(rows))
            }
            Ok(Some(_)) | Err(Failure::Invalid(_) | Failure::Encoding(_)) => SavedPlan::Unusable,
            Ok(None) if self.check_started(header)? => SavedPlan::Unusable,
            Ok(None) => SavedPlan::Missing,
            Err(error) => return Err(error),
        };
        #[cfg(windows)]
        if matches!(plan, SavedPlan::Valid(_))
            && let Some(error) = integrity_error
        {
            return Err(error.into());
        }
        Ok(plan)
    }

    /// Record the start before drawing, so an interrupted check with a
    /// missing plan always falls back to a full check.
    pub fn begin_check(&self, header: &BlockHeader) -> Result<()> {
        require(!self.read_only(), "read-only sample journal")?;
        let marker = self.plan_path(header).with_extension("checking");
        self.publish_plan(&marker, &[])
    }

    #[cfg(test)]
    pub fn private_plan(
        &self,
        header: &BlockHeader,
        create: impl FnOnce() -> Result<CheckPlan>,
    ) -> Result<CheckPlan> {
        if let Some(plan) = self.read_plan(header)? {
            return Ok(plan);
        }
        let plan = create()?;
        self.write_plan(header, &plan)?;
        Ok(plan)
    }

    pub fn write_plan(&self, header: &BlockHeader, plan: &CheckPlan) -> Result<()> {
        require(!self.read_only(), "read-only sample journal")?;
        let path = self.plan_path(header);
        let mut raw = vec![BOUND_SAMPLE];
        header.id().encode(&mut raw);
        match plan {
            CheckPlan::All => raw.push(0),
            CheckPlan::Sample(rows) => {
                check_plan_count(header.bond, rows.len() as u64, u64::MAX)?;
                require(
                    rows.windows(2).all(|pair| pair[0] < pair[1])
                        && rows.last().is_some_and(|&index| index < header.item_count),
                    "sample plan index",
                )?;
                raw.push(1);
                VarU64(rows.len() as u64).encode(&mut raw);
                for index in rows {
                    index.encode(&mut raw);
                }
            }
        }
        self.publish_plan(&path, &raw)
    }

    pub(super) fn write_full_panel_check(&self, header: &BlockHeader, panel: &Panel) -> Result<()> {
        if let Some(active) = &panel.active {
            let (target, shape) = active.private_journal()?;
            self.publish_private_record(target.id(), &shape.encode_all(&target)?)
        } else if panel.is_safety() {
            let (target, shape) = panel.safety_journal(header, 1)?;
            self.publish_private_record(target.id(), &shape.encode_all(&target)?)
        } else {
            self.write_plan(header, &CheckPlan::All)
        }
    }

    fn publish_plan(&self, path: &Path, raw: &[u8]) -> Result<()> {
        self.publish_private(path, raw, "scoring plan")
    }

    #[cfg(windows)]
    fn publish_private(&self, path: &Path, raw: &[u8], _stage: &'static str) -> Result<()> {
        windows::publish_bytes(&self.journal.pinned, &windows::leaf(path)?, raw)
    }

    // `stage` names the directory sync for fault injection only.
    #[cfg(not(windows))]
    fn publish_private(&self, path: &Path, raw: &[u8], stage: &'static str) -> Result<()> {
        let length = raw.len() as u64;
        match open_read(path) {
            Ok(file) if read_length(&file)? == length => {
                let mut saved = Vec::new();
                file.take(length + 1).read_to_end(&mut saved)?;
                if saved == raw {
                    return Ok(sync_publication(&File::open(&self.dir)?, stage)?);
                }
            }
            Ok(_) => {}
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        let pending = self.dir.join("sample-pending");
        remove_pending(&pending)?;
        DiskReservation::default().reserve(&self.dir, length.max(1))?;
        let dir = File::open(&self.dir)?;
        rename_synced(
            BufWriter::new(File::create(&pending)?),
            &pending,
            path,
            |file| file.write_all(raw),
        )?;
        sync_publication(&dir, stage)?;
        Ok(())
    }

    pub fn sibling(
        &mut self,
        input: &BlockInput,
        models: &[Hash],
        source: &dyn capacity::Source,
    ) -> Result<InputLocation> {
        self.input(input, None, models, 5, None, source)
    }

    pub(super) fn input_record_bytes(
        input: &BlockInput,
        proof_bytes: u64,
        models: u64,
        checked: bool,
    ) -> Result<u64> {
        require(
            input.header.len() <= BlockHeader::MAX_ENCODED_LEN,
            "header bytes",
        )?;
        let size = u64::try_from(
            input.header.len() as u128 + input.body.len() as u128 + input.supplied_payload_bytes(),
        )
        .map_err(|_| Failure::StagingCapacity("journal input bytes"))?;
        let length = |n: u64| VarU64(n).encode_to_vec().len() as u64;
        let count = input.payloads.len() as u64;
        let overhead = SEAL_BYTES
            + 1
            + u64::from(checked) * REGISTRATION_SUMMARY_BYTES
            + length(input.header.len() as u64)
            + length(input.body.len() as u64)
            + length(count)
            + 32 * count
            + length(proof_bytes)
            + length(models)
            + models * 32
            + input
                .payloads
                .values()
                .map(|bytes| length(bytes.len() as u64))
                .sum::<u64>()
            + proof_bytes;
        size.checked_add(overhead).ok_or(Failure::Pending)
    }

    fn input(
        &mut self,
        input: &BlockInput,
        proof: Option<&[u8]>,
        models: &[Hash],
        kind: u8,
        checked: Option<RegistrationSummary>,
        source: &dyn capacity::Source,
    ) -> Result<InputLocation> {
        let proof = proof.unwrap_or_default();
        if !proof.is_empty() {
            let version = HeaderEnvelope::decode_framed(&input.header)?.version();
            require(
                proof.len() as u64 <= proof_limit(version),
                "journal proof length",
            )?;
        }
        let number = self.next;
        let sealed = self.sealed_from.is_some_and(|first| number >= first);
        let model_count = models.len() as u64;
        let mut content =
            Self::input_record_bytes(input, proof.len() as u64, model_count, checked.is_some())?
                - SEAL_BYTES;
        if !sealed {
            content -= model_count * 32 + VarU64(model_count).encode_to_vec().len() as u64;
        }
        let digest = self.append_record(
            kind,
            content,
            capacity::Category::Lookback,
            source,
            |record| {
                write_input(
                    record,
                    kind,
                    input,
                    checked,
                    None,
                    proof,
                    sealed.then_some(models),
                )
            },
        )?;
        Ok(InputLocation {
            number,
            bytes: content + if sealed { SEAL_BYTES } else { 0 },
            body_bytes: input.body.len() as u64,
            payload_count: input.payloads.len() as u64,
            kind,
            sealed,
            digest,
        })
    }

    pub fn repair_input(&mut self, input: &BlockInput, expected: &RepairInput) -> Result<()> {
        require(!self.read_only(), "read-only chain journal")?;
        self.check_repair_copy(input, expected)?;
        let location = expected.location;
        let keys = expected.payloads.as_deref();
        let proof = expected.proof.as_deref().unwrap_or_default();
        let models = expected.models.as_deref();
        #[cfg(not(windows))]
        {
            self.space.reserve(&self.dir, location.bytes)?;
            let temp = self.dir.join("repair-pending");
            let mut file = BufWriter::with_capacity(
                RECORD_BUFFER_BYTES,
                File::create(&temp).map_err(commit_error)?,
            );
            write_input(
                &mut file,
                location.kind,
                input,
                expected.checked,
                keys,
                proof,
                models,
            )
            .map_err(commit_error)?;
            if location.sealed {
                file.write_all(&location.digest).map_err(commit_error)?;
            }
            file.flush()
                .and_then(|_| file.get_ref().sync_all())
                .map_err(commit_error)?;
            fs::rename(temp, record_path(&self.dir, location.number)).map_err(commit_error)?;
        }
        // Windows: publish the repaired record atomically in the
        // pinned directory.
        #[cfg(windows)]
        {
            let directory = self.journal.pinned.clone();
            let _space = windows::reserve_record(&directory, location.bytes)?;
            let mut stage =
                nacre_host::windows::commit::Stage::create(&directory).map_err(commit_error)?;
            let mut file =
                BufWriter::with_capacity(RECORD_BUFFER_BYTES, windows::StageWriter::new(&stage));
            write_input(
                &mut file,
                location.kind,
                input,
                expected.checked,
                keys,
                proof,
                models,
            )
            .map_err(commit_error)?;
            if location.sealed {
                file.write_all(&location.digest).map_err(commit_error)?;
            }
            file.flush().map_err(commit_error)?;
            drop(file);
            windows::publish_repaired_record(&mut stage, &self.dir, &directory, location)
                .map_err(commit_error)?;
        }
        self.repair_dirty = true;
        self.finish_repair()?;
        verify_input(&self.dir, location).map(drop)
    }

    pub fn check_repair_copy(&self, input: &BlockInput, expected: &RepairInput) -> Result<()> {
        let location = expected.location;
        require(location.number < self.next, "uncommitted repair slot")?;
        self.verify_committed_location(location)?;
        let keys = expected.payloads.as_deref();
        if keys.is_some_and(|keys| keys.iter().any(|key| !input.payloads.contains_key(key))) {
            return Err(Failure::Pending);
        }
        let proof = expected.proof.as_deref().unwrap_or_default();
        // Check the expected framing and fingerprint before writing anything.
        // The fingerprint comes from the previously verified record.
        let mut digest = record_digest(location.number);
        let mut content = DigestSize {
            digest: &mut digest,
            bytes: 0,
        };
        let models = expected.models.as_deref();
        write_input(
            &mut content,
            location.kind,
            input,
            expected.checked,
            keys,
            proof,
            models,
        )?;
        if content.bytes != record_content_bytes(location.bytes, location.sealed)?
            || digest.finalize() != location.digest
        {
            return Err(Failure::Pending);
        }
        Ok(())
    }

    pub fn finish_repair(&mut self) -> Result<()> {
        if self.repair_dirty {
            #[cfg(not(windows))]
            sync_directory(&self.dir)?;
            #[cfg(windows)]
            windows::sync(&self.journal.pinned).map_err(commit_error)?;
            self.repair_dirty = false;
        }
        Ok(())
    }

    pub fn verdict(&mut self, v: &Verdict, source: &dyn capacity::Source) -> Result<()> {
        check_verdict_proof(&v.proof)?;
        let mut record = vec![2];
        v.upheld.encode(&mut record);
        v.local.encode(&mut record);
        blob(&v.proof, &mut record);
        replay_descriptors!(
            "recovery verdict",
            self.append(&record, capacity::Category::ItemChecks, source)
        )
    }
    pub(super) const STOP_BYTES: u128 = 1 + 32 + 32 + 8 + SEAL_BYTES as u128;
    pub(super) const HEAD_BYTES: u128 = 1 + 32 + 8 + 32 + SEAL_BYTES as u128;
    pub(super) const VERDICT_MAX_BYTES: u128 = 3 + 2 + (PROOF_BYTES + SEAL_BYTES) as u128;
    pub(super) const ACTIVE_VERDICT_MAX_BYTES: u128 =
        3 + 3 + (ACTIVE_PROOF_BYTES + SEAL_BYTES) as u128;

    pub fn verdict_bytes(proof: usize) -> u128 {
        3 + u128::from(SEAL_BYTES)
            + proof as u128
            + VarU64(proof as u64).encode_to_vec().len() as u128
    }

    pub(super) fn plan_bytes(header: &BlockHeader, mode: Check) -> u128 {
        if header.item_count == 0 {
            return 0;
        }
        let base = 1 + 32 + 1;
        if mode == Check::All || header.bond == 0 {
            return base;
        }
        let rows = header.item_count.min(64 * crate::wire::ROWS_PER_COMPARISON);
        base + VarU64(rows).encode_to_vec().len() as u128 + u128::from(rows) * 8
    }

    pub fn plan_sample_write(
        &self,
        plan: &mut capacity::Plan,
        header: &BlockHeader,
        mode: Check,
    ) -> Result<()> {
        let bytes = Self::plan_bytes(header, mode);
        if bytes != 0 {
            let sample = self.plan_path(header);
            if !sample.try_exists()? {
                plan.new_lock(
                    &sample.with_extension("checking"),
                    capacity::Category::ItemChecks,
                )?;
            }
            plan.writes(&self.dir, capacity::Category::ItemChecks, bytes)?;
        }
        Ok(())
    }

    /// Plan a policy-1 private record of exactly `bytes`, which the
    /// caller derives from the checked historical shape, never from 1544.
    pub(in crate::node) fn plan_private_write(
        &self,
        plan: &mut capacity::Plan,
        id: Hash,
        bytes: u64,
    ) -> Result<()> {
        let sample = self.private_path(id);
        if !sample.try_exists()? {
            plan.new_lock(
                &sample.with_extension("checking"),
                capacity::Category::ItemChecks,
            )?;
        }
        plan.writes(&self.dir, capacity::Category::ItemChecks, u128::from(bytes))
    }

    pub fn head_bytes(id: Hash, pin: (u64, Hash)) -> Vec<u8> {
        let mut record = vec![3];
        id.encode(&mut record);
        pin.0.encode(&mut record);
        pin.1.encode(&mut record);
        record
    }

    pub fn head(
        &mut self,
        id: Hash,
        pin: (u64, Hash),
        source: &dyn capacity::Source,
    ) -> Result<()> {
        replay_descriptors!(
            "recovery head",
            self.append(
                &Self::head_bytes(id, pin),
                capacity::Category::Lookback,
                source
            )
        )
    }

    /// Journal an explicit recovery after the stop it resolves.
    pub(super) fn recover(
        &mut self,
        recovery: Recovery,
        source: &dyn capacity::Source,
    ) -> Result<()> {
        let mut record = vec![RECOVERY];
        recovery.pin.0.encode(&mut record);
        recovery.pin.1.encode(&mut record);
        recovery.declined.encode(&mut record);
        self.append(&record, capacity::Category::Lookback, source)
    }

    pub fn stop(&mut self, c: Conflict, source: &dyn capacity::Source) -> Result<()> {
        let Conflict::SuperiorHistory {
            checkpoint,
            candidate,
            common_height,
        } = c
        else {
            return Err(Failure::Invalid("stop kind"));
        };
        let mut record = vec![4];
        checkpoint.encode(&mut record);
        candidate.encode(&mut record);
        common_height.encode(&mut record);
        self.append(&record, capacity::Category::Lookback, source)
    }

    #[cfg(test)]
    pub fn read_next(&mut self, _rules: &Rules) -> Result<Option<Record>> {
        self.read_next_with_reads(&mut None)
    }

    /// Read the next immutable record, charging its full serialized length,
    /// including body and payload copies, before decoding it.
    #[cfg(test)]
    pub fn read_next_with_reads(
        &mut self,
        reads: &mut Option<&mut dyn CatalogReadBudget>,
    ) -> Result<Option<Record>> {
        let Some((record, location, _)) = self.read_next_located_with_reads(reads)? else {
            return Ok(None);
        };
        self.accept_replayed(location)?;
        Ok(Some(record))
    }

    pub fn read_next_located_with_reads(
        &mut self,
        reads: &mut Option<&mut dyn CatalogReadBudget>,
    ) -> Result<Option<LocatedRecord>> {
        if self.next > self.prefix.last {
            return Ok(None);
        }
        let result = self.read_captured_record(reads);
        if result.is_err() {
            self.note_replay_gap();
        }
        result.map(Some)
    }

    pub fn note_replay_gap(&mut self) {
        self.unreadable_slot = Some(self.next);
    }

    pub fn accept_replayed(&mut self, location: InputLocation) -> Result<()> {
        let next = self.next.checked_add(1).ok_or(Failure::Pending)?;
        let bytes = self
            .bytes
            .checked_add(location.bytes)
            .ok_or(Failure::Pending)?;
        if !self.read_only() && self.inventory.is_none() {
            if self.converting_index.is_none() {
                self.converting_index = Some(self.begin_inventory_conversion()?);
            }
            Inventory::write_row(
                self.converting_index
                    .as_mut()
                    .expect("conversion inventory"),
                location,
            )?;
        }
        self.next = next;
        self.bytes = bytes;
        Ok(())
    }

    fn read_captured_record(
        &self,
        reads: &mut Option<&mut dyn CatalogReadBudget>,
    ) -> Result<LocatedRecord> {
        let path = self.path();
        let captured = self
            .prefix
            .records
            .get((self.next - 1) as usize)
            .ok_or(Failure::Pending)?;
        // A refused charge stops replay before the record is read.
        charge_read(reads, captured.bytes)?;
        #[cfg(not(windows))]
        let file = captured.open(&path)?;
        #[cfg(windows)]
        let file = captured.open_verified(&self.journal.pinned, &path, reads)?;
        let sealed = self.sealed_from.is_some_and(|first| self.next >= first);
        let expected = captured.expected;
        #[cfg(not(windows))]
        if let Some(expected) = expected {
            verify_record(&path, expected)?;
            // Fingerprinting streams the original record. Decoding reads it
            // again and needs its own allowance.
            charge_read(reads, captured.bytes)?;
        }
        let located = Self::decode_record(file, self.next, captured.bytes, sealed)
            .map_err(pending_unless_io)?;
        if let Some(expected) = expected {
            if !same_record(expected, located.1) {
                return Err(Failure::Pending);
            }
        } else if !sealed {
            let prior = Inventory::new(self.identity_binding, 0);
            let expected = prior.prior_row(&self.dir, self.next, reads)?;
            let ambiguous = legacy_role_is_ambiguous(
                located.1.kind,
                matches!(&located.0, Record::Block(_, Some(_), _)),
            );
            verify_legacy_role(expected, located.1, ambiguous)?;
        }
        Ok(located)
    }

    fn read_record(path: &Path, number: u64, size: u64, sealed: bool) -> Result<LocatedRecord> {
        let (file, metadata) = open_numbered(path)?;
        if metadata.len() != size {
            return Err(Failure::Pending);
        }
        Self::decode_record(file, number, size, sealed)
    }

    fn decode_record(
        file: impl Read,
        number: u64,
        size: u64,
        sealed: bool,
    ) -> Result<LocatedRecord> {
        let content = record_content_bytes(size, sealed)?;
        let mut r = RecordReader(
            BufReader::with_capacity(RECORD_BUFFER_BYTES, file).take(content),
            Some(record_digest(number)),
        );
        let kind = r.fixed::<u8, 1>()?;
        let mut models = None;
        let record = match kind {
            kind @ (1 | 5 | CHECKED_BLOCK) => {
                let header = r.input_blob(BlockHeader::MAX_ENCODED_LEN as u64)?;
                let envelope = HeaderEnvelope::decode_framed(&header)?;
                let decoded = envelope.fields();
                let checked = (kind == CHECKED_BLOCK)
                    .then(|| RegistrationSummary::read(&mut r))
                    .transpose()?;
                let mut room = decoded.package_bytes;
                let body = r.input_blob(room)?;
                // A sealed sibling can retain a package proving a signed ID
                // conflict. Sibling replay checks it against the named parent.
                let sibling_evidence = kind == 5 && sealed;
                if !sibling_evidence {
                    decoded
                        .verify_body_id(&body)
                        .map_err(|_| Failure::Pending)?;
                }
                room -= body.len() as u64;
                let mut payloads = BTreeMap::new();
                let n = r.payload_count(decoded, envelope.version())?;
                let mut supplement = envelope.version() == BlockVersion::Founding;
                for _ in 0..n {
                    let id = r.fixed::<Hash, 32>()?;
                    let raw = r.input_blob(room)?;
                    room -= raw.len() as u64;
                    if !sibling_evidence
                        && h(HashContext::EditPayload, &raw) != id
                        && !std::mem::take(&mut supplement)
                    {
                        return Err(Failure::Pending);
                    }
                    require(payloads.insert(id, raw).is_none(), "archive payload")?;
                }
                if sealed {
                    models = Some(r.models(decoded, envelope.version())?);
                }
                let proof = r.blob(proof_limit(envelope.version()))?;
                let input = BlockInput {
                    header,
                    body,
                    payloads,
                };
                if kind == 5 {
                    require(proof.is_empty(), "sibling record")?;
                    Record::Sibling(input)
                } else {
                    Record::Block(input, (!proof.is_empty()).then_some(proof), checked)
                }
            }
            2 => Record::Proof(Verdict {
                upheld: r.fixed::<bool, 1>()?,
                local: r.fixed::<bool, 1>()?,
                proof: r.verdict_proof()?,
            }),
            3 => Record::Head(
                r.fixed::<Hash, 32>()?,
                (r.fixed::<u64, 8>()?, r.fixed::<Hash, 32>()?),
            ),
            4 => Record::Stop(Conflict::SuperiorHistory {
                checkpoint: r.fixed::<Hash, 32>()?,
                candidate: r.fixed::<Hash, 32>()?,
                common_height: r.fixed::<u64, 8>()?,
            }),
            RECOVERY => Record::Recover(Recovery {
                pin: (r.fixed::<u64, 8>()?, r.fixed::<Hash, 32>()?),
                declined: r.fixed::<Hash, 32>()?,
            }),
            _ => return Err(Failure::Invalid("journal record")),
        };
        require(r.0.limit() == 0, "journal trailing bytes")?;
        let digest = r.1.expect("record digest").finalize();
        verify_end(r.0.into_inner(), sealed, &digest)?;
        let (body_bytes, payload_count) = match &record {
            Record::Block(input, _, _) | Record::Sibling(input) => {
                (input.body.len() as u64, input.payloads.len() as u64)
            }
            _ => (0, 0),
        };
        Ok((
            record,
            InputLocation {
                number,
                bytes: size,
                body_bytes,
                payload_count,
                kind,
                sealed,
                digest,
            },
            models,
        ))
    }
}

struct RecordWriter<'a> {
    file: &'a mut dyn Write,
    digest: &'a mut Hasher,
}

// Tag 6 carries the checked registration summary between header and body.
// Sealed records list their models after the payloads, before the proof.
fn write_input(
    file: &mut (impl Write + ?Sized),
    kind: u8,
    input: &BlockInput,
    checked: Option<RegistrationSummary>,
    keys: Option<&[Hash]>,
    proof: &[u8],
    models: Option<&[Hash]>,
) -> std::io::Result<()> {
    file.write_all(&[kind])?;
    write_blob(file, &input.header)?;
    if let Some(checked) = checked {
        checked.write(file)?;
    }
    write_blob(file, &input.body)?;
    let count = keys.map_or(input.payloads.len(), <[Hash]>::len);
    file.write_all(&VarU64(count as u64).encode_to_vec())?;
    if let Some(keys) = keys {
        for key in keys {
            file.write_all(key)?;
            write_blob(file, &input.payloads[key])?;
        }
    } else {
        for (key, payload) in &input.payloads {
            file.write_all(key)?;
            write_blob(file, payload)?;
        }
    }
    if let Some(models) = models {
        file.write_all(&VarU64(models.len() as u64).encode_to_vec())?;
        for model in models {
            file.write_all(model)?;
        }
    }
    write_blob(file, proof)
}

struct DigestSize<'a> {
    digest: &'a mut Hasher,
    bytes: u64,
}

impl Write for DigestSize<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.digest.update(bytes);
        self.bytes += bytes.len() as u64;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Write for RecordWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let written = self.file.write(bytes)?;
        self.digest.update(&bytes[..written]);
        Ok(written)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.file.flush()
    }
}

fn open_numbered(path: &Path) -> Result<(File, fs::Metadata)> {
    let before = fs::symlink_metadata(path).map_err(commit_error)?;
    if !before.is_file() {
        return Err(Failure::Pending);
    }
    let file = File::open(path).map_err(commit_error)?;
    let opened = file.metadata()?;
    if !opened.is_file()
        || before.len() != opened.len()
        || file_stamp(&before) != file_stamp(&opened)
    {
        return Err(Failure::Pending);
    }
    Ok((file, opened))
}

fn record_size(path: &Path) -> Result<u64> {
    let metadata = fs::symlink_metadata(path).map_err(commit_error)?;
    if !metadata.is_file() {
        return Err(Failure::Pending);
    }
    Ok(metadata.len())
}

/// Writer-path I/O: a missing or short local file is local state to wait
/// for, other errors retain their original I/O result.
fn commit_error(error: std::io::Error) -> Failure {
    match error.kind() {
        std::io::ErrorKind::NotFound | std::io::ErrorKind::UnexpectedEof => Failure::Pending,
        // A Windows sharing conflict (a reader's pinned handle, a pending
        // redo publication) is a held lock.
        #[cfg(windows)]
        std::io::ErrorKind::WouldBlock => Failure::Pending,
        _ => Failure::Io(error),
    }
}

/// Damage becomes `None`; a real I/O failure is returned.
fn keep_io_error<T>(error: Failure) -> Result<Option<T>> {
    match error {
        Failure::Io(error) => Err(Failure::Io(error)),
        _ => Ok(None),
    }
}

/// A held lock is local state to wait for; a failed lock call is not.
#[cfg(not(windows))]
fn lock_error(error: std::fs::TryLockError) -> Failure {
    match error {
        std::fs::TryLockError::WouldBlock => Failure::Pending,
        std::fs::TryLockError::Error(error) => commit_error(error),
    }
}

/// A record that does not decode is local damage to wait for or repair;
/// an I/O failure while reading it keeps its error (EMFILE stays `Io`).
fn pending_unless_io(error: Failure) -> Failure {
    match error {
        Failure::Io(error) => commit_error(error),
        _ => Failure::Pending,
    }
}

#[cfg(not(windows))]
fn sync_directory(path: &Path) -> Result<()> {
    File::open(path)
        .and_then(|dir| dir.sync_all())
        .map_err(commit_error)
}

/// Windows cannot open a directory through `std::fs`. Flush the verified
/// directory handle instead via `publish::sync_directory`.
#[cfg(windows)]
fn sync_directory(path: &Path) -> Result<()> {
    windows::Directory::open(&windows::absolute_path(path)?)
        .and_then(|directory| windows::sync(&directory))
        .map_err(commit_error)
}

#[cfg(windows)]
use windows::inspect_commit;

#[cfg(not(windows))]
fn inspect_commit<T>(dir: &Path, capture: impl Fn() -> Result<T>) -> Result<T> {
    let path = dir.join("commit");
    let gate = match File::open(&path) {
        Ok(gate) => gate,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let before = capture();
            match File::open(path) {
                Ok(gate) => gate,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => return before,
                Err(error) => return Err(error.into()),
            }
        }
        Err(error) => return Err(error.into()),
    };
    gate.try_lock_shared().map_err(lock_error)?;
    let captured = capture();
    gate.unlock()?;
    captured
}

fn record_content_bytes(size: u64, sealed: bool) -> Result<u64> {
    size.checked_sub(if sealed { SEAL_BYTES } else { 0 })
        .ok_or(Failure::Pending)
}

fn verify_end(mut file: impl Read, sealed: bool, digest: &Hash) -> Result<()> {
    if sealed {
        let mut expected = [0; SEAL_BYTES as usize];
        file.read_exact(&mut expected).map_err(commit_error)?;
        if expected != *digest {
            return Err(Failure::Pending);
        }
    }
    require(
        file.read(&mut [0]).map_err(commit_error)? == 0,
        "journal length",
    )
    .map_err(|_| Failure::Pending)
}

pub(super) fn load_input(dir: &Path, id: &Hash, location: InputLocation) -> Result<BlockInput> {
    let path = record_path(dir, location.number);
    if record_size(&path)? != location.bytes {
        return Err(Failure::Pending);
    }
    let (record, actual, _) =
        Archive::read_record(&path, location.number, location.bytes, location.sealed)
            .map_err(pending_unless_io)?;
    if actual != location {
        return Err(Failure::Pending);
    }
    match record {
        Record::Block(input, _, _) | Record::Sibling(input)
            if HeaderEnvelope::decode_framed(&input.header)
                .is_ok_and(|header| header.id() == *id) =>
        {
            Ok(input)
        }
        _ => Err(Failure::Pending),
    }
}

pub(super) fn load_body(dir: &Path, id: &Hash, location: InputLocation) -> Result<Vec<u8>> {
    load_body_range(dir, id, location, 0..location.body_bytes)
}

pub(super) fn load_body_range(
    dir: &Path,
    id: &Hash,
    location: InputLocation,
    range: std::ops::Range<u64>,
) -> Result<Vec<u8>> {
    require(
        range.start <= range.end && range.end <= location.body_bytes,
        "detached body range",
    )?;
    with_body_stream(dir, id, location, |body| {
        require(
            io::copy(&mut (&mut *body).take(range.start), &mut io::sink())? == range.start,
            "detached body length",
        )?;
        let length = usize::try_from(range.end - range.start).map_err(|_| Failure::Pending)?;
        let mut output = Vec::new();
        output
            .try_reserve_exact(length)
            .map_err(|_| Failure::StagingCapacity("record bytes"))?;
        output.resize(length, 0);
        body.read_exact(&mut output).map_err(record_io)?;
        Ok(output)
    })
}

struct BodyStream<'a> {
    input: &'a mut dyn Read,
    body_digest: Hasher,
    record_digest: &'a mut Hasher,
}

impl Read for BodyStream<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let n = self.input.read(out)?;
        self.body_digest.update(&out[..n]);
        self.record_digest.update(&out[..n]);
        Ok(n)
    }
}

pub(super) fn with_body_stream<T>(
    dir: &Path,
    id: &Hash,
    location: InputLocation,
    read: impl FnOnce(&mut dyn Read) -> Result<T>,
) -> Result<T> {
    let path = record_path(dir, location.number);
    let content = record_content_bytes(location.bytes, location.sealed)?;
    let (file, metadata) = open_numbered(&path)?;
    if metadata.len() != location.bytes {
        return Err(Failure::Pending);
    }
    let mut reader = RecordReader(
        BufReader::with_capacity(RECORD_BUFFER_BYTES, file).take(content),
        Some(record_digest(location.number)),
    );
    let body = (|| {
        let kind = reader.fixed::<u8, 1>()?;
        require(matches!(kind, 1 | CHECKED_BLOCK), "detached record kind")?;
        let raw = reader.input_blob(BlockHeader::MAX_ENCODED_LEN as u64)?;
        let header = HeaderEnvelope::decode_framed(&raw)?;
        require(header.id() == *id, "detached header")?;
        if kind == CHECKED_BLOCK {
            RegistrationSummary::read(&mut reader)?;
        }
        let length = reader.blob_length(location.body_bytes)?;
        require(length == location.body_bytes, "detached body length")?;
        let mut digest = reader.1.take().expect("record digest");
        let mut window = (&mut reader.0).take(length);
        let mut stream = BodyStream {
            input: &mut window,
            body_digest: Hasher::new(HashContext::BlockBody),
            record_digest: &mut digest,
        };
        let result = read(&mut stream);
        if matches!(
            result,
            Err(Failure::CapacityPending(_) | Failure::StagingCapacity(_))
        ) {
            return Ok(result);
        }
        io::copy(&mut stream, &mut io::sink()).map_err(record_io)?;
        require(
            stream.body_digest.finalize() == header.fields().body_id && window.limit() == 0,
            "detached body commitment",
        )?;
        std::io::copy(&mut reader.0, &mut digest)?;
        require(
            reader.0.limit() == 0 && digest.finalize() == location.digest,
            "detached fingerprint",
        )?;
        verify_end(reader.0.into_inner(), location.sealed, &location.digest)?;
        Ok(result)
    })();
    body.map_err(pending_unless_io)?
}

pub(super) fn input_stamp(dir: &Path, location: InputLocation) -> Result<Option<FileStamp>> {
    let path = record_path(dir, location.number);
    let metadata = fs::symlink_metadata(path).map_err(commit_error)?;
    if !metadata.is_file() || metadata.len() != location.bytes {
        return Err(Failure::Pending);
    }
    Ok(file_stamp(&metadata))
}

fn same_record(expected: InputLocation, actual: InputLocation) -> bool {
    expected.number == actual.number
        && expected.bytes == actual.bytes
        && expected.kind == actual.kind
        && expected.sealed == actual.sealed
        && expected.digest == actual.digest
}

pub(super) fn verify_input(dir: &Path, location: InputLocation) -> Result<Option<FileStamp>> {
    verify_record(&record_path(dir, location.number), location)
}

fn verify_record(path: &Path, expected: InputLocation) -> Result<Option<FileStamp>> {
    let before = fs::symlink_metadata(path).map_err(commit_error)?;
    if !before.is_file() || before.len() != expected.bytes {
        return Err(Failure::Pending);
    }
    let actual = fingerprint_record(path, expected.number, expected.sealed)?;
    let after = fs::symlink_metadata(path).map_err(commit_error)?;
    if !same_record(expected, actual) || file_stamp(&before) != file_stamp(&after) {
        return Err(Failure::Pending);
    }
    Ok(file_stamp(&after))
}

fn fingerprint_record(path: &Path, number: u64, sealed: bool) -> Result<InputLocation> {
    let bytes = record_size(path)?;
    let content = record_content_bytes(bytes, sealed)?;
    let file = File::open(path).map_err(commit_error)?;
    let metadata = file.metadata().map_err(commit_error)?;
    if !metadata.is_file() || metadata.len() != bytes {
        return Err(Failure::Pending);
    }
    let mut reader = BufReader::with_capacity(RECORD_BUFFER_BYTES, file).take(content);
    let mut kind = [0];
    reader.read_exact(&mut kind).map_err(commit_error)?;
    if !(1..=RECOVERY).contains(&kind[0]) {
        return Err(Failure::Pending);
    }
    let mut digest = record_digest(number);
    digest.update(&kind);
    if std::io::copy(&mut reader, &mut digest).map_err(commit_error)? != content - 1 {
        return Err(Failure::Pending);
    }
    let digest = digest.finalize();
    let mut file = reader.into_inner();
    verify_end(&mut file, sealed, &digest)?;
    if file_stamp(&file.get_ref().metadata().map_err(commit_error)?) != file_stamp(&metadata) {
        return Err(Failure::Pending);
    }
    Ok(InputLocation {
        number,
        bytes,
        kind: kind[0],
        sealed,
        digest,
        body_bytes: 0,
        payload_count: 0,
    })
}

fn record_path(dir: &Path, number: u64) -> PathBuf {
    dir.join(format!("{number:020}.nbe"))
}

fn legacy_role_is_ambiguous(kind: u8, inline_proof: bool) -> bool {
    // Candidate and sibling frames can differ by only the kind byte. Head,
    // Stop and Recover frames likewise have the same size in the unsealed format.
    matches!(kind, 3..=5 | RECOVERY) || (kind == 1 && !inline_proof)
}

fn verify_legacy_role(
    expected: Option<InputLocation>,
    actual: InputLocation,
    ambiguous: bool,
) -> Result<()> {
    match expected {
        Some(expected) if same_record(expected, actual) => Ok(()),
        None if !ambiguous => Ok(()),
        _ => Err(Failure::Pending),
    }
}

/// Check the original frame without allocating its body or models. Replay
/// checks the body, endpoints and verdict against the historical state.
fn check_legacy_frame(path: &Path, number: u64, sealed: bool) -> Result<(InputLocation, bool)> {
    let location = fingerprint_record(path, number, sealed)?;
    let length = record_content_bytes(location.bytes, sealed)?;
    let mut r = RecordReader(
        BufReader::with_capacity(RECORD_BUFFER_BYTES, File::open(path)?).take(length),
        None,
    );
    let kind = r.fixed::<u8, 1>()?;
    require(kind == location.kind, "journal kind")?;
    let mut inline_proof = false;
    match kind {
        1 | 5 | CHECKED_BLOCK => {
            let envelope =
                HeaderEnvelope::decode_framed(&r.blob(BlockHeader::MAX_ENCODED_LEN as u64)?)?;
            let header = envelope.fields();
            if kind == CHECKED_BLOCK {
                r.skip(REGISTRATION_SUMMARY_BYTES)?;
            }
            let body = r.blob_length(header.package_bytes)?;
            r.skip(body)?;
            let mut room = header.package_bytes - body;
            for _ in 0..r.payload_count(header, envelope.version())? {
                r.skip(32)?;
                let payload = r.blob_length(room)?;
                r.skip(payload)?;
                room -= payload;
            }
            if sealed {
                let models = r.model_count(header, envelope.version())?;
                r.skip(models * 32)?;
            }
            let proof = r.blob_length(proof_limit(envelope.version()))?;
            require(kind != 5 || proof == 0, "sibling record")?;
            r.skip(proof)?;
            inline_proof = proof != 0;
        }
        2 => {
            r.fixed::<bool, 1>()?;
            r.fixed::<bool, 1>()?;
            let proof = r.blob_length(ACTIVE_PROOF_BYTES)?;
            if proof > PROOF_BYTES {
                require(r.fixed::<u16, 2>()? == 3, "journal proof version")?;
                r.skip(proof - 2)?;
            } else {
                r.skip(proof)?;
            }
        }
        3 | 4 | RECOVERY => r.skip(32 + 8 + 32)?,
        _ => return Err(Failure::Pending),
    }
    require(r.0.limit() == 0, "journal trailing bytes")?;
    Ok((
        location,
        !sealed && legacy_role_is_ambiguous(kind, inline_proof),
    ))
}

fn journal_end(dir: &Path) -> Result<u64> {
    let mut last = 0;
    for item in fs::read_dir(dir)? {
        let name = item?.file_name();
        if let Some(name) = name.to_str() {
            // A trusted backup can establish that a slot existed even if
            // the numbered file is later missing before conversion.
            let number = record_number(name).or_else(|| inventory::prior_number(name));
            if let Some(number) = number {
                last = last.max(number);
            }
        }
    }
    Ok(last)
}

/// The exact identity record that the journal of a genesis archive holds
/// when it is opened for full checking ([`Check::All`]) with these rejected
/// splits. The splits are checked as they are on node open.
/// Nothing is opened or read, so a read-only verifier can compare a
/// published record with the result byte for byte.
pub fn journal_identity(
    genesis: &nacre_rules::Genesis,
    table: &nacre_rules::ParameterTable,
    splits: Vec<Rejection>,
) -> Result<Vec<u8>> {
    let rules = Rules::new(table)?;
    let order = BlockHistory::new(genesis, &rules.order)?.with_rejections(splits)?;
    // A fresh journal seals from record one. A converted journal keeps
    // its own boundary and differs from this record in that field.
    let identity = Archive::sealed_identity(1, &Archive::identity(&order, Check::All));
    require(
        identity.len() as u64 <= IDENTITY_BYTES,
        "journal identity size",
    )?;
    Ok(identity)
}

pub(super) fn record_number(name: &str) -> Option<u64> {
    slot_number(name.strip_suffix(".nbe")?)
}

fn slot_number(record: &str) -> Option<u64> {
    (record.len() == 20 && record.bytes().all(|byte| byte.is_ascii_digit()))
        .then(|| record.parse().ok())
        .flatten()
}

#[cfg(any(windows, test))]
fn identity_matches(expected: &[u8], mut input: impl Read, length: u64) -> std::io::Result<bool> {
    if length != expected.len() as u64 {
        return Ok(false);
    }
    let mut buffer = [0; 8192];
    for chunk in expected.chunks(buffer.len()) {
        let bytes = &mut buffer[..chunk.len()];
        input.read_exact(bytes)?;
        if bytes != chunk {
            return Ok(false);
        }
    }
    Ok(input.read(&mut [0])? == 0)
}

#[cfg(windows)]
pub(super) mod windows {
    use super::*;
    use nacre_host::windows::{
        capacity::{DiskBudget, DiskGrowth, DiskReservation},
        commit::{
            Barrier, Journal, Stage, StorageAllowance, read_verified_current,
            read_verified_current_metered,
        },
        files::{PinnedFile, ReaderShare, Stamp},
    };
    pub(crate) use nacre_host::windows::{
        files::{Directory, FileIdentity, Name},
        lease::{Lease, Mode},
    };
    use std::{ffi::OsStr, io, path::Component};

    pub(crate) fn absolute_path(path: &Path) -> io::Result<PathBuf> {
        if path.is_absolute() {
            return Ok(path.to_owned());
        }
        if path.has_root() || matches!(path.components().next(), None | Some(Component::Prefix(_)))
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(std::env::current_dir()?.join(path))
    }

    pub(crate) fn private_directory(path: &Path) -> io::Result<Directory> {
        let path = absolute_path(path)?;
        match Directory::open_private(&path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
                let directory = match Directory::open(parent) {
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {
                        private_directory(parent)?
                    }
                    result => result?,
                };
                let name = leaf(&path)?;
                match create_private_child(&directory, &name) {
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                        directory.open_private_child(&name)
                    }
                    result => result,
                }
            }
            result => result,
        }
    }

    pub(crate) fn inspection_roots(
        source: &Path,
        scratch: &Path,
    ) -> Result<(Directory, Directory)> {
        let source = Directory::open_private(&absolute_path(source)?)?;
        let source_path = source.with_native_path(|path| Ok(path.to_owned()))?;
        let path = absolute_path(scratch)?;
        let outside = |directory: &Directory| -> Result<()> {
            let below = directory.with_native_path(|path| Ok(path.starts_with(&source_path)))?;
            require(!below, "inspection scratch directory")
        };
        let scratch = match Directory::open(&path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let parent = path
                    .parent()
                    .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
                let parent = Directory::open(parent)?;
                outside(&parent)?;
                let name = leaf(&path)?;
                match create_private_child(&parent, &name) {
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                        parent.open_private_child(&name)?
                    }
                    result => result?,
                }
            }
            result => result?,
        };
        outside(&scratch)?;
        Ok((source, scratch))
    }

    /// A fresh private child of an existing scratch root, such as TEMP, for
    /// unnamed spool files. Windows creates scratch files only in a
    /// private directory, which a shared root is not. The caller removes it.
    pub(crate) fn private_spool_dir(scratch: &Path) -> io::Result<PathBuf> {
        let path = absolute_path(scratch)?;
        let root = Directory::open(&path)?;
        static NEXT: AtomicU64 = AtomicU64::new(0);
        loop {
            let name = format!(
                "spool-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed),
            );
            match create_private_child(&root, &Name::text(&name)?) {
                Ok(child) => {
                    child.revalidate()?;
                    return Ok(path.join(name));
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error),
            }
        }
    }

    pub(crate) fn leaf(path: &Path) -> io::Result<Name> {
        Name::native(path.file_name().ok_or(io::ErrorKind::InvalidInput)?)
    }

    pub(crate) fn create_private_child(
        directory: &Directory,
        name: &Name,
    ) -> io::Result<Directory> {
        let _entry = reserve_entry(&disk_budget(directory)?)?;
        directory.create_private_child(name)
    }

    pub(crate) fn leaf_text(path: &Path) -> io::Result<String> {
        path.file_name()
            .and_then(OsStr::to_str)
            .map(str::to_owned)
            .ok_or_else(|| io::ErrorKind::InvalidInput.into())
    }

    pub(crate) fn open_read(path: &Path) -> io::Result<PinnedStream> {
        let path = absolute_path(path)?;
        let directory = Directory::open_private(path.parent().ok_or(io::ErrorKind::InvalidInput)?)?;
        PinnedStream::open_read(&directory, &leaf(&path)?)
    }

    pub(crate) struct PinnedStream {
        directory: Directory,
        name: Option<Name>,
        file: PinnedFile,
        at: u64,
        end: u64,
        initial: Option<Stamp>,
        scratch_budget: Option<DiskBudget>,
        append_reservation: Option<(DiskReservation, Stamp)>,
    }

    impl PinnedStream {
        fn new(directory: &Directory, name: Option<Name>, file: PinnedFile) -> io::Result<Self> {
            let stamp = file.stamp()?.require_single_link()?;
            if let Some(name) = &name
                && directory.verify_name(name, stamp.identity)? != stamp
            {
                return Err(ErrorKind::InvalidData.into());
            }
            let end = stamp.length;
            Ok(Self {
                directory: directory.clone(),
                name,
                file,
                at: 0,
                end,
                initial: None,
                scratch_budget: None,
                append_reservation: None,
            })
        }

        pub(crate) fn open_read(directory: &Directory, name: &Name) -> io::Result<Self> {
            let file = directory.open_read(name, ReaderShare::Pinned)?;
            Self::pinned(directory, name, file)
        }

        fn pinned(directory: &Directory, name: &Name, file: PinnedFile) -> io::Result<Self> {
            let mut stream = Self::new(directory, Some(name.clone()), file)?;
            stream.initial = Some(stream.stamp()?);
            Ok(stream)
        }

        pub(crate) fn open_catalog(
            directory: &Directory,
            writable: bool,
            create: bool,
        ) -> io::Result<Self> {
            let name = Name::text("objects.v1")?;
            if !writable {
                return Self::open_read(directory, &name);
            }
            let file = match directory.open_mutable(&name) {
                Err(error) if create && error.kind() == io::ErrorKind::NotFound => {
                    let disk = disk_budget(directory)?;
                    let _entry = reserve_entry(&disk)?;
                    let file = directory.create_file(&name)?;
                    file.io().flush()?;
                    file
                }
                result => result?,
            };
            Self::new(directory, Some(name), file)
        }

        pub(crate) fn identity(&self) -> FileIdentity {
            self.file.identity()
        }

        pub(crate) fn stamp(&self) -> io::Result<Stamp> {
            let stamp = self.file.stamp()?;
            if let Some(name) = &self.name {
                let named = self.directory.verify_name(name, self.identity())?;
                if named != stamp.require_single_link()? {
                    return Err(io::ErrorKind::InvalidData.into());
                }
            }
            if self.initial.is_some_and(|initial| initial != stamp) {
                return Err(ErrorKind::InvalidData.into());
            }
            Ok(stamp)
        }

        pub(crate) fn flush_data(&self) -> io::Result<()> {
            self.stamp()?;
            self.file.io().flush()?;
            self.stamp()?;
            Ok(())
        }

        pub(crate) fn set_len(&self, length: u64) -> io::Result<()> {
            self.stamp()?;
            self.file.io().set_len(length)?;
            self.stamp()?;
            Ok(())
        }

        pub(crate) fn reserve_append(&mut self, end: u64) -> io::Result<()> {
            let before = self.stamp()?;
            let disk = disk_budget(&self.directory)?;
            self.append_reservation = Some((reserve_growth(&disk, before, self.at, end)?, before));
            Ok(())
        }
    }

    impl Read for PinnedStream {
        fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
            let count = self.end.saturating_sub(self.at).min(output.len() as u64) as usize;
            if count != 0 {
                self.file
                    .io()
                    .read_exact_at(self.at, &mut output[..count])?;
                self.at += count as u64;
            }
            Ok(count)
        }
    }

    impl Write for PinnedStream {
        fn write(&mut self, input: &[u8]) -> io::Result<usize> {
            let end = nacre_host::windows::offset::checked_end(self.at, input.len() as u64)?;
            let file = &self.file;
            let offset = self.at;
            let write = || file.io().write_all_at(offset, input).map_err(Into::into);
            if let Some(disk) = &self.scratch_budget {
                let before = file.stamp()?;
                let mut reserved = reserve_growth(disk, before, offset, end)?;
                account_write(file, &mut reserved, before, write)?;
            } else if let Some((reserved, before)) = &mut self.append_reservation {
                account_write(file, reserved, *before, write)?;
            } else {
                write()?;
            }
            self.at = end;
            self.end = self.end.max(end);
            Ok(input.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Seek for PinnedStream {
        fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
            let at = match position {
                SeekFrom::Start(at) => Some(at),
                SeekFrom::Current(delta) => self.at.checked_add_signed(delta),
                SeekFrom::End(delta) => self.end.checked_add_signed(delta),
            }
            .ok_or(io::ErrorKind::InvalidInput)?;
            self.at = nacre_host::windows::offset::checked_end(at, 0)?;
            Ok(self.at)
        }
    }

    pub(crate) fn disk_budget(directory: &Directory) -> io::Result<DiskBudget> {
        DiskBudget::new(directory.handle().try_clone_to_owned()?)
    }

    pub(crate) fn reserve_entry(disk: &DiskBudget) -> io::Result<DiskReservation> {
        let unit = disk.measure()?.allocation_unit.get();
        disk.try_reserve_growth(&[DiskGrowth {
            physical_bytes: unit,
            stream_bytes: 0,
        }])?
        .ok_or_else(|| io::ErrorKind::StorageFull.into())
    }

    fn reserve_growth(
        disk: &DiskBudget,
        before: Stamp,
        start: u64,
        end: u64,
    ) -> io::Result<DiskReservation> {
        let measured = disk.measure()?;
        let physical = measured.allocation_bytes([end])?;
        // Append can allocate into a sparse tail, so reserve the clusters
        // touched by the new bytes independently of earlier sparse holes.
        let stream = end.saturating_sub(before.length);
        let unit = measured.allocation_unit.get();
        let touched = physical.saturating_sub(start / unit * unit);
        let growth = if before.allocated < before.length {
            touched
        } else {
            physical.saturating_sub(before.allocated)
        };
        disk.try_reserve_growth(&[DiskGrowth {
            physical_bytes: growth,
            stream_bytes: stream,
        }])?
        .ok_or_else(|| io::ErrorKind::StorageFull.into())
    }

    fn account_write(
        file: &PinnedFile,
        reserved: &mut DiskReservation,
        before: Stamp,
        write: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        let physical = reserved.bytes();
        reserved.account_write(|| {
            let result = write();
            let growth = file.stamp().map(|after| DiskGrowth {
                physical_bytes: after
                    .allocated
                    .saturating_sub(before.allocated)
                    .min(physical),
                stream_bytes: after.length.saturating_sub(before.length),
            });
            (result, growth)
        })
    }

    pub(crate) fn scratch(directory: &Directory) -> io::Result<PinnedStream> {
        let disk = disk_budget(directory)?;
        let _entry = reserve_entry(&disk)?;
        let mut scratch = PinnedStream::new(directory, None, directory.create_scratch()?)?;
        scratch.scratch_budget = Some(disk);
        Ok(scratch)
    }

    fn workspace(target: &Name) -> io::Result<Name> {
        let mut name = std::ffi::OsString::from("redo-");
        name.push(target.to_os_string());
        Name::native(&name)
    }

    fn length_check(size: u64, fits: impl FnOnce(u64) -> bool) -> io::Result<()> {
        if fits(size) {
            Ok(())
        } else {
            Err(io::ErrorKind::FileTooLarge.into())
        }
    }

    pub(crate) fn journal<'a>(
        directory: &'a Directory,
        target: &Name,
        fits: impl Fn(u64) -> bool,
    ) -> io::Result<Journal<'a>> {
        Journal::open_for_recovery(
            directory,
            &workspace(target)?,
            target,
            StorageAllowance::UNLIMITED,
            |size| length_check(size, &fits),
            &mut |_| Ok(()),
        )
        .map(|(journal, _)| journal)
        .map_err(Into::into)
    }

    /// Whether an identity record carries `content` behind its magic (and
    /// `sealed_from` for the sealed layouts). Reads at most `length` bytes.
    fn identity_content_matches(
        content: &[u8],
        input: &mut dyn Read,
        length: u64,
    ) -> io::Result<bool> {
        let mut magic = [0; MAGIC.len()];
        if length < magic.len() as u64 {
            return Ok(false);
        }
        input.read_exact(&mut magic)?;
        let header = match &magic[..] {
            LEGACY_MAGIC => magic.len() as u64,
            MAGIC | SEALED_MAGIC => {
                let mut first = [0; 8];
                if length < (magic.len() + first.len()) as u64 {
                    return Ok(false);
                }
                input.read_exact(&mut first)?;
                (magic.len() + first.len()) as u64
            }
            _ => return Ok(false),
        };
        identity_matches(content, input, length - header)
    }

    /// Recover record zero's redo journal under the writer lease before the
    /// identity is read. A pending identity of another network or split
    /// stops the open. `content` is the identity without magic and
    /// `sealed_from`, so a pending layout conversion still matches.
    pub(super) fn recover_identity(directory: &Directory, content: &[u8]) -> Result<()> {
        let target = Name::text(&format!("{:020}.nbe", 0))?;
        if directory.probe(&workspace(&target)?)?.is_none() {
            return Ok(());
        }
        let mut mismatch = false;
        let opened = Journal::open_for_recovery_with_payload(
            directory,
            &workspace(&target)?,
            &target,
            StorageAllowance::UNLIMITED,
            |size| length_check(size, |size| size <= IDENTITY_BYTES),
            |input, length| {
                mismatch = !identity_content_matches(content, input, length)?;
                if mismatch {
                    Err(io::Error::other("archive network or split"))
                } else {
                    Ok(())
                }
            },
            &mut |_| Ok(()),
        );
        let (journal, _) = opened.map_err(|error| {
            if mismatch {
                Failure::Invalid("archive network or split")
            } else {
                Failure::Io(error.into())
            }
        })?;
        if journal.generation().is_some() {
            journal.validate_current()?;
        }
        Ok(())
    }

    pub(in super::super) fn open_verified_entry(
        directory: &Directory,
        target: &Name,
        fits: impl Fn(u64) -> bool,
    ) -> io::Result<PinnedStream> {
        let file = read_verified_current(directory, &workspace(target)?, target, |size| {
            length_check(size, &fits)
        })?;
        PinnedStream::pinned(directory, target, file)
    }

    /// Open a verified entry for inspection. Each redo and target read of the
    /// verification is charged before its I/O. A refused charge is the outer
    /// error; the inner result keeps the native I/O outcome.
    pub(in super::super) fn open_verified_entry_metered(
        directory: &Directory,
        target: &Name,
        fits: impl Fn(u64) -> bool,
        reads: &mut Option<&mut dyn CatalogReadBudget>,
    ) -> Result<io::Result<PinnedStream>> {
        if reads.is_none() {
            return Ok(open_verified_entry(directory, target, fits));
        }
        let workspace = match workspace(target) {
            Ok(workspace) => workspace,
            Err(error) => return Ok(Err(error)),
        };
        let mut refusal = None;
        let file = read_verified_current_metered(
            directory,
            &workspace,
            target,
            |size| length_check(size, &fits),
            |bytes| {
                charge_read(reads, bytes as u64).map_err(|error| {
                    refusal = Some(error);
                    io::Error::other("archive inspection read capacity")
                })
            },
        );
        if let Some(error) = refusal {
            return Err(error);
        }
        Ok(file.and_then(|file| PinnedStream::pinned(directory, target, file)))
    }

    pub(super) fn reconcile_named(
        directory: &Directory,
        target: &Name,
        fits: impl Fn(u64) -> bool,
    ) -> io::Result<()> {
        if directory.probe(&workspace(target)?)?.is_some() {
            journal(directory, target, fits)?;
        }
        Ok(())
    }

    pub(crate) fn recover_named(
        directory: &Directory,
        name: &str,
        fits: impl Fn(u64) -> bool,
    ) -> Result<()> {
        let target = Name::text(name)?;
        if directory.probe(&workspace(&target)?)?.is_some() {
            let journal = journal(directory, &target, fits)?;
            if journal.generation().is_some() {
                journal.validate_current()?;
            }
        }
        Ok(())
    }

    pub(crate) fn commit_replacement(
        journal: &mut Journal<'_>,
        input: impl Read,
        length: u64,
        hook: &mut impl FnMut(nacre_host::windows::commit::Barrier) -> io::Result<()>,
    ) -> io::Result<()> {
        let damaged = match journal.generation().map(|_| journal.validate_current()) {
            Some(Err(error)) if error.kind() == ErrorKind::InvalidData => true,
            Some(Err(error)) => return Err(error),
            _ => false,
        };
        if damaged {
            use nacre_host::windows::commit::{CommitOptions, RepairAuthorization};
            let stamp = journal.read(ReaderShare::Replaceable)?.stamp()?;
            journal.repair(
                RepairAuthorization {
                    identity: stamp.identity,
                    length: stamp.length,
                },
                input,
                length,
                CommitOptions {
                    sealed: false,
                    allowance: StorageAllowance::UNLIMITED,
                },
                |_| Ok(()),
                hook,
            )?;
        } else {
            journal.commit(input, length, false, |_| Ok(()), hook)?;
        }
        Ok(())
    }

    pub(super) fn publish_bytes(directory: &Directory, target: &Name, data: &[u8]) -> Result<()> {
        Ok(replace_bytes(
            directory,
            target,
            data,
            |_| true,
            &mut |_| Ok(()),
        )?)
    }

    /// Replace `target` through its redo journal unless it already holds
    /// exactly `data`. The comparison handle is closed before the commit,
    /// so it cannot deny the replacement.
    pub(super) fn replace_bytes(
        directory: &Directory,
        target: &Name,
        data: &[u8],
        fits: impl Fn(u64) -> bool,
        hook: &mut impl FnMut(Barrier) -> io::Result<()>,
    ) -> io::Result<()> {
        let mut journal = journal(directory, target, fits)?;
        if journal.generation().is_some() {
            match journal.validate_current() {
                Ok(()) => {
                    let file = journal.read(ReaderShare::Pinned)?;
                    let mut stream = PinnedStream::pinned(directory, target, file)?;
                    let length = stream.end;
                    if identity_matches(data, &mut stream, length)? {
                        return Ok(());
                    }
                }
                Err(error) if error.kind() == ErrorKind::InvalidData => {}
                Err(error) => return Err(error),
            }
        }
        commit_replacement(&mut journal, data, data.len() as u64, hook)
    }

    /// The pinned private directory at `path` (a data root's `chain`).
    pub(crate) fn chain_directory(path: &Path) -> io::Result<Directory> {
        Directory::open_private(&absolute_path(path)?)
    }

    /// The Windows directory flush on the verified handle. It stands in
    /// for the Unix directory fsync at each journal sync point.
    pub(super) fn sync(directory: &Directory) -> io::Result<()> {
        nacre_host::publish::sync_directory(directory).map(drop)
    }

    /// Remove the exact checked entry `name`. A directory is local damage.
    pub(super) fn remove_entry(directory: &Directory, name: &Name) -> io::Result<()> {
        let stamp = directory.probe(name)?.ok_or(ErrorKind::NotFound)?;
        if stamp.directory {
            return Err(ErrorKind::InvalidData.into());
        }
        directory.remove_matching_entry(name, stamp)
    }

    /// Reserve a record's exact length and its directory entry before it is
    /// staged.
    pub(super) fn reserve_record(
        directory: &Directory,
        length: u64,
    ) -> Result<(DiskReservation, DiskReservation)> {
        let disk = disk_budget(directory)?;
        let entry = reserve_entry(&disk)?;
        match disk.try_reserve(&[length])? {
            Some(data) => Ok((entry, data)),
            None => Err(Failure::DiskShortage {
                required: u128::from(length),
                available: u128::from(disk.measure()?.available_bytes),
            }),
        }
    }

    /// Sequential writes into a journal stage.
    pub(super) struct StageWriter<'s, 'a> {
        stage: &'s Stage<'a>,
        at: u64,
    }

    impl<'s, 'a> StageWriter<'s, 'a> {
        pub(super) fn new(stage: &'s Stage<'a>) -> Self {
            Self { stage, at: 0 }
        }
    }

    impl Write for StageWriter<'_, '_> {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            let end = nacre_host::windows::offset::checked_end(self.at, data.len() as u64)?;
            self.stage.write_at(self.at, data)?;
            self.at = end;
            Ok(data.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// A stage's name in the journal directory, for checks that read it.
    pub(super) fn stage_path(dir: &Path, stage: &Stage<'_>) -> PathBuf {
        dir.join(stage.name().to_os_string())
    }

    /// Publish a complete, flushed record stage at its vacant slot name.
    /// The namespace operation refuses an existing destination.
    pub(super) fn publish_stage(
        stage: &mut Stage<'_>,
        directory: &Directory,
        target: &Name,
        hook: &mut impl FnMut(Barrier) -> io::Result<()>,
    ) -> io::Result<()> {
        stage.publish_new(directory, target, hook)?;
        Ok(())
    }

    /// Keep a verified identical predecessor. Otherwise commit through
    /// existing redo, or atomically replace an occupied legacy name.
    pub(super) fn publish_repaired_record(
        stage: &mut Stage<'_>,
        dir: &Path,
        directory: &Directory,
        expected: InputLocation,
    ) -> io::Result<()> {
        let path = record_path(dir, expected.number);
        let target = leaf(&path)?;
        let mut hook = journal_publish_checkpoint(RECORD_STAGE);
        if directory.probe(&workspace(&target)?)?.is_some() {
            let mut journal = journal(directory, &target, |size| size <= RECORD_BYTES)?;
            if journal.validate_current().is_ok()
                && fingerprint_record(&path, expected.number, expected.sealed)
                    .is_ok_and(|actual| same_record(expected, actual))
            {
                return Ok(());
            }
            return commit_replacement(
                &mut journal,
                File::open(stage_path(dir, stage))?,
                expected.bytes,
                &mut hook,
            );
        }

        let lease = Lease::acquire_writer(directory)?;
        if let Some(old) = directory.probe(&target)? {
            stage.replace(directory, &target, old.identity, &lease, &mut hook)?;
        } else {
            stage.publish_new(directory, &target, &mut hook)?;
        }
        Ok(())
    }

    /// Remove record stages that an interrupted writer left behind. Only
    /// `Stage` names (`stage-` and 32 hex digits) that are regular files are
    /// removed, each by its checked identity.
    pub(super) fn clean_stages(directory: &Directory) -> io::Result<()> {
        let mut stale = Vec::new();
        directory.entries(|entry| {
            let stage = entry
                .name
                .to_str()
                .and_then(|name| name.strip_prefix("stage-"))
                .is_some_and(|stem| {
                    stem.len() == 32
                        && stem
                            .bytes()
                            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
                });
            if stage && !entry.reparse {
                stale
                    .try_reserve(1)
                    .map_err(|_| io::ErrorKind::OutOfMemory)?;
                stale.push(Name::native(&entry.name)?);
            }
            Ok(())
        })?;
        for name in &stale {
            match remove_entry(directory, name) {
                Err(error) if error.kind() == ErrorKind::NotFound => {}
                result => result?,
            }
        }
        if !stale.is_empty() {
            sync(directory)?;
        }
        Ok(())
    }

    /// The archive's `chain/writer` lease. `Ok(None)` is a live writer; a
    /// missing lease file is `NotFound` and is never created here.
    pub(super) fn try_lease_writer(directory: &Directory) -> io::Result<Option<Lease>> {
        let name = Name::text("writer")?;
        directory.probe(&name)?.ok_or(ErrorKind::NotFound)?;
        Lease::try_acquire(directory, &name, Mode::Exclusive)
    }

    #[cfg(test)]
    thread_local! {
        pub(super) static AFTER_CREATE_WRITER: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
            std::cell::RefCell::default();
    }

    /// Create `chain/writer` exclusively with a private ACL and lease it.
    /// An existing name is another opener's (`AlreadyExists`).
    pub(super) fn create_writer_lease(directory: &Directory) -> io::Result<Option<Lease>> {
        let name = Name::text("writer")?;
        {
            let disk = disk_budget(directory)?;
            let _entry = reserve_entry(&disk)?;
            let file = directory.create_file(&name)?;
            file.io().flush()?;
        }
        #[cfg(test)]
        if let Some(after_create) = AFTER_CREATE_WRITER.with_borrow_mut(Option::take) {
            after_create();
        }
        Lease::try_acquire(directory, &name, Mode::Exclusive)
    }

    /// The commit gate (`chain/commit`). The writer holds it exclusively for
    /// each commit; readers hold it shared while they capture.
    pub(super) fn commit_gate(directory: &Directory, mode: Mode) -> io::Result<Option<Lease>> {
        Lease::try_acquire(directory, &Name::text("commit")?, mode)
    }

    /// Capture under a shared commit gate (Unix: `flock(LOCK_SH)`). A gate
    /// that does not exist yet is never created by a reader.
    pub(super) fn inspect_commit<T>(dir: &Path, capture: impl Fn() -> Result<T>) -> Result<T> {
        let directory = match chain_directory(dir) {
            Err(error) if error.kind() == ErrorKind::NotFound => return capture(),
            result => result?,
        };
        let gate = Name::text("commit")?;
        if directory.probe(&gate)?.is_none() {
            let before = capture();
            if directory.probe(&gate)?.is_none() {
                return before;
            }
        }
        let _shared = commit_gate(&directory, Mode::Shared)
            .map_err(commit_error)?
            .ok_or(Failure::Pending)?;
        capture()
    }

    /// Open a commit inventory file through its redo journal's verified
    /// read. `Ok(None)` when neither the file nor a pending publication
    /// exists. Damage, a short file and a pending publication are `Pending`.
    /// `counted` receives the bytes the redo verification reads (slots and
    /// target), which are also charged to `reads`, so a capture that is
    /// charged later still meters every read.
    pub(super) fn open_inventory_file(
        dir: &Path,
        name: &str,
        fits: impl Fn(u64) -> bool,
        reads: &mut Option<&mut dyn CatalogReadBudget>,
        counted: &mut u64,
    ) -> Result<Option<PinnedStream>> {
        let directory = chain_directory(dir).map_err(commit_error)?;
        let mut counting = CountedReads {
            inner: reads,
            bytes: counted,
        };
        let mut metered: Option<&mut dyn CatalogReadBudget> = Some(&mut counting);
        let opened =
            open_verified_entry_metered(&directory, &Name::text(name)?, fits, &mut metered)?;
        match opened {
            Ok(file) => Ok(Some(file)),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
            Err(error) => Err(inventory_error(error)),
        }
    }

    /// A read budget that forwards to an optional inner budget and counts
    /// what it charged.
    pub(super) struct CountedReads<'a, 'b> {
        pub inner: &'a mut Option<&'b mut dyn CatalogReadBudget>,
        pub bytes: &'a mut u64,
    }

    impl CatalogReadBudget for CountedReads<'_, '_> {
        fn limit(&mut self, max_bytes: usize) -> nacre_exam::Result<usize> {
            match self.inner {
                Some(inner) => inner.limit(max_bytes),
                None => Ok(max_bytes),
            }
        }

        fn charge(&mut self, bytes: usize) -> nacre_exam::Result<()> {
            if let Some(inner) = self.inner {
                inner.charge(bytes)?;
            }
            *self.bytes = self.bytes.saturating_add(bytes as u64);
            Ok(())
        }

        fn settle(&mut self, reserved: usize, consumed: usize) {
            if let Some(inner) = self.inner {
                inner.settle(reserved, consumed);
            }
        }

        fn exhausted(&mut self) -> nacre_exam::Error {
            match self.inner {
                Some(inner) => inner.exhausted(),
                None => catalog_storage(INSPECTION_READ_CAPACITY),
            }
        }
    }

    pub(super) fn inventory_error(error: io::Error) -> Failure {
        match error.kind() {
            ErrorKind::InvalidData | ErrorKind::FileTooLarge | ErrorKind::WouldBlock => {
                Failure::Pending
            }
            _ => commit_error(error),
        }
    }

    pub(super) fn index_fits(size: u64) -> bool {
        size >= inventory::INDEX_HEADER_BYTES
            && (size - inventory::INDEX_HEADER_BYTES).is_multiple_of(inventory::ROW_BYTES)
    }

    pub(super) fn plan_append_metadata(
        plan: &mut capacity::Plan,
        directory: &Path,
        category: capacity::Category,
        number: u64,
        needs_index: bool,
    ) -> Result<()> {
        if needs_index {
            let length = Inventory::index_end(number)?;
            // The scratch copy and replacement stage coexist with the
            // rewritten redo slot. Do not rely on reclaiming its old space.
            plan.writes_repeated(directory, category, u128::from(length), 2)?;
            let index = Name::text(inventory::INDEX)?;
            let redo = Journal::replacement_redo_size(&index, length)?;
            plan.writes(directory, category, u128::from(redo))?;
        }
        let end = Name::text(inventory::END)?;
        let redo = Journal::replacement_redo_size(&end, inventory::END_BYTES)?;
        plan.writes(directory, category, u128::from(redo))?;
        plan.writes(directory, category, u128::from(inventory::END_BYTES))
    }

    /// Bytes that one commit at slot `number` charges for its `commit-index`
    /// replacement (scratch copy, stage and redo slot) and its
    /// `committed-end` replacement (redo slot and end), as
    /// `plan_append_metadata` does.
    pub(super) fn commit_metadata_bytes(number: u64) -> Result<(u128, u128)> {
        let length = Inventory::index_end(number)?;
        let index = Journal::replacement_redo_size(&Name::text(inventory::INDEX)?, length)?;
        let end =
            Journal::replacement_redo_size(&Name::text(inventory::END)?, inventory::END_BYTES)?;
        Ok((
            2 * u128::from(length) + u128::from(index),
            u128::from(end) + u128::from(inventory::END_BYTES),
        ))
    }

    /// `plan_append_metadata` for `commits` batch commits whose last slot
    /// is `last`. Each is charged at that slot's index, the largest.
    pub(super) fn plan_commits_metadata(
        plan: &mut capacity::Plan,
        directory: &Path,
        category: capacity::Category,
        last: u64,
        commits: u128,
    ) -> Result<()> {
        let length = Inventory::index_end(last)?;
        plan.writes_repeated(directory, category, u128::from(length), 2 * commits)?;
        let index = Journal::replacement_redo_size(&Name::text(inventory::INDEX)?, length)?;
        plan.writes_repeated(directory, category, u128::from(index), commits)?;
        let end =
            Journal::replacement_redo_size(&Name::text(inventory::END)?, inventory::END_BYTES)?;
        plan.writes_repeated(directory, category, u128::from(end), commits)?;
        plan.writes_repeated(
            directory,
            category,
            u128::from(inventory::END_BYTES),
            commits,
        )
    }

    /// Rewrite `commit-index` as its verified first `keep` bytes followed
    /// by `row`. An index that already holds exactly that is left alone.
    /// The current index is copied into a scratch stream and its handle is
    /// closed before the redo replacement (O(n) per commit at launch sizes).
    pub(super) fn replace_index(
        directory: &Directory,
        keep: u64,
        row: Option<&[u8]>,
        hook: &mut impl FnMut(Barrier) -> io::Result<()>,
    ) -> io::Result<()> {
        let target = Name::text(inventory::INDEX)?;
        let length =
            nacre_host::windows::offset::checked_end(keep, row.map_or(0, |row| row.len() as u64))?;
        let mut journal = journal(directory, &target, index_fits)?;
        journal.validate_current()?;
        let mut copy = {
            let file = journal.read(ReaderShare::Pinned)?;
            let mut current = PinnedStream::pinned(directory, &target, file)?;
            let size = current.end;
            if size < keep {
                return Err(ErrorKind::UnexpectedEof.into());
            }
            if size == length {
                current.seek(SeekFrom::Start(keep))?;
                if identity_matches(row.unwrap_or_default(), &mut current, length - keep)? {
                    return Ok(());
                }
                current.rewind()?;
            }
            let mut copy = scratch(directory)?;
            if io::copy(&mut (&mut current).take(keep), &mut copy)? != keep {
                return Err(ErrorKind::UnexpectedEof.into());
            }
            copy
        };
        if let Some(row) = row {
            copy.write_all(row)?;
        }
        copy.rewind()?;
        commit_replacement(&mut journal, copy, length, hook)
    }

    /// Install a complete commit index from a stream of `length` bytes.
    pub(super) fn install_index(
        directory: &Directory,
        index: impl Read,
        length: u64,
        hook: &mut impl FnMut(Barrier) -> io::Result<()>,
    ) -> io::Result<()> {
        let target = Name::text(inventory::INDEX)?;
        let mut journal = journal(directory, &target, index_fits)?;
        commit_replacement(&mut journal, index, length, hook)
    }

    fn chain_file_length(name: &str, length: u64) -> bool {
        if let Some(index) = record_number(name) {
            return index < u64::MAX
                && length
                    <= if index == 0 {
                        IDENTITY_BYTES
                    } else {
                        RECORD_BYTES
                    };
        }
        match name {
            inventory::INDEX => return index_fits(length),
            inventory::END => return length == inventory::END_BYTES,
            _ => {}
        }
        if inventory::prior_number(name).is_some() {
            return length == inventory::INDEX_HEADER_BYTES + inventory::ROW_BYTES;
        }
        match sample_extension(name) {
            Some("checking") => length == 0,
            // A policy-1 record has no fixed ceiling. Each reader bounds
            // the exact length by its own checked shape before reading.
            Some("sample") => true,
            _ => false,
        }
    }

    fn sample_extension(name: &str) -> Option<&str> {
        let (id, suffix) = name.split_once('.')?;
        (id.len() == 64
            && id
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')))
        .then_some(suffix)
    }

    // On Windows the commit inventory is published through redo journals,
    // so its names are recovered with the chain.
    fn inventory_file(name: &str) -> bool {
        matches!(name, inventory::INDEX | inventory::END) || inventory::prior_number(name).is_some()
    }

    fn chain_file(name: &str) -> bool {
        record_number(name).is_some()
            || inventory_file(name)
            || matches!(sample_extension(name), Some("sample" | "checking"))
    }

    pub(super) fn recover_sample(directory: &Directory, target: &Name) -> io::Result<()> {
        let fits = |_: u64| true;
        if directory.probe(target)?.is_some() {
            journal(directory, target, fits)?;
            return Ok(());
        }
        match open_verified_entry(directory, target, fits) {
            Ok(_) => return Ok(()),
            Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::NotFound) => {}
            Err(error) => return Err(error),
        }
        Journal::recover_preserving_removal(directory, &workspace(target)?, target, &mut |_| Ok(()))
            .map_err(Into::into)
    }

    pub(crate) fn recover_chain(directory: &Directory) -> Result<()> {
        use nacre_host::windows::commit::visit_pending;
        let mut pending = Vec::new();
        visit_pending(
            directory,
            |entry| match entry
                .name
                .to_str()
                .and_then(|name| name.strip_prefix("redo-"))
            {
                Some(name) if record_number(name) != Some(0) && chain_file(name) => {
                    Name::text(name).map(Some)
                }
                _ => Ok(None),
            },
            |_, target| {
                pending
                    .try_reserve(1)
                    .map_err(|_| io::ErrorKind::OutOfMemory)?;
                pending.push(target.clone());
                Ok(())
            },
        )?;
        // Fixed-width decimal names sort in replay order.
        pending.sort_by_cached_key(Name::to_os_string);
        for target in pending {
            let name = target.to_os_string();
            let name = name.to_str().ok_or(Failure::Pending)?;
            if sample_extension(name) == Some("sample") {
                recover_sample(directory, &target)?;
            } else {
                let journal = journal(directory, &target, |size| chain_file_length(name, size))?;
                if (record_number(name).is_some() || inventory_file(name))
                    && journal.generation().is_some()
                {
                    journal.validate_current()?;
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use std::io::Cursor;

    pub(in crate::node) fn sparse_body_record(
        dir: &Path,
        zero_bytes: u64,
        end: &[u8],
    ) -> (Hash, RepairInput) {
        let zeros = vec![0; 1 << 20];
        let hash_zeros = |digest: &mut Hasher| {
            let mut left = zero_bytes;
            while left != 0 {
                let count = left.min(zeros.len() as u64) as usize;
                digest.update(&zeros[..count]);
                left -= count as u64;
            }
        };
        let mut digest = Hasher::new(HashContext::BlockBody);
        hash_zeros(&mut digest);
        digest.update(end);
        let length = zero_bytes + end.len() as u64;
        let mut header = header();
        header.package_bytes = length;
        header.body_id = digest.finalize();
        let id = header.id();
        let mut prefix = vec![1];
        blob(&header.encode_to_vec(), &mut prefix);
        VarU64(length).encode(&mut prefix);
        // Empty detached objects, model inventory and inline proof.
        let suffix = [0; 3];
        let mut digest = record_digest(1);
        digest.update(&prefix);
        hash_zeros(&mut digest);
        digest.update(end);
        digest.update(&suffix);
        let digest = digest.finalize();
        let path = record_path(dir, 1);
        let mut file = File::create(path).unwrap();
        file.write_all(&prefix).unwrap();
        file.seek(SeekFrom::Current(zero_bytes as i64)).unwrap();
        file.write_all(end).unwrap();
        file.write_all(&suffix).unwrap();
        file.write_all(&digest).unwrap();
        let bytes = file.stream_position().unwrap();
        (
            id,
            RepairInput {
                location: InputLocation {
                    number: 1,
                    bytes,
                    body_bytes: length,
                    payload_count: 0,
                    kind: 1,
                    sealed: true,
                    digest,
                },
                checked: None,
                payloads: None,
                proof: None,
                models: Some(Vec::new()),
            },
        )
    }

    pub(super) struct Scratch(pub(super) PathBuf);

    impl Scratch {
        pub(super) fn new() -> Self {
            let root = std::env::var_os("NACRE_TEST_ARCHIVE_ROOT")
                .map_or_else(std::env::temp_dir, PathBuf::from);
            let path = root.join(format!(
                "nacre-archive-{}-{}",
                std::process::id(),
                nacre_crypto::private_sample_word().unwrap(),
            ));
            private_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    // Ordinary header framing without heavyweight model and trace fixtures.
    pub(in crate::node) fn header() -> BlockHeader {
        BlockHeader {
            network: 1,
            fork: 0,
            genesis: [1; 32],
            height: 1,
            parent: [1; 32],
            time_ms: 1,
            work: 1,
            producer: [0; 32],
            rules: [0; 32],
            parameters: [0; 32],
            pool: [0; 32],
            guards: [0; 32],
            model: [0; 32],
            state: [0; 32],
            tx_count: 0,
            tx_root: [0; 32],
            witness_root: [0; 32],
            receipt_root: [0; 32],
            item_count: 0,
            item_root: [0; 32],
            gain: 0,
            last_target: 0,
            improvements: 0,
            body_id: [0; 32],
            package_bytes: 4096,
            part_root: [0; 32],
            bond: 0,
            score_auth: None,
            nonce: 0,
        }
    }

    fn framed(
        tag: u8,
        header: &BlockHeader,
        summary: Option<RegistrationSummary>,
        body: &[u8],
    ) -> Vec<u8> {
        let mut raw = vec![tag];
        blob(&header.encode_to_vec(), &mut raw);
        if let Some(summary) = summary {
            summary.write(&mut raw).unwrap();
        }
        blob(body, &mut raw);
        raw.extend([0, 0]);
        raw
    }

    #[test]
    fn read_only_scan_and_replay_share_legacy_checked_and_sibling_framing() {
        let tree = Scratch::new();
        let chain = tree.0.join("chain");
        private_dir(&chain).unwrap();
        let header = header();
        let summary = RegistrationSummary::checked(header.height, header.id(), &[]);
        let mut head = vec![3];
        header.id().encode(&mut head);
        0u64.encode(&mut head);
        header.genesis.encode(&mut head);
        let body = [6, 0, 0, 0];
        // An unconverted journal: legacy identity, unsealed records.
        let records = [
            LEGACY_MAGIC.to_vec(),
            framed(1, &header, None, &body),
            framed(CHECKED_BLOCK, &header, Some(summary), &body),
            framed(5, &header, None, &body),
            head,
        ];
        for (number, raw) in records.iter().enumerate() {
            fs::write(chain.join(format!("{number:020}.nbe")), raw).unwrap();
        }
        fs::write(chain.join("pending"), b"unpublished").unwrap();
        let mut estimates = Vec::new();
        let mut publication = None;
        let prefix = JournalPrefix::capture(&tree.0, Some(u128::MAX)).unwrap();
        assert!(prefix.complete());
        let retained = std::cell::Cell::new(0);
        capacity_records(
            &tree.0,
            &prefix,
            capacity::MemoryAllowance::new(Some(u128::MAX)),
            &retained,
            |record, _| {
                match record {
                    CapacityRecord::Input {
                        file,
                        body: body_bytes,
                        header: observed,
                        registrations,
                        ..
                    } => {
                        assert_eq!(observed.unwrap().id(), header.id());
                        assert_eq!(file, records[estimates.len() + 1].len() as u64);
                        assert_eq!(body_bytes, body.len() as u64);
                        estimates.push(
                            registrations
                                .map(|estimate| (estimate.candidates, estimate.checked.is_some())),
                        );
                    }
                    CapacityRecord::Head(_, head) => publication = Some(head),
                    _ => {}
                }
                Ok(())
            },
        )
        .unwrap();
        let publication = publication.unwrap();
        assert_eq!(estimates, [Some((0, false)), Some((0, true)), None]);
        assert_eq!(publication.tip, header.id());
        assert_eq!(publication.finalized_height, 0);
        assert_eq!(fs::read(chain.join("pending")).unwrap(), b"unpublished");
        assert!(!chain.join("writer").exists());
        for (index, raw) in records.iter().enumerate().take(4).skip(1) {
            let (JournalRecord::Block(block), _) = read_record(
                JournalDirectory::open(&tree.0)
                    .unwrap()
                    .entry(index as u64)
                    .unwrap(),
                index as u64,
                0,
                true,
            )
            .unwrap() else {
                panic!("expected block at {index}")
            };
            match (index, block.input.unwrap()) {
                (1, Record::Block(input, None, None)) | (3, Record::Sibling(input)) => {
                    assert_eq!(input.body, body);
                }
                (2, Record::Block(input, None, Some(observed))) => {
                    assert!(observed == summary);
                    assert_eq!(input.body, body);
                }
                _ => panic!("incorrect grammar at {index}"),
            }
            assert_eq!(
                fs::read(chain.join(format!("{index:020}.nbe"))).unwrap(),
                *raw
            );
        }
        fs::remove_file(chain.join("00000000000000000002.nbe")).unwrap();
        assert!(
            !JournalPrefix::capture(&tree.0, Some(u128::MAX))
                .unwrap()
                .complete()
        );
    }

    #[test]
    fn truncated_records_and_inconsistent_registration_summaries_are_refused() {
        let mut header = header();
        let summary = RegistrationSummary::checked(header.height, header.id(), &[]);
        let valid = framed(CHECKED_BLOCK, &header, Some(summary), &[6, 0, 0]);
        for materialize in [false, true] {
            for length in 0..valid.len() {
                let mut reader =
                    RecordReader::new(Cursor::new(&valid[..length]), valid.len() as u64);
                assert!(
                    reader.record(materialize).is_err(),
                    "short input of {length} bytes"
                );
            }
            let mut reader = RecordReader::new(Cursor::new(&valid), valid.len() as u64);
            assert!(reader.record(materialize).is_ok());
            assert!(reader.finish().is_ok());

            let wrong_digest = RegistrationSummary {
                count: 0,
                digest: [0; 32],
            };
            let wrong_count = RegistrationSummary {
                count: 1,
                ..summary
            };
            for wrong in [wrong_digest, wrong_count] {
                let raw = framed(CHECKED_BLOCK, &header, Some(wrong), &[6, 0, 0]);
                let mut reader = RecordReader::new(Cursor::new(&raw), raw.len() as u64);
                assert!(matches!(
                    reader.record(materialize),
                    Err(Failure::Invalid("journal registration summary"))
                ));
            }

            // The payload count and proof length would complete a varint
            // if the registration prefix were read beyond the body's end.
            let incomplete_prefix = framed(CHECKED_BLOCK, &header, Some(summary), &[6, 0]);
            let mut reader = RecordReader::new(
                Cursor::new(&incomplete_prefix),
                incomplete_prefix.len() as u64,
            );
            assert!(reader.record(materialize).is_err());
        }

        header.package_bytes = 2;
        let raw = framed(1, &header, None, &[6, 0, 0]);
        let mut reader = RecordReader::new(Cursor::new(&raw), raw.len() as u64);
        assert!(matches!(reader.record(false), Err(Failure::Pending)));

        let mut raw = framed(5, &header, None, &[6, 0]);
        raw.pop();
        raw.extend([1, 0]);
        let mut reader = RecordReader::new(Cursor::new(&raw), raw.len() as u64);
        assert!(matches!(
            reader.record(false),
            Err(Failure::Invalid("sibling record"))
        ));
    }

    #[test]
    fn catalog_capacity_visits_only_the_committed_prefix() {
        let tree = Scratch::new();
        let exam = tree.0.join("exam");
        private_dir(&exam).unwrap();
        let raw = b"catalog original";
        let key = ObjectKey::from_wire(nacre_exam::ObjectKind::Problem, raw);
        let mut entry = vec![key.kind as u8];
        key.id.encode(&mut entry);
        (raw.len() as u64).encode(&mut entry);
        entry.extend(raw);
        let boundary = entry.len();
        let objects = exam.join("objects.v1");
        let marker = exam.join("length.v1");
        for length in [7, 8, 9] {
            let mut bytes = (boundary as u64).to_le_bytes().to_vec();
            bytes.resize(length, 0);
            fs::write(&marker, &bytes).unwrap();
            fs::write(&objects, &entry).unwrap();
            assert_eq!(catalog_capacity(&tree.0).is_ok(), length == 8);
        }
        fs::write(&marker, (boundary as u64).to_le_bytes()).unwrap();
        entry.push(0xc3);
        for length in [boundary - 1, boundary, boundary + 1] {
            fs::write(&objects, &entry[..length]).unwrap();
            let result = catalog_capacity(&tree.0);
            if length < boundary {
                assert!(matches!(result, Err(Failure::Pending)));
            } else {
                assert_eq!(result.unwrap(), (1, raw.len() as u128));
            }
            assert_eq!(fs::read(&objects).unwrap(), &entry[..length]);
        }
    }

    #[test]
    fn legacy_inspection_holds_a_finite_read_only_prefix() {
        let data = Scratch::new();
        let outside = Scratch::new();
        let chain = data.0.join("chain");
        private_dir(&chain).unwrap();
        let table = nacre_rules::ParameterTable::private_tiny();
        let rules = Rules::new(&table).unwrap();
        let genesis = nacre_rules::Genesis {
            network: nacre_codec::Network::from_id(1).unwrap(),
            time_ms: 1,
            zero_model: [0; 32],
            initial_state: [0; 32],
            rules: [0; 32],
            parameters: table.hash(),
            reward_table: [0; 32],
            pool: [0; 32],
            guards: [0; 32],
            tokenizer: [0; 32],
        };
        let order = BlockHistory::new(&genesis, &rules.order).unwrap();
        let identity = [LEGACY_MAGIC, &Archive::identity(&order, Check::All)].concat();
        fs::write(chain.join("00000000000000000000.nbe"), &identity).unwrap();
        let head = |id: Hash| {
            let mut raw = vec![3];
            id.encode(&mut raw);
            0u64.encode(&mut raw);
            genesis.hash().encode(&mut raw);
            raw
        };
        fs::write(chain.join("00000000000000000001.nbe"), head([1; 32])).unwrap();
        // An unsealed legacy Head has the size of a Stop. Its role is
        // trusted only with prior evidence for the slot (the repair path).
        Inventory::new(inventory::binding(&identity[LEGACY_MAGIC.len()..]), 0)
            .remember_prior(
                &chain,
                fingerprint_record(&chain.join("00000000000000000001.nbe"), 1, false).unwrap(),
            )
            .unwrap();
        let (mut inspected, mode) = Archive::inspect(&data.0, &order, Some(u128::MAX)).unwrap();
        assert_eq!(mode, Check::All);
        assert!(inspected.read_only());
        assert_eq!(inspected.last_record().unwrap(), 1);
        fs::write(chain.join("00000000000000000002.nbe"), head([2; 32])).unwrap();
        let first = inspected.read_next(&rules);
        assert!(
            matches!(first, Ok(Some(Record::Head(id, (0, _)))) if id == [1; 32]),
            "{:?}",
            first.as_ref().err()
        );
        assert!(inspected.read_next(&rules).unwrap().is_none());
        assert!(!chain.join("writer").exists());
        assert_eq!(
            fs::read(chain.join("00000000000000000000.nbe")).unwrap(),
            identity
        );

        assert!(inspection_model_dir(&data.0, &data.0.join("inside")).is_err());
        assert!(!data.0.join("inside").exists());
        assert!(
            inspection_model_dir(&data.0, &outside.0)
                .unwrap()
                .canonicalize()
                .unwrap()
                .starts_with(outside.0.canonicalize().unwrap())
        );

        fs::remove_file(chain.join("00000000000000000001.nbe")).unwrap();
        // A reader captures the prefix before the gap, and replay
        // reports the missing slot instead of reading past it.
        let (mut gapped, _) = Archive::inspect(&data.0, &order, Some(u128::MAX)).unwrap();
        assert!(matches!(gapped.read_next(&rules), Err(Failure::Pending)));
        assert_eq!(gapped.inspection_gap(), Some(1));
        assert!(matches!(
            Archive::startup_rejections(&data.0, genesis.hash()),
            Err(Failure::Pending)
        ));
    }

    #[test]
    fn archive_rejects_journal_gaps_without_creating_files() {
        let (_, order) = archive_order(1);
        for gap in [0, 1] {
            for existing_writer in [false, true] {
                let dir = Scratch::new();
                let chain = dir.0.join("chain");
                private_dir(&chain).unwrap();
                let record = |sequence| chain.join(format!("{sequence:020}.nbe"));
                let identity = [LEGACY_MAGIC, &Archive::identity(&order, Check::Sample)].concat();
                if gap != 0 {
                    fs::write(record(0), &identity).unwrap();
                }
                let next = Archive::head_bytes([1; 32], (0, order.genesis_id()));
                fs::write(record(gap + 1), &next).unwrap();
                if existing_writer {
                    fs::write(chain.join("writer"), []).unwrap();
                }
                let entries = || {
                    let mut names: Vec<_> = fs::read_dir(&chain)
                        .unwrap()
                        .map(|entry| entry.unwrap())
                        // Windows: the writer's redo recovery
                        // leaves the empty persistent directory lease.
                        // Nothing else may appear.
                        .filter(|entry| {
                            !(cfg!(windows)
                                && entry.file_name() == ".publish-lease"
                                && entry.metadata().unwrap().len() == 0)
                        })
                        .map(|entry| entry.file_name())
                        .collect();
                    names.sort();
                    names
                };
                let before = entries();
                assert!(matches!(
                    Archive::open(&dir.0, &order, Check::Sample),
                    Err(Failure::Pending)
                ));
                assert_eq!(entries(), before);
                assert!(!record(gap).exists());
                assert!(!dir.0.join(REGISTRATION_DIR).exists());
                assert_eq!(fs::read(record(gap + 1)).unwrap(), next);
                if gap != 0 {
                    assert_eq!(fs::read(record(0)).unwrap(), identity);
                }
                println!("Journal gap at {gap}, existing writer file={existing_writer}: refused");
            }
        }
    }

    #[test]
    fn archive_seeds_an_empty_journal() {
        let dir = Scratch::new();
        let (_, order) = archive_order(1);
        private_dir(&dir.0.join("chain")).unwrap();
        let archive = Archive::open(&dir.0, &order, Check::Sample).unwrap();
        assert_eq!(archive.last_record().unwrap(), 0);
        // A fresh journal seals from record one.
        assert_eq!(
            Archive::read_identity_bytes(archive.journal.entry(0).unwrap()).unwrap(),
            Archive::sealed_identity(1, &Archive::identity(&order, Check::Sample))
        );
    }

    /// A batch plans each journal commit as the append does.
    /// Three Heads commit in a row. The bytes they leave in the chain
    /// directory, Windows redo workspaces included, must fit what
    /// `plan_commit` reserved for them from the first slot. On Windows every
    /// commit also rewrites a `commit-index` redo slot. The plan includes
    /// each redo rewrite, including when a batch imports a snapshot.
    #[test]
    fn batch_commit_reservation_covers_the_written_redo_bytes() {
        use capacity::Category::Lookback;

        /// All bytes under `dir`, and those inside `redo-*` workspaces.
        fn sizes(dir: &Path) -> (u128, u128) {
            let (mut total, mut redo) = (0, 0);
            for entry in fs::read_dir(dir).unwrap() {
                let entry = entry.unwrap();
                if entry.file_type().unwrap().is_dir() {
                    let bytes = sizes(&entry.path()).0;
                    total += bytes;
                    if entry.file_name().to_string_lossy().starts_with("redo-") {
                        redo += bytes;
                    }
                } else {
                    total += u128::from(fs::metadata(entry.path()).unwrap().len());
                }
            }
            (total, redo)
        }

        let dir = Scratch::new();
        let (_, order) = archive_order(1);
        let pin = (0, order.genesis_id());
        let mut archive = Archive::open(&dir.0, &order, Check::Sample).unwrap();
        // Windows: let both redo slots of the index and the end hold a copy.
        for id in 1..=3 {
            archive.head([id; 32], pin, &capacity::Host).unwrap();
        }
        let chain = archive.dir.clone();
        let first = archive.next_slot();
        let commits = 3u8;
        let mut plan = capacity::Plan::default();
        for k in 0..commits {
            let slot = first + u64::from(k);
            Archive::plan_commit(&mut plan, &chain, Lookback, slot, Archive::HEAD_BYTES).unwrap();
        }
        let reserved = plan.category(Lookback).additional_disk;
        let mut batch = capacity::Plan::default();
        batch
            .writes_repeated(&chain, Lookback, Archive::HEAD_BYTES, commits.into())
            .unwrap();
        Archive::plan_commit_metadata(&mut batch, &chain, Lookback, first, commits.into()).unwrap();
        let batch = batch.category(Lookback).additional_disk;

        let (before, redo_before) = sizes(&chain);
        for k in 0..commits {
            archive.head([10 + k; 32], pin, &capacity::Host).unwrap();
        }
        let (after, redo_after) = sizes(&chain);
        let (written, redo) = (after - before, redo_after - redo_before);
        let row = u128::from(inventory::ROW_BYTES);
        let end = u128::from(inventory::END_BYTES);
        let commits = u128::from(commits);
        let records = commits * Archive::HEAD_BYTES;
        let measured =
            format!("written {written} (redo {redo}), reserved {reserved}, batch {batch}");
        assert!(written <= reserved && written <= batch, "{measured}");
        // Each record and its index row. The committed end is replaced, so
        // its size does not grow.
        #[cfg(not(windows))]
        {
            assert_eq!((written, redo), (records + commits * row, 0), "{measured}");
            // The plan holds one end per commit, the batch one pending end.
            assert_eq!(reserved, written + commits * end, "{measured}");
            assert_eq!(batch, written + end, "{measured}");
        }
        // Each index slot is rewritten two commits after its last copy, so it
        // grows by two rows. The Unix charge alone would not cover that.
        #[cfg(windows)]
        {
            assert_eq!(redo, 2 * commits * row, "{measured}");
            assert_eq!(written, records + 3 * commits * row, "{measured}");
            assert!(written > records + commits * (row + end), "{measured}");
        }

        // A batch of one charges what the append and the switch charge.
        let slot = archive.next_slot();
        let mut one = capacity::Plan::default();
        Archive::plan_commit(&mut one, &chain, Lookback, slot, Archive::HEAD_BYTES).unwrap();
        let mut next = capacity::Plan::default();
        archive
            .plan_next(&mut next, Lookback, Archive::HEAD_BYTES)
            .unwrap();
        let one = one.category(Lookback).additional_disk;
        assert_eq!(next.category(Lookback).additional_disk, one);
        let [(rows, _), (ends, _)] = archive.commit_metadata_growth(1).unwrap();
        assert_eq!(Archive::HEAD_BYTES + rows + ends, one);
    }

    /// Damage written behind a private record's journal reaches
    /// the record grammar on both platforms. Windows reads the changed target
    /// natively and keeps the integrity error, so the reader treats unusable
    /// bytes as damage and waits on usable ones.
    #[test]
    fn private_record_damage_behind_the_journal_reaches_the_grammar() {
        let dir = Scratch::new();
        let (_, order) = archive_order(1);
        let archive = Archive::open(&dir.0, &order, Check::Sample).unwrap();
        let id = [7; 32];
        let record = b"sealed sample record".to_vec();
        archive.publish_private_record(id, &record).unwrap();
        archive.begin_private_check(id).unwrap();
        assert_eq!(archive.private_marker(id).unwrap(), PrivateMarker::Started);
        let path = archive.private_path(id);
        for damaged in [b"SEALED sample record".to_vec(), b"sealed".to_vec()] {
            // Behind the journal: a Windows redo copy keeps the published bytes.
            fs::write(&path, &damaged).unwrap();
            let read = archive.read_private_record(id, 1 << 10, &mut None).unwrap();
            #[cfg(not(windows))]
            assert!(matches!(read, PrivateRecord::Bytes(raw) if raw == damaged));
            #[cfg(windows)]
            {
                let kind = if damaged.len() < record.len() {
                    ErrorKind::UnexpectedEof
                } else {
                    ErrorKind::InvalidData
                };
                let PrivateRecord::Changed(raw, error) = read else {
                    panic!("{} damaged bytes must read as changed", damaged.len());
                };
                assert_eq!((raw, error.kind()), (damaged, kind), "{error}");
            }
        }
        fs::write(path.with_extension("checking"), b"x").unwrap();
        assert_eq!(archive.private_marker(id).unwrap(), PrivateMarker::Corrupt);
    }

    #[cfg(unix)]
    #[test]
    fn archive_reopens_after_interrupted_identity_publication() {
        use crate::node::descriptor_tests::fail_sync;

        let (_, order) = archive_order(1);
        // The identity is sealed from record 1 and staged under its
        // own temporary name.
        let identity = Archive::sealed_identity(1, &Archive::identity(&order, Check::Sample));
        for (stage, visible) in [("journal file", false), ("journal", true)] {
            let dir = Scratch::new();
            let result = fail_sync(stage, 5, false, || {
                Archive::open(&dir.0, &order, Check::Sample)
            });
            assert!(matches!(result, Err(Failure::Io(error)) if error.raw_os_error() == Some(5)));
            let journal = JournalDirectory::open(&dir.0).unwrap();
            assert_eq!(journal.last_record().unwrap(), visible.then_some(0));
            let pending = journal.path.join(IDENTITY_PENDING);
            if !visible {
                assert_eq!(fs::read(&pending).unwrap(), identity);
            }

            let reopened = Archive::open(&dir.0, &order, Check::Sample).unwrap();
            assert_eq!(reopened.last_record().unwrap(), 0);
            assert_eq!(reopened.next, 1);
            assert_eq!(reopened.bytes, identity.len() as u64);
            assert_eq!(
                Archive::read_identity_bytes(reopened.journal.entry(0).unwrap()).unwrap(),
                identity
            );
            assert!(!pending.exists());
        }
    }

    #[test]
    fn journal_capacity_checks_format_edges_without_local_ceiling() {
        assert!(check_record_capacity(1 << 20, 64 << 30, RECORD_BYTES).is_ok());
        assert!(check_record_capacity(u64::MAX - 1, u64::MAX - 1, 1).is_ok());
        for (index, previous, length) in [
            (u64::MAX, 0, 1),
            (1, u64::MAX - 1, 2),
            (1, 0, RECORD_BYTES + 1),
        ] {
            assert!(matches!(
                check_record_capacity(index, previous, length),
                Err(Failure::StagingCapacity("block journal"))
            ));
        }
    }
    #[cfg(unix)]
    #[test]
    fn saved_plan_survives_denied_acquisition() {
        use std::os::unix::fs::PermissionsExt;

        let dir = Scratch::new();
        let (_, order) = archive_order(1);
        let archive = Archive::open(&dir.0, &order, Check::Sample).unwrap();
        let mut header = header();
        header.height = 163;
        header.bond = 1;
        header.item_count = 1544;
        let path = archive.plan_path(&header);
        assert!(archive.read_plan(&header).unwrap().is_none());

        let rows: Vec<_> = (0..49).collect();
        archive
            .write_plan(&header, &CheckPlan::Sample(rows.clone()))
            .unwrap();
        let saved = fs::read(&path).unwrap();
        assert_eq!(saved.len(), 427);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
        let result = archive.private_plan(&header, || panic!("existing plan must not be redrawn"));
        assert!(
            matches!(result, Err(Failure::Io(error)) if error.kind() == ErrorKind::PermissionDenied)
        );
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(fs::read(&path).unwrap(), saved);
        assert!(
            matches!(archive.read_plan(&header).unwrap(), Some(CheckPlan::Sample(actual)) if actual == rows)
        );
        println!(
            "height {}: {} saved bytes, Sampled {}/{} after permission denial",
            header.height,
            saved.len(),
            rows.len(),
            header.item_count
        );
    }

    #[cfg(windows)]
    fn legacy_journal(data: &Path, order: &BlockHistory) -> PathBuf {
        let chain = data.join("chain");
        private_dir(&chain).unwrap();
        write_inspection_fixture(
            &record_path(&chain, 0),
            &[LEGACY_MAGIC, &Archive::identity(order, Check::Sample)].concat(),
        );
        let directory = windows::chain_directory(&chain).unwrap();
        drop(windows::create_writer_lease(&directory).unwrap().unwrap());
        chain
    }

    #[cfg(windows)]
    #[test]
    fn win_archive_trust_and_replace_journaled_head() {
        let dir = Scratch::new();
        let (rules, order) = archive_order(1);
        let chain = legacy_journal(&dir.0, &order);
        let directory = windows::chain_directory(&chain).unwrap();
        let target = windows::leaf(&record_path(&chain, 1)).unwrap();
        let pin = (0, order.genesis_id());
        let head = Archive::head_bytes([1; 32], pin);
        windows::publish_bytes(&directory, &target, &head).unwrap();
        let original = directory.probe(&target).unwrap().unwrap().identity;

        restore_journal_copy(&dir.0, 1, head.as_slice()).unwrap();
        assert_eq!(
            directory.probe(&target).unwrap().unwrap().identity,
            original
        );

        // Rewrite the same file in place, then restore the trusted bytes.
        let other = Archive::head_bytes([2; 32], pin);
        fs::write(record_path(&chain, 1), &other).unwrap();
        restore_journal_copy(&dir.0, 1, head.as_slice()).unwrap();
        let mut reopened = Archive::open(&dir.0, &order, Check::Sample).unwrap();
        assert!(matches!(
            reopened.read_next(&rules).unwrap(),
            Some(Record::Head(id, saved_pin)) if id == [1; 32] && saved_pin == pin
        ));
    }

    #[cfg(windows)]
    #[test]
    fn win_archive_legacy_replay_checks_redo_payload() {
        let dir = Scratch::new();
        let (rules, order) = archive_order(1);
        let chain = legacy_journal(&dir.0, &order);
        let directory = windows::chain_directory(&chain).unwrap();
        let path = record_path(&chain, 1);
        let target = windows::leaf(&path).unwrap();
        let mut block = header();
        block.genesis = order.genesis_id();
        block.parent = order.genesis_id();
        block.body_id = h(HashContext::BlockBody, b"");
        let summary = RegistrationSummary::checked(1, [1; 32], &[]);
        let original = framed(CHECKED_BLOCK, &block, Some(summary), b"");
        windows::publish_bytes(&directory, &target, &original).unwrap();
        let original_id = directory.probe(&target).unwrap().unwrap().identity;
        let mut archive = Archive::open(&dir.0, &order, Check::Sample).unwrap();
        assert!(matches!(
            archive.read_next(&rules).unwrap(),
            Some(Record::Block(..))
        ));
        drop(archive);

        block.nonce += 1;
        let changed = framed(CHECKED_BLOCK, &block, Some(summary), b"");
        assert_ne!(changed, original);
        assert_eq!(changed.len(), original.len());
        fs::write(&path, changed).unwrap();
        assert_eq!(
            directory.probe(&target).unwrap().unwrap().identity,
            original_id
        );
        let mut archive = Archive::open(&dir.0, &order, Check::Sample).unwrap();
        assert!(matches!(archive.read_next(&rules), Err(Failure::Pending)));
        assert_eq!(archive.next, 1);
        assert!(archive.converting_index.is_none());
    }

    #[cfg(windows)]
    #[test]
    fn win_archive_interrupted_legacy_repair_preserves_last_slot() {
        use nacre_host::windows::commit::{Barrier, Operation};

        let dir = Scratch::new();
        let (_, order) = archive_order(1);
        let chain = legacy_journal(&dir.0, &order);
        let mut block = header();
        block.body_id = h(HashContext::BlockBody, b"");
        let summary = RegistrationSummary::checked(1, [1; 32], &[]);
        write_inspection_fixture(
            &record_path(&chain, 1),
            &framed(CHECKED_BLOCK, &block, Some(summary), b""),
        );
        let head_path = record_path(&chain, 2);
        let head = Archive::head_bytes([1; 32], (0, order.genesis_id()));
        write_inspection_fixture(&head_path, &head);

        WINDOWS_BARRIERS.with_borrow_mut(|barriers| {
            barriers.fail_on = Some((RECORD_STAGE, Barrier::Before(Operation::Rename)));
        });
        assert!(restore_journal_copy(&dir.0, 2, head.as_slice()).is_err());
        assert_eq!(journal_end(&chain).unwrap(), 2);
        assert_eq!(fs::read(head_path).unwrap(), head);
        restore_journal_copy(&dir.0, 2, head.as_slice()).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn win_archive_late_writer_preserves_committed_suffix() {
        let dir = Scratch::new();
        let (_, order) = archive_order(1);
        drop(Archive::open(&dir.0, &order, Check::Sample).unwrap());
        fs::remove_file(dir.0.join("chain/writer")).unwrap();
        let path = dir.0.clone();
        let competing_order = order.clone();
        windows::AFTER_CREATE_WRITER.with_borrow_mut(|hook| {
            *hook = Some(Box::new(move || {
                let mut writer = Archive::open(&path, &competing_order, Check::Sample).unwrap();
                let pin = (0, competing_order.genesis_id());
                writer.head([1; 32], pin, &capacity::Host).unwrap();
                writer.head([2; 32], pin, &capacity::Host).unwrap();
            }));
        });

        assert!(matches!(
            Archive::open(&dir.0, &order, Check::Sample),
            Err(Failure::Pending)
        ));
        let chain = dir.0.join("chain");
        assert!(record_path(&chain, 2).is_file());
        assert_eq!(
            record_size(&chain.join(inventory::INDEX)).unwrap(),
            Inventory::index_end(2).unwrap()
        );
    }

    #[cfg(windows)]
    #[test]
    fn win_archive_admits_full_index_replacement_before_publication() {
        struct DiskLimit;
        impl capacity::Source for DiskLimit {
            fn disk(&self, _: &Path) -> Option<u128> {
                Some(32 << 10)
            }

            fn memory(&self) -> Option<u128> {
                Some(u128::MAX)
            }

            fn filesystem(&self, path: &Path) -> Option<capacity::FilesystemCapacity> {
                let mut disk = capacity::Host.filesystem(path)?;
                disk.available.bytes = self.disk(path);
                disk.allocation_unit = std::num::NonZeroU64::new(4096);
                Some(disk)
            }
        }

        let dir = Scratch::new();
        let (_, order) = archive_order(1);
        let pin = (0, order.genesis_id());
        let mut archive = Archive::open(&dir.0, &order, Check::Sample).unwrap();
        let inventory = archive.inventory.unwrap().at(1000);
        // Append verifies the committed tail. Seed that row directly so
        // the test does not need a thousand redo publications.
        let tail = record_path(&archive.dir, inventory.last);
        let mut head = Archive::head_bytes([1; 32], pin);
        let mut digest = record_digest(inventory.last);
        digest.update(&head);
        head.extend(digest.finalize());
        write_inspection_fixture(&tail, &head);
        let row = fingerprint_record(&tail, inventory.last, true).unwrap();
        let length = Inventory::index_end(inventory.last).unwrap();
        let mut index = vec![0; length as usize];
        inventory.write_header(&mut index[..]).unwrap();
        Inventory::write_row(Cursor::new(&mut index), row).unwrap();
        let directory = &archive.journal.pinned;
        windows::install_index(directory, index.as_slice(), length, &mut |_| Ok(())).unwrap();
        windows::publish_bytes(
            directory,
            &windows::Name::text(inventory::END).unwrap(),
            &inventory.end_bytes(),
        )
        .unwrap();
        archive.inventory = Some(inventory);
        archive.next = inventory.last + 1;

        assert!(matches!(
            archive.head([2; 32], pin, &DiskLimit),
            Err(Failure::CapacityPending(_))
        ));
        assert!(!archive.path().exists());
        assert!(!archive.commit_locked);
        assert_eq!(
            Inventory::open(&archive.dir, archive.identity_binding)
                .unwrap()
                .unwrap()
                .last,
            inventory.last
        );
    }

    #[cfg(windows)]
    #[test]
    fn win_archive_pending_name_is_not_a_published_slot() {
        let dir = Scratch::new();
        let (rules, order) = archive_order(1);
        let pin = (0, order.genesis_id());
        let mut archive = Archive::open(&dir.0, &order, Check::Sample).unwrap();
        archive.interrupt_at(CommitPhase::DirectorySync);
        assert!(archive.head([1; 32], pin, &capacity::Host).is_err());
        let target = archive.path();
        assert!(target.is_file());
        drop(archive);
        fs::rename(&target, dir.0.join("chain/pending")).unwrap();

        let mut archive = Archive::open(&dir.0, &order, Check::Sample).unwrap();
        assert!(!archive.next_slot_exists().unwrap());
        archive.head([1; 32], pin, &capacity::Host).unwrap();
        assert!(target.is_file());
        drop(archive);
        let mut archive = Archive::open(&dir.0, &order, Check::Sample).unwrap();
        assert!(matches!(
            archive.read_next(&rules).unwrap(),
            Some(Record::Head(id, saved_pin)) if id == [1; 32] && saved_pin == pin
        ));
        assert!(archive.read_next(&rules).unwrap().is_none());
    }

    #[cfg(windows)]
    #[test]
    fn win_archive_retries_only_the_pending_record() {
        use nacre_host::windows::commit::{Barrier, Operation, PublishError};

        let (rules, order) = archive_order(1);
        let pin = (0, order.genesis_id());
        let id = [1; 32];
        let raw = Archive::head_bytes(id, pin);
        for at in [
            Barrier::Before(Operation::WriteIntent),
            Barrier::After(Operation::FlushIntent),
            Barrier::After(Operation::Rename),
            Barrier::After(Operation::FlushCompletion),
        ] {
            let dir = Scratch::new();
            let mut archive = Archive::open(&dir.0, &order, Check::Sample).unwrap();
            let next = archive.next;
            let committed = archive.inventory.unwrap().last;
            let target = archive.path();
            WINDOWS_BARRIERS.with_borrow_mut(|barriers| {
                *barriers = WindowsBarriers {
                    fail_on: Some((inventory::END, at)),
                    ..WindowsBarriers::default()
                };
            });
            let result = archive.head(id, pin, &capacity::Host);
            WINDOWS_BARRIERS.with_borrow_mut(std::mem::take);
            assert!(matches!(result, Err(Failure::Io(error))
                if error.get_ref().and_then(|error| error.downcast_ref::<PublishError>())
                    .is_some_and(|error| error.error.kind() == ErrorKind::Interrupted)));
            assert_eq!(
                (archive.next, archive.inventory.unwrap().last),
                (next, committed)
            );
            let pending = fs::read(&target).unwrap();
            assert_eq!(&pending[..raw.len()], raw.as_slice());
            assert_eq!(pending.len() as u64, raw.len() as u64 + SEAL_BYTES);
            assert!(matches!(
                archive.head([2; 32], pin, &capacity::Host),
                Err(Failure::Pending)
            ));
            assert_eq!(
                (archive.next, archive.inventory.unwrap().last),
                (next, committed)
            );
            archive.head(id, pin, &capacity::Host).unwrap();
            assert_eq!(
                (archive.next, archive.inventory.unwrap().last),
                (next + 1, next)
            );
            assert_eq!(fs::read(target).unwrap(), pending);
            drop(archive);

            let mut archive = Archive::open(&dir.0, &order, Check::Sample).unwrap();
            assert!(
                matches!(archive.read_next(&rules).unwrap(), Some(Record::Head(saved, saved_pin)) if saved == id && saved_pin == pin)
            );
            assert!(archive.read_next(&rules).unwrap().is_none());
        }
    }

    /// Windows: interrupt one Head commit at each barrier of its
    /// publications (the record stage, the commit index and the committed
    /// end, in that order). The same record then commits exactly once; a
    /// different record waits while a published one is uncommitted.
    #[cfg(windows)]
    #[test]
    fn win_archive_commit_resumes_after_each_publication_barrier() {
        use nacre_host::windows::commit::{Barrier, Operation, PublishError};

        fn reset(barriers: WindowsBarriers) {
            WINDOWS_BARRIERS.with_borrow_mut(|current| *current = barriers);
        }

        let (rules, order) = archive_order(1);
        let pin = (0, order.genesis_id());
        let id = [1; 32];
        let raw = Archive::head_bytes(id, pin);
        let barriers = {
            let dir = Scratch::new();
            let mut archive = Archive::open(&dir.0, &order, Check::Sample).unwrap();
            reset(WindowsBarriers::default());
            archive.head(id, pin, &capacity::Host).unwrap();
            WINDOWS_BARRIERS.with_borrow_mut(std::mem::take).seen
        };
        for (name, barrier) in [
            (RECORD_STAGE, Barrier::Before(Operation::Rename)),
            (RECORD_STAGE, Barrier::After(Operation::Rename)),
            (inventory::INDEX, Barrier::After(Operation::FlushIntent)),
            (inventory::INDEX, Barrier::After(Operation::Rename)),
            (inventory::END, Barrier::After(Operation::FlushIntent)),
            (inventory::END, Barrier::After(Operation::Rename)),
        ] {
            assert!(barriers.contains(&(name, barrier)), "{name} {barrier:?}");
        }
        for (at, &(name, barrier)) in barriers.iter().enumerate() {
            let dir = Scratch::new();
            let mut archive = Archive::open(&dir.0, &order, Check::Sample).unwrap();
            let next = archive.next;
            let target = archive.path();
            reset(WindowsBarriers {
                fail_at: Some(at),
                ..WindowsBarriers::default()
            });
            let result = archive.head(id, pin, &capacity::Host);
            reset(WindowsBarriers::default());
            assert!(
                matches!(&result, Err(Failure::Io(error))
                    if error.get_ref().and_then(|error| error.downcast_ref::<PublishError>())
                        .is_some_and(|error| error.error.kind() == ErrorKind::Interrupted)),
                "{name} {barrier:?}: {:?}",
                result.err()
            );
            assert_eq!(archive.next, next, "{name} {barrier:?}");
            if target.exists() {
                assert!(
                    matches!(
                        archive.head([2; 32], pin, &capacity::Host),
                        Err(Failure::Pending)
                    ),
                    "{name} {barrier:?}"
                );
                assert_eq!(archive.next, next);
            }
            archive.head(id, pin, &capacity::Host).unwrap();
            assert_eq!(archive.next, next + 1, "{name} {barrier:?}");
            assert!(windows::inspect_commit(&archive.dir, || Ok(())).is_ok());
            let saved = fs::read(&target).unwrap();
            assert_eq!(&saved[..raw.len()], raw.as_slice());
            assert_eq!(saved.len() as u64, raw.len() as u64 + SEAL_BYTES);
            drop(archive);

            let mut archive = Archive::open(&dir.0, &order, Check::Sample).unwrap();
            assert!(
                matches!(archive.read_next(&rules).unwrap(),
                    Some(Record::Head(saved, saved_pin)) if saved == id && saved_pin == pin),
                "{name} {barrier:?}"
            );
            assert!(archive.read_next(&rules).unwrap().is_none());
        }
    }

    #[cfg(unix)]
    #[test]
    fn registration_repairs_missing_and_malformed_but_preserves_denied_bytes() {
        use std::os::unix::fs::PermissionsExt;

        let dir = Scratch::new();
        let (_, order) = archive_order(1);
        let mut archive = Archive::open(&dir.0, &order, Check::Sample).unwrap();
        let release = Release::new(
            1,
            0,
            [1; 32],
            nacre_store::Point {
                height: 7,
                model: [0; 32],
            },
        )
        .unwrap();
        let registered = [Registration {
            id: [2; 32],
            core_id: [0; 32],
            author: [0; 32],
            payer: [0; 32],
            hidden: [0; 32],
            expected: None,
            start: 0,
            landing: 0,
            height: 7,
            fee: 0,
            uses: 0,
        }];
        let path = archive.registration_path(release.block_id);
        assert!(!path.exists());
        assert_eq!(
            archive.registration_ids(release, &registered).unwrap(),
            [[2; 32]]
        );
        let saved = fs::read(&path).unwrap();
        assert_eq!(saved.len(), 72);

        fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
        let result = archive.registration_ids(release, &registered);
        assert!(
            matches!(result, Err(Failure::Io(error)) if error.kind() == ErrorKind::PermissionDenied)
        );
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(fs::read(&path).unwrap(), saved);

        fs::write(&path, &saved[..71]).unwrap();
        assert_eq!(
            archive.registration_ids(release, &registered).unwrap(),
            [[2; 32]]
        );
        assert_eq!(fs::read(&path).unwrap(), saved);
    }

    #[test]
    fn catalog_stream_settles_only_bytes_reached_before_failure() {
        struct Meter {
            bytes: usize,
            entries: usize,
        }
        impl CatalogReadBudget for Meter {
            fn limit(&mut self, max_bytes: usize) -> nacre_exam::Result<usize> {
                if self.entries == 0 {
                    return Err(self.exhausted());
                }
                Ok(max_bytes.min(self.bytes))
            }

            fn charge(&mut self, bytes: usize) -> nacre_exam::Result<()> {
                if self.limit(bytes)? < bytes {
                    return Err(self.exhausted());
                }
                self.bytes -= bytes;
                self.entries -= 1;
                Ok(())
            }

            fn settle(&mut self, reserved: usize, consumed: usize) {
                self.bytes += reserved - consumed;
                self.entries += usize::from(consumed == 0);
            }

            fn exhausted(&mut self) -> nacre_exam::Error {
                nacre_exam::Error::Storage("test read allowance".into())
            }
        }

        for (consumed, remaining, entries) in [(0, 9, 2), (3, 6, 1), (9, 0, 1)] {
            let mut budget = Meter {
                bytes: 9,
                entries: 2,
            };
            let result = metered_catalog_read(&b"test data"[..consumed], 9, &mut budget, |file| {
                io::copy(file, &mut io::sink()).map_err(catalog_io)?;
                Err::<(), _>(catalog_io(ErrorKind::PermissionDenied.into()))
            });
            assert!(
                matches!(result, Err(nacre_exam::Error::Text(nacre_text::Error::Io(error))) if error.kind() == ErrorKind::PermissionDenied)
            );
            assert_eq!((budget.bytes, budget.entries), (remaining, entries));
            println!(
                "reserved 9 bytes, reached {consumed} bytes: {remaining} bytes and {entries} entries remain"
            );
        }
    }

    #[test]
    fn win_archive_commit_record_bounds() {
        for (limit, label, check) in [
            (
                RECORD_BYTES,
                "record bytes",
                check_record_size as fn(u64) -> Result<()>,
            ),
            (u64::MAX - 1, "record sequence index", |value| {
                check_record_capacity(value, 0, 1)
            }),
        ] {
            for (value, expected) in [(limit - 1, true), (limit, true), (limit + 1, false)] {
                let observed = check(value).is_ok();
                println!("{label} {value}: expected {expected}, observed {observed}");
                assert_eq!(observed, expected);
            }
        }
        assert!(check_record_capacity(1 << 20, 64 << 30, 1).is_ok());
        assert!(check_record_capacity(1, u64::MAX - 1, 1).is_ok());
        assert!(check_record_capacity(1, u64::MAX, 1).is_err());
        for (width, expected) in [(19, false), (20, true), (21, false)] {
            let name = format!("{}1.nbe", "0".repeat(width - 1));
            let observed = record_number(&name).is_some();
            println!(
                "record name with {width} decimal digits: expected {expected}, observed {observed}"
            );
            assert_eq!(observed, expected);
        }
    }

    fn check_record_size(length: u64) -> Result<()> {
        check_record_capacity(1, 0, length)
    }

    #[test]
    fn win_archive_commit_cold_plan_bounds() {
        let limit = plan_row_limit();
        for (bond, count, room, expected) in [
            (0, 1, 16, false),
            (1, 1, 16, true),
            (2, 1, 16, true),
            (1, 0, 24, false),
            (1, 1, 24, true),
            (1, 2, 24, true),
            (1, limit - 1, (limit + 1) * 8, true),
            (1, limit, (limit + 1) * 8, true),
            (1, limit + 1, (limit + 1) * 8, false),
            (1, 2, 15, false),
            (1, 2, 16, true),
            (1, 2, 17, true),
            (1, u64::MAX, u64::MAX, false),
        ] {
            let observed = check_plan_count(bond, count, room).is_ok();
            println!(
                "cold plan {bond} bond units, {count} rows, {room} row bytes: expected {expected}, observed {observed}",
            );
            assert_eq!(observed, expected);
        }
    }

    #[test]
    fn win_archive_commit_catalog_prefix_and_tails() {
        use nacre_exam::ObjectKind;

        let dir = Scratch::new();
        let objects = dir.0.join("objects.v1");
        let marker = dir.0.join("length.v1");
        let first = b"catalog original";
        let key = ObjectKey::from_wire(ObjectKind::Blob, first);
        let mut disk = CatalogDisk::open(dir.0.clone(), true, false, StorageAllowance::UNLIMITED)
            .unwrap()
            .unwrap();
        disk.append(key, first).unwrap();
        let held = dir.0.join("held");
        let before = fs::metadata(&objects).unwrap();
        fs::rename(&objects, &held).unwrap();
        fs::copy(&held, &objects).unwrap();
        fs::OpenOptions::new()
            .write(true)
            .open(&objects)
            .unwrap()
            .set_times(fs::FileTimes::new().set_modified(before.modified().unwrap()))
            .unwrap();
        assert_eq!(fs::metadata(&objects).unwrap().len(), before.len());
        assert_eq!(
            fs::metadata(&objects).unwrap().modified().unwrap(),
            before.modified().unwrap()
        );
        open_read(&objects).unwrap();
        let swapped = disk.sync();
        println!(
            "swapped objects.v1 at {} bytes: expected refusal, observed {swapped:?}",
            disk.length
        );
        assert!(swapped.is_err());
        assert!(!marker.exists());
        fs::remove_file(&objects).unwrap();
        fs::rename(held, &objects).unwrap();
        disk.sync().unwrap();
        let committed = disk.committed;
        let mut meter = upgrade::StagingReads::default();
        assert_eq!(
            disk.read(key, 1024, &mut meter).unwrap().as_deref(),
            Some(first.as_slice())
        );

        assert!(disk.append_size(u64::MAX).is_err());
        drop(disk);

        let exact_marker = committed.to_le_bytes();
        for (length, expected) in [(7, false), (8, true), (9, false)] {
            let mut raw = exact_marker.to_vec();
            raw.resize(length, 0);
            write_mutable_fixture(&marker, &raw);
            let observed = read_catalog_marker(open_read(&marker)).is_ok();
            println!("marker length {length} bytes: expected {expected}, observed {observed}");
            assert_eq!(expected, observed);
        }
        write_mutable_fixture(&marker, &exact_marker);

        let original = fs::read(&objects).unwrap();
        for (length, expected) in [
            (committed - 1, false),
            (committed, true),
            (committed + 1, true),
        ] {
            let mut raw = original.clone();
            raw.resize(length as usize, 0xc3);
            write_mutable_fixture(&objects, &raw);
            let inspected =
                CatalogDisk::open(dir.0.clone(), false, true, StorageAllowance::UNLIMITED);
            println!(
                "catalog length {length} bytes, committed {committed}: expected {expected}, observed {}",
                inspected.is_ok()
            );
            assert_eq!(inspected.is_ok(), expected);
            assert_eq!(fs::metadata(&objects).unwrap().len(), length);
            drop(inspected);
            let recovered =
                CatalogDisk::open(dir.0.clone(), true, true, StorageAllowance::UNLIMITED);
            assert_eq!(recovered.is_ok(), expected);
            if expected {
                assert_eq!(fs::read(&objects).unwrap(), original);
                let mut disk = recovered.unwrap().unwrap();
                assert_eq!(
                    disk.read(key, 1024, &mut meter).unwrap().as_deref(),
                    Some(first.as_slice())
                );
            }
        }
    }

    fn archive_order(network: u32) -> (Rules, BlockHistory) {
        let rules = Rules::new(&nacre_rules::ParameterTable::private_tiny()).unwrap();
        let genesis = nacre_rules::Genesis {
            network: nacre_codec::Network::from_id(network).unwrap(),
            time_ms: 1_800_000_000_000,
            zero_model: [0; 32],
            initial_state: [0; 32],
            rules: [0; 32],
            parameters: rules.order.hash(),
            reward_table: [0; 32],
            pool: [0; 32],
            guards: [0; 32],
            tokenizer: [0; 32],
        };
        let order = BlockHistory::new(&genesis, &rules.order).unwrap();
        (rules, order)
    }

    struct Meter {
        bytes: u64,
        files: u64,
    }
    impl CatalogReadBudget for Meter {
        fn limit(&mut self, max_bytes: usize) -> nacre_exam::Result<usize> {
            Ok((max_bytes as u64).min(self.bytes) as usize)
        }
        fn charge(&mut self, bytes: usize) -> nacre_exam::Result<()> {
            if self.files == 0 || bytes as u64 > self.bytes {
                return Err(self.exhausted());
            }
            self.bytes -= bytes as u64;
            self.files -= 1;
            Ok(())
        }
        fn settle(&mut self, _: usize, _: usize) {}
        fn exhausted(&mut self) -> nacre_exam::Error {
            nacre_exam::Error::Storage("test meter".into())
        }
    }

    fn prior_read_demand(_chain: &Path, _number: u64) -> (u64, u64) {
        let row = inventory::INDEX_HEADER_BYTES + inventory::ROW_BYTES;
        #[cfg(not(windows))]
        return (row, 1);
        #[cfg(windows)]
        {
            let mut meter = Meter {
                bytes: u64::MAX,
                files: u64::MAX,
            };
            windows::open_inventory_file(
                _chain,
                &Inventory::prior_name(_number),
                |size| size == row,
                &mut Some(&mut meter),
                &mut 0,
            )
            .unwrap()
            .unwrap();
            (u64::MAX - meter.bytes + row, u64::MAX - meter.files + 1)
        }
    }

    #[cfg(not(windows))]
    #[test]
    fn archive_inspection_meters_both_committed_record_passes() {
        let (_, order) = archive_order(1);
        let dir = Scratch::new();
        let mut writer = Archive::open(&dir.0, &order, Check::All).unwrap();
        let pin = (0, order.genesis_id());
        writer.head([1; 32], pin, &capacity::Host).unwrap();
        drop(writer);

        let bytes = record_size(&record_path(&dir.0.join("chain"), 1)).unwrap();
        let (mut reader, _) = Archive::inspect(&dir.0, &order, Some(u128::MAX)).unwrap();
        let mut budget = InspectionReadBudget::with_bytes(bytes);
        assert!(matches!(
            reader.read_next_with_reads(&mut Some(&mut budget)),
            Err(Failure::StagingCapacity(INSPECTION_READ_CAPACITY))
        ));
        let mut budget = InspectionReadBudget::with_bytes(2 * bytes);
        assert!(matches!(
            reader.read_next_with_reads(&mut Some(&mut budget)).unwrap(),
            Some(Record::Head(id, saved_pin)) if id == [1; 32] && saved_pin == pin
        ));
        assert_eq!(budget.remaining(), 0);
    }

    #[test]
    fn archive_retains_a_version_seven_rowless_record_under_its_original_id() {
        use crate::{BlockVersion, HeaderEnvelope};

        let (_, order) = archive_order(1);
        let dir = Scratch::new();
        let mut writer = Archive::open(&dir.0, &order, Check::All).unwrap();
        let body = vec![7, 0, 0, 0, 0, 0, 0];
        let mut header = header();
        header.body_id = h(HashContext::BlockBody, &body);
        let prepared_id = header.id();
        let height = header.height;
        let envelope = HeaderEnvelope::new(BlockVersion::Active, header);
        let id = envelope.id();
        let input = BlockInput {
            header: envelope.encode_to_vec(),
            body,
            payloads: BTreeMap::new(),
        };
        let summary = RegistrationSummary::checked(height, id, &[]);
        let location = writer
            .block(&input, None, summary, &[], &capacity::Host, || Ok(()))
            .unwrap();
        drop(writer);

        let (mut reader, _) = Archive::inspect(&dir.0, &order, Some(u128::MAX)).unwrap();
        let (record, observed, _) = reader
            .read_next_located_with_reads(&mut None)
            .unwrap()
            .unwrap();
        assert!(observed == location);
        assert!(matches!(record, Record::Block(saved, None, Some(value))
            if saved.header == input.header && value == summary));
        reader.accept_replayed(observed).unwrap();
        let chain = dir.0.join("chain");
        assert_eq!(
            load_input(&chain, &id, location).unwrap().header,
            input.header
        );
        assert_eq!(load_body(&chain, &id, location).unwrap(), input.body);
        assert!(matches!(
            load_input(&chain, &prepared_id, location),
            Err(Failure::Pending)
        ));

        let prefix = JournalPrefix::capture(&dir.0, Some(u128::MAX)).unwrap();
        capacity_records(
            &dir.0,
            &prefix,
            capacity::MemoryAllowance::new(Some(u128::MAX)),
            &std::cell::Cell::new(0),
            |record, _| {
                assert!(matches!(record, CapacityRecord::Input {
                    header: Some(header), registrations: Some(estimate), ..
                } if header.id() == id && estimate.checked == Some(summary)));
                Ok(())
            },
        )
        .unwrap();
    }

    // Planning reads a sealed record's content as replay does. Content that
    // ends inside the checked summary or the body prefix plans the unchecked
    // registration bound whatever the seal bytes are, never `Pending`.
    #[cfg(not(windows))]
    #[test]
    fn short_sealed_registration_record_plans_the_unchecked_bound() {
        let (_, order) = archive_order(1);
        for tx_count in [0, 1] {
            let dir = Scratch::new();
            let chain = dir.0.join("chain");
            let registrations = dir.0.join(REGISTRATION_DIR);
            // Two candidates exactly fill the body after version and count.
            let mut body = vec![6, 0, 2];
            body.resize(3 + 2 * MIN_REGISTRATION_BYTES as usize, 0);
            let mut header = header();
            header.tx_count = tx_count;
            header.body_id = h(HashContext::BlockBody, &body);
            let id = header.id();
            let input = BlockInput {
                header: header.encode_to_vec(),
                body,
                payloads: BTreeMap::new(),
            };
            // An intact index file for the checked summary.
            let mut index = header.height.to_le_bytes().to_vec();
            index.extend(id);
            index.extend([7; 32]);
            index.extend([8; 32]);
            let mut digest = registration_hasher();
            digest.update(&index);
            let summary = RegistrationSummary {
                count: 2,
                digest: digest.finalize(),
            };
            let mut writer = Archive::open(&dir.0, &order, Check::All).unwrap();
            let location = writer
                .block(&input, None, summary, &[], &capacity::Host, || Ok(()))
                .unwrap();
            drop(writer);
            fs::write(registration_path(&registrations, id), &index).unwrap();
            let number = location.number;
            let path = record_path(&chain, number);
            let raw = fs::read(&path).unwrap();
            let intact = &raw[..raw.len() - SEAL_BYTES as usize];

            // Seal `content` for its slot with a matching inventory row, then
            // replace the seal by `seal` of the correct one. Capture checks
            // only the row's length.
            let write = |content: &[u8], seal: fn(Hash) -> Hash| {
                let mut digest = record_digest(number);
                digest.update(content);
                let digest = digest.finalize();
                let mut record = content.to_vec();
                record.extend(digest);
                fs::write(&path, &record).unwrap();
                let row = fingerprint_record(&path, number, true).unwrap();
                let mut rows = File::options()
                    .write(true)
                    .open(chain.join(inventory::INDEX))
                    .unwrap();
                Inventory::write_row(&mut rows, row).unwrap();
                record.truncate(content.len());
                record.extend(seal(digest));
                fs::write(&path, &record).unwrap();
            };
            // (file, body, candidates, checked, planned rebuild bytes)
            let plan = || {
                let prefix = JournalPrefix::capture(&dir.0, Some(u128::MAX)).unwrap();
                assert!(prefix.complete());
                let mut planned = None;
                capacity_records(
                    &dir.0,
                    &prefix,
                    capacity::MemoryAllowance::new(Some(u128::MAX)),
                    &std::cell::Cell::new(0),
                    |record, _| {
                        let CapacityRecord::Input {
                            file,
                            body,
                            header: Some(observed),
                            registrations: Some(estimate),
                            ..
                        } = record
                        else {
                            panic!("expected a planned block input");
                        };
                        assert_eq!(observed.id(), id);
                        let rebuild = registration_rebuild(&registrations, id, estimate).unwrap();
                        planned = Some((
                            file,
                            body,
                            estimate.candidates,
                            estimate.checked.is_some(),
                            rebuild,
                        ));
                        Ok(())
                    },
                )
                .unwrap();
                planned.unwrap()
            };
            let seals: [fn(Hash) -> Hash; 4] = [
                |seal| seal,
                |seal| seal.map(|byte| !byte),
                |_| [0; 32],
                |_| [0xff; 32],
            ];

            write(intact, seals[0]);
            assert_eq!(
                plan(),
                (raw.len() as u64, input.body.len() as u64, 2, true, None),
                "intact, {tx_count} transactions"
            );

            let mut reader = Reader::new(&intact[1..]);
            let header_bytes = VarU64::decode(&mut reader).unwrap().0 as usize;
            let summary_at = intact.len() - reader.remaining() + header_bytes;
            let body_at = summary_at + REGISTRATION_SUMMARY_BYTES as usize;
            let mut reader = Reader::new(&intact[body_at..]);
            assert_eq!(
                VarU64::decode(&mut reader).unwrap().0,
                input.body.len() as u64
            );
            let body_start = intact.len() - reader.remaining();
            for cut in summary_at..body_start + 2 + 10 {
                // The body length is the content's until its varint is
                // complete. Every cut plans the same unchecked rebuild.
                let body = if cut < body_start {
                    cut as u64
                } else {
                    input.body.len() as u64
                };
                let conservative = (
                    (cut + SEAL_BYTES as usize) as u64,
                    body,
                    2,
                    false,
                    registration_length(2),
                );
                for (variant, seal) in seals.into_iter().enumerate() {
                    write(&intact[..cut], seal);
                    assert_eq!(
                        plan(),
                        conservative,
                        "cut at {cut}, seal variant {variant}, {tx_count} transactions"
                    );
                }
            }

            // A zero inserted after a complete summary shifts the body
            // framing: an empty body without candidates, so no rebuild.
            let mut shifted = intact.to_vec();
            shifted.insert(body_at, 0);
            for (variant, seal) in seals.into_iter().enumerate() {
                write(&shifted, seal);
                assert_eq!(
                    plan(),
                    (raw.len() as u64 + 1, 0, 0, false, None),
                    "shifted, seal variant {variant}, {tx_count} transactions"
                );
            }
        }
    }

    #[test]
    fn retained_load_meters_the_current_record_and_each_earlier_copy() {
        use super::super::retained::RetainedInputs;

        let (_, order) = archive_order(1);
        let dir = Scratch::new();
        let mut writer = Archive::open(&dir.0, &order, Check::All).unwrap();
        let body = vec![6, 0, 0, 0, 0, 0, 0];
        let mut header = header();
        header.item_count = 2 * crate::wire::ROWS_PER_COMPARISON;
        header.body_id = h(HashContext::BlockBody, &body);
        let id = header.id();
        let mut inputs = RetainedInputs::default();
        inputs.bind_directory(dir.0.join("chain"));
        let mut selected = BTreeMap::new();
        let mut locations = Vec::new();
        for raw in [vec![1], vec![2]] {
            let key = h(HashContext::EditPayload, &raw);
            let input = BlockInput {
                header: header.encode_to_vec(),
                body: body.clone(),
                payloads: [(key, raw)].into(),
            };
            let location = writer.sibling(&input, &[], &capacity::Host).unwrap();
            selected.insert(key, location);
            let repair = RepairInput {
                location,
                checked: None,
                payloads: Some(vec![key]),
                proof: None,
                models: Some(vec![]),
            };
            inputs.insert(id, repair, Some(selected.clone()));
            locations.push(location);
        }
        let [earlier, current] = locations.as_slice() else {
            unreachable!()
        };
        assert_eq!(current.bytes, earlier.bytes);
        let total = earlier.bytes + current.bytes;
        for bytes in [current.bytes - 1, total - 1, total] {
            let mut budget = InspectionReadBudget::with_bytes(bytes);
            let loaded = inputs.load_with_reads(&id, Some(&InspectionReads::new(&mut budget)));
            if bytes == total {
                assert_eq!(loaded.unwrap().payloads.len(), 2);
                assert_eq!(budget.remaining(), 0);
            } else {
                assert!(matches!(
                    loaded,
                    Err(Failure::StagingCapacity(INSPECTION_READ_CAPACITY))
                ));
                assert_eq!(budget.remaining(), u128::from(earlier.bytes - 1));
            }
            assert!(!inputs.has_missing());
        }
        let mut budget = InspectionReadBudget::with_bytes(total - 1);
        assert!(matches!(
            inputs.verify_with_reads(&id, Some(&InspectionReads::new(&mut budget))),
            Err(Failure::StagingCapacity(INSPECTION_READ_CAPACITY))
        ));
        assert_eq!(budget.remaining(), u128::from(earlier.bytes - 1));
        assert!(!inputs.has_missing());
    }

    #[test]
    fn archive_inspection_meters_trusted_legacy_row() {
        let dir = Scratch::new();
        let (_, order) = archive_order(1);
        let chain = dir.0.join("chain");
        private_dir(&chain).unwrap();
        let identity = Archive::identity(&order, Check::All);
        write_inspection_fixture(&record_path(&chain, 0), &[LEGACY_MAGIC, &identity].concat());
        let pin = (0, order.genesis_id());
        let head = Archive::head_bytes([1; 32], pin);
        write_inspection_fixture(&record_path(&chain, 1), &head);
        trust_legacy_fixture_slot(&dir.0, &identity, 1);

        let record_bytes = head.len() as u64;
        let (row_bytes, _) = prior_read_demand(&chain, 1);
        for allowance in [
            record_bytes,
            record_bytes + row_bytes - 1,
            record_bytes + row_bytes,
        ] {
            let (mut inspected, _) = Archive::inspect(&dir.0, &order, Some(u128::MAX)).unwrap();
            let mut budget = InspectionReadBudget::with_bytes(allowance);
            let record = inspected.read_next_with_reads(&mut Some(&mut budget));
            if allowance < record_bytes + row_bytes {
                assert!(matches!(
                    record,
                    Err(Failure::StagingCapacity(INSPECTION_READ_CAPACITY))
                ));
            } else {
                assert!(matches!(
                    record.unwrap(),
                    Some(Record::Head(id, saved_pin)) if id == [1; 32] && saved_pin == pin
                ));
                assert_eq!(budget.remaining(), 0);
            }
        }
    }

    #[test]
    fn archive_metered_inspection_charges_measured_journal_lengths() {
        let (_, order) = archive_order(1);
        let dir = Scratch::new();
        let chain = dir.0.join("chain");
        private_dir(&chain).unwrap();
        // This fixture uses the legacy identity format.
        let identity = [LEGACY_MAGIC, &Archive::identity(&order, Check::All)].concat();
        write_inspection_fixture(&chain.join("00000000000000000000.nbe"), &identity);
        let pin = (0, order.genesis_id());
        for (next, id) in [(1, [7; 32]), (2, [8; 32])] {
            let mut raw = vec![3];
            id.encode(&mut raw);
            pin.0.encode(&mut raw);
            pin.1.encode(&mut raw);
            write_inspection_fixture(&chain.join(format!("{next:020}.nbe")), &raw);
            trust_legacy_fixture_slot(&dir.0, &identity[LEGACY_MAGIC.len()..], next);
        }
        let lengths = [0, 1, 2].map(|index| {
            fs::metadata(chain.join(format!("{index:020}.nbe")))
                .unwrap()
                .len()
        });
        let (first_bytes, first_reads) = prior_read_demand(&chain, 1);
        let (second_bytes, second_reads) = prior_read_demand(&chain, 2);
        let bytes = 2 * lengths[0] + lengths[1] + lengths[2] + first_bytes + second_bytes;
        let files = 4 + first_reads + second_reads;
        for (label, demand) in [("bytes", bytes), ("files", files)] {
            for offset in [-1, 0, 1] {
                let allowance = demand.checked_add_signed(offset).unwrap();
                let mut meter = if label == "bytes" {
                    Meter {
                        bytes: allowance,
                        files,
                    }
                } else {
                    Meter {
                        bytes,
                        files: allowance,
                    }
                };
                let result = (|| {
                    let mut reads: Option<&mut dyn CatalogReadBudget> = Some(&mut meter);
                    let splits = Archive::selected_rejections_with_reads(
                        &dir.0,
                        order.genesis_id(),
                        &mut reads,
                    )?;
                    assert!(splits.is_empty());
                    let (mut inspected, mode) =
                        Archive::inspect_with_reads(&dir.0, &order, Some(u128::MAX), &mut reads)?;
                    assert_eq!(mode, Check::All);
                    for id in [[7; 32], [8; 32]] {
                        assert!(matches!(
                            inspected.read_next_with_reads(&mut reads)?,
                            Some(Record::Head(head, saved)) if head == id && saved == pin
                        ));
                    }
                    assert!(inspected.read_next_with_reads(&mut reads)?.is_none());
                    Ok::<_, Failure>(())
                })();
                if offset < 0 {
                    assert!(
                        matches!(
                            result,
                            Err(Failure::StagingCapacity(INSPECTION_READ_CAPACITY))
                        ),
                        "{label}"
                    );
                } else {
                    result.unwrap();
                    assert_eq!(
                        (meter.bytes, meter.files),
                        if label == "bytes" {
                            (offset as u64, 0)
                        } else {
                            (0, offset as u64)
                        }
                    );
                }
            }
        }
    }

    #[test]
    fn inspection_charges_saved_plan_and_record_payload_before_reading() {
        let (_, order) = archive_order(1);
        let dir = Scratch::new();
        let chain = dir.0.join("chain");
        private_dir(&chain).unwrap();
        // This fixture uses the legacy identity format.
        write_inspection_fixture(
            &chain.join("00000000000000000000.nbe"),
            &[LEGACY_MAGIC, &Archive::identity(&order, Check::All)].concat(),
        );
        let header = BlockHeader {
            network: 1,
            fork: 0,
            genesis: order.genesis_id(),
            height: 1,
            parent: order.genesis_id(),
            time_ms: 0,
            work: 0,
            producer: [0; 32],
            rules: [0; 32],
            parameters: [0; 32],
            pool: [0; 32],
            guards: [0; 32],
            model: [0; 32],
            state: [0; 32],
            tx_count: 0,
            tx_root: [0; 32],
            witness_root: [0; 32],
            receipt_root: [0; 32],
            item_count: crate::wire::ROWS_PER_COMPARISON,
            item_root: [0; 32],
            gain: 0,
            last_target: 0,
            improvements: 0,
            // The reader checks the body against its header.
            body_id: h(HashContext::BlockBody, b"body"),
            package_bytes: 32,
            part_root: [0; 32],
            bond: 0,
            score_auth: None,
            nonce: 0,
        };
        let payload = b"saved payload";
        let payload_id = h(HashContext::EditPayload, payload);
        let mut record = vec![1];
        write_blob(&mut record, &header.encode_to_vec()).unwrap();
        write_blob(&mut record, b"body").unwrap();
        VarU64(1).encode(&mut record);
        payload_id.encode(&mut record);
        write_blob(&mut record, payload).unwrap();
        write_blob(&mut record, &[]).unwrap();
        let record_path = chain.join("00000000000000000001.nbe");
        write_inspection_fixture(&record_path, &record);
        trust_legacy_fixture_slot(&dir.0, &Archive::identity(&order, Check::All), 1);
        let (archive, _) = Archive::inspect(&dir.0, &order, Some(u128::MAX)).unwrap();
        let plan_path = archive.plan_path(&header);
        let mut plan = vec![BOUND_SAMPLE];
        header.id().encode(&mut plan);
        plan.push(0);
        write_inspection_fixture(&plan_path, &plan);
        let (prior_bytes, prior_reads) = prior_read_demand(&chain, 1);
        let record_bytes = fs::metadata(record_path).unwrap().len() + prior_bytes;
        let plan_bytes = fs::metadata(plan_path).unwrap().len();
        for offset in [-1, 0, 1] {
            let (mut archive, _) = Archive::inspect(&dir.0, &order, Some(u128::MAX)).unwrap();
            let mut record_meter = Meter {
                bytes: record_bytes.checked_add_signed(offset).unwrap(),
                files: 1 + prior_reads,
            };
            let mut plan_meter = Meter {
                bytes: plan_bytes.checked_add_signed(offset).unwrap(),
                files: 1,
            };
            let record = archive.read_next_with_reads(&mut Some(&mut record_meter));
            let plan = archive.read_plan_with_reads(&header, &mut Some(&mut plan_meter));
            if offset < 0 {
                assert!(matches!(
                    record,
                    Err(Failure::StagingCapacity(INSPECTION_READ_CAPACITY))
                ));
                assert!(matches!(
                    plan,
                    Err(Failure::StagingCapacity(INSPECTION_READ_CAPACITY))
                ));
                assert_eq!(archive.next, 1);
            } else {
                let Some(Record::Block(input, None, _)) = record.unwrap() else {
                    panic!("expected a block record");
                };
                assert_eq!(input.payloads[&payload_id], payload);
                assert!(matches!(plan.unwrap(), Some(CheckPlan::All)));
                assert_eq!(record_meter.bytes, offset as u64);
                assert_eq!(plan_meter.bytes, offset as u64);
            }
        }
    }

    #[test]
    fn replay_catalog_charges_payload_copies() {
        let wire = b"retained catalog payload";
        let key = ObjectKey::from_wire(nacre_exam::ObjectKind::Blob, wire);
        let offline = |_, _| panic!("the copy is in the archive");
        for legacy in [false, true] {
            let dir = Scratch::new();
            if legacy {
                let upgrades = dir.0.join("upgrades");
                private_dir(&upgrades).unwrap();
                let id: String = key.id.iter().map(|b| format!("{b:02x}")).collect();
                write_inspection_fixture(&upgrades.join(format!("{}-{id}", key.kind as u8)), wire);
            } else {
                let exam = dir.0.join("exam");
                private_dir(&exam).unwrap();
                let mut disk = CatalogDisk::open(exam, true, false, StorageAllowance::UNLIMITED)
                    .unwrap()
                    .unwrap();
                disk.append(key, wire).unwrap();
                disk.sync().unwrap();
            }
            let mut catalog = CatalogArchive::new_with_allowance(
                &dir.0,
                offline,
                false,
                false,
                StorageAllowance::UNLIMITED,
            )
            .unwrap();
            for offset in [-1, 0, 1] {
                for stage in [false, true] {
                    let mut budget = InspectionReadBudget::with_bytes(
                        (wire.len() as u64).checked_add_signed(offset).unwrap(),
                    );
                    let meter = InspectionReads::new(&mut budget);
                    let mut source = ReplayCatalog {
                        source: &mut catalog,
                        reads: Some(meter.clone()),
                    };
                    let result = if stage {
                        source
                            .stage_copy_metered(
                                key,
                                wire.len(),
                                &mut upgrade::StagingReads::default(),
                            )
                            .map(|copy| copy.map(|copy| copy.raw().unwrap().to_vec()))
                    } else {
                        source.fetch(key, wire.len())
                    };
                    if offset < 0 {
                        assert!(result.is_err());
                        assert!(matches!(
                            meter.check(),
                            Err(Failure::StagingCapacity(INSPECTION_READ_CAPACITY))
                        ));
                    } else {
                        assert_eq!(result.unwrap().as_deref(), Some(wire.as_slice()));
                        assert!(meter.check().is_ok());
                        drop(source);
                        drop(meter);
                        assert_eq!(budget.remaining(), offset as u128);
                    }
                }
            }
        }
    }

    #[test]
    fn win_archive_identity_matches_length_and_every_byte() {
        let expected = vec![b'a'; 8193];
        let length = expected.len() as u64;
        assert!(identity_matches(&expected, expected.as_slice(), length).unwrap());
        for width in [length - 1, length + 1] {
            assert!(!identity_matches(&expected, std::io::empty(), width).unwrap());
        }
        let mut different = expected.clone();
        different[8192] = b'b';
        assert!(!identity_matches(&expected, different.as_slice(), length).unwrap());
        let error = identity_matches(&expected, &expected[..8192], length).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);
    }

    #[cfg(windows)]
    #[test]
    fn win_archive_pending_identity_requires_matching_network() {
        use nacre_host::windows::commit::{Barrier, Operation};

        fn interrupt(
            directory: &windows::Directory,
            target: &windows::Name,
            payload: &[u8],
            at: Barrier,
        ) {
            let mut journal = windows::journal(directory, target, |_| true).unwrap();
            let error = journal
                .commit(
                    payload,
                    payload.len() as u64,
                    false,
                    |_| Ok(()),
                    &mut |cut| {
                        if cut == at {
                            Err(std::io::ErrorKind::Interrupted.into())
                        } else {
                            Ok(())
                        }
                    },
                )
                .unwrap_err();
            assert!(error.recovery_required);
        }

        fn snapshot(path: &Path) -> Vec<(PathBuf, Option<Vec<u8>>)> {
            let mut entries = Vec::new();
            for entry in fs::read_dir(path).unwrap() {
                let entry = entry.unwrap();
                let path = entry.path();
                if entry.file_type().unwrap().is_dir() {
                    entries.extend(snapshot(&path));
                    entries.push((path, None));
                } else {
                    let bytes = fs::read(&path).unwrap();
                    entries.push((path, Some(bytes)));
                }
            }
            entries.sort();
            entries
        }

        let (_, expected) = archive_order(1);
        let (_, foreign) = archive_order(2);
        let mut other_split = expected.clone();
        other_split.splits = vec![Rejection {
            activation: 2,
            proposal: [1; 32],
            parent: [2; 32],
            digest: [3; 32],
            artifact: None,
        }]
        .into();
        // Record zero uses the current identity format. It is published only
        // after the empty commit inventory (`initialize`).
        let content = Archive::identity(&expected, Check::Sample);
        let payload = Archive::sealed_identity(1, &content);
        let empty = Inventory::new(inventory::binding(&content), 0);
        let mut index = Vec::new();
        empty.write_header(&mut index).unwrap();
        for (visible, cut) in [
            (None, Barrier::Before(Operation::Rename)),
            (Some(&payload[..1]), Barrier::After(Operation::Rename)),
            (Some(payload.as_slice()), Barrier::After(Operation::Rename)),
            (
                Some(&payload[..1]),
                Barrier::Before(Operation::FlushCompletion),
            ),
        ] {
            for (order, mode, matches) in [
                (&expected, Check::Sample, true),
                (&foreign, Check::Sample, false),
                (&expected, Check::All, false),
                (&other_split, Check::Sample, false),
            ] {
                let dir = Scratch::new();
                let chain = dir.0.join("chain");
                let directory = windows::private_directory(&chain).unwrap();
                drop(
                    windows::Lease::try_acquire(
                        &directory,
                        &windows::Name::text("writer").unwrap(),
                        windows::Mode::Exclusive,
                    )
                    .unwrap()
                    .unwrap(),
                );
                for (name, bytes) in [
                    (inventory::INDEX, index.as_slice()),
                    (inventory::END, empty.end_bytes().as_slice()),
                ] {
                    windows::replace_bytes(
                        &directory,
                        &windows::Name::text(name).unwrap(),
                        bytes,
                        |_| true,
                        &mut |_| Ok(()),
                    )
                    .unwrap();
                }
                let target = windows::Name::text("00000000000000000000.nbe").unwrap();
                let path = chain.join(target.to_os_string());
                interrupt(&directory, &target, &payload, cut);
                let before = directory.probe(&target).unwrap();
                assert_eq!(before.is_some(), visible.is_some());
                if visible == Some(&payload[..1]) {
                    write_mutable_fixture(&path, &payload[..1]);
                    assert_eq!(
                        directory.probe(&target).unwrap().unwrap().identity,
                        before.unwrap().identity
                    );
                }
                let before = snapshot(&chain);
                for _ in 0..2 {
                    let reopened = Archive::open(&dir.0, order, mode);
                    if matches {
                        drop(reopened.unwrap());
                        assert_eq!(fs::read(&path).unwrap(), payload);
                    } else {
                        assert!(matches!(
                            reopened,
                            Err(Failure::Invalid("archive network or split"))
                        ));
                        assert_eq!(snapshot(&chain), before);
                    }
                }
            }
        }
    }

    #[cfg(windows)]
    #[test]
    fn win_archive_catalog_inspection_rejects_restored_boundary() {
        let dir = Scratch::new();
        let marker = dir.0.join("length.v1");
        let objects = dir.0.join("objects.v1");
        let mut disk = CatalogDisk::open(dir.0.clone(), true, false, StorageAllowance::UNLIMITED)
            .unwrap()
            .unwrap();
        for raw in [b"first".as_slice(), b"second"] {
            disk.append(ObjectKey::from_wire(nacre_exam::ObjectKind::Blob, raw), raw)
                .unwrap();
            disk.sync().unwrap();
        }
        let length = disk.committed;
        drop(disk);
        let earlier = (CATALOG_HEADER + 5).to_le_bytes();
        write_mutable_fixture(&marker, &earlier);
        assert!(
            CatalogDisk::open(dir.0.clone(), false, true, StorageAllowance::UNLIMITED).is_err()
        );
        assert_eq!(fs::read(&marker).unwrap(), earlier);
        assert_eq!(fs::metadata(objects).unwrap().len(), length);
        assert!(CatalogDisk::open(dir.0.clone(), true, true, StorageAllowance::UNLIMITED).is_err());
    }

    #[test]
    fn archive_allowances_follow_measured_storage() {
        let raw = b"catalog object";
        let record = CATALOG_HEADER + raw.len() as u64;
        let key = ObjectKey::from_wire(nacre_exam::ObjectKind::Blob, raw);
        let document = b"stage payload";
        let staged = h(HashContext::UpgradeSpec, document);
        let second_document = b"other payload";
        let second_staged = h(HashContext::UpgradeSpec, second_document);
        for entries in [1, 2] {
            let dir = Scratch::new();
            let free = nacre_store::available_disk_bytes(&dir.0).unwrap().unwrap();
            let bytes = u64::try_from(free.min(u128::from(record * entries))).unwrap();
            assert_eq!(
                bytes,
                record * entries,
                "test volume lacks room for the catalog fixture"
            );
            let allowance = StorageAllowance { bytes, entries };
            let mut catalog = CatalogDisk::open(dir.0.clone(), true, false, allowance)
                .unwrap()
                .unwrap();
            let upgrades = upgrade::Objects::open_with_allowance(&dir.0, allowance).unwrap();
            catalog.append(key, raw).unwrap();
            upgrades.put(43, staged, document).unwrap();
            let append = catalog.append(key, raw);
            let save = upgrades.put(43, second_staged, second_document);
            if entries == 1 {
                assert!(matches!(
                    append,
                    Err(Failure::StagingCapacity("catalog archive storage"))
                ));
                assert!(matches!(
                    save,
                    Err(Failure::StagingCapacity("upgrade staging allowance"))
                ));
            } else {
                append.unwrap();
                save.unwrap();
            }
            catalog.sync().unwrap();
            assert_eq!(catalog.length, bytes);
            assert_eq!(catalog.count, entries);
            let upgrade_usage = (document.len() as u64 * entries, entries);
            assert_eq!(upgrades.usage(), upgrade_usage);
            drop((catalog, upgrades));

            let no_growth = StorageAllowance {
                bytes: 0,
                entries: 0,
            };
            let mut reopened = CatalogDisk::open(dir.0.clone(), true, true, no_growth)
                .unwrap()
                .unwrap();
            assert_eq!(reopened.committed, bytes);
            assert_eq!(reopened.count, entries);
            let upgrades = upgrade::Objects::open_with_allowance(&dir.0, no_growth).unwrap();
            assert_eq!(upgrades.usage(), upgrade_usage);
            assert!(matches!(
                reopened.append(key, raw),
                Err(Failure::StagingCapacity("catalog archive storage"))
            ));
            reopened.sync().unwrap();
            let mut meter = upgrade::StagingReads::default();
            assert_eq!(
                reopened
                    .read(key, raw.len(), &mut meter)
                    .unwrap()
                    .as_deref(),
                Some(raw.as_slice())
            );
        }

        for (bytes, entries, admitted) in [
            (record - 1, 2, false),
            (record, 0, false),
            (record, 1, true),
            (record + 1, 2, true),
        ] {
            let dir = Scratch::new();
            let source = |_, _| Ok(Some(raw.to_vec()));
            let mut catalog = CatalogArchive::new_with_allowance(
                &dir.0,
                source,
                true,
                false,
                StorageAllowance { bytes, entries },
            )
            .unwrap();
            let result = catalog.fetch(key, raw.len());
            println!(
                "catalog demand {record} bytes and 1 entry, supply {bytes} bytes and {entries} entries: admitted={}",
                result.is_ok()
            );
            if admitted {
                assert_eq!(result.unwrap().as_deref(), Some(raw.as_slice()));
            } else {
                assert!(matches!(
                    result,
                    Err(nacre_exam::Error::Text(nacre_text::Error::Io(error)))
                        if matches!(error.get_ref().and_then(|error| error.downcast_ref::<Failure>()),
                            Some(Failure::StagingCapacity("catalog archive storage")))
                ));
            }
        }

        let dir = Scratch::new();
        let mut disk = CatalogDisk::open(dir.0.clone(), true, false, StorageAllowance::UNLIMITED)
            .unwrap()
            .unwrap();
        disk.length = 64 << 30;
        disk.count = 2_000_000;
        assert_eq!(disk.append_size(raw.len() as u64).unwrap(), record);
    }

    #[test]
    fn catalog_finishes_interrupted_boundary_before_a_second_append() {
        let dir = Scratch::new();
        let kind = nacre_exam::ObjectKind::Blob;
        let mut disk = CatalogDisk::open(dir.0.clone(), true, false, StorageAllowance::UNLIMITED)
            .unwrap()
            .unwrap();
        let first = b"first";
        let second = b"second";
        disk.append(ObjectKey::from_wire(kind, first), first)
            .unwrap();
        let boundary = disk.length;
        disk.sync().unwrap();
        // Namespace publication finished, but the writer never acknowledged it.
        disk.committed = 0;
        disk.publishing = Some(boundary);
        disk.append(ObjectKey::from_wire(kind, second), second)
            .unwrap();
        assert_eq!(disk.committed, boundary);
        disk.sync().unwrap();
        drop(disk);
        let reopened = CatalogDisk::open(dir.0.clone(), true, true, StorageAllowance::UNLIMITED)
            .unwrap()
            .unwrap();
        assert_eq!(reopened.count, 2);
    }

    #[test]
    fn win_archive_commit_catalog_short_write_can_retry() {
        use nacre_exam::ObjectKind;
        let dir = Scratch::new();
        let mut disk = CatalogDisk::open(dir.0.clone(), true, false, StorageAllowance::UNLIMITED)
            .unwrap()
            .unwrap();
        let raw = b"exact retry bytes";
        let key = ObjectKey::from_wire(ObjectKind::Blob, raw);
        let canceled: Result<()> = disk.write_object(key, raw.len() as u64, |file| {
            file.write_all(&raw[..raw.len() - 1])?;
            Err(io::Error::from(ErrorKind::Interrupted).into())
        });
        assert!(
            matches!(canceled, Err(Failure::Io(error)) if error.kind() == ErrorKind::Interrupted)
        );
        let short: Result<()> = disk.write_object(key, raw.len() as u64, |file| {
            Ok(file.write_all(&raw[..raw.len() - 1])?)
        });
        assert!(
            matches!(short, Err(Failure::Io(error)) if error.kind() == ErrorKind::UnexpectedEof)
        );
        let observed = fs::metadata(dir.0.join("objects.v1")).unwrap().len();
        println!(
            "canceled record with {} payload bytes of {}: expected 0 archive bytes, observed {observed}",
            raw.len() - 1,
            raw.len()
        );
        assert_eq!(observed, 0);
        assert_eq!(disk.length, 0);
        assert_eq!(disk.count, 0);
        disk.append(key, raw).unwrap();
        disk.sync().unwrap();
        let mut meter = upgrade::StagingReads::default();
        assert_eq!(
            disk.read(key, raw.len(), &mut meter).unwrap().as_deref(),
            Some(raw.as_slice())
        );
    }

    #[cfg(windows)]
    #[test]
    fn win_archive_catalog_marker_recovers_before_admission() {
        use nacre_host::windows::commit::{Barrier, Operation};

        let dir = Scratch::new();
        let (_, order) = archive_order(1);
        drop(Archive::open(&dir.0, &order, Check::Sample).unwrap());
        let exam = dir.0.join("exam");
        let raw = b"first catalog object";
        let key = ObjectKey::from_wire(nacre_exam::ObjectKind::Blob, raw);
        let mut disk = CatalogDisk::open(exam.clone(), true, false, StorageAllowance::UNLIMITED)
            .unwrap()
            .unwrap();
        disk.append(key, raw).unwrap();
        disk.open_objects(true).unwrap().flush_data().unwrap();
        let name = windows::Name::text("length.v1").unwrap();
        let mut journal = windows::journal(&disk.directory, &name, |size| size == 8).unwrap();
        let mut cut = |at| {
            if at == Barrier::After(Operation::FlushIntent) {
                Err(ErrorKind::Interrupted.into())
            } else {
                Ok(())
            }
        };
        let result = journal.commit(
            disk.length.to_le_bytes().as_slice(),
            8,
            false,
            |_| Ok(()),
            &mut cut,
        );
        assert!(result.unwrap_err().recovery_required);
        drop(journal);
        drop(disk);
        assert!(!exam.join("length.v1").exists());

        let (_, measured) = Archive::open_admitted(
            &dir.0,
            &order,
            Check::Sample,
            || Some(u128::MAX),
            &mut None,
            |_, _, _, _| catalog_capacity(&dir.0),
        )
        .unwrap();
        assert_eq!(measured, (1, 0));
    }

    /// An interruption after the `committed-end` and `length.v1` redo
    /// intents leaves both pending, so
    /// the read-only startup measurement waits. `recover_startup` finishes
    /// them under the writer lease once the committed identity names the
    /// genesis: the cut Head record is committed and replays.
    #[cfg(windows)]
    #[test]
    fn win_archive_startup_recovers_pending_redo_before_measurement() {
        use nacre_host::windows::commit::{Barrier, Operation};

        let dir = Scratch::new();
        let (rules, order) = archive_order(1);
        let pin = (0, order.genesis_id());
        let mut archive = Archive::open(&dir.0, &order, Check::Sample).unwrap();
        WINDOWS_BARRIERS.with_borrow_mut(|current| {
            *current = WindowsBarriers {
                fail_on: Some((inventory::END, Barrier::After(Operation::FlushIntent))),
                ..WindowsBarriers::default()
            };
        });
        let cut = archive.head([1; 32], pin, &capacity::Host);
        WINDOWS_BARRIERS.with_borrow_mut(std::mem::take);
        assert!(cut.is_err());
        drop(archive);
        let exam = dir.0.join("exam");
        let raw = b"first catalog object";
        let key = ObjectKey::from_wire(nacre_exam::ObjectKind::Blob, raw);
        let mut disk = CatalogDisk::open(exam.clone(), true, false, StorageAllowance::UNLIMITED)
            .unwrap()
            .unwrap();
        disk.append(key, raw).unwrap();
        disk.open_objects(true).unwrap().flush_data().unwrap();
        let name = windows::Name::text("length.v1").unwrap();
        let mut journal = windows::journal(&disk.directory, &name, |size| size == 8).unwrap();
        let result = journal.commit(
            disk.length.to_le_bytes().as_slice(),
            8,
            false,
            |_| Ok(()),
            &mut |at| {
                if at == Barrier::After(Operation::FlushIntent) {
                    Err(ErrorKind::Interrupted.into())
                } else {
                    Ok(())
                }
            },
        );
        assert!(result.unwrap_err().recovery_required);
        drop(journal);
        drop(disk);
        let pending = |dir: &Path| {
            matches!(
                JournalPrefix::inspect(dir, Some(u128::MAX)),
                Err(Failure::Pending)
            ) && matches!(catalog_capacity(dir), Err(Failure::Pending))
        };
        assert!(pending(&dir.0));

        assert!(matches!(
            Archive::recover_startup(&dir.0, [9; 32], Some(u128::MAX)),
            Err(Failure::WrongBranch)
        ));
        assert!(pending(&dir.0));
        Archive::recover_startup(&dir.0, order.genesis_id(), Some(u128::MAX)).unwrap();
        assert!(
            JournalPrefix::inspect(&dir.0, Some(u128::MAX))
                .unwrap()
                .complete()
        );
        assert_eq!(catalog_capacity(&dir.0).unwrap(), (1, 0));
        // `next` is the replay cursor after an open; the committed end is the
        // inventory's.
        let mut archive = Archive::open(&dir.0, &order, Check::Sample).unwrap();
        assert_eq!(archive.inventory.unwrap().last, 1);
        assert!(matches!(
            archive.read_next(&rules).unwrap(),
            Some(Record::Head(saved, saved_pin)) if saved == [1; 32] && saved_pin == pin
        ));
        assert!(archive.read_next(&rules).unwrap().is_none());
        assert_eq!(archive.next, 2);
    }

    #[cfg(windows)]
    #[test]
    fn win_archive_commit_catalog_redo_length() {
        use nacre_exam::ObjectKind;
        use nacre_host::windows::commit::{Barrier, Operation};

        let earlier = b"earlier catalog object";
        let later = b"later catalog object";
        let first = ObjectKey::from_wire(ObjectKind::Blob, earlier);
        let second = ObjectKey::from_wire(ObjectKind::Blob, later);
        for established in [false, true] {
            for (cut, redo) in [
                (Barrier::Before(Operation::WriteIntent), false),
                (Barrier::After(Operation::FlushIntent), true),
                (Barrier::After(Operation::Rename), true),
                (Barrier::After(Operation::FlushCompletion), true),
            ] {
                let dir = Scratch::new();
                let mut disk =
                    CatalogDisk::open(dir.0.clone(), true, false, StorageAllowance::UNLIMITED)
                        .unwrap()
                        .unwrap();
                if established {
                    disk.append(first, earlier).unwrap();
                    disk.sync().unwrap();
                }
                let previous = disk.committed;
                disk.append(second, later).unwrap();
                let objects = disk.open_objects(true).unwrap();
                objects.flush_data().unwrap();
                let next = disk.length;
                let name = windows::Name::text("length.v1").unwrap();
                let mut journal =
                    windows::journal(&disk.directory, &name, |size| size == 8).unwrap();
                let result = journal.commit(
                    next.to_le_bytes().as_slice(),
                    8,
                    false,
                    |_| Ok(()),
                    &mut |at| {
                        if at == cut {
                            Err(std::io::ErrorKind::Interrupted.into())
                        } else {
                            Ok(())
                        }
                    },
                );
                assert_eq!(result.unwrap_err().recovery_required, redo);
                drop(journal);
                drop(objects);
                drop(disk);

                for restart in 1..=2 {
                    let mut disk = CatalogDisk::open(
                        dir.0.clone(),
                        true,
                        established,
                        StorageAllowance::UNLIMITED,
                    )
                    .unwrap()
                    .unwrap();
                    let expected = if redo { next } else { previous };
                    let observed = fs::metadata(dir.0.join("objects.v1")).unwrap().len();
                    println!(
                        "catalog length at {cut:?}, initial {previous} bytes, restart {restart}: expected {expected} bytes, observed {observed}"
                    );
                    assert_eq!((disk.committed, observed), (expected, expected));
                    let mut meter = upgrade::StagingReads::default();
                    assert_eq!(
                        disk.read(first, 1024, &mut meter).unwrap().as_deref(),
                        established.then_some(earlier.as_slice())
                    );
                    assert_eq!(
                        disk.read(second, 1024, &mut meter).unwrap().as_deref(),
                        redo.then_some(later.as_slice())
                    );
                }
            }
        }
    }
}
