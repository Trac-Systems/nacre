//! Atomic publication and a two-slot redo log for a private mutable record.
//!
//! The slots and writer lease live in a dedicated private directory on the
//! target volume. Each slot contains an entire generation. A slot is reused
//! only while the other contains the latest complete generation. The log
//! namespace must itself survive power loss. A writable file flush alone
//! cannot establish that property for a newly created namespace.

use std::{
    collections::HashMap,
    ffi::OsString,
    fs::OpenOptions,
    io::{self, Read},
    mem::size_of,
    num::NonZeroU64,
    os::windows::{fs::OpenOptionsExt, io::AsHandle},
    sync::{LazyLock, Mutex},
};

pub use crate::publish::{StorageAllowance, StorageCharge};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ, FILE_SHARE_WRITE,
};

use super::{
    capacity::{DiskBudget, DiskGrowth, DiskReservation},
    files::{
        Directory, Entry, FileIdentity, Name, PinnedFile, ReaderShare, Stamp, changed,
        is_sharing_violation, random_name, sharing_as_would_block, stamp,
    },
    lease::{Lease, writer_name},
    offset::{PositionedFile, checked_end},
    security::Policy,
};

/// Progress at the point an error occurred.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Progress {
    Unpublished,
    /// The namespace changed. A subsequent verification or cleanup failed.
    Published,
}

#[derive(Debug)]
pub struct PublishError {
    pub progress: Progress,
    /// An intent may exist. Reopen under the writer lease before retrying.
    pub recovery_required: bool,
    pub error: io::Error,
    /// Storage charge fixed by this call. Debit it once, even if a separate
    /// part of the charge still needs settlement.
    pub charge: Option<StorageCharge>,
    /// Reopen this journal in the same process with the unspent allowance
    /// to reconcile an outstanding charge under the writer lease.
    pub settlement_pending: bool,
    record: Option<Box<RecoveryRecord>>,
    /// Keep this receipt with the caller allowance used to retry this intent.
    pub recovery_receipt: Option<Box<RecoveryReceipt>>,
}

/// The journal whose verified recovery could not proceed.
#[derive(Debug)]
pub struct RecoveryRecord {
    pub directory: FileIdentity,
    pub workspace: Name,
    pub target: Name,
    /// Absent when decoding stopped before a generation was verified.
    pub generation: Option<u64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecoveryState {
    None,
    Required,
    DestinationOccupied,
}

#[derive(Debug)]
struct DestinationOccupied;

impl std::fmt::Display for DestinationOccupied {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("journal destination occupied by a different file")
    }
}

impl std::error::Error for DestinationOccupied {}

fn occupied(kind: io::ErrorKind) -> io::Error {
    io::Error::new(kind, DestinationOccupied)
}

impl PublishError {
    pub fn recovery_record(&self) -> Option<&RecoveryRecord> {
        self.record.as_deref()
    }

    pub fn recovery_state(&self) -> RecoveryState {
        if self
            .error
            .get_ref()
            .is_some_and(|error| error.is::<DestinationOccupied>())
        {
            RecoveryState::DestinationOccupied
        } else if self.recovery_required {
            RecoveryState::Required
        } else {
            RecoveryState::None
        }
    }

    pub fn retryable_sharing(&self) -> bool {
        self.progress == Progress::Unpublished
            && !self.recovery_required
            && is_sharing_violation(&self.error)
    }
}

impl From<io::Error> for PublishError {
    fn from(error: io::Error) -> Self {
        Self {
            progress: Progress::Unpublished,
            recovery_required: false,
            error,
            charge: None,
            settlement_pending: false,
            record: None,
            recovery_receipt: None,
        }
    }
}

impl From<PublishError> for io::Error {
    fn from(error: PublishError) -> Self {
        let kind = if error.retryable_sharing() {
            io::ErrorKind::WouldBlock
        } else {
            error.error.kind()
        };
        Self::new(kind, error)
    }
}

impl std::fmt::Display for PublishError {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(out, "{:?}", self.progress)?;
        if self.recovery_required {
            write!(out, " (recovery required)")?;
        }
        if self.settlement_pending {
            write!(out, " (storage settlement pending)")?;
        }
        write!(out, ": {}", self.error)
    }
}

impl std::error::Error for PublishError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Operation {
    CreateStage,
    WriteStage,
    FlushStage,
    SealStage,
    Rename,
    Link,
    CleanStage,
    BootstrapDirectory,
    BootstrapSlot,
    BootstrapFlush,
    AcquireLease,
    ResetSlot,
    RollbackFlush,
    RetireFlush,
    WriteHeader,
    WritePayload,
    WriteIntent,
    FlushIntent,
    RecoveryFlushIntent,
    RetireReplayCompletion,
    ReplayRename,
    PinCurrent,
    WriteCompletion,
    FlushCompletion,
    VerifyCurrent,
    MarkClean,
}

impl Operation {
    /// This operation includes one flush on a writable handle.
    pub fn is_flush(self) -> bool {
        matches!(
            self,
            Self::BootstrapFlush
                | Self::FlushStage
                | Self::FlushIntent
                | Self::RecoveryFlushIntent
                | Self::RetireReplayCompletion
                | Self::FlushCompletion
                | Self::RollbackFlush
                | Self::RetireFlush
        )
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Barrier {
    Before(Operation),
    After(Operation),
}

fn perform<T>(
    hook: &mut impl FnMut(Barrier) -> io::Result<()>,
    operation: Operation,
    action: impl FnOnce() -> io::Result<T>,
) -> io::Result<T> {
    hook(Barrier::Before(operation))?;
    let result = action()?;
    hook(Barrier::After(operation))?;
    Ok(result)
}

/// A sibling or a stage in a dedicated directory on the destination volume.
/// Dropping it cleans only its original, still-matching staging entry.
pub struct Stage<'a> {
    directory: &'a Directory,
    name: Name,
    file: Option<PinnedFile>,
    policy: Policy,
    published: bool,
}

impl<'a> Stage<'a> {
    pub fn create(directory: &'a Directory) -> io::Result<Self> {
        Self::create_named(directory, random_name("stage-")?)
    }

    fn create_named(directory: &'a Directory, name: Name) -> io::Result<Self> {
        let file = directory.create_stage_file(&name, &mut false, || Ok(()))?;
        Ok(Self::from_file(directory, name, file))
    }

    fn from_file(directory: &'a Directory, name: Name, file: PinnedFile) -> Self {
        Self {
            directory,
            name,
            file: Some(file),
            policy: Policy::Mutable,
            published: false,
        }
    }

    pub fn name(&self) -> &Name {
        &self.name
    }

    pub fn file(&self) -> io::Result<StageRead<'_>> {
        Ok(StageRead(self.handle()?))
    }

    fn handle(&self) -> io::Result<&PinnedFile> {
        self.file
            .as_ref()
            .ok_or_else(|| io::Error::other("stage is closed"))
    }

    pub fn write_at(&self, offset: u64, data: &[u8]) -> io::Result<()> {
        if self.policy != Policy::Mutable || self.published {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(self.handle()?.io().write_all_at(offset, data)?)
    }

    pub fn flush(&self) -> io::Result<()> {
        self.check()?;
        self.handle()?.io().flush()?;
        self.check()
    }

    pub fn seal(&mut self) -> io::Result<()> {
        self.check()?;
        self.directory.seal(self.handle()?)?;
        self.policy = Policy::Sealed;
        self.check()
    }

    fn check(&self) -> io::Result<()> {
        if self.published {
            return Err(io::Error::other("stage already published"));
        }
        self.directory.require_private()?;
        let file = self.handle()?;
        self.directory.policy(file.handle(), self.policy)?;
        self.directory
            .verify_name(&self.name, file.identity())?
            .require_single_link()?;
        Ok(())
    }

    /// The namespace operation is atomic and refuses any existing destination.
    pub fn publish_new(
        &mut self,
        directory: &Directory,
        target: &Name,
        hook: &mut impl FnMut(Barrier) -> io::Result<()>,
    ) -> Result<FileIdentity, PublishError> {
        self.publish(directory, target, None, None, hook)
    }

    /// Explicit replacement under the directory's writer lease.
    pub fn replace(
        &mut self,
        directory: &Directory,
        target: &Name,
        previous: FileIdentity,
        lease: &Lease,
        hook: &mut impl FnMut(Barrier) -> io::Result<()>,
    ) -> Result<FileIdentity, PublishError> {
        lease.require_writer(directory)?;
        self.publish(
            directory,
            target,
            Some(Predecessor::ordinary(previous)),
            None,
            hook,
        )
    }

    fn publish(
        &mut self,
        directory: &Directory,
        target: &Name,
        previous: Option<Predecessor>,
        reservation: Option<&mut DiskReservation>,
        hook: &mut impl FnMut(Barrier) -> io::Result<()>,
    ) -> Result<FileIdentity, PublishError> {
        let mut progress = Progress::Unpublished;
        let result = (|| {
            if !directory.same_volume(self.directory) {
                return Err(io::ErrorKind::CrossesDevices.into());
            }
            if directory.identity() == self.directory.identity() && &self.name == target {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            directory.require_private()?;
            // Hold the authorized old data and exclude concurrent data writes.
            // Replaceable handles retain old bytes through a POSIX-style rename.
            let old = if let Some(expected) = previous {
                let found = directory.open_read(target, ReaderShare::Replaceable)?;
                expected.check(&found)?;
                Some(found)
            } else {
                None
            };
            // Hold a DELETE-capable open to catch a reader denying delete
            // sharing before rename and prevent a new one racing the call.
            let _delete = previous
                .map(|old| directory.pin_replacement(target, old.identity))
                .transpose()?;
            perform(hook, Operation::FlushStage, || self.flush())?;
            hook(Barrier::Before(Operation::Rename))?;
            self.check()?;
            directory.require_private()?;
            let source = self.handle()?;
            let id = source.identity();
            let rename = || {
                if let Some((file, expected)) = old.as_ref().zip(previous) {
                    directory
                        .verify_name(target, file.identity())?
                        .require_single_link()?;
                    expected.check(file)?;
                }
                directory.rename(source, target, previous.is_some())
            };
            match reservation {
                Some(reservation) => reservation.publish_entry(rename)?,
                None => rename()?,
            }
            self.published = true;
            progress = Progress::Published;
            hook(Barrier::After(Operation::Rename))?;
            directory.policy(self.handle()?.handle(), self.policy)?;
            directory.verify_name(target, id)?.require_single_link()?;
            Ok(id)
        })();
        if self.published {
            self.file.take();
        }
        result.map_err(|error| PublishError {
            progress,
            recovery_required: false,
            error,
            charge: None,
            settlement_pending: false,
            record: None,
            recovery_receipt: None,
        })
    }

    pub fn discard(&mut self, hook: &mut impl FnMut(Barrier) -> io::Result<()>) -> io::Result<()> {
        if !self.published
            && let Some(file) = &self.file
        {
            hook(Barrier::Before(Operation::CleanStage))?;
            self.directory.remove_owned(&self.name, file)?;
            self.file.take();
            hook(Barrier::After(Operation::CleanStage))?;
        }
        Ok(())
    }
}

/// Stage a small private record using the same volume account as the journal.
/// The previous record remains available until the single publication step.
pub(super) fn publish_record(
    directory: &Directory,
    target: &Name,
    lease: &Lease,
    record: &[u8],
    hook: &mut impl FnMut(Barrier) -> io::Result<()>,
) -> Result<FileIdentity, PublishError> {
    lease.require_writer(directory)?;
    let budget = DiskBudget::new(directory.handle().try_clone_to_owned()?)?;
    let previous = directory
        .probe(target)?
        .map(|found| Predecessor::ordinary(found.identity));
    let mut stage = perform(hook, Operation::CreateStage, || {
        budget.create_entry(|| Stage::create(directory))
    })?;
    let file = stage.handle()?;
    let mut space = PublicationSpace::reserve(&budget, [(record.len() as u64, Some(file))], true)?;
    let result = perform(hook, Operation::WriteStage, || {
        space.write(0, file, 0, record)
    })
    .map_err(PublishError::from)
    .and_then(|()| {
        stage.publish(
            directory,
            target,
            previous,
            Some(&mut space.reservation),
            hook,
        )
    });
    drop(stage);
    result
}

impl Drop for Stage<'_> {
    fn drop(&mut self) {
        let _ = self.discard(&mut |_| Ok(()));
    }
}

/// Data-only view used while authenticating a completed stage.
pub struct StageRead<'a>(&'a PinnedFile);

impl StageRead<'_> {
    pub fn read_exact_at(&self, offset: u64, output: &mut [u8]) -> io::Result<()> {
        Ok(self.0.io().read_exact_at(offset, output)?)
    }

    pub fn length(&self) -> io::Result<u64> {
        Ok(self.0.stamp()?.length)
    }

    pub fn identity(&self) -> FileIdentity {
        self.0.identity()
    }
}

/// Explicit hard-link reuse of a sealed file on the same volume. A normal
/// private single-link open will refuse either name after this operation.
pub fn link_sealed(
    source_directory: &Directory,
    source: &Name,
    target_directory: &Directory,
    target: &Name,
    validate: impl FnOnce(StageRead<'_>) -> io::Result<()>,
    hook: &mut impl FnMut(Barrier) -> io::Result<()>,
) -> Result<FileIdentity, PublishError> {
    let mut progress = Progress::Unpublished;
    let result = (|| {
        if !source_directory.same_volume(target_directory) {
            return Err(io::ErrorKind::CrossesDevices.into());
        }
        let file = source_directory.open_sealed_for_link(source)?;
        validate(StageRead(&file))?;
        hook(Barrier::Before(Operation::Link))?;
        source_directory.require_private()?;
        target_directory.require_private()?;
        target_directory.check_name(target)?;
        source_directory.with_link_handle(source, &file, |handle| {
            target_directory.link(handle, target)?;
            progress = Progress::Published;
            Ok(())
        })?;
        hook(Barrier::After(Operation::Link))?;
        for (directory, name) in [(source_directory, source), (target_directory, target)] {
            let evidence = directory.verify_name(name, file.identity())?;
            if evidence.links != 2 || evidence.delete_pending {
                return Err(changed());
            }
        }
        Ok(file.identity())
    })();
    result.map_err(|error| PublishError {
        progress,
        recovery_required: false,
        error,
        charge: None,
        settlement_pending: false,
        record: None,
        recovery_receipt: None,
    })
}

/// A completion is acknowledged after the writable redo slot has been
/// flushed. Cold-restart durability also depends on the provisioned log
/// namespace and the local volume honoring its flush contract.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Receipt {
    pub generation: u64,
    pub identity: FileIdentity,
    pub charge: StorageCharge,
}

/// Storage credit carried between attempts to complete the same intent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecoveryReceipt {
    directory: FileIdentity,
    journal: FileIdentity,
    slot: FileIdentity,
    generation: u64,
    intent: FileIdentity,
    restoration: Option<FileIdentity>,
    log_units: u64,
    stage_units: u64,
    stage_entry: bool,
}

/// Authorization to replace an exact damaged file identified by the caller.
/// The file must still have this identity and length when it is replaced.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RepairAuthorization {
    pub identity: FileIdentity,
    pub length: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RepairReceipt {
    pub predecessor: RepairAuthorization,
    pub publication: Receipt,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CommitOptions {
    pub sealed: bool,
    pub allowance: StorageAllowance,
}

#[derive(Clone, Copy)]
struct Predecessor {
    identity: FileIdentity,
    length: Option<u64>,
}

impl Predecessor {
    fn ordinary(identity: FileIdentity) -> Self {
        Self {
            identity,
            length: None,
        }
    }

    fn exact(stamp: RepairAuthorization) -> Self {
        Self {
            identity: stamp.identity,
            length: Some(stamp.length),
        }
    }

    fn check(self, file: &PinnedFile) -> io::Result<()> {
        if file.identity() != self.identity
            || (self.length.is_some() && self.length != Some(file.stamp()?.length))
        {
            return Err(changed());
        }
        Ok(())
    }
}

/// One recovery-sensitive record. Reserve the workspace name for this target
/// and use this entry point for all writers and recovery of that record.
pub struct Journal<'a> {
    directory: &'a Directory,
    workspace: Directory,
    slots: [PinnedFile; 2],
    target: Name,
    stage_name: Name,
    latest: Option<Generation>,
    current: Option<PinnedFile>,
    recovery_required: Option<(Progress, RecoveryState)>,
    budget: DiskBudget,
    // Close slots and read pins before releasing the writer to another process.
    writer: Lease,
}

const MAGIC: &[u8; 8] = b"NACW03R1";
const EXACT_MAGIC: &[u8; 8] = b"NACW03R2";
const COMPLETION: &[u8; 8] = b"NACW03OK";
// New records protect the fixed header independently of the payload.
const HEADER_TAG: &[u8; 4] = b"NR3:";
const EXACT_HEADER_TAG: &[u8; 4] = b"NR4:";
const RETIRED_REPLAY_BYTE: u8 = b'x';
const CLEAN_BYTE: u8 = b'n';
const EXACT_LENGTH_BYTES: u64 = size_of::<u64>() as u64;
const HEADER_BYTES: usize = 8 + 8 + 8 + 24 + 24 + 1 + 2;
const CHECKSUM_BYTES: u64 = size_of::<u32>() as u64;
const COMPLETION_BYTES: u64 = (COMPLETION.len() + size_of::<u64>()) as u64;
const REPLAY: &[u8; 8] = b"NACW03ID";
const RESTORE: &[u8; 8] = b"NACW03RS";
const REPLAY_COMPLETION: &[u8; 8] = b"NACW03RC";
const REPLAY_PREDECESSOR: &[u8; 8] = b"NACW03RP";
const RESTORE_PREDECESSOR: &[u8; 8] = b"NACW03SP";
const ID_BYTES: usize = 24;
const REPLAY_BYTES: u64 = COMPLETION_BYTES + ID_BYTES as u64 + CHECKSUM_BYTES;
const REPLAY_COMPLETION_BYTES: u64 = COMPLETION_BYTES + ID_BYTES as u64;
const BUFFER_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy)]
struct Generation {
    number: u64,
    slot: usize,
    length: u64,
    payload_start: u64,
    stage: FileIdentity,
    previous: Option<Predecessor>,
    sealed: bool,
    complete: bool,
    clean: bool,
    replay: Option<Replay>,
    replay_predecessor: Option<ReplayPredecessor>,
    replay_retired: bool,
}

#[derive(Clone, Copy)]
struct ReplayPredecessor {
    identity: FileIdentity,
    restoration: bool,
}

#[derive(Clone, Copy)]
struct Replay {
    stage: FileIdentity,
    restoration: bool,
    complete: bool,
    clean: bool,
}

impl Generation {
    fn intent_end(self) -> u64 {
        // Both components and the checksum were checked when decoded/created.
        self.payload_start + self.length + CHECKSUM_BYTES
    }

    fn total_end(self) -> u64 {
        self.intent_end() + COMPLETION_BYTES
    }

    fn replay_end(self) -> io::Result<u64> {
        checked_end(self.total_end(), REPLAY_BYTES + REPLAY_COMPLETION_BYTES)
    }

    fn completion_end(self, identity: FileIdentity) -> io::Result<u64> {
        if self.replay.is_some_and(|replay| replay.stage == identity) {
            self.replay_end()
        } else {
            Ok(self.total_end())
        }
    }

    fn was_clean(self) -> bool {
        self.clean || self.replay_retired || self.replay.is_some_and(|replay| replay.clean)
    }

    fn was_published(self) -> bool {
        self.complete
            || self.replay_retired
            || self
                .replay
                .is_some_and(|replay| replay.complete || replay.restoration)
            || self
                .replay_predecessor
                .is_some_and(|prior| prior.restoration)
    }

    fn policy(self) -> Policy {
        if self.sealed {
            Policy::Sealed
        } else {
            Policy::Mutable
        }
    }

    fn authorizes_stage(self, identity: FileIdentity) -> bool {
        self.stage == identity || self.replay.is_some_and(|replay| replay.stage == identity)
    }

    fn recognizes(self, identity: FileIdentity) -> bool {
        self.authorizes_stage(identity)
            || self
                .replay_predecessor
                .is_some_and(|prior| prior.identity == identity)
    }

    fn completed_as(self, identity: FileIdentity) -> bool {
        (self.complete && self.stage == identity)
            || self
                .replay
                .is_some_and(|replay| replay.complete && replay.stage == identity)
    }

    fn clean_as(self, identity: FileIdentity) -> bool {
        (self.clean && self.stage == identity)
            || self
                .replay
                .is_some_and(|replay| replay.clean && replay.stage == identity)
    }

    fn acknowledge(&mut self, identity: FileIdentity) {
        if let Some(replay) = self
            .replay
            .as_mut()
            .filter(|replay| replay.stage == identity)
        {
            replay.complete = true;
            replay.clean = true;
        } else {
            self.complete = true;
            self.clean = true;
        }
    }
}

const LOG_STREAM: usize = 0;
const STAGE_STREAM: usize = 1;

struct PublicationSpace<const N: usize> {
    reservation: DiskReservation,
    initial: [DiskGrowth; N],
    planned: [DiskGrowth; N],
    visible: [DiskGrowth; N],
    lengths: [Option<u64>; N],
}

impl<const N: usize> PublicationSpace<N> {
    fn reserve(
        budget: &DiskBudget,
        files: [(u64, Option<&PinnedFile>); N],
        rename: bool,
    ) -> io::Result<Self> {
        let mut initial = [DiskGrowth::default(); N];
        for ((_, file), size) in files.iter().zip(&mut initial) {
            if let Some(file) = file {
                *size = file_growth(file)?;
            }
        }
        let (reservation, planned) =
            budget.reserve_dense(std::array::from_fn(|i| (files[i].0, initial[i])), rename)?;
        Ok(Self {
            reservation,
            initial,
            planned,
            visible: [DiskGrowth::default(); N],
            lengths: initial.map(|size| Some(size.stream_bytes)),
        })
    }

    fn write(
        &mut self,
        index: usize,
        file: &PinnedFile,
        offset: u64,
        bytes: &[u8],
    ) -> io::Result<()> {
        self.write_observed(index, file, offset, bytes.len(), || {
            file.io().write_all_at(offset, bytes).map_err(Into::into)
        })
    }

    fn write_observed(
        &mut self,
        index: usize,
        file: &PinnedFile,
        offset: u64,
        length: usize,
        write: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        self.reservation.account_write(|| {
            let result = write();
            self.lengths[index] = if result.is_ok() {
                self.lengths[index].map(|old| old.max(offset + length as u64))
            } else {
                None
            };
            let observed = file_growth(file).map(|size| {
                self.lengths[index] = Some(size.stream_bytes);
                let initial = self.initial[index];
                let planned = self.planned[index];
                // Credit only this stream's own demand, even if the filesystem
                // preallocates more space than the planned end position.
                self.visible[index] = DiskGrowth {
                    physical_bytes: size
                        .physical_bytes
                        .saturating_sub(initial.physical_bytes)
                        .min(planned.physical_bytes),
                    stream_bytes: size
                        .stream_bytes
                        .saturating_sub(initial.stream_bytes)
                        .min(planned.stream_bytes),
                };
                DiskGrowth {
                    physical_bytes: self.visible.iter().map(|size| size.physical_bytes).sum(),
                    stream_bytes: self.visible.iter().map(|size| size.stream_bytes).sum(),
                }
            });
            (result, observed)
        })
    }
}

fn file_growth(file: &PinnedFile) -> io::Result<DiskGrowth> {
    let stamp = file.stamp()?;
    Ok(DiskGrowth {
        physical_bytes: stamp.allocated,
        stream_bytes: stamp.length,
    })
}

struct StorageMeter {
    allowance: StorageAllowance,
    charge: StorageCharge,
}

impl StorageMeter {
    fn new(allocation_unit: NonZeroU64, allowance: StorageAllowance) -> Self {
        Self {
            allowance,
            charge: StorageCharge {
                allocation_unit,
                allocation_units: 0,
                entries: 0,
            },
        }
    }

    fn quote(
        &self,
        units: impl IntoIterator<Item = u64>,
        entries: u64,
    ) -> io::Result<StorageCharge> {
        let allocation_units = units
            .into_iter()
            .try_fold(self.charge.allocation_units, |total, units| {
                total.checked_add(units).ok_or(io::ErrorKind::StorageFull)
            })?;
        let charge = StorageCharge {
            allocation_units,
            entries: self
                .charge
                .entries
                .checked_add(entries)
                .ok_or(io::ErrorKind::StorageFull)?,
            ..self.charge
        };
        self.allowance.check(charge)?;
        Ok(charge)
    }

    fn units(&self, length: u64) -> u64 {
        length.div_ceil(self.charge.allocation_unit.get())
    }
}

struct Attempt {
    storage: StorageMeter,
    pending: Option<Progress>,
    credit: Option<RecoveryReceipt>,
    publication: Option<PublicationCharge>,
    reservation: Option<DiskReservation>,
    clean: bool,
    settlement_pending: bool,
    recovery_generation: Option<u64>,
}

struct PublicationCharge {
    slot: usize,
    generation: u64,
    log_before: u64,
    log_known: Option<u64>,
    stage: Option<FileIdentity>,
    stage_length: u64,
    unverified_stage_retained: bool,
    published: bool,
    reset: bool,
}

// A measurement can fail after the operation has changed the disk. Keep its
// outstanding caller charge and volume reservation until this journal can
// measure it under the same directory writer lease. The workspace and slot
// identities bind the reservation to the files that incurred it.
struct PendingSettlement {
    charge: StorageCharge,
    publication: PublicationCharge,
    credit: Option<RecoveryReceipt>,
    clean: bool,
    progress: Progress,
    slot: FileIdentity,
    abandoned: bool,
    rolled_back: bool,
    log_pending: bool,
    stage_pending: bool,
    _reservation: Option<DiskReservation>,
}

type SettlementKey = (FileIdentity, FileIdentity, OsString);
static SETTLEMENTS: LazyLock<Mutex<HashMap<SettlementKey, PendingSettlement>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn settlements() -> std::sync::MutexGuard<'static, HashMap<SettlementKey, PendingSettlement>> {
    SETTLEMENTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn measured<T>(observed: io::Result<T>, known: Option<T>) -> (Option<T>, io::Result<()>) {
    match observed {
        Ok(value) => (Some(value), Ok(())),
        Err(error) => (known, Err(error)),
    }
}

impl PendingSettlement {
    fn units(&self, length: u64) -> u64 {
        length.div_ceil(self.charge.allocation_unit.get())
    }

    fn apply(&mut self, log_length: Option<u64>, stage_length: Option<Option<u64>>) {
        if let Some(length) = log_length {
            let units = self.units(length);
            let before = self.credit.map_or(self.publication.log_before, |receipt| {
                self.publication.log_before.max(receipt.log_units)
            });
            self.charge.allocation_units += units.saturating_sub(before);
            if let Some(receipt) = &mut self.credit {
                receipt.log_units = receipt.log_units.max(units);
            }
            self.log_pending = false;
        }
        if let Some(length) = stage_length {
            let units = self.units(length.unwrap_or(0));
            let (before, entry_before) = self.credit.map_or((0, false), |receipt| {
                (receipt.stage_units, receipt.stage_entry)
            });
            self.charge.allocation_units += units.saturating_sub(before);
            self.charge.entries += u64::from(length.is_some() && !entry_before);
            if let Some(receipt) = &mut self.credit {
                receipt.stage_units = receipt.stage_units.max(units);
                receipt.stage_entry |= length.is_some();
            }
            self.stage_pending = false;
        }
    }

    fn outstanding(&self) -> bool {
        self.log_pending || self.stage_pending
    }

    fn recovery_credit(&self) -> Option<RecoveryReceipt> {
        self.credit.filter(|_| !self.clean)
    }
}

#[derive(Clone, Copy)]
enum Measurement {
    Log,
    Target,
}

fn settlement_measurement(measurement: Measurement) -> io::Result<()> {
    #[cfg(test)]
    if let Some(error) = faults::take_measurement(measurement) {
        return Err(error);
    }
    let _ = measurement;
    Ok(())
}

fn after_native_create() -> io::Result<()> {
    #[cfg(test)]
    faults::after_native_create()?;
    Ok(())
}

fn write_intent_checksum(
    log: &PinnedFile,
    offset: u64,
    checksum: &[u8; CHECKSUM_BYTES as usize],
) -> io::Result<()> {
    #[cfg(test)]
    if let Some(bytes) = faults::INTENT_BYTES.take() {
        log.io().write_all_at(offset, &checksum[..bytes])?;
        return Err(io::Error::other("injected checksum write failure"));
    }
    log.io().write_all_at(offset, checksum).map_err(Into::into)
}

impl Attempt {
    fn new(storage: StorageMeter) -> Self {
        Self {
            storage,
            pending: None,
            credit: None,
            publication: None,
            reservation: None,
            clean: false,
            settlement_pending: false,
            recovery_generation: None,
        }
    }

    fn quote_publication(&self, end: u64, log_before: u64, stage: Option<u64>) -> io::Result<()> {
        let log_credit = self.credit.map_or(0, |receipt| receipt.log_units);
        let stage_credit = self.credit.map_or(0, |receipt| receipt.stage_units);
        let entry = stage.is_some() && !self.credit.is_some_and(|receipt| receipt.stage_entry);
        self.storage.quote(
            [
                self.storage
                    .units(end)
                    .saturating_sub(log_before.max(log_credit)),
                self.storage
                    .units(stage.unwrap_or(0))
                    .saturating_sub(stage_credit),
            ],
            u64::from(entry),
        )?;
        Ok(())
    }

    fn track_space(&mut self, space: PublicationSpace<2>) {
        if let Some(publication) = &mut self.publication {
            publication.log_known = space.lengths[LOG_STREAM];
        }
        self.reservation = Some(space.reservation);
    }

    fn failure(&self, error: io::Error) -> PublishError {
        PublishError {
            progress: self.pending.unwrap_or(Progress::Unpublished),
            recovery_required: self.pending.is_some(),
            error,
            charge: Some(self.storage.charge),
            settlement_pending: self.settlement_pending,
            record: None,
            recovery_receipt: if self.settlement_pending {
                None
            } else {
                self.credit.map(Box::new)
            },
        }
    }
}

/// Visit recovery candidates in a private directory under its writer lease.
/// The caller maps its reserved workspace names to their target names.
/// Discovery enumerates target IDs and reads bounded slot metadata. Completed
/// objects are neither opened nor flushed. The visitor must not open a
/// journal in this directory while the scan holds the lease.
pub fn visit_pending(
    directory: &Directory,
    mut target_for_workspace: impl FnMut(&Entry) -> io::Result<Option<Name>>,
    mut visit: impl FnMut(&Name, &Name) -> io::Result<()>,
) -> io::Result<()> {
    let _writer = Lease::acquire_writer(directory)?;
    let mut identities = HashMap::<OsString, (FileIdentity, bool)>::new();
    let mut workspaces = Vec::new();
    directory.entries(|entry| {
        if let Some(target) = target_for_workspace(&entry)? {
            if entry.reparse {
                return Err(invalid_record());
            }
            workspaces
                .try_reserve(1)
                .map_err(|_| io::ErrorKind::OutOfMemory)?;
            workspaces.push((Name::native(&entry.name)?, entry.identity, target));
        }
        identities
            .try_reserve(1)
            .map_err(|_| io::ErrorKind::OutOfMemory)?;
        identities.insert(entry.name, (entry.identity, entry.reparse));
        Ok(())
    })?;
    let slots = [Name::text("slot-a")?, Name::text("slot-b")?];
    let stage = Name::text("pending-stage")?;
    let volume = directory.identity().volume_serial;
    for (workspace_name, id, target) in workspaces {
        directory.check_name(&target)?;
        let workspace = directory.open_private_child(&workspace_name)?;
        if workspace.identity() != id {
            return Err(changed());
        }
        let mut latest: Option<Generation> = None;
        let mut uncertain = workspace.probe(&stage)?.is_some();
        for (index, slot) in slots.iter().enumerate() {
            let log =
                match workspace.read_with_policy(slot, ReaderShare::Replaceable, Policy::Mutable) {
                    Ok(log) => log,
                    Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                    Err(error) => return Err(error),
                };
            match decode(log.io(), index, &target, volume, None, &mut |_| Ok(())) {
                Ok(Some(generation))
                    if latest.is_some_and(|old| generation.number == old.number) =>
                {
                    uncertain = true;
                }
                Ok(Some(generation)) if latest.is_none_or(|old| generation.number > old.number) => {
                    latest = Some(generation);
                }
                Ok(None) => uncertain |= log.stamp()?.length != 0,
                Ok(Some(_)) => {}
                Err(error) if error.kind() == io::ErrorKind::InvalidData => uncertain = true,
                Err(error) => return Err(error),
            }
        }
        let current = identities.get(&target.to_os_string());
        if uncertain
            || latest.is_some_and(|generation| {
                !current.is_some_and(|&(id, reparse)| !reparse && generation.clean_as(id))
            })
        {
            visit(&workspace_name, &target)?;
        }
    }
    Ok(())
}

/// Verify the current target without taking the writer lease or changing the
/// journal. A legacy target with no redo is checked through its pinned length.
/// An unacknowledged publication or a concurrent change can be retried after
/// the writer finishes. A verified generation whose target is shorter than its
/// redo returns `UnexpectedEof`. The returned handle excludes writes and replacement.
pub fn read_verified_current(
    directory: &Directory,
    workspace_name: &Name,
    target: &Name,
    check_length: impl FnMut(u64) -> io::Result<()>,
) -> io::Result<PinnedFile> {
    read_verified_current_metered(directory, workspace_name, target, check_length, |_| Ok(()))
}

/// Verify the committed target and charge each redo and target read before I/O.
pub fn read_verified_current_metered(
    directory: &Directory,
    workspace_name: &Name,
    target: &Name,
    check_length: impl FnMut(u64) -> io::Result<()>,
    mut charge: impl FnMut(usize) -> io::Result<()>,
) -> io::Result<PinnedFile> {
    inspect_current(directory, workspace_name, target, check_length, &mut charge)
        .map_err(sharing_as_would_block)
}

fn inspect_current(
    directory: &Directory,
    workspace_name: &Name,
    target: &Name,
    mut check_length: impl FnMut(u64) -> io::Result<()>,
    charge: &mut dyn FnMut(usize) -> io::Result<()>,
) -> io::Result<PinnedFile> {
    directory.require_private()?;
    directory.check_name(target)?;
    if workspace_name == target || target == &writer_name()? {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let workspace = match directory.open_private_child(workspace_name) {
        Ok(workspace) => workspace,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let file = directory.open_read(target, ReaderShare::Pinned)?;
            check_length(file.stamp()?.length)?;
            if directory.probe(workspace_name)?.is_some() {
                return Err(publication_pending());
            }
            return Ok(file);
        }
        Err(error) => return Err(error),
    };

    let names = [Name::text("slot-a")?, Name::text("slot-b")?];
    let slots = [
        open_inspection_slot(&workspace, &names[0])?,
        open_inspection_slot(&workspace, &names[1])?,
    ];
    let volume = directory.identity().volume_serial;
    let mut generations = [None; 2];
    for (index, slot) in slots.iter().enumerate() {
        if let Some((log, _)) = slot {
            generations[index] =
                decode(log, index, target, volume, Some(&mut check_length), charge)?;
        }
    }
    generations.sort_by_key(|generation| generation.map(|generation| generation.number));
    let [older, latest] = generations;
    let has_redo = slots.iter().flatten().any(|(_, stamp)| stamp.length != 0);

    let stage = Name::text("pending-stage")?;
    // A replacement may finish while the slots are being decoded. Hold the
    // target against writes and deletion before checking which snapshot won.
    let file = match directory.open_read(target, ReaderShare::Pinned) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            if has_redo || workspace.probe(&stage)?.is_some() {
                return Err(publication_pending());
            }
            return Err(error);
        }
        Err(error) => return Err(error),
    };
    let check_snapshot = || -> io::Result<()> {
        directory.verify_name(workspace_name, workspace.identity())?;
        for (name, slot) in names.iter().zip(&slots) {
            if workspace.probe(name)? != slot.as_ref().map(|(_, stamp)| *stamp) {
                return Err(publication_pending());
            }
        }
        if workspace.probe(&stage)?.is_some() {
            return Err(publication_pending());
        }
        Ok(())
    };
    check_snapshot()?;
    if let Some(generation) = latest {
        if slots.iter().any(Option::is_none) {
            return Err(invalid_record());
        }
        check_predecessor(older, generation)?;
        let identity = file.identity();
        if !generation.clean_as(identity)
            || generation
                .replay
                .is_some_and(|replay| !replay.clean || replay.stage != identity)
            || generation.replay_predecessor.is_some()
        {
            // A byte copy gives every target a new file ID, so a copied
            // archive matches no generation here, and a writer refuses it
            // as an occupied destination. The identity binding stays: a
            // byte copy is not a supported Windows restore (spec 12 §2).
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "redo publication pending or target replaced; \
                 a byte copy of a Windows archive is not a supported restore",
            ));
        }
        directory.policy(file.handle(), generation.policy())?;
        let (log, _) = slots[generation.slot].as_ref().expect("decoded slot");
        if !matches_payload(&file, log, generation, charge)? {
            if file.stamp()?.length < generation.length {
                check_snapshot()?;
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "target is shorter than redo",
                ));
            }
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "target differs from redo",
            ));
        }
    } else {
        if has_redo {
            return Err(publication_pending());
        }
        check_length(file.stamp()?.length)?;
    }
    check_snapshot()?;
    Ok(file)
}

fn publication_pending() -> io::Error {
    io::Error::new(
        io::ErrorKind::WouldBlock,
        "redo publication pending or changed",
    )
}

fn open_inspection_slot(
    workspace: &Directory,
    name: &Name,
) -> io::Result<Option<(PositionedFile, Stamp)>> {
    // Writers retain their writable slot handles for the life of a Journal.
    // Share those handles while opening with read access through the pinned
    // directory. The relative name probe verifies the opened object's ID.
    let file = workspace.with_native_path(|path| {
        OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path.join(name.to_os_string()))
    });
    let file = match file {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let evidence = stamp(file.as_handle())?.require_single_link()?;
    workspace.policy(file.as_handle(), Policy::Mutable)?;
    let named = workspace
        .verify_name(name, evidence.identity)?
        .require_single_link()?;
    if evidence.directory || evidence != named {
        return Err(changed());
    }
    Ok(Some((PositionedFile::new(file), evidence)))
}

fn check_predecessor(older: Option<Generation>, latest: Generation) -> io::Result<()> {
    if older.is_some_and(|older| {
        older.number.checked_add(1) != Some(latest.number)
            || !latest
                .previous
                .is_some_and(|old| older.completed_as(old.identity))
    }) {
        return Err(invalid_record());
    }
    Ok(())
}

type VerifyRecovery<'a> = dyn FnMut(&mut dyn Read, u64) -> io::Result<()> + 'a;

struct VerifiedRecovery {
    decoded: [Option<Generation>; 2],
    legacy: Option<PinnedFile>,
}

struct PayloadReader<'a> {
    file: &'a PositionedFile,
    offset: u64,
    remaining: u64,
}

impl Read for PayloadReader<'_> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        let count = self.remaining.min(output.len() as u64) as usize;
        if count != 0 {
            self.file.read_exact_at(self.offset, &mut output[..count])?;
            self.offset += count as u64;
            self.remaining -= count as u64;
        }
        Ok(count)
    }
}

#[derive(Debug)]
struct RecoveryRefused(io::Error);

impl std::fmt::Display for RecoveryRefused {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            out,
            "recovery refused with journal and target unchanged ({})",
            self.0
        )
    }
}

impl std::error::Error for RecoveryRefused {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

fn verify_recovery_payload(
    slots: &[Option<PinnedFile>; 2],
    directory: &Directory,
    target: &Name,
    check_length: &mut dyn FnMut(u64) -> io::Result<()>,
    verify: &mut VerifyRecovery<'_>,
) -> io::Result<VerifiedRecovery> {
    let decoded = decode_recovery_slots(
        slots.each_ref().map(Option::as_ref),
        directory,
        target,
        check_length,
    )?;
    let [older, latest] = ordered_generations(decoded);
    let mut legacy = None;
    let payload = if let Some(generation) = latest {
        check_predecessor(older, generation)?;
        Some(PayloadReader {
            file: slots[generation.slot].as_ref().expect("decoded slot").io(),
            offset: generation.payload_start,
            remaining: generation.length,
        })
    } else {
        legacy = optional_existing(directory.open_read(target, ReaderShare::Pinned))?;
        if let Some(file) = &legacy {
            Some(PayloadReader {
                file: file.io(),
                offset: 0,
                remaining: file.stamp()?.length,
            })
        } else {
            None
        }
    };
    if let Some(mut payload) = payload {
        let length = payload.remaining;
        verify(&mut payload, length)
            .map_err(|error| io::Error::new(error.kind(), RecoveryRefused(error)))?;
    }
    Ok(VerifiedRecovery { decoded, legacy })
}

fn optional_existing<T>(result: io::Result<T>) -> io::Result<Option<T>> {
    match result {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        result => result.map(Some),
    }
}

fn decode_recovery_slots(
    slots: [Option<&PinnedFile>; 2],
    directory: &Directory,
    target: &Name,
    check_length: &mut dyn FnMut(u64) -> io::Result<()>,
) -> io::Result<[Option<Generation>; 2]> {
    let volume = directory.identity().volume_serial;
    let mut decoded = [None; 2];
    for (index, log) in slots.into_iter().enumerate() {
        if let Some(log) = log {
            decoded[index] = decode(
                log.io(),
                index,
                target,
                volume,
                Some(check_length),
                &mut |_| Ok(()),
            )?;
        }
    }
    Ok(decoded)
}

fn ordered_generations(mut decoded: [Option<Generation>; 2]) -> [Option<Generation>; 2] {
    decoded.sort_by_key(|generation| generation.map(|generation| generation.number));
    decoded
}

#[derive(Default)]
struct RecoveryOptions<'a> {
    verify_payload: Option<&'a mut VerifyRecovery<'a>>,
    validate_completed: bool,
    receipt: Option<RecoveryReceipt>,
    preserve_removal: bool,
}

impl<'a> Journal<'a> {
    /// Open with an I/O result. Publication errors are retained as the inner
    /// error and can be downcast to `PublishError`.
    pub fn open(
        directory: &'a Directory,
        workspace: &Name,
        target: &Name,
        hook: &mut impl FnMut(Barrier) -> io::Result<()>,
    ) -> io::Result<Self> {
        Self::open_with_progress(directory, workspace, target, hook).map_err(Into::into)
    }

    /// Open before reading the destination. Recovery runs under the same lease
    /// as publication. An empty workspace is bootstrapped on the target volume.
    pub fn open_with_progress(
        directory: &'a Directory,
        workspace: &Name,
        target: &Name,
        hook: &mut impl FnMut(Barrier) -> io::Result<()>,
    ) -> Result<Self, PublishError> {
        Self::open_with_allowance(
            directory,
            workspace,
            target,
            StorageAllowance::UNLIMITED,
            |_| Ok(()),
            hook,
        )
        .map(|(journal, _)| journal)
    }

    /// Recover and validate the current file against the redo record.
    /// The length callback runs before reading any candidate redo payload.
    pub fn open_with_allowance(
        directory: &'a Directory,
        workspace: &Name,
        target: &Name,
        allowance: StorageAllowance,
        check_length: impl FnMut(u64) -> io::Result<()>,
        hook: &mut impl FnMut(Barrier) -> io::Result<()>,
    ) -> Result<(Self, StorageCharge), PublishError> {
        Self::open_inner(
            directory,
            workspace,
            target,
            allowance,
            check_length,
            RecoveryOptions {
                validate_completed: true,
                ..RecoveryOptions::default()
            },
            hook,
        )
    }

    /// Resume the intent identified by a prior failed attempt. Pass the
    /// remaining allowance after debiting that attempt's charge once. A
    /// retained redo allocation or previously paid stage can offset this
    /// attempt's demand. A discarded stage leaves its allowance unspent.
    ///
    /// The receipt must name the latest pending intent in this journal.
    /// A mismatch returns `InvalidInput`. Use a regular open for a generation
    /// that already has a clean completion marker.
    pub fn reopen_with_receipt(
        directory: &'a Directory,
        workspace: &Name,
        target: &Name,
        receipt: &RecoveryReceipt,
        allowance: StorageAllowance,
        check_length: impl FnMut(u64) -> io::Result<()>,
        hook: &mut impl FnMut(Barrier) -> io::Result<()>,
    ) -> Result<(Self, StorageCharge), PublishError> {
        Self::open_inner(
            directory,
            workspace,
            target,
            allowance,
            check_length,
            RecoveryOptions {
                validate_completed: true,
                receipt: Some(*receipt),
                ..RecoveryOptions::default()
            },
            hook,
        )
    }

    /// Reconcile the intent and pin the current name. Completed files can be
    /// inspected or repaired even when their contents differ from the redo.
    /// A replay or a first completion still checks the pending payload.
    pub fn open_for_recovery(
        directory: &'a Directory,
        workspace: &Name,
        target: &Name,
        allowance: StorageAllowance,
        check_length: impl FnMut(u64) -> io::Result<()>,
        hook: &mut impl FnMut(Barrier) -> io::Result<()>,
    ) -> Result<(Self, StorageCharge), PublishError> {
        Self::open_inner(
            directory,
            workspace,
            target,
            allowance,
            check_length,
            RecoveryOptions::default(),
            hook,
        )
    }

    /// Verify the latest decoded intent, or the pinned legacy target when
    /// there is no verified intent, before changing the journal or target.
    /// The callback receives the payload length and a reader limited to those
    /// bytes. It runs under the directory writer lease, which may be created
    /// on this open. When both intent and target are absent it is skipped.
    /// A callback error stops the open with the journal and target unchanged.
    pub fn open_for_recovery_with_payload(
        directory: &'a Directory,
        workspace: &Name,
        target: &Name,
        allowance: StorageAllowance,
        check_length: impl FnMut(u64) -> io::Result<()>,
        mut verify_payload: impl FnMut(&mut dyn Read, u64) -> io::Result<()>,
        hook: &mut impl FnMut(Barrier) -> io::Result<()>,
    ) -> Result<(Self, StorageCharge), PublishError> {
        Self::open_inner(
            directory,
            workspace,
            target,
            allowance,
            check_length,
            RecoveryOptions {
                verify_payload: Some(&mut verify_payload),
                ..RecoveryOptions::default()
            },
            hook,
        )
    }

    /// Discover and recover a pending first publication without restoring a
    /// previously published name that the caller has explicitly removed.
    pub fn recover_preserving_removal(
        directory: &'a Directory,
        workspace: &Name,
        target: &Name,
        hook: &mut impl FnMut(Barrier) -> io::Result<()>,
    ) -> Result<(), PublishError> {
        Self::open_inner(
            directory,
            workspace,
            target,
            StorageAllowance::UNLIMITED,
            |_| Ok(()),
            RecoveryOptions {
                preserve_removal: true,
                ..RecoveryOptions::default()
            },
            hook,
        )
        .map(drop)
    }

    fn open_inner(
        directory: &'a Directory,
        workspace: &Name,
        target: &Name,
        allowance: StorageAllowance,
        mut check_length: impl FnMut(u64) -> io::Result<()>,
        mut options: RecoveryOptions<'_>,
        hook: &mut impl FnMut(Barrier) -> io::Result<()>,
    ) -> Result<(Self, StorageCharge), PublishError> {
        let receipt = options.receipt;
        directory.require_private()?;
        directory.check_name(target)?;
        if workspace == target || target == &writer_name()? {
            return Err(io::Error::from(io::ErrorKind::InvalidInput).into());
        }
        if receipt.is_some_and(|prior| prior.directory != directory.identity()) {
            return Err(wrong_receipt().into());
        }
        let budget = DiskBudget::new(directory.handle().try_clone_to_owned()?)?;
        let mut attempt = Attempt::new(StorageMeter::new(
            budget.measure()?.allocation_unit,
            allowance,
        ));
        let workspace_name = workspace;
        let result = (|| {
            let storage = &mut attempt.storage;
            let writer = perform(hook, Operation::AcquireLease, || {
                let lease_entry = storage.quote([], 1);
                Lease::acquire_writer_budgeted(
                    directory,
                    &budget,
                    || lease_entry.map(drop),
                    || {
                        storage.charge.entries += 1;
                        after_native_create()
                    },
                )
            })?;
            let existing = optional_existing(directory.open_private_child(workspace))?;
            let mut existing_slots = [None, None];
            let slot_names = [Name::text("slot-a")?, Name::text("slot-b")?];
            let verified = if let Some(verify) = options.verify_payload.take() {
                if let Some(existing) = &existing {
                    for (slot, name) in existing_slots.iter_mut().zip(&slot_names) {
                        *slot = optional_existing(existing.open_mutable(name))?;
                    }
                }
                Some(verify_recovery_payload(
                    &existing_slots,
                    directory,
                    target,
                    &mut check_length,
                    verify,
                )?)
            } else {
                None
            };
            let workspace = match existing {
                None => {
                    if receipt.is_some() {
                        return Err(wrong_receipt());
                    }
                    let charge = storage.quote([], 1)?;
                    match perform(hook, Operation::BootstrapDirectory, || {
                        budget.create_entry(|| {
                            directory.create_private_child_tracked(workspace, || {
                                storage.charge = charge;
                                after_native_create()
                            })
                        })
                    }) {
                        Err(error)
                            if error.kind() == io::ErrorKind::AlreadyExists
                                && verified.is_none() =>
                        {
                            directory.open_private_child(workspace)?
                        }
                        other => other?,
                    }
                }
                Some(workspace) => workspace,
            };
            if receipt.is_some_and(|prior| prior.journal != workspace.identity()) {
                return Err(wrong_receipt());
            }
            let mut slot = |index: usize| {
                let name = &slot_names[index];
                if verified.is_some() {
                    match existing_slots[index].take() {
                        Some(slot) => Ok(slot),
                        None => bootstrap_slot(&workspace, name, &budget, storage, hook),
                    }
                } else if receipt.is_some() {
                    workspace.open_mutable(name).map_err(|error| {
                        if error.kind() == io::ErrorKind::NotFound {
                            wrong_receipt()
                        } else {
                            error
                        }
                    })
                } else {
                    open_slot(&workspace, name, &budget, storage, hook)
                }
            };
            let slots = [slot(0)?, slot(1)?];
            let mut journal = Self {
                directory,
                workspace,
                writer,
                slots,
                target: target.clone(),
                stage_name: Name::text("pending-stage")?,
                latest: None,
                current: None,
                recovery_required: None,
                budget,
            };
            // A failed slot read can leave the presence of intent unknown.
            attempt.pending = Some(Progress::Unpublished);
            let reconciled = journal.reconcile_settlement(&mut attempt, hook)?;
            // A subsequent read can fail before recovery can compare the
            // receipt. Keep the newly settled credit available for retry.
            attempt.credit = reconciled;
            let recovered = journal.recover_inner(
                &mut check_length,
                options,
                verified.as_ref(),
                reconciled,
                hook,
                &mut attempt,
            );
            journal.settle(&mut attempt, recovered.is_err(), hook)?;
            recovered?;
            Ok((journal, attempt.storage.charge))
        })();
        result.map_err(|error| {
            let mut failure = attempt.failure(error);
            if failure.recovery_required && failure.error.kind() == io::ErrorKind::InvalidData {
                failure.record = Some(Box::new(RecoveryRecord {
                    directory: directory.identity(),
                    workspace: workspace_name.clone(),
                    target: target.clone(),
                    generation: attempt.recovery_generation,
                }));
            }
            failure
        })
    }

    /// An existing private file with no redo records is generation zero.
    pub fn generation(&self) -> Option<u64> {
        self.latest
            .map(|generation| generation.number)
            .or_else(|| self.current.as_ref().map(|_| 0))
    }

    pub fn read(&self, share: ReaderShare) -> io::Result<PinnedFile> {
        if self.recovery_required.is_some() {
            return Err(io::Error::other("redo recovery required"));
        }
        let expected = self
            .current
            .as_ref()
            .ok_or(io::ErrorKind::NotFound)?
            .identity();
        let file = self.directory.open_read(&self.target, share)?;
        if file.identity() != expected {
            return Err(changed());
        }
        Ok(file)
    }

    /// Verify the pinned current file. Adopted files have no redo payload.
    /// The caller can validate their contents through the pinned read handle.
    pub fn validate_current(&self) -> io::Result<()> {
        if self.recovery_required.is_some() {
            return Err(io::Error::other("redo recovery required"));
        }
        let file = self.current.as_ref().ok_or(io::ErrorKind::NotFound)?;
        self.directory
            .verify_name(&self.target, file.identity())?
            .require_single_link()?;
        if let Some(generation) = self.latest {
            self.require_payload(file, generation)?;
        }
        Ok(())
    }

    /// Create generation one without clobbering, then replace only a
    /// generation already controlled by this journal. The validator runs
    /// against a pinned complete stage before its intent becomes replayable.
    pub fn commit(
        &mut self,
        input: impl Read,
        length: u64,
        sealed: bool,
        validate: impl FnOnce(StageRead<'_>) -> io::Result<()>,
        hook: &mut impl FnMut(Barrier) -> io::Result<()>,
    ) -> Result<Receipt, PublishError> {
        self.commit_with_allowance(
            input,
            length,
            CommitOptions {
                sealed,
                allowance: StorageAllowance::UNLIMITED,
            },
            validate,
            hook,
        )
    }

    pub fn commit_with_allowance(
        &mut self,
        input: impl Read,
        length: u64,
        options: CommitOptions,
        validate: impl FnOnce(StageRead<'_>) -> io::Result<()>,
        hook: &mut impl FnMut(Barrier) -> io::Result<()>,
    ) -> Result<Receipt, PublishError> {
        self.write(input, length, options, None, validate, hook)
    }

    /// Replace the exact current predecessor after the caller detects damage.
    /// The receipt is returned after publication and completion flush.
    pub fn repair(
        &mut self,
        predecessor: RepairAuthorization,
        input: impl Read,
        length: u64,
        options: CommitOptions,
        validate: impl FnOnce(StageRead<'_>) -> io::Result<()>,
        hook: &mut impl FnMut(Barrier) -> io::Result<()>,
    ) -> Result<RepairReceipt, PublishError> {
        let publication = self.write(input, length, options, Some(predecessor), validate, hook)?;
        Ok(RepairReceipt {
            predecessor,
            publication,
        })
    }

    fn write(
        &mut self,
        input: impl Read,
        length: u64,
        options: CommitOptions,
        repair: Option<RepairAuthorization>,
        validate: impl FnOnce(StageRead<'_>) -> io::Result<()>,
        hook: &mut impl FnMut(Barrier) -> io::Result<()>,
    ) -> Result<Receipt, PublishError> {
        if let Some((progress, state)) = self.recovery_required {
            return Err(PublishError {
                progress,
                recovery_required: true,
                error: if state == RecoveryState::DestinationOccupied {
                    occupied(io::ErrorKind::AlreadyExists)
                } else {
                    io::Error::other("redo recovery required")
                },
                charge: None,
                settlement_pending: false,
                record: None,
                recovery_receipt: None,
            });
        }

        let mut attempt = Attempt::new(StorageMeter::new(
            self.budget.measure()?.allocation_unit,
            options.allowance,
        ));
        let result = (|| {
            let (identity, generation) = {
                let (mut generation, _replacement) = self.plan(length, options.sealed, repair)?;
                let result =
                    self.commit_inner(input, &mut generation, validate, hook, &mut attempt);
                self.settle(&mut attempt, result.is_err(), hook)?;
                (result?, generation.number)
            };
            Ok(Receipt {
                generation,
                identity,
                charge: attempt.storage.charge,
            })
        })();
        result.map_err(|error| {
            let failure = attempt.failure(error);
            self.recovery_required = attempt
                .pending
                .map(|progress| (progress, failure.recovery_state()));
            failure
        })
    }

    fn plan(
        &self,
        length: u64,
        sealed: bool,
        repair: Option<RepairAuthorization>,
    ) -> io::Result<(Generation, Option<std::fs::File>)> {
        let (previous, replacement) = if let Some(current) = &self.current {
            let stamp = self
                .directory
                .verify_name(&self.target, current.identity())?
                .require_single_link()?;
            let previous = if let Some(repair) = repair {
                let previous = Predecessor::exact(repair);
                previous.check(current)?;
                previous
            } else {
                self.validate_current()?;
                Predecessor {
                    identity: stamp.identity,
                    length: self.latest.is_none().then_some(stamp.length),
                }
            };
            // Prevent deny-delete readers before any replacement intent exists.
            let replacement = self
                .directory
                .pin_replacement(&self.target, stamp.identity)?;
            (Some(previous), Some(replacement))
        } else {
            if repair.is_some() {
                return Err(changed());
            }
            if self.directory.probe(&self.target)?.is_some() {
                return Err(io::ErrorKind::AlreadyExists.into());
            }
            (None, None)
        };
        let (number, slot) = match self.latest {
            Some(old) => (
                old.number.checked_add(1).ok_or_else(invalid_record)?,
                1 - old.slot,
            ),
            // Keep a first write over an adopted file separate from an
            // interrupted first create, which must not authorize adoption.
            None => (1, usize::from(previous.is_some())),
        };
        let exact = previous.is_some_and(|old| old.length.is_some());
        let (payload_start, _) = redo_layout(&self.target, length, exact)?;
        Ok((
            Generation {
                number,
                slot,
                length,
                payload_start,
                // Filled in after creating the stage.
                stage: self.directory.identity(),
                previous,
                sealed,
                complete: false,
                clean: false,
                replay: None,
                replay_predecessor: None,
                replay_retired: false,
            },
            replacement,
        ))
    }

    /// Full redo stream length for the next ordinary commit. An adopted
    /// generation zero adds the exact predecessor length to the record.
    /// This is a stream size. Physical and caller allowance admission still
    /// run during commit under the writer lease.
    pub fn planned_redo_size(&self, payload_length: u64) -> io::Result<u64> {
        if self.recovery_required.is_some() {
            return Err(io::Error::other("redo recovery required"));
        }
        redo_layout(
            &self.target,
            payload_length,
            self.current.is_some() && self.latest.is_none(),
        )
        .map(|(_, end)| end)
    }

    /// The same redo layout used by a commit to a new name, before bootstrap.
    pub fn first_redo_size(target: &Name, payload_length: u64) -> io::Result<u64> {
        redo_layout(target, payload_length, false).map(|(_, end)| end)
    }

    /// Full redo allocation for a replacement, including the predecessor
    /// length used when adopting an existing file without redo.
    pub fn replacement_redo_size(target: &Name, payload_length: u64) -> io::Result<u64> {
        redo_layout(target, payload_length, true).map(|(_, end)| end)
    }

    fn commit_inner(
        &mut self,
        mut input: impl Read,
        generation: &mut Generation,
        validate: impl FnOnce(StageRead<'_>) -> io::Result<()>,
        hook: &mut impl FnMut(Barrier) -> io::Result<()>,
        attempt: &mut Attempt,
    ) -> io::Result<FileIdentity> {
        let Generation {
            slot,
            length,
            payload_start,
            previous,
            sealed,
            ..
        } = *generation;
        let total = generation.total_end();
        let log = &self.slots[slot];
        self.admit_publication(*generation, total, Some(length), attempt)?;
        self.clean_orphan(hook)?;
        // The latest complete slot stays intact. Measure the reused slot
        // after truncation for physical admission.
        perform(hook, Operation::ResetSlot, || {
            let publication = attempt.publication.as_mut().expect("publication charge");
            publication.reset = true;
            publication.log_known = None;
            log.io().set_len(0)?;
            publication.log_known = Some(0);
            Ok(())
        })?;
        let mut stage = self.create_stage(hook, attempt)?;
        let mut space = PublicationSpace::reserve(
            &self.budget,
            [(total, Some(log)), (length, Some(stage.handle()?))],
            true,
        )?;
        let result = (|| {
            generation.stage = stage.handle()?.identity();
            let header = encode(*generation, &self.target);
            let mut crc = Checksum::new();
            crc.update(&header);
            perform(hook, Operation::WriteHeader, || {
                space.write(LOG_STREAM, log, 0, &header)
            })?;
            stream(length, |offset, buffer| {
                input.read_exact(buffer)?;
                crc.update(buffer);
                perform(hook, Operation::WritePayload, || {
                    space.write(LOG_STREAM, log, payload_start + offset, buffer)
                })?;
                perform(hook, Operation::WriteStage, || {
                    space.write(STAGE_STREAM, stage.handle()?, offset, buffer)
                })
            })?;
            let mut extra = [0];
            while match input.read(&mut extra) {
                Ok(0) => false,
                Ok(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "payload exceeded declared length",
                    ));
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => true,
                Err(error) => return Err(error),
            } {}
            validate(stage.file()?)?;
            if sealed {
                perform(hook, Operation::SealStage, || stage.seal())?;
            }
            perform(hook, Operation::FlushStage, || stage.flush())?;
            hook(Barrier::Before(Operation::WriteIntent))?;
            let checksum = crc.finish().to_le_bytes();
            let write = space.write_observed(
                LOG_STREAM,
                log,
                payload_start + length,
                checksum.len(),
                || write_intent_checksum(log, payload_start + length, &checksum),
            );
            let valid = if write.is_ok() {
                true
            } else if space.lengths[LOG_STREAM]
                .is_some_and(|length| length < generation.intent_end())
            {
                false
            } else {
                // A write can report an error after its bytes reached the cache.
                // Decode from the same exclusive slot before issuing a receipt.
                match self.confirm_intent(log, slot) {
                    Ok(decoded) => decoded.is_some(),
                    Err(error) => {
                        attempt.pending = Some(Progress::Unpublished);
                        return Err(error);
                    }
                }
            };
            if valid {
                attempt.pending = Some(Progress::Unpublished);
                attempt.credit = Some(self.recovery_receipt(*generation, None));
            }
            write?;
            hook(Barrier::After(Operation::WriteIntent))?;
            perform(hook, Operation::FlushIntent, || log.io().flush())?;
            let identity = self.publish_intent(
                &mut stage,
                previous,
                &mut space.reservation,
                hook,
                &mut attempt.pending,
            );
            attempt
                .publication
                .as_mut()
                .expect("publication charge")
                .published = attempt.pending == Some(Progress::Published);
            let identity = identity?;
            drop(stage);
            let current = self.pin_current(*generation, identity, true, hook)?;
            self.finish(*generation, identity, &mut space, hook)?;
            self.verify_current(identity, hook)?;
            self.mark_clean(*generation, identity, hook, attempt)?;
            Ok((identity, current))
        })();
        attempt.track_space(space);
        let (identity, current) = result?;
        generation.acknowledge(identity);
        self.current = Some(current);
        self.latest = Some(*generation);
        Ok(identity)
    }

    fn confirm_intent(&self, log: &PinnedFile, slot: usize) -> io::Result<Option<Generation>> {
        #[cfg(test)]
        if faults::CONFIRM_INTENT.replace(false) {
            return Err(io::Error::other("injected checksum readback failure"));
        }
        decode(
            log.io(),
            slot,
            &self.target,
            self.directory.identity().volume_serial,
            Some(&mut |_| Ok(())),
            &mut |_| Ok(()),
        )
    }

    fn admit_publication(
        &self,
        generation: Generation,
        log_end: u64,
        stage: Option<u64>,
        attempt: &mut Attempt,
    ) -> io::Result<()> {
        let slot = generation.slot;
        // The caller accounts for retained stream length in allocation units.
        // Physical supply and quota are still checked by PublicationSpace.
        let log_length = self.slots[slot].stamp()?.length;
        let log_before = attempt.storage.units(log_length);
        attempt.quote_publication(log_end, log_before, stage)?;
        attempt.publication = Some(PublicationCharge {
            slot,
            generation: generation.number,
            log_before,
            log_known: Some(log_length),
            stage: None,
            stage_length: stage.unwrap_or(0),
            unverified_stage_retained: false,
            published: false,
            reset: false,
        });
        Ok(())
    }

    fn recovery_receipt(
        &self,
        generation: Generation,
        restoration: Option<FileIdentity>,
    ) -> RecoveryReceipt {
        RecoveryReceipt {
            directory: self.directory.identity(),
            journal: self.workspace.identity(),
            slot: self.slots[generation.slot].identity(),
            generation: generation.number,
            intent: generation.stage,
            restoration,
            log_units: 0,
            stage_units: 0,
            stage_entry: false,
        }
    }

    fn settle(
        &self,
        attempt: &mut Attempt,
        failed: bool,
        hook: &mut impl FnMut(Barrier) -> io::Result<()>,
    ) -> io::Result<()> {
        let Some(mut publication) = attempt.publication.take() else {
            if attempt.clean {
                attempt.credit = None;
            }
            return Ok(());
        };
        let log = &self.slots[publication.slot];
        let abandoned = failed && attempt.pending.is_none() && publication.reset;
        let mut rolled_back = false;
        let rollback = if abandoned {
            rollback_flush(log, &mut publication, &mut rolled_back, hook)
        } else {
            Ok(())
        };
        if rollback.is_err() && attempt.pending.is_none() {
            attempt.pending = Some(Progress::Unpublished);
        }
        let progress = attempt.pending.unwrap_or(Progress::Unpublished);
        let mut settlement = PendingSettlement {
            charge: attempt.storage.charge,
            publication,
            credit: attempt.credit.take(),
            clean: attempt.clean,
            progress,
            slot: log.identity(),
            abandoned,
            rolled_back,
            log_pending: true,
            stage_pending: true,
            _reservation: attempt.reservation.take(),
        };
        let (log_length, log_error) =
            measured(self.measure_log(log), settlement.publication.log_known);
        let log_length =
            log_length.or_else(|| log.io().file().metadata().ok().map(|info| info.len()));
        let publication = &settlement.publication;
        let known_stage = if publication.published {
            Some(Some(publication.stage_length))
        } else if publication.stage.is_none() {
            Some(publication.unverified_stage_retained.then_some(0))
        } else {
            None
        };
        let (stage_length, stage_error) = measured(self.measure_stage(publication), known_stage);
        settlement.apply(log_length, stage_length);
        attempt.storage.charge = settlement.charge;
        if settlement.outstanding() {
            // The caller pays these known amounts now. The retry inherits
            // their receipt credits, but starts its outstanding charge at zero.
            settlement.charge.allocation_units = 0;
            settlement.charge.entries = 0;
            attempt.pending = Some(progress);
            attempt.settlement_pending = true;
            settlements().insert(self.settlement_key(), settlement);
        } else {
            attempt.credit = settlement.recovery_credit();
            if stage_length.is_some_and(|length| length.is_some()) && attempt.pending.is_none() {
                attempt.pending = Some(Progress::Unpublished);
            }
        }
        rollback.and(log_error).and(stage_error)
    }

    fn settlement_key(&self) -> SettlementKey {
        (
            self.directory.identity(),
            self.workspace.identity(),
            self.target.to_os_string(),
        )
    }

    fn measure_log(&self, log: &PinnedFile) -> io::Result<u64> {
        settlement_measurement(Measurement::Log)?;
        Ok(log.stamp()?.length)
    }

    fn measure_stage(&self, publication: &PublicationCharge) -> io::Result<Option<u64>> {
        settlement_measurement(Measurement::Target)?;
        let Some(identity) = publication.stage else {
            return Ok(publication.unverified_stage_retained.then_some(0));
        };
        let stamp = if publication.published {
            self.directory.probe(&self.target)?
        } else {
            self.workspace.probe(&self.stage_name)?
        };
        Ok(stamp
            .filter(|stamp| stamp.identity == identity && !stamp.delete_pending)
            .map(|stamp| stamp.length))
    }

    fn reconcile_log(&self, settlement: &PendingSettlement) -> io::Result<u64> {
        let slot = settlement.publication.slot;
        let log = &self.slots[slot];
        if settlement.abandoned {
            // The abandoned attempt never installed an intent. Only the
            // writer that subsequently reused the slot can owe its new EOF.
            return Ok(0);
        }
        let publication = &settlement.publication;
        if publication.reset
            && !publication.published
            && let Some(generation) = self.confirm_intent(log, slot)?
            && generation.number == publication.generation
            && Some(generation.stage) == publication.stage
        {
            // The original commit stopped before rename. Its verified
            // checksum fixes the EOF it wrote, even after another writer
            // has appended recovery records to this generation.
            return Ok(generation.intent_end());
        }
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "cannot attribute unmeasured redo growth to its original publication",
        ))
    }

    fn reconcile_settlement(
        &self,
        attempt: &mut Attempt,
        hook: &mut impl FnMut(Barrier) -> io::Result<()>,
    ) -> io::Result<Option<RecoveryReceipt>> {
        let key = self.settlement_key();
        let Some(mut settlement) = settlements().remove(&key) else {
            return Ok(None);
        };
        attempt.pending = Some(settlement.progress);
        let result = (|| {
            if self.slots[settlement.publication.slot].identity() != settlement.slot
                || settlement.charge.allocation_unit != attempt.storage.charge.allocation_unit
            {
                return Err(invalid_record());
            }
            if settlement.abandoned && !settlement.rolled_back {
                let slot = settlement.publication.slot;
                let log = &self.slots[slot];
                if self.confirm_intent(log, slot)?.is_none() {
                    rollback_flush(
                        log,
                        &mut settlement.publication,
                        &mut settlement.rolled_back,
                        hook,
                    )?;
                }
            }

            // Successful observations also stay fixed if the allowance
            // refuses the resulting charge and the caller has to try again.
            let log = settlement
                .log_pending
                .then(|| self.reconcile_log(&settlement));
            let stage = settlement
                .stage_pending
                .then(|| self.measure_stage(&settlement.publication));
            settlement.apply(
                log.as_ref()
                    .and_then(|result| result.as_ref().ok())
                    .copied(),
                stage
                    .as_ref()
                    .and_then(|result| result.as_ref().ok())
                    .copied(),
            );
            log.transpose()?;
            stage.transpose()?;
            let resolved = settlement.charge;
            attempt.storage.charge = attempt
                .storage
                .quote([resolved.allocation_units], resolved.entries)?;
            Ok(settlement.recovery_credit())
        })();
        if result.is_err() {
            attempt.settlement_pending = true;
            settlements().insert(key, settlement);
        } else {
            attempt.pending = Some(Progress::Unpublished);
        }
        result
    }

    fn create_stage(
        &self,
        hook: &mut impl FnMut(Barrier) -> io::Result<()>,
        attempt: &mut Attempt,
    ) -> io::Result<Stage<'_>> {
        perform(hook, Operation::CreateStage, || {
            let publication = attempt.publication.as_mut().expect("publication charge");
            let file = self.budget.create_entry(|| {
                self.workspace.create_stage_file(
                    &self.stage_name,
                    &mut publication.unverified_stage_retained,
                    after_native_create,
                )
            })?;
            publication.stage = Some(file.identity());
            Ok(Stage::from_file(
                &self.workspace,
                self.stage_name.clone(),
                file,
            ))
        })
    }

    fn publish_intent(
        &self,
        stage: &mut Stage<'_>,
        previous: Option<Predecessor>,
        reservation: &mut DiskReservation,
        hook: &mut impl FnMut(Barrier) -> io::Result<()>,
        pending: &mut Option<Progress>,
    ) -> io::Result<FileIdentity> {
        self.writer.require_writer(self.directory)?;
        match stage.publish(
            self.directory,
            &self.target,
            previous,
            Some(reservation),
            hook,
        ) {
            Ok(identity) => {
                *pending = Some(Progress::Published);
                Ok(identity)
            }
            Err(failure) => {
                *pending = Some(failure.progress);
                if failure.progress == Progress::Unpublished
                    && ((previous.is_none()
                        && failure.error.kind() == io::ErrorKind::AlreadyExists)
                        || self.directory.probe(&self.target).is_ok_and(|stamp| {
                            stamp.is_some_and(|stamp| {
                                previous.is_none_or(|old| old.identity != stamp.identity)
                            })
                        }))
                {
                    Err(occupied(io::ErrorKind::AlreadyExists))
                } else {
                    Err(failure.error)
                }
            }
        }
    }

    fn clean_orphan(&self, hook: &mut impl FnMut(Barrier) -> io::Result<()>) -> io::Result<()> {
        if let Some(expected) = self.workspace.probe(&self.stage_name)? {
            // Fixed staging entry reserved to this writer. Even if its ID
            // changes between probe and open, do not delete the replacement.
            let file = self.workspace.reopen_stage_for_cleanup(&self.stage_name)?;
            if file.identity() != expected.identity {
                return Err(changed());
            }
            perform(hook, Operation::CleanStage, || {
                self.workspace.remove_owned(&self.stage_name, &file)
            })?;
        }
        Ok(())
    }

    fn recover_inner(
        &mut self,
        check_length: &mut dyn FnMut(u64) -> io::Result<()>,
        RecoveryOptions {
            validate_completed,
            receipt,
            preserve_removal,
            ..
        }: RecoveryOptions<'_>,
        verified: Option<&VerifiedRecovery>,
        reconciled: Option<RecoveryReceipt>,
        hook: &mut impl FnMut(Barrier) -> io::Result<()>,
        attempt: &mut Attempt,
    ) -> io::Result<()> {
        let decoded = match verified {
            // Settlement can retire an abandoned slot only if it has no
            // verified intent, so it leaves the decoded generations intact.
            Some(verified) => verified.decoded,
            None => decode_recovery_slots(
                self.slots.each_ref().map(Some),
                self.directory,
                &self.target,
                check_length,
            )?,
        };
        let [older, latest] = ordered_generations(decoded);
        let Some(mut generation) = latest else {
            if receipt.is_some() {
                attempt.pending = None;
                return Err(wrong_receipt());
            }
            attempt.pending = None;
            attempt.credit = None;
            self.clean_orphan(hook)?;
            self.adopt(check_length, verified)?;
            return self.retire_incomplete(decoded, hook, attempt);
        };
        attempt.recovery_generation = Some(generation.number);
        check_predecessor(older, generation)?;

        let active_restoration = generation
            .replay
            .filter(|replay| !replay.clean && (replay.restoration || generation.clean))
            .map(|replay| replay.stage)
            .or_else(|| {
                generation
                    .replay_predecessor
                    .filter(|previous| previous.restoration)
                    .map(|previous| previous.identity)
            });
        let previously_clean = generation.was_clean();
        let identity = self.recovery_receipt(generation, active_restoration);
        let observed = self.directory.probe(&self.target).inspect_err(|error| {
            if previously_clean && active_restoration.is_none() && is_sharing_violation(error) {
                attempt.pending = None;
            }
        })?;
        if preserve_removal
            && observed.is_none()
            && (generation.previous.is_some() || generation.was_published())
        {
            attempt.pending = None;
            attempt.credit = None;
            return Ok(());
        }
        let eligible = |prior: RecoveryReceipt| {
            prior.slot == identity.slot
                && prior.generation == identity.generation
                && prior.intent == identity.intent
                && prior.restoration == active_restoration
                && (!previously_clean || active_restoration.is_some())
                && !observed.is_some_and(|file| generation.clean_as(file.identity))
        };
        if receipt.is_some_and(|prior| !eligible(prior)) {
            attempt.pending = None;
            return Err(wrong_receipt());
        }
        if !previously_clean || active_restoration.is_some() {
            let mut credit = receipt.unwrap_or(identity);
            if let Some(prior) = reconciled.filter(|&prior| eligible(prior)) {
                credit.log_units = credit.log_units.max(prior.log_units);
                credit.stage_units = credit.stage_units.max(prior.stage_units);
                credit.stage_entry |= prior.stage_entry;
            }
            attempt.credit = Some(credit);
        } else {
            attempt.credit = None;
        }
        if observed.is_some_and(|file| generation.recognizes(file.identity)) {
            attempt.pending = Some(Progress::Published);
        }
        self.clean_orphan(hook).inspect_err(|error| {
            if active_restoration.is_none()
                && observed.is_some_and(|stamp| generation.clean_as(stamp.identity))
                && is_sharing_violation(error)
            {
                attempt.pending = None;
            }
        })?;

        let log = &self.slots[generation.slot];
        let (current, predecessor) = if let Some(stamp) =
            observed.filter(|file| generation.recognizes(file.identity))
        {
            let expected = stamp.identity;
            let complete = generation.completed_as(expected);
            let pinned = self
                .pin_current(generation, expected, validate_completed && complete, hook)
                .inspect_err(|error| {
                    if generation.clean_as(expected) && is_sharing_violation(error) {
                        attempt.pending = None;
                    }
                })?;
            let clean = generation.clean_as(expected);
            // An unacknowledged completion can precede damage to the
            // pending target. Check its bytes before acknowledging it.
            let payload_ready = (complete && (verified.is_none() || clean))
                || (generation.authorizes_stage(expected)
                    && matches_payload(&pinned, log.io(), generation, &mut |_| Ok(()))?);
            if complete && payload_ready {
                if validate_completed || !clean {
                    // A legacy or unmarked completion can be in cache after a
                    // process crash. Flush it before treating it as acknowledged.
                    perform(hook, Operation::FlushCompletion, || log.io().flush())?;
                }
                (Some(pinned), None)
            } else if payload_ready {
                let end = generation.completion_end(expected)?;
                self.admit_publication(generation, end, None, attempt)?;
                let mut space =
                    PublicationSpace::reserve(&self.budget, [(end, Some(log)), (0, None)], false)?;
                let result = self.finish(generation, expected, &mut space, hook);
                attempt.track_space(space);
                result?;
                (Some(pinned), None)
            } else {
                // A verified, same-ID pending target can be replaced with
                // the redo. Hold it against writes until the replacement.
                let previous = Predecessor::exact(RepairAuthorization {
                    identity: expected,
                    length: pinned.stamp()?.length,
                });
                (None, Some((previous, pinned)))
            }
        } else {
            let previous = if let Some(stamp) = observed {
                let previous = generation
                    .previous
                    .filter(|old| old.identity == stamp.identity)
                    .ok_or_else(|| occupied(io::ErrorKind::InvalidData))?;
                let file = self
                    .directory
                    .open_read(&self.target, ReaderShare::Replaceable)?;
                previous.check(&file)?;
                if let Some(older) = older {
                    self.directory.policy(file.handle(), older.policy())?;
                }
                if previous.length.is_none() {
                    self.require_payload(&file, older.ok_or_else(invalid_record)?)?;
                }
                Some((previous, file))
            } else {
                None
            };
            (None, previous)
        };
        let current = match current {
            Some(current) => current,
            None => self.replay(
                &mut generation,
                predecessor,
                previously_clean || active_restoration.is_some(),
                hook,
                attempt,
            )?,
        };
        self.verify_current(current.identity(), hook)?;
        if !generation.clean_as(current.identity()) {
            self.mark_clean(generation, current.identity(), hook, attempt)?;
        } else {
            attempt.clean = true;
        }
        generation.acknowledge(current.identity());
        self.current = Some(current);
        self.latest = Some(generation);
        self.retire_incomplete(decoded, hook, attempt)
    }

    fn replay(
        &self,
        generation: &mut Generation,
        previous: Option<(Predecessor, PinnedFile)>,
        restoration: bool,
        hook: &mut impl FnMut(Barrier) -> io::Result<()>,
        attempt: &mut Attempt,
    ) -> io::Result<PinnedFile> {
        let log = &self.slots[generation.slot];
        let end = generation.replay_end()?;
        self.admit_publication(*generation, end, Some(generation.length), attempt)?;
        let mut stage = self.create_stage(hook, attempt)?;
        let mut space = PublicationSpace::reserve(
            &self.budget,
            [(end, Some(log)), (generation.length, Some(stage.handle()?))],
            true,
        )?;
        let result = (|| {
            stream(generation.length, |offset, buffer| {
                log.io()
                    .read_exact_at(generation.payload_start + offset, buffer)?;
                perform(hook, Operation::WriteStage, || {
                    space.write(STAGE_STREAM, stage.handle()?, offset, buffer)
                })
            })?;
            self.require_payload(stage.handle()?, *generation)?;
            if generation.sealed {
                perform(hook, Operation::SealStage, || stage.seal())?;
            }
            let identity = stage.handle()?.identity();
            if let Some((old, _)) = &previous
                && old.identity != generation.stage
                && generation.recognizes(old.identity)
                && generation
                    .replay_predecessor
                    .is_none_or(|prior| prior.identity != old.identity)
            {
                // A pending replay stage can itself be damaged. Preserve its
                // authorization until the replacement rename has happened.
                let marker = replay_marker(
                    if restoration {
                        RESTORE_PREDECESSOR
                    } else {
                        REPLAY_PREDECESSOR
                    },
                    *generation,
                    old.identity,
                );
                space.write(
                    LOG_STREAM,
                    log,
                    generation.total_end() + REPLAY_BYTES,
                    &marker,
                )?;
                perform(hook, Operation::RecoveryFlushIntent, || log.io().flush())?;
            } else if generation.replay.is_some_and(|replay| replay.complete) {
                // With no replay predecessor to preserve, durably retire the
                // old completion before changing the authorization it names.
                // Keep the EOF and the fact of prior publication intact.
                perform(hook, Operation::RetireReplayCompletion, || {
                    log.io().write_all_at(
                        generation.total_end() + REPLAY_BYTES,
                        &[RETIRED_REPLAY_BYTE],
                    )?;
                    log.io().flush()
                })?;
                generation.replay_retired = true;
            }
            let authorization = replay_authorization(*generation, identity, restoration);
            let authorized = space.write(LOG_STREAM, log, generation.total_end(), &authorization);
            if restoration {
                let staged = if authorized.is_ok() {
                    Some(identity)
                } else {
                    let mut observed = *generation;
                    observed.replay = None;
                    observed.replay_predecessor = None;
                    let reread = log.stamp().and_then(|stamp| {
                        decode_replay(
                            |offset, bytes| Ok(log.io().read_exact_at(offset, bytes)?),
                            &mut observed,
                            stamp.length,
                        )
                    });
                    reread
                        .ok()
                        .and(observed.replay)
                        .filter(|replay| replay.restoration && !replay.clean)
                        .map(|replay| replay.stage)
                };
                if let Some(staged) = staged {
                    let credit = attempt
                        .credit
                        .get_or_insert_with(|| self.recovery_receipt(*generation, Some(staged)));
                    credit.restoration = Some(staged);
                }
            }
            authorized?;
            perform(hook, Operation::RecoveryFlushIntent, || log.io().flush())?;
            let mut progress = Some(Progress::Unpublished);
            let expected = self.publish_intent(
                &mut stage,
                previous.as_ref().map(|(old, _)| *old),
                &mut space.reservation,
                &mut |barrier| {
                    hook(match barrier {
                        Barrier::Before(Operation::Rename) => {
                            Barrier::Before(Operation::ReplayRename)
                        }
                        Barrier::After(Operation::Rename) => {
                            Barrier::After(Operation::ReplayRename)
                        }
                        other => other,
                    })
                },
                &mut progress,
            );
            // On a failed replacement the older pending target can still be
            // installed. Settlement needs the progress of this stage alone.
            attempt
                .publication
                .as_mut()
                .expect("publication charge")
                .published = progress == Some(Progress::Published);
            if progress == Some(Progress::Published) {
                attempt.pending = progress;
            }
            let expected = expected?;
            drop(stage);
            generation.replay = Some(Replay {
                stage: identity,
                restoration,
                complete: false,
                clean: false,
            });
            let pinned = self.pin_current(*generation, expected, true, hook)?;
            self.finish(*generation, expected, &mut space, hook)?;
            Ok(pinned)
        })();
        attempt.track_space(space);
        result
    }

    fn retire_incomplete(
        &self,
        decoded: [Option<Generation>; 2],
        hook: &mut impl FnMut(Barrier) -> io::Result<()>,
        attempt: &mut Attempt,
    ) -> io::Result<()> {
        for (log, generation) in self.slots.iter().zip(decoded) {
            if generation.is_some() || log.stamp()?.length == 0 {
                continue;
            }
            // Both slots passed the evidence checks before target recovery.
            // Only confirmed incomplete records reach retirement.
            if let Err(error) = perform(hook, Operation::RetireFlush, || {
                log.io().set_len(0)?;
                log.io().flush()
            }) {
                attempt.pending.get_or_insert(Progress::Unpublished);
                return Err(error);
            }
        }
        Ok(())
    }

    fn adopt(
        &mut self,
        check_length: &mut dyn FnMut(u64) -> io::Result<()>,
        verified: Option<&VerifiedRecovery>,
    ) -> io::Result<()> {
        let file = optional_existing(
            self.directory
                .open_read(&self.target, ReaderShare::Replaceable),
        )?;
        if verified.is_some_and(|snapshot| {
            snapshot.legacy.as_ref().map(PinnedFile::identity)
                != file.as_ref().map(PinnedFile::identity)
        }) {
            return Err(changed());
        }
        let Some(file) = file else { return Ok(()) };
        let stamp = file.stamp()?.require_single_link()?;
        if self.slots[0].stamp()?.length != 0
            || !allows_adoption(&self.slots[1], &self.target, stamp.identity, stamp.length)?
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "target exists without a recoverable redo generation",
            ));
        }
        check_length(stamp.length)?;
        self.directory
            .verify_name(&self.target, stamp.identity)?
            .require_single_link()?;
        self.current = Some(file);
        Ok(())
    }

    fn pin_current(
        &self,
        generation: Generation,
        expected: FileIdentity,
        validate_payload: bool,
        hook: &mut impl FnMut(Barrier) -> io::Result<()>,
    ) -> io::Result<PinnedFile> {
        perform(hook, Operation::PinCurrent, || {
            let file = self
                .directory
                .open_read(&self.target, ReaderShare::Replaceable)?;
            self.directory.policy(file.handle(), generation.policy())?;
            if file.identity() != expected {
                return Err(changed());
            }
            if validate_payload {
                self.require_payload(&file, generation)?;
            }
            self.directory
                .verify_name(&self.target, expected)?
                .require_single_link()?;
            Ok(file)
        })
    }

    fn require_payload(&self, file: &PinnedFile, generation: Generation) -> io::Result<()> {
        if !matches_payload(
            file,
            self.slots[generation.slot].io(),
            generation,
            &mut |_| Ok(()),
        )? {
            return Err(changed());
        }
        Ok(())
    }

    fn verify_current(
        &self,
        expected: FileIdentity,
        hook: &mut impl FnMut(Barrier) -> io::Result<()>,
    ) -> io::Result<()> {
        perform(hook, Operation::VerifyCurrent, || {
            self.directory
                .verify_name(&self.target, expected)?
                .require_single_link()?;
            Ok(())
        })
    }

    fn finish(
        &self,
        generation: Generation,
        identity: FileIdentity,
        space: &mut PublicationSpace<2>,
        hook: &mut impl FnMut(Barrier) -> io::Result<()>,
    ) -> io::Result<()> {
        let log = &self.slots[generation.slot];
        perform(hook, Operation::WriteCompletion, || {
            if generation
                .replay
                .is_some_and(|replay| replay.stage == identity)
            {
                space.write(
                    LOG_STREAM,
                    log,
                    generation.total_end() + REPLAY_BYTES,
                    &replay_completion(generation, identity),
                )
            } else {
                space.write(
                    LOG_STREAM,
                    log,
                    generation.intent_end(),
                    &completion_marker(generation.number),
                )
            }
        })?;
        perform(hook, Operation::FlushCompletion, || log.io().flush())
    }
    // This byte can appear only after a successful completion flush. Losing
    // it on restart merely makes discovery conservatively request recovery.
    fn mark_clean(
        &self,
        generation: Generation,
        identity: FileIdentity,
        hook: &mut impl FnMut(Barrier) -> io::Result<()>,
        attempt: &mut Attempt,
    ) -> io::Result<()> {
        let start = if generation
            .replay
            .is_some_and(|replay| replay.stage == identity)
        {
            generation.total_end() + REPLAY_BYTES
        } else {
            generation.intent_end()
        };
        perform(hook, Operation::MarkClean, || {
            self.slots[generation.slot]
                .io()
                .write_all_at(start, &[CLEAN_BYTE])?;
            attempt.clean = true;
            Ok(())
        })
    }
}

fn rollback_flush(
    log: &PinnedFile,
    publication: &mut PublicationCharge,
    flushed: &mut bool,
    hook: &mut impl FnMut(Barrier) -> io::Result<()>,
) -> io::Result<()> {
    perform(
        &mut |barrier| {
            // The caller can keep returning cancellation after refusing
            // intent. Finish the rollback of the now-abandoned write.
            match hook(barrier) {
                Err(error) if error.kind() == io::ErrorKind::Interrupted => Ok(()),
                result => result,
            }
        },
        Operation::RollbackFlush,
        || {
            publication.log_known = None;
            log.io().set_len(0)?;
            publication.log_known = Some(0);
            log.io().flush()?;
            *flushed = true;
            Ok(())
        },
    )
}

fn open_slot(
    workspace: &Directory,
    name: &Name,
    budget: &DiskBudget,
    storage: &mut StorageMeter,
    hook: &mut impl FnMut(Barrier) -> io::Result<()>,
) -> io::Result<PinnedFile> {
    match optional_existing(workspace.open_mutable(name))? {
        Some(file) => Ok(file),
        None => bootstrap_slot(workspace, name, budget, storage, hook),
    }
}

fn bootstrap_slot(
    workspace: &Directory,
    name: &Name,
    budget: &DiskBudget,
    storage: &mut StorageMeter,
    hook: &mut impl FnMut(Barrier) -> io::Result<()>,
) -> io::Result<PinnedFile> {
    let charge = storage.quote([], 1)?;
    let file = perform(hook, Operation::BootstrapSlot, || {
        budget.create_entry(|| {
            workspace.create_file_tracked(name, || {
                storage.charge = charge;
                after_native_create()
            })
        })
    })?;
    perform(hook, Operation::BootstrapFlush, || file.io().flush())?;
    Ok(file)
}

fn wrong_receipt() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "receipt does not match the pending journal intent",
    )
}

fn invalid_record() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid redo record")
}

fn redo_layout(target: &Name, length: u64, exact: bool) -> io::Result<(u64, u64)> {
    let start = payload_offset(target.units().len())? + u64::from(exact) * EXACT_LENGTH_BYTES;
    let end = record_end(start, length)?;
    checked_end(end, REPLAY_BYTES + REPLAY_COMPLETION_BYTES)?;
    Ok((start, end))
}

fn payload_offset(units: usize) -> io::Result<u64> {
    let units = u16::try_from(units).map_err(|_| invalid_record())?;
    Ok(HEADER_BYTES as u64 + u64::from(units) * 2)
}

fn record_end(payload: u64, length: u64) -> io::Result<u64> {
    let end = checked_end(payload, length)?;
    checked_end(end, CHECKSUM_BYTES + COMPLETION_BYTES)
}

fn encode(generation: Generation, target: &Name) -> Vec<u8> {
    let mut header = Vec::with_capacity(generation.payload_start as usize);
    let exact = generation.previous.and_then(|previous| previous.length);
    header.extend_from_slice(if exact.is_some() {
        EXACT_HEADER_TAG
    } else {
        HEADER_TAG
    });
    header.extend_from_slice(&[0; 4]);
    header.extend_from_slice(&generation.number.to_le_bytes());
    header.extend_from_slice(&generation.length.to_le_bytes());
    encode_id(&mut header, Some(generation.stage));
    encode_id(
        &mut header,
        generation.previous.map(|previous| previous.identity),
    );
    header.push(u8::from(generation.sealed));
    header.extend_from_slice(&(target.units().len() as u16).to_le_bytes());
    let check = header_checksum(&header[..HEADER_BYTES]);
    header[4..8].copy_from_slice(&check);
    for unit in target.units() {
        header.extend_from_slice(&unit.to_le_bytes());
    }
    if let Some(length) = exact {
        header.extend_from_slice(&length.to_le_bytes());
    }
    header
}

fn encode_id(header: &mut Vec<u8>, identity: Option<FileIdentity>) {
    let encoded = identity.map(identity_bytes).unwrap_or_default();
    header.extend_from_slice(&encoded);
}

fn identity_bytes(identity: FileIdentity) -> [u8; ID_BYTES] {
    let mut bytes = [0; ID_BYTES];
    bytes[..8].copy_from_slice(&identity.volume_serial.to_le_bytes());
    bytes[8..].copy_from_slice(&identity.id);
    bytes
}

// Keep the original intent and its completion intact while authorizing a
// fresh replay stage. A torn authorization cannot invalidate the payload.
fn replay_authorization(
    generation: Generation,
    stage: FileIdentity,
    restoration: bool,
) -> [u8; REPLAY_BYTES as usize] {
    let mut record = [0; REPLAY_BYTES as usize];
    let check = COMPLETION_BYTES as usize + ID_BYTES;
    record[..8].copy_from_slice(if restoration { RESTORE } else { REPLAY });
    record[8..16].copy_from_slice(&generation.number.to_le_bytes());
    record[16..check].copy_from_slice(&identity_bytes(stage));
    let mut checksum = Checksum::new();
    checksum.update(&record[..check]);
    record[check..].copy_from_slice(&checksum.finish().to_le_bytes());
    record
}

fn replay_completion(
    generation: Generation,
    stage: FileIdentity,
) -> [u8; REPLAY_COMPLETION_BYTES as usize] {
    replay_marker(REPLAY_COMPLETION, generation, stage)
}

fn replay_marker(
    magic: &[u8; 8],
    generation: Generation,
    stage: FileIdentity,
) -> [u8; REPLAY_COMPLETION_BYTES as usize] {
    let mut marker = [0; REPLAY_COMPLETION_BYTES as usize];
    marker[..8].copy_from_slice(magic);
    marker[8..16].copy_from_slice(&generation.number.to_le_bytes());
    marker[16..].copy_from_slice(&identity_bytes(stage));
    marker
}

fn decode_replay(
    mut read: impl FnMut(u64, &mut [u8]) -> io::Result<()>,
    generation: &mut Generation,
    size: u64,
) -> io::Result<()> {
    let start = generation.total_end();
    if size < start + REPLAY_BYTES {
        return Ok(());
    }
    let end = generation.replay_end()?;
    if size > end {
        return Err(invalid_record());
    }
    let mut marker = [0; REPLAY_COMPLETION_BYTES as usize];
    if size == end {
        read(start + REPLAY_BYTES, &mut marker)?;
        let magic = &marker[..8];
        if magic == REPLAY_PREDECESSOR || magic == RESTORE_PREDECESSOR {
            let identity = decode_id(marker.last_chunk().expect("fixed replay identity width"));
            if marker[8..16] != generation.number.to_le_bytes()
                || identity.volume_serial != generation.stage.volume_serial
            {
                return Err(invalid_record());
            }
            generation.replay_predecessor = Some(ReplayPredecessor {
                identity,
                restoration: magic == RESTORE_PREDECESSOR,
            });
        }
        if completion_magic(magic, REPLAY_COMPLETION) {
            if !matches!(magic[0], b'N' | CLEAN_BYTE | RETIRED_REPLAY_BYTE)
                || marker[8..16] != generation.number.to_le_bytes()
            {
                return Err(invalid_record());
            }
            generation.replay_retired = magic[0] == RETIRED_REPLAY_BYTE;
        }
    }
    let mut authorization = [0; REPLAY_BYTES as usize];
    read(start, &mut authorization)?;
    let stage = decode_id(
        authorization[16..]
            .first_chunk()
            .expect("fixed replay identity width"),
    );
    let restoration = &authorization[..8] == RESTORE;
    if stage.volume_serial != generation.stage.volume_serial
        || authorization != replay_authorization(*generation, stage, restoration)
    {
        if !generation.replay_retired && completion_magic(&marker[..8], REPLAY_COMPLETION) {
            return Err(invalid_record());
        }
        return Ok(());
    }
    if generation.replay_retired && marker[16..] == identity_bytes(stage) {
        return Ok(());
    }
    let (complete, clean) = completion_state(marker, replay_completion(*generation, stage));
    if !complete && marker[0] == CLEAN_BYTE && completion_magic(&marker[..8], REPLAY_COMPLETION) {
        return Err(invalid_record());
    }
    generation.replay = Some(Replay {
        stage,
        restoration,
        complete,
        clean,
    });
    Ok(())
}

fn decode_id(data: &[u8; 24]) -> FileIdentity {
    FileIdentity {
        volume_serial: u64::from_le_bytes(*data.first_chunk().expect("fixed identity width")),
        id: *data.last_chunk().expect("fixed identity width"),
    }
}

fn completion_state<const N: usize>(mut observed: [u8; N], expected: [u8; N]) -> (bool, bool) {
    let clean = observed[0] == CLEAN_BYTE;
    if clean {
        observed[0] = expected[0];
    }
    let complete = observed == expected;
    (complete, complete && clean)
}

fn allows_adoption(
    log: &PinnedFile,
    target: &Name,
    identity: FileIdentity,
    length: u64,
) -> io::Result<bool> {
    let size = log.stamp()?.length;
    let mut expected = [0; 16];
    expected[..8].copy_from_slice(EXACT_MAGIC);
    expected[8..].copy_from_slice(&1_u64.to_le_bytes());
    let prefix_size = size.min(expected.len() as u64) as usize;
    let mut prefix = [0_u8; 16];
    log.io().read_exact_at(0, &mut prefix[..prefix_size])?;
    let actual = &prefix[..prefix_size];
    let guarded_prefix = |tag: &[u8; 4]| {
        let width = prefix_size.min(tag.len());
        actual[..width] == tag[..width]
            && (prefix_size <= 8 || actual[8..] == expected[8..prefix_size])
    };
    if actual != &expected[..prefix_size] && !guarded_prefix(EXACT_HEADER_TAG) {
        return Ok(false);
    }
    if size < HEADER_BYTES as u64 {
        // A torn first header in the adoption slot has no replayable intent.
        return Ok(true);
    }
    let mut header = [0; HEADER_BYTES];
    log.io().read_exact_at(0, &mut header)?;
    let (_, _, _, _, previous, _, units) = split_header(&header);
    let name_end = payload_offset(target.units().len())?;
    if decode_id(previous) != identity || usize::from(units) != target.units().len() {
        return Ok(false);
    }
    let mut extension = Vec::with_capacity(target.units().len() * 2 + size_of::<u64>());
    for word in target.units() {
        extension.extend_from_slice(&word.to_le_bytes());
    }
    extension.extend_from_slice(&length.to_le_bytes());
    let mut observed = vec![
        0_u8;
        (size - HEADER_BYTES as u64).min(name_end + EXACT_LENGTH_BYTES - HEADER_BYTES as u64)
            as usize
    ];
    log.io().read_exact_at(HEADER_BYTES as u64, &mut observed)?;
    Ok(observed == extension[..observed.len()])
}

fn decode(
    log: &PositionedFile,
    slot: usize,
    target: &Name,
    volume: u64,
    mut check_length: Option<&mut dyn FnMut(u64) -> io::Result<()>>,
    charge: &mut dyn FnMut(usize) -> io::Result<()>,
) -> io::Result<Option<Generation>> {
    let mut read = |offset, bytes: &mut [u8]| -> io::Result<()> {
        if !bytes.is_empty() {
            charge(bytes.len())?;
            log.read_exact_at(offset, bytes)?;
        }
        Ok(())
    };
    let size = stamp(log.file().as_handle())?.length;
    if size < HEADER_BYTES as u64 {
        let mut magic = [0; MAGIC.len()];
        let prefix = &mut magic[..size.min(MAGIC.len() as u64) as usize];
        read(0, prefix)?;
        let tag = &prefix[..prefix.len().min(HEADER_TAG.len())];
        if !MAGIC.starts_with(prefix)
            && !EXACT_MAGIC.starts_with(prefix)
            && !HEADER_TAG.starts_with(tag)
            && !EXACT_HEADER_TAG.starts_with(tag)
        {
            return Err(invalid_record());
        }
        return Ok(None);
    }
    let mut header = [0_u8; HEADER_BYTES];
    read(0, &mut header)?;
    let (magic, number, length, stage, previous, sealed, units) = split_header(&header);
    let guarded = magic.starts_with(HEADER_TAG) || magic.starts_with(EXACT_HEADER_TAG);
    let exact = magic == EXACT_MAGIC || magic.starts_with(EXACT_HEADER_TAG);
    if (!guarded && !exact && magic != MAGIC)
        || (guarded && magic[4..] != header_checksum(&header))
        || number == 0
        || !matches!(sealed, 0 | 1)
    {
        return Err(invalid_record());
    }
    let name_end = payload_offset(usize::from(units))?;
    let payload_start = name_end + u64::from(exact) * EXACT_LENGTH_BYTES;
    record_end(payload_start, length).map_err(|_| invalid_record())?;
    if !check_intent_length(size, payload_start, length, &mut check_length)? {
        return Ok(None);
    }
    let previous_id = (*previous != [0; ID_BYTES]).then(|| decode_id(previous));
    let mut exact_length = [0; EXACT_LENGTH_BYTES as usize];
    if exact {
        read(name_end, &mut exact_length)?;
    }
    let previous = previous_id.map(|identity| Predecessor {
        identity,
        length: exact.then(|| u64::from_le_bytes(exact_length)),
    });
    let generation = Generation {
        number,
        slot,
        length,
        payload_start,
        stage: decode_id(stage),
        previous,
        sealed: sealed == 1,
        complete: false,
        clean: false,
        replay: None,
        replay_predecessor: None,
        replay_retired: false,
    };
    let mut names_match = usize::from(units) == target.units().len();
    let mut crc = Checksum::new();
    crc.update(&header);
    if check_length.is_some() {
        stream(u64::from(units) * 2, |offset, bytes| {
            read(HEADER_BYTES as u64 + offset, bytes)?;
            crc.update(bytes);
            names_match &= name_chunk_matches(target, offset, bytes);
            Ok(())
        })?;
        if exact {
            crc.update(&exact_length);
        }
        stream(length, |offset, bytes| {
            read(payload_start + offset, bytes)?;
            crc.update(bytes);
            Ok(())
        })?;
        let mut check = [0_u8; CHECKSUM_BYTES as usize];
        read(payload_start + length, &mut check)?;
        if crc.finish() != u32::from_le_bytes(check) {
            if size > generation.intent_end() {
                return Err(invalid_record());
            }
            return Ok(None);
        }
    } else if names_match {
        // Discovery reads only the bounded target name and completion
        // metadata. Full CRC and payload checks belong to recovery.
        stream(u64::from(units) * 2, |offset, bytes| {
            read(HEADER_BYTES as u64 + offset, bytes)?;
            names_match &= name_chunk_matches(target, offset, bytes);
            Ok(())
        })?;
    }
    if !names_match
        || generation.stage.volume_serial != volume
        || previous.is_some_and(|old| old.identity.volume_serial != volume)
        || (exact && previous.is_none())
        || (!exact && (number == 1) != previous.is_none())
    {
        return Err(invalid_record());
    }
    let (complete, clean) = if size >= generation.total_end() {
        let mut marker = [0_u8; COMPLETION_BYTES as usize];
        read(generation.intent_end(), &mut marker)?;
        let state = completion_state(marker, completion_marker(number));
        if !state.0 && completion_magic(&marker[..8], COMPLETION) {
            return Err(invalid_record());
        }
        state
    } else {
        (false, false)
    };
    let mut generation = Generation {
        complete,
        clean,
        ..generation
    };
    decode_replay(read, &mut generation, size)?;
    Ok(Some(generation))
}

fn completion_magic(bytes: &[u8], expected: &[u8; 8]) -> bool {
    bytes[1..] == expected[1..]
}

fn header_checksum(header: &[u8]) -> [u8; 4] {
    let mut crc = Checksum::new();
    crc.update(&header[..4]);
    crc.update(&header[8..]);
    crc.finish().to_le_bytes()
}

fn check_intent_length(
    size: u64,
    payload_start: u64,
    length: u64,
    check_length: &mut Option<&mut dyn FnMut(u64) -> io::Result<()>>,
) -> io::Result<bool> {
    if record_end(payload_start, length).is_err() || size < payload_start + length + CHECKSUM_BYTES
    {
        return Ok(false);
    }
    if let Some(check) = check_length {
        check(length)?;
    }
    Ok(true)
}

fn name_chunk_matches(target: &Name, offset: u64, bytes: &[u8]) -> bool {
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .enumerate()
        .all(|(index, &word)| {
            target.units().get(offset as usize / 2 + index) == Some(&u16::from_le_bytes(word))
        })
}

fn completion_marker(number: u64) -> [u8; COMPLETION_BYTES as usize] {
    let mut marker = [0_u8; COMPLETION_BYTES as usize];
    marker[..8].copy_from_slice(COMPLETION);
    marker[8..].copy_from_slice(&number.to_le_bytes());
    marker
}

fn split_header(
    header: &[u8; HEADER_BYTES],
) -> (&[u8; 8], u64, u64, &[u8; 24], &[u8; 24], u8, u16) {
    let (magic, remaining) = header.split_first_chunk::<8>().expect("magic");
    let (number, remaining) = remaining.split_first_chunk::<8>().expect("generation");
    let (length, remaining) = remaining.split_first_chunk::<8>().expect("length");
    let (stage, remaining) = remaining.split_first_chunk::<24>().expect("stage ID");
    let (previous, remaining) = remaining.split_first_chunk::<24>().expect("previous ID");
    let (sealed, units) = remaining.split_first().expect("sealed flag");
    (
        magic,
        u64::from_le_bytes(*number),
        u64::from_le_bytes(*length),
        stage,
        previous,
        *sealed,
        u16::from_le_bytes(*units.first_chunk().expect("name units")),
    )
}

fn stream(length: u64, mut visit: impl FnMut(u64, &mut [u8]) -> io::Result<()>) -> io::Result<()> {
    let mut buffer = vec![0_u8; length.min(BUFFER_BYTES as u64) as usize];
    let mut offset = 0;
    while offset < length {
        let count = (length - offset).min(buffer.len() as u64) as usize;
        visit(offset, &mut buffer[..count])?;
        offset += count as u64;
    }
    Ok(())
}

fn matches_payload(
    file: &PinnedFile,
    log: &PositionedFile,
    generation: Generation,
    charge: &mut dyn FnMut(usize) -> io::Result<()>,
) -> io::Result<bool> {
    let before = file.stamp()?.require_single_link()?;
    if before.length != generation.length {
        return Ok(false);
    }
    let mut other = vec![0_u8; generation.length.min(BUFFER_BYTES as u64) as usize];
    let mut equal = true;
    stream(generation.length, |offset, bytes| {
        charge(bytes.len())?;
        file.io().read_exact_at(offset, bytes)?;
        let comparison = &mut other[..bytes.len()];
        charge(comparison.len())?;
        log.read_exact_at(generation.payload_start + offset, comparison)?;
        equal &= bytes == comparison;
        Ok(())
    })?;
    let after = file.stamp()?.require_single_link()?;
    if (
        before.identity,
        before.length,
        before.last_write,
        before.change,
    ) != (after.identity, after.length, after.last_write, after.change)
    {
        return Err(changed());
    }
    Ok(equal)
}

// CRC-32 detects incomplete writes. Its input has already been validated
// before intent creation and both logs are protected by the owner DACL.
struct Checksum(u32);

impl Checksum {
    fn new() -> Self {
        Self(u32::MAX)
    }

    fn update(&mut self, bytes: &[u8]) {
        const TABLE: [u32; 256] = {
            let mut table = [0_u32; 256];
            let mut index = 0;
            while index < 256 {
                let mut crc = index as u32;
                let mut bit = 0;
                while bit < 8 {
                    crc = (crc >> 1) ^ (0xedb8_8320 & 0_u32.wrapping_sub(crc & 1));
                    bit += 1;
                }
                table[index] = crc;
                index += 1;
            }
            table
        };
        for byte in bytes {
            self.0 = TABLE[((self.0 ^ u32::from(*byte)) & 255) as usize] ^ (self.0 >> 8);
        }
    }

    fn finish(self) -> u32 {
        !self.0
    }
}

#[cfg(test)]
mod faults {
    use super::Measurement;
    use std::{cell::Cell, io};

    thread_local! {
        pub(super) static CREATE: Cell<bool> = const { Cell::new(false) };
        pub(super) static LOG: Cell<bool> = const { Cell::new(false) };
        pub(super) static TARGET: Cell<bool> = const { Cell::new(false) };
        pub(super) static INTENT_BYTES: Cell<Option<usize>> = const { Cell::new(None) };
        pub(super) static CONFIRM_INTENT: Cell<bool> = const { Cell::new(false) };
    }

    pub(super) fn take_measurement(measurement: Measurement) -> Option<io::Error> {
        let fault = match measurement {
            Measurement::Log => &LOG,
            Measurement::Target => &TARGET,
        };
        fault
            .replace(false)
            .then(|| io::Error::other("injected settlement measurement"))
    }

    pub(super) fn after_native_create() -> io::Result<()> {
        if CREATE.replace(false) {
            Err(io::Error::other("injected native create verification"))
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct JournalFixture(std::path::PathBuf);

    impl JournalFixture {
        fn new() -> (Self, Directory) {
            let path = std::path::PathBuf::from(
                std::env::var_os("NACRE_TEST_FILE_ROOT").expect("NACRE_TEST_FILE_ROOT"),
            );
            let parent = Directory::open(&path).unwrap();
            let name = random_name("settlement-").unwrap();
            let directory = parent.create_private_child(&name).unwrap();
            (Self(path.join(name.to_os_string())), directory)
        }
    }

    impl Drop for JournalFixture {
        fn drop(&mut self) {
            if let Err(error) = std::fs::remove_dir_all(&self.0) {
                eprintln!("cleanup {}: {error}", self.0.display());
            }
        }
    }

    fn fixture_open<'a>(
        directory: &'a Directory,
        allowance: StorageAllowance,
        hook: &mut impl FnMut(Barrier) -> io::Result<()>,
    ) -> Result<(Journal<'a>, StorageCharge), PublishError> {
        Journal::open_with_allowance(
            directory,
            &Name::text("redo").unwrap(),
            &Name::text("current").unwrap(),
            allowance,
            |_| Ok(()),
            hook,
        )
    }

    #[test]
    fn win_recovery_payload_refusal_preserves_decoded_states() {
        use std::fs;

        #[derive(Clone, Copy, Debug)]
        enum State {
            First,
            Replacement,
            ExactPredecessor,
            ReplayStarted,
        }

        let target = Name::text("current").unwrap();
        let workspace = Name::text("redo").unwrap();
        let allowance = StorageAllowance::UNLIMITED;
        let payload = b"latest intent";
        for state in [
            State::First,
            State::Replacement,
            State::ExactPredecessor,
            State::ReplayStarted,
        ] {
            let (fixture, directory) = JournalFixture::new();
            let open = || {
                Journal::open_for_recovery(
                    &directory,
                    &workspace,
                    &target,
                    allowance,
                    |_| Ok(()),
                    &mut |_| Ok(()),
                )
                .unwrap()
                .0
            };
            let mut journal = open();
            let replacement = matches!(state, State::Replacement | State::ExactPredecessor);
            if replacement {
                journal
                    .commit(&b"older"[..], 5, false, |_| Ok(()), &mut |_| Ok(()))
                    .unwrap();
            }
            let mut at_rename = |at| {
                if at == Barrier::Before(Operation::Rename) {
                    Err(io::ErrorKind::Interrupted.into())
                } else {
                    Ok(())
                }
            };
            let interrupted = if matches!(state, State::ExactPredecessor) {
                drop(journal);
                let file = directory.open_mutable(&target).unwrap();
                file.io().set_len(1).unwrap();
                let predecessor = RepairAuthorization {
                    identity: file.identity(),
                    length: 1,
                };
                drop(file);
                journal = open();
                journal
                    .repair(
                        predecessor,
                        payload.as_slice(),
                        payload.len() as u64,
                        CommitOptions {
                            sealed: false,
                            allowance,
                        },
                        |_| Ok(()),
                        &mut at_rename,
                    )
                    .unwrap_err()
            } else {
                journal
                    .commit(
                        payload.as_slice(),
                        payload.len() as u64,
                        false,
                        |_| Ok(()),
                        &mut at_rename,
                    )
                    .unwrap_err()
            };
            assert!(interrupted.recovery_required, "{state:?}: {interrupted:?}");
            drop(journal);

            if matches!(state, State::ReplayStarted) {
                let error =
                    Journal::open_with_progress(&directory, &workspace, &target, &mut |at| {
                        if at == Barrier::After(Operation::ReplayRename) {
                            Err(io::ErrorKind::Interrupted.into())
                        } else {
                            Ok(())
                        }
                    })
                    .err()
                    .unwrap();
                assert_eq!(error.progress, Progress::Published);
            }
            let filenames = [
                "current",
                "redo/slot-a",
                "redo/slot-b",
                "redo/pending-stage",
            ];
            let snapshot =
                || filenames.map(|name| optional_existing(fs::read(fixture.0.join(name))).unwrap());
            let before = snapshot();
            for _ in 0..2 {
                let mut calls = 0;
                let failure = Journal::open_for_recovery_with_payload(
                    &directory,
                    &workspace,
                    &target,
                    allowance,
                    |_| Ok(()),
                    |reader, length| {
                        calls += 1;
                        assert_eq!(length, payload.len() as u64);
                        let mut bytes = Vec::new();
                        reader.read_to_end(&mut bytes)?;
                        assert_eq!(bytes, payload);
                        assert_eq!(reader.read(&mut [0])?, 0);
                        Err(io::ErrorKind::PermissionDenied.into())
                    },
                    &mut |at| {
                        assert!(
                            matches!(
                                at,
                                Barrier::Before(Operation::AcquireLease)
                                    | Barrier::After(Operation::AcquireLease)
                            ),
                            "{state:?}: {at:?}"
                        );
                        Ok(())
                    },
                )
                .err()
                .unwrap();
                assert_eq!(calls, 1, "{state:?}");
                assert_eq!(failure.error.kind(), io::ErrorKind::PermissionDenied);
                assert!(
                    failure
                        .error
                        .to_string()
                        .contains("journal and target unchanged")
                );
                assert_eq!(snapshot(), before, "{state:?}");
            }
            let hook = &mut |_| Ok(());
            let journal = match state {
                State::First => Journal::open(&directory, &workspace, &target, hook).unwrap(),
                State::Replacement => {
                    Journal::open_with_progress(&directory, &workspace, &target, hook).unwrap()
                }
                State::ExactPredecessor => {
                    let mut lengths = Vec::new();
                    let (journal, _) = Journal::open_with_allowance(
                        &directory,
                        &workspace,
                        &target,
                        allowance,
                        |length| {
                            lengths.push(length);
                            Ok(())
                        },
                        hook,
                    )
                    .unwrap();
                    assert_eq!(lengths, [5, payload.len() as u64]);
                    journal
                }
                State::ReplayStarted => open(),
            };
            assert_eq!(journal.generation(), Some(if replacement { 2 } else { 1 }));
            assert_eq!(fs::read(fixture.0.join("current")).unwrap(), payload);
            journal.validate_current().unwrap();
            drop(journal);
            assert_eq!(open().generation(), Some(if replacement { 2 } else { 1 }));
        }
    }

    #[test]
    fn win_metered_redo_verifies_each_read() {
        let (fixture, directory) = JournalFixture::new();
        let target = Name::text("current").unwrap();
        let workspace = Name::text("redo").unwrap();
        let payload = b"published payload";
        let mut journal = Journal::open(&directory, &workspace, &target, &mut |_| Ok(())).unwrap();
        journal
            .commit(
                payload.as_slice(),
                payload.len() as u64,
                false,
                |_| Ok(()),
                &mut |_| Ok(()),
            )
            .unwrap();
        drop(journal);

        let redo: usize = ["slot-a", "slot-b"]
            .iter()
            .map(|name| {
                std::fs::metadata(fixture.0.join("redo").join(name))
                    .unwrap()
                    .len() as usize
            })
            .sum();
        // The decoder reads the redo bytes once, then compares the target
        // with a second read of the saved payload.
        let demand = redo + 2 * payload.len();
        for offset in [-1isize, 0, 1] {
            let mut remaining = demand.checked_add_signed(offset).unwrap();
            let opened = read_verified_current_metered(
                &directory,
                &workspace,
                &target,
                |_| Ok(()),
                |length| {
                    remaining = remaining
                        .checked_sub(length)
                        .ok_or(io::ErrorKind::StorageFull)?;
                    Ok(())
                },
            );
            if offset < 0 {
                assert_eq!(opened.err().unwrap().kind(), io::ErrorKind::StorageFull);
            } else {
                assert_eq!(
                    opened.unwrap().stamp().unwrap().length,
                    payload.len() as u64
                );
                assert_eq!(remaining, offset as usize);
            }
        }
    }

    #[test]
    fn win_recovery_payload_validates_legacy_before_bootstrap() {
        let (fixture, directory) = JournalFixture::new();
        let target = Name::text("current").unwrap();
        let workspace = Name::text("redo").unwrap();
        let file = directory.create_file(&target).unwrap();
        let payload = b"legacy";
        file.io().write_all_at(0, payload).unwrap();
        drop(file);
        let mut verify = |reader: &mut dyn Read, length| {
            assert_eq!(length, payload.len() as u64);
            let mut bytes = [0; 6];
            reader.read_exact(&mut bytes)?;
            assert_eq!(&bytes, payload);
            assert_eq!(reader.read(&mut [0])?, 0);
            assert!(directory.open_mutable(&target).is_err());
            assert!(Lease::try_acquire_writer(&directory)?.is_none());
            Ok(())
        };
        let open = |check: &mut VerifyRecovery<'_>| {
            Journal::open_for_recovery_with_payload(
                &directory,
                &workspace,
                &target,
                StorageAllowance::UNLIMITED,
                |_| Ok(()),
                check,
                &mut |_| Ok(()),
            )
        };
        let refused = open(&mut |reader, length| {
            verify(reader, length)?;
            Err(io::ErrorKind::PermissionDenied.into())
        })
        .err()
        .unwrap();
        assert_eq!(refused.error.kind(), io::ErrorKind::PermissionDenied);
        assert!(directory.probe(&workspace).unwrap().is_none());
        assert_eq!(std::fs::read(fixture.0.join("current")).unwrap(), payload);
        let (mut journal, _) = open(&mut verify).unwrap();
        assert_eq!(journal.generation(), Some(0));
        journal
            .commit(&b"next"[..], 4, false, |_| Ok(()), &mut |_| Ok(()))
            .unwrap();
        drop(journal);

        let missing = Name::text("missing").unwrap();
        let missing_redo = Name::text("redo-missing").unwrap();
        let (journal, _) = Journal::open_for_recovery_with_payload(
            &directory,
            &missing_redo,
            &missing,
            StorageAllowance::UNLIMITED,
            |_| Ok(()),
            |_, _| panic!("absent target with no intent"),
            &mut |_| Ok(()),
        )
        .unwrap();
        assert_eq!(journal.generation(), None);
    }

    #[test]
    fn win_recovery_payload_refusal_precedes_settlement() {
        let (fixture, directory) = JournalFixture::new();
        let allowance = StorageAllowance::UNLIMITED;
        let (mut journal, _) = fixture_open(&directory, allowance, &mut |_| Ok(())).unwrap();
        journal
            .commit(&b"current"[..], 7, false, |_| Ok(()), &mut |_| Ok(()))
            .unwrap();
        let failure = journal
            .commit(&b"abandoned"[..], 9, false, |_| Ok(()), &mut |at| {
                if at == Barrier::Before(Operation::WriteIntent) {
                    faults::TARGET.set(true);
                    Err(io::ErrorKind::Interrupted.into())
                } else if at == Barrier::Before(Operation::RollbackFlush) {
                    // A cancellation would be ignored during the rollback.
                    Err(io::Error::other("rollback flush"))
                } else {
                    Ok(())
                }
            })
            .unwrap_err();
        assert!(failure.settlement_pending);
        drop(journal);

        let abandoned = fixture.0.join("redo/slot-b");
        let before = std::fs::read(&abandoned).unwrap();
        assert!(!before.is_empty());
        let target = Name::text("current").unwrap();
        let workspace = Name::text("redo").unwrap();
        let failure = Journal::open_for_recovery_with_payload(
            &directory,
            &workspace,
            &target,
            allowance,
            |_| Ok(()),
            |input, length| {
                assert_eq!(length, 7);
                let mut bytes = [0; 7];
                input.read_exact(&mut bytes)?;
                assert_eq!(&bytes, b"current");
                Err(io::ErrorKind::PermissionDenied.into())
            },
            &mut |_| Ok(()),
        )
        .err()
        .unwrap();
        assert_eq!(failure.error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(std::fs::read(&abandoned).unwrap(), before);
        assert_eq!(
            std::fs::read(fixture.0.join("current")).unwrap(),
            b"current"
        );

        let (journal, _) = fixture_open(&directory, allowance, &mut |_| Ok(())).unwrap();
        assert_eq!(journal.generation(), Some(1));
        assert_eq!(std::fs::metadata(abandoned).unwrap().len(), 0);
    }

    #[test]
    fn win_final_measurement_faults_keep_charge_and_rollback_state() {
        let contents = [0x93; 4137];
        let length = contents.len() as u64;
        for (measurement, fault) in [
            (Measurement::Log, &faults::LOG),
            (Measurement::Target, &faults::TARGET),
        ] {
            for rollback in [None, Some(true), Some(false)] {
                let (_fixture, directory) = JournalFixture::new();
                let (mut journal, bootstrap) =
                    fixture_open(&directory, StorageAllowance::UNLIMITED, &mut |_| Ok(())).unwrap();
                let total = journal.planned_redo_size(length).unwrap();
                let unit = bootstrap.allocation_unit.get();
                let hook = &mut |at| {
                    if rollback.is_none() && at == Barrier::After(Operation::MarkClean) {
                        fault.set(true);
                    }
                    if rollback.is_some() && at == Barrier::Before(Operation::WriteIntent) {
                        fault.set(true);
                        return Err(io::Error::other("injected cancellation"));
                    }
                    if rollback == Some(false) && at == Barrier::Before(Operation::RollbackFlush) {
                        return Err(io::Error::other("injected rollback flush failure"));
                    }
                    Ok(())
                };
                let failure = journal
                    .commit(contents.as_slice(), length, false, |_| Ok(()), hook)
                    .unwrap_err();
                let expected_progress = if rollback.is_none() {
                    Progress::Published
                } else {
                    Progress::Unpublished
                };
                let expected_units = match rollback {
                    None => total.div_ceil(unit) + length.div_ceil(unit),
                    Some(true) => 0,
                    Some(false) => (total - COMPLETION_BYTES - CHECKSUM_BYTES).div_ceil(unit),
                };
                let expected_entries = u64::from(rollback.is_none());
                let deferred = rollback.is_some() && matches!(measurement, Measurement::Target);
                println!(
                    "log measurement={} rollback={rollback:?}: expected {expected_progress:?}, {expected_units} allocation units and {expected_entries} entries, deferred={deferred}, observed {failure:?}",
                    matches!(measurement, Measurement::Log)
                );
                assert_eq!(failure.progress, expected_progress);
                assert_eq!(failure.settlement_pending, deferred);
                assert_eq!(
                    failure.recovery_required,
                    rollback != Some(true) || deferred
                );
                assert_eq!(failure.recovery_receipt, None);
                let charge = failure.charge.unwrap();
                assert_eq!(
                    (charge.allocation_units, charge.entries),
                    (expected_units, expected_entries)
                );
                if rollback == Some(false) {
                    assert!(
                        journal
                            .commit(contents.as_slice(), length, false, |_| Ok(()), &mut |_| Ok(
                                ()
                            ))
                            .unwrap_err()
                            .recovery_required
                    );
                }

                drop(journal);
                let (opened, charge) =
                    fixture_open(&directory, StorageAllowance::UNLIMITED, &mut |_| Ok(())).unwrap();
                assert_eq!(opened.generation(), rollback.is_none().then_some(1));
                assert_eq!((charge.allocation_units, charge.entries), (0, 0));
                drop(opened);
                let (_, charge) =
                    fixture_open(&directory, StorageAllowance::UNLIMITED, &mut |_| Ok(())).unwrap();
                assert_eq!((charge.allocation_units, charge.entries), (0, 0));
            }
        }
    }

    #[test]
    fn win_deferred_charge_and_replay_are_debited_once() {
        let contents = [0x93; 4137];
        let length = contents.len() as u64;
        for delta in [-1, 0, 1] {
            let (_fixture, directory) = JournalFixture::new();
            let (mut journal, bootstrap) =
                fixture_open(&directory, StorageAllowance::UNLIMITED, &mut |_| Ok(())).unwrap();
            let unit = bootstrap.allocation_unit.get();
            let total = journal.planned_redo_size(length).unwrap();
            let demand = ((total + REPLAY_BYTES + REPLAY_COMPLETION_BYTES).div_ceil(unit)
                + length.div_ceil(unit))
                * unit;
            let failure = journal
                .commit(contents.as_slice(), length, false, |_| Ok(()), &mut |at| {
                    if at == Barrier::After(Operation::WriteIntent) {
                        faults::TARGET.set(true);
                        return Err(io::Error::other("injected interruption"));
                    }
                    Ok(())
                })
                .unwrap_err();
            assert!(failure.settlement_pending);
            let paid = failure.charge.unwrap();
            assert_eq!(paid.entries, 0);
            assert_eq!(
                paid.allocation_units,
                (total - COMPLETION_BYTES).div_ceil(unit)
            );
            assert!(failure.recovery_receipt.is_none());
            drop(journal);
            let supplied = (demand - paid.allocation_units * unit)
                .checked_add_signed(delta)
                .unwrap();
            let first = fixture_open(
                &directory,
                StorageAllowance {
                    bytes: supplied,
                    entries: 1,
                },
                &mut |_| Ok(()),
            );
            println!(
                "deferred and replay supply {supplied} bytes for {demand} bytes: expected admission {}, observed {}",
                delta >= 0,
                first.is_ok()
            );
            let mut billed = paid.allocation_units;
            if let Ok((journal, charge)) = first {
                assert!(delta >= 0);
                assert_eq!(journal.generation(), Some(1));
                billed += charge.allocation_units;
                assert_eq!(charge.entries, 1);
            } else {
                assert!(delta < 0);
                let failure = first.err().unwrap();
                assert_eq!(failure.error.kind(), io::ErrorKind::StorageFull);
                let charge = failure.charge.unwrap();
                assert_eq!(charge.entries, 0);
                billed += charge.allocation_units;
                let (journal, charge) = fixture_open(
                    &directory,
                    StorageAllowance {
                        bytes: demand - billed * unit,
                        entries: 1,
                    },
                    &mut |_| Ok(()),
                )
                .unwrap();
                assert_eq!(journal.generation(), Some(1));
                assert_eq!(charge.entries, 1);
                billed += charge.allocation_units;
            }
            assert_eq!(billed * unit, demand);
            let (_, charge) = fixture_open(
                &directory,
                StorageAllowance {
                    bytes: 0,
                    entries: 0,
                },
                &mut |_| Ok(()),
            )
            .unwrap();
            assert_eq!((charge.allocation_units, charge.entries), (0, 0));
        }
    }

    #[test]
    fn win_settlement_after_another_process_replays() {
        const CHILD: &str = "NACRE_TEST_SETTLEMENT_CHILD";
        if let Some(path) = std::env::var_os(CHILD) {
            let directory = Directory::open_private(std::path::Path::new(&path)).unwrap();
            let (journal, charge) =
                fixture_open(&directory, StorageAllowance::UNLIMITED, &mut |_| Ok(())).unwrap();
            if let Some(latest) = journal.latest {
                let unit = charge.allocation_unit.get();
                let current = journal.current.as_ref().unwrap().stamp().unwrap();
                let log = journal.slots[latest.slot].stamp().unwrap();
                let length = current.length;
                assert_eq!(length, latest.length);
                assert_eq!(log.length, latest.replay_end().unwrap());
                assert_eq!(current.links, 1);
                assert!(
                    journal
                        .workspace
                        .probe(&journal.stage_name)
                        .unwrap()
                        .is_none()
                );
                println!(
                    "replay retained {} redo bytes ({} allocated), {} target bytes ({} allocated), ID {:?}",
                    log.length, log.allocated, current.length, current.allocated, current.identity,
                );
                assert_eq!(
                    charge.allocation_units,
                    latest.replay_end().unwrap().div_ceil(unit)
                        - latest.intent_end().div_ceil(unit)
                        + length.div_ceil(unit)
                );
                assert_eq!(charge.entries, 1);
            } else {
                assert_eq!((charge.allocation_units, charge.entries), (0, 0));
            }
            if std::env::var_os("NACRE_TEST_SETTLEMENT_ROTATE").is_some() {
                let mut journal = journal;
                let replacements = if journal.latest.is_some() { 2 } else { 3 };
                for i in 0..replacements {
                    let data = [i; 5];
                    journal
                        .commit(
                            data.as_slice(),
                            data.len() as u64,
                            false,
                            |_| Ok(()),
                            &mut |_| Ok(()),
                        )
                        .unwrap();
                }
            }
            return;
        }

        for length in 3903..=3905 {
            for (rotate, rollback) in [(false, false), (true, false), (true, true)] {
                let (fixture, directory) = JournalFixture::new();
                let (mut journal, bootstrap) =
                    fixture_open(&directory, StorageAllowance::UNLIMITED, &mut |_| Ok(())).unwrap();
                let unit = bootstrap.allocation_unit.get();
                let contents = vec![0x93; length];
                let failure = journal
                    .commit(
                        contents.as_slice(),
                        length as u64,
                        false,
                        |_| Ok(()),
                        &mut |at| {
                            let cut = if rollback {
                                Barrier::Before(Operation::WriteIntent)
                            } else {
                                Barrier::After(Operation::WriteIntent)
                            };
                            if at == cut {
                                faults::TARGET.set(true);
                                faults::LOG.set(rotate);
                                return Err(io::Error::other("injected interruption"));
                            }
                            if rollback && at == Barrier::Before(Operation::RollbackFlush) {
                                return Err(io::Error::other("injected rollback failure"));
                            }
                            Ok(())
                        },
                    )
                    .unwrap_err();
                let retained = length as u64 + 93 - u64::from(rollback) * CHECKSUM_BYTES;
                assert_eq!(journal.slots[0].stamp().unwrap().length, retained);
                drop(journal);
                let mut child = std::process::Command::new(std::env::current_exe().unwrap());
                child
                    .args([
                        "--exact",
                        "windows::commit::tests::win_settlement_after_another_process_replays",
                        "--show-output",
                    ])
                    .env(CHILD, &fixture.0);
                if rotate {
                    child.env("NACRE_TEST_SETTLEMENT_ROTATE", "1");
                }
                let output = child.output().unwrap();
                assert!(output.status.success(), "{output:?}");
                assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));

                let intent_units = retained.div_ceil(unit);
                let paid = failure.charge.map_or(0, |charge| charge.allocation_units);
                assert_eq!(
                    paid, intent_units,
                    "the failed commit already knew its retained log charge"
                );
                assert_eq!(failure.charge.unwrap().entries, 0);
                let target_id = directory
                    .probe(&Name::text("current").unwrap())
                    .unwrap()
                    .unwrap()
                    .identity;
                for bytes in [unit - 1, unit, unit + 1, 0] {
                    let (opened, charge) = fixture_open(
                        &directory,
                        StorageAllowance { bytes, entries: 0 },
                        &mut |_| Ok(()),
                    )
                    .unwrap();
                    assert_eq!(opened.generation(), Some(if rotate { 3 } else { 1 }));
                    assert_eq!(opened.current.as_ref().unwrap().identity(), target_id);
                    assert_eq!((charge.allocation_units, charge.entries), (0, 0));
                }
            }
        }
    }

    #[test]
    fn win_native_create_ownership_precedes_verification() {
        for operation in [
            Operation::AcquireLease,
            Operation::BootstrapDirectory,
            Operation::BootstrapSlot,
            Operation::CreateStage,
        ] {
            for cut in ["before", "inside", "after"] {
                let (_fixture, directory) = JournalFixture::new();
                let workspace = Name::text("redo").unwrap();
                if operation != Operation::AcquireLease {
                    drop(Lease::acquire_writer(&directory).unwrap());
                }
                if operation == Operation::BootstrapSlot {
                    directory.create_private_child(&workspace).unwrap();
                }
                let mut fault = |at| {
                    if at == Barrier::Before(operation) && cut == "inside" {
                        faults::CREATE.set(true);
                    }
                    if (at == Barrier::Before(operation) && cut == "before")
                        || (at == Barrier::After(operation) && cut == "after")
                    {
                        return Err(io::Error::other("injected create barrier"));
                    }
                    Ok(())
                };
                let failure = if operation == Operation::CreateStage {
                    let (mut journal, _) =
                        fixture_open(&directory, StorageAllowance::UNLIMITED, &mut |_| Ok(()))
                            .unwrap();
                    journal
                        .commit(b"payload".as_slice(), 7, false, |_| Ok(()), &mut fault)
                        .unwrap_err()
                } else {
                    fixture_open(&directory, StorageAllowance::UNLIMITED, &mut fault)
                        .err()
                        .unwrap()
                };
                assert!(failure.error.to_string().contains("injected"));
                assert!(!faults::CREATE.get());
                let expected = u64::from(cut != "before" && operation != Operation::CreateStage);
                let charge = failure.charge.unwrap();
                println!(
                    "{operation:?} {cut}: expected {expected} retained entries and zero allocation units, observed {charge:?}"
                );
                assert_eq!((charge.entries, charge.allocation_units), (expected, 0));
                let (journal, charge) =
                    fixture_open(&directory, StorageAllowance::UNLIMITED, &mut |_| Ok(())).unwrap();
                let bootstrap = match operation {
                    Operation::AcquireLease => 4,
                    Operation::BootstrapDirectory => 3,
                    Operation::BootstrapSlot => 2,
                    Operation::CreateStage => 0,
                    _ => unreachable!(),
                };
                assert_eq!(charge.entries, bootstrap - expected);
                assert!(
                    journal
                        .workspace
                        .probe(&journal.stage_name)
                        .unwrap()
                        .is_none()
                );
            }
        }
    }

    #[test]
    fn win_intent_checksum_short_writes_never_issue_receipts() {
        for written in 0..=4 {
            let (_fixture, directory) = JournalFixture::new();
            let (mut journal, _) =
                fixture_open(&directory, StorageAllowance::UNLIMITED, &mut |_| Ok(())).unwrap();
            faults::INTENT_BYTES.set(Some(written));
            let failure = journal
                .commit(b"payload".as_slice(), 7, false, |_| Ok(()), &mut |_| Ok(()))
                .unwrap_err();
            let complete = written == 4;
            println!(
                "checksum wrote {written} of 4 bytes before error: expected valid intent={complete}, observed recovery={} receipt={}",
                failure.recovery_required,
                failure.recovery_receipt.is_some()
            );
            assert_eq!(failure.recovery_required, complete);
            assert_eq!(failure.recovery_receipt.is_some(), complete);
            assert_eq!(
                failure.charge.unwrap().allocation_units,
                u64::from(complete)
            );
            let slot = &journal.slots[0];
            assert_eq!(slot.stamp().unwrap().length, if complete { 100 } else { 0 });
            drop(journal);
            if let Some(receipt) = failure.recovery_receipt {
                let (journal, _) = Journal::reopen_with_receipt(
                    &directory,
                    &Name::text("redo").unwrap(),
                    &Name::text("current").unwrap(),
                    &receipt,
                    StorageAllowance::UNLIMITED,
                    |_| Ok(()),
                    &mut |_| Ok(()),
                )
                .unwrap();
                assert_eq!(journal.generation(), Some(1));
            } else {
                let (journal, _) =
                    fixture_open(&directory, StorageAllowance::UNLIMITED, &mut |_| Ok(())).unwrap();
                assert!(journal.generation().is_none());
            }
        }
    }

    #[test]
    fn win_indeterminate_intent_waits_for_reopen_without_a_receipt() {
        let (_fixture, directory) = JournalFixture::new();
        let (mut journal, _) =
            fixture_open(&directory, StorageAllowance::UNLIMITED, &mut |_| Ok(())).unwrap();
        faults::INTENT_BYTES.set(Some(CHECKSUM_BYTES as usize));
        faults::CONFIRM_INTENT.set(true);
        let failure = journal
            .commit(b"payload".as_slice(), 7, false, |_| Ok(()), &mut |_| Ok(()))
            .unwrap_err();
        println!(
            "checksum readback error: expected required recovery without a receipt, observed {failure:?}"
        );
        assert!(failure.recovery_required);
        assert!(failure.recovery_receipt.is_none());
        assert_eq!(failure.charge.unwrap().allocation_units, 1);
        assert!(
            directory
                .probe(&Name::text("current").unwrap())
                .unwrap()
                .is_none()
        );
        drop(journal);
        let (journal, _) =
            fixture_open(&directory, StorageAllowance::UNLIMITED, &mut |_| Ok(())).unwrap();
        assert_eq!(journal.generation(), Some(1));
    }

    #[test]
    fn win_caller_storage_allowance_rounds_streams_independently() {
        let allocation_unit = NonZeroU64::new(4_096).unwrap();
        let length = 4_137;
        let total = record_end(payload_offset("current".len()).unwrap(), length).unwrap();
        for (bytes, entries, expected) in [
            (16_383, 1, false),
            (16_384, 1, true),
            (16_385, 1, true),
            (16_384, 0, false),
            (16_384, 2, true),
        ] {
            let meter = StorageMeter::new(allocation_unit, StorageAllowance { bytes, entries });
            let quote = meter.quote([meter.units(total), meter.units(length)], 1);
            let observed = quote.is_ok();
            println!("{bytes} bytes and {entries} entries: admitted={observed}");
            assert_eq!(observed, expected);
            assert_eq!(meter.charge.allocation_units, 0);
            assert_eq!(meter.charge.entries, 0);
            if let Ok(charge) = quote {
                assert_eq!(charge.allocation_units, 4);
                assert_eq!(charge.entries, 1);
            }
        }

        for (entries, expected) in [(3, false), (4, true), (5, true)] {
            let meter = StorageMeter::new(allocation_unit, StorageAllowance { bytes: 0, entries });
            let observed = meter.quote([], 4).is_ok();
            println!("{entries} bootstrap entries: admitted={observed}");
            assert_eq!(observed, expected);
        }
    }

    #[test]
    fn win_recovery_checks_synthetic_lengths_before_payload() {
        let limit = 16_777_216;
        let start = payload_offset("current".len()).unwrap();
        for length in [limit - 1, limit, limit + 1] {
            let size = start + length + CHECKSUM_BYTES;
            let mut calls = 0;
            let mut check = |observed| {
                calls += 1;
                assert_eq!(observed, length);
                if observed > limit {
                    Err(io::ErrorKind::FileTooLarge.into())
                } else {
                    Ok(())
                }
            };
            let observed = check_intent_length(size, start, length, &mut Some(&mut check));
            println!("{length} bytes against {limit}: {observed:?}");
            assert_eq!(
                observed.as_ref().is_ok_and(|&complete| complete),
                length <= limit
            );
            assert_eq!(calls, 1);
        }
    }

    #[test]
    fn win_legacy_and_clean_completion_markers_share_the_same_width() {
        let legacy = completion_marker(1);
        assert_eq!(legacy.len(), 16);
        assert_eq!(completion_state(legacy, legacy), (true, false));
        let mut clean = legacy;
        clean[0] = CLEAN_BYTE;
        assert_eq!(completion_state(clean, legacy), (true, true));
        clean[8] ^= 1;
        assert_eq!(completion_state(clean, legacy), (false, false));
    }

    #[test]
    fn win_redo_record_widths() {
        let name_max = u16::MAX as usize;
        for (units, expected) in [
            (name_max - 1, true),
            (name_max, true),
            (name_max + 1, false),
        ] {
            let observed = payload_offset(units).is_ok();
            println!(
                "{units} UTF-16 units in the redo header: expected {expected}, observed {observed}"
            );
            assert_eq!(observed, expected);
        }

        let payload = payload_offset(1).unwrap();
        let max = i64::MAX as u64 - payload - CHECKSUM_BYTES - COMPLETION_BYTES;
        for (length, expected) in [
            (max - 1, true),
            (max, true),
            (max + 1, false),
            (u64::MAX, false),
        ] {
            let observed = record_end(payload, length).is_ok();
            println!(
                "{length} payload bytes plus framing: expected {expected}, observed {observed}"
            );
            assert_eq!(observed, expected);
        }

        let replay_trailer = REPLAY_BYTES + REPLAY_COMPLETION_BYTES;
        for extra in [0, EXACT_LENGTH_BYTES] {
            let max = max - replay_trailer - extra;
            for (length, expected) in [(max - 1, true), (max, true), (max + 1, false)] {
                let observed = record_end(payload + extra, length)
                    .and_then(|end| checked_end(end, replay_trailer))
                    .is_ok();
                println!(
                    "{length} payload bytes plus replay framing ({extra} exact predecessor bytes): expected {expected}, observed {observed}"
                );
                assert_eq!(observed, expected);
            }
        }
    }

    #[test]
    fn win_redo_checksum_across_stream_chunks() {
        for split in [0, 1, 8, 9] {
            let mut checksum = Checksum::new();
            let payload = b"123456789";
            checksum.update(&payload[..split]);
            checksum.update(&payload[split..]);
            let observed = checksum.finish();
            assert_eq!(observed, 0xcbf4_3926);
        }
        for length in [
            (BUFFER_BYTES - 1) as u64,
            BUFFER_BYTES as u64,
            (BUFFER_BYTES + 1) as u64,
        ] {
            let expected = length.div_ceil(BUFFER_BYTES as u64);
            let mut observed = 0;
            stream(length, |offset, bytes| {
                assert_eq!(offset, observed * BUFFER_BYTES as u64);
                assert_eq!(
                    bytes.len() as u64,
                    (length - offset).min(BUFFER_BYTES as u64)
                );
                observed += 1;
                Ok(())
            })
            .unwrap();
            println!(
                "{length} payload bytes: expected {expected} stream chunks, observed {observed}"
            );
            assert_eq!(observed, expected);
        }
    }
}
