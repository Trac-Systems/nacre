//! Two fixed files per log. A redo journal selects each log's flushed
//! active extent: one pair for attempts and one for metered usage.

#[cfg(test)]
use nacre_host::windows::files::ReaderShare;
use nacre_host::windows::{
    capacity::{DiskBudget, DiskGrowth, DiskReservation, FileIdentity},
    commit::{Barrier, Journal as Redo, Operation, Stage},
    files::{Name, Stamp},
};

use super::*;
use storage::{StageWriter, clear_stages, remove_if_present, writer};

const ALT_LOG: &str = "attempts.alt";
const POINTER: &str = "current";
const REDO_DIR: &str = "pointer-redo";
const USAGE_ALT: &str = "usage.alt";
const USAGE_POINTER: &str = "usage-current";
const USAGE_REDO_DIR: &str = "usage-pointer-redo";
const MAGIC: &[u8; 8] = b"NACJSEL1";
const POINTER_BYTES: usize = 8 + 1 + 8 + 16 + 8 + 32;

/// One log's fixed file pair and its selection pointer.
struct Files {
    first: &'static str,
    second: &'static str,
    redo: &'static str,
    pointer: &'static str,
}

const ATTEMPTS: Files = Files {
    first: LOG,
    second: ALT_LOG,
    redo: REDO_DIR,
    pointer: POINTER,
};

const USAGE_LOGS: Files = Files {
    first: USAGE,
    second: USAGE_ALT,
    redo: USAGE_REDO_DIR,
    pointer: USAGE_POINTER,
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Slot {
    First,
    Second,
}

impl Slot {
    fn other(self) -> Self {
        match self {
            Self::First => Self::Second,
            Self::Second => Self::First,
        }
    }

    fn name(self, files: &Files) -> &'static str {
        match self {
            Self::First => files.first,
            Self::Second => files.second,
        }
    }
}

struct Selection {
    slot: Slot,
    identity: FileIdentity,
    end: u64,
    prefix: Hash,
}

impl Selection {
    fn new(slot: Slot, file: &PrivateFile, end: u64) -> Result<Self> {
        Ok(Self {
            slot,
            identity: file.stamp()?.identity,
            end,
            prefix: prefix(file, end)?,
        })
    }

    fn decode(bytes: [u8; POINTER_BYTES]) -> Result<Self> {
        let slot = match bytes[8] {
            0 => Slot::First,
            1 => Slot::Second,
            _ => return Err(Error::Corrupt),
        };
        if &bytes[..8] != MAGIC {
            return Err(Error::Corrupt);
        }
        Ok(Self {
            slot,
            identity: FileIdentity {
                volume_serial: u64::from_le_bytes(bytes[9..17].try_into().unwrap()),
                id: bytes[17..33].try_into().unwrap(),
            },
            end: u64::from_le_bytes(bytes[33..41].try_into().unwrap()),
            prefix: bytes[41..].try_into().unwrap(),
        })
    }

    fn encode(&self) -> [u8; POINTER_BYTES] {
        let mut bytes = [0; POINTER_BYTES];
        bytes[..8].copy_from_slice(MAGIC);
        bytes[8] = u8::from(self.slot == Slot::Second);
        bytes[9..17].copy_from_slice(&self.identity.volume_serial.to_le_bytes());
        bytes[17..33].copy_from_slice(&self.identity.id);
        bytes[33..41].copy_from_slice(&self.end.to_le_bytes());
        bytes[41..].copy_from_slice(&self.prefix);
        bytes
    }

    fn check(&self, file: &PrivateFile) -> Result<()> {
        let stamp = file.stamp()?;
        if stamp.identity != self.identity
            || stamp.length < self.end
            || self.prefix != prefix(file, self.end)?
        {
            return Err(Error::Corrupt);
        }
        Ok(())
    }
}

fn prefix(file: &PrivateFile, end: u64) -> io::Result<Hash> {
    let mut hash = blake3::Hasher::new_derive_key("nacre/local/journal-checkpoint/v1");
    let mut chunk = [0; 8192];
    let mut offset = 0;
    while offset < end {
        let size = (end - offset).min(chunk.len() as u64) as usize;
        file.read_exact_at(&mut chunk[..size], offset)?;
        hash.update(&chunk[..size]);
        offset += size as u64;
    }
    Ok(*hash.finalize().as_bytes())
}

fn open_pointer<'a>(
    dir: &'a Directory,
    files: &Files,
    hook: &mut impl FnMut(Barrier) -> io::Result<()>,
) -> Result<Redo<'a>> {
    Ok(Redo::open_with_allowance(
        dir,
        &Name::text(files.redo)?,
        &Name::text(files.pointer)?,
        nacre_host::publish::StorageAllowance::UNLIMITED,
        check_pointer_len,
        hook,
    )
    .map_err(io::Error::from)?
    .0)
}

fn check_pointer_len(length: u64) -> io::Result<()> {
    if length != POINTER_BYTES as u64 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(())
}

fn read_pointer(redo: &Redo<'_>) -> Result<Option<Selection>> {
    if redo.generation().is_none() {
        return Ok(None);
    }
    let file = redo.read(nacre_host::windows::files::ReaderShare::Pinned)?;
    check_pointer_len(file.stamp()?.length)?;
    let mut bytes = [0; POINTER_BYTES];
    file.io()
        .read_exact_at(0, &mut bytes)
        .map_err(io::Error::from)?;
    Selection::decode(bytes).map(Some)
}

fn write_pointer(
    redo: &mut Redo<'_>,
    selection: &Selection,
    hook: &mut impl FnMut(Barrier) -> io::Result<()>,
) -> Result<()> {
    redo.commit(
        selection.encode().as_slice(),
        POINTER_BYTES as u64,
        false,
        |file| check_pointer_len(file.length()?),
        hook,
    )
    .map_err(io::Error::from)?;
    Ok(())
}

/// Open the selected file of a log pair, or bootstrap the pair and select
/// its first file.
fn open_selected(
    dir: &Directory,
    files: &Files,
    bootstrap: impl FnOnce(&Directory) -> Result<(PrivateFile, Selection)>,
) -> Result<(PrivateFile, Slot)> {
    let mut redo = open_pointer(dir, files, &mut |_| Ok(()))?;
    let opened = if let Some(selected) = read_pointer(&redo)? {
        let log = PrivateFile::mutable(dir, selected.slot.name(files))?;
        selected.check(&log)?;
        (log, selected.slot)
    } else {
        let (log, selected) = bootstrap(dir)?;
        // Persist the two stable entries before acknowledging the
        // selection. Compaction only rewrites the inactive file.
        sync_dir(dir)?;
        write_pointer(&mut redo, &selected, &mut |_| Ok(()))?;
        (log, selected.slot)
    };
    drop(redo);
    Ok(opened)
}

/// Open the selected usage log after the attempt log recovered.
pub(super) fn open_usage(dir: &Directory) -> Result<(usage::Store, Slot)> {
    let (log, slot) = open_selected(dir, &USAGE_LOGS, |dir| {
        bootstrap(
            dir,
            &USAGE_LOGS,
            usage::EMPTY_BYTES,
            |stage| usage::write_empty(stage).map(drop),
            usage::checkpoint_end,
        )
    })?;
    Ok((usage::Store::open(log)?, slot))
}

fn bootstrap_attempts(dir: &Directory) -> Result<(PrivateFile, Selection)> {
    let grants = BTreeMap::new();
    let retiring = BTreeSet::new();
    bootstrap(
        dir,
        &ATTEMPTS,
        format::checkpoint_len(&grants, &retiring)?,
        |stage| format::checkpoint(stage, &grants, &retiring),
        |log| format::recover(log).map(|(_, end, _)| end),
    )
}

impl Journal {
    pub(crate) fn open(data: &Root) -> Result<Self> {
        let dir = data.journal_dir()?;
        let lock = match writer(&dir, "writer") {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Err(Error::Busy),
            result => result?,
        };
        remove_if_present(&dir, NEXT)?;
        clear_stages(&dir)?;
        let (log, active) = open_selected(&dir, &ATTEMPTS, bootstrap_attempts)?;
        Self::from_open_log(dir, log, lock, active)
    }

    /// Write the usage checkpoint into the inactive usage file, then select it.
    pub(super) fn replace_usage_checkpoint(&mut self) -> Result<()> {
        #[cfg(test)]
        let observer = self.compaction_hook;
        let hook = &mut |barrier| {
            #[cfg(test)]
            if let Some(observe) = observer {
                return observe(barrier);
            }
            let _ = barrier;
            Ok(())
        };
        let checked = (|| -> Result<_> {
            let redo = open_pointer(&self.dir, &USAGE_LOGS, &mut |_| Ok(()))?;
            let selected = read_pointer(&redo)?.ok_or(Error::Corrupt)?;
            if selected.slot != self.usage_active
                || selected.identity != self.metered.stamp()?.identity
            {
                return Err(Error::ReopenRequired);
            }
            Ok(redo)
        })();
        let mut redo = checked.inspect_err(|_| self.recovery.set(Recovery::ReopenRequired))?;
        let inactive = self.usage_active.other();
        let mut next = PrivateFile::mutable(&self.dir, inactive.name(&USAGE_LOGS))?;
        let planned = self.metered.checkpoint_len()?;
        hook(Barrier::Before(Operation::ResetSlot))?;
        next.set_len(0)?;
        hook(Barrier::After(Operation::ResetSlot))?;
        let _space = reserve_append(&self.dir, next.stamp()?, planned)?;
        hook(Barrier::Before(Operation::WriteStage))?;
        let end = self.metered.checkpoint(&mut next)?;
        debug_assert_eq!(end, planned);
        hook(Barrier::After(Operation::WriteStage))?;
        hook(Barrier::Before(Operation::FlushStage))?;
        next.sync_all()?;
        hook(Barrier::After(Operation::FlushStage))?;
        let selected = Selection::new(inactive, &next, end)?;

        // As for the attempt log, a redo error can leave a complete intent.
        // Keep the previous usage file and replay the selection on reopen.
        self.recovery.set(Recovery::ReopenRequired);
        write_pointer(&mut redo, &selected, hook)?;
        self.usage_active = inactive;
        self.metered.adopt_checkpoint(next, end);
        self.recovery.set(Recovery::Ready);
        Ok(())
    }

    pub(super) fn replace_checkpoint(
        &mut self,
        retiring: &BTreeSet<GrantId>,
    ) -> Result<(PrivateFile, u64)> {
        #[cfg(test)]
        let observer = self.compaction_hook;
        let hook = &mut |barrier| {
            #[cfg(test)]
            if let Some(observe) = observer {
                return observe(barrier);
            }
            let _ = barrier;
            Ok(())
        };

        let checked = (|| -> Result<_> {
            let redo = open_pointer(&self.dir, &ATTEMPTS, &mut |_| Ok(()))?;
            let selected = read_pointer(&redo)?.ok_or(Error::Corrupt)?;
            if selected.slot != self.active || selected.identity != self.log.stamp()?.identity {
                return Err(Error::ReopenRequired);
            }
            Ok(redo)
        })();
        let mut redo = checked.inspect_err(|_| self.recovery.set(Recovery::ReopenRequired))?;
        let inactive = self.active.other();
        let mut next = PrivateFile::mutable(&self.dir, inactive.name(&ATTEMPTS))?;
        let planned = format::checkpoint_len(&self.grants, retiring)?;
        hook(Barrier::Before(Operation::ResetSlot))?;
        next.set_len(0)?;
        hook(Barrier::After(Operation::ResetSlot))?;
        let _space = reserve_append(&self.dir, next.stamp()?, planned)?;
        hook(Barrier::Before(Operation::WriteStage))?;
        format::checkpoint(&mut next, &self.grants, retiring)?;
        let end = next.stream_position()?;
        debug_assert_eq!(end, planned);
        hook(Barrier::After(Operation::WriteStage))?;
        hook(Barrier::Before(Operation::FlushStage))?;
        next.sync_all()?;
        hook(Barrier::After(Operation::FlushStage))?;
        let selected = Selection::new(inactive, &next, end)?;

        // An error from redo publication can still leave a complete intent.
        // Leave the previous log untouched and replay the selection on reopen.
        self.recovery.set(Recovery::ReopenRequired);
        write_pointer(&mut redo, &selected, hook)?;
        self.active = inactive;
        Ok((next, end))
    }
}

/// Publish the first file of a pair with the log's empty checkpoint and
/// provision the second. `end_of` reads the checkpoint extent it selects.
fn bootstrap(
    dir: &Directory,
    files: &Files,
    length: u64,
    write_empty: impl FnOnce(&mut StageWriter<'_, '_>) -> Result<()>,
    end_of: impl FnOnce(&mut PrivateFile) -> Result<u64>,
) -> Result<(PrivateFile, Selection)> {
    if let Some(alternate) = dir.probe(&Name::text(files.second)?)?
        && alternate.length != 0
    {
        // A nonempty alternate was written only after the first selection.
        // Missing both the pointer and its redo can no longer be bootstrap.
        return Err(Error::Corrupt);
    }
    let mut log = match PrivateFile::mutable(dir, files.first) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let disk = DiskBudget::new(dir.handle().try_clone_to_owned()?)?;
            let unit = disk.measure()?.allocation_unit.get();
            let _space = disk
                .try_reserve(&[length, unit])?
                .ok_or(io::ErrorKind::StorageFull)
                .map_err(io::Error::from)?;
            let mut stage = Stage::create(dir)?;
            write_empty(&mut StageWriter::new(&stage))?;
            stage
                .publish_new(dir, &Name::text(files.first)?, &mut |_| Ok(()))
                .map_err(io::Error::from)?;
            drop(stage);
            PrivateFile::mutable(dir, files.first)?
        }
        result => result?,
    };
    let end = end_of(&mut log)?;
    // The host journal selection has no prior generation. An abandoned bootstrap
    // may already have provisioned the unused log file.
    match PrivateFile::mutable(dir, files.second) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            dir.create_file(&Name::text(files.second)?)?.io().flush()?;
        }
        result => {
            result?;
        }
    }
    let selection = Selection::new(Slot::First, &log, end)?;
    log.sync_all()?;
    Ok((log, selection))
}

pub(super) fn reserve_append(dir: &Directory, stamp: Stamp, end: u64) -> Result<DiskReservation> {
    nacre_host::windows::offset::checked_end(end, 0).map_err(|_| Error::Overflow)?;
    let disk = DiskBudget::new(dir.handle().try_clone_to_owned()?)?;
    let capacity = disk.measure()?;
    let demand = DiskGrowth {
        physical_bytes: capacity
            .allocation_bytes([end])?
            .saturating_sub(stamp.allocated),
        stream_bytes: end.saturating_sub(stamp.length),
    };
    disk.try_reserve_growth(&[demand])?
        .ok_or_else(|| io::Error::from(io::ErrorKind::StorageFull).into())
}

#[cfg(test)]
mod tests;
