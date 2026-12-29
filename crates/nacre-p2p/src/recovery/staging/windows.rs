use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::path::Component;

use aws_lc_rs::digest::{Context, SHA256};
use nacre_host::windows::{
    capacity::{DiskBudget, DiskGrowth, DiskReservation},
    commit::Journal,
    files::{Directory, Name, PinnedFile, ReaderShare, Stamp},
    lease::{Lease, Mode},
    offset::checked_end,
};

use super::{
    resume::{SyncPoint, durable, object_name},
    *,
};
use crate::gossip::possible_length;

pub(super) use nacre_host::windows::commit::Barrier;

const LEASE_NAME: &str = ".nacre-staging.lock";
const REDO_PREFIX: &str = ".nacre-peer-redo-";

pub(super) fn check_length(length: u64) -> io::Result<()> {
    checked_end(0, length).map(|_| ())
}

pub(super) fn absolute_path(path: &Path) -> io::Result<PathBuf> {
    if path
        .as_os_str()
        .as_encoded_bytes()
        .split(|byte| matches!(byte, b'\\' | b'/'))
        .any(|part| matches!(part, b"." | b".."))
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    if path.is_absolute() {
        return Ok(path.to_owned());
    }
    if path.has_root() || matches!(path.components().next(), None | Some(Component::Prefix(_))) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(std::env::current_dir()?.join(path))
}

pub(super) fn redo_name(leaf: &OsStr) -> io::Result<Name> {
    let mut context = Context::new(&SHA256);
    for unit in leaf.encode_wide() {
        context.update(&unit.to_le_bytes());
    }
    Name::text(&format!(
        "{REDO_PREFIX}{}",
        hex::encode(context.finish().as_ref())
    ))
}

pub(super) struct WindowsStaging {
    directory: Directory,
    disk: DiskBudget,
    _lease: Lease,
}

impl WindowsStaging {
    pub(super) fn open(path: &Path) -> io::Result<Self> {
        let directory = Directory::open_private(&absolute_path(path)?)?;
        let disk = DiskBudget::new(directory.handle().try_clone_to_owned()?)?;
        let lease = Lease::try_acquire(&directory, &Name::text(LEASE_NAME)?, Mode::Exclusive)?
            .ok_or_else(|| io::Error::new(io::ErrorKind::WouldBlock, "staging directory in use"))?;
        Ok(Self {
            directory,
            disk,
            _lease: lease,
        })
    }

    pub(super) fn create(&self, length: Option<u64>) -> io::Result<Scratch> {
        let credit = length.map(|length| self.reserve(length)).transpose()?;
        let _entry = self.reserve_entry(0)?;
        let file = self.directory.create_scratch()?;
        Ok(Scratch {
            file,
            credit: credit.map(|credit| (credit, DiskGrowth::default())),
            _recovery_directory: None,
        })
    }

    pub(super) fn create_recovery_directory(&self, path: &Path) -> io::Result<()> {
        let _entry = self.reserve_entry(0)?;
        self.directory.create_private_child(&leaf(path)?)?;
        Ok(())
    }

    pub(super) fn remove_recovery_directory(&self, path: &Path) -> io::Result<()> {
        let name = leaf(path)?;
        let child = self.directory.open_private_child(&name)?;
        let checked = self.directory.verify_name(&name, child.identity())?;
        // Directory handles pin the name and deny delete sharing.
        drop(child);
        self.directory.remove_matching_entry(&name, checked)
    }

    pub(super) fn create_recovery_file(&self, path: &Path) -> io::Result<Scratch> {
        let _entry = self.reserve_entry(0)?;
        let (directory, name) = recovery_location(path)?;
        Ok(Scratch {
            file: directory.create_file(&name)?,
            credit: None,
            _recovery_directory: Some(directory),
        })
    }

    pub(super) fn write_recovery_record(
        &self,
        path: &Path,
        bytes: &[u8],
        point: SyncPoint,
    ) -> io::Result<()> {
        let (directory, name) = recovery_location(path)?;
        if let Some(before) = regular_entry(&directory, &name)? {
            if before.links != 1 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "recovery record has multiple links",
                ));
            }
            directory.remove_matching_entry(&name, before)?;
        }
        let _space = self.reserve_entry(bytes.len() as u64)?;
        let file = directory.create_file(&name)?;
        file.io().write_all_at(0, bytes)?;
        durable(point, || file.io().flush())
    }

    fn reserve_entry(&self, length: u64) -> io::Result<DiskReservation> {
        self.disk
            .try_reserve_growth(&[
                DiskGrowth {
                    physical_bytes: self.disk.measure()?.allocation_unit.get(),
                    stream_bytes: 0,
                },
                DiskGrowth {
                    physical_bytes: length,
                    stream_bytes: length,
                },
            ])?
            .ok_or(io::ErrorKind::StorageFull.into())
    }

    fn reserve(&self, length: u64) -> io::Result<DiskReservation> {
        self.disk
            .try_reserve(&[length])?
            .ok_or_else(|| io::ErrorKind::StorageFull.into())
    }

    fn publication_location(&self, destination: &Path) -> io::Result<(Directory, Name, Name)> {
        let destination = absolute_path(destination)?;
        let leaf = destination.file_name().ok_or(io::ErrorKind::InvalidInput)?;
        if !destination
            .as_os_str()
            .as_encoded_bytes()
            .ends_with(leaf.as_encoded_bytes())
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let parent =
            Directory::open_private(destination.parent().ok_or(io::ErrorKind::InvalidInput)?)?;
        if !self.directory.same_volume(&parent) {
            return Err(io::ErrorKind::CrossesDevices.into());
        }
        let target = Name::native(leaf)?;
        let spelling = leaf.to_string_lossy().to_ascii_lowercase();
        if spelling.starts_with(REDO_PREFIX)
            || matches!(spelling.as_str(), LEASE_NAME | ".publish-lease")
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok((parent, target, redo_name(leaf)?))
    }

    pub(super) fn recover(&self, destination: &Path) -> io::Result<bool> {
        let (parent, target, workspace) = self.publication_location(destination)?;
        if parent.probe(&workspace)?.is_none() {
            return Ok(false);
        }
        let journal = Journal::open(&parent, &workspace, &target, &mut |_| Ok(()))?;
        Ok(journal.generation().is_some())
    }

    pub(super) fn publish(
        &self,
        scratch: &Scratch,
        destination: &Path,
        length: u64,
        validate: impl FnOnce(&mut dyn Read) -> io::Result<()>,
        hook: &mut impl FnMut(Barrier) -> io::Result<()>,
    ) -> io::Result<()> {
        let before = scratch.check_completed(length)?;
        let (parent, target, workspace) = self.publication_location(destination)?;
        if parent.probe(&target)?.is_some() && parent.probe(&workspace)?.is_none() {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        // Opening recovers a previous verified intent under the same
        // writer lease. Generation one is the only generation we install.
        let mut journal = Journal::open(&parent, &workspace, &target, hook)?;
        Self::commit_verified(&mut journal, scratch, before, validate, hook)
    }

    pub(super) fn install_recovery(
        &self,
        staged: &StagedDownload,
        destination: &Path,
        validate: impl FnOnce(&mut dyn Read) -> io::Result<Hash>,
        hook: &mut impl FnMut(Barrier) -> io::Result<()>,
    ) -> io::Result<()> {
        let (parent, target, workspace) = self.publication_location(destination)?;
        self.check_recovery_destination(&parent, &target)?;
        let existing = parent.probe(&target)?;
        let journal = if parent.probe(&workspace)?.is_some() {
            Some(Journal::open(&parent, &workspace, &target, hook)?)
        } else {
            None
        };
        let published = match journal.as_ref() {
            Some(journal) if journal.generation().is_some() => {
                Some(journal.read(ReaderShare::Pinned)?)
            }
            None if existing.is_some() => {
                let file = parent.open_read(&target, ReaderShare::Pinned)?;
                if Some(file.identity()) != existing.map(|stamp| stamp.identity) {
                    return Err(staged_file_changed());
                }
                Some(file)
            }
            _ => None,
        };
        if let Some(file) = published {
            // Pin the verified destination against writers and renames
            // while checking it with the current owner.
            let before = file.stamp()?;
            let length = before.length;
            if staged.expected.is_some_and(|expected| expected != length)
                || length > staged.download.budget
                || !possible_length(staged.download.kind, length)
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "installed recovery length",
                ));
            }
            let mut input = positioned_reader(length, |offset, bytes| {
                file.io().read_exact_at(offset, bytes)?;
                Ok(())
            });
            validate_owner(&mut input, length, staged.download.id, validate)?;
            return durable(SyncPoint::InstallDirectory, || {
                if parent.verify_name(&target, file.identity())? != before {
                    return Err(staged_file_changed());
                }
                Ok(())
            });
        }

        let length = staged.complete_length()?;
        let scratch = staged.windows_file();
        durable(SyncPoint::InstallFile, || scratch.flush())?;
        let before = scratch.check_completed(length)?;
        let mut journal = match journal {
            Some(journal) => journal,
            None => Journal::open(&parent, &workspace, &target, hook)?,
        };
        Self::commit_verified(
            &mut journal,
            scratch,
            before,
            |input| validate_owner(input, length, staged.download.id, validate),
            hook,
        )?;
        durable(SyncPoint::InstallDirectory, || journal.validate_current())
    }

    fn check_recovery_destination(&self, parent: &Directory, target: &Name) -> io::Result<()> {
        // Use the pinned directories' volume paths so aliases cannot turn a
        // recovery directory into a publication destination.
        let reserved = self.directory.with_native_path(|root| {
            parent.with_native_path(|path| {
                let Ok(relative) = path.strip_prefix(root) else {
                    return Ok(false);
                };
                let leaf = target.to_os_string();
                let first = relative
                    .components()
                    .next()
                    .map_or(leaf.as_os_str(), |part| part.as_os_str());
                Ok(object_name(first.to_ascii_lowercase().as_encoded_bytes()))
            })
        })?;
        if reserved {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "recovery destination is reserved",
            ));
        }
        Ok(())
    }

    fn commit_verified(
        journal: &mut Journal<'_>,
        scratch: &Scratch,
        before: Stamp,
        validate: impl FnOnce(&mut dyn Read) -> io::Result<()>,
        hook: &mut impl FnMut(Barrier) -> io::Result<()>,
    ) -> io::Result<()> {
        // A pre-existing generation stays in place, including a publication
        // recovered while opening the journal.
        if journal.generation().is_some() {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        let length = before.length;
        let input = positioned_reader(length, |offset, bytes| scratch.read_exact_at(offset, bytes));
        journal.commit(
            input,
            length,
            true,
            |stage| {
                if stage.length()? != length || scratch.file.stamp()? != before {
                    return Err(staged_file_changed());
                }
                let mut input =
                    positioned_reader(length, |offset, bytes| stage.read_exact_at(offset, bytes));
                validate(&mut input)
            },
            hook,
        )?;
        Ok(())
    }
}

/// Ephemeral files use delete-on-close. Recovery files keep their named
/// data and pin the containing directory while the writer is live.
pub(super) struct Scratch {
    file: PinnedFile,
    credit: Option<(DiskReservation, DiskGrowth)>,
    _recovery_directory: Option<Directory>,
}

impl Scratch {
    pub(super) fn reserve(&mut self, staging: &WindowsStaging, length: u64) -> io::Result<()> {
        self.credit = Some((staging.reserve(length)?, DiskGrowth::default()));
        Ok(())
    }

    pub(super) fn reserve_recovery(
        &mut self,
        staging: &WindowsStaging,
        length: u64,
        reserve_logical: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        if length == 0 {
            return reserve_logical();
        }
        let stamp = self.file.stamp()?;
        let baseline = DiskGrowth {
            physical_bytes: stamp.allocated,
            stream_bytes: stamp.length,
        };
        let rounded = staging.disk.measure()?.allocation_bytes([length])?;
        let credit = staging
            .disk
            .try_reserve_growth(&[DiskGrowth {
                physical_bytes: rounded.saturating_sub(baseline.physical_bytes),
                stream_bytes: length.saturating_sub(baseline.stream_bytes),
            }])?
            .ok_or(io::ErrorKind::StorageFull)?;
        reserve_logical()?;
        self.credit = Some((credit, baseline));
        Ok(())
    }

    fn check_completed(&self, length: u64) -> io::Result<Stamp> {
        let before = self.file.stamp()?;
        if before.length != length {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "staged length"));
        }
        if before.identity != self.file.identity() || before.links != 1 || before.directory {
            return Err(staged_file_changed());
        }
        Ok(before)
    }

    pub(super) fn read_exact_at(&self, offset: u64, output: &mut [u8]) -> io::Result<()> {
        self.file.io().read_exact_at(offset, output)?;
        Ok(())
    }

    pub(super) fn write_all_at(&mut self, offset: u64, bytes: &[u8]) -> io::Result<()> {
        let write = self.file.io().write_all_at(offset, bytes);
        // Even a short failed write may have consumed some of the reservation.
        write.map_err(io::Error::from).and(self.reconcile())
    }

    fn reconcile(&mut self) -> io::Result<()> {
        if let Some((credit, baseline)) = &mut self.credit {
            let stamp = self.file.stamp()?;
            credit.set_allocated(
                stamp
                    .allocated
                    .saturating_sub(baseline.physical_bytes)
                    .min(credit.bytes()),
                stamp.length.saturating_sub(baseline.stream_bytes),
            )?;
        }
        Ok(())
    }

    pub(super) fn flush(&self) -> io::Result<()> {
        self.file.io().flush()
    }

    pub(super) fn reset(&mut self, forget: bool) -> io::Result<()> {
        if let Some((credit, _)) = &mut self.credit {
            // Restore pending capacity before truncation returns it to the volume.
            credit.set_allocated(0, 0)?;
        }
        if let Err(error) = self.file.io().set_len(0) {
            self.reconcile()?;
            return Err(error);
        }
        if forget {
            self.credit = None;
        }
        Ok(())
    }

    pub(super) fn length(&self) -> io::Result<u64> {
        Ok(self.file.stamp()?.length)
    }

    pub(super) fn set_len(&self, length: u64) -> io::Result<()> {
        self.file.io().set_len(length)
    }
}

fn leaf(path: &Path) -> io::Result<Name> {
    Name::native(path.file_name().ok_or(io::ErrorKind::InvalidInput)?)
}

fn recovery_location(path: &Path) -> io::Result<(Directory, Name)> {
    let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    Ok((Directory::open_private(parent)?, leaf(path)?))
}

pub(super) fn private_directory(path: &Path) -> io::Result<bool> {
    match Directory::open_private(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

// NTFS directory handles do not offer a portable user-mode flush. For the
// process-death protocol confirm the namespace operation by reopening the
// private, non-reparse directory. File data and records are flushed separately.
pub(super) fn sync_directory(path: &Path) -> io::Result<()> {
    Directory::open_private(path).map(drop)
}

fn regular_entry(directory: &Directory, name: &Name) -> io::Result<Option<Stamp>> {
    match directory.probe(name)? {
        Some(stamp) if stamp.directory => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "recovery path is not a regular file",
        )),
        stamp => Ok(stamp),
    }
}

pub(super) fn regular(path: &Path) -> io::Result<Option<Stamp>> {
    let (directory, name) = recovery_location(path)?;
    regular_entry(&directory, &name)
}

pub(super) fn open_recovery_file(path: &Path, before: Stamp) -> io::Result<Scratch> {
    let (directory, name) = recovery_location(path)?;
    let file = directory.open_mutable(&name)?;
    if file.stamp()? != before {
        return Err(staged_file_changed());
    }
    Ok(Scratch {
        file,
        credit: None,
        _recovery_directory: Some(directory),
    })
}

pub(super) fn read_record<const N: usize>(path: &Path) -> io::Result<Option<[u8; N]>> {
    let (directory, name) = recovery_location(path)?;
    let Some(before) = regular_entry(&directory, &name)? else {
        return Ok(None);
    };
    if before.length != N as u64 || before.links != 1 {
        return Ok(None);
    }
    let file = directory.open_read(&name, ReaderShare::Pinned)?;
    if file.stamp()? != before {
        return Err(staged_file_changed());
    }
    let mut bytes = [0; N];
    file.io().read_exact_at(0, &mut bytes)?;
    Ok(Some(bytes))
}

pub(super) fn remove_regular(path: &Path) -> io::Result<()> {
    let (directory, name) = recovery_location(path)?;
    if let Some(before) = regular_entry(&directory, &name)? {
        directory.remove_matching_entry(&name, before)?;
    }
    Ok(())
}

fn positioned_reader(length: u64, read: impl FnMut(u64, &mut [u8]) -> io::Result<()>) -> impl Read {
    struct PositionedReader<F> {
        read: F,
        offset: u64,
        length: u64,
    }

    impl<F: FnMut(u64, &mut [u8]) -> io::Result<()>> Read for PositionedReader<F> {
        fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
            let count = output
                .len()
                .min(usize::try_from(self.length - self.offset).unwrap_or(usize::MAX));
            if count != 0 {
                (self.read)(self.offset, &mut output[..count])?;
                self.offset += count as u64;
            }
            Ok(count)
        }
    }

    PositionedReader {
        read,
        offset: 0,
        length,
    }
}
