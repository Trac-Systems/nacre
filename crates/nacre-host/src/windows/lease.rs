//! Dedicated generation-scoped leases with process-death release.

use std::{fs::TryLockError, io};

use super::{
    capacity::DiskBudget,
    files::{Directory, FileIdentity, Name, PinnedFile},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mode {
    Shared,
    Exclusive,
}

/// Dropping this guard closes its independent lease handle. The lease file
/// stays in place. Its identity can be stored alongside readable status data.
pub struct Lease {
    file: PinnedFile,
    directory: Directory,
    mode: Mode,
    writer: bool,
}

impl Lease {
    /// The common writer lease for atomic replacement in this directory.
    pub fn acquire_writer(dir: &Directory) -> io::Result<Self> {
        Self::acquire(dir, &writer_name()?, Mode::Exclusive)
    }

    pub(super) fn acquire_writer_budgeted(
        dir: &Directory,
        budget: &DiskBudget,
        admit_entry: impl FnOnce() -> io::Result<()>,
        created_entry: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<Self> {
        let name = writer_name()?;
        let file = open(
            &name,
            || {
                admit_entry()?;
                budget.create_entry(|| dir.open_lease_tracked(&name, true, created_entry))
            },
            dir,
        )?;
        Self::lock(dir, &name, file, Mode::Exclusive)
    }

    pub fn try_acquire_writer(dir: &Directory) -> io::Result<Option<Self>> {
        Self::try_acquire(dir, &writer_name()?, Mode::Exclusive)
    }

    /// Acquire a fresh handle and lock it without waiting for another process.
    /// Ok(None) represents a live incompatible lock.
    pub fn try_acquire(dir: &Directory, name: &Name, mode: Mode) -> io::Result<Option<Self>> {
        let budget = DiskBudget::new(dir.handle().try_clone_to_owned()?)?;
        Self::try_acquire_budgeted(dir, name, mode, &budget)
    }

    /// A busy lease uses its existing file and consumes no new entry allowance.
    pub fn try_acquire_budgeted(
        dir: &Directory,
        name: &Name,
        mode: Mode,
        budget: &DiskBudget,
    ) -> io::Result<Option<Self>> {
        budget.require_volume(dir.handle())?;
        let file = open(
            name,
            || budget.create_entry(|| dir.open_lease(name, true)),
            dir,
        )?;
        let locked = match mode {
            Mode::Shared => file.file().try_lock_shared(),
            Mode::Exclusive => file.file().try_lock(),
        };
        match locked {
            Ok(()) => Self::checked(dir, name, file, mode).map(Some),
            Err(TryLockError::WouldBlock) => Ok(None),
            Err(TryLockError::Error(error)) => Err(error),
        }
    }

    /// Wait for the lock. The data file is never byte-range locked by this API.
    pub fn acquire(dir: &Directory, name: &Name, mode: Mode) -> io::Result<Self> {
        let file = open(
            name,
            || {
                if name == &writer_name()? {
                    DiskBudget::new(dir.handle().try_clone_to_owned()?)?
                        .create_entry(|| dir.open_lease(name, true))
                } else {
                    dir.open_lease(name, true)
                }
            },
            dir,
        )?;
        Self::lock(dir, name, file, mode)
    }

    fn lock(dir: &Directory, name: &Name, file: PinnedFile, mode: Mode) -> io::Result<Self> {
        match mode {
            Mode::Shared => file.file().lock_shared()?,
            Mode::Exclusive => file.file().lock()?,
        }
        Self::checked(dir, name, file, mode)
    }

    fn checked(dir: &Directory, name: &Name, file: PinnedFile, mode: Mode) -> io::Result<Self> {
        dir.require_private()?;
        dir.verify_name(name, file.identity())?
            .require_single_link()?;
        Ok(Self {
            file,
            directory: dir.clone(),
            mode,
            writer: *name == writer_name()?,
        })
    }

    pub fn identity(&self) -> FileIdentity {
        self.file.identity()
    }

    pub(super) fn require_writer(&self, dir: &Directory) -> io::Result<()> {
        if !self.writer
            || self.directory.identity() != dir.identity()
            || !self.directory.same_volume(dir)
            || self.mode != Mode::Exclusive
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "exclusive directory lease required",
            ));
        }
        dir.require_private()
    }
}

fn open(
    name: &Name,
    create: impl FnOnce() -> io::Result<PinnedFile>,
    dir: &Directory,
) -> io::Result<PinnedFile> {
    match dir.open_lease(name, false) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => match create() {
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::AlreadyExists | io::ErrorKind::StorageFull
                ) =>
            {
                // Another process may have created the entry since our first
                // open. Existing leases need no creation credit.
                match dir.open_lease(name, false) {
                    Err(reopen) if reopen.kind() == io::ErrorKind::NotFound => Err(err),
                    result => result,
                }
            }
            result => result,
        },
        result => result,
    }
}

pub(super) fn writer_name() -> io::Result<Name> {
    Name::text(".publish-lease")
}
