//! Directory publication, namespace sync, and staged-entry cleanup.
//!
//! On Linux and macOS, keep the staging parent owner-controlled and serialize
//! source-name changes under the caller's staging lease. The source handle
//! and the final identity check detect a prior swap. The Unix rename and unlink
//! calls still look up the source name, so a writer bypassing the lease could
//! swap it between the check and the syscall. Destination exclusion is atomic.

use std::{ffi::OsStr, fmt, fs::File, io, num::NonZeroU64};

/// Caller-supplied admission for a publication or recovery operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StorageAllowance {
    pub bytes: u64,
    pub entries: u64,
}

impl StorageAllowance {
    pub const UNLIMITED: Self = Self {
        bytes: u64::MAX,
        entries: u64::MAX,
    };

    pub fn check(self, charge: StorageCharge) -> io::Result<()> {
        if charge.entries > self.entries
            || charge.allocation_units > self.bytes / charge.allocation_unit.get()
        {
            return Err(io::Error::new(
                io::ErrorKind::StorageFull,
                "publication exceeds caller storage allowance",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
#[test]
fn storage_allowance_checks_bytes_and_entries_at_the_boundary() {
    let charge = StorageCharge {
        allocation_unit: NonZeroU64::new(4096).unwrap(),
        allocation_units: 4,
        entries: 1,
    };
    for (bytes, entries, expected) in [
        (16_383, 1, false),
        (16_384, 1, true),
        (16_385, 1, true),
        (16_384, 0, false),
        (16_384, 2, true),
    ] {
        let observed = StorageAllowance { bytes, entries }.check(charge).is_ok();
        println!("caller supply {bytes} B / {entries} entries: admitted={observed}");
        assert_eq!(observed, expected);
    }
}

/// Storage charged to the caller. Journal receipts count retained data in
/// allocation units and retained entries, including bootstrap entries.
/// A stage and the target it becomes count as one entry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StorageCharge {
    pub allocation_unit: NonZeroU64,
    pub allocation_units: u64,
    pub entries: u64,
}

#[cfg(windows)]
use crate::windows::publish as native;
pub use native::{Directory, EntryIdentity};

/// A staged file or directory held open for a namespace operation.
pub struct Entry<'a> {
    pub(crate) parent: &'a Directory,
    pub(crate) name: native::Name,
    pub(crate) file: File,
}

impl<'a> Entry<'a> {
    /// Open a single component relative to an already verified parent.
    ///
    /// Pass the identity recorded when the stage was verified. A regular file
    /// can have other hard links. On Windows, close any stage or child handles
    /// that would block DELETE access or directory rename before calling this
    /// method. Keep the parent open.
    pub fn open(parent: &'a Directory, name: &OsStr, expected: EntryIdentity) -> io::Result<Self> {
        let name = native::name(parent, name)?;
        let file = native::open_entry(parent, &name, expected)?;
        Ok(Self { parent, name, file })
    }
}

/// A directory move that did not publish.
#[derive(Debug)]
pub enum PublishError {
    AlreadyExists,
    Unsupported {
        operation: &'static str,
        source: io::Error,
    },
    Io(io::Error),
}

impl fmt::Display for PublishError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AlreadyExists => out.write_str("publication destination already exists"),
            Self::Unsupported { operation, source } => {
                write!(out, "{operation} is unavailable: {source}")
            }
            Self::Io(error) => error.fmt(out),
        }
    }
}

impl std::error::Error for PublishError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::AlreadyExists => None,
            Self::Unsupported { source, .. } | Self::Io(source) => Some(source),
        }
    }
}

impl From<io::Error> for PublishError {
    fn from(error: io::Error) -> Self {
        if error.kind() == io::ErrorKind::AlreadyExists {
            Self::AlreadyExists
        } else {
            Self::Io(error)
        }
    }
}

/// Move a staged directory to a vacant name relative to the destination parent.
///
/// The move never replaces an existing destination. The source and destination
/// parents may differ but must reside on the same filesystem.
pub fn publish_directory(
    stage: &Entry<'_>,
    parent: &Directory,
    name: &OsStr,
) -> Result<(), PublishError> {
    let name = native::name(parent, name)?;
    native::publish(stage, parent, &name)
}

/// The completed directory sync operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DirectorySync {
    /// Linux fsync or macOS F_FULLFSYNC completed on the directory.
    Synced,
    /// Windows FlushFileBuffers completed on the verified directory. Namespace
    /// persistence on the Windows filesystem and storage stack needs separate
    /// qualification before using this as a durability acknowledgement.
    Flushed,
}

/// Sync a directory after a namespace change. For a move between directories,
/// sync both parents if the caller needs both namespace changes persisted.
/// Sync staged contents separately before publication.
pub fn sync_directory(parent: &Directory) -> io::Result<DirectorySync> {
    native::sync(parent)
}

/// Return the allocation unit in bytes for the filesystem of an open directory.
pub fn allocation_unit(directory: &Directory) -> io::Result<NonZeroU64> {
    native::allocation_unit(directory)
}

/// Remove the verified staged name and close its handle.
///
/// Other hard links to a staged regular file are preserved. A staged directory
/// must be empty.
///
/// On Windows, legacy disposition can defer deletion until other open
/// handles to the entry close. On Unix, hold the staging lease through this
/// call so the source name cannot change between the identity check and unlink.
pub fn remove_entry(entry: Entry<'_>) -> io::Result<()> {
    native::remove(&entry)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[allow(unsafe_code)]
mod native {
    use std::{
        ffi::{CString, OsStr},
        fs::{File, Metadata},
        io,
        mem::MaybeUninit,
        num::NonZeroU64,
        os::{
            fd::{AsRawFd, FromRawFd},
            unix::{ffi::OsStrExt, fs::MetadataExt},
        },
    };

    use super::{DirectorySync, Entry, PublishError};

    /// A verified directory descriptor. Use a descriptor that supports fsync
    /// when calling sync_directory.
    pub type Directory = File;
    pub(super) type Name = CString;

    /// A Unix filesystem device and inode.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct EntryIdentity {
        device: u64,
        inode: u64,
    }

    impl EntryIdentity {
        pub fn from_metadata(metadata: &Metadata) -> Self {
            Self {
                device: metadata.dev(),
                inode: metadata.ino(),
            }
        }
    }

    pub(super) fn name(_: &Directory, name: &OsStr) -> io::Result<Name> {
        let bytes = name.as_bytes();
        if bytes.is_empty() || matches!(bytes, b"." | b"..") || bytes.contains(&b'/') {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        CString::new(bytes).map_err(|_| io::ErrorKind::InvalidInput.into())
    }

    pub(super) fn open_entry(
        parent: &Directory,
        name: &Name,
        expected: EntryIdentity,
    ) -> io::Result<File> {
        #[cfg(target_os = "linux")]
        const ACCESS: libc::c_int = libc::O_PATH;
        #[cfg(target_os = "macos")]
        const ACCESS: libc::c_int = libc::O_EVTONLY | libc::O_NONBLOCK;
        // SAFETY: The parent descriptor and NUL-terminated component are live.
        let fd = unsafe {
            libc::openat(
                parent.as_raw_fd(),
                name.as_ptr(),
                ACCESS | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: Successful openat transferred ownership of the descriptor.
        let file = unsafe { File::from_raw_fd(fd) };
        let metadata = file.metadata()?;
        if EntryIdentity::from_metadata(&metadata) != expected {
            return Err(changed());
        }
        if !metadata.is_file() && !metadata.is_dir() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(file)
    }

    fn changed() -> io::Error {
        io::Error::new(io::ErrorKind::InvalidData, "staged entry identity changed")
    }

    #[allow(clippy::unnecessary_cast)] // Native device and inode widths vary by target.
    fn named_identity(parent: &Directory, name: &Name) -> io::Result<EntryIdentity> {
        let mut stat = MaybeUninit::<libc::stat>::uninit();
        // SAFETY: The inputs are live and stat is initialized on success.
        let code = unsafe {
            libc::fstatat(
                parent.as_raw_fd(),
                name.as_ptr(),
                stat.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if code != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fstatat succeeded.
        let stat = unsafe { stat.assume_init() };
        Ok(EntryIdentity {
            device: stat.st_dev as u64,
            inode: stat.st_ino as u64,
        })
    }

    fn verify(entry: &Entry<'_>, identity: EntryIdentity) -> io::Result<()> {
        if named_identity(entry.parent, &entry.name)? != identity {
            return Err(changed());
        }
        Ok(())
    }

    pub(super) fn publish(
        stage: &Entry<'_>,
        parent: &Directory,
        name: &Name,
    ) -> Result<(), PublishError> {
        let metadata = stage.file.metadata()?;
        if !metadata.is_dir() {
            return Err(io::Error::from(io::ErrorKind::NotADirectory).into());
        }
        let identity = EntryIdentity::from_metadata(&metadata);
        // Some filesystems allow a no-op or a spelling change when both names
        // resolve to the source itself. The staged name is held by the caller.
        if named_identity(parent, name).is_ok_and(|target| target == identity) {
            return Err(PublishError::AlreadyExists);
        }
        verify(stage, identity)?;
        // SAFETY: All descriptors and both NUL-terminated components are live.
        #[cfg(target_os = "linux")]
        let code = unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                stage.parent.as_raw_fd(),
                stage.name.as_ptr(),
                parent.as_raw_fd(),
                name.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        };
        // SAFETY: All descriptors and both NUL-terminated components are live.
        #[cfg(target_os = "macos")]
        let code = unsafe {
            libc::renameatx_np(
                stage.parent.as_raw_fd(),
                stage.name.as_ptr(),
                parent.as_raw_fd(),
                name.as_ptr(),
                libc::RENAME_EXCL,
            )
        };
        if code == 0 {
            return Ok(());
        }
        let source = io::Error::last_os_error();
        #[cfg(target_os = "linux")]
        let (operation, unsupported) = (
            "renameat2(RENAME_NOREPLACE)",
            matches!(
                source.raw_os_error(),
                Some(libc::EINVAL | libc::ENOSYS | libc::EOPNOTSUPP)
            ),
        );
        #[cfg(target_os = "macos")]
        let (operation, unsupported) = (
            "renameatx_np(RENAME_EXCL)",
            matches!(
                source.raw_os_error(),
                Some(libc::ENOSYS | libc::ENOTSUP | libc::EOPNOTSUPP)
            ),
        );
        if unsupported {
            return Err(PublishError::Unsupported { operation, source });
        }
        Err(source.into())
    }

    pub(super) fn sync(parent: &Directory) -> io::Result<DirectorySync> {
        if !parent.metadata()?.is_dir() {
            return Err(io::ErrorKind::NotADirectory.into());
        }
        parent.sync_all()?;
        Ok(DirectorySync::Synced)
    }

    pub(super) fn allocation_unit(directory: &Directory) -> io::Result<NonZeroU64> {
        if !directory.metadata()?.is_dir() {
            return Err(io::ErrorKind::NotADirectory.into());
        }
        #[cfg(target_os = "linux")]
        let unit = {
            let mut stat = MaybeUninit::<libc::statvfs>::uninit();
            // SAFETY: The directory descriptor and output buffer are live.
            if unsafe { libc::fstatvfs(directory.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: fstatvfs initialized the buffer on success.
            let stat = unsafe { stat.assume_init() };
            if stat.f_frsize == 0 {
                stat.f_bsize
            } else {
                stat.f_frsize
            }
        };
        #[cfg(target_os = "macos")]
        let unit = {
            let mut stat = MaybeUninit::<libc::statfs>::uninit();
            // SAFETY: The directory descriptor and output buffer are live.
            if unsafe { libc::fstatfs(directory.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: fstatfs initialized the buffer on success.
            unsafe { stat.assume_init() }.f_bsize
        };
        #[allow(clippy::unnecessary_cast)] // Native block widths vary by target.
        NonZeroU64::new(unit as u64).ok_or_else(|| io::ErrorKind::InvalidData.into())
    }

    pub(super) fn remove(entry: &Entry<'_>) -> io::Result<()> {
        let metadata = entry.file.metadata()?;
        let flags = if metadata.is_dir() {
            libc::AT_REMOVEDIR
        } else {
            0
        };
        verify(entry, EntryIdentity::from_metadata(&metadata))?;
        // SAFETY: The parent descriptor and NUL-terminated component are live.
        let code = unsafe { libc::unlinkat(entry.parent.as_raw_fd(), entry.name.as_ptr(), flags) };
        if code != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}
