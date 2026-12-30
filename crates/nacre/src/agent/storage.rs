use std::{fs::File, io};

use crate::local::{private, roots::Root};

#[cfg(unix)]
pub(super) use std::os::unix::fs::FileExt;

#[cfg(windows)]
pub(super) use windows::*;

pub(super) fn create_private_dir(root: &Root, name: &str) -> io::Result<Root> {
    #[cfg(unix)]
    return root.create_dir(name);
    #[cfg(windows)]
    root.private_child(name, true)
}

/// Publish one content-addressed recipe object under a new name. The
/// scheduler lock serializes the archive writers, so Windows publishes without
/// the directory writer lease and its persistent `.publish-lease` entry.
pub(super) fn publish_object(root: &Root, name: &str, bytes: &[u8]) -> io::Result<()> {
    #[cfg(unix)]
    return private::replace(root, name, bytes);
    #[cfg(windows)]
    private::publish_new(root, name, bytes)
}

#[cfg(unix)]
pub(super) fn scratch(root: &Root) -> io::Result<File> {
    private::scratch(root)
}

#[cfg(unix)]
pub(super) fn sync(root: &Root) -> io::Result<()> {
    root.launcher_dir().sync_all()
}

#[cfg(unix)]
pub(super) fn remove_file(root: &Root, name: &str) -> io::Result<()> {
    rustix::fs::unlinkat(root.launcher_dir(), name, rustix::fs::AtFlags::empty())
        .map_err(io::Error::from)
}

#[cfg(unix)]
pub(super) fn same_volume(left: &Root, right: &Root) -> io::Result<bool> {
    let device = |root: &Root| rustix::fs::fstat(root.launcher_dir()).map(|stat| stat.st_dev);
    Ok(device(left)? == device(right)?)
}

/// The exclusive lock `name`, waited for as long as another caller holds it.
#[cfg(unix)]
pub(super) fn lock(root: &Root, name: &str, _settling: bool) -> io::Result<File> {
    let file = match root.create_private(name) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => root.open_read(name)?,
        Err(error) => return Err(error),
    };
    file.lock()?;
    Ok(file)
}

/// An exclusive lock that the process holds until it drops it or ends.
#[cfg(unix)]
pub(super) type Held = File;

/// The exclusive lock `name` if no other holder has it, without waiting.
/// The system releases it when its process ends in any way.
#[cfg(unix)]
pub(super) fn try_lock(root: &Root, name: &str) -> io::Result<Option<Held>> {
    let file = match root.create_private(name) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => root.open_read(name)?,
        Err(error) => return Err(error),
    };
    match file.try_lock() {
        Ok(()) => Ok(Some(file)),
        Err(std::fs::TryLockError::WouldBlock) => Ok(None),
        Err(std::fs::TryLockError::Error(error)) => Err(error),
    }
}

#[cfg(unix)]
pub(super) fn rename(root: &Root, source: &str, target: &str) -> io::Result<()> {
    let dir = root.launcher_dir();
    rustix::fs::renameat(dir, source, dir, target).map_err(io::Error::from)
}

#[cfg(windows)]
mod windows {
    use std::os::windows::{fs::FileExt as NativeFileExt, io::AsHandle};

    use nacre_host::{
        publish::sync_directory,
        windows::{
            capacity::{DiskBudget, DiskCapacity},
            files::{Name, Stamp, stamp},
            lease::{Lease, Mode},
            offset::checked_end,
        },
    };

    use super::*;

    pub(in crate::local::agent) fn scratch(root: &Root) -> io::Result<File> {
        // The scheduler configuration is a private root checked outside all
        // approved data roots at entry. All scratch stays on that same volume.
        use std::os::windows::fs::MetadataExt;
        const SPARSE_OR_COMPRESSED: u32 = 0x200 | 0x800;

        let file = private::scratch(root, &[])?;
        if file.metadata()?.file_attributes() & SPARSE_OR_COMPRESSED != 0 {
            return Err(io::ErrorKind::Unsupported.into());
        }
        Ok(file)
    }

    pub(in crate::local::agent) fn sync(root: &Root) -> io::Result<()> {
        sync_directory(root.directory()).map(drop).map_err(|error| {
            if matches!(error.raw_os_error(), Some(1 | 5 | 6 | 50 | 87 | 120)) {
                io::Error::new(io::ErrorKind::Unsupported, error)
            } else {
                error
            }
        })
    }

    pub(in crate::local::agent) fn remove_file(root: &Root, name: &str) -> io::Result<()> {
        let directory = root.private_directory()?;
        let name = Name::text(name)?;
        let evidence = directory
            .probe(&name)?
            .ok_or(io::ErrorKind::NotFound)?
            .require_single_link()?;
        if evidence.directory {
            return Err(io::ErrorKind::IsADirectory.into());
        }
        directory.remove_matching_entry(&name, evidence)
    }

    pub(in crate::local::agent) fn same_volume(left: &Root, right: &Root) -> io::Result<bool> {
        left.directory().revalidate()?;
        right.directory().revalidate()?;
        Ok(left.directory().same_volume(right.directory()))
    }

    pub(in crate::local::agent) fn disk(root: &Root) -> io::Result<DiskCapacity> {
        root.directory().revalidate()?;
        DiskBudget::new(root.directory().handle().try_clone_to_owned()?)?.measure()
    }

    /// The exclusive lock `name`. A new admission waits a few seconds for
    /// it; settling the outcome of a request already in flight waits as long
    /// as another caller holds it, so a reply is never dropped unrecorded.
    pub(in crate::local::agent) fn lock(
        root: &Root,
        name: &str,
        settling: bool,
    ) -> io::Result<Lease> {
        let dir = root.private_directory()?;
        let name = Name::text(name)?;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            if let Some(lease) = Lease::try_acquire(&dir, &name, Mode::Exclusive)? {
                return Ok(lease);
            }
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() && !settling {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            let pause = std::time::Duration::from_millis(25);
            std::thread::sleep(if settling {
                pause
            } else {
                remaining.min(pause)
            });
        }
    }

    /// An exclusive lock that the process holds until it drops it or ends.
    pub(in crate::local::agent) type Held = Lease;

    /// The exclusive lock `name` if no other holder has it, without waiting.
    /// The system releases it when its process ends in any way.
    pub(in crate::local::agent) fn try_lock(root: &Root, name: &str) -> io::Result<Option<Held>> {
        let dir = root.private_directory()?;
        Lease::try_acquire(&dir, &Name::text(name)?, Mode::Exclusive)
    }

    pub(in crate::local::agent) fn rename(
        root: &Root,
        source: &str,
        target: &str,
    ) -> io::Result<()> {
        let dir = root.private_directory()?;
        let source = Name::text(source)?;
        let expected = dir
            .probe(&source)?
            .ok_or(io::ErrorKind::NotFound)?
            .require_single_link()?;
        dir.rename_matching_entry(&source, &Name::text(target)?, expected.identity)
    }

    pub(in crate::local::agent) fn sync_stage(
        root: &Root,
        name: &str,
        read: File,
    ) -> io::Result<()> {
        let expected = stamp(read.as_handle())?.require_single_link()?;
        drop(read);
        let dir = root.private_directory()?;
        let stage = dir.open_mutable(&Name::text(name)?)?;
        if stage.stamp()? != expected {
            return Err(io::ErrorKind::InvalidData.into());
        }
        stage.io().flush()
    }

    // These files are used by one thread and opened independently. A
    // synchronous Windows FileExt operation moves the cursor, so a caller
    // switching to sequential I/O must seek explicitly.
    pub(in crate::local::agent) trait FileExt {
        fn read_at(&self, bytes: &mut [u8], offset: u64) -> io::Result<usize>;
        fn read_exact_at(&self, bytes: &mut [u8], offset: u64) -> io::Result<()>;
        fn write_all_at(&self, bytes: &[u8], offset: u64) -> io::Result<()>;
    }

    impl FileExt for File {
        fn read_at(&self, bytes: &mut [u8], offset: u64) -> io::Result<usize> {
            checked_end(offset, bytes.len() as u64)?;
            self.seek_read(bytes, offset)
        }

        fn read_exact_at(&self, mut bytes: &mut [u8], mut offset: u64) -> io::Result<()> {
            checked_end(offset, bytes.len() as u64)?;
            while !bytes.is_empty() {
                let read = self.seek_read(bytes, offset)?;
                if read == 0 {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                bytes = &mut bytes[read..];
                offset += read as u64;
            }
            Ok(())
        }

        fn write_all_at(&self, mut bytes: &[u8], mut offset: u64) -> io::Result<()> {
            checked_end(offset, bytes.len() as u64)?;
            while !bytes.is_empty() {
                let written = self.seek_write(bytes, offset)?;
                if written == 0 {
                    return Err(io::ErrorKind::WriteZero.into());
                }
                bytes = &bytes[written..];
                offset += written as u64;
            }
            Ok(())
        }
    }

    pub(in crate::local::agent) fn file_stamp(file: &File) -> io::Result<Stamp> {
        stamp(file.as_handle())
    }
}
