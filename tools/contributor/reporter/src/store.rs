//! Protected durable files: an owner-only directory, bounded reads that
//! refuse links and shared modes, atomic replacement and synced appends.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

use crate::{Error, Result};

fn refuse(what: &'static str) -> Error {
    Error::Unauthorized(what)
}

#[cfg(unix)]
fn private_mode(metadata: &fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    metadata.permissions().mode() & 0o077 == 0
}

#[cfg(not(unix))]
fn private_mode(_metadata: &fs::Metadata) -> bool {
    // The profile directory's ACL protects files on Windows.
    true
}

/// Require an existing owner-only directory that is not a link.
pub fn private_dir(path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_dir() {
        return Err(refuse("protected directory"));
    }
    if !private_mode(&metadata) {
        return Err(refuse("protected directory mode"));
    }
    Ok(())
}

/// Create an owner-only directory, or check an existing one.
pub fn ensure_private_dir(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(_) => private_dir(path),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                fs::DirBuilder::new().mode(0o700).create(path)?;
            }
            #[cfg(not(unix))]
            fs::DirBuilder::new().create(path)?;
            private_dir(path)
        }
        Err(error) => Err(error.into()),
    }
}

fn open_private(path: &Path) -> Result<Option<File>> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    if !metadata.is_file() {
        return Err(refuse("protected file"));
    }
    if !private_mode(&metadata) {
        return Err(refuse("protected file mode"));
    }
    Ok(Some(File::open(path)?))
}

/// Read a protected file of at most `max` bytes. Absent is `None`.
pub fn read_private(path: &Path, max: u64) -> Result<Option<Vec<u8>>> {
    let Some(file) = open_private(path)? else {
        return Ok(None);
    };
    let mut bytes = Vec::new();
    file.take(max + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max {
        return Err(Error::Invalid("protected file length"));
    }
    Ok(Some(bytes))
}

fn options() -> OpenOptions {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut options = OpenOptions::new();
        options.mode(0o600);
        options
    }
    #[cfg(not(unix))]
    OpenOptions::new()
}

fn sync_dir(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    File::open(dir)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

/// Atomically replace `dir/name` with `bytes` and sync the directory.
pub fn replace_durable(dir: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    private_dir(dir)?;
    let staged = dir.join(format!(".{name}.staged"));
    match fs::remove_file(&staged) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let mut file = options().write(true).create_new(true).open(&staged)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&staged, dir.join(name))?;
    sync_dir(dir)
}

/// Append one record and sync it before returning.
pub fn append_durable(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        private_dir(parent)?;
    }
    if fs::symlink_metadata(path).is_ok() {
        open_private(path)?;
    }
    let mut file = options().append(true).create(true).open(path)?;
    file.write_all(bytes)?;
    file.sync_data()?;
    Ok(())
}

/// An exclusive advisory lock held until drop. The training service and
/// the reporter take the same file before touching a shared allowance.
pub struct Lock {
    file: File,
    pub path: PathBuf,
}

impl Lock {
    /// Block until the lock is held.
    pub fn exclusive(path: &Path) -> Result<Self> {
        let file = options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;
        file.lock()?;
        Ok(Self {
            file,
            path: path.to_path_buf(),
        })
    }

    /// Take the lock only when it is free.
    pub fn try_exclusive(path: &Path) -> Result<Option<Self>> {
        let file = options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;
        match file.try_lock() {
            Ok(()) => Ok(Some(Self {
                file,
                path: path.to_path_buf(),
            })),
            Err(fs::TryLockError::WouldBlock) => Ok(None),
            Err(fs::TryLockError::Error(error)) => Err(error.into()),
        }
    }
}

impl Drop for Lock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}
