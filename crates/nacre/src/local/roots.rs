//! Directory capabilities for filesystem arguments accepted by local operations.

use std::io;

#[cfg(unix)]
use std::{
    fs::{File, TryLockError},
    path::Path,
    sync::Arc,
};

#[cfg(unix)]
use rustix::{
    fs::{self, AtFlags, Dir, FileType, Mode, OFlags, Stat},
    io::Errno,
};

#[cfg(unix)]
const DIR_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
#[cfg(unix)]
pub(super) const FILE_FLAGS: OFlags = OFlags::NOFOLLOW
    .union(OFlags::CLOEXEC)
    .union(OFlags::NONBLOCK)
    .union(OFlags::NOCTTY);
#[cfg(unix)]
pub(super) const FILE_MODE: Mode = Mode::RUSR.union(Mode::WUSR);
#[cfg(unix)]
const DIR_MODE: Mode = Mode::RWXU;
const JOURNAL_DIR: &str = "journal";
const OBJECTS_DIR: &str = "local-objects";
const MINER_DIR: &str = "mining-host";
const OBLIGATIONS_DIR: &str = "obligations";
const SIDECAR_DIR: &str = "sidecar";
/// Manual peer keys, the follow job and its durable retry store.
const FOLLOW_DIR: &str = "follow";

#[cfg(unix)]
pub(super) struct WriterLock(File);

#[cfg(unix)]
impl WriterLock {
    pub(super) fn acquire(file: File) -> Result<Self, TryLockError> {
        file.try_lock()?;
        Ok(Self(file))
    }
}

#[cfg(unix)]
impl Drop for WriterLock {
    fn drop(&mut self) {
        // A child before exec can still share this open file description.
        // Release the lock explicitly before closing our descriptor.
        while self
            .0
            .unlock()
            .is_err_and(|error| error.kind() == io::ErrorKind::Interrupted)
        {}
    }
}

#[cfg(all(test, unix))]
mod before_exec;
#[cfg(all(test, unix))]
pub(crate) use before_exec::with_child_before_exec;

const WALLET_PENDING: &str = "wallet-pending";
const SESSIONS_DIR: &str = "sessions";
const EXAM_DRAFTS_DIR: &str = "exam-drafts";
const MODEL_PUBLICATIONS_DIR: &str = "model-publications";
pub(super) const MODEL_PUBLISHERS_FILE: &str = "model-publishers.json";

// These top-level entries are reserved for launcher-owned state.
const PRIVATE: &[&str] = &[
    "api.sock",
    "api.token",
    "api.port",
    "chat.key",
    FOLLOW_DIR,
    "launch-jobs",
    "config",
    "grants",
    JOURNAL_DIR,
    OBJECTS_DIR,
    MINER_DIR,
    OBLIGATIONS_DIR,
    "keys",
    "private",
    "private-config",
    "registrations-v1",
    SESSIONS_DIR,
    WALLET_PENDING,
    SIDECAR_DIR,
    MODEL_PUBLICATIONS_DIR,
    MODEL_PUBLISHERS_FILE,
    super::network_switch::SWITCH_DIR,
];

fn denied() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "private launcher state")
}

fn invalid_path() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "expected a canonical path")
}

#[cfg(unix)]
fn valid_component(name: &str) -> bool {
    !matches!(name, "" | "." | "..") && !name.contains('\0')
}

#[cfg(unix)]
fn relative_components(path: &str) -> io::Result<impl DoubleEndedIterator<Item = &str>> {
    let parts = path.split('/');
    let drive_prefix = matches!(path.as_bytes(), [b'a'..=b'z' | b'A'..=b'Z', b':', ..]);
    if !parts.clone().all(valid_component)
        || drive_prefix
        || path.contains('\\')
        || path.as_bytes().windows(3).any(|bytes| {
            bytes[0] == b'%'
                && matches!(
                    (bytes[1].to_ascii_lowercase(), bytes[2].to_ascii_lowercase()),
                    (b'0', b'0') | (b'2', b'5' | b'e' | b'f') | (b'5', b'c')
                )
        })
    {
        return Err(invalid_path());
    }
    Ok(parts)
}

#[cfg(unix)]
fn same_inode(a: &Stat, b: &Stat) -> bool {
    a.st_dev == b.st_dev && a.st_ino == b.st_ino
}

#[cfg(unix)]
struct Directory {
    file: File,
    stat: Stat,
}

#[cfg(unix)]
impl Directory {
    fn new(file: File) -> io::Result<Self> {
        let stat = fs::fstat(&file)?;
        Ok(Self { file, stat })
    }

    fn child(&self, name: &str, data: Option<&Self>, create: bool) -> io::Result<Self> {
        self.check_name(name, data)?;
        // mkdirat can race another creator. Reopen with DIRECTORY and NOFOLLOW
        // in either case so a substituted entry cannot redirect the walk.
        let fd = match fs::openat(&self.file, name, DIR_FLAGS, Mode::empty()) {
            Err(Errno::NOENT) if create => {
                match fs::mkdirat(&self.file, name, DIR_MODE) {
                    Ok(()) | Err(Errno::EXIST) => {}
                    Err(error) => return Err(error.into()),
                }
                fs::openat(&self.file, name, DIR_FLAGS, Mode::empty())?
            }
            result => result?,
        };
        let child = Self::new(fd.into())?;
        self.check_entry(&child.stat, data)?;
        Ok(child)
    }

    fn check_name(&self, name: &str, data: Option<&Self>) -> io::Result<()> {
        if self.is_data(data) && PRIVATE.iter().any(|entry| name.eq_ignore_ascii_case(entry)) {
            return Err(denied());
        }
        Ok(())
    }

    fn check_entry(&self, opened: &Stat, data: Option<&Self>) -> io::Result<()> {
        if self.is_data(data) {
            // Filesystems can fold or normalize names beyond ASCII. Compare
            // the opened inode with reserved entries using the kernel's lookup.
            for name in PRIVATE {
                match fs::statat(&self.file, *name, AtFlags::SYMLINK_NOFOLLOW) {
                    Ok(stat) if same_inode(opened, &stat) => return Err(denied()),
                    Ok(_) | Err(Errno::NOENT) => {}
                    Err(error) => return Err(error.into()),
                }
            }
        }
        Ok(())
    }

    fn is_data(&self, data: Option<&Self>) -> bool {
        data.is_some_and(|data| same_inode(&self.stat, &data.stat))
    }

    fn absolute(
        path: &str,
        data: Option<&Self>,
        mut visit: impl FnMut(&Self) -> io::Result<()>,
    ) -> io::Result<Self> {
        let path = path.strip_prefix('/').ok_or_else(invalid_path)?;
        let mut dir = Self::new(fs::open("/", DIR_FLAGS, Mode::empty())?.into())?;
        visit(&dir)?;
        if !path.is_empty() {
            for name in path.split('/') {
                if !valid_component(name) {
                    return Err(invalid_path());
                }
                dir = dir.child(name, data, false)?;
                visit(&dir)?;
            }
        }
        Ok(dir)
    }
}

/// A descriptor bound to one approved directory. Related capabilities retain
/// the data-root guard even when the approved directories overlap.
#[cfg(unix)]
#[derive(Clone)]
pub(crate) struct Root {
    dir: Arc<Directory>,
    data: Option<Arc<Directory>>,
}

#[cfg(unix)]
impl Root {
    pub(crate) fn identity(&self) -> io::Result<nacre_host::publish::EntryIdentity> {
        self.dir
            .file
            .metadata()
            .map(|metadata| nacre_host::publish::EntryIdentity::from_metadata(&metadata))
    }

    /// Only launcher-owned state uses this descriptor directly. Operation
    /// paths go through the checked walkers below.
    pub(super) fn launcher_dir(&self) -> &File {
        &self.dir.file
    }

    #[cfg(test)]
    pub(crate) fn test_approved(path: &Path) -> Self {
        Self::approve(path.to_str().unwrap(), None).unwrap()
    }

    pub(super) fn approve_data(path: &str) -> io::Result<Self> {
        let dir = Arc::new(Directory::absolute(path, None, |_| Ok(()))?);
        Ok(Self {
            data: Some(Arc::clone(&dir)),
            dir,
        })
    }

    /// Path-based stores require a stable pathname in addition to the
    /// approved directory descriptor. An unrelated local user may not own
    /// an ancestor or rename one of the checked entries.
    pub(super) fn check_writer_path(&self, path: &Path) -> io::Result<()> {
        let owner = nix::unistd::Uid::effective().as_raw();
        let path = path.to_str().ok_or_else(invalid_path)?;
        let dir = Directory::absolute(path, None, |dir| {
            let mode = Mode::from_raw_mode(dir.stat.st_mode);
            if (dir.stat.st_uid != owner && dir.stat.st_uid != 0)
                || (mode.intersects(Mode::WGRP | Mode::WOTH) && !mode.contains(Mode::SVTX))
            {
                return Err(denied());
            }
            Ok(())
        })?;
        if !same_inode(&dir.stat, &self.dir.stat) {
            return Err(denied());
        }
        Ok(())
    }

    /// The path-based export transaction also uses private staging entries
    /// in this directory, so untrusted users must have no write permission.
    pub(super) fn check_export_parent(&self, path: &Path) -> io::Result<()> {
        self.check_writer_path(path)?;
        if Mode::from_raw_mode(self.dir.stat.st_mode).intersects(Mode::WGRP | Mode::WOTH) {
            return Err(denied());
        }
        Ok(())
    }

    pub(super) fn check_current_directory(&self) -> io::Result<()> {
        let cwd = fs::open(".", DIR_FLAGS, Mode::empty())?;
        if !same_inode(&fs::fstat(cwd)?, &self.dir.stat) {
            return Err(denied());
        }
        Ok(())
    }

    /// Trusted access to the fixed, otherwise reserved journal directory.
    pub(super) fn journal_dir(&self) -> io::Result<File> {
        self.storage_dir(JOURNAL_DIR)
    }

    pub(super) fn objects_dir(&self) -> io::Result<File> {
        self.storage_dir(OBJECTS_DIR)
    }

    pub(super) fn open_objects_dir(&self) -> io::Result<File> {
        let dir = fs::openat(self.launcher_dir(), OBJECTS_DIR, DIR_FLAGS, Mode::empty())?;
        let file = File::from(dir);
        super::private::check_directory(&file)?;
        Ok(file)
    }

    pub(super) fn launch_jobs(&self) -> io::Result<Self> {
        self.storage_root(self.storage_dir("launch-jobs")?)
    }

    pub(super) fn obligations(&self) -> io::Result<Self> {
        self.storage_root(self.storage_dir(OBLIGATIONS_DIR)?)
    }

    pub(super) fn open_obligations(&self) -> io::Result<Self> {
        self.storage_root(
            fs::openat(
                self.launcher_dir(),
                OBLIGATIONS_DIR,
                DIR_FLAGS,
                Mode::empty(),
            )?
            .into(),
        )
    }

    pub(super) fn sidecar(&self) -> io::Result<Self> {
        self.storage_root(self.storage_dir(SIDECAR_DIR)?)
    }

    /// The private network state beside the coordinator's stores.
    pub(super) fn follow(&self) -> io::Result<Self> {
        self.storage_root(self.storage_dir(FOLLOW_DIR)?)
    }

    pub(super) fn open_launch_jobs(&self) -> io::Result<Self> {
        self.storage_root(
            fs::openat(self.launcher_dir(), "launch-jobs", DIR_FLAGS, Mode::empty())?.into(),
        )
    }

    fn storage_root(&self, file: File) -> io::Result<Self> {
        Ok(Self {
            dir: Arc::new(Directory::new(file)?),
            data: self.data.clone(),
        })
    }

    pub(super) fn mining_host(&self, create: bool) -> io::Result<Self> {
        if !self.dir.is_data(self.data.as_deref()) {
            return Err(denied());
        }
        let file = if create {
            self.storage_dir(MINER_DIR)?
        } else {
            fs::openat(&self.dir.file, MINER_DIR, DIR_FLAGS, Mode::empty())?.into()
        };
        let root = Self {
            dir: Arc::new(Directory::new(file)?),
            data: self.data.clone(),
        };
        super::private::check_private_dir(&root)?;
        Ok(root)
    }

    /// The private directory of a network switch, created on request.
    pub(super) fn network_switch(&self, create: bool) -> io::Result<Self> {
        let name = super::network_switch::SWITCH_DIR;
        let file = if create {
            self.storage_dir(name)?
        } else {
            if !self.dir.is_data(self.data.as_deref()) {
                return Err(denied());
            }
            fs::openat(&self.dir.file, name, DIR_FLAGS, Mode::empty())?.into()
        };
        let root = self.storage_root(file)?;
        super::private::check_private_dir(&root)?;
        Ok(root)
    }

    pub(super) fn exam_drafts(&self) -> io::Result<Self> {
        self.storage_root(self.storage_dir(EXAM_DRAFTS_DIR)?)
    }

    pub(super) fn model_publications(&self) -> io::Result<Self> {
        self.storage_root(self.storage_dir(MODEL_PUBLICATIONS_DIR)?)
    }

    pub(super) fn wallet_sessions(&self) -> io::Result<Self> {
        if !self.dir.is_data(self.data.as_deref()) {
            return Err(denied());
        }
        let file = fs::openat(&self.dir.file, SESSIONS_DIR, DIR_FLAGS, Mode::empty())?;
        let root = self.storage_root(file.into())?;
        super::private::check_private_dir(&root)?;
        Ok(root)
    }

    /// The sessions directory, created private if absent, for a new key seed.
    pub(super) fn create_wallet_sessions(&self) -> io::Result<Self> {
        let root = self.storage_root(self.storage_dir(SESSIONS_DIR)?)?;
        super::private::check_private_dir(&root)?;
        Ok(root)
    }

    pub(super) fn wallet_pending(&self, create: bool) -> io::Result<Self> {
        if !self.dir.is_data(self.data.as_deref()) {
            return Err(denied());
        }
        let file = if create {
            self.storage_dir(WALLET_PENDING)?
        } else {
            fs::openat(&self.dir.file, WALLET_PENDING, DIR_FLAGS, Mode::empty())?.into()
        };
        let root = self.storage_root(file)?;
        super::private::check_private_dir(&root)?;
        Ok(root)
    }

    fn storage_dir(&self, name: &str) -> io::Result<File> {
        if !self.dir.is_data(self.data.as_deref()) {
            return Err(denied());
        }
        let parent = &self.dir.file;
        match fs::mkdirat(parent, name, DIR_MODE) {
            Ok(()) | Err(Errno::EXIST) => {}
            Err(error) => return Err(error.into()),
        }
        let dir = fs::openat(parent, name, DIR_FLAGS, Mode::empty())?;
        if Mode::from_raw_mode(fs::fstat(&dir)?.st_mode) != DIR_MODE {
            return Err(denied());
        }
        // Also sync when another opener might have just created the directory.
        parent.sync_all()?;
        Ok(dir.into())
    }

    pub(super) fn approve(path: &str, data: Option<&Self>) -> io::Result<Self> {
        let data = data.map(|root| Arc::clone(&root.dir));
        let dir = Directory::absolute(path, data.as_deref(), |_| Ok(()))?;
        Ok(Self {
            dir: Arc::new(dir),
            data,
        })
    }

    /// Check a prospective parent against the approved roots by directory identity.
    #[allow(
        dead_code,
        reason = "Launcher approvals validate the open config directory with check_outside."
    )]
    pub(super) fn check_scratch_parent(path: &Path, roots: &[&Self]) -> io::Result<()> {
        Directory::absolute(path.to_str().ok_or_else(invalid_path)?, None, |dir| {
            if roots
                .iter()
                .any(|root| same_inode(&dir.stat, &root.dir.stat))
            {
                return Err(denied());
            }
            Ok(())
        })?;
        Ok(())
    }

    pub(super) fn check_outside(&self, roots: &[&Self]) -> io::Result<()> {
        let mut current = Arc::clone(&self.dir);
        loop {
            if roots
                .iter()
                .any(|root| same_inode(&current.stat, &root.dir.stat))
            {
                return Err(denied());
            }
            let parent =
                Directory::new(fs::openat(&current.file, "..", DIR_FLAGS, Mode::empty())?.into())?;
            if same_inode(&parent.stat, &current.stat) {
                return Ok(());
            }
            current = Arc::new(parent);
        }
    }

    fn walk<'a>(&self, parts: impl Iterator<Item = &'a str>, create: bool) -> io::Result<Self> {
        let mut dir = Arc::clone(&self.dir);
        for name in parts {
            dir = Arc::new(dir.child(name, self.data.as_deref(), create)?);
        }
        Ok(Self {
            dir,
            data: self.data.clone(),
        })
    }

    pub(crate) fn open_dir(&self, path: &str) -> io::Result<Self> {
        self.walk(relative_components(path)?, false)
    }

    pub(super) fn create_dir(&self, path: &str) -> io::Result<Self> {
        self.walk(relative_components(path)?, true)
    }

    pub(crate) fn open_read(&self, path: &str) -> io::Result<File> {
        self.open_file(path, OFlags::RDONLY, false)
    }

    pub(super) fn file_target<'a>(&self, path: &'a str) -> io::Result<(Self, &'a str)> {
        let mut parts = relative_components(path)?;
        let name = parts.next_back().ok_or_else(invalid_path)?;
        let parent = self.walk(parts, false)?;
        parent.dir.check_name(name, parent.data.as_deref())?;
        Ok((parent, name))
    }

    /// Create a new 0600 file and any missing 0700 parent directories.
    pub(crate) fn create_private(&self, path: &str) -> io::Result<File> {
        self.open_file(path, OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL, true)
    }

    fn open_file(&self, path: &str, flags: OFlags, create: bool) -> io::Result<File> {
        let mut parts = relative_components(path)?;
        let Some(name) = parts.next_back() else {
            return Err(invalid_path());
        };
        let parent = self.walk(parts, create)?;
        let data = parent.data.as_deref();
        parent.dir.check_name(name, data)?;
        let fd = fs::openat(&parent.dir.file, name, FILE_FLAGS | flags, FILE_MODE)?;
        let stat = fs::fstat(&fd)?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "expected a regular file",
            ));
        }
        parent.dir.check_entry(&stat, data)?;
        Ok(fd.into())
    }

    pub(crate) fn visit_regular_files(
        &self,
        limit: usize,
        mut visit: impl FnMut(&str) -> io::Result<()>,
    ) -> io::Result<()> {
        let entries = Dir::read_from(&self.dir.file)?;
        let mut count = 0;
        for entry in entries {
            let entry = entry?;
            let name = entry.file_name();
            if matches!(name.to_bytes(), b"." | b"..") {
                continue;
            }
            if count == limit {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "too many entries",
                ));
            }
            count += 1;
            let stat = match fs::statat(&self.dir.file, name, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(stat) => stat,
                Err(Errno::NOENT) => continue, // A writer can rename a pending file.
                Err(error) => return Err(error.into()),
            };
            if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "expected a regular file",
                ));
            }
            self.dir.check_entry(&stat, self.data.as_deref())?;
            if let Ok(name) = name.to_str() {
                visit(name)?;
            }
        }
        Ok(())
    }
}

#[cfg(all(test, unix))]
pub(crate) mod tests;

#[cfg(windows)]
#[allow(
    dead_code,
    reason = "Some items await the Windows interface registration and consumers."
)]
mod windows;
#[cfg(windows)]
pub(crate) use windows::Root;
#[cfg(windows)]
pub(super) use windows::{FileAccess, GENERATION_LEASE_PREFIX};

#[cfg(all(test, windows))]
#[path = "roots/windows/tests.rs"]
pub(crate) mod tests;

#[cfg(any(windows, test))]
fn windows_protocol_path(path: &str) -> io::Result<&str> {
    // Interface Text fields and launcher approvals are counted in UTF-8 bytes.
    if path.len() > 4096 {
        return Err(invalid_path());
    }
    Ok(path)
}

#[cfg(any(windows, test))]
fn windows_child_units(prefix: usize, component: usize, volume_limit: usize) -> io::Result<usize> {
    // The volume prefix includes the separator. Reserve one unit for NUL.
    const MAX_EXTENDED_UNITS: usize = 32767;
    let length = prefix.checked_add(component).ok_or_else(invalid_path)?;
    if component > volume_limit || length >= MAX_EXTENDED_UNITS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Windows name exceeds the filesystem or API limit",
        ));
    }
    Ok(length)
}
