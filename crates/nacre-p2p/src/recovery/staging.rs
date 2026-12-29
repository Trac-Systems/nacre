use std::collections::BTreeMap;
#[cfg(unix)]
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Read};
#[cfg(unix)]
use std::io::{Seek, SeekFrom};
#[cfg(unix)]
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

#[cfg(unix)]
use aws_lc_rs::digest::{Context, SHA256};
use nacre_codec::{Error, Hash};

use crate::{Data, Get, Hello, Point, Route, SidecarMessage};

use super::{Download, advance_missing};

#[cfg(windows)]
use windows::{Scratch, WindowsStaging};
mod resume;
#[cfg(windows)]
mod windows;

#[cfg(unix)]
const STAGING_PREFIX: &str = ".nacre-stage-";

#[cfg(unix)]
#[derive(Debug)]
struct InstallCleanupError {
    primary: io::Error,
    cleanup: io::Error,
}

#[cfg(unix)]
impl std::fmt::Display for InstallCleanupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "staging cleanup failed: {} (install failed: {})",
            self.cleanup, self.primary
        )
    }
}

#[cfg(unix)]
impl std::error::Error for InstallCleanupError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.primary)
    }
}

#[cfg(unix)]
fn staging_random_error(code: Option<i32>) -> io::Error {
    code.map_or_else(
        || io::Error::other("staging randomness unavailable"),
        io::Error::from_raw_os_error,
    )
}

/// Disk reservation shared by concurrent downloads. The owner chooses a
/// private staging directory on the installation filesystem and a disk quota.
/// The quota holds an exclusive lock for its lifetime. No other writer may
/// change the directory, its contents, or the path used to reach it.
/// The lock file and generated `.nacre-stage-` and `.nacre-resume-` names
/// are reserved for the quota.
pub struct StagingQuota {
    dir: PathBuf,
    limit: u64,
    state: Mutex<QuotaState>,
    #[cfg(unix)]
    _lock: File,
    #[cfg(windows)]
    windows: WindowsStaging,
}

#[derive(Default)]
struct QuotaState {
    reserved: u64,
    #[cfg(unix)]
    pending: Vec<(UnixStage, u64)>,
    resume: resume::RecoveryQuota,
}

impl StagingQuota {
    /// Acquire ownership of an existing directory. Returns `WouldBlock`
    /// while another quota owns it.
    #[cfg(unix)]
    pub fn new(dir: PathBuf, limit: u64) -> io::Result<Self> {
        Self::open(dir, limit, None)
    }

    /// Open an existing private staging directory with explicit
    /// process-recovery allowances.
    /// Record bytes and range count cover all kept recovery records. Requests
    /// and pending payload bytes are shared across live recovery sessions.
    /// The transport still applies its own per-peer and message limits.
    pub fn new_recovery(
        dir: PathBuf,
        disk: u64,
        record_bytes: u64,
        ranges: u64,
        outstanding: u64,
        pending: u64,
    ) -> io::Result<Self> {
        Self::open(
            dir,
            disk,
            Some(resume::Limits {
                record_bytes,
                ranges,
                outstanding,
                pending,
            }),
        )
    }

    #[cfg(unix)]
    fn open(dir: PathBuf, limit: u64, recovery: Option<resume::Limits>) -> io::Result<Self> {
        let dir = dir.canonicalize()?;
        if recovery.is_some() && dir.metadata()?.mode() & 0o077 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "recovery staging directory is not private",
            ));
        }
        let lock = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(dir.join(".nacre-staging.lock"))?;
        match lock.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "staging directory in use",
                ));
            }
            Err(TryLockError::Error(err)) => return Err(err),
        }
        let (resume, reserved) = resume::RecoveryQuota::inventory(&dir, recovery)?;
        let quota = Self {
            dir,
            limit,
            state: Mutex::new(QuotaState {
                reserved,
                resume,
                ..QuotaState::default()
            }),
            _lock: lock,
        };
        // Clear staging names left by a previous owner before admitting work.
        for entry in fs::read_dir(&quota.dir)? {
            let entry = entry?;
            let name = entry.file_name();
            if name
                .as_encoded_bytes()
                .strip_prefix(STAGING_PREFIX.as_bytes())
                .is_some_and(|suffix| resume::is_hex(suffix, 32))
                && entry.file_type()?.is_file()
            {
                remove_staging(&entry.path(), &fs::symlink_metadata(entry.path())?)?;
            }
        }
        Ok(quota)
    }

    /// Remove one abandoned recovery copy. Active copies return WouldBlock.
    pub fn discard_recovery(self: &Arc<Self>, kind: u8, id: Hash) -> io::Result<()> {
        resume::Session::claim(self, kind, id)?.erase()
    }

    /// Acquire ownership of an existing private NTFS staging directory.
    /// Returns `WouldBlock` while another quota owns it.
    #[cfg(windows)]
    pub fn new(dir: PathBuf, limit: u64) -> io::Result<Self> {
        Self::open(dir, limit, None)
    }

    #[cfg(windows)]
    fn open(dir: PathBuf, limit: u64, recovery: Option<resume::Limits>) -> io::Result<Self> {
        let dir = windows::absolute_path(&dir)?;
        let windows = WindowsStaging::open(&dir)?;
        let (resume, reserved) = resume::RecoveryQuota::inventory(&dir, recovery)?;
        Ok(Self {
            dir,
            limit,
            state: Mutex::new(QuotaState { reserved, resume }),
            windows,
        })
    }

    fn state(&self) -> MutexGuard<'_, QuotaState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn reserved(&self) -> u64 {
        self.state().reserved
    }

    /// Retry all pending removals and return the first I/O error, if any.
    /// A failed removal keeps its reservation charged for the next retry.
    /// Windows scratch files close with their handles. Recover an interrupted
    /// Windows publication with `recover_install`.
    pub fn retry_cleanup(&self) -> io::Result<()> {
        #[cfg(unix)]
        return self.state().retry_cleanup();
        #[cfg(windows)]
        Ok(())
    }

    /// Reopen a Windows destination's publication journal before accessing
    /// the object after an uncertain install. Returns true if the journal
    /// verifies a completed installation, including an intent it finished.
    #[cfg(windows)]
    pub fn recover_install(&self, destination: &Path) -> io::Result<bool> {
        self.windows.recover(destination)
    }

    fn reserve(&self, length: u64) -> io::Result<()> {
        let mut state = self.state();
        #[cfg(unix)]
        let _ = state.retry_cleanup();
        state.reserved = state
            .reserved
            .checked_add(length)
            .filter(|&next| next <= self.limit)
            .ok_or_else(|| io::Error::new(io::ErrorKind::WouldBlock, "staging disk quota"))?;
        Ok(())
    }

    fn release(&self, length: u64) {
        self.state().reserved -= length;
    }

    #[cfg(unix)]
    fn create(&self) -> io::Result<UnixStage> {
        let mut name = [0; 16];
        getrandom::fill(&mut name).map_err(|error| staging_random_error(error.raw_os_error()))?;
        let path = self
            .dir
            .join(format!("{STAGING_PREFIX}{}", hex::encode(name)));
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?;
        Ok(UnixStage { path, file })
    }

    #[cfg(unix)]
    fn discard(&self, stage: UnixStage, length: u64) -> io::Result<()> {
        match stage.remove() {
            Ok(()) => {
                drop(stage);
                self.release(length);
                Ok(())
            }
            Err(err) => {
                self.state().pending.push((stage, length));
                Err(err)
            }
        }
    }

    #[cfg(unix)]
    fn link(
        &self,
        path: &Path,
        destination: &Path,
        before: &fs::Metadata,
        same_file: impl Fn(&fs::Metadata, &fs::Metadata) -> bool,
    ) -> io::Result<()> {
        check_staging_name(path, before, same_file)?;
        fs::hard_link(path, destination)
    }
}

#[cfg(unix)]
impl Drop for StagingQuota {
    fn drop(&mut self) {
        let _ = self.retry_cleanup();
    }
}

#[cfg(unix)]
impl QuotaState {
    fn retry_cleanup(&mut self) -> io::Result<()> {
        let mut result = Ok(());
        self.pending.retain(|(stage, length)| match stage.remove() {
            Ok(()) => {
                self.reserved -= length;
                false
            }
            Err(err) => {
                if result.is_ok() {
                    result = Err(err);
                }
                true
            }
        });
        result
    }
}

#[cfg(unix)]
struct UnixStage {
    path: PathBuf,
    file: File,
}

#[cfg(unix)]
impl UnixStage {
    fn remove(&self) -> io::Result<()> {
        // Keep the inode open through removal and any cleanup retry.
        remove_staging(&self.path, &self.file.metadata()?)
    }
}

#[cfg(unix)]
fn remove_staging(path: &Path, identity: &fs::Metadata) -> io::Result<()> {
    let result = fs::symlink_metadata(path).and_then(|current| {
        if (current.dev(), current.ino()) == (identity.dev(), identity.ino()) {
            fs::remove_file(path)?;
        }
        Ok(())
    });
    match result {
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

struct Piece {
    length: u64,
    verified: bool,
}

/// An out-of-order download that releases pending memory when each part
/// is durable. Keep this core-owned object across child restarts.
pub struct StagedDownload {
    download: Download,
    expected: Option<u64>,
    quota: Arc<StagingQuota>,
    reserved: u64,
    #[cfg(unix)]
    unix: Option<UnixStage>,
    #[cfg(windows)]
    file: Option<Scratch>,
    offsets: BTreeMap<u64, Piece>,
    resume: Option<resume::Session>,
}

impl StagedDownload {
    pub fn new(
        quota: Arc<StagingQuota>,
        route: Route,
        peer: Hash,
        kind: u8,
        id: Hash,
        length: Option<u64>,
        budget: u64,
    ) -> io::Result<Self> {
        let download = Download::new(route, peer, kind, id, length, budget).map_err(invalid)?;
        #[cfg(windows)]
        windows::check_length(length.unwrap_or_default())?;
        if let Some(length) = length {
            quota.reserve(length)?;
        }
        let reserved = length.unwrap_or_default();
        #[cfg(unix)]
        let unix = quota.create().inspect_err(|_| quota.release(reserved))?;
        #[cfg(windows)]
        let file = quota
            .windows
            .create(length)
            .inspect_err(|_| quota.release(reserved))?;
        Ok(Self {
            download,
            expected: length,
            quota,
            reserved,
            #[cfg(unix)]
            unix: Some(unix),
            #[cfg(windows)]
            file: Some(file),
            offsets: BTreeMap::new(),
            resume: None,
        })
    }

    /// Open a private recovery copy from a fresh Download configuration.
    /// Supply its owner-authenticated length when available and the actual
    /// current child generation. `trusted_range` must resolve a SHA-256
    /// commitment for the exact detached object, offset, length and total
    /// under this route, split, and anchor. It receives no saved digest or
    /// bytes. Return None to fetch the range again without reusing the saved
    /// bytes, or WouldBlock to defer until the commitment can be resolved.
    /// Package paths cover package positions and cannot supply detached
    /// commitments. Verification debits the caller's remaining payload-byte
    /// allowance. Any work needed to resolve commitments is caller-owned.
    pub fn open_recovery(
        quota: Arc<StagingQuota>,
        hello: &Hello,
        anchor: Point,
        download: Download,
        generation: u64,
        verification_left: &mut u64,
        trusted_range: impl FnMut(Get, u64) -> io::Result<Option<Hash>>,
    ) -> io::Result<Self> {
        resume::open(
            quota,
            hello,
            anchor,
            download,
            generation,
            verification_left,
            trusted_range,
        )
    }

    /// Reserve a callback for the current child. Pass this Get to the
    /// transport and keep it with the original child generation.
    pub fn request_recovery(&mut self, generation: u64, offset: u64) -> io::Result<Get> {
        let get = self.get(0, offset).map_err(invalid)?;
        self.session_mut()?.request(generation, get)
    }

    /// Complete a matched request and release its reservation after staging.
    pub fn accept_recovery(
        &mut self,
        generation: u64,
        get: Get,
        reply: SidecarMessage,
        verification_left: &mut u64,
        trusted_range: impl FnOnce(Get, u64) -> io::Result<Option<Hash>>,
    ) -> io::Result<()> {
        resume::accept(
            self,
            generation,
            get,
            reply,
            verification_left,
            trusted_range,
        )
    }

    pub fn cancel_recovery(&mut self, generation: u64, get: Get) -> io::Result<()> {
        self.session_mut()?.cancel(generation, get)
    }

    /// Retire the previous child's callbacks and keep this peer's live copy.
    /// To change peer, drop the session and open a fresh recovery copy.
    pub fn reconnect_recovery(&mut self, generation: u64) -> io::Result<()> {
        self.session_mut()?.reconnect(generation)
    }

    fn session_mut(&mut self) -> io::Result<&mut resume::Session> {
        self.resume.as_mut().ok_or_else(recovery_unavailable)
    }

    #[cfg(unix)]
    fn unix(&self) -> &UnixStage {
        self.unix.as_ref().expect("active staging file")
    }

    #[cfg(windows)]
    fn windows_file(&self) -> &Scratch {
        self.file.as_ref().expect("active staging file")
    }

    #[cfg(all(unix, test))]
    fn path(&self) -> &Path {
        &self.unix().path
    }

    fn reserve(&mut self, length: u64) -> io::Result<()> {
        if self.reserved == 0 {
            if let Some(session) = self.resume.as_ref() {
                #[cfg(unix)]
                session.reserve_data(length)?;
                #[cfg(windows)]
                self.file
                    .as_mut()
                    .expect("active recovery file")
                    .reserve_recovery(&self.quota.windows, length, || {
                        session.reserve_data(length)
                    })?;
                self.reserved = length;
                return Ok(());
            }
            #[cfg(windows)]
            windows::check_length(length)?;
            self.quota.reserve(length)?;
            #[cfg(windows)]
            if let Err(error) = self
                .file
                .as_mut()
                .expect("active scratch")
                .reserve(&self.quota.windows, length)
            {
                self.quota.release(length);
                return Err(error);
            }
            self.reserved = length;
        }
        Ok(())
    }

    pub fn get(&self, request: u64, offset: u64) -> Result<Get, Error> {
        self.download.get(request, offset)
    }

    /// The optional verifier checks this exact range under a trusted
    /// commitment. Return true only when the range is independently
    /// authenticated and can be kept if the source changes.
    pub fn accept(
        &mut self,
        get: Get,
        reply: SidecarMessage,
        verify_range: impl FnOnce(u64, u64, &[u8]) -> io::Result<bool>,
    ) -> io::Result<()> {
        if self.resume.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "recovery request required",
            ));
        }
        self.accept_with_sync(get, reply, verify_range, Self::sync_data)
    }

    fn accept_with_sync(
        &mut self,
        get: Get,
        reply: SidecarMessage,
        verify_range: impl FnOnce(u64, u64, &[u8]) -> io::Result<bool>,
        sync: impl FnOnce(&Self) -> io::Result<()>,
    ) -> io::Result<()> {
        let data = self.download.check_reply(get, reply).map_err(invalid)?;
        self.accept_checked(get, data, verify_range, sync)
    }

    fn accept_checked(
        &mut self,
        get: Get,
        data: Data,
        verify_range: impl FnOnce(u64, u64, &[u8]) -> io::Result<bool>,
        sync: impl FnOnce(&Self) -> io::Result<()>,
    ) -> io::Result<()> {
        let total = data.total;
        let Some(part) = data.content else {
            return Ok(());
        };
        let bytes = part.as_slice();
        if let Some(previous) = self.offsets.get(&get.offset) {
            let verified = previous.verified;
            self.compare_staged(get.offset, bytes)?;
            let checked = verify_range(get.offset, total, bytes)?;
            self.offsets
                .get_mut(&get.offset)
                .expect("present range")
                .verified = verified || checked;
        } else {
            let verified = verify_range(get.offset, total, bytes)?;
            self.reserve(total)?;
            self.download.total = Some(total);
            self.write_all_at(get.offset, bytes)?;
            sync(self)?;
            self.offsets.insert(
                get.offset,
                Piece {
                    length: bytes.len() as u64,
                    verified,
                },
            );
            if get.offset == self.download.next_missing {
                self.download.next_missing = advance_missing(
                    get.offset,
                    self.offsets
                        .range(get.offset..)
                        .map(|(&offset, part)| (offset, part.length)),
                );
            }
        }
        // The Part still held its pending reservation during sync_data.
        Ok(())
    }

    fn compare_staged(&self, mut offset: u64, bytes: &[u8]) -> io::Result<()> {
        let mut buffer = [0; 8192];
        for chunk in bytes.chunks(buffer.len()) {
            self.read_exact_at(offset, &mut buffer[..chunk.len()])?;
            if chunk != &buffer[..chunk.len()] {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "conflicting staged range",
                ));
            }
            // Data::check_for already validated the exclusive end.
            offset += chunk.len() as u64;
        }
        Ok(())
    }

    fn read_exact_at(&self, offset: u64, output: &mut [u8]) -> io::Result<()> {
        #[cfg(unix)]
        return self.unix().file.read_exact_at(output, offset);
        #[cfg(windows)]
        self.file
            .as_ref()
            .expect("active scratch")
            .read_exact_at(offset, output)
    }

    fn write_all_at(&mut self, offset: u64, bytes: &[u8]) -> io::Result<()> {
        #[cfg(unix)]
        return self.unix().file.write_all_at(bytes, offset);
        #[cfg(windows)]
        self.file
            .as_mut()
            .expect("active scratch")
            .write_all_at(offset, bytes)
    }

    fn sync_data(&self) -> io::Result<()> {
        #[cfg(unix)]
        return self.unix().file.sync_data();
        #[cfg(windows)]
        self.file.as_ref().expect("active scratch").flush()
    }

    /// Preserve only authenticated ranges when changing source. The same
    /// rule applies after a child restart, even if the peer key is unchanged.
    pub fn restart_from(&mut self, peer: Hash) -> io::Result<()> {
        if self.resume.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "recovery generation required",
            ));
        }
        if self.offsets.values().any(|part| part.verified) {
            let first_gap = &mut self.download.next_missing;
            self.offsets.retain(|&offset, part| {
                if !part.verified {
                    *first_gap = (*first_gap).min(offset);
                }
                part.verified
            });
        } else {
            let forget = self.expected.is_none() && self.reserved != 0;
            self.reset_file(forget)?;
            if forget {
                self.quota.release(std::mem::take(&mut self.reserved));
            }
            self.download.total = self.expected;
            self.offsets.clear();
            self.download.next_missing = 0;
        }
        self.download.peer = peer;
        Ok(())
    }

    #[cfg(unix)]
    fn reset_file(&mut self, forget: bool) -> io::Result<()> {
        if !forget {
            return self.unix().file.set_len(0);
        }
        let replacement = self.quota.create()?;
        if let Err(error) = self.unix().remove() {
            let _ = self.quota.discard(replacement, 0);
            return Err(error);
        }
        self.unix = Some(replacement);
        Ok(())
    }

    #[cfg(windows)]
    fn reset_file(&mut self, forget: bool) -> io::Result<()> {
        self.file.as_mut().expect("active scratch").reset(forget)
    }

    pub fn missing(&self) -> Option<u64> {
        self.download.missing()
    }

    /// Recompute the first missing offset after restoring retained ranges.
    fn advance(&mut self) {
        self.download.next_missing = advance_missing(
            0,
            self.offsets
                .iter()
                .map(|(&offset, part)| (offset, part.length)),
        );
    }

    /// Stream exact bytes through the owner check and install under a new
    /// name on the same filesystem. An existing destination is preserved.
    /// A recovery session can finish an already published object after
    /// checking its exact bytes with the current owner validator.
    /// Unix cleanup errors may follow publication. Use the quota's cleanup
    /// retry to release those bytes. If install and cleanup both fail, the
    /// error has the cleanup kind and `install_cleanup_causes` exposes
    /// both causes. On Windows the destination directory
    /// must be private. A late I/O error can carry a native `PublishError`.
    /// Use the Windows recovery entry point to resolve that outcome.
    pub fn install(
        self,
        destination: &Path,
        validate: impl FnOnce(&mut dyn Read) -> io::Result<Hash>,
    ) -> io::Result<()> {
        if self.resume.is_some() {
            return resume::install(self, destination, validate);
        }
        #[cfg(unix)]
        return self.install_with_sync(destination, validate, File::sync_all);
        #[cfg(windows)]
        self.install_with_barriers(destination, validate, &mut |_| Ok(()))
    }

    /// Returns the original install and cleanup errors when both fail.
    #[cfg(unix)]
    pub fn install_cleanup_causes(error: &io::Error) -> Option<(&io::Error, &io::Error)> {
        let error = error.get_ref()?.downcast_ref::<InstallCleanupError>()?;
        Some((&error.primary, &error.cleanup))
    }

    #[cfg(windows)]
    fn install_with_barriers(
        self,
        destination: &Path,
        validate: impl FnOnce(&mut dyn Read) -> io::Result<Hash>,
        hook: &mut impl FnMut(windows::Barrier) -> io::Result<()>,
    ) -> io::Result<()> {
        let length = self.complete_length()?;
        self.quota.windows.publish(
            self.file.as_ref().expect("active scratch"),
            destination,
            length,
            |input| validate_owner(input, length, self.download.id, validate),
            hook,
        )
    }

    #[cfg(unix)]
    fn install_with_sync(
        self,
        destination: &Path,
        validate: impl FnOnce(&mut dyn Read) -> io::Result<Hash>,
        sync: impl FnMut(&File) -> io::Result<()>,
    ) -> io::Result<()> {
        self.install_with_checks(destination, validate, sync, same_staged_file)
    }

    #[cfg(unix)]
    fn install_with_checks(
        mut self,
        destination: &Path,
        validate: impl FnOnce(&mut dyn Read) -> io::Result<Hash>,
        sync: impl FnMut(&File) -> io::Result<()>,
        same_file: impl Fn(&fs::Metadata, &fs::Metadata) -> bool,
    ) -> io::Result<()> {
        let result = self.install_checked(destination, validate, sync, same_file);
        match (result, self.discard()) {
            (Err(primary), Err(cleanup)) => Err(io::Error::new(
                cleanup.kind(),
                InstallCleanupError { primary, cleanup },
            )),
            (result, Ok(())) => result,
            (Ok(()), Err(cleanup)) => Err(cleanup),
        }
    }

    #[cfg(unix)]
    fn install_checked(
        &mut self,
        destination: &Path,
        validate: impl FnOnce(&mut dyn Read) -> io::Result<Hash>,
        mut sync: impl FnMut(&File) -> io::Result<()>,
        same_file: impl Fn(&fs::Metadata, &fs::Metadata) -> bool,
    ) -> io::Result<()> {
        let length = self.complete_length()?;
        let stage = self.unix();
        let mut file = &stage.file;
        let before = file.metadata()?;
        if !before.is_file() || before.len() != length {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "staged length"));
        }
        file.seek(SeekFrom::Start(0))?;
        let mut input = DigestReader {
            input: &mut file,
            digest: Context::new(&SHA256),
        };
        validate_owner(&mut input, length, self.download.id, validate)?;
        let checked = input.digest.finish();
        // Check the actual EOF beyond the owner's bounded reader.
        if file.read_at(&mut [0], length)? != 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "staged EOF"));
        }
        check_staging_name(&stage.path, &before, &same_file)?;
        let directory = File::open(
            destination
                .parent()
                .filter(|dir| !dir.as_os_str().is_empty())
                .unwrap_or(Path::new(".")),
        )?;
        sync(file)?;
        if !same_file(&before, &file.metadata()?) {
            return Err(staged_file_changed());
        }
        file.seek(SeekFrom::Start(0))?;
        let mut input = DigestReader {
            input: (&mut file).take(length),
            digest: Context::new(&SHA256),
        };
        let mut buffer = [0; 8192];
        loop {
            let count = match input.read(&mut buffer) {
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                result => result?,
            };
            if count == 0 {
                break;
            }
        }
        if input.input.limit() != 0
            || input.digest.finish().as_ref() != checked.as_ref()
            || file.read_at(&mut [0], length)? != 0
            || !same_file(&before, &file.metadata()?)
        {
            return Err(staged_file_changed());
        }
        self.quota
            .link(&stage.path, destination, &before, same_file)?;
        sync(&directory)
    }

    fn complete_length(&self) -> io::Result<u64> {
        if self.missing().is_some() {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "incomplete download",
            ));
        }
        Ok(self.download.total.expect("complete download"))
    }

    /// Remove the staging name and release the reservation. Failed removals
    /// remain charged and transfer to the quota for retry.
    pub fn discard(mut self) -> io::Result<()> {
        if let Some(session) = self.resume.take() {
            #[cfg(unix)]
            drop(self.unix.take());
            #[cfg(windows)]
            drop(self.file.take());
            return session.erase();
        }
        self.cleanup()
    }

    fn cleanup(&mut self) -> io::Result<()> {
        if let Some(session) = self.resume.take() {
            #[cfg(unix)]
            drop(self.unix.take());
            #[cfg(windows)]
            drop(self.file.take());
            drop(session);
            return Ok(());
        }
        #[cfg(unix)]
        if let Some(stage) = self.unix.take() {
            self.quota.discard(stage, self.reserved)?;
        }
        #[cfg(windows)]
        if let Some(file) = self.file.take() {
            drop(file);
            self.quota.release(self.reserved);
        }
        Ok(())
    }
}

fn recovery_unavailable() -> io::Error {
    io::ErrorKind::Unsupported.into()
}

impl Drop for StagedDownload {
    fn drop(&mut self) {
        let _ = self.cleanup();
    }
}

fn validate_owner(
    input: &mut dyn Read,
    length: u64,
    id: Hash,
    validate: impl FnOnce(&mut dyn Read) -> io::Result<Hash>,
) -> io::Result<()> {
    let mut input = input.take(length);
    if validate(&mut input)? != id || input.limit() != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "staged owner check",
        ));
    }
    Ok(())
}

#[cfg(unix)]
struct DigestReader<R> {
    input: R,
    digest: Context,
}

#[cfg(unix)]
impl<R: Read> Read for DigestReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let read = self.input.read(buf)?;
        self.digest.update(&buf[..read]);
        Ok(read)
    }
}

#[cfg(unix)]
fn check_staging_name(
    path: &Path,
    before: &fs::Metadata,
    same_file: impl Fn(&fs::Metadata, &fs::Metadata) -> bool,
) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(named) if same_file(before, &named) => Ok(()),
        Ok(_) => Err(staged_file_changed()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Err(staged_file_changed()),
        Err(err) => Err(err),
    }
}

fn invalid(error: Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

#[cfg(unix)]
fn same_staged_file(before: &fs::Metadata, after: &fs::Metadata) -> bool {
    same_staged_identity(before, after)
        && (after.mtime(), after.mtime_nsec()) == (before.mtime(), before.mtime_nsec())
        && (after.ctime(), after.ctime_nsec()) == (before.ctime(), before.ctime_nsec())
}

#[cfg(unix)]
fn same_staged_identity(before: &fs::Metadata, after: &fs::Metadata) -> bool {
    after.is_file()
        && (after.dev(), after.ino()) == (before.dev(), before.ino())
        && after.len() == before.len()
}

fn staged_file_changed() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "staged file changed")
}

#[cfg(test)]
mod tests {
    #[cfg(windows)]
    use nacre_host::windows::files::{Directory, Name};
    #[cfg(windows)]
    use std::fs::{self, File};
    use std::io::ErrorKind::{AlreadyExists, Interrupted, InvalidData, WouldBlock};
    #[cfg(unix)]
    use std::io::ErrorKind::{PermissionDenied, UnexpectedEof};
    #[cfg(unix)]
    use std::io::Write;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    use nacre_codec::{HashContext, Hasher, h};
    use nacre_rules::ParameterTable;

    use crate::{Data, Net, Packet, Part, transfer::PART_BYTES};

    use super::*;

    #[cfg(unix)]
    #[test]
    fn staging_randomness_preserves_native_error() {
        let injected = io::Error::from_raw_os_error(5); // EIO
        assert_eq!(
            staging_random_error(injected.raw_os_error()).raw_os_error(),
            Some(5)
        );
        assert_eq!(
            staging_random_error(None).to_string(),
            "staging randomness unavailable"
        );
    }

    const P: u64 = PART_BYTES as u64;
    const TOTAL: u64 = 2 * P + 17;
    const PEER: Hash = [3; 32];
    const ROUTE: Route = Route {
        net: Net {
            network: 4,
            fork: 0,
        },
        genesis: [9; 32],
    };

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new() -> Self {
            let mut name = [0; 16];
            getrandom::fill(&mut name).unwrap();
            let label = format!("nacre-pilot-staging-{}", hex::encode(name));
            #[cfg(unix)]
            let path = {
                let path = std::env::temp_dir().join(label);
                fs::create_dir(&path).unwrap();
                path
            };
            #[cfg(windows)]
            let path = {
                let root = PathBuf::from(
                    std::env::var_os("NACRE_TEST_FILE_ROOT").expect("NACRE_TEST_FILE_ROOT"),
                );
                Directory::open(&root)
                    .unwrap()
                    .create_private_child(&Name::text(&label).unwrap())
                    .unwrap();
                root.join(label)
            };
            Self(path)
        }

        fn quota(&self, limit: u64) -> Arc<StagingQuota> {
            Arc::new(StagingQuota::new(self.0.clone(), limit).unwrap())
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn download(
        quota: &Arc<StagingQuota>,
        id: Hash,
        total: Option<u64>,
        budget: u64,
    ) -> io::Result<StagedDownload> {
        StagedDownload::new(Arc::clone(quota), ROUTE, PEER, 6, id, total, budget)
    }

    fn reply(get: Get, total: u64, bytes: &[u8]) -> SidecarMessage {
        SidecarMessage::FetchResult {
            route: ROUTE,
            peer: PEER,
            data: Data {
                get,
                total,
                content: Some(Part::new(bytes.to_vec()).unwrap()),
            },
        }
    }

    fn accept(staged: &mut StagedDownload, get: Get, total: u64, bytes: &[u8]) -> io::Result<()> {
        staged.accept(get, reply(get, total, bytes), |_, _, _| Ok(false))
    }

    fn owner_digest(input: &mut dyn Read) -> io::Result<Hash> {
        let mut digest = Hasher::new(HashContext::BlockBody);
        io::copy(input, &mut digest)?;
        Ok(digest.finalize())
    }

    fn stage_all(quota: &Arc<StagingQuota>, id: Hash, bytes: &[u8]) -> StagedDownload {
        let total = bytes.len() as u64;
        let mut staged = download(quota, id, Some(total), total).unwrap();
        for (index, part) in bytes.chunks(PART_BYTES).enumerate() {
            let offset = index as u64 * P;
            let get = staged.get(index as u64, offset).unwrap();
            accept(&mut staged, get, total, part).unwrap();
        }
        staged
    }

    fn staged_length(staged: &StagedDownload) -> u64 {
        #[cfg(unix)]
        return staged.unix().file.metadata().unwrap().len();
        #[cfg(windows)]
        staged.file.as_ref().unwrap().length().unwrap()
    }

    fn assert_reopened(destination: &Path, bytes: &[u8], id: Hash) {
        let mut reopened = File::open(destination).unwrap();
        let mut exact = vec![0; bytes.len()];
        reopened.read_exact(&mut exact).unwrap();
        assert_eq!(reopened.read(&mut [0]).unwrap(), 0);
        assert_eq!(exact, bytes);
        assert_eq!(h(HashContext::BlockBody, &exact), id);
    }

    fn check_ranges(dir: &TestDirectory, bytes: &[u8], id: Hash) {
        let quota = dir.quota(TOTAL);
        let target = dir.0.join("ranges");
        for total in [P - 1, P, P + 1] {
            let target = dir.0.join(format!("ranges-{total}"));
            let data = &bytes[..total as usize];
            let id = h(HashContext::BlockBody, data);
            let staged = stage_all(&quota, id, data);
            println!(
                "total {total} bytes: expected following part {}, observed {}",
                total > P,
                staged.get(1, P).is_ok()
            );
            assert_eq!(staged.get(0, 0).unwrap().length as u64, total.min(P));
            assert_eq!(staged.get(1, P).is_ok(), total > P);
            assert_eq!(staged.missing(), None);
            staged.install(&target, owner_digest).unwrap();
            assert_reopened(&target, data, id);
            assert_eq!(quota.reserved(), 0);
        }

        let mut staged = download(&quota, id, Some(TOTAL), TOTAL).unwrap();
        assert_eq!(0u64.checked_sub(1), None);
        for (offset, allowed) in [
            (0, true),
            (1, false),
            (P - 1, false),
            (P, true),
            (P + 1, false),
            (2 * P - 1, false),
            (2 * P, true),
            (2 * P + 1, false),
            (TOTAL - 1, false),
            (TOTAL, false),
            (TOTAL + 1, false),
        ] {
            let observed = staged.get(0, offset).is_ok();
            println!("part offset {offset} bytes: expected {allowed}, observed {observed}");
            assert_eq!(observed, allowed);
        }
        for (length, allowed) in [
            (0, false),
            (1, true),
            (2, true),
            (P - 1, true),
            (P, true),
            (P + 1, false),
        ] {
            let get = Get {
                length: length as u32,
                ..staged.get(0, 0).unwrap()
            };
            let request = get.check().is_ok();
            let part = Part::new(vec![0; length as usize]).is_ok();
            println!(
                "range length {length} bytes: expected request/part {allowed}/{}, observed {request}/{part}",
                length <= P
            );
            assert_eq!(request, allowed);
            assert_eq!(part, length <= P);
        }
        let tail = staged.get(1, 2 * P).unwrap();
        assert_eq!(tail.length, 17);
        for (count, allowed) in [(16, false), (17, true), (18, false)] {
            let result = accept(&mut staged, tail, TOTAL, &bytes[..count]);
            println!("last part {count} bytes: expected {allowed}, observed {result:?}");
            assert_eq!(result.is_ok(), allowed, "tail count {count}: {result:?}");
            assert_eq!(staged.missing(), Some(0));
        }
        let first = staged.get(2, 0).unwrap();
        let first_bytes = &bytes[..PART_BYTES];
        assert!(accept(&mut staged, first, TOTAL, &first_bytes[..PART_BYTES - 1]).is_err());
        for (total, allowed) in [(TOTAL - 1, false), (TOTAL, true), (TOTAL + 1, false)] {
            let result = accept(&mut staged, first, total, first_bytes);
            println!("echoed total {total} bytes: expected {allowed}, observed {result:?}");
            assert_eq!(result.is_ok(), allowed, "echoed total {total}: {result:?}");
        }
        accept(&mut staged, first, TOTAL, first_bytes).unwrap();
        let mut conflict = first_bytes.to_vec();
        conflict[0] ^= 1;
        let err = accept(&mut staged, first, TOTAL, &conflict).unwrap_err();
        assert_eq!(err.to_string(), "conflicting staged range");
        accept(&mut staged, first, TOTAL, first_bytes).unwrap();
        assert_eq!(staged.missing(), Some(P));
        assert_eq!(staged_length(&staged), TOTAL);
        #[cfg(unix)]
        let path = staged.path().to_path_buf();
        assert_eq!(
            staged
                .install(&target, |_| panic!("missing middle range"))
                .unwrap_err()
                .kind(),
            WouldBlock
        );
        assert!(!target.exists());
        #[cfg(unix)]
        assert!(!path.exists());
        assert_eq!(quota.reserved(), 0);

        let mut staged = download(&quota, id, Some(TOTAL), TOTAL).unwrap();
        for offset in [2 * P, 0, P] {
            let get = staged.get(offset, offset).unwrap();
            let end = offset + u64::from(get.length);
            accept(
                &mut staged,
                get,
                TOTAL,
                &bytes[offset as usize..end as usize],
            )
            .unwrap();
        }
        staged.install(&target, owner_digest).unwrap();
        assert_reopened(&target, bytes, id);
        assert_eq!(quota.reserved(), 0);

        for length in [8191, 8192, 8193] {
            let bytes = &bytes[..length];
            let mut staged = stage_all(&quota, h(HashContext::BlockBody, bytes), bytes);
            let get = staged.get(3, 0).unwrap();
            staged
                .accept(get, reply(get, length as u64, bytes), |_, _, _| Ok(true))
                .unwrap();
            staged.restart_from([4; 32]).unwrap();
            println!(
                "duplicate read at {length} bytes: expected verified range, observed gap {:?}",
                staged.missing()
            );
            assert_eq!(staged.missing(), None);
            let target = dir.0.join(format!("duplicate-{length}"));
            let id = h(HashContext::BlockBody, bytes);
            staged.install(&target, owner_digest).unwrap();
            assert_reopened(&target, bytes, id);
            assert_eq!(quota.reserved(), 0);
        }
    }

    fn check_interrupted_ranges(dir: &TestDirectory) {
        use crate::quota::PendingBudget;

        let quota = dir.quota(17);
        let budget = PendingBudget::new(17);
        let bytes = [7; 17];
        let id = h(HashContext::BlockBody, &bytes);
        let mut staged = download(&quota, id, None, 17).unwrap();
        let get = staged.get(0, 0).unwrap();
        let mut response = reply(get, 17, &bytes);
        let SidecarMessage::FetchResult { data, .. } = &mut response else {
            unreachable!()
        };
        data.content
            .as_mut()
            .unwrap()
            .reserve(budget.reserve(PEER, 17, true).unwrap());
        let queued = response.clone();
        let err = staged
            .accept_with_sync(
                get,
                response,
                |_, _, _| Ok(true),
                |stage| {
                    assert_eq!(staged_length(stage), 17);
                    assert!(budget.reserve(PEER, 1, true).is_none());
                    Err(Interrupted.into())
                },
            )
            .unwrap_err();
        assert_eq!(err.kind(), Interrupted);
        assert_eq!(staged.missing(), Some(0));
        assert_eq!(quota.reserved(), 17);
        assert!(budget.reserve(PEER, 1, true).is_none());
        let retry = staged.get(1, 0).unwrap();
        staged
            .accept(retry, reply(retry, 17, &bytes), |_, _, _| Ok(true))
            .unwrap();
        assert_eq!(staged.missing(), None);
        assert!(budget.reserve(PEER, 1, true).is_none());
        drop(queued);
        assert!(budget.reserve(PEER, 17, true).is_some());
        staged.restart_from([4; 32]).unwrap();
        assert_eq!(staged.missing(), None);
        drop(staged);
        assert_eq!(quota.reserved(), 0);
    }

    #[test]
    fn source_change_rewinds_to_first_unverified_range() {
        use crate::recovery::CURSOR_VISITS;

        let dir = TestDirectory::new();
        let total = 2 * P + 3;
        let quota = dir.quota(total);
        let mut staged = download(&quota, [0; 32], Some(total), total).unwrap();
        let bytes = vec![3; PART_BYTES];
        for offset in [2 * P, 0, P] {
            let get = staged.get(offset, offset).unwrap();
            let response = reply(get, total, &bytes[..get.length as usize]);
            staged
                .accept(get, response, |offset, _, _| Ok(offset != P))
                .unwrap();
        }
        assert_eq!(staged.missing(), None);
        CURSOR_VISITS.set(0);
        let alternate = [8; 32];
        staged.restart_from(alternate).unwrap();
        assert_eq!(staged.missing(), Some(P));
        assert_eq!(CURSOR_VISITS.get(), 0);
        let get = staged.get(1, P).unwrap();
        assert_eq!(
            accept(&mut staged, get, total, &bytes).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        let mut response = reply(get, total, &bytes);
        let SidecarMessage::FetchResult { peer, .. } = &mut response else {
            unreachable!()
        };
        *peer = alternate;
        staged.accept(get, response, |_, _, _| Ok(true)).unwrap();
        assert_eq!(staged.missing(), None);
        assert_eq!(CURSOR_VISITS.get(), 2);
        assert_eq!(quota.reserved(), total);
        drop(staged);
        assert_eq!(quota.reserved(), 0);

        let mut unpinned = download(&quota, [0; 32], None, total).unwrap();
        let get = unpinned.get(0, 0).unwrap();
        let bad = unpinned.accept(get, reply(get, 2, b"no"), |_, _, _| {
            Err(io::ErrorKind::InvalidData.into())
        });
        assert_eq!(bad.unwrap_err().kind(), io::ErrorKind::InvalidData);
        assert_eq!(quota.reserved(), 0);
        assert_eq!(unpinned.get(1, 0).unwrap().length as u64, P);
        accept(&mut unpinned, get, 3, b"yes").unwrap();
        assert_eq!(unpinned.missing(), None);
    }

    fn check_racing_installers() {
        let dir = TestDirectory::new();
        let quota = dir.quota(34);
        let destination = dir.0.join("winner");
        let start = std::sync::Barrier::new(2);
        let results = std::thread::scope(|scope| {
            [&[7; 17], &[8; 17]]
                .map(|bytes| {
                    let id = h(HashContext::BlockBody, bytes);
                    let stage = stage_all(&quota, id, bytes);
                    let (destination, start) = (&destination, &start);
                    scope.spawn(move || {
                        start.wait();
                        let result = stage.install(destination, owner_digest);
                        (bytes, id, result)
                    })
                })
                .map(|thread| thread.join().unwrap())
        });
        let mut winners = 0;
        for (bytes, id, result) in results {
            match result {
                Ok(()) => {
                    winners += 1;
                    assert_reopened(&destination, bytes, id);
                }
                Err(error) => assert_eq!(error.kind(), AlreadyExists, "{error:?}"),
            }
        }
        assert_eq!(winners, 1);
        assert_eq!(quota.reserved(), 0);
    }

    #[cfg(unix)]
    fn check_install(dir: &TestDirectory, bytes: &[u8], id: Hash) {
        let quota = dir.quota(TOTAL);
        let target = dir.0.join("exact");
        for length in [P - 1, P, P + 1, TOTAL - 1, TOTAL, TOTAL + 1] {
            let allowed = length == TOTAL;
            let staged = stage_all(&quota, id, bytes);
            let path = staged.path().to_path_buf();
            staged.unix().file.set_len(length).unwrap();
            let mut called = false;
            let result = staged.install(&target, |input| {
                called = true;
                owner_digest(input)
            });
            assert_eq!(result.is_ok(), allowed, "file length {length}: {result:?}");
            assert_eq!(called, allowed, "validator at file length {length}");
            assert_eq!(target.exists(), allowed);
            if allowed {
                assert_reopened(&target, bytes, id);
                fs::remove_file(&target).unwrap();
            } else {
                assert_eq!(result.unwrap_err().to_string(), "staged length");
            }
            assert!(!path.exists());
            assert_eq!(quota.reserved(), 0);
        }

        let failed_install = |check: &mut dyn FnMut(&mut dyn Read, &Path) -> io::Result<Hash>| {
            let staged = stage_all(&quota, id, bytes);
            let path = staged.path().to_path_buf();
            let err = staged
                .install(&target, |input| check(input, &path))
                .unwrap_err();
            assert!(!target.exists());
            assert!(!path.exists());
            assert_eq!(quota.reserved(), 0);
            err
        };
        let err = failed_install(&mut |input, path| {
            File::options().write(true).open(path)?.set_len(TOTAL - 1)?;
            let mut exact = vec![0; bytes.len()];
            input.read_exact(&mut exact)?;
            Ok(id)
        });
        assert_eq!(err.kind(), UnexpectedEof);
        let err = failed_install(&mut |input, path| {
            let digest = owner_digest(input)?;
            assert_eq!(digest, id);
            File::options().append(true).open(path)?.write_all(&[0])?;
            assert_eq!(fs::metadata(path)?.len(), TOTAL + 1);
            Ok(digest)
        });
        assert_eq!(err.to_string(), "staged EOF");
        let err = failed_install(&mut |input, path| {
            let digest = owner_digest(input)?;
            let mut file = File::options().write(true).open(path)?;
            file.write_all(&[bytes[0] ^ 1])?;
            assert_eq!(file.metadata()?.len(), TOTAL);
            Ok(digest)
        });
        assert_eq!(err.to_string(), "staged file changed");
        let err = failed_install(&mut |input, _| {
            input.read_exact(&mut [0])?;
            Ok(id)
        });
        assert_eq!(err.to_string(), "staged owner check");
        let err = failed_install(&mut |input, _| {
            let mut wrong = owner_digest(input)?;
            wrong[0] ^= 1;
            Ok(wrong)
        });
        assert_eq!(err.to_string(), "staged owner check");

        fs::write(&target, b"prior target").unwrap();
        let staged = stage_all(&quota, id, bytes);
        let path = staged.path().to_path_buf();
        assert_eq!(
            staged.install(&target, owner_digest).unwrap_err().kind(),
            AlreadyExists
        );
        assert_eq!(fs::read(&target).unwrap(), b"prior target");
        assert!(!path.exists());
        assert_eq!(quota.reserved(), 0);
        fs::remove_file(&target).unwrap();

        let staged = stage_all(&quota, id, bytes);
        let path = staged.path().to_path_buf();
        let err = staged
            .install_with_sync(&target, owner_digest, |file| {
                assert!(file.metadata()?.is_file());
                assert!(!target.exists());
                Err(Interrupted.into())
            })
            .unwrap_err();
        assert_eq!(err.kind(), Interrupted);
        assert!(!target.exists());
        assert!(!path.exists());
        assert_eq!(quota.reserved(), 0);

        let staged = stage_all(&quota, id, bytes);
        let path = staged.path().to_path_buf();
        let mut sync_order = Vec::new();
        staged
            .install_with_sync(&target, owner_digest, |file| {
                let directory = file.metadata()?.is_dir();
                assert_eq!(target.exists(), directory);
                sync_order.push(directory);
                file.sync_all()
            })
            .unwrap();
        assert_eq!(sync_order, [false, true]);
        assert!(!path.exists());
        assert_eq!(quota.reserved(), 0);
        assert_reopened(&target, bytes, id);
    }

    #[cfg(unix)]
    fn check_changes_at_file_sync(dir: &TestDirectory, bytes: &[u8], id: Hash) {
        let quota = dir.quota(TOTAL);
        let target = dir.0.join("sync-change");
        for length in [TOTAL - 1, TOTAL, TOTAL + 1] {
            let staged = stage_all(&quota, id, bytes);
            let path = staged.path().to_path_buf();
            let result = staged.install_with_sync(&target, owner_digest, |file| {
                file.sync_all()?;
                if file.metadata()?.is_file() && length != TOTAL {
                    file.set_len(length)?;
                }
                Ok(())
            });
            if length == TOTAL {
                result.unwrap();
                assert_reopened(&target, bytes, id);
                fs::remove_file(&target).unwrap();
            } else {
                let err = result.unwrap_err();
                assert_eq!(err.kind(), InvalidData);
                assert_eq!(err.to_string(), "staged file changed");
                assert!(!target.exists());
            }
            assert!(!path.exists());
            assert_eq!(quota.reserved(), 0);
        }

        let staged = stage_all(&quota, id, bytes);
        let path = staged.path().to_path_buf();
        let err = staged
            .install_with_sync(&target, owner_digest, |file| {
                file.sync_all()?;
                assert!(file.metadata()?.is_file());
                let modified = file.metadata()?.modified()?;
                file.write_all_at(&[bytes[0] ^ 1], 0)?;
                file.set_modified(modified)?;
                assert_eq!(file.metadata()?.modified()?, modified);
                assert_eq!(file.metadata()?.len(), TOTAL);
                Ok(())
            })
            .unwrap_err();
        assert_eq!(err.kind(), InvalidData);
        assert_eq!(err.to_string(), "staged file changed");
        assert!(!target.exists());
        assert!(!path.exists());
        assert_eq!(quota.reserved(), 0);
    }

    #[cfg(unix)]
    fn check_late_io(dir: &TestDirectory, bytes: &[u8], id: Hash) {
        let quota = dir.quota(TOTAL);
        let objects = dir.0.join("objects");
        fs::create_dir(&objects).unwrap();
        let target = objects.join("object");
        let permissions = fs::metadata(&objects).unwrap().permissions();

        let staged = stage_all(&quota, id, bytes);
        let path = staged.path().to_path_buf();
        let mut syncs = 0;
        let result = staged.install_with_sync(&target, owner_digest, |file| {
            file.sync_all()?;
            syncs += 1;
            if file.metadata()?.is_file() {
                fs::set_permissions(&objects, fs::Permissions::from_mode(0o500))?;
            }
            Ok(())
        });
        fs::set_permissions(&objects, permissions).unwrap();
        assert_eq!(result.unwrap_err().kind(), PermissionDenied);
        assert_eq!(syncs, 1);
        assert!(!target.exists());
        assert!(!path.exists());
        assert_eq!(quota.reserved(), 0);

        let retry = stage_all(&quota, id, bytes);
        let path = retry.path().to_path_buf();
        retry.install(&target, owner_digest).unwrap();
        assert_reopened(&target, bytes, id);
        assert!(!path.exists());
        assert_eq!(quota.reserved(), 0);
        fs::remove_file(&target).unwrap();

        let staged = stage_all(&quota, id, bytes);
        let path = staged.path().to_path_buf();
        let mut sync_order = Vec::new();
        let result = staged.install_with_sync(&target, owner_digest, |file| {
            let directory = file.metadata()?.is_dir();
            sync_order.push(directory);
            assert_eq!(target.exists(), directory);
            if directory {
                return Err(io::Error::other("directory sync failed"));
            }
            file.sync_all()
        });
        assert_eq!(result.unwrap_err().to_string(), "directory sync failed");
        assert_eq!(sync_order, [false, true]);
        assert_reopened(&target, bytes, id);
        assert!(!path.exists());
        assert_eq!(quota.reserved(), 0);

        let published = target.metadata().unwrap();
        let retry = stage_all(&quota, id, bytes);
        let path = retry.path().to_path_buf();
        assert_eq!(
            retry.install(&target, owner_digest).unwrap_err().kind(),
            AlreadyExists
        );
        let current = target.metadata().unwrap();
        assert_eq!(
            (current.dev(), current.ino()),
            (published.dev(), published.ino())
        );
        assert_reopened(&target, bytes, id);
        assert!(!path.exists());
        assert_eq!(quota.reserved(), 0);
    }

    #[cfg(unix)]
    fn check_cleanup_retry() {
        let dir = TestDirectory::new();
        let output = TestDirectory::new();
        let target = output.0.join("object");
        let quota = dir.quota(17);
        let bytes = [7; 17];
        let id = h(HashContext::BlockBody, &bytes);
        let staged = stage_all(&quota, id, &bytes);
        let path = staged.path().to_path_buf();
        let writable = fs::metadata(&dir.0).unwrap().permissions();
        let read_only = fs::Permissions::from_mode(0o500);

        let result = staged.install_with_sync(&target, owner_digest, |file| {
            file.sync_all()?;
            file.set_len(16)?;
            fs::set_permissions(&dir.0, read_only.clone())
        });
        let charged = quota.reserved();
        let leftover = fs::metadata(&path);
        let blocked = download(&quota, id, Some(17), 17);
        let retry = quota.retry_cleanup();
        let still_charged = quota.reserved();
        fs::set_permissions(&dir.0, writable.clone()).unwrap();

        let error = result.unwrap_err();
        assert_eq!(error.kind(), PermissionDenied);
        let (primary, cleanup) = StagedDownload::install_cleanup_causes(&error).unwrap();
        assert_eq!(primary.kind(), InvalidData);
        assert_eq!(primary.to_string(), "staged file changed");
        assert_eq!(cleanup.kind(), PermissionDenied);
        assert_eq!(
            cleanup.raw_os_error(),
            retry.as_ref().unwrap_err().raw_os_error()
        );
        assert!(!target.exists());
        assert_eq!(leftover.unwrap().len(), 16);
        assert_eq!(charged, 17);
        let blocked = blocked.err().unwrap();
        assert_eq!(blocked.kind(), WouldBlock);
        assert_eq!(blocked.to_string(), "staging disk quota");
        assert_eq!(retry.unwrap_err().kind(), PermissionDenied);
        assert_eq!(still_charged, 17);
        quota.retry_cleanup().unwrap();
        assert!(!path.exists());
        assert_eq!(quota.reserved(), 0);
        stage_all(&quota, id, &bytes)
            .install(&target, owner_digest)
            .unwrap();
        assert_reopened(&target, &bytes, id);
        assert_eq!(quota.reserved(), 0);

        let staged = stage_all(&quota, id, &bytes);
        let path = staged.path().to_path_buf();
        fs::set_permissions(&dir.0, read_only).unwrap();
        let discard = staged.discard();
        let charged = quota.reserved();
        fs::set_permissions(&dir.0, writable).unwrap();
        assert_eq!(discard.unwrap_err().kind(), PermissionDenied);
        assert_eq!(charged, 17);
        // A new reservation retries cleanup without an explicit retry call.
        let next = stage_all(&quota, id, &bytes);
        assert!(!path.exists());
        assert_eq!(quota.reserved(), 17);
        next.discard().unwrap();
        assert_eq!(quota.reserved(), 0);

        let staged = stage_all(&quota, id, &bytes);
        let path = staged.path().to_path_buf();
        let writable = fs::metadata(&dir.0).unwrap().permissions();
        fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o500)).unwrap();
        let error = staged.discard().unwrap_err();
        assert_eq!(error.kind(), PermissionDenied);
        assert_eq!(quota.reserved(), 17);
        fs::set_permissions(&dir.0, writable).unwrap();
        let replacement = dir.0.join("replacement");
        fs::write(&replacement, [8; 17]).unwrap();
        fs::rename(&replacement, &path).unwrap();
        quota.retry_cleanup().unwrap();
        assert_eq!(fs::read(&path).unwrap(), [8; 17]);
        assert_eq!(quota.reserved(), 0);
    }

    #[cfg(unix)]
    fn check_pending_quota_bounds() {
        let dir = TestDirectory::new();
        let quota = dir.quota(34);
        let bytes = [7; 18];
        let id = h(HashContext::BlockBody, &bytes[..17]);
        let writable = fs::metadata(&dir.0).unwrap().permissions();
        for (total, allowed) in [(16, true), (17, true), (18, false)] {
            let stale = stage_all(&quota, id, &bytes[..17]);
            let path = stale.path().to_path_buf();
            let mut next = download(&quota, id, None, 18).unwrap();
            let get = next.get(0, 0).unwrap();
            let data = reply(get, total, &bytes[..total as usize]);
            // Unknown-length downloads request a full range and accept the
            // shorter final part when the reply discovers the total.
            fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o500)).unwrap();
            drop(stale);
            let result = next.accept(get, data, |_, _, _| Ok(false));
            let charged = quota.reserved();
            fs::set_permissions(&dir.0, writable.clone()).unwrap();

            assert!(path.exists());
            assert_eq!(result.is_ok(), allowed, "combined demand {}", 17 + total);
            assert_eq!(charged, 17 + if allowed { total } else { 0 });
            if !allowed {
                assert_eq!(result.unwrap_err().kind(), WouldBlock);
                assert_eq!(next.unix().file.metadata().unwrap().len(), 0);
            }
            quota.retry_cleanup().unwrap();
            assert!(!path.exists());
            assert_eq!(quota.reserved(), if allowed { total } else { 0 });
            next.discard().unwrap();
            assert_eq!(quota.reserved(), 0);
        }
    }

    #[cfg(unix)]
    fn check_directory_ownership() {
        let dir = TestDirectory::new();
        let quota = dir.quota(17);
        let alias = dir.0.join(".");
        let open = || StagingQuota::new(alias.clone(), 17);
        let refused = open().err().unwrap();
        assert_eq!(refused.kind(), WouldBlock);
        assert_eq!(refused.to_string(), "staging directory in use");

        let bytes = [7; 17];
        let id = h(HashContext::BlockBody, &bytes);
        let staged = stage_all(&quota, id, &bytes);
        let path = staged.path().to_path_buf();
        let output = TestDirectory::new();
        let target = output.0.join("between");
        let replacement = output.0.join("next");
        fs::write(&replacement, [8; 17]).unwrap();
        drop(quota);
        assert_eq!(open().err().unwrap().kind(), WouldBlock);
        let err = staged
            .install_with_sync(&target, owner_digest, |file| {
                file.sync_all()?;
                fs::rename(&replacement, &path)
            })
            .unwrap_err();
        assert_eq!(err.to_string(), "staged file changed");
        assert!(!target.exists());
        assert_eq!(fs::read(&path).unwrap(), [8; 17]);
        fs::remove_file(&path).unwrap();
        let reopened = Arc::new(open().unwrap());
        assert_eq!(reopened.reserved(), 0);

        let staged = stage_all(&reopened, id, &bytes);
        let path = staged.path().to_path_buf();
        let writable = fs::metadata(&dir.0).unwrap().permissions();
        fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o500)).unwrap();
        drop((staged, reopened));
        let takeover = open();
        let leftover = path.exists();
        fs::set_permissions(&dir.0, writable).unwrap();
        assert_eq!(takeover.err().unwrap().kind(), PermissionDenied);
        assert!(leftover);
        let reopened = open().unwrap();
        assert!(!path.exists());
        assert_eq!(reopened.reserved(), 0);
    }

    #[cfg(unix)]
    fn check_unknown_restart() {
        let dir = TestDirectory::new();
        let quota = dir.quota(17);
        let bytes = [7; 17];
        let id = h(HashContext::BlockBody, &bytes);
        let mut staged = download(&quota, id, None, 17).unwrap();
        let path = staged.path().to_path_buf();
        let get = staged.get(0, 0).unwrap();
        accept(&mut staged, get, 17, &bytes).unwrap();
        assert_eq!(quota.reserved(), 17);
        let writable = fs::metadata(&dir.0).unwrap().permissions();
        fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o500)).unwrap();
        let restart = staged.restart_from(PEER);
        fs::set_permissions(&dir.0, writable).unwrap();
        assert_eq!(restart.unwrap_err().kind(), PermissionDenied);
        assert_eq!(fs::read(&path).unwrap(), bytes);
        assert_eq!(staged.missing(), None);
        assert_eq!(quota.reserved(), 17);
        staged.restart_from(PEER).unwrap();
        assert!(!path.exists());
        assert_eq!(staged.missing(), Some(0));
        assert_eq!(quota.reserved(), 0);
        let get = staged.get(1, 0).unwrap();
        accept(&mut staged, get, 17, &bytes).unwrap();
        staged.discard().unwrap();
        assert_eq!(quota.reserved(), 0);
    }

    #[cfg(unix)]
    fn check_whole_second_times() {
        let dir = TestDirectory::new();
        let quota = dir.quota(17);
        let bytes = [7; 17];
        let id = h(HashContext::BlockBody, &bytes);
        let target = dir.0.join("seconds");
        let same_second = |before: &fs::Metadata, after: &fs::Metadata| {
            same_staged_identity(before, after)
                && (before.mtime(), before.ctime()) == (after.mtime(), after.ctime())
        };
        for _ in 0..5 {
            let staged = stage_all(&quota, id, &bytes);
            let path = staged.path().to_path_buf();
            let before = staged.unix().file.metadata().unwrap();
            let mut indistinguishable = false;
            let result = staged.install_with_checks(
                &target,
                owner_digest,
                |file| {
                    file.sync_all()?;
                    assert!(file.metadata()?.is_file());
                    file.write_all_at(&[8], 0)?;
                    indistinguishable = same_second(&before, &file.metadata()?);
                    Ok(())
                },
                same_second,
            );
            let err = result.unwrap_err();
            assert_eq!(err.kind(), InvalidData);
            assert_eq!(err.to_string(), "staged file changed");
            assert!(!target.exists());
            assert!(!path.exists());
            assert_eq!(quota.reserved(), 0);
            if indistinguishable {
                return;
            }
        }
        panic!("no file sync edit landed in the same whole-second tick");
    }

    fn check_budgets(dir: &TestDirectory, bytes: &[u8], id: Hash) {
        let finish = |mut staged: StagedDownload| {
            let output = TestDirectory::new();
            let target = output.0.join("budgeted");
            for offset in [P, 2 * P] {
                let get = staged.get(offset, offset).unwrap();
                let end = offset + u64::from(get.length);
                accept(
                    &mut staged,
                    get,
                    TOTAL,
                    &bytes[offset as usize..end as usize],
                )
                .unwrap();
            }
            staged.install(&target, owner_digest).unwrap();
            assert_reopened(&target, bytes, id);
        };
        let quota = dir.quota(TOTAL + 1);
        let first = &bytes[..PART_BYTES];
        for (budget, allowed) in [(TOTAL - 1, false), (TOTAL, true), (TOTAL + 1, true)] {
            let known = download(&quota, id, Some(TOTAL), budget);
            assert_eq!(known.is_ok(), allowed, "known owner budget {budget}");
            drop(known);
            let mut staged = download(&quota, id, None, budget).unwrap();
            let get = staged.get(0, 0).unwrap();
            assert_eq!(get.length as u64, P);
            assert!(staged.get(0, 1).is_err());
            assert!(staged.get(0, P).is_err());
            let forged = Get { offset: P, ..get };
            assert_eq!(
                accept(&mut staged, forged, TOTAL, first)
                    .unwrap_err()
                    .kind(),
                InvalidData
            );
            let absent = SidecarMessage::FetchResult {
                route: ROUTE,
                peer: PEER,
                data: Data {
                    get,
                    total: 0,
                    content: None,
                },
            };
            staged
                .accept(get, absent, |_, _, _| panic!("absent part"))
                .unwrap();
            assert_eq!(staged.download.total, None);
            assert_eq!(quota.reserved(), 0);
            let result = accept(&mut staged, get, TOTAL, first);
            assert_eq!(
                result.is_ok(),
                allowed,
                "discovered owner budget {budget}: {result:?}"
            );
            assert_eq!(quota.reserved(), if allowed { TOTAL } else { 0 });
            if allowed {
                assert_eq!(staged.download.total, Some(TOTAL));
                finish(staged);
            } else {
                assert_eq!(result.unwrap_err().kind(), InvalidData);
                assert_eq!(staged_length(&staged), 0);
                drop(staged);
            }
            assert_eq!(quota.reserved(), 0);
        }

        drop(quota);
        for (limit, allowed) in [(TOTAL - 1, false), (TOTAL, true), (TOTAL + 1, true)] {
            let quota = dir.quota(limit);
            let known = download(&quota, id, Some(TOTAL), TOTAL + 1);
            assert_eq!(known.is_ok(), allowed, "known disk limit {limit}");
            drop(known);
            let mut unknown = download(&quota, id, None, TOTAL + 1).unwrap();
            let get = unknown.get(0, 0).unwrap();
            let result = accept(&mut unknown, get, TOTAL, first);
            assert_eq!(
                result.is_ok(),
                allowed,
                "discovered disk limit {limit}: {result:?}"
            );
            assert_eq!(quota.reserved(), if allowed { TOTAL } else { 0 });
            if allowed {
                finish(unknown);
            } else {
                assert_eq!(result.unwrap_err().kind(), WouldBlock);
                assert_eq!(staged_length(&unknown), 0);
                assert_eq!(unknown.download.total, None);
                drop(unknown);
            }
            assert_eq!(quota.reserved(), 0);
        }

        let quota = dir.quota(TOTAL + 1);
        for (total, allowed) in [(0, false), (1, true), (2, true)] {
            let known = download(&quota, id, Some(total), 2).is_ok();
            let unknown = download(&quota, id, None, total).is_ok();
            println!(
                "minimal length or budget {total} bytes: expected {allowed}, observed known {known}, unknown {unknown}"
            );
            assert_eq!((known, unknown), (allowed, allowed));
        }
        let tiny = &bytes[..17];
        let tiny_id = h(HashContext::BlockBody, tiny);
        drop(quota);
        let quota = dir.quota(34);
        let first = stage_all(&quota, tiny_id, tiny);
        let second = stage_all(&quota, tiny_id, tiny);
        assert_eq!(quota.reserved(), 34);
        assert_eq!(
            download(&quota, tiny_id, Some(17), TOTAL)
                .err()
                .unwrap()
                .kind(),
            WouldBlock
        );
        drop(first);
        let retry = stage_all(&quota, tiny_id, tiny);
        assert_eq!(quota.reserved(), 34);
        drop((second, retry));
        assert_eq!(quota.reserved(), 0);

        drop(quota);
        let quota = dir.quota(u64::MAX);
        #[cfg(unix)]
        {
            let huge = download(&quota, id, Some(u64::MAX - 1), u64::MAX).unwrap();
            let last = download(&quota, id, Some(1), u64::MAX).unwrap();
            assert_eq!(quota.reserved(), u64::MAX);
            assert_eq!(
                download(&quota, id, Some(1), u64::MAX)
                    .err()
                    .unwrap()
                    .kind(),
                WouldBlock
            );
            assert_eq!(huge.unix().file.metadata().unwrap().len(), 0);
            drop((huge, last));
            assert_eq!(quota.reserved(), 0);
            let staged = download(&quota, id, Some(u64::MAX), u64::MAX).unwrap();
            let aligned = u64::MAX - (P - 1);
            assert_eq!(staged.get(0, aligned).unwrap().length as u64, P - 1);
            let overflow = Get {
                length: P as u32,
                ..staged.get(0, aligned).unwrap()
            };
            assert!(overflow.check().is_err());
            assert!(staged.get(0, u64::MAX).is_err());
            drop(staged);
            assert_eq!(quota.reserved(), 0);
        }
        #[cfg(windows)]
        {
            // The Windows filesystem rejects signed-offset overflow before
            // trying to reserve unreachable storage on the volume.
            let end = i64::MAX as u64;
            for (length, expected) in [(end - 1, true), (end, true), (end + 1, false)] {
                let observed = windows::check_length(length).is_ok();
                println!(
                    "signed file end {length} bytes: expected {expected}, observed {observed}"
                );
                assert_eq!(observed, expected);
            }
            assert_eq!(
                download(&quota, id, Some(end + 1), u64::MAX)
                    .err()
                    .unwrap()
                    .kind(),
                io::ErrorKind::InvalidInput,
            );
            assert_eq!(quota.reserved(), 0);
            quota.reserve(u64::MAX - 1).unwrap();
            for increment in [0, 1, 2] {
                let expected = increment <= 1;
                let observed = quota.reserve(increment).is_ok();
                println!(
                    "staging counter {} bytes: expected {expected}, observed {observed}",
                    u128::from(u64::MAX - 1) + u128::from(increment)
                );
                assert_eq!(observed, expected);
                if observed {
                    quota.release(increment);
                }
            }
            quota.release(u64::MAX - 1);
            assert_eq!(quota.reserved(), 0);
        }

        let boundary = 1u64 << 32;
        let download = Download::new(ROUTE, PEER, 6, id, Some(boundary + P), boundary + P).unwrap();
        for offset in [boundary - 1, boundary, boundary + 1] {
            let expected = offset == boundary;
            let observed = download.get(0, offset).is_ok();
            println!(
                "32-bit offset boundary {offset} bytes: expected {expected}, observed {observed}"
            );
            assert_eq!(observed, expected);
        }

        for (total, allowed) in [(P - 1, true), (P, true), (P + 1, false)] {
            assert_eq!(
                StagedDownload::new(Arc::clone(&quota), ROUTE, PEER, 27, id, Some(total), TOTAL)
                    .is_ok(),
                allowed,
                "kind 27 protocol limit at {total}"
            );
        }
        assert_eq!(quota.reserved(), 0);
    }

    fn check_message_limit(dir: &TestDirectory, bytes: &[u8], id: Hash) {
        let quota = dir.quota(TOTAL);
        let mut staged = download(&quota, id, Some(TOTAL), TOTAL).unwrap();
        let get = staged.get(0, 0).unwrap();
        let SidecarMessage::FetchResult { data, .. } = reply(get, TOTAL, &bytes[..PART_BYTES])
        else {
            unreachable!();
        };
        let mut wire = Packet::Data(data.clone()).encode(ROUTE).unwrap();
        let full = (P + 70) as usize;
        assert_eq!(wire.len(), full);
        assert!(Packet::decode(ROUTE, &wire[..full - 1]).is_err());
        let short = Packet::Data(Data {
            get: Get {
                length: (P - 1) as u32,
                ..get
            },
            total: P - 1,
            content: Some(Part::new(bytes[..PART_BYTES - 1].to_vec()).unwrap()),
        });
        let short_wire = short.encode(ROUTE).unwrap();
        assert_eq!(short_wire.len(), full - 1);
        assert_eq!(Packet::decode(ROUTE, &short_wire).unwrap(), short);

        let table = ParameterTable::default();
        let low = table.row(6, "MessageLimit").unwrap().low;
        for (limit, expected) in [
            (low - 1, "parameter value, range or unit"),
            (low, "06 joint parameter constraints"),
            (low + 1, "06 joint parameter constraints"),
        ] {
            let observed = table
                .with_values(&[(6, "MessageLimit", limit)])
                .unwrap_err();
            println!("MessageLimit {limit} bytes: expected {expected}, observed {observed:?}");
            assert_eq!(observed, Error::InvalidValue(expected));
        }
        for (limit, allowed) in [(full - 1, false), (full, true), (full + 1, true)] {
            let active = table.with_values(&[(6, "MessageLimit", limit as u128)]);
            println!(
                "MessageLimit {limit} bytes: expected {allowed}, observed {}",
                active.is_ok()
            );
            assert_eq!(
                active.is_ok(),
                allowed,
                "MessageLimit {limit}: {:?}",
                active.as_ref().err()
            );
            if let Ok(active) = active {
                assert!(wire.len() as u128 <= active.value(6, "MessageLimit").unwrap());
                assert_eq!(
                    Packet::decode(ROUTE, &wire).unwrap(),
                    Packet::Data(data.clone())
                );
            }
        }
        let upper = table.row(6, "MessageLimit").unwrap().high;
        for (limit, allowed) in [(upper - 1, true), (upper, true), (upper + 1, false)] {
            let observed = table.with_values(&[(6, "MessageLimit", limit)]).is_ok();
            println!("MessageLimit {limit} bytes: expected {allowed}, observed {observed}");
            assert_eq!(observed, allowed);
        }
        let Packet::Data(data) = Packet::decode(ROUTE, &wire).unwrap() else {
            unreachable!()
        };
        staged
            .accept(
                get,
                SidecarMessage::FetchResult {
                    route: ROUTE,
                    peer: PEER,
                    data,
                },
                |_, _, _| Ok(false),
            )
            .unwrap();
        assert_eq!(staged.missing(), Some(P));
        wire.push(0);
        assert!(Packet::decode(ROUTE, &wire).is_err());
        drop(staged);
        assert_eq!(quota.reserved(), 0);
    }

    #[cfg(windows)]
    #[test]
    fn pilot_sync_exact_install_windows_file_guards() {
        use nacre_host::windows::commit::{Barrier, Operation};

        let dir = TestDirectory::new();
        let quota = dir.quota(TOTAL);
        assert_eq!(
            StagingQuota::new(dir.0.clone(), 17).err().unwrap().kind(),
            WouldBlock
        );
        let bytes = [7; 17];
        let id = h(HashContext::BlockBody, &bytes);
        let directory = Directory::open_private(&dir.0).unwrap();
        let target = dir.0.join("file-guard");
        for suffix in [r"\.\file-guard", r"\..\file-guard", r"\file-guard\"] {
            let mut raw = dir.0.as_os_str().to_os_string();
            raw.push(suffix);
            assert_eq!(
                quota.recover_install(Path::new(&raw)).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
        }
        for (length, expected) in [(65_535, 1), (65_536, 1), (65_537, 2)] {
            let target = dir.0.join(format!("journal-copy-{length}"));
            let bytes = vec![7; length];
            let id = h(HashContext::BlockBody, &bytes);
            let staged = stage_all(&quota, id, &bytes);
            let mut writes = 0;
            staged
                .install_with_barriers(&target, owner_digest, &mut |at| {
                    if at == Barrier::After(Operation::WriteStage) {
                        writes += 1;
                    }
                    Ok(())
                })
                .unwrap();
            println!(
                "copy {length} bytes: expected {expected} journal stage writes, observed {writes}"
            );
            assert_eq!(writes, expected);
            assert_reopened(&target, &bytes, id);
            assert_eq!(quota.reserved(), 0);
        }
        for length in [16, 17, 18] {
            let staged = stage_all(&quota, id, &bytes);
            staged.file.as_ref().unwrap().set_len(length).unwrap();
            let target = target.with_extension(length.to_string());
            let expected = length == 17;
            let observed = staged.install(&target, owner_digest);
            println!(
                "staged EOF at {length} bytes: expected install {expected}, observed {observed:?}"
            );
            assert_eq!(observed.is_ok(), expected);
            if expected {
                assert_reopened(&target, &bytes, id);
            } else {
                assert_eq!(observed.unwrap_err().kind(), InvalidData);
                assert!(!target.exists());
            }
            assert_eq!(quota.reserved(), 0);
        }

        let prior = dir.0.join("prior");
        fs::write(&prior, [9; 17]).unwrap();
        let staged = stage_all(&quota, id, &bytes);
        assert_eq!(
            staged.install(&prior, owner_digest).unwrap_err().kind(),
            AlreadyExists
        );
        assert_eq!(fs::read(&prior).unwrap(), [9; 17]);

        let cap = directory.max_component_units();
        for units in [cap - 1, cap, cap + 1] {
            let target = dir.0.join("a".repeat(units));
            let observed = stage_all(&quota, id, &bytes).install(&target, owner_digest);
            let expected = units <= cap;
            println!(
                "destination {units} UTF-16 units: expected install {expected}, observed {observed:?}"
            );
            assert_eq!(observed.is_ok(), expected);
            if expected {
                assert_reopened(&target, &bytes, id);
            }
            assert_eq!(quota.reserved(), 0);
        }

        let staged = stage_all(&quota, id, &bytes);
        let mut path = None;
        directory
            .entries(|entry| {
                if entry.name.to_string_lossy().starts_with("scratch-") {
                    assert!(path.replace(dir.0.join(entry.name)).is_none());
                }
                Ok(())
            })
            .unwrap();
        let path = path.expect("visible delete-on-close stage");
        let publication_stage = dir
            .0
            .join(
                windows::redo_name(target.file_name().unwrap())
                    .unwrap()
                    .to_os_string(),
            )
            .join("pending-stage");
        let replacement = dir.0.join("replacement");
        fs::write(&replacement, [8; 17]).unwrap();
        staged.install(&target, |input| {
            assert_eq!(fs::metadata(&publication_stage)?.len(), 17);
            for stage in [&path, &publication_stage] {
                let swap = fs::rename(&replacement, stage);
                let edit = File::options().write(true).open(stage);
                println!("same-length swap expected refusal, observed {swap:?}; edit expected refusal, observed {edit:?}");
                assert!(swap.is_err());
                assert!(edit.is_err());
            }
            owner_digest(input)
        }).unwrap();
        assert_reopened(&target, &bytes, id);
        assert_eq!(fs::read(&replacement).unwrap(), [8; 17]);
        assert!(!path.exists());
        assert_eq!(quota.reserved(), 0);

        let bad = stage_all(&quota, id, &[8; 17]);
        let target = dir.0.join("bad-owner");
        let err = bad.install(&target, owner_digest).unwrap_err();
        assert_eq!(err.kind(), InvalidData);
        assert!(!target.exists());
        assert_eq!(quota.reserved(), 0);
        let short = stage_all(&quota, id, &bytes);
        let error = short
            .install(&target, |input| {
                input.read_exact(&mut [0])?;
                Ok(id)
            })
            .unwrap_err();
        assert_eq!(error.kind(), InvalidData);
        assert!(!target.exists());
        assert_eq!(quota.reserved(), 0);

        let mut staged = download(&quota, id, None, 17).unwrap();
        let get = staged.get(0, 0).unwrap();
        accept(&mut staged, get, 17, &bytes).unwrap();
        assert_eq!(quota.reserved(), 17);
        staged.restart_from(PEER).unwrap();
        assert_eq!(staged_length(&staged), 0);
        assert_eq!(staged.missing(), Some(0));
        assert_eq!(quota.reserved(), 0);
        accept(&mut staged, get, 17, &bytes).unwrap();
        drop(staged);
        assert_eq!(quota.reserved(), 0);
    }

    #[cfg(windows)]
    #[test]
    fn pilot_sync_exact_install_windows_retry_progress() {
        use nacre_host::windows::commit::{Barrier, Operation, Progress, PublishError};

        let dir = TestDirectory::new();
        let directory = Directory::open_private(&dir.0).unwrap();
        let quota = dir.quota(17);
        let bytes = [7; 17];
        let id = h(HashContext::BlockBody, &bytes);
        let challenger = [8; 17];
        let other_id = h(HashContext::BlockBody, &challenger);
        for (index, (cut, progress, needs_recovery)) in [
            (
                Barrier::Before(Operation::FlushStage),
                Progress::Unpublished,
                false,
            ),
            (
                Barrier::Before(Operation::Rename),
                Progress::Unpublished,
                true,
            ),
            (Barrier::After(Operation::Rename), Progress::Published, true),
            (
                Barrier::Before(Operation::FlushCompletion),
                Progress::Published,
                true,
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let target = dir.0.join(format!("fault-{index}"));
            let staged = stage_all(&quota, id, &bytes);
            let error = staged
                .install_with_barriers(&target, owner_digest, &mut |at| {
                    if at == cut {
                        return Err(Interrupted.into());
                    }
                    Ok(())
                })
                .unwrap_err();
            assert_eq!(error.kind(), Interrupted);
            let observed = error
                .get_ref()
                .unwrap()
                .downcast_ref::<PublishError>()
                .unwrap();
            println!("{cut:?}: expected {progress:?}/{needs_recovery}, observed {observed}");
            assert_eq!(
                (observed.progress, observed.recovery_required),
                (progress, needs_recovery)
            );
            assert_eq!(target.exists(), progress == Progress::Published);
            assert_eq!(quota.reserved(), 0);
            assert_eq!(quota.recover_install(&target).unwrap(), needs_recovery);
            let retry = stage_all(&quota, other_id, &challenger);
            if needs_recovery {
                assert_eq!(
                    retry
                        .install(&target, |_| panic!("already verified intent"))
                        .unwrap_err()
                        .kind(),
                    AlreadyExists
                );
                assert_reopened(&target, &bytes, id);
            } else {
                retry.install(&target, owner_digest).unwrap();
                assert_reopened(&target, &challenger, other_id);
            }
            assert_eq!(quota.reserved(), 0);
        }

        let target = dir.0.join("cleanup");
        let staged = stage_all(&quota, id, &bytes);
        staged
            .install_with_barriers(&target, owner_digest, &mut |at| {
                if at == Barrier::Before(Operation::CreateStage) {
                    return Err(Interrupted.into());
                }
                Ok(())
            })
            .unwrap_err();
        let workspace = directory
            .open_private_child(&windows::redo_name(target.file_name().unwrap()).unwrap())
            .unwrap();
        let pending = Name::text("pending-stage").unwrap();
        // A live writer without delete sharing forces the journal's real
        // orphan removal to fail. The next open must retry the same entry.
        let pinned = workspace.create_file(&pending).unwrap();
        let pending_id = pinned.identity();
        let blocked = stage_all(&quota, id, &bytes).install(&target, owner_digest);
        println!("staging unlink with pinned writer: expected refusal, observed {blocked:?}");
        assert!(blocked.is_err());
        assert_eq!(
            workspace.probe(&pending).unwrap().unwrap().identity,
            pending_id
        );
        assert!(!target.exists());
        assert_eq!(quota.reserved(), 0);
        drop(pinned);
        stage_all(&quota, id, &bytes)
            .install(&target, owner_digest)
            .unwrap();
        assert!(workspace.probe(&pending).unwrap().is_none());
        assert_reopened(&target, &bytes, id);
        assert_eq!(quota.reserved(), 0);
    }

    #[test]
    fn pilot_sync_exact_install() {
        let dir = TestDirectory::new();
        let mut bytes = vec![7; TOTAL as usize];
        bytes[PART_BYTES..2 * PART_BYTES].fill(42);
        bytes[2 * PART_BYTES..].fill(19);
        let id = h(HashContext::BlockBody, &bytes);

        #[cfg(unix)]
        {
            check_install(&dir, &bytes, id);
            check_changes_at_file_sync(&dir, &bytes, id);
            check_whole_second_times();
            check_cleanup_retry();
            check_pending_quota_bounds();
            check_directory_ownership();
            check_unknown_restart();
            check_late_io(&dir, &bytes, id);
        }
        check_ranges(&dir, &bytes, id);
        check_budgets(&dir, &bytes, id);
        check_message_limit(&dir, &bytes, id);
        check_interrupted_ranges(&dir);
        check_racing_installers();
    }
}
