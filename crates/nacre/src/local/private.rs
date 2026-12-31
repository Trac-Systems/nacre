//! Descriptor-relative files for trusted launcher state.

use std::{
    fs::File,
    io::{self, Read, Write},
    sync::Mutex,
};

#[cfg(unix)]
use std::path::PathBuf;

use nacre_codec::{Hash, HashContext, Hasher};

#[cfg(unix)]
use nix::unistd::Uid;
#[cfg(unix)]
use rustix::fs::{self, FileType, FlockOperation, Mode, OFlags, Stat};

use super::roots::Root;
#[cfg(unix)]
use crate::failure::ConfigAccess;
#[cfg(windows)]
use windows::check_current_file;

const CONFIG_DIR: &str = ".nacre";
#[cfg(unix)]
const FILE_FLAGS: OFlags = OFlags::NOFOLLOW
    .union(OFlags::CLOEXEC)
    .union(OFlags::NONBLOCK)
    .union(OFlags::NOCTTY);
#[cfg(unix)]
const FILE_MODE: Mode = Mode::RUSR.union(Mode::WUSR);

pub(super) enum RandomError {
    Native(getrandom::Error),
    #[cfg(all(unix, nacre_nt1_cli_test))]
    Injected(io::Error),
}

impl From<getrandom::Error> for RandomError {
    fn from(error: getrandom::Error) -> Self {
        Self::Native(error)
    }
}

pub(super) fn random_io(error: impl Into<RandomError>) -> io::Error {
    let error = error.into();
    let errno = match &error {
        RandomError::Native(error) => error.raw_os_error(),
        #[cfg(all(unix, nacre_nt1_cli_test))]
        RandomError::Injected(error) => error.raw_os_error(),
    };
    #[cfg(all(unix, nacre_nt1_cli_test))]
    let injected = matches!(&error, RandomError::Injected(_));
    let result = errno.map_or_else(
        || match error {
            RandomError::Native(error) => io::Error::other(error),
            #[cfg(all(unix, nacre_nt1_cli_test))]
            RandomError::Injected(error) => io::Error::other(error),
        },
        io::Error::from_raw_os_error,
    );
    #[cfg(all(unix, nacre_nt1_cli_test))]
    if injected {
        assert_eq!(result.raw_os_error(), errno, "random draw errno");
    }
    result
}

#[cfg(all(nacre_nt1_cli_test, not(all(nacre_debug_profile, debug_assertions))))]
compile_error!("the NT1 CLI account override requires the Cargo debug profile");

/// The account home that holds the config folder and the agent credential
/// folder (spec 09 §7), resolved once to a path without links.
#[cfg(unix)]
pub(super) fn account_home() -> io::Result<PathBuf> {
    #[cfg(not(nacre_nt1_cli_test))]
    let owner = Uid::effective();
    #[cfg(not(nacre_nt1_cli_test))]
    let account = match std::env::var_os("HOME") {
        Some(home) if owner == Uid::current() && !home.is_empty() => PathBuf::from(home),
        _ => {
            nix::unistd::User::from_uid(owner)?
                .ok_or(io::ErrorKind::NotFound)?
                .dir
        }
    };
    // The test runner builds the normal CLI entry point with this explicit
    // rustc cfg in a separate target directory. Fail closed if no root is set.
    #[cfg(nacre_nt1_cli_test)]
    let account = PathBuf::from(
        std::env::var_os("NACRE_NT1_TEST_ACCOUNT_HOME").ok_or(io::ErrorKind::NotFound)?,
    );
    // The account home may be reached through a link. Resolve it once, then
    // open the result without links and check the opened directory.
    // A worker runs in another directory, so a relative path would change its
    // meaning there.
    if !account.is_absolute() {
        return Err(ConfigAccess::Home.io_error(None));
    }
    account.canonicalize().map_err(|error| match error.kind() {
        io::ErrorKind::NotFound => ConfigAccess::Home.io_error(Some(error)),
        _ => error,
    })
}

#[cfg(unix)]
pub(super) fn config_dir(create: bool) -> io::Result<Root> {
    let owner = Uid::effective();
    let account = account_home()?;
    let home = Root::approve(account.to_str().ok_or(io::ErrorKind::InvalidInput)?, None)?;
    let stat = fs::fstat(home.launcher_dir())?;
    if stat.st_uid != owner.as_raw() || stat.st_mode & 0o022 != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let config = if create {
        home.create_dir(CONFIG_DIR)
    } else {
        home.open_dir(CONFIG_DIR)
    }
    .map_err(|error| checked_access(error, &home, CONFIG_DIR, check_config_directory))?;
    check_config_dir(&config)?;
    Ok(config)
}

#[cfg(unix)]
pub(super) fn check_config_dir(dir: &Root) -> io::Result<()> {
    check_config_directory(&fs::fstat(dir.launcher_dir())?)
}

#[cfg(unix)]
fn check_config_directory(stat: &Stat) -> io::Result<()> {
    if FileType::from_raw_mode(stat.st_mode) != FileType::Directory {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    if stat.st_uid != Uid::effective().as_raw() {
        return Err(ConfigAccess::DirectoryOwner.io_error(None));
    }
    if stat.st_mode & 0o7777 != 0o700 {
        return Err(ConfigAccess::DirectoryMode.io_error(None));
    }
    Ok(())
}

// If the mode prevents opening the entry, a descriptor-relative stat can
// still explain the refusal. Only the opened descriptor can grant access.
#[cfg(unix)]
fn checked_access(
    error: io::Error,
    dir: &Root,
    name: &str,
    check: impl FnOnce(&Stat) -> io::Result<()>,
) -> io::Error {
    if error.kind() == io::ErrorKind::PermissionDenied
        && let Ok(stat) = fs::statat(dir.launcher_dir(), name, fs::AtFlags::SYMLINK_NOFOLLOW)
        && let Err(access) = check(&stat)
        && let Some(access) = ConfigAccess::from_io(&access)
    {
        return access.io_error(Some(error));
    }
    error
}

#[cfg(unix)]
pub(super) fn check_private_dir(dir: &Root) -> io::Result<()> {
    check_directory(dir.launcher_dir())
}

#[cfg(unix)]
pub(super) fn check_directory(dir: &File) -> io::Result<()> {
    let stat = fs::fstat(dir)?;
    if stat.st_uid != Uid::effective().as_raw() || stat.st_mode & 0o7777 != 0o700 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

/// A directory another program of this account may have made: nobody else
/// can write in it.
#[cfg(unix)]
pub(super) fn check_owned_dir(dir: &Root) -> io::Result<()> {
    let stat = fs::fstat(dir.launcher_dir())?;
    if stat.st_uid != Uid::effective().as_raw() || stat.st_mode & 0o022 != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

/// A file another program of this account wrote. Others may read it. Nobody
/// else can write it.
#[cfg(unix)]
pub(super) fn open_owned(dir: &Root, name: &str) -> io::Result<File> {
    let file = open_file(dir, name)?;
    let stat = fs::fstat(&file)?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile
        || stat.st_uid != Uid::effective().as_raw()
        || stat.st_mode & 0o022 != 0
        || stat.st_nlink != 1
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(file)
}

#[cfg(unix)]
fn open_file(dir: &Root, name: &str) -> io::Result<File> {
    Ok(fs::openat(
        dir.launcher_dir(),
        name,
        FILE_FLAGS | OFlags::RDONLY,
        Mode::empty(),
    )?
    .into())
}

#[cfg(unix)]
pub(super) fn open(dir: &Root, name: &str) -> io::Result<File> {
    let file = open_file(dir, name)?;
    check_file(&fs::fstat(&file)?, Uid::effective())?;
    Ok(file)
}

#[cfg(unix)]
pub(super) fn read(dir: &Root, name: &str, max: u64) -> io::Result<Vec<u8>> {
    read_bytes(&open(dir, name)?, max)
}

#[cfg(unix)]
pub(super) fn read_config(dir: &Root, name: &str, max: u64) -> io::Result<Vec<u8>> {
    let owner = Uid::effective();
    let file = open_file(dir, name).map_err(|error| {
        checked_access(error, dir, name, |stat| check_file_owner_mode(stat, owner))
    })?;
    check_file(&fs::fstat(&file)?, owner)?;
    read_bytes(&file, max)
}

#[cfg(all(test, unix))]
pub(super) fn schedule_publication(boundary: u8, replacements: usize) {
    tests::PUBLICATION.set((boundary, replacements, 0));
}

pub(super) enum Sample<T> {
    Absent,
    Replaced,
    Checked(Vec<u8>, T),
}

#[cfg(unix)]
pub(super) fn sample<T>(
    dir: &Root,
    name: &str,
    max: u64,
    inspect: impl FnOnce(&File) -> io::Result<T>,
) -> io::Result<Sample<T>> {
    let file = match open_file(dir, name) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Sample::Absent),
        Err(error) => return Err(error),
    };
    #[cfg(all(test, unix))]
    tests::publish_at(1, dir, name);
    let opened = fs::fstat(&file)?;
    check_file_owner_mode(&opened, Uid::effective())?;
    if opened.st_nlink == 0 && !is_current(dir, name, &opened)? {
        return Ok(Sample::Replaced);
    }
    check_file(&opened, Uid::effective())?;
    let result = read_bytes(&file, max).and_then(|bytes| Ok((bytes, inspect(&file)?)));
    #[cfg(all(test, unix))]
    tests::publish_at(2, dir, name);
    let sampled = fs::fstat(&file)?;
    check_file_owner_mode(&sampled, Uid::effective())?;
    if sampled.st_nlink <= 1 && !is_current(dir, name, &sampled)? {
        return Ok(Sample::Replaced);
    }
    check_file(&sampled, Uid::effective())?;
    let (bytes, inspected) = result?;
    Ok(Sample::Checked(bytes, inspected))
}

#[cfg(unix)]
fn is_current(dir: &Root, name: &str, opened: &Stat) -> io::Result<bool> {
    match fs::statat(dir.launcher_dir(), name, fs::AtFlags::SYMLINK_NOFOLLOW) {
        Ok(current) => Ok(opened.st_dev == current.st_dev && opened.st_ino == current.st_ino),
        Err(rustix::io::Errno::NOENT) => Ok(false),
        Err(error) => Err(error.into()),
    }
}

fn read_bytes(mut file: &File, max: u64) -> io::Result<Vec<u8>> {
    let size = file.metadata()?.len();
    if size > max {
        return Err(io::ErrorKind::FileTooLarge.into());
    }
    let bytes = read_section(&mut file, size)?;
    require_eof(&mut file)?;
    Ok(bytes)
}

/// Read a known-length section of an already checked private descriptor.
pub(super) fn read_section(input: &mut impl Read, length: u64) -> io::Result<Vec<u8>> {
    let length = usize::try_from(length).map_err(|_| io::ErrorKind::OutOfMemory)?;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(length)
        .map_err(|_| io::ErrorKind::OutOfMemory)?;
    bytes.resize(length, 0);
    input.read_exact(&mut bytes)?;
    Ok(bytes)
}

pub(super) fn require_eof(input: &mut impl Read) -> io::Result<()> {
    loop {
        match input.read(&mut [0]) {
            Ok(0) => return Ok(()),
            Ok(_) => return Err(io::ErrorKind::InvalidData.into()),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
}

/// Read an immutable object from its private descriptor and recheck the file
/// name before releasing the bytes to the caller.
pub(super) fn read_checked(
    dir: &Root,
    name: &str,
    length: u64,
    max: u64,
    digest: Option<(HashContext, Hash)>,
) -> io::Result<Vec<u8>> {
    if length > max {
        return Err(io::ErrorKind::FileTooLarge.into());
    }
    let mut file = open(dir, name)?;
    if file.metadata()?.len() != length {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(usize::try_from(length).map_err(|_| io::ErrorKind::OutOfMemory)?)
        .map_err(|_| io::ErrorKind::OutOfMemory)?;
    copy_exact(&mut file, &mut bytes, length, digest)?;
    check_current_file(dir, name, &file)?;
    Ok(bytes)
}

/// Transfer exactly the declared bytes, with a working set independent of the
/// object length. The caller publishes the destination only after success.
pub(super) fn copy_exact(
    input: &mut impl Read,
    mut output: impl Write,
    mut length: u64,
    digest: Option<(HashContext, Hash)>,
) -> io::Result<()> {
    let mut hasher = digest.map(|(context, expected)| (Hasher::new(context), expected));
    let mut buffer = [0; 16 * 1024];
    while length != 0 {
        let count = length.min(buffer.len() as u64) as usize;
        let chunk = &mut buffer[..count];
        input.read_exact(chunk)?;
        if let Some((hasher, _)) = &mut hasher {
            hasher.update(chunk);
        }
        output.write_all(chunk)?;
        length -= count as u64;
    }
    require_eof(input)?;
    if hasher.is_some_and(|(hasher, expected)| hasher.finalize() != expected) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(())
}

static EDIT_MEMORY: Mutex<u64> = Mutex::new(0);

pub(super) fn held_edit_memory() -> Result<u64, super::manifest::schema::Code> {
    EDIT_MEMORY
        .lock()
        .map(|held| *held)
        .map_err(|_| super::manifest::schema::Code::Unavailable)
}

/// An existing duty can still be opened when new contribution is paused.
pub(super) fn duty_memory_limit(data: &Root) -> Result<Option<u64>, super::manifest::schema::Code> {
    super::contributor::memory_limit(data, false)
}

/// Keep concurrent protected-record operations within measured memory and an
/// optional operator allowance. The caller holds this through the last copy.
pub(super) fn reserve_edit_memory(bytes: u64, configured: Option<u64>) -> io::Result<EditMemory> {
    let mut held = EDIT_MEMORY.lock().map_err(|_| io::ErrorKind::Other)?;
    let available = nacre_host::available_memory().map_err(io::Error::other)?;
    let total = held.checked_add(bytes).ok_or(io::ErrorKind::OutOfMemory)?;
    if total > available || configured.is_some_and(|limit| total > limit) {
        return Err(io::ErrorKind::OutOfMemory.into());
    }
    *held = total;
    Ok(EditMemory(bytes))
}

/// Give an edit check the remaining capacity on the protected edit account.
pub(super) fn reserve_edit_headroom(configured: Option<u64>) -> io::Result<EditMemory> {
    let mut held = EDIT_MEMORY.lock().map_err(|_| io::ErrorKind::Other)?;
    let available = nacre_host::available_memory()?;
    let bytes = available
        .min(configured.unwrap_or(u64::MAX))
        .saturating_sub(*held);
    *held += bytes;
    Ok(EditMemory(bytes))
}

pub(super) struct EditMemory(u64);

impl EditMemory {
    pub(super) fn bytes(&self) -> u64 {
        self.0
    }

    pub(super) fn reduce(&mut self, bytes: u64) {
        assert!(bytes <= self.0);
        if let Ok(mut held) = EDIT_MEMORY.lock() {
            *held -= self.0 - bytes;
            self.0 = bytes;
        }
    }
}

impl Drop for EditMemory {
    fn drop(&mut self) {
        if let Ok(mut held) = EDIT_MEMORY.lock() {
            *held -= self.0;
        }
    }
}

pub(super) fn edit_disk_headroom(dir: &Root) -> Result<u128, super::manifest::schema::Code> {
    use super::manifest::schema::Code;
    #[cfg(unix)]
    let dir = dir.launcher_dir();
    #[cfg(windows)]
    let dir = dir.directory();
    let disk = super::journal::storage::disk_space(dir).map_err(edit_io_code)?;
    let block = disk.allocation_block;
    if block == 0 {
        return Err(Code::Unavailable);
    }
    if disk.free_inodes == Some(0) {
        return Ok(0);
    }
    Ok((disk.available_bytes / block).saturating_sub(1) * block)
}

/// Account for each new file separately, including the old side of an atomic
/// replacement in the volume's existing use. The writer owns this directory.
pub(super) fn check_edit_disk(dir: &Root, lengths: &[u64]) -> io::Result<()> {
    #[cfg(unix)]
    let dir = dir.launcher_dir();
    #[cfg(windows)]
    let dir = dir.directory();
    let disk = super::journal::storage::disk_space(dir).map_err(io::Error::other)?;
    check_disk_space(
        lengths,
        disk.allocation_block,
        disk.available_bytes,
        disk.free_inodes,
    )
}

fn check_disk_space(
    lengths: &[u64],
    block: u128,
    available: u128,
    free_inodes: Option<u64>,
) -> io::Result<()> {
    if block == 0 {
        return Err(io::ErrorKind::Other.into());
    }
    let required = lengths.iter().try_fold(0_u128, |total, length| {
        total.checked_add(u128::from(*length).div_ceil(block) + 1)
    });
    if required.is_none_or(|blocks| blocks > available / block)
        || free_inodes.is_some_and(|free| free < lengths.len() as u64)
    {
        return Err(io::ErrorKind::StorageFull.into());
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn protected_resources_refuse_short_or_unmeasured_space() {
    let lengths = [4096, 4097];
    let required = 5 * 4096;
    assert!(check_disk_space(&lengths, 4096, required, Some(2)).is_ok());
    for (available, inodes) in [(required - 1, 2), (required, 1)] {
        assert_eq!(
            check_disk_space(&lengths, 4096, available, Some(inodes))
                .unwrap_err()
                .kind(),
            io::ErrorKind::StorageFull
        );
    }
    assert_eq!(
        edit_io_code(check_disk_space(&lengths, 0, required, None).unwrap_err()),
        super::manifest::schema::Code::Unavailable
    );
    assert!(matches!(
        reserve_edit_memory(1, Some(0)),
        Err(error) if error.kind() == io::ErrorKind::OutOfMemory
    ));
}

#[cfg(test)]
#[test]
fn paused_training_preserves_duty_memory_limit() {
    let tree = super::roots::tests::TestTree::new();
    let data = Root::test_approved(&tree.0);
    let contributor = data.create_dir("contributor").unwrap();
    replace(
        &contributor,
        "control.json",
        br#"{"run":false,"max_memory_gb":1}"#,
    )
    .unwrap();
    assert_eq!(duty_memory_limit(&data), Ok(Some(1_000_000_000)));
    assert!(matches!(
        reserve_edit_memory(1_000_000_001, duty_memory_limit(&data).unwrap()),
        Err(error) if error.kind() == io::ErrorKind::OutOfMemory
    ));
}

pub(super) fn same_volume(first: &Root, second: &Root) -> io::Result<bool> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Ok(first.launcher_dir().metadata()?.dev() == second.launcher_dir().metadata()?.dev())
    }
    #[cfg(windows)]
    {
        Ok(first.directory().same_volume(second.directory()))
    }
}

pub(super) fn edit_io_code(error: io::Error) -> super::manifest::schema::Code {
    use super::manifest::schema::Code;
    match error.kind() {
        io::ErrorKind::NotFound => Code::MissingData,
        io::ErrorKind::FileTooLarge => Code::TooLarge,
        io::ErrorKind::OutOfMemory | io::ErrorKind::StorageFull => Code::LimitExceeded,
        io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof => Code::Unverified,
        io::ErrorKind::PermissionDenied => Code::PermissionDenied,
        io::ErrorKind::WouldBlock => Code::Busy,
        _ => Code::Unavailable,
    }
}

#[cfg(unix)]
fn check_current_file(dir: &Root, name: &str, file: &File) -> io::Result<()> {
    let stat = fs::fstat(file)?;
    check_file(&stat, Uid::effective())?;
    if !is_current(dir, name, &stat)? {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn exact_copy_checks_length_digest_and_eof() {
    let digest = nacre_codec::h(HashContext::EditPayload, b"example");
    let digest = Some((HashContext::EditPayload, digest));
    let mut copied = Vec::new();
    copy_exact(&mut b"example".as_slice(), &mut copied, 7, digest).unwrap();
    assert_eq!(copied, b"example");
    for (mut input, length, kind) in [
        (b"example".as_slice(), 6, io::ErrorKind::InvalidData),
        (b"example".as_slice(), 8, io::ErrorKind::UnexpectedEof),
        (b"another".as_slice(), 7, io::ErrorKind::InvalidData),
    ] {
        assert_eq!(
            copy_exact(&mut input, io::sink(), length, digest)
                .unwrap_err()
                .kind(),
            kind,
        );
    }
}

/// Open private, anonymous scratch on the same filesystem as the state.
#[cfg(unix)]
pub(super) fn scratch(dir: &Root) -> io::Result<File> {
    let dir = dir.launcher_dir();
    let nonce = getrandom::u64().map_err(random_io)?;
    let name = format!(".agent-scratch-{nonce:016x}");
    let fd = fs::openat(
        dir,
        name.as_str(),
        FILE_FLAGS | OFlags::RDWR | OFlags::CREATE | OFlags::EXCL,
        FILE_MODE,
    )?;
    fs::unlinkat(dir, name.as_str(), fs::AtFlags::empty())?;
    Ok(fd.into())
}

#[cfg(unix)]
fn check_file(stat: &Stat, owner: Uid) -> io::Result<()> {
    check_file_owner_mode(stat, owner)?;
    if stat.st_nlink != 1 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

#[cfg(unix)]
fn check_file_owner_mode(stat: &Stat, owner: Uid) -> io::Result<()> {
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    if stat.st_uid != owner.as_raw() {
        return Err(ConfigAccess::FileOwner.io_error(None));
    }
    if stat.st_mode & 0o7777 != 0o600 {
        return Err(ConfigAccess::FileMode.io_error(None));
    }
    Ok(())
}

/// Write a recoverable staging file with a durable directory entry.
#[cfg(unix)]
pub(super) fn stage(dir: &Root, name: &str, bytes: &[u8]) -> io::Result<()> {
    let dir = dir.launcher_dir();
    let mut file = File::from(fs::openat(
        dir,
        name,
        FILE_FLAGS | OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL,
        FILE_MODE,
    )?);
    let mut write = || {
        fs::fchmod(&file, FILE_MODE)?;
        dir.sync_all()?;
        file.write_all(bytes)?;
        file.sync_all()
    };
    let result = write();
    if result.is_err() {
        let _ = fs::unlinkat(dir, name, fs::AtFlags::empty());
    }
    result
}

/// Publish a complete file under a new name, as the Windows
/// `publish_new_durable` does: write a temporary name, rename it into place
/// without replacing an existing entry, then flush the directory. Unlike
/// [`stage`], the name never shows a file whose bytes are still unwritten.
#[cfg(unix)]
pub(super) fn publish_new_durable(dir: &Root, name: &str, bytes: &[u8]) -> io::Result<()> {
    let dir = dir.launcher_dir();
    let nonce = getrandom::u64().map_err(random_io)?;
    let temporary = format!(".{name}.{nonce:016x}.tmp");
    let mut file = File::from(fs::openat(
        dir,
        temporary.as_str(),
        FILE_FLAGS | OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL,
        FILE_MODE,
    )?);
    let mut publish = || -> io::Result<()> {
        fs::fchmod(&file, FILE_MODE)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::renameat_with(
            dir,
            temporary.as_str(),
            dir,
            name,
            fs::RenameFlags::NOREPLACE,
        )?;
        Ok(())
    };
    if let Err(error) = publish() {
        let _ = fs::unlinkat(dir, temporary.as_str(), fs::AtFlags::empty());
        return Err(error);
    }
    dir.sync_all()
}

/// Remove one private file and make the removal durable.
#[cfg(unix)]
pub(super) fn remove(dir: &Root, name: &str) -> io::Result<()> {
    let dir = dir.launcher_dir();
    fs::unlinkat(dir, name, fs::AtFlags::empty())?;
    dir.sync_all()
}

/// Publish a complete file in one rename. The old file remains authoritative
/// if writing the replacement fails before publication.
#[cfg(unix)]
pub(super) fn replace(dir: &Root, name: &str, bytes: &[u8]) -> io::Result<()> {
    let dir = dir.launcher_dir();
    publish(dir, dir, name, bytes, false).map(drop)
}

/// [`replace`], then make the new directory entry durable before returning.
#[cfg(unix)]
pub(super) fn replace_durable(dir: &Root, name: &str, bytes: &[u8]) -> io::Result<()> {
    replace(dir, name, bytes)?;
    dir.launcher_dir().sync_all()
}

#[cfg(unix)]
pub(super) fn replace_locked(dir: &Root, name: &str, bytes: &[u8]) -> io::Result<File> {
    let dir = dir.launcher_dir();
    publish(dir, dir, name, bytes, true)
}

#[cfg(unix)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum PublishStep {
    Opened,
    Written,
    FileSynced,
    Renamed,
    DirectorySynced,
}

/// The caller owns the directory's writer, including cleanup of an interrupted
/// staging file on reopen. A failure during publication requires reopening.
#[cfg(unix)]
pub(super) fn publish_durable(
    dir: &Root,
    staging: &str,
    name: &str,
    write: impl FnOnce(&mut File) -> io::Result<()>,
    step: impl Fn(PublishStep),
) -> io::Result<()> {
    let dir = dir.launcher_dir();
    let mut file = File::from(fs::openat(
        dir,
        staging,
        FILE_FLAGS | OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL,
        FILE_MODE,
    )?);
    step(PublishStep::Opened);
    fs::fchmod(&file, FILE_MODE)?;
    write(&mut file)?;
    step(PublishStep::Written);
    file.sync_all()?;
    step(PublishStep::FileSynced);
    fs::renameat(dir, staging, dir, name)?;
    step(PublishStep::Renamed);
    dir.sync_all()?;
    step(PublishStep::DirectorySynced);
    Ok(())
}

/// Stage the bootstrap file under a reserved data entry so operation
/// roots cannot see the bytes even before the rename.
#[cfg(unix)]
pub(super) fn replace_bootstrap(data: &Root, name: &str, bytes: &[u8]) -> io::Result<()> {
    let dir = data.launcher_dir();
    match fs::mkdirat(dir, "grants", Mode::RWXU) {
        Ok(()) | Err(rustix::io::Errno::EXIST) => {}
        Err(error) => return Err(error.into()),
    }
    let staging = File::from(fs::openat(
        dir,
        "grants",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    check_directory(&staging)?;
    publish(dir, &staging, name, bytes, false).map(drop)
}

#[cfg(unix)]
fn publish(dir: &File, staging: &File, name: &str, bytes: &[u8], locked: bool) -> io::Result<File> {
    publish_sections(dir, staging, name, &[bytes], locked)
}

#[cfg(unix)]
pub(super) fn replace_sections(dir: &Root, name: &str, sections: &[&[u8]]) -> io::Result<()> {
    let dir = dir.launcher_dir();
    publish_sections(dir, dir, name, sections, false)?;
    dir.sync_all()
}

#[cfg(unix)]
fn publish_sections(
    dir: &File,
    staging: &File,
    name: &str,
    sections: &[&[u8]],
    locked: bool,
) -> io::Result<File> {
    let draw = getrandom::u64;
    #[cfg(nacre_nt1_cli_test)]
    let draw = || {
        if std::env::args_os()
            .nth(1)
            .is_some_and(|arg| arg == "__observe-launch")
        {
            return super::daemon::descriptor_fixture::random_source("observer-random", draw);
        }
        draw().map_err(RandomError::from)
    };
    let nonce = draw().map_err(random_io)?;
    let temporary = format!(".{name}.{nonce:016x}.tmp");
    let fd = fs::openat(
        staging,
        temporary.as_str(),
        FILE_FLAGS | OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL,
        FILE_MODE,
    )?;
    let write = || {
        let mut file = File::from(fd);
        fs::fchmod(&file, FILE_MODE)?;
        if locked {
            fs::flock(&file, FlockOperation::NonBlockingLockExclusive)?;
        }
        for bytes in sections {
            file.write_all(bytes)?;
        }
        file.sync_all()?;
        fs::renameat(staging, temporary.as_str(), dir, name)?;
        Ok(file)
    };
    let result = write();
    if result.is_err() {
        let _ = fs::unlinkat(staging, temporary.as_str(), fs::AtFlags::empty());
    }
    result
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::local::roots::tests::TestTree;

    #[test]
    fn a_replaced_private_file_fails_the_descriptor_recheck() {
        let tree = TestTree::new();
        let root = Root::test_approved(&tree.0);
        replace_durable(&root, "record", b"first").unwrap();
        let file = open(&root, "record").unwrap();
        replace_durable(&root, "record", b"first").unwrap();
        assert!(check_current_file(&root, "record", &file).is_err());
    }

    thread_local! {
        pub(super) static PUBLICATION: std::cell::Cell<(u8, usize, usize)> =
            const { std::cell::Cell::new((0, 0, 0)) };
    }

    pub(super) fn publish_at(step: u8, dir: &Root, name: &str) {
        let (boundary, replacements, reads) = PUBLICATION.get();
        if boundary == 0 {
            return;
        }
        let reads = reads + usize::from(step == 1);
        PUBLICATION.set((boundary, replacements, reads));
        if step == boundary {
            for _ in 0..replacements {
                replace_locked(dir, name, b"checked").unwrap();
            }
        }
    }

    #[test]
    fn one_sample_across_publication() {
        let tree = TestTree::new();
        let root = Root::test_approved(&tree.0);
        for boundary in [1, 2] {
            for replacements in [0, 1, 2, 4, 12] {
                replace_locked(&root, "sample", b"checked").unwrap();
                PUBLICATION.set((boundary, replacements, 0));
                let result = sample(&root, "sample", 7, |_| Ok(())).unwrap();
                assert_eq!(PUBLICATION.get().2, 1);
                match result {
                    Sample::Checked(bytes, ()) if replacements == 0 => {
                        assert_eq!(bytes, b"checked");
                    }
                    Sample::Replaced if replacements > 0 => {}
                    _ => panic!("boundary {boundary}, replacements {replacements}"),
                }
            }
        }
        PUBLICATION.set((0, 0, 0));
        assert!(matches!(
            sample(&root, "sample", 7, |_| Ok(())).unwrap(),
            Sample::Checked(_, ())
        ));
        std::fs::hard_link(tree.0.join("sample"), tree.0.join("alias")).unwrap();
        assert!(matches!(
            sample(&root, "sample", 7, |_| Ok(())),
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied
        ));
    }

    #[test]
    fn sample_respects_the_observation_size_bound() {
        let tree = TestTree::new();
        let root = Root::test_approved(&tree.0);
        const LIMIT: usize = 4096;
        for size in [LIMIT - 1, LIMIT, LIMIT + 1] {
            replace(&root, "sample", &vec![0; size]).unwrap();
            match sample(&root, "sample", LIMIT as u64, |_| Ok(())) {
                Ok(Sample::Checked(bytes, ())) if size <= LIMIT => assert_eq!(bytes.len(), size),
                Err(error) if size > LIMIT => assert_eq!(error.kind(), io::ErrorKind::FileTooLarge),
                _ => panic!("sample size {size}"),
            }
        }
    }

    /// Read `path` as soon as it exists, as a test polling for a barrier does.
    fn first_read(path: PathBuf) -> std::thread::JoinHandle<Vec<u8>> {
        std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
            loop {
                match std::fs::read(&path) {
                    Ok(bytes) => return bytes,
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {
                        assert!(std::time::Instant::now() < deadline, "{}", path.display());
                        std::hint::spin_loop();
                    }
                    Err(error) => panic!("read {}: {error}", path.display()),
                }
            }
        })
    }

    #[test]
    fn a_new_publication_is_complete_once_its_name_exists() {
        let tree = TestTree::new();
        let root = Root::test_approved(&tree.0);
        for round in 0..16 {
            let name = format!("barrier-{round}");
            let reader = first_read(tree.0.join(&name));
            publish_new_durable(&root, &name, b"4242").unwrap();
            assert_eq!(reader.join().unwrap(), b"4242", "round {round}");
        }
        assert_eq!(
            publish_new_durable(&root, "barrier-0", b"7")
                .unwrap_err()
                .kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(std::fs::read(tree.0.join("barrier-0")).unwrap(), b"4242");
        // No publication, including the refused one, leaves its temporary.
        assert_eq!(std::fs::read_dir(&tree.0).unwrap().count(), 16);
    }

    #[test]
    fn rejects_a_private_file_owned_by_another_user() {
        let tree = TestTree::new();
        let root = Root::test_approved(&tree.0);
        replace(&root, "approvals.json", b"{}").unwrap();
        let file = std::fs::File::open(tree.0.join("approvals.json")).unwrap();
        let stat = fs::fstat(&file).unwrap();
        let owner = Uid::from_raw(stat.st_uid ^ 1);
        assert_eq!(
            ConfigAccess::from_io(&check_file(&stat, owner).unwrap_err()),
            Some(ConfigAccess::FileOwner)
        );
        let mut stat = fs::fstat(root.launcher_dir()).unwrap();
        stat.st_uid ^= 1;
        assert_eq!(
            ConfigAccess::from_io(&check_config_directory(&stat).unwrap_err()),
            Some(ConfigAccess::DirectoryOwner)
        );
    }

    #[test]
    fn explains_a_config_mode_denial_and_preserves_the_native_error() {
        use std::os::unix::fs::PermissionsExt;

        let tree = TestTree::new();
        let root = Root::test_approved(&tree.0);
        let name = "approvals.json";
        replace(&root, name, b"{}").unwrap();
        std::fs::set_permissions(tree.0.join(name), std::fs::Permissions::from_mode(0o000))
            .unwrap();
        let native = io::Error::from(rustix::io::Errno::ACCESS);
        let errno = native.raw_os_error();
        let denied = checked_access(native, &root, name, |stat| {
            check_file_owner_mode(stat, Uid::effective())
        });
        assert_eq!(ConfigAccess::from_io(&denied), Some(ConfigAccess::FileMode));
        let cause = denied.get_ref().unwrap().source().unwrap();
        assert_eq!(
            cause.downcast_ref::<io::Error>().unwrap().raw_os_error(),
            errno
        );
    }
}

#[cfg(windows)]
#[allow(
    dead_code,
    reason = "Some items await the Windows interface registration and consumers."
)]
mod windows;
#[cfg(windows)]
#[allow(
    unused_imports,
    reason = "Some items await the Windows interface consumers."
)]
pub(super) use windows::{
    check_config_dir, check_owned_dir, check_private_dir, config_dir, open, open_owned,
    publish_durable, publish_new, publish_new_durable, read, read_config, remove, replace,
    replace_bootstrap, replace_durable, replace_locked, replace_sections, sample,
    sample_generation, scratch, stage, sync,
};

#[cfg(all(test, windows))]
#[path = "private/windows/tests.rs"]
mod tests;
