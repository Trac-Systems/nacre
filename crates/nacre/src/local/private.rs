//! Descriptor-relative files for trusted launcher state.

use std::{
    fs::File,
    io::{self, Read},
};

#[cfg(unix)]
use std::{io::Write, path::PathBuf};

#[cfg(unix)]
use nix::unistd::Uid;
#[cfg(unix)]
use rustix::fs::{self, FileType, FlockOperation, Mode, OFlags, Stat};

#[cfg(unix)]
use super::roots::Root;
#[cfg(unix)]
use crate::failure::ConfigAccess;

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

fn read_bytes(file: &File, max: u64) -> io::Result<Vec<u8>> {
    let size = file.metadata()?.len();
    if size > max {
        return Err(io::ErrorKind::FileTooLarge.into());
    }
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(usize::try_from(size).map_err(|_| io::ErrorKind::FileTooLarge)?)
        .map_err(|_| io::ErrorKind::OutOfMemory)?;
    // Check the bytes read as well in case the already-open file grows.
    file.take(max.saturating_add(1)).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max {
        return Err(io::ErrorKind::FileTooLarge.into());
    }
    Ok(bytes)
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
        file.write_all(bytes)?;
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
    replace_bootstrap, replace_durable, replace_locked, sample, sample_generation, scratch, stage,
    sync,
};

#[cfg(all(test, windows))]
#[path = "private/windows/tests.rs"]
mod tests;
