//! Packaged runtime for the AgentHub release executable.
//!
//! A release build embeds one payload: the sidecar runtime (Bare, main.js,
//! sources, vendor tree and node_modules with this target's native addons),
//! the licenses including RandomX, the build receipt and SKILL.md. No model
//! weights. Before the node starts its sidecar it extracts the payload into an
//! owner-only per-user cache, stages a fresh copy under an exclusive lease
//! for that cache entry, verifies every byte and publishes it with one
//! no-replace rename. A started node keeps a shared lease on its entry, so no
//! other installer repairs or replaces the files it runs, while another
//! version installs beside it. A changed or partial copy is moved aside and extracted
//! again. Development builds embed nothing and keep the `sidecar` directory
//! beside the executable.
//!
//! Payload layout, written by `packaging/bundle.py`:
//! `MAGIC | header length (u32 LE) | header JSON | file bodies in header order`.
//! The header names the format, AgentHub platform key, release version and
//! every file with its slash path, size, SHA-256 and kind. A cache entry is
//! named by version and the header digest, which commits to every body.

use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Read},
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

use serde::Deserialize;
use sha2::{Digest, Sha256};

#[cfg(windows)]
#[path = "bundle/executable_windows.rs"]
pub(crate) mod executable_windows;

pub(crate) const MAGIC: &[u8; 16] = b"NACRE-BUNDLE-V1\n";
/// The complete executable, payload included, must stay strictly below this.
#[allow(dead_code, reason = "Packaging tests measure release artifacts")]
pub(crate) const SIZE_LIMIT: u64 = 200 * 1024 * 1024;
const FORMAT: u32 = 1;
const MAX_HEADER: usize = 8 << 20;
const MAX_FILES: usize = 50_000;
const MAX_PATH: usize = 400;
const MAX_COMPONENT: usize = 128;
const MAX_DEPTH: usize = 24;
const ID_HEX: usize = 32;
const LOCK: &str = ".lock-";
const STAGE: &str = ".stage-";
const TRASH: &str = ".trash-";
const WAIT: Duration = Duration::from_secs(60);
const RETRY: Duration = Duration::from_millis(50);

#[cfg(nacre_bundle)]
static PAYLOAD: &[u8] = include_bytes!(env!("NACRE_BUNDLE_PAYLOAD"));

/// The payload linked into this executable, if any.
pub(crate) fn embedded() -> Option<&'static [u8]> {
    #[cfg(nacre_bundle)]
    return Some(PAYLOAD);
    #[cfg(not(nacre_bundle))]
    None
}

/// Strictly below 200 MiB: 209,715,199 bytes pass, 209,715,200 fail.
#[allow(dead_code, reason = "Packaging tests measure release artifacts")]
pub(crate) fn check_size(bytes: u64) -> io::Result<()> {
    if bytes < SIZE_LIMIT {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::FileTooLarge,
            "the release executable must be smaller than 200 MiB",
        ))
    }
}

/// AgentHub's key for the running platform, as in `runtime.assets`.
pub(crate) fn platform() -> Option<&'static str> {
    Some(match (std::env::consts::OS, std::env::consts::ARCH) {
        ("macos", "aarch64") => "darwin-arm64",
        ("macos", "x86_64") => "darwin-x64",
        ("linux", "aarch64") => "linux-arm64",
        ("linux", "x86_64") => "linux-x64",
        ("windows", "aarch64") => "win32-arm64",
        ("windows", "x86_64") => "win32-x64",
        _ => return None,
    })
}

/// The sidecar runtime directory for this executable. With an embedded
/// payload this verifies or installs the private cache copy first. Keep the
/// result alive while using the runtime so its cache entry cannot be replaced.
pub(crate) fn sidecar_dir(executable: &Path) -> io::Result<SidecarDir> {
    let Some(bytes) = embedded() else {
        return Ok(SidecarDir {
            path: executable.with_file_name("sidecar"),
            _installed: None,
        });
    };
    let payload = Payload::parse(bytes)?;
    if Some(payload.platform.as_str()) != platform() {
        return Err(invalid("the embedded runtime is for another platform"));
    }
    install(&cache_root()?, &payload).map(SidecarDir::from)
}

pub(crate) struct SidecarDir {
    pub(crate) path: PathBuf,
    _installed: Option<Installed>,
}

impl From<Installed> for SidecarDir {
    fn from(installed: Installed) -> Self {
        Self {
            path: installed.path.join("sidecar"),
            _installed: Some(installed),
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Kind {
    /// Data, scripts and licenses.
    File,
    /// Programs and native addons the loader maps for execution.
    Image,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    format: u32,
    platform: String,
    version: String,
    files: Vec<HeaderFile>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HeaderFile {
    path: String,
    size: u64,
    sha256: String,
    kind: Kind,
}

pub(crate) struct Item<'a> {
    pub(crate) path: String,
    pub(crate) kind: Kind,
    sha256: [u8; 32],
    pub(crate) body: &'a [u8],
}

pub(crate) struct Payload<'a> {
    pub(crate) platform: String,
    /// Cache entry name: version and the leading header digest.
    pub(crate) id: String,
    pub(crate) files: Vec<Item<'a>>,
    directories: BTreeSet<String>,
}

impl<'a> Payload<'a> {
    pub(crate) fn parse(bytes: &'a [u8]) -> io::Result<Self> {
        let rest = bytes
            .strip_prefix(MAGIC.as_slice())
            .ok_or_else(|| invalid("missing runtime payload marker"))?;
        let (length, rest) = rest
            .split_first_chunk::<4>()
            .ok_or_else(|| invalid("truncated runtime payload"))?;
        let length = usize::try_from(u32::from_le_bytes(*length))
            .map_err(|_| invalid("oversized payload header"))?;
        if length > MAX_HEADER || length > rest.len() {
            return Err(invalid("invalid payload header length"));
        }
        let (header_bytes, mut body) = rest.split_at(length);
        let header: Header =
            serde_json::from_slice(header_bytes).map_err(|_| invalid("invalid payload header"))?;
        if header.format != FORMAT {
            return Err(invalid("unsupported payload format"));
        }
        if !valid_version(&header.version) || !valid_platform(&header.platform) {
            return Err(invalid("invalid payload version or platform"));
        }
        if header.files.is_empty() || header.files.len() > MAX_FILES {
            return Err(invalid("invalid payload file count"));
        }
        let mut directories = BTreeSet::new();
        let mut files = Vec::with_capacity(header.files.len());
        for file in header.files {
            let parts = components(&file.path)?;
            for depth in 1..parts.len() {
                directories.insert(parts[..depth].join("/"));
            }
            let size = usize::try_from(file.size).map_err(|_| invalid("oversized file"))?;
            if size > body.len() {
                return Err(invalid("truncated payload body"));
            }
            let (content, remaining) = body.split_at(size);
            body = remaining;
            let sha256 = hex_digest(&file.sha256)?;
            if Sha256::digest(content).as_slice() != sha256 {
                return Err(invalid("payload file digest mismatch"));
            }
            files.push(Item {
                path: file.path,
                kind: file.kind,
                sha256,
                body: content,
            });
        }
        if !body.is_empty() {
            return Err(invalid("trailing payload bytes"));
        }
        check_aliases(&files)?;
        let digest = Sha256::digest(header_bytes);
        let id = format!("{}-{}", header.version, &hex(digest.as_slice())[..ID_HEX]);
        Ok(Self {
            platform: header.platform,
            id,
            files,
            directories,
        })
    }

    fn directories(&self) -> impl Iterator<Item = &str> {
        self.directories.iter().map(String::as_str)
    }
}

/// Reject two files under one case-insensitive spelling and a file that is
/// also used as a directory. Either would alias on Windows and macOS.
fn check_aliases(files: &[Item<'_>]) -> io::Result<()> {
    let mut kinds = BTreeMap::new();
    for file in files {
        let parts: Vec<_> = file.path.split('/').collect();
        for depth in 1..=parts.len() {
            let folded = parts[..depth].join("/").to_ascii_lowercase();
            let directory = depth < parts.len();
            match kinds.insert(folded, directory) {
                Some(previous) if !(previous && directory) => {
                    return Err(invalid("payload paths collide"));
                }
                _ => {}
            }
        }
    }
    Ok(())
}

fn components(path: &str) -> io::Result<Vec<&str>> {
    let parts: Vec<_> = path.split('/').collect();
    if path.is_empty() || path.len() > MAX_PATH || parts.len() > MAX_DEPTH {
        return Err(invalid("invalid payload path"));
    }
    for part in &parts {
        let mut chars = part.bytes();
        let first_ok = chars
            .next()
            .is_some_and(|byte| byte.is_ascii_alphanumeric() || b"_@+".contains(&byte));
        let rest_ok = chars.all(|byte| byte.is_ascii_alphanumeric() || b"._@+-".contains(&byte));
        if !first_ok || !rest_ok || part.len() > MAX_COMPONENT || part.ends_with('.') {
            return Err(invalid("invalid payload path"));
        }
        let stem = part.split('.').next().unwrap_or_default();
        let device = matches!(
            stem.to_ascii_uppercase().as_str(),
            "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
        ) || (stem.len() == 4
            && (stem[..3].eq_ignore_ascii_case("COM") || stem[..3].eq_ignore_ascii_case("LPT"))
            && stem.as_bytes()[3].is_ascii_digit());
        if device {
            return Err(invalid("invalid payload path"));
        }
    }
    Ok(parts)
}

fn valid_version(version: &str) -> bool {
    !version.is_empty()
        && version.len() <= 64
        && version
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b".+-".contains(&byte))
        && version.as_bytes()[0].is_ascii_digit()
}

fn valid_platform(platform: &str) -> bool {
    matches!(
        platform,
        "darwin-arm64" | "darwin-x64" | "linux-arm64" | "linux-x64" | "win32-arm64" | "win32-x64"
    )
}

fn hex_digest(text: &str) -> io::Result<[u8; 32]> {
    let bytes = text.as_bytes();
    if bytes.len() != 64 {
        return Err(invalid("invalid payload digest"));
    }
    let mut out = [0; 32];
    for (slot, [high, low]) in out.iter_mut().zip(bytes.as_chunks::<2>().0) {
        *slot = nibble(*high)? << 4 | nibble(*low)?;
    }
    Ok(out)
}

fn nibble(byte: u8) -> io::Result<u8> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err(invalid("invalid payload digest")),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// A verified cache copy. Dropping it releases the shared lease.
pub(crate) struct Installed {
    pub(crate) path: PathBuf,
    _lease: native::Lease,
}

/// Verify or install `payload` below the private cache root `root`.
pub(crate) fn install(root: &Path, payload: &Payload<'_>) -> io::Result<Installed> {
    install_within(root, payload, WAIT)
}

/// As [`install`], waiting at most `wait` for running nodes to release a
/// copy that needs repair.
pub(crate) fn install_within(
    root: &Path,
    payload: &Payload<'_>,
    wait: Duration,
) -> io::Result<Installed> {
    let store = native::Store::open(root)?;
    let deadline = Instant::now() + wait;
    let id = payload.id.as_str();
    loop {
        let shared = store.shared(id)?;
        if store.verify(id, payload).is_ok() {
            return Ok(store.installed(payload, shared));
        }
        drop(shared);
        if let Some(exclusive) = store.try_exclusive(id)? {
            store.clean(id)?;
            if store.verify(&payload.id, payload).is_err() {
                store.discard(&payload.id)?;
                store.extract(payload)?;
            }
            drop(exclusive);
            let shared = store.shared(id)?;
            store.verify(&payload.id, payload)?;
            return Ok(store.installed(payload, shared));
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::ResourceBusy,
                "the runtime cache is in use and needs repair; stop the other node first",
            ));
        }
        thread::sleep(RETRY);
    }
}

fn digest_reader(mut reader: impl Read, expected: u64) -> io::Result<[u8; 32]> {
    let mut hash = Sha256::new();
    let mut buffer = vec![0; 1 << 16];
    let mut total = 0u64;
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        total += read as u64;
        if total > expected {
            return Err(invalid("cached file changed"));
        }
        hash.update(&buffer[..read]);
    }
    if total != expected {
        return Err(invalid("cached file changed"));
    }
    Ok(hash.finalize().into())
}

fn unique_suffix() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |time| time.subsec_nanos());
    format!("{}-{nanos:08x}", std::process::id())
}

/// The owner-only per-user cache root.
pub(crate) fn cache_root() -> io::Result<PathBuf> {
    native::cache_root()
}

#[cfg(unix)]
mod native {
    use std::{
        collections::BTreeSet,
        ffi::OsString,
        fs::{self, DirBuilder, File, OpenOptions},
        io::{self, Write},
        os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
        path::{Path, PathBuf},
    };

    use super::{Installed, Kind, LOCK, Payload, STAGE, TRASH, digest_reader, invalid};

    pub(super) struct Lease(#[allow(dead_code, reason = "held for its lock")] File);

    pub(super) struct Store {
        root: PathBuf,
    }

    pub(super) fn cache_root() -> io::Result<PathBuf> {
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "HOME is not absolute"))?;
        #[cfg(target_os = "macos")]
        let base = home.join("Library/Caches");
        #[cfg(not(target_os = "macos"))]
        let base = std::env::var_os("XDG_CACHE_HOME")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .unwrap_or_else(|| home.join(".cache"));
        Ok(base.join("nacre").join("runtime"))
    }

    fn owner() -> u32 {
        rustix::process::geteuid().as_raw()
    }

    fn denied(message: &'static str) -> io::Error {
        io::Error::new(io::ErrorKind::PermissionDenied, message)
    }

    fn check_private_dir(path: &Path) -> io::Result<()> {
        let metadata = fs::symlink_metadata(path)?;
        if !metadata.is_dir() {
            return Err(invalid("cache entry is not a directory"));
        }
        if metadata.uid() != owner() || metadata.mode() & 0o077 != 0 {
            return Err(denied("the runtime cache directory must be owner-only"));
        }
        Ok(())
    }

    fn sync_dir(path: &Path) -> io::Result<()> {
        File::open(path)?.sync_all()
    }

    fn create_private_dir(path: &Path) -> io::Result<()> {
        match DirBuilder::new().mode(0o700).create(path) {
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => check_private_dir(path),
            other => other,
        }
    }

    impl Store {
        pub(super) fn open(root: &Path) -> io::Result<Self> {
            if !root.is_absolute() {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            DirBuilder::new().recursive(true).mode(0o700).create(root)?;
            check_private_dir(root)?;
            let parent = root.parent().ok_or(io::ErrorKind::InvalidInput)?;
            let metadata = fs::symlink_metadata(parent)?;
            if !metadata.is_dir()
                || (metadata.uid() != owner() && metadata.uid() != 0)
                || metadata.mode() & 0o022 != 0
            {
                return Err(denied("the runtime cache parent must not be shared"));
            }
            Ok(Self {
                root: root.to_owned(),
            })
        }

        fn lock_file(&self, id: &str) -> io::Result<File> {
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .mode(0o600)
                .custom_flags(libc_nofollow())
                .open(self.root.join(format!("{LOCK}{id}")))?;
            let metadata = file.metadata()?;
            if !metadata.is_file() || metadata.uid() != owner() || metadata.mode() & 0o077 != 0 {
                return Err(denied("the runtime cache lock must be owner-only"));
            }
            Ok(file)
        }

        pub(super) fn shared(&self, id: &str) -> io::Result<Lease> {
            let file = self.lock_file(id)?;
            file.lock_shared()?;
            Ok(Lease(file))
        }

        pub(super) fn try_exclusive(&self, id: &str) -> io::Result<Option<Lease>> {
            let file = self.lock_file(id)?;
            match file.try_lock() {
                Ok(()) => Ok(Some(Lease(file))),
                Err(std::fs::TryLockError::WouldBlock) => Ok(None),
                Err(std::fs::TryLockError::Error(error)) => Err(error),
            }
        }

        pub(super) fn installed(&self, payload: &Payload<'_>, lease: Lease) -> Installed {
            Installed {
                path: self.root.join(&payload.id),
                _lease: lease,
            }
        }

        /// Check the exact tree: no extra, missing, linked, shared or
        /// changed entry.
        pub(super) fn verify(&self, name: &str, payload: &Payload<'_>) -> io::Result<()> {
            let top = self.root.join(name);
            check_private_dir(&top)?;
            let mut files = BTreeSet::new();
            let mut directories = BTreeSet::new();
            walk(&top, "", &mut files, &mut directories)?;
            let expected: BTreeSet<_> = payload.files.iter().map(|f| f.path.as_str()).collect();
            let expected_dirs: BTreeSet<_> = payload.directories().collect();
            if files
                .iter()
                .map(String::as_str)
                .ne(expected.iter().copied())
                || directories
                    .iter()
                    .map(String::as_str)
                    .ne(expected_dirs.iter().copied())
            {
                return Err(invalid("cached runtime entries changed"));
            }
            for item in &payload.files {
                let file = OpenOptions::new()
                    .read(true)
                    .custom_flags(libc_nofollow())
                    .open(top.join(&item.path))?;
                let metadata = file.metadata()?;
                let executable = metadata.mode() & 0o100 != 0;
                if !metadata.is_file()
                    || metadata.nlink() != 1
                    || metadata.uid() != owner()
                    || metadata.mode() & 0o077 != 0
                    || executable != (item.kind == Kind::Image)
                {
                    return Err(invalid("cached runtime file changed"));
                }
                if digest_reader(&file, item.body.len() as u64)? != item.sha256 {
                    return Err(invalid("cached runtime file changed"));
                }
            }
            Ok(())
        }

        /// Remove abandoned stages and moved-aside copies of `id`. Only its
        /// exclusive lease holder creates them, so none is live.
        pub(super) fn clean(&self, id: &str) -> io::Result<()> {
            let (stage, trash) = (format!("{STAGE}{id}-"), format!("{TRASH}{id}-"));
            for entry in fs::read_dir(&self.root)? {
                let entry = entry?;
                let name = entry.file_name();
                let text = name.to_string_lossy();
                if text.starts_with(&stage) || text.starts_with(&trash) {
                    remove(&self.root.join(&name))?;
                }
            }
            sync_dir(&self.root)
        }

        /// Move a present copy aside before deleting it, so no partial tree
        /// remains under the published name.
        pub(super) fn discard(&self, name: &str) -> io::Result<()> {
            let path = self.root.join(name);
            match fs::symlink_metadata(&path) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
                Err(error) => return Err(error),
                Ok(_) => {}
            }
            let trash = self
                .root
                .join(format!("{TRASH}{name}-{}", super::unique_suffix()));
            fs::rename(&path, &trash)?;
            sync_dir(&self.root)?;
            remove(&trash)?;
            sync_dir(&self.root)
        }

        pub(super) fn extract(&self, payload: &Payload<'_>) -> io::Result<()> {
            let stage_name = format!("{STAGE}{}-{}", payload.id, super::unique_suffix());
            let stage = self.root.join(&stage_name);
            create_private_dir(&stage)?;
            for directory in payload.directories() {
                create_private_dir(&stage.join(directory))?;
            }
            for item in &payload.files {
                let mode = if item.kind == Kind::Image {
                    0o700
                } else {
                    0o600
                };
                let mut file = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(mode)
                    .custom_flags(libc_nofollow())
                    .open(stage.join(&item.path))?;
                file.write_all(item.body)?;
            }
            // No per-file flush: every start verifies all bytes and a torn
            // copy after a power cut is moved aside and extracted again.
            self.verify(&stage_name, payload)?;
            publish(&self.root, &stage_name, &payload.id)?;
            sync_dir(&self.root)
        }
    }

    fn walk(
        dir: &Path,
        prefix: &str,
        files: &mut BTreeSet<String>,
        directories: &mut BTreeSet<String>,
    ) -> io::Result<()> {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let name: OsString = entry.file_name();
            let name = name
                .into_string()
                .map_err(|_| invalid("cached runtime entries changed"))?;
            let relative = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            let path = dir.join(&name);
            let kind = fs::symlink_metadata(&path)?.file_type();
            if kind.is_dir() {
                check_private_dir(&path)?;
                walk(&path, &relative, files, directories)?;
                directories.insert(relative);
            } else if kind.is_file() {
                files.insert(relative);
            } else {
                return Err(invalid("cached runtime entries changed"));
            }
        }
        Ok(())
    }

    fn remove(path: &Path) -> io::Result<()> {
        let metadata = fs::symlink_metadata(path)?;
        if metadata.is_dir() {
            fs::remove_dir_all(path)
        } else {
            fs::remove_file(path)
        }
    }

    fn publish(root: &Path, stage: &str, name: &str) -> io::Result<()> {
        let dir = File::open(root)?;
        rustix::fs::renameat_with(&dir, stage, &dir, name, rustix::fs::RenameFlags::NOREPLACE)
            .map_err(io::Error::from)
    }

    const fn libc_nofollow() -> i32 {
        rustix::fs::OFlags::NOFOLLOW.bits() as i32
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod native {
    use std::{
        collections::BTreeSet,
        ffi::c_void,
        fs::File,
        io::{self, Write},
        os::windows::{ffi::OsStrExt, io::FromRawHandle},
        path::{Path, PathBuf},
        ptr::null,
    };

    use nacre_host::windows::{
        files::{Directory, Name, ReaderShare},
        lease::{Lease as HostLease, Mode},
        security::{local_app_data_dir, with_owner_security},
    };
    use sha2::Digest;

    use super::{
        Installed, Kind, LOCK, Payload, STAGE, TRASH, digest_reader, executable_windows, invalid,
    };

    pub(super) struct Lease(#[allow(dead_code, reason = "held for its lock")] HostLease);

    pub(super) struct Store {
        root: Directory,
        path: PathBuf,
    }

    pub(super) fn cache_root() -> io::Result<PathBuf> {
        let base = local_app_data_dir()?;
        let nacre = base.join("nacre");
        open_or_create(&Directory::open(&base)?, "nacre")?;
        Ok(nacre.join("runtime"))
    }

    fn name(text: &str) -> io::Result<Name> {
        Name::text(text)
    }

    fn open_or_create(parent: &Directory, child: &str) -> io::Result<Directory> {
        let child = name(child)?;
        match parent.open_private_child(&child) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                match parent.create_private_child(&child) {
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                        parent.open_private_child(&child)
                    }
                    other => other,
                }
            }
            other => other,
        }
    }

    fn open_path(top: &Directory, relative: &str) -> io::Result<Directory> {
        let mut dir = top.clone();
        for part in relative.split('/') {
            dir = dir.open_private_child(&name(part)?)?;
        }
        Ok(dir)
    }

    fn split(path: &str) -> (&str, &str) {
        path.rsplit_once('/').unwrap_or(("", path))
    }

    impl Store {
        pub(super) fn open(root: &Path) -> io::Result<Self> {
            let parent = root.parent().ok_or(io::ErrorKind::InvalidInput)?;
            let leaf = root
                .file_name()
                .and_then(|leaf| leaf.to_str())
                .ok_or(io::ErrorKind::InvalidInput)?;
            let dir = open_or_create(&Directory::open(parent)?, leaf)?;
            Ok(Self {
                root: dir,
                path: root.to_owned(),
            })
        }

        pub(super) fn shared(&self, id: &str) -> io::Result<Lease> {
            HostLease::acquire(&self.root, &name(&format!("{LOCK}{id}"))?, Mode::Shared).map(Lease)
        }

        pub(super) fn try_exclusive(&self, id: &str) -> io::Result<Option<Lease>> {
            let lock = name(&format!("{LOCK}{id}"))?;
            Ok(HostLease::try_acquire(&self.root, &lock, Mode::Exclusive)?.map(Lease))
        }

        pub(super) fn installed(&self, payload: &Payload<'_>, lease: Lease) -> Installed {
            Installed {
                path: self.path.join(&payload.id),
                _lease: lease,
            }
        }

        pub(super) fn verify(&self, top: &str, payload: &Payload<'_>) -> io::Result<()> {
            let top = self.root.open_private_child(&name(top)?)?;
            let mut files = BTreeSet::new();
            let mut directories = BTreeSet::new();
            walk(&top, "", &mut files, &mut directories)?;
            let expected: BTreeSet<_> = payload.files.iter().map(|f| f.path.as_str()).collect();
            let expected_dirs: BTreeSet<_> = payload.directories().collect();
            if files
                .iter()
                .map(String::as_str)
                .ne(expected.iter().copied())
                || directories
                    .iter()
                    .map(String::as_str)
                    .ne(expected_dirs.iter().copied())
            {
                return Err(invalid("cached runtime entries changed"));
            }
            for item in &payload.files {
                let (parent, leaf) = split(&item.path);
                let dir = if parent.is_empty() {
                    top.clone()
                } else {
                    open_path(&top, parent)?
                };
                let leaf = name(leaf)?;
                let expected = item.body.len() as u64;
                let digest = match item.kind {
                    Kind::Image => {
                        let (file, _) = dir
                            .with_native_path(|path| executable_windows::pin(&dir, path, &leaf))?;
                        digest_reader(&file, expected)?
                    }
                    Kind::File => {
                        let file = dir.open_read(&leaf, ReaderShare::Pinned)?;
                        if file.stamp()?.length != expected {
                            return Err(invalid("cached runtime file changed"));
                        }
                        let mut hash = sha2::Sha256::new();
                        let mut buffer = vec![0; 1 << 16];
                        let mut offset = 0;
                        while offset < expected {
                            let count = (expected - offset).min(buffer.len() as u64) as usize;
                            file.io().read_exact_at(offset, &mut buffer[..count])?;
                            hash.update(&buffer[..count]);
                            offset += count as u64;
                        }
                        hash.finalize().into()
                    }
                };
                if digest != item.sha256 {
                    return Err(invalid("cached runtime file changed"));
                }
            }
            Ok(())
        }

        pub(super) fn clean(&self, id: &str) -> io::Result<()> {
            let (stage, trash) = (format!("{STAGE}{id}-"), format!("{TRASH}{id}-"));
            let mut stale = Vec::new();
            self.root.entries(|entry| {
                let text = entry.name.to_string_lossy();
                if text.starts_with(&stage) || text.starts_with(&trash) {
                    stale.push(entry.name);
                }
                Ok(())
            })?;
            for entry in stale {
                self.root
                    .with_native_path(|path| remove(&path.join(&entry)))?;
            }
            Ok(())
        }

        pub(super) fn discard(&self, top: &str) -> io::Result<()> {
            let Some(stamp) = self.root.probe(&name(top)?)? else {
                return Ok(());
            };
            let trash = format!("{TRASH}{top}-{}", super::unique_suffix());
            self.root
                .rename_matching_entry(&name(top)?, &name(&trash)?, stamp.identity)?;
            self.root
                .with_native_path(|path| remove(&path.join(&trash)))
        }

        pub(super) fn extract(&self, payload: &Payload<'_>) -> io::Result<()> {
            let stage_name = format!("{STAGE}{}-{}", payload.id, super::unique_suffix());
            let stage = self.root.create_private_child(&name(&stage_name)?)?;
            for directory in payload.directories() {
                let (parent, leaf) = split(directory);
                let dir = if parent.is_empty() {
                    stage.clone()
                } else {
                    open_path(&stage, parent)?
                };
                dir.create_private_child(&name(leaf)?)?;
            }
            for item in &payload.files {
                let (parent, leaf) = split(&item.path);
                let dir = if parent.is_empty() {
                    stage.clone()
                } else {
                    open_path(&stage, parent)?
                };
                let leaf = name(leaf)?;
                match item.kind {
                    Kind::Image => {
                        let mut file = dir.with_native_path(|path| {
                            create_image(&path.join(leaf.to_os_string()))
                        })?;
                        file.write_all(item.body)?;
                    }
                    Kind::File => {
                        let file = dir.create_file(&leaf)?;
                        file.io().write_all_at(0, item.body)?;
                    }
                }
            }
            // As on Unix, a torn copy fails the next verification instead.
            self.verify(&stage_name, payload)?;
            let identity = stage.identity();
            drop(stage);
            self.root
                .rename_matching_entry(&name(&stage_name)?, &name(&payload.id)?, identity)?;
            nacre_host::publish::sync_directory(&self.root)?;
            Ok(())
        }
    }

    fn walk(
        dir: &Directory,
        prefix: &str,
        files: &mut BTreeSet<String>,
        directories: &mut BTreeSet<String>,
    ) -> io::Result<()> {
        let mut entries = Vec::new();
        dir.entries(|entry| {
            if entry.reparse {
                return Err(invalid("cached runtime entries changed"));
            }
            entries.push(entry.name);
            Ok(())
        })?;
        for entry in entries {
            let text = entry
                .into_string()
                .map_err(|_| invalid("cached runtime entries changed"))?;
            let relative = if prefix.is_empty() {
                text.clone()
            } else {
                format!("{prefix}/{text}")
            };
            let leaf = name(&text)?;
            let stamp = dir.probe(&leaf)?.ok_or(io::ErrorKind::NotFound)?;
            if stamp.directory {
                let child = dir.open_private_child(&leaf)?;
                walk(&child, &relative, files, directories)?;
                directories.insert(relative);
            } else {
                files.insert(relative);
            }
        }
        Ok(())
    }

    fn remove(path: &Path) -> io::Result<()> {
        if std::fs::symlink_metadata(path)?.is_dir() {
            std::fs::remove_dir_all(path)
        } else {
            std::fs::remove_file(path)
        }
    }

    /// Create a new program or addon file with an owner-only DACL that
    /// allows the loader to map it, before the name is visible.
    fn create_image(path: &Path) -> io::Result<File> {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn CreateFileW(
                path: *const u16,
                access: u32,
                share: u32,
                security: *const c_void,
                creation: u32,
                flags: u32,
                template: *mut c_void,
            ) -> *mut c_void;
        }
        const OWNER_IMAGE_ACCESS: u32 = 0x0017_01bf;
        const CREATE_NEW: u32 = 1;
        const GENERIC_WRITE: u32 = 0x4000_0000;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
        if wide.contains(&0) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        wide.push(0);
        with_owner_security(OWNER_IMAGE_ACCESS, |security| {
            // SAFETY: the terminated path and the descriptor outlive the call.
            // CREATE_NEW never writes through an existing name.
            let handle = unsafe {
                CreateFileW(
                    wide.as_ptr(),
                    GENERIC_WRITE,
                    0,
                    std::ptr::from_ref(security).cast(),
                    CREATE_NEW,
                    FILE_FLAG_OPEN_REPARSE_POINT,
                    null::<c_void>().cast_mut(),
                )
            };
            if handle as isize == -1 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: CreateFileW returned a new handle that this File owns.
            Ok(unsafe { File::from_raw_handle(handle) })
        })
    }
}
