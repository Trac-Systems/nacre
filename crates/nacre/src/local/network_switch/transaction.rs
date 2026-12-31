//! The crash-safe move of a data root to the replacement network.
//!
//! Under the writer lock: stage the checked target inputs in the private
//! switch directory, create the exclusive sibling
//! `nacre-retired-<old-genesis>-<nonce>` beside the data root, and durably
//! publish a plan binding both IDs, the pins and every entry identity. Then
//! move the old inputs first and all other network state after them into
//! the sibling with no-replace renames, flushing both parents after each,
//! and publish the staged `initial-inputs` last. A restart finishes a plan
//! by matching each entry at its source or destination. Without a plan the
//! preparation is retried and the old installation is intact.

use std::{
    fs::File,
    io::{self, Write},
    os::unix::net::UnixStream,
    path::Path,
    time::Duration,
};

use rustix::{
    fs::{self, AtFlags, Dir, FileType, Mode, OFlags, RenameFlags, Stat},
    io::Errno,
};
use serde::{Deserialize, Serialize};

use crate::{failure::Failure, status::INITIAL_INPUTS};

use super::{
    super::{
        auth::{Auth, DataLock},
        connection,
        launcher::{Launcher, RootKind},
        manifest::schema::Code,
        obligations::Obligations,
        private, provision,
        roots::{MODEL_PUBLISHERS_FILE, Root},
    },
    MOVING, Record, SWITCH_DIR, Selection, assets, classify, hex, parse_hex,
};

const PLAN: &str = "plan.json";
const PREPARING: &str = "preparing.json";
const NOTICE: &str = "moved.json";
const BUNDLE_DIR: &str = "bundle";
const DOWNLOAD_DIR: &str = "download";
const MAX_PLAN_BYTES: u64 = 1 << 20;
/// The most entries a retired directory may list.
const MAX_ENTRIES: usize = 4096;
/// The most entries a switch purge may list: a staged catalog and its
/// tokenizer and definition files.
const MAX_STAGED_ENTRIES: usize = nacre_founding::bundle::MAX_CATALOG_OBJECTS as usize + 1024;
const DIR_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

/// Top-level entries that stay in place: wallet and node keys, host
/// approvals and grants, session policy and seeds, usage, archive read
/// grants, model publisher approvals and the local endpoint secrets.
const KEPT: &[&str] = &[
    "keys",
    "grants",
    "config",
    "private",
    "private-config",
    "sessions",
    "journal",
    "chat.key",
    "api.token",
    "archive-read-grants.json",
    MODEL_PUBLISHERS_FILE,
    SWITCH_DIR,
];

/// Directories that mix kept files with network state. The listed members
/// stay in place byte for byte; every other member moves individually.
/// The contributor loop's own status files stay too, so its writes while
/// the node is down never land in a moved path.
const MIXED: &[(&str, &[&str])] = &[
    ("sidecar", &["keys"]),
    (
        "mining-host",
        &["signer-v1.nbe", "signer-custody-v1.nbe", "enrolled-v1.json"],
    ),
    ("follow", &["peers.json", "relay.json"]),
    ("service", &["policy.json", "tab-keys", "tab-key-owners"]),
    (
        "training",
        &["policy.json", "profiles.json", "periods.json"],
    ),
    (
        "contributor",
        &[
            "source-policy.json",
            "control.json",
            "sources.json",
            "status.json",
            "history.jsonl",
        ],
    ),
];

/// The legacy flat definition entries, retired first on a flat root.
const FLAT_INPUTS: &[&str] = &[
    "genesis.nbe",
    "parameters.nbe",
    "objects",
    "tokenizer",
    "definition",
];

/// The local endpoint sockets a stopped node leaves behind, by directory
/// (empty for the data root) and name: its API socket and the sidecar's.
const ENDPOINTS: &[(&str, &str)] = &[("", "api.sock"), ("sidecar", "sidecar.sock")];
/// How long a connect to an endpoint may wait, as long as the node's own
/// check before it rebinds.
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Move {
    /// The mixed directory, or empty for a top-level entry.
    dir: String,
    name: String,
    id: [u64; 2],
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    version: u8,
    old: String,
    target: String,
    /// The release that wrote the plan. Only a label: the pins bind it.
    tag: String,
    bundle_sha256: String,
    inventory_sha256: String,
    sibling: String,
    sibling_id: [u64; 2],
    stage: String,
    stage_id: [u64; 2],
    moves: Vec<Move>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Notice {
    old: String,
    target: String,
    sibling: String,
}

fn busy() -> Failure {
    Failure::StatusRead {
        code: Code::Busy,
        message: MOVING,
        hint: String::new(),
    }
}

fn io_failure(error: io::Error) -> Failure {
    Failure::required_io(error, Code::Unavailable)
}

fn errno(error: Errno) -> io::Error {
    error.into()
}

#[allow(clippy::unnecessary_cast)] // Native device and inode widths vary by target.
fn ident(stat: &Stat) -> [u64; 2] {
    [stat.st_dev as u64, stat.st_ino as u64]
}

fn probe(dir: &File, name: &str) -> io::Result<Option<Stat>> {
    match fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => Ok(Some(stat)),
        Err(Errno::NOENT) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn changed() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "switch entry changed")
}

/// A directory or single-link regular file owned by this account. Links,
/// sockets and other kinds are refused; the stale endpoint sockets are
/// already gone. A `kept` entry must also have exactly the private mode,
/// 0700 for a directory and 0600 for a file, with no special bits; a
/// retired one moves into the private sibling as it is.
fn check_owned(stat: &Stat, kept: bool) -> io::Result<()> {
    let owner = nix::unistd::Uid::effective().as_raw();
    let kind = FileType::from_raw_mode(stat.st_mode);
    let (allowed, private) = match kind {
        FileType::Directory => (true, 0o700),
        FileType::RegularFile => (stat.st_nlink == 1, 0o600),
        _ => (false, 0),
    };
    if !allowed || stat.st_uid != owner || (kept && stat.st_mode & 0o7777 != private) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "switch entry is not owner-only",
        ));
    }
    Ok(())
}

fn open_dir_at(parent: &File, name: &str) -> io::Result<File> {
    let dir = File::from(fs::openat(parent, name, DIR_FLAGS, Mode::empty())?);
    let stat = fs::fstat(&dir)?;
    check_owned(&stat, true)?;
    Ok(dir)
}

/// A single-link socket owned by this account: the only endpoint entry
/// the switch may remove.
fn endpoint_socket(stat: &Stat) -> bool {
    FileType::from_raw_mode(stat.st_mode) == FileType::Socket
        && stat.st_nlink == 1
        && stat.st_uid == nix::unistd::Uid::effective().as_raw()
}

/// Whether nothing listens at `address`: a connect attempt to it is
/// refused, the check the node makes before it rebinds. A connection, a
/// timeout, an address over the native width or any other error is doubt.
fn refused(address: &Path) -> bool {
    let (sender, receiver) = std::sync::mpsc::channel();
    let target = address.to_owned();
    let spawned = std::thread::Builder::new()
        .name("nacre-switch-probe".into())
        .spawn(move || {
            let _ = sender.send(UnixStream::connect(&target));
        });
    spawned.is_ok()
        && connection::check_stale_socket(receiver.recv_timeout(PROBE_TIMEOUT).ok()).is_ok()
}

/// Remove the stale sockets at this node's own endpoints below the data
/// root at `path`. They never move into the sibling. The writer lock alone
/// proves nothing: an independent process of this account can listen
/// without it. So a socket goes only while it has one link, its address
/// names the same entry, a connect to it is refused, and its identity is
/// unchanged right before the unlink. Anything else at those names, and
/// any doubt, stays for the walk to refuse.
fn clear_endpoints(data: &File, path: &Path) -> io::Result<()> {
    for &(dir, name) in ENDPOINTS {
        let (parent, address) = if dir.is_empty() {
            (data.try_clone()?, path.join(name))
        } else {
            match probe(data, dir)? {
                Some(stat) if FileType::from_raw_mode(stat.st_mode) == FileType::Directory => {
                    (open_dir_at(data, dir)?, path.join(dir).join(name))
                }
                _ => continue,
            }
        };
        let Some(stat) = probe(&parent, name)? else {
            continue;
        };
        let same = |current: Option<Stat>| {
            current
                .is_some_and(|current| endpoint_socket(&current) && ident(&current) == ident(&stat))
        };
        let at_address = || fs::lstat(&address).ok();
        if !same(Some(stat)) || !same(at_address()) || !refused(&address) {
            continue;
        }
        if !same(at_address()) || !same(probe(&parent, name)?) {
            continue;
        }
        fs::unlinkat(&parent, name, AtFlags::empty())?;
        parent.sync_all()?;
    }
    Ok(())
}

fn names(dir: &File) -> io::Result<Vec<String>> {
    names_within(dir, MAX_ENTRIES)
}

fn names_within(dir: &File, limit: usize) -> io::Result<Vec<String>> {
    let mut out = Vec::new();
    for entry in Dir::read_from(dir)? {
        let entry = entry?;
        let name = entry.file_name().to_bytes();
        if matches!(name, b"." | b"..") {
            continue;
        }
        if out.len() == limit {
            return Err(io::Error::other("too many entries"));
        }
        out.push(std::str::from_utf8(name).map_err(|_| changed())?.to_owned());
    }
    out.sort_unstable();
    Ok(out)
}

/// Remove an entry this switch created in its own private directory.
fn purge(dir: &File, name: &str) -> io::Result<()> {
    let Some(stat) = probe(dir, name)? else {
        return Ok(());
    };
    if FileType::from_raw_mode(stat.st_mode) == FileType::Directory {
        let child = File::from(fs::openat(dir, name, DIR_FLAGS, Mode::empty())?);
        for member in names_within(&child, MAX_STAGED_ENTRIES)? {
            purge(&child, &member)?;
        }
        drop(child);
        fs::unlinkat(dir, name, AtFlags::REMOVEDIR)?;
    } else {
        fs::unlinkat(dir, name, AtFlags::empty())?;
    }
    Ok(())
}

/// Whether a preparation created `name` in the switch directory: its
/// marker, the download and bundle directories, a provisioning stage or
/// the temporary file of an interrupted durable write. Nothing else there
/// is the switch's to remove.
fn owned(name: &str) -> bool {
    let nonce = |text: &str| {
        text.len() == 16
            && text
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    };
    matches!(name, PREPARING | DOWNLOAD_DIR | BUNDLE_DIR)
        || name.strip_prefix(".nacre-provision-").is_some_and(nonce)
        || [PLAN, PREPARING, NOTICE].iter().any(|file| {
            name.strip_prefix('.')
                .and_then(|rest| rest.strip_prefix(file))
                .and_then(|rest| rest.strip_prefix('.'))
                .and_then(|rest| rest.strip_suffix(".tmp"))
                .is_some_and(nonce)
        })
}

/// Clear an unfinished preparation: only its own entries, the marker last.
/// An earlier notice and any unknown entry stay.
fn purge_preparation(switch: &Root) -> io::Result<()> {
    let dir = switch.launcher_dir();
    for name in names(dir)? {
        if owned(&name) && name != PREPARING {
            purge(dir, &name)?;
        }
    }
    purge(dir, PREPARING)?;
    dir.sync_all()
}

/// Whether the switch directory holds a plan or preparation entries.
fn leftovers(data: &Root) -> Result<bool, Failure> {
    match data.network_switch(false) {
        Ok(switch) => Ok(names(switch.launcher_dir())
            .map_err(Failure::input_io)?
            .iter()
            .any(|name| name == PLAN || owned(name))),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(Failure::input_io(error)),
    }
}

/// The plan of an interrupted move, if one is durable.
fn read_plan(data: &Root) -> Result<Option<Plan>, Failure> {
    let switch = match data.network_switch(false) {
        Ok(switch) => switch,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(Failure::input_io(error)),
    };
    let raw = match private::read(&switch, PLAN, MAX_PLAN_BYTES) {
        Ok(raw) => raw,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(Failure::input_io(error)),
    };
    serde_json::from_slice(&raw)
        .map(Some)
        .map_err(|_| Code::Unverified.into())
}

/// Refuse a normal open, status or stop while a switch runs or a moved
/// store waits for recovery. A plan blocks everything but a `starting`
/// foreground start that can take the lock and finish it. A preparation,
/// and a finished switch whose first run has not reached readiness, block
/// only while their writer holds the lock.
pub(in crate::local) fn gate(data: &Root, config: &Root, starting: bool) -> Result<(), Failure> {
    let switch = match data.network_switch(false) {
        Ok(switch) => switch,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err(busy()),
    };
    let present = |name| probe(switch.launcher_dir(), name).map(|stat| stat.is_some());
    let planned = present(PLAN).map_err(|_| busy())?;
    if planned && !starting {
        return Err(busy());
    }
    if planned || present(PREPARING).map_err(|_| busy())? || present(NOTICE).map_err(|_| busy())? {
        match Auth::lock_data_for_start(data, config) {
            Ok(lock) => drop(lock),
            Err(_) => return Err(busy()),
        }
    }
    Ok(())
}

/// The check of a caller that already holds the writer lock: a durable
/// plan blocks every open until a foreground start finishes it.
pub(in crate::local) fn held_gate(data: &Root) -> Result<(), Failure> {
    match read_plan(data) {
        Ok(None) => Ok(()),
        _ => Err(busy()),
    }
}

/// Whether the first successful run after a switch is still to report it.
pub(in crate::local) fn completion_notice(data: &Root) -> bool {
    data.network_switch(false)
        .is_ok_and(|switch| probe(switch.launcher_dir(), NOTICE).is_ok_and(|stat| stat.is_some()))
}

/// Retire the notice once the target reached normal readiness.
pub(in crate::local) fn take_completion_notice(data: &Root) -> io::Result<()> {
    let switch = data.network_switch(false)?;
    match private::remove(&switch, NOTICE) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

/// A source of the release pair other than the import root.
pub(super) trait Fetch {
    /// Write both assets under `dir`, or return `None` where delivery is
    /// not permitted or not possible.
    fn fetch(&self, record: &Record, dir: &Root) -> Result<Option<(File, File)>, Failure>;
}

/// No delivery beside the import root.
#[cfg(test)]
pub(super) struct NoFetch;

#[cfg(test)]
impl Fetch for NoFetch {
    fn fetch(&self, _: &Record, _: &Root) -> Result<Option<(File, File)>, Failure> {
        Ok(None)
    }
}

/// Run before the local foreground start reads the installed rules. Only
/// `node start` and `mining run` call this. The writer lock of a switch is
/// returned to pass into startup.
pub(in crate::local) fn before_open(launcher: &Launcher) -> Result<Option<DataLock>, Failure> {
    let record = super::Record::embedded()?;
    switch(launcher, &record, &assets::Release)
}

#[cfg(test)]
thread_local! {
    /// Stop the transaction at this boundary as a crash would.
    pub(super) static STOP_AT: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    static STEP: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

/// An interruption point. Tests stop here without any cleanup.
fn boundary() -> Result<(), Failure> {
    #[cfg(test)]
    {
        let step = STEP.get() + 1;
        STEP.set(step);
        if STOP_AT.get() == step {
            return Err(Failure::Interface(Code::Internal));
        }
    }
    Ok(())
}

#[cfg(test)]
pub(super) fn reset_steps() {
    STEP.set(0);
}

#[cfg(test)]
pub(super) fn steps() -> u32 {
    STEP.get()
}

pub(super) fn switch(
    launcher: &Launcher,
    record: &Record,
    fetch: &dyn Fetch,
) -> Result<Option<DataLock>, Failure> {
    let data = launcher.root(RootKind::Data)?;
    let path = launcher.data_path();
    if read_plan(data)?.is_none() {
        // An empty record maps nothing: no switch housekeeping at all.
        if record.replaced.is_empty() {
            return Ok(None);
        }
        if classify(data, path, record)? == Selection::Unchanged {
            if !leftovers(data)? {
                return Ok(None);
            }
            // Clear what an interrupted cleanup left behind, under the lock.
            // A plan published since the first read is finished first.
            let lock = Auth::lock_data_for_start(data, launcher.config())?;
            if read_plan(data)?.is_some() {
                return locked(launcher, record, fetch, lock);
            }
            if let Ok(switch) = data.network_switch(false) {
                purge_preparation(&switch).map_err(io_failure)?;
            }
            return Ok(None);
        }
    }
    let lock = Auth::lock_data_for_start(data, launcher.config())?;
    locked(launcher, record, fetch, lock)
}

/// The switch under the writer lock. The same lock passes into startup, so
/// the switch stays visible from the selection through readiness.
fn locked(
    launcher: &Launcher,
    record: &Record,
    fetch: &dyn Fetch,
    lock: DataLock,
) -> Result<Option<DataLock>, Failure> {
    let data = launcher.root(RootKind::Data)?;
    let path = launcher.data_path();
    data.check_writer_path(path)
        .map_err(|error| Failure::startup_io(error, Failure::DataRootDenied))?;
    if let Some(plan) = read_plan(data)? {
        let _ = writeln!(io::stderr().lock(), "{MOVING}");
        finish(launcher, data, record, &plan)?;
        return Ok(Some(lock));
    }
    let Selection::Replace { old, flat } = classify(data, path, record)? else {
        return Ok(None);
    };
    let _ = writeln!(io::stderr().lock(), "{MOVING}");
    // The marker is durable before the walk, so status and stop-check
    // answer busy while this writer holds the lock.
    let switch = data.network_switch(true).map_err(io_failure)?;
    purge_preparation(&switch).map_err(io_failure)?;
    private::replace_durable(&switch, PREPARING, b"{}\n").map_err(io_failure)?;
    let plan = match prepare(launcher, data, &switch, record, fetch, old, flat) {
        Ok(plan) => plan,
        Err(error) => {
            #[cfg(test)]
            if STOP_AT.get() != 0 && STOP_AT.get() <= STEP.get() {
                return Err(error);
            }
            // Preparation wrote only below the switch directory. Its own
            // entries go, and the directory only if nothing else is in it.
            let _ = purge_preparation(&switch);
            drop(switch);
            let _ = fs::unlinkat(data.launcher_dir(), SWITCH_DIR, AtFlags::REMOVEDIR);
            let _ = data.launcher_dir().sync_all();
            return Err(error);
        }
    };
    finish(launcher, data, record, &plan)?;
    Ok(Some(lock))
}

fn sibling_name(old: &nacre_codec::Hash, nonce: u64) -> String {
    format!("nacre-retired-{}-{nonce:016x}", hex(old))
}

/// The serialized plan, within the bound the recovery reader accepts.
fn plan_bytes(plan: &Plan) -> Result<Vec<u8>, Failure> {
    let raw = serde_json::to_vec(plan).map_err(|_| Code::Internal)?;
    if raw.len() as u64 > MAX_PLAN_BYTES {
        return Err(io_failure(io::Error::other("switch plan is too large")));
    }
    Ok(raw)
}

/// Walk the root, obtain, check and stage the target, then publish the
/// plan.
fn prepare(
    launcher: &Launcher,
    data: &Root,
    switch: &Root,
    record: &Record,
    fetch: &dyn Fetch,
    old: nacre_codec::Hash,
    flat: bool,
) -> Result<Plan, Failure> {
    let path = launcher.data_path();
    boundary()?;
    // The stopped node's stale endpoint sockets go first. Links, shared
    // modes, other sockets, a live or linked endpoint and substitutions
    // refuse before anything is fetched or written.
    clear_endpoints(data.launcher_dir(), path).map_err(io_failure)?;
    let moves = plan_moves(data.launcher_dir(), flat).map_err(io_failure)?;
    match Obligations::open_existing(data) {
        Ok(Some(obligations)) if obligations.has_pending() => return Err(busy()),
        Ok(_) => {}
        Err(code) => return Err(code.into()),
    }
    // The plan with the widest sibling, stage and identities these moves
    // can take must fit before anything is fetched.
    let widest = u64::MAX;
    let mut plan = Plan {
        version: 1,
        old: hex(&old),
        target: hex(&record.genesis),
        tag: record.tag.clone(),
        bundle_sha256: hex(&record.bundle_sha256),
        inventory_sha256: hex(&record.inventory_sha256),
        sibling: sibling_name(&old, widest),
        sibling_id: [widest; 2],
        stage: format!(".nacre-provision-{widest:016x}"),
        stage_id: [widest; 2],
        moves,
    };
    plan_bytes(&plan)?;
    let imported = match launcher.root(RootKind::Import) {
        Ok(import) => assets::from_import(import, record)?,
        Err(_) => None,
    };
    let mut pair = match imported {
        Some(pair) => pair,
        None => {
            let download = switch.create_dir(DOWNLOAD_DIR).map_err(io_failure)?;
            match fetch.fetch(record, &download)? {
                Some((bundle, inventory)) => assets::check_pair(bundle, inventory, record)?,
                None => return Err(Code::Unavailable.into()),
            }
        }
    };
    boundary()?;
    // The extracted bundle and the staged inputs each take about the
    // archive's size before anything moves.
    let free = fs::fstatvfs(data.launcher_dir())
        .map_err(errno)
        .map_err(io_failure)?;
    let available = u128::from(free.f_bavail) * u128::from(free.f_frsize.max(1));
    if available < 2 * u128::from(record.bundle_bytes) + (64 << 20) {
        return Err(Failure::CapacityShort);
    }
    let bundle = switch.create_dir(BUNDLE_DIR).map_err(io_failure)?;
    assets::extract(&mut pair, &bundle)?;
    drop(pair.bundle);
    boundary()?;
    let expect = nacre_founding::verify::Expectations {
        genesis: Some(record.genesis),
        revision: Some(record.source_revision),
    };
    let verified = nacre_founding::verify::verify_with(
        &path.join(SWITCH_DIR).join(BUNDLE_DIR),
        &pair.inventory,
        &expect,
    )
    .map_err(|_| Failure::Interface(Code::Unverified))?;
    // The target must belong to the record's own network.
    if verified.settings.network != record.network {
        return Err(Code::WrongBranch.into());
    }
    drop(verified);
    let stage = provision::build_stage(switch, &bundle, record.genesis)?;
    drop(bundle);
    boundary()?;

    // The sibling beside the data root, on the same volume.
    let (parent, data_name) = data_parent(path, data)?;
    let nonce = getrandom::u64()
        .map_err(private::random_io)
        .map_err(io_failure)?;
    let sibling_name = sibling_name(&old, nonce);
    if data_name == sibling_name {
        return Err(Failure::DataRootDenied);
    }
    fs::mkdirat(&parent, sibling_name.as_str(), Mode::RWXU)
        .map_err(errno)
        .map_err(io_failure)?;
    let sibling = open_dir_at(&parent, &sibling_name).map_err(io_failure)?;
    let sibling_stat = fs::fstat(&sibling).map_err(errno).map_err(io_failure)?;
    let data_stat = fs::fstat(data.launcher_dir())
        .map_err(errno)
        .map_err(io_failure)?;
    if sibling_stat.st_dev != data_stat.st_dev || sibling_stat.st_mode & 0o7777 != 0o700 {
        return Err(Failure::DataRootDenied);
    }
    for dir in plan
        .moves
        .iter()
        .map(|m| m.dir.as_str())
        .filter(|dir| !dir.is_empty())
    {
        match fs::mkdirat(&sibling, dir, Mode::RWXU) {
            Ok(()) | Err(Errno::EXIST) => {}
            Err(error) => return Err(io_failure(error.into())),
        }
    }
    sibling.sync_all().map_err(io_failure)?;
    parent.sync_all().map_err(io_failure)?;
    boundary()?;

    let stage_name = stage.name().to_owned();
    let stage_stat = probe(switch.launcher_dir(), &stage_name)
        .map_err(io_failure)?
        .ok_or_else(|| io_failure(changed()))?;
    plan.sibling = sibling_name;
    plan.sibling_id = ident(&sibling_stat);
    plan.stage = stage_name;
    plan.stage_id = ident(&stage_stat);
    // Recheck the approved path, every planned identity and the private
    // modes of what stays just before the plan becomes durable.
    data.check_writer_path(path)
        .map_err(|error| Failure::startup_io(error, Failure::DataRootDenied))?;
    for entry in &plan.moves {
        let source = source_dir(data.launcher_dir(), &entry.dir).map_err(io_failure)?;
        match probe(&source, &entry.name).map_err(io_failure)? {
            Some(stat) if ident(&stat) == entry.id => {}
            _ => return Err(io_failure(changed())),
        }
    }
    check_preserved(data.launcher_dir()).map_err(io_failure)?;
    switch.launcher_dir().sync_all().map_err(io_failure)?;
    let raw = plan_bytes(&plan)?;
    private::publish_new_durable(switch, PLAN, &raw).map_err(io_failure)?;
    // The plan owns the stage from here on.
    stage.disown();
    boundary()?;
    Ok(plan)
}

/// The directory holding the data root and its name there, bound to the
/// open data root by identity.
fn data_parent(path: &Path, data: &Root) -> Result<(File, String), Failure> {
    let denied = || Failure::DataRootDenied;
    let parent_path = path.parent().ok_or_else(denied)?;
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(denied)?
        .to_owned();
    let parent = File::from(
        fs::open(parent_path, DIR_FLAGS, Mode::empty()).map_err(|_| Failure::DataRootDenied)?,
    );
    let named = probe(&parent, &name)
        .map_err(|_| denied())?
        .ok_or_else(denied)?;
    let opened = fs::fstat(data.launcher_dir()).map_err(|_| denied())?;
    if ident(&named) != ident(&opened) {
        return Err(denied());
    }
    Ok((parent, name))
}

fn source_dir(data: &File, dir: &str) -> io::Result<File> {
    if dir.is_empty() {
        data.try_clone()
    } else {
        open_dir_at(data, dir)
    }
}

/// Every entry to retire: the old inputs first, then all other network
/// state. Mixed directories retire member by member.
fn plan_moves(data: &File, flat: bool) -> io::Result<Vec<Move>> {
    let top = names(data)?;
    let mut moves = Vec::new();
    let mut add = |dir: &str, name: &str, parent: &File| -> io::Result<()> {
        let stat = probe(parent, name)?.ok_or_else(changed)?;
        check_owned(&stat, false)?;
        moves.push(Move {
            dir: dir.to_owned(),
            name: name.to_owned(),
            id: ident(&stat),
        });
        Ok(())
    };
    let inputs: &[&str] = if flat { FLAT_INPUTS } else { &[INITIAL_INPUTS] };
    for &name in inputs {
        if top.iter().any(|entry| entry == name) {
            add("", name, data)?;
        }
    }
    for name in &top {
        if inputs.contains(&name.as_str()) || KEPT.contains(&name.as_str()) {
            continue;
        }
        if let Some((_, kept)) = MIXED.iter().find(|(dir, _)| dir == name) {
            let child = open_dir_at(data, name)?;
            for member in names(&child)? {
                if !kept.contains(&member.as_str()) && !pending_write(kept, &member) {
                    add(name, &member, &child)?;
                }
            }
        } else {
            add("", name, data)?;
        }
    }
    check_preserved(data)?;
    Ok(moves)
}

/// The temporary file `<name>.tmp-<pid>` that the contributor loop renames
/// over a kept name. It stays where its writer expects it.
fn pending_write(kept: &[&str], member: &str) -> bool {
    kept.iter().any(|name| {
        member
            .strip_prefix(name)
            .and_then(|rest| rest.strip_prefix(".tmp-"))
            .is_some_and(|pid| !pid.is_empty() && pid.bytes().all(|byte| byte.is_ascii_digit()))
    })
}

/// Kept entries must still be private and never links, down to the files
/// of kept directories, and so must the directories that mix them with
/// network state.
fn check_preserved(data: &File) -> io::Result<()> {
    for &name in KEPT.iter().filter(|&&name| name != SWITCH_DIR) {
        check_kept(data, name)?;
    }
    for (dir, kept) in MIXED {
        if probe(data, dir)?.is_some() {
            let child = open_dir_at(data, dir)?;
            for &name in *kept {
                if LOOP_STATUS.contains(&(*dir, name)) {
                    narrow_loop_status(&child, name)?;
                }
                check_kept(&child, name)?;
            }
        }
    }
    Ok(())
}

/// The contributor loop's own status files in their mixed directory. A
/// loop of an earlier release wrote them readable by group or others.
const LOOP_STATUS: &[(&str, &str)] = &[
    ("contributor", "status.json"),
    ("contributor", "history.jsonl"),
];

/// A regular single-link file owned by this account whose mode is the
/// private 0600 plus only group or other read bits.
fn loop_status_narrowable(stat: &Stat) -> bool {
    let mode = stat.st_mode & 0o7777;
    FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile
        && stat.st_nlink == 1
        && stat.st_uid == nix::unistd::Uid::effective().as_raw()
        && mode & !0o044 == 0o600
        && mode & 0o044 != 0
}

/// Narrow a loop status file to 0600 through its opened handle, never
/// following a link. Anything else is left as it is for the check.
fn narrow_loop_status(parent: &File, name: &str) -> io::Result<()> {
    match probe(parent, name)? {
        Some(stat) if loop_status_narrowable(&stat) => {
            let flags = OFlags::RDONLY
                .union(OFlags::NOFOLLOW)
                .union(OFlags::NONBLOCK)
                .union(OFlags::CLOEXEC);
            let file = match fs::openat(parent, name, flags, Mode::empty()) {
                Ok(fd) => File::from(fd),
                // Replaced or removed since the probe: the check decides.
                Err(Errno::NOENT | Errno::LOOP) => return Ok(()),
                Err(error) => return Err(error.into()),
            };
            let opened = fs::fstat(&file)?;
            if ident(&opened) == ident(&stat) && loop_status_narrowable(&opened) {
                fs::fchmod(&file, Mode::from_raw_mode(0o600))?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// A kept entry and, for a directory, every entry below it.
fn check_kept(parent: &File, name: &str) -> io::Result<()> {
    let Some(stat) = probe(parent, name)? else {
        return Ok(());
    };
    check_owned(&stat, true)?;
    if FileType::from_raw_mode(stat.st_mode) == FileType::Directory {
        let child = open_dir_at(parent, name)?;
        for member in names_within(&child, MAX_STAGED_ENTRIES)? {
            check_kept(&child, &member)?;
        }
    }
    Ok(())
}

/// Move one planned entry, or accept it already moved. Both or neither
/// present is ambiguous. A top-level `initial-inputs` source may already
/// hold the published target.
fn move_entry(data: &File, sibling: &File, entry: &Move, staged: [u64; 2]) -> io::Result<()> {
    let source = source_dir(data, &entry.dir)?;
    let dest = if entry.dir.is_empty() {
        sibling.try_clone()?
    } else {
        open_dir_at(sibling, &entry.dir)?
    };
    let at_source = probe(&source, &entry.name)?.map(|stat| ident(&stat));
    let at_dest = probe(&dest, &entry.name)?.map(|stat| ident(&stat));
    let republished =
        entry.dir.is_empty() && entry.name == INITIAL_INPUTS && at_source == Some(staged);
    match (at_source == Some(entry.id), at_dest == Some(entry.id)) {
        (true, false) if at_dest.is_none() => {
            fs::renameat_with(
                &source,
                entry.name.as_str(),
                &dest,
                entry.name.as_str(),
                RenameFlags::NOREPLACE,
            )?;
            source.sync_all()?;
            dest.sync_all()
        }
        (false, true) if at_source.is_none() || republished => Ok(()),
        _ => Err(changed()),
    }
}

/// Finish a durable plan: move what remains, publish the staged inputs,
/// reverify the installed target and commit.
fn finish(launcher: &Launcher, data: &Root, record: &Record, plan: &Plan) -> Result<(), Failure> {
    let unverified = || Failure::Interface(Code::Unverified);
    // The plan must bind this executable's own pins. Its tag is only a
    // label: a plan the previous release wrote for the same target, asset
    // pair and old network finishes here.
    if plan.version != 1
        || parse_hex(&plan.target) != Some(record.genesis)
        || parse_hex(&plan.bundle_sha256) != Some(record.bundle_sha256)
        || parse_hex(&plan.inventory_sha256) != Some(record.inventory_sha256)
        || !parse_hex(&plan.old).is_some_and(|old| record.replaced.contains(&old))
    {
        return Err(unverified());
    }
    let path = launcher.data_path();
    let (parent, _) = data_parent(path, data)?;
    let sibling = open_dir_at(&parent, &plan.sibling).map_err(io_failure)?;
    if ident(&fs::fstat(&sibling).map_err(errno).map_err(io_failure)?) != plan.sibling_id {
        return Err(unverified());
    }
    let switch = data.network_switch(false).map_err(io_failure)?;
    // What stays must still be private before anything more moves.
    check_preserved(data.launcher_dir()).map_err(io_failure)?;
    for entry in &plan.moves {
        move_entry(data.launcher_dir(), &sibling, entry, plan.stage_id).map_err(io_failure)?;
        boundary()?;
    }
    // Publish the staged inputs last.
    let at_stage = probe(switch.launcher_dir(), &plan.stage)
        .map_err(io_failure)?
        .map(|stat| ident(&stat));
    let at_inputs = probe(data.launcher_dir(), INITIAL_INPUTS)
        .map_err(io_failure)?
        .map(|stat| ident(&stat));
    match (
        at_stage == Some(plan.stage_id),
        at_inputs == Some(plan.stage_id),
    ) {
        (true, false) if at_inputs.is_none() => {
            fs::renameat_with(
                switch.launcher_dir(),
                plan.stage.as_str(),
                data.launcher_dir(),
                INITIAL_INPUTS,
                RenameFlags::NOREPLACE,
            )
            .map_err(errno)
            .map_err(io_failure)?;
            switch.launcher_dir().sync_all().map_err(io_failure)?;
            data.launcher_dir().sync_all().map_err(io_failure)?;
        }
        (false, true) if at_stage.is_none() => {}
        _ => return Err(unverified()),
    }
    boundary()?;
    let installed = crate::status::local_installed(data)?;
    if installed.bundle.genesis.hash() != record.genesis {
        return Err(Code::WrongBranch.into());
    }
    drop(installed);
    let notice = Notice {
        old: plan.old.clone(),
        target: plan.target.clone(),
        sibling: plan.sibling.clone(),
    };
    let raw = serde_json::to_vec(&notice).map_err(|_| Code::Internal)?;
    private::replace_durable(&switch, NOTICE, &raw).map_err(io_failure)?;
    boundary()?;
    // Completion is durable once the plan is gone.
    private::remove(&switch, PLAN).map_err(io_failure)?;
    boundary()?;
    purge_preparation(&switch).map_err(io_failure)?;
    Ok(())
}
