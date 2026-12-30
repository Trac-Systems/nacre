//! Starting on a replacement network (spec 13 §3.1).
//!
//! The executable embeds the record of the networks it replaces. Before any
//! store opens, the local foreground start decodes only the installed
//! Genesis. The current ID or an unrelated installation starts as before.
//! An ID the record lists moves the old network state into a private
//! same-volume sibling and installs the pinned target. Any other ID on the
//! record's network is refused untouched.
#![cfg_attr(
    windows,
    allow(
        dead_code,
        reason = "The Windows build selects the network but does not move it yet"
    )
)]

use std::io::{self, Read};

use nacre_codec::{Decode, Hash};
use nacre_rules::{GENESIS_BYTES, Genesis};
use serde::Deserialize;

use crate::{
    failure::Failure,
    status::{INITIAL_INPUTS, Objects},
};

use super::{
    auth::DataLock,
    launcher::{Launcher, RootKind},
    manifest::schema::Code,
    roots::Root,
};

#[cfg(unix)]
mod assets;
#[cfg(unix)]
mod transaction;

#[cfg(unix)]
pub(super) use transaction::{completion_notice, gate, held_gate, take_completion_notice};

/// The reserved private directory of a switch in the data root.
pub(super) const SWITCH_DIR: &str = ".nacre-switch";
/// The two release assets, in the import root and in the tagged release.
pub(super) const BUNDLE_ASSET: &str = "nacre-network-bundle";
pub(super) const INVENTORY_ASSET: &str = "nacre-network-bundle.inventory.json";

/// The refusal of an installation this release does not replace.
pub(super) const NOT_REPLACED: &str = "This release does not replace the network in this folder.";
/// Shown on stderr and in the dashboard launcher while a switch runs.
pub(super) const MOVING: &str = "Moving to the new network. Your keys and settings will stay here.";
/// `Status.warning` and Home on the first successful run after a switch.
pub(super) const MOVED: &str =
    "Moved to the new network. Your old chain is saved separately. Balances do not carry over.";

/// The embedded record, written by the release operator after founding.
static EMBEDDED: &[u8] = include_bytes!("../../../../packaging/replaced-networks.json");
const MAX_RECORD_BYTES: usize = 64 * 1024;
const MAX_REPLACED: usize = 256;
/// The release archive: the installer catalog bound and room for the
/// definition, tokenizer and USTAR headers.
pub(super) const MAX_BUNDLE_BYTES: u64 = nacre_founding::bundle::MAX_CATALOG_BYTES + (512 << 20);

/// The checked record of the networks this executable replaces.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Record {
    pub network: u32,
    pub tag: String,
    pub source_revision: Hash,
    pub genesis: Hash,
    pub bundle_bytes: u64,
    pub bundle_sha256: [u8; 32],
    pub inventory_bytes: u64,
    pub inventory_sha256: [u8; 32],
    pub replaced: Vec<Hash>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRecord {
    version: u64,
    network: u64,
    tag: String,
    source_revision: String,
    genesis: String,
    bundle_bytes: u64,
    bundle_sha256: String,
    inventory_bytes: u64,
    inventory_sha256: String,
    replaced: Vec<String>,
}

/// A full 64-digit lowercase hex hash.
pub(super) fn parse_hex(text: &str) -> Option<[u8; 32]> {
    let digits = text.as_bytes();
    if digits.len() != 64 {
        return None;
    }
    let nibble = |digit: u8| match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        _ => None,
    };
    let mut out = [0; 32];
    let (pairs, _) = digits.as_chunks::<2>();
    for (byte, pair) in out.iter_mut().zip(pairs) {
        *byte = (nibble(pair[0])? << 4) | nibble(pair[1])?;
    }
    Some(out)
}

pub(super) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(2 * bytes.len());
    for byte in bytes {
        write!(out, "{byte:02x}").expect("write to string");
    }
    out
}

/// `v<major>.<minor>.<patch>` in canonical decimal.
fn version_tag(tag: &str) -> bool {
    let Some(rest) = tag.strip_prefix('v') else {
        return false;
    };
    let parts: Vec<&str> = rest.split('.').collect();
    parts.len() == 3
        && parts.iter().all(|part| {
            !part.is_empty()
                && part.len() <= 9
                && part.bytes().all(|byte| byte.is_ascii_digit())
                && (part.len() == 1 || !part.starts_with('0'))
        })
}

impl Record {
    pub(super) fn parse(raw: &[u8]) -> Result<Self, &'static str> {
        if raw.len() > MAX_RECORD_BYTES {
            return Err("record is too large");
        }
        let raw: RawRecord = serde_json::from_slice(raw).map_err(|_| "record does not parse")?;
        if raw.version != 1 {
            return Err("record version");
        }
        if raw.network != 1 {
            return Err("record network");
        }
        if !version_tag(&raw.tag) {
            return Err("record tag");
        }
        let hash = |text: &str| parse_hex(text).ok_or("record hash");
        let genesis = hash(&raw.genesis)?;
        if raw.replaced.len() > MAX_REPLACED {
            return Err("record lists too many networks");
        }
        let mut replaced = Vec::with_capacity(raw.replaced.len());
        for source in &raw.replaced {
            let source = hash(source)?;
            if source == genesis {
                return Err("record maps its own genesis");
            }
            if replaced.contains(&source) {
                return Err("record repeats a network");
            }
            replaced.push(source);
        }
        if !replaced.is_empty()
            && (raw.bundle_bytes == 0
                || raw.bundle_bytes > MAX_BUNDLE_BYTES
                || raw.inventory_bytes == 0
                || raw.inventory_bytes > nacre_founding::bundle::MAX_INVENTORY_BYTES)
        {
            return Err("record lengths");
        }
        Ok(Self {
            network: 1,
            tag: raw.tag,
            source_revision: hash(&raw.source_revision)?,
            genesis,
            bundle_bytes: raw.bundle_bytes,
            bundle_sha256: hash(&raw.bundle_sha256)?,
            inventory_bytes: raw.inventory_bytes,
            inventory_sha256: hash(&raw.inventory_sha256)?,
            replaced,
        })
    }

    /// The record this executable carries. A malformed record fails the
    /// build's own tests; at run time it refuses every switch.
    pub(super) fn embedded() -> Result<Self, Failure> {
        Self::parse(EMBEDDED).map_err(|_| Code::Internal.into())
    }
}

/// What the installed Genesis asks of a start.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Selection {
    /// The current network, another network or no installation: start as
    /// before.
    Unchanged,
    /// A listed earlier network, in the installed or flat layout.
    Replace { old: Hash, flat: bool },
}

/// Set for the run that first starts on the target after a switch.
static MOVED_THIS_RUN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// `Status.warning` with the completion text leading on the first
/// successful run after a switch.
pub(super) fn moved_warning(warning: String) -> String {
    if !MOVED_THIS_RUN.load(std::sync::atomic::Ordering::Relaxed) {
        return warning;
    }
    if warning.is_empty() {
        MOVED.to_owned()
    } else {
        format!("{MOVED} {warning}")
    }
}

/// Normal readiness: the completion notice has been shown by this run and
/// later runs no longer report it.
pub(super) fn ready(data: &Root) {
    #[cfg(unix)]
    if MOVED_THIS_RUN.load(std::sync::atomic::Ordering::Relaxed) {
        let _ = take_completion_notice(data);
    }
    #[cfg(windows)]
    let _ = data;
}

/// The step of a foreground start before it reads the installed rules.
/// Only a local `node start` or `mining run` initiates or finishes a
/// switch; an inherited launch waits for one and never starts it. The
/// writer lock of a switch is returned for startup to keep.
pub(super) fn start(launcher: &Launcher, initiate: bool) -> Result<Option<DataLock>, Failure> {
    #[cfg(unix)]
    if initiate {
        let held = transaction::before_open(launcher)?;
        let data = launcher.root(RootKind::Data)?;
        if completion_notice(data) {
            MOVED_THIS_RUN.store(true, std::sync::atomic::Ordering::Relaxed);
        }
        return Ok(held);
    }
    let data = launcher.root(RootKind::Data)?;
    #[cfg(unix)]
    gate(data, launcher.config(), false)?;
    #[cfg(windows)]
    let _ = initiate;
    match classify(data, launcher.data_path(), &Record::embedded()?)? {
        Selection::Unchanged => Ok(None),
        // The Windows move is not available in this build.
        Selection::Replace { .. } => Err(Code::Unavailable.into()),
    }
}

pub(super) fn refusal() -> Failure {
    Failure::StatusRead {
        code: Code::WrongBranch,
        message: NOT_REPLACED,
        hint: String::new(),
    }
}

/// Read one installed `genesis.nbe` within its exact size, or nothing.
fn read_genesis(root: &Root, name: &str) -> Result<Option<Genesis>, Failure> {
    let file = match root.open_read(name) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(Failure::input_io(error)),
    };
    let mut raw = Vec::with_capacity(GENESIS_BYTES);
    file.take(GENESIS_BYTES as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(Failure::input_io)?;
    Genesis::decode_exact(&raw)
        .map(Some)
        .map_err(|_| Code::Unverified.into())
}

/// The installed Genesis of a data root and whether it is the flat legacy
/// layout. Both layouts at once are ambiguous and refused.
pub(super) fn installed_genesis(data: &Root) -> Result<Option<(Genesis, bool)>, Failure> {
    let installed = match data.open_dir(INITIAL_INPUTS) {
        Ok(inputs) => read_genesis(&inputs, "genesis.nbe")?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(Failure::input_io(error)),
    };
    let flat = read_genesis(data, "genesis.nbe")?;
    match (installed, flat) {
        (Some(_), Some(_)) => Err(Code::Unverified.into()),
        (Some(genesis), None) => Ok(Some((genesis, false))),
        (None, Some(genesis)) => Ok(Some((genesis, true))),
        (None, None) => Ok(None),
    }
}

/// Classify a data root against a record before any write. `archive` is
/// the path-based store location; its identity, if any, must agree.
pub(super) fn classify(
    data: &Root,
    archive: &std::path::Path,
    record: &Record,
) -> Result<Selection, Failure> {
    // An empty record maps nothing and reads nothing.
    if record.replaced.is_empty() {
        return Ok(Selection::Unchanged);
    }
    let Some((genesis, flat)) = installed_genesis(data)? else {
        return Ok(Selection::Unchanged);
    };
    let id = genesis.hash();
    // The mapping applies to its own release network only.
    if genesis.network.id() != record.network || id == record.genesis {
        return Ok(Selection::Unchanged);
    }
    match nacre_order::node::Coordinator::<Objects>::archive_rejections(archive, id) {
        Ok(_) => {}
        Err(nacre_order::node::Failure::WrongBranch) => return Err(Code::Unverified.into()),
        Err(error) => return Err(super::daemon::startup_failure(error)),
    }
    if record.replaced.contains(&id) {
        Ok(Selection::Replace { old: id, flat })
    } else {
        Err(refusal())
    }
}

#[cfg(test)]
mod tests;
