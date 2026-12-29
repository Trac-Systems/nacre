//! The trusted boundary a `node/sync` request names (spec 12 §4 items 3–5;
//! spec 13 §2).
//!
//! A trusted local owner names the one checkpoint this node may trust. The
//! request names that exact imported Checkpoint, optionally with the
//! SnapshotIndex at its block. Both must describe finalized history that
//! this node replayed from genesis, with the complete lookback. Every
//! refusal happens at admission, before any job, debit or state change.

use std::io;

use nacre_codec::{Decode, Hash, MerkleFrontier, Reader};
use nacre_ledger::SettlementState;
use nacre_order::{
    Checkpoint,
    node::{ReadPin, Select, SnapshotIndex},
};

use super::super::{
    admit::{Check, Identity},
    branch::read_code,
    codec::{Value, decode_document},
    daemon::Node,
    manifest::schema::Code,
    objects::Reference,
    private,
    roots::Root,
};

/// The host-provisioned trust decision: `trust/checkpoint.json`.
const DIRECTORY: &str = "trust";
const FILE: &str = "checkpoint.json";
const FILE_BYTES: u64 = 8192;
const SHAPE: &str = "{version:U,source:Label,checkpoint:H}";
/// A SnapshotIndex carries its version, Net, height and block ID before
/// the State.
const INDEX_STATE: usize = 2 + 4 + 4 + 8 + 32;

/// Check the trust inputs of a `node/sync` request. A request without them
/// follows from the checked head as before.
pub(in crate::local) fn check<I>(node: &Node, check: &Check<'_, (), I>) -> Result<(), Code> {
    let checkpoint = check.input.get("checkpoint");
    let snapshot = check.input.get("snapshot");
    if checkpoint.is_none() && snapshot.is_none() {
        return Ok(());
    }
    let Identity::Scoped { invoking, .. } = check.identity else {
        return Err(Code::PermissionDenied);
    };
    let checkpoint = checkpoint
        .map(|value| Reference::from_value(value, "Checkpoint"))
        .transpose()?;
    let snapshot = snapshot
        .map(|value| Reference::from_value(value, "SnapshotIndex"))
        .transpose()?;
    // A snapshot inherits its trust from a named checkpoint (12 §4 item 4).
    let checkpoint = checkpoint.ok_or(Code::HumanActionRequired)?;
    named(&node.2, checkpoint.id())?;

    let read = |error: nacre_order::node::Failure| read_code(&error);
    let head = node.0.read(Select::Head).map_err(read)?;
    let objects = node.7.publisher();
    let bytes = |reference| {
        let mut raw = Vec::new();
        objects
            .resolve_import(invoking.principal, &head, reference)?
            .copy_to(&mut raw)?;
        Ok::<_, Code>(raw)
    };
    let checkpoint = Checkpoint::decode_exact(&bytes(checkpoint)?).map_err(|_| Code::Unverified)?;
    if checkpoint.height > head.finalized().map_err(read)?.height {
        return Err(Code::Unverified);
    }
    let boundary = node
        .0
        .read_on(head.snapshot(), Select::Height(checkpoint.height))
        .map_err(read)?;
    let at = boundary.at();
    if checkpoint.genesis != head.genesis().hash()
        || (checkpoint.network, checkpoint.fork, checkpoint.block_id)
            != (at.network, at.fork, at.block_id)
    {
        return Err(Code::WrongBranch);
    }
    // Every derived level is rebuilt from genesis (spec 12 §4), so the lookback
    // must start there and commit the exact checked ancestry.
    if checkpoint.lookback_start != 0 {
        return Err(Code::MissingData);
    }
    if checkpoint.chainwork != boundary.chainwork()
        || checkpoint.lookback_root != lookback_root(&boundary)?
    {
        return Err(Code::Unverified);
    }
    if let Some(snapshot) = snapshot {
        matching_snapshot(&boundary, &bytes(snapshot)?)?;
    }
    Ok(())
}

/// The trusted local owner's decision names exactly this checkpoint.
fn named(data: &Root, checkpoint: Hash) -> Result<(), Code> {
    let absent = |error: &io::Error| error.kind() == io::ErrorKind::NotFound;
    let directory = match data.open_dir(DIRECTORY) {
        Ok(directory) => directory,
        Err(error) if absent(&error) => return Err(Code::HumanActionRequired),
        Err(_) => return Err(Code::Unverified),
    };
    private::check_private_dir(&directory).map_err(|_| Code::Unverified)?;
    let raw = match private::read(&directory, FILE, FILE_BYTES) {
        Ok(raw) => raw,
        Err(error) if absent(&error) => return Err(Code::HumanActionRequired),
        Err(_) => return Err(Code::Unverified),
    };
    let decision = decode_document(&raw, SHAPE).map_err(|_| Code::Unverified)?;
    if decision.get("version") != Some(&Value::Integer(1)) {
        return Err(Code::Unverified);
    }
    let named = decision
        .get("checkpoint")
        .and_then(Value::as_str)
        .ok_or(Code::Unverified)?;
    if named != blake3::Hash::from_bytes(checkpoint).to_hex().as_str() {
        return Err(Code::HumanActionRequired);
    }
    Ok(())
}

/// The ordered root of (height, block ID) from genesis through `boundary`,
/// as 06 Checkpoint commits it.
fn lookback_root<D>(boundary: &ReadPin<'_, D>) -> Result<Hash, Code> {
    let mut frontier = MerkleFrontier::new();
    for height in 0..=boundary.at().height {
        let id = boundary
            .ancestor(height)
            .map_err(|error| read_code(&error))?
            .block_id;
        let mut leaf = [0; 40];
        leaf[..8].copy_from_slice(&height.to_le_bytes());
        leaf[8..].copy_from_slice(&id);
        frontier.push(&leaf).map_err(|_| Code::Internal)?;
    }
    Ok(frontier.root())
}

/// The index names the boundary's release and carries its checked State and
/// rules. Its parts are not imported: this node already holds that state.
fn matching_snapshot<D>(boundary: &ReadPin<'_, D>, raw: &[u8]) -> Result<(), Code> {
    let index = SnapshotIndex::read(raw).map_err(|_| Code::Unverified)?;
    if index.release() != boundary.release() {
        return Err(Code::WrongBranch);
    }
    let mut reader = Reader::new(raw.get(INDEX_STATE..).ok_or(Code::Unverified)?);
    let state = SettlementState::decode(&mut reader).map_err(|_| Code::Unverified)?;
    let _model = Hash::decode(&mut reader).map_err(|_| Code::Unverified)?;
    let rules = Hash::decode(&mut reader).map_err(|_| Code::Unverified)?;
    let (expected_state, expected_rules) = boundary.header().map_or_else(
        || {
            let genesis = boundary.genesis();
            (genesis.initial_state, genesis.rules)
        },
        |header| (header.state, header.rules),
    );
    if state.hash() != expected_state || rules != expected_rules {
        return Err(Code::Unverified);
    }
    Ok(())
}
