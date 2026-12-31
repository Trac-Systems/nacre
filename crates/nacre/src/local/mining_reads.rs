//! Grant and candidate display at a checked parent.

use std::time::Instant;

use nacre_codec::{Encode, Hash};
use nacre_order::node::{
    At, BranchSnapshot, HistoryKind, MiningActivity, MiningObservation, ReadPin, Select,
};
use nacre_rules::grants::GrantExposure;

use super::{
    branch::{at_value, read_code},
    codec::{OperationCodec, Value},
    daemon::{Node, object},
    host_state::{self, Activity},
    manifest::schema::Code,
    registry::Start,
};

pub(super) const STATUS: &str = "work/mining-status";
pub(super) const EXPOSURE: &str = "work/mining-exposure";
pub(super) const TEMPLATES: &str = "work/mining-templates";

pub(super) fn status(call: Start<'_>) -> Result<Value, Code> {
    let (node, intent, input) = call.into_parts::<Node>()?;
    let intent = intent.read()?;
    let payout = payout(&input)?;
    status_at(node, intent.branch, intent.at, payout)
}

/// The dashboard can follow a foreground miner even when its key is elsewhere.
/// A stopped runner leaves a snapshot on disk, including its old payout. A
/// miner that finds blocks quickly can replace it during a read, which one
/// more read settles.
pub(super) fn live_payout(node: &Node) -> Result<Option<Hash>, Code> {
    let host = match host_state::read(&node.2) {
        Err(host_state::ReadFailure::Replaced) => host_state::read(&node.2),
        read => read,
    };
    Ok(host
        .map_err(host_read_code)?
        .filter(|host| !matches!(host.activity, Activity::Stopped))
        .map(|host| host.payout))
}

/// MiningStatus for `payout` at a checked At, from the host publication.
/// The foreground `mining run` reports the same record at its head.
pub(super) fn status_at(
    node: &Node,
    branch: BranchSnapshot,
    at: At,
    payout: Hash,
) -> Result<Value, Code> {
    let pin = node
        .0
        .read_on(branch, Select::At(at))
        .map_err(|error| read_code(&error))?;
    let host = host_state::read(&node.2)
        .map_err(host_read_code)?
        .filter(|host| host.payout == payout);
    let activity = host.map_or(Activity::Stopped, |host| host.activity);
    // A waiting miner holds all work. It reads as inactive with its reason.
    let waiting = match activity {
        Activity::IdleWarning(warning) => warning.waits().then_some(warning),
        _ => None,
    };
    let observation = host.map(|host| MiningObservation {
        payout,
        configured: host.configured,
        activity: match activity {
            Activity::Stopped => MiningActivity::Stopped,
            _ if waiting.is_some() => MiningActivity::Stopped,
            _ => MiningActivity::Idle,
        },
    });
    let summary = pin
        .mining_summary(payout, observation.as_ref())
        .map_err(|error| read_code(&error))?;
    let (candidate, warning) = match activity {
        Activity::Candidate(candidate)
            if candidate.parent == at.block_id && candidate.revision == Some(branch.revision) =>
        {
            (
                Some(candidate),
                summary
                    .warning
                    .or(candidate.warning.map(|warning| warning.label())),
            )
        }
        Activity::Candidate(_) => (None, Some("stale-template")),
        Activity::IdleWarning(warning) if warning.waits() => (None, Some(warning.label())),
        Activity::IdleWarning(warning) => (None, summary.warning.or(Some(warning.label()))),
        _ => (None, summary.warning),
    };
    let grant = summary.grant;
    let authority = authority(&pin, payout, grant.configured)?;
    let mode = candidate.map_or("idle", |candidate| candidate.mode.label());
    let (rate, stale) = if host.is_some() {
        node.22.values(Instant::now())
    } else {
        (None, 0)
    };
    // The last search still ends after its parent was replaced. Its rate
    // says nothing about work on this block.
    let replaced = matches!(activity, Activity::Candidate(_)) && candidate.is_none();
    // The chain keeps this count, so it outlives a restart and a stopped
    // miner. The rate and the stale work are for the current run only.
    let won = pin.paid_blocks(payout).map_err(|error| read_code(&error))?;
    Ok(object([
        ("at", at_value(at)),
        ("payout", hash(payout)),
        (
            "active",
            Value::Bool(summary.candidate.active == Some(true)),
        ),
        ("configured", grant.configured.map_or(Value::Null, hash)),
        ("grant", grant.current.map_or(Value::Null, hash)),
        ("authority", authority),
        ("limit", number(grant.limit)),
        ("free", number(grant.free)),
        ("locked", number(grant.locked)),
        ("lost", number(grant.lost)),
        ("remaining_risk", number(grant.remaining_risk)),
        (
            "usable_bond",
            number(candidate.map_or(0, |candidate| candidate.usable_bond)),
        ),
        (
            "last_closed",
            grant.last_closed.map_or(Value::Null, |row| risk(at, row)),
        ),
        (
            "template",
            candidate.map_or(Value::Null, |candidate| hash(candidate.template)),
        ),
        ("mode", Value::String(mode.into())),
        (
            "required",
            number(candidate.map_or(0, |candidate| candidate.required)),
        ),
        (
            "bond",
            number(candidate.map_or(0, |candidate| candidate.bond)),
        ),
        (
            "return_height",
            candidate
                .and_then(|candidate| candidate.return_height)
                .map_or(Value::Null, number),
        ),
        ("warning", Value::String(warning.unwrap_or_default().into())),
        (
            "hash_rate",
            if matches!(activity, Activity::Stopped) || waiting.is_some() || replaced {
                Value::Null
            } else {
                rate.map_or(Value::Null, number)
            },
        ),
        ("blocks_won", number(won)),
        ("stale_work", number(stale)),
    ]))
}

fn authority<D>(
    pin: &ReadPin<'_, D>,
    payout: Hash,
    configured: Option<Hash>,
) -> Result<Value, Code> {
    let Some(configured) = configured else {
        return Ok(Value::Null);
    };
    let Some(entry) = pin
        .ledger()
        .ledger()
        .mining_grant(payout)
        .map_err(|_| Code::Unverified)?
        .filter(|entry| entry.id == configured)
    else {
        return Ok(Value::Null);
    };
    let setup = pin
        .history_matches(configured)
        .iter()
        .find(|hit| hit.kind == HistoryKind::Tx)
        .ok_or(Code::MissingData)?;
    let setup = pin
        .history_transaction(setup.height, setup.index)
        .map_err(|error| read_code(&error))?;
    let fee = setup
        .receipt
        .fee_burned
        .checked_add(setup.receipt.tip)
        .ok_or(Code::Unverified)?;
    let terms =
        nacre_ledger::SettlementParameters::from_checked_table(&pin.parameters().encode_to_vec())
            .map_err(|_| Code::Unverified)?
            .mining;
    let bond_lock = terms.grant_return(0).map_err(|_| Code::Unverified)?;
    Ok(object([
        (
            "key_fingerprint",
            hash(crate::mining::grant::fingerprint(&entry.key)),
        ),
        ("storage_deposit", number(entry.deposit)),
        ("setup_fee", number(fee)),
        ("bond_lock_blocks", number(bond_lock)),
        ("award_maturity", number(terms.maturity)),
    ]))
}

pub(super) fn templates(call: Start<'_>) -> Result<Value, Code> {
    let (node, intent, input) = call.into_parts::<Node>()?;
    let intent = intent.read()?;
    let payout = payout(&input)?;
    let pin = node
        .0
        .read_on(intent.branch, Select::At(intent.at))
        .map_err(|error| intent.execution_error(&error))?;
    let history = host_state::history(&node.2).map_err(host_read_code)?;
    let truncated = history.first().is_some_and(|first| first.job > 1);
    let items = history
        .into_iter()
        .filter(|row| row.payout == payout)
        .map(|row| template(&pin, row))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(object([
        ("at", at_value(intent.at)),
        ("payout", hash(payout)),
        ("truncated", Value::Bool(truncated)),
        ("items", Value::Array(items)),
    ]))
}

fn template<D>(pin: &ReadPin<'_, D>, row: host_state::Recorded) -> Result<Value, Code> {
    let (network, fork, height, block_id) = row.parent;
    let parent = At {
        network,
        fork,
        height,
        block_id,
    };
    let direct = |height| pin.ancestor(height).map_err(|error| read_code(&error));
    let selected_parent = height <= pin.at().height && direct(height)? == parent;
    let state = match row.mined {
        Some(mined) => {
            let child = height.checked_add(1).ok_or(Code::Unverified)?;
            if child <= pin.at().height && direct(child)?.block_id == mined {
                "selected"
            } else {
                "reversed"
            }
        }
        None if selected_parent && height == pin.at().height => "unmined",
        None if selected_parent => "superseded",
        None => "abandoned",
    };
    let forfeited = state == "reversed";
    Ok(object([
        ("job", number(row.job)),
        ("parent", at_value(parent)),
        ("payout", hash(row.payout)),
        ("grant", row.grant.map_or(Value::Null, hash)),
        ("template", hash(row.template)),
        ("mode", Value::String(row.mode.label().into())),
        ("block_pay", number(row.block_pay)),
        ("gross", number(row.gross)),
        ("cut", number(row.cut)),
        ("authors", number(row.authors)),
        ("tips", number(row.tips)),
        ("producer_award", number(row.producer_award)),
        ("award_unlock", number(row.award_unlock)),
        ("exposure", number(row.exposure)),
        ("required", number(row.required)),
        ("bond", number(row.bond)),
        ("parent_free", row.free.0.map_or(Value::Null, number)),
        ("post_tx_free", row.free.1.map_or(Value::Null, number)),
        ("bond_return", row.bond_return.map_or(Value::Null, number)),
        (
            "warning",
            Value::String(row.warning.map_or("", |warning| warning.label()).into()),
        ),
        ("mined", row.mined.map_or(Value::Null, hash)),
        ("state", Value::String(state.into())),
        (
            "forfeited_producer_award",
            number(if forfeited { row.producer_award } else { 0 }),
        ),
        (
            "forfeited_author_pool",
            number(if forfeited { row.authors } else { 0 }),
        ),
    ]))
}

pub(super) fn exposure(call: Start<'_>) -> Result<Value, Code> {
    let (node, intent, input) = call.into_parts::<Node>()?;
    let intent = intent.read()?;
    let payout = payout(&input)?;
    let codec = OperationCodec::new(EXPOSURE)?;
    let pin = node
        .0
        .read_on(intent.branch, Select::At(intent.at))
        .map_err(|error| intent.execution_error(&error))?;
    let page = node.1.page_keyed(
        &intent.principal,
        &codec,
        &input,
        (intent.branch, intent.at),
        |limit, after| {
            let page = pin
                .mining_exposure(payout, limit, after)
                .map_err(|error| intent.execution_error(&error))?;
            Ok((
                page.items
                    .into_iter()
                    .map(|row| risk(intent.at, row))
                    .collect(),
                page.next_cursor.map(|cursor| cursor.position()),
            ))
        },
    )?;
    Ok(page.into_value())
}

fn host_read_code(error: host_state::ReadFailure) -> Code {
    match error {
        host_state::ReadFailure::Replaced => Code::MissingData,
        host_state::ReadFailure::Io(_) => Code::Unverified,
    }
}

fn payout(input: &Value) -> Result<Hash, Code> {
    parse_hash(input.get("payout").ok_or(Code::InvalidArgument)?)
}

fn parse_hash(value: &Value) -> Result<Hash, Code> {
    let hex = value.as_str().ok_or(Code::InvalidArgument)?;
    blake3::Hash::from_hex(hex)
        .map(|hash| *hash.as_bytes())
        .map_err(|_| Code::InvalidArgument)
}

fn risk(at: At, row: GrantExposure) -> Value {
    object([
        ("at", at_value(at)),
        ("grant", hash(row.id)),
        ("limit", number(row.limit)),
        ("lost", number(row.lost)),
        ("closed", row.closed.map_or(Value::Null, number)),
        ("pinned", Value::Bool(row.pinned)),
        ("returned", number(row.returned)),
        ("rollback_risk", number(row.rollback_risk)),
    ])
}

fn hash(bytes: Hash) -> Value {
    Value::String(blake3::Hash::from_bytes(bytes).to_hex().to_string())
}

fn number(value: impl ToString) -> Value {
    Value::String(value.to_string())
}
