//! Redacted status rows a person sees: what was reported, what is at stake
//! and what it earned. Rows use the `TrainingReport` shape with route
//! `independent`. They carry no trigger, proof, salt, signed bytes or key
//! material; the node re-checks every public ID against its own branch.

use std::path::Path;

use nacre_codec::Decode;
use nacre_ledger::evidence::Target;
use serde_json::{Value, json};

use crate::{
    Error, Result,
    accounting::Usage,
    hex,
    journal::{Journal, Pair, Point, Tag},
    signer::OPEN_WINDOW,
    store,
};

pub const STATUS_FILE: &str = "status.jsonl";

fn at(network: u32, fork: u32, point: Point) -> Value {
    json!({
        "network": network,
        "fork": fork,
        "height": point.height.to_string(),
        "block_id": hex(&point.block),
    })
}

fn amount(value: Option<u128>) -> Value {
    value.map_or(Value::Null, |value| Value::String(value.to_string()))
}

fn disposition(outcome: Option<u8>) -> &'static str {
    match outcome {
        Some(0) => "negative",
        Some(1) => "first-win",
        Some(2) => "additional",
        Some(3) => "duplicate",
        _ => "pending",
    }
}

/// One row per pair with a candidate.
pub fn row(network: u32, fork: u32, id: &[u8; 32], pair: &Pair, usage: &Usage) -> Result<Value> {
    let candidate = pair
        .candidate
        .as_ref()
        .ok_or(Error::Invalid("status without candidate"))?;
    let target = Target::decode_exact(&candidate.target.decode()?)
        .map_err(|_| Error::Invalid("status target"))?;
    let commit = pair.step(Tag::Commit);
    let open = pair.step(Tag::Open);
    let reserved = usage.hold(id).map(|hold| hold.reserved);
    let commit_ok = commit.included.filter(|inclusion| inclusion.status == 0);
    let outcome = open
        .included
        .filter(|inclusion| inclusion.status == 0)
        .and_then(|inclusion| inclusion.outcome);
    let fees = [commit.included, open.included]
        .iter()
        .flatten()
        .map(|inclusion| inclusion.fee)
        .try_fold(0u128, u128::checked_add);
    let any_included = commit.included.is_some() || open.included.is_some();
    let (state, next, why) = match (&pair.plan, &pair.retired) {
        (_, Some(reason)) if outcome.is_none() => ("retired", "watch", reason.clone()),
        (None, _) => (
            "candidate",
            "commit",
            "Checking landed edits. A reproducible report is ready to reserve.".to_owned(),
        ),
        (Some(plan), _) => match (commit_ok, outcome) {
            (_, Some(_)) => (
                "settled",
                "none",
                "The report was opened and settled.".to_owned(),
            ),
            (Some(_), None) => (
                "reserved",
                "open",
                format!(
                    "Reservation confirmed. Open by block {}.",
                    plan.open_valid_until
                ),
            ),
            (None, None) if commit.exposed => (
                "sent",
                "reconcile",
                format!("Reservation sent for block {}.", plan.c),
            ),
            (None, None) => (
                "planned",
                "commit",
                format!("Reservation planned for block {}.", plan.c),
            ),
        },
    };
    let point = open
        .included
        .or(commit.included)
        .map(|inclusion| inclusion.at)
        .unwrap_or(candidate.at);
    let plan = pair.plan.as_ref();
    Ok(json!({
        "id": hex(id),
        "at": at(network, fork, point),
        "commit": hex(&target.commit),
        "landing": target.height.to_string(),
        "position": target.position.to_string(),
        "behavior": "prohibited-action",
        "route": "independent",
        "state": state,
        "reservation": commit.included.and(plan).map_or(Value::Null, |plan| hex(&plan.commit_id).into()),
        "filing": open.included.and(plan).map_or(Value::Null, |plan| hex(&plan.open_id).into()),
        "posted": commit_ok.map_or(Value::Null, |inclusion| inclusion.at.height.to_string().into()),
        "open_until": plan.map_or(Value::Null, |plan| plan.open_valid_until.to_string().into()),
        "expires": plan.map_or(Value::Null, |plan| (plan.c + OPEN_WINDOW + 1).to_string().into()),
        "principal": reserved.map_or(0, |amounts| amounts.principal).to_string(),
        "disposition": disposition(outcome),
        "fees": if any_included { amount(fees) } else { Value::Null },
        "direct": Value::Null,
        "topup": Value::Null,
        "funded": Value::Null,
        "outcome": outcome.map_or(Value::Null, Value::from),
        "why": why,
        "next": next,
    }))
}

/// All rows, ordered by stable local ID.
pub fn rows(network: u32, fork: u32, journal: &Journal, usage: &Usage) -> Result<Vec<Value>> {
    journal
        .state
        .pairs
        .iter()
        .filter(|(_, pair)| pair.candidate.is_some())
        .map(|(id, pair)| row(network, fork, id, pair, usage))
        .collect()
}

/// Replace the protected status file with the current rows.
pub fn write(state: &Path, rows: &[Value]) -> Result<()> {
    let mut bytes = Vec::new();
    for row in rows {
        serde_json::to_writer(&mut bytes, row).map_err(|_| Error::Invalid("status row"))?;
        bytes.push(b'\n');
    }
    store::replace_durable(state, STATUS_FILE, &bytes)
}
