//! The live handle and its principal's checked wallet allowances.

use nacre_order::node::Select;

use super::{AssetId, Code, Hash, Journal, Limits, Net, Session, journal_error};
use crate::local::{
    branch::{at_value, hash},
    codec::Value,
    daemon::{Node, object},
    grants::number,
    head::ReadIntent,
    registry::Start,
    units::WorkHeight,
};

pub(in crate::local) const STATUS: &str = "wallet/session-status";

pub(in crate::local) fn start(call: Start<'_>) -> Result<Value, Code> {
    let (node, intent, input, control) = call.into_parts_with_control::<Node>()?;
    let grant = control.grant_status.ok_or(Code::Internal)?;
    let read = intent.read()?;
    let net = Net::new(read.at.network, read.at.fork).map_err(|_| Code::Unverified)?;
    let requested = input.get("session").map(selector).transpose()?;
    let mut approved = Vec::new();
    let mut budget = None;
    let pin = node
        .0
        .read_on(read.branch, Select::At(read.at))
        .map_err(|error| read.execution_error(&error))?;
    for row in node
        .20
        .policy()?
        .into_iter()
        .filter(|row| row.matches(net) && row.principal == read.principal)
    {
        let session = Session {
            account: row.account,
            key_id: row.key_id,
        };
        if crate::local::training_keys::install::is_managed(
            &node.2,
            session.account,
            session.key_id,
        )? && !matches!(
            crate::local::training_keys::install::managed(
                node,
                &pin,
                &read.principal,
                session.account,
                session.key_id,
                true
            ),
            Ok(Some(_))
        ) {
            continue;
        }
        approved.push((session.account, session.key_id));
        if requested == Some(session) {
            budget = Some(row.limits()?);
        }
    }
    let session = match requested {
        Some(session) => wallet_status(
            node,
            read,
            session,
            &budget.ok_or(Code::PermissionDenied)?,
            control.journal,
        )?,
        None => Value::Null,
    };
    approved.sort_unstable();
    Ok(object([
        ("grant", grant),
        (
            "approved_sessions",
            Value::Array(
                approved
                    .into_iter()
                    .map(|(account, key_id)| {
                        object([
                            ("account", wire_hash(account)),
                            ("key_id", Value::Integer(key_id.into())),
                        ])
                    })
                    .collect(),
            ),
        ),
        ("session", session),
    ]))
}

fn selector(value: &Value) -> Result<Session, Code> {
    Ok(Session {
        account: hash(value, "account")?,
        key_id: number(value, "key_id")?,
    })
}

fn wallet_status(
    node: &Node,
    read: &ReadIntent,
    Session { account, key_id }: Session,
    limits: &Limits,
    journal: &Journal,
) -> Result<Value, Code> {
    let used = journal.usage(limits.grant).map_err(journal_error)?;
    let pin = node
        .0
        .read_on(read.branch, Select::At(read.at))
        .map_err(|error| read.execution_error(&error))?;
    let ledger = pin.ledger().ledger();
    let body = ledger
        .account(account)
        .map_err(|_| Code::Unverified)?
        .ok_or(Code::NotFound)?;
    let entry = ledger
        .session(account, key_id)
        .map_err(|_| Code::Unverified)?
        .ok_or(Code::NotFound)?;
    let next = read.at.height.checked_add(1).ok_or(Code::LimitExceeded)?;
    let expiry = limits.expiry.ok_or(Code::Internal)?;
    let active = body.auth.is_some()
        && body.auth_epoch == entry.epoch
        && expiry.permits(WorkHeight::new(read.at.height))
        && next < entry.grant.expiry_height;
    let caps = &limits.caps;
    let remaining = |cap: u128, used: u128| if active { cap.saturating_sub(used) } else { 0 };
    let mut assets = Vec::new();
    for limit in entry.grant.max_per_day.as_slice() {
        let chain_remaining = if active {
            entry
                .remaining(next, limit.asset)
                .map_err(|_| Code::Unverified)?
        } else {
            0
        };
        let id = AssetId::new(limit.asset);
        let grant_limit = id.map(|id| caps.amounts.asset(id).units());
        let grant_remaining = id
            .zip(grant_limit)
            .map(|(id, cap)| remaining(cap, used.amounts.asset(id).units()));
        assets.push(object([
            ("asset", wire_hash(limit.asset)),
            ("period_limit", decimal(limit.limit)),
            ("period_remaining", decimal(chain_remaining)),
            ("grant_limit", grant_limit.map_or(Value::Null, decimal)),
            (
                "grant_remaining",
                grant_remaining.map_or(Value::Null, decimal),
            ),
        ]));
    }
    let fee_cap = caps.amounts.fees.get();
    let spend_cap = caps.amounts.spend.get();
    let queued_lanes = super::super::human_tx::payment_lanes(&node.2, &pin, account, body.lanes)?;
    Ok(object([
        ("at", at_value(read.at)),
        ("account", wire_hash(account)),
        ("key_id", Value::Integer(key_id.into())),
        (
            "session_key_next_id",
            Value::Integer(body.session_key_next_id.into()),
        ),
        ("lane", Value::Integer(entry.grant.lane.into())),
        (
            "lanes",
            Value::Array(body.lanes.into_iter().map(decimal).collect()),
        ),
        (
            "queued_lanes",
            Value::Array(queued_lanes.into_iter().map(decimal).collect()),
        ),
        ("actions", decimal(entry.grant.actions)),
        (
            "recipients",
            entry.grant.recipients.map_or(Value::Null, |recipients| {
                Value::Array(
                    recipients
                        .as_slice()
                        .iter()
                        .copied()
                        .map(wire_hash)
                        .collect(),
                )
            }),
        ),
        ("chain_expiry", decimal(entry.grant.expiry_height)),
        ("budget_expiry", decimal(expiry.0.get())),
        ("active", Value::Bool(active)),
        ("period_blocks", Value::Integer(144)),
        ("assets", Value::Array(assets)),
        ("fee_cap", decimal(fee_cap)),
        (
            "fee_remaining",
            decimal(remaining(fee_cap, used.amounts.fees.get())),
        ),
        ("spend_cap", decimal(spend_cap)),
        (
            "spend_remaining",
            decimal(remaining(spend_cap, used.amounts.spend.get())),
        ),
        ("requests", Value::Integer(caps.requests.into())),
        (
            "requests_remaining",
            Value::Integer(if active {
                caps.requests.saturating_sub(used.requests).into()
            } else {
                0
            }),
        ),
    ]))
}

fn wire_hash(hash: Hash) -> Value {
    Value::String(blake3::Hash::from_bytes(hash).to_hex().to_string())
}

fn decimal(number: impl ToString) -> Value {
    Value::String(number.to_string())
}
