//! Balance proofs and accounting entries from a pinned, executed ancestry.

use std::collections::BTreeMap;

use nacre_codec::{Encode, Hash};
use nacre_ledger::{AssetKind, Ledger, LedgerKey, LedgerLeaf, WalletEvent, WalletKind};
use nacre_order::node::{At, Failure, Select};
use nacre_state::AuthenticatedHeader;

use super::{
    branch::{at_value, hash},
    codec::{OperationCodec, Value},
    daemon::Node,
    manifest::schema::Code,
    objects::{BALANCE_PROOF, Reference},
    page::Page,
    registry::Start,
};

type Result<T> = std::result::Result<T, Code>;
const NACRE: Hash = [0; 32];

fn hex(id: Hash) -> Value {
    Value::String(blake3::Hash::from_bytes(id).to_hex().to_string())
}

fn decimal(amount: u128) -> Value {
    Value::String(amount.to_string())
}

pub(in crate::local) fn balance(call: Start<'_>) -> Result<Value> {
    let (node, intent, input) = call.into_parts::<Node>()?;
    let intent = intent.read()?;
    let pin = node
        .0
        .read_on(intent.branch, Select::At(intent.at))
        .map_err(|error| intent.execution_error(&error))?;
    let account = hash(&input, "account")?;
    let asset = hash(&input, "asset")?;
    let settled = pin.ledger();
    let ledger = settled.ledger();

    let (key, immature) = if asset == NACRE {
        (
            LedgerKey::Account(account),
            immature(ledger, pin.at().height, account, |height| {
                pin.wallet_events(height)
            })?,
        )
    } else {
        if let Some(LedgerLeaf::Asset(entry)) = ledger
            .get(&LedgerKey::Asset(asset))
            .map_err(|_| Code::Unverified)?
            && matches!(entry.body.kind, AssetKind::Unique { .. })
        {
            return Err(Code::Unsupported);
        }
        (LedgerKey::AssetBalance { account, asset }, 0)
    };

    let mut bytes = 2u16.encode_to_vec();
    pin.at().block_id.encode(&mut bytes);
    settled.state().encode(&mut bytes);
    ledger
        .prove(&key)
        .map_err(|_| Code::Unverified)?
        .encode(&mut bytes);

    let state_id = pin
        .header()
        .map_or_else(|| pin.genesis().initial_state, |header| header.state);
    let anchor = AuthenticatedHeader::from_checked_block(pin.at().block_id, state_id);
    let (spendable, locked) = match nacre_ledger::verify_balance_proof(&bytes, &anchor, &key)
        .map_err(|_| Code::Unverified)?
    {
        Some(LedgerLeaf::Account(row)) => (row.balance, row.locked_deposit),
        Some(LedgerLeaf::AssetBalance(row)) => (row.body, 0),
        None => (0, 0),
        _ => return Err(Code::Unverified),
    };
    let mut hasher = nacre_p2p::gossip::transport_hasher(54).ok_or(Code::Internal)?;
    hasher.update(&bytes);
    let reference = Reference::declared(BALANCE_PROOF, bytes.len() as u64, hasher.finalize())?;
    let proof = node.7.publisher_mut().retain_balance_proof(
        &intent.principal,
        &pin,
        reference,
        &mut bytes.as_slice(),
    )?;
    Ok(Value::Object(
        [
            ("at".into(), at_value(pin.at())),
            ("account".into(), hex(account)),
            ("asset".into(), hex(asset)),
            ("spendable".into(), decimal(spendable)),
            ("immature".into(), decimal(immature)),
            ("locked".into(), decimal(locked)),
            ("proof".into(), proof.into_value()),
        ]
        .into(),
    ))
}

fn visit<'a>(
    height: u64,
    mut checked: impl FnMut(u64) -> std::result::Result<(At, &'a [WalletEvent]), Failure>,
    mut event: impl FnMut(At, &WalletEvent) -> Result<()>,
) -> Result<()> {
    for height in (1..=height).rev() {
        let (at, events) = checked(height).map_err(|_| Code::Unverified)?;
        if at.height != height {
            return Err(Code::Unverified);
        }
        for row in events {
            event(at, row)?;
        }
    }
    Ok(())
}

pub(super) fn immature<'a>(
    ledger: &Ledger,
    height: u64,
    account: Hash,
    checked: impl FnMut(u64) -> std::result::Result<(At, &'a [WalletEvent]), Failure>,
) -> Result<u128> {
    let mut components = BTreeMap::<u64, u128>::new();
    visit(height, checked, |_, row| {
        if row.account == account && row.kind.immature_credit() {
            if row.kind == WalletKind::Reporter && row.unlock.is_none() {
                return Ok(());
            }
            let unlock = row.unlock.ok_or(Code::Unverified)?;
            if unlock > height {
                let total = components.entry(unlock).or_default();
                *total = total.checked_add(row.amount).ok_or(Code::Unverified)?;
            }
        }
        Ok(())
    })?;
    if ledger
        .immature_credits(account)
        .map_err(|_| Code::Unverified)?
        != components
    {
        return Err(Code::Unverified);
    }
    components.values().try_fold(0u128, |sum, amount| {
        sum.checked_add(*amount).ok_or(Code::Unverified)
    })
}

pub(in crate::local) fn entries(call: Start<'_>, earnings: bool) -> Result<Value> {
    let (node, intent, input) = call.into_parts::<Node>()?;
    let intent = intent.read()?;
    let account = hash(&input, "account")?;
    let codec = OperationCodec::new(if earnings {
        "wallet/earnings"
    } else {
        "wallet/history"
    })?;
    // History supports public account lookups. The new funding rows belong
    // to the approving principal's accounts, so bind the traversal to the
    // visibility used to create its first page.
    let payment_funding =
        !earnings && super::wallet_records::owns_account(node, intent, account).unwrap_or_default();
    let revision = u64::from(payment_funding);
    let pin = node
        .0
        .read_on(intent.branch, Select::At(intent.at))
        .map_err(|error| intent.execution_error(&error))?;
    node.1
        .page_keyed(
            &intent.principal,
            &codec,
            &input,
            (intent.branch, intent.at),
            |limit, after| {
                let offset = match after {
                    None => 0,
                    Some((offset, saved)) if saved == revision => offset,
                    Some(_) => return Err(Code::StaleCursor),
                };
                let mut rows = entry_page(
                    pin.at(),
                    pin.ledger().ledger(),
                    account,
                    (earnings, payment_funding),
                    (offset, limit as usize + 1),
                    |height| pin.wallet_events(height),
                )?;
                let next = if rows.len() > limit as usize {
                    rows.pop();
                    Some((
                        offset.checked_add(u64::from(limit)).ok_or(Code::Internal)?,
                        revision,
                    ))
                } else {
                    None
                };
                Ok((rows, next))
            },
        )
        .map(Page::into_value)
}

fn entry_page<'a>(
    at: At,
    ledger: &Ledger,
    account: Hash,
    (earnings, payment_funding): (bool, bool),
    (offset, count): (u64, usize),
    checked: impl FnMut(u64) -> std::result::Result<(At, &'a [WalletEvent]), Failure>,
) -> Result<Vec<Value>> {
    let mut rows = Vec::new();
    let mut offset = offset;
    let head_height = at.height;
    let mut row = |at: At, id, kind, asset, amount, unlock| -> Result<()> {
        if offset != 0 {
            offset -= 1;
        } else if rows.len() < count {
            let lot = kind == WalletKind::AuthorLot.label();
            let mut item = entry(
                at,
                id,
                kind,
                account,
                asset,
                amount,
                if lot { None } else { unlock },
            );
            if lot && let Value::Object(fields) = &mut item {
                let due = unlock.ok_or(Code::Unverified)?;
                fields.insert("first_installment".into(), decimal(due.into()));
                if let Some(terms) = ledger.safety_terms() {
                    let collection = ledger.collection(id).map_err(|_| Code::Unverified)?;
                    let through =
                        collection.map_or(head_height, |fact| fact.filed.min(head_height));
                    let parts = terms
                        .parts(amount, at.height)
                        .map_err(|_| Code::Unverified)?;
                    if parts
                        .iter()
                        .find(|part| part.amount > 0)
                        .is_none_or(|part| part.due != due)
                    {
                        return Err(Code::Unverified);
                    }
                    let paid = parts
                        .iter()
                        .filter(|part| part.due <= through)
                        .map(|part| part.amount)
                        .sum::<u128>();
                    let (unpaid, canceled) = if collection.is_some() {
                        (0, amount - paid)
                    } else {
                        (amount - paid, 0)
                    };
                    for (field, amount) in
                        [("paid", paid), ("unpaid", unpaid), ("canceled", canceled)]
                    {
                        fields.insert(field.into(), decimal(amount));
                    }
                }
            }
            let funding = match kind {
                "tab-open" | "tab-top-up" => Some("tab_deposit"),
                "stream-open" | "schedule-open" => Some("payment_deposit"),
                _ => None,
            };
            if let (Some(field), Value::Object(fields)) = (funding, &mut item) {
                fields.insert(field.into(), decimal(amount));
            }
            rows.push(item);
        }
        Ok(())
    };
    if !earnings && let Some(grant) = ledger.mining_grant(account).map_err(|_| Code::Unverified)? {
        for (kind, amount) in [("grant-free", grant.free), ("grant-locked", grant.locked)] {
            if amount > 0 {
                row(at, grant.id, kind, NACRE, amount, None)?;
            }
        }
    }
    visit(at.height, checked, |origin, event| {
        if event.account != account
            || (earnings && !event.kind.earning())
            || (!payment_funding
                && matches!(
                    event.kind,
                    WalletKind::StreamOpen | WalletKind::ScheduleOpen
                ))
        {
            return Ok(());
        }
        if event.kind == WalletKind::PendingSeal {
            let id = event.id.ok_or(Code::Unverified)?;
            let Some(seal) = ledger.seal(&id) else {
                return Ok(());
            };
            if seal.sender != account
                || seal.terms.deposit != event.amount
                || seal.sealed_at != origin.height
            {
                return Err(Code::Unverified);
            }
        }
        row(
            origin,
            event.id.unwrap_or(origin.block_id),
            event.kind.label(),
            event.asset,
            event.amount,
            event.unlock,
        )
    })?;
    Ok(rows)
}

pub(super) fn entry(
    at: At,
    id: Hash,
    kind: &str,
    account: Hash,
    asset: Hash,
    amount: u128,
    unlock: Option<u64>,
) -> Value {
    Value::Object(
        [
            ("at".into(), at_value(at)),
            ("id".into(), hex(id)),
            ("kind".into(), Value::String(kind.into())),
            ("account".into(), hex(account)),
            ("asset".into(), hex(asset)),
            ("amount".into(), decimal(amount)),
            (
                "unlock".into(),
                unlock.map_or(Value::Null, |height| Value::String(height.to_string())),
            ),
        ]
        .into(),
    )
}

#[cfg(test)]
mod tests;
