//! Checked payment terms and holdings under a principal's account approvals.

use std::collections::BTreeSet;

use nacre_codec::{Decode, Hash, Reader};
use nacre_crypto::Net;
use nacre_ledger::{
    AuthorityPolicy, Ledger, LedgerKey as Key, LedgerLeaf as Leaf, LockKind, Outcome, Principal,
    UnsignedTx, WalletKind,
};
use nacre_order::node::{At, HistoryKind, ReadPin, Select};

use super::{
    branch::{self, at_value, read_code},
    codec::{OperationCodec, Value},
    daemon::Node,
    human_tx::signed_tx,
    manifest::schema::Code,
    page::Page,
    registry::Start,
    title::{self, hash, number, object, text},
};

type Result<T> = std::result::Result<T, Code>;

pub(super) fn owns_account(
    node: &Node,
    read: &super::head::ReadIntent,
    account: Hash,
) -> Result<bool> {
    let net = Net::new(read.at.network, read.at.fork).map_err(|_| Code::Unverified)?;
    Ok(node.20.owns_account(&read.principal, net, account)?
        || node.13.owns_any_account(&read.principal, net, &[account])?)
}

pub(super) fn storage_price(call: Start<'_>) -> Result<Value> {
    let (node, intent, _) = call.into_parts::<Node>()?;
    let read = intent.read()?;
    let pin = node
        .0
        .read_on(read.branch, Select::At(read.at))
        .map_err(|error| read.execution_error(&error))?;
    // First-use deposits per byte at the pinned base rate (08 §2.2).
    let rate = nacre_ledger::first_use_deposit_rate(pin.ledger().state().base_rate)
        .map_err(|_| Code::LimitExceeded)?;
    Ok(object([
        ("at", at_value(pin.at())),
        ("per_byte", number(rate)),
    ]))
}

pub(super) fn holdings(call: Start<'_>) -> Result<Value> {
    records(call, "wallet/holdings", |pin, account, offset, count| {
        let ledger = pin.ledger().ledger();
        let keys = ledger.keys().filter(|key| match key {
            Key::AssetBalance { account: owner, .. } => *owner == account,
            Key::Stake(_) | Key::Name(_) | Key::Asset(_) | Key::UniqueItem { .. } => true,
            _ => false,
        });
        collect_page(keys, offset, count, |key| {
            holding(ledger, key, pin.at(), account)
        })
    })
}

pub(super) fn recurring(call: Start<'_>) -> Result<Value> {
    records(
        call,
        "wallet/recurring-payments",
        |pin, account, offset, count| {
            let ledger = pin.ledger().ledger();
            let keys = ledger
                .keys()
                .filter(|key| matches!(key, Key::Stream(_) | Key::Schedule(_)));
            collect_page(keys, offset, count, |key| {
                recurring_row(ledger, key, pin.at(), account)
            })
        },
    )
}

pub(super) fn locks(call: Start<'_>) -> Result<Value> {
    records(call, "wallet/locks", lock_page)
}

fn records(
    call: Start<'_>,
    operation: &str,
    rows: impl FnOnce(&ReadPin<'_>, Hash, u64, usize) -> Result<Vec<Value>>,
) -> Result<Value> {
    let (node, intent, input) = call.into_parts::<Node>()?;
    let read = intent.read()?;
    let account = branch::hash(&input, "account")?;
    if !owns_account(node, read, account)? {
        return Err(Code::PermissionDenied);
    }
    node.1
        .page_admitted(
            &read.principal,
            &OperationCodec::new(operation)?,
            &input,
            &node.0,
            (read.branch, read.at),
            |pin, offset, count| rows(pin, account, offset, count),
        )
        .map(Page::into_value)
}

fn collect_page<T>(
    source: impl Iterator<Item = T>,
    mut offset: u64,
    count: usize,
    mut row: impl FnMut(T) -> Result<Option<Value>>,
) -> Result<Vec<Value>> {
    let mut items = Vec::new();
    for item in source {
        if let Some(item) = row(item)? {
            if offset > 0 {
                offset -= 1;
                continue;
            }
            items.push(item);
            if items.len() == count {
                break;
            }
        }
    }
    Ok(items)
}

fn holding(ledger: &Ledger, key: Key, at: At, account: Hash) -> Result<Option<Value>> {
    let leaf = ledger
        .get(&key)
        .map_err(|_| Code::Unverified)?
        .ok_or(Code::Unverified)?;
    let owned = match &leaf {
        Leaf::Stake(row) => row.body.owner == account,
        Leaf::Name(row) => row.body.owner == account,
        Leaf::Asset(row) => row.body.authority == Some(account) || row.depositor == account,
        Leaf::AssetBalance(_) => true, // The typed key already matched the account.
        Leaf::UniqueItem(row) => row.body.owner == account,
        _ => return Err(Code::Unverified),
    };
    if !owned {
        return Ok(None);
    }
    let (kind, id) = title::identity(key)?;
    Ok(Some(object([
        ("at", at_value(at)),
        ("kind", text(kind)),
        ("id", hash(id)),
        ("state", title::state(key, Some(leaf))?),
    ])))
}

fn recurring_row(ledger: &Ledger, key: Key, at: At, account: Hash) -> Result<Option<Value>> {
    let leaf = ledger.get(&key).map_err(|_| Code::Unverified)?;
    let (id, kind, creator, principal, paid, storage, total, terms) = match (key, leaf) {
        (Key::Stream(id), Some(Leaf::Stream(row))) => {
            let body = row.body;
            (
                id,
                "stream",
                body.creator,
                body.principal,
                body.paid,
                row.deposit,
                body.principal.amount,
                object([
                    ("start", number(body.start)),
                    ("end", number(body.end)),
                    ("cliff", number(body.cliff)),
                ]),
            )
        }
        (Key::Schedule(id), Some(Leaf::Schedule(row))) => {
            let body = row.body;
            let total = body
                .principal
                .amount
                .checked_mul(u128::from(body.count))
                .ok_or(Code::Unverified)?;
            (
                id,
                "schedule",
                body.creator,
                body.principal,
                body.paid,
                row.deposit,
                total,
                object([
                    ("first", number(body.first)),
                    ("every", number(body.every)),
                    ("count", number(body.count)),
                ]),
            )
        }
        _ => return Err(Code::Unverified),
    };
    if account != creator && account != principal.to {
        return Ok(None);
    }
    Ok(Some(object([
        ("at", at_value(at)),
        ("id", hash(id)),
        ("kind", text(kind)),
        ("creator", hash(creator)),
        ("to", hash(principal.to)),
        ("asset", hash(principal.asset)),
        ("amount", number(principal.amount)),
        ("collected", number(paid)),
        ("payment_deposit", number(total)),
        ("storage_deposit", number(storage)),
        ("terms", terms),
    ])))
}

/// Every successful lock opening funds a positive Class D deposit. Use the
/// checked accounting events to locate candidate transactions, then decode
/// their exact terms and look up the object at the selected branch point.
fn lock_page(
    pin: &ReadPin<'_>,
    account: Hash,
    mut offset: u64,
    count: usize,
) -> Result<Vec<Value>> {
    let mut page = Vec::new();
    for height in (1..=pin.at().height).rev() {
        let (_, events) = pin
            .wallet_events(height)
            .map_err(|error| read_code(&error))?;
        let mut seen = BTreeSet::new();
        for event in events {
            if event.kind != WalletKind::Deposit || event.account != account {
                continue;
            }
            let Some(id) = event.id.filter(|id| seen.insert(*id)) else {
                continue;
            };
            let Some(location) = pin
                .history_matches(id)
                .iter()
                .find(|row| row.height == height && row.kind == HistoryKind::Tx)
            else {
                continue; // Deposits can also come from native ledger effects.
            };
            let tx = pin
                .history_transaction(height, location.index)
                .map_err(|error| read_code(&error))?;
            if tx.sender != account || tx.receipt.outcome != Outcome::Success {
                continue;
            }
            let policy = AuthorityPolicy::from_table(
                pin.transaction_parameters_at(height)
                    .map_err(|error| read_code(&error))?,
            )
            .map_err(|_| Code::Unverified)?;
            let wire = tx.signed().map_err(|error| read_code(&error))?;
            let signed = signed_tx(&wire, policy)?;
            let tx = UnsignedTx::read(signed.core, policy).map_err(|_| Code::Unverified)?;
            // Only ordinary actions have entries in tx.ordinary().
            let actions = tx
                .tags()
                .iter()
                .copied()
                .enumerate()
                .filter(|(_, tag)| matches!(tag, 9..=21 | 25..=39 | 51..=53))
                .zip(tx.ordinary());
            for ((index, tag), fields) in actions.filter(|((_, tag), _)| matches!(tag, 9 | 10 | 13))
            {
                if offset > 0 {
                    offset -= 1;
                    continue;
                }
                page.push(lock_row(pin, account, id, index as u16, tag, fields)?);
                if page.len() == count {
                    return Ok(page);
                }
            }
        }
    }
    Ok(page)
}

fn lock_row(
    pin: &ReadPin<'_>,
    creator: Hash,
    tx: Hash,
    index: u16,
    tag: u8,
    fields: &[u8],
) -> Result<Value> {
    let mut reader = Reader::new(fields);
    let principal = Principal::decode(&mut reader).map_err(|_| Code::Unverified)?;
    let id = nacre_state::object_id(&tx, index, 0, if tag == 13 { 5 } else { 4 });
    let (kind, key, domain_hash, digest, arbiter) = match tag {
        9 => (
            "time-lock",
            Key::Lock(id),
            Value::Null,
            Value::Null,
            Value::Null,
        ),
        10 => {
            let domain = bool::decode(&mut reader).map_err(|_| Code::Unverified)?;
            let digest = Hash::decode(&mut reader).map_err(|_| Code::Unverified)?;
            (
                "hash-lock",
                Key::Lock(id),
                Value::Bool(domain),
                hash(digest),
                Value::Null,
            )
        }
        13 => {
            let arbiter = Hash::decode(&mut reader).map_err(|_| Code::Unverified)?;
            (
                "escrow",
                Key::Escrow(id),
                Value::Null,
                Value::Null,
                hash(arbiter),
            )
        }
        _ => return Err(Code::Unverified),
    };
    let height = u64::decode(&mut reader).map_err(|_| Code::Unverified)?;
    let live = pin
        .ledger()
        .ledger()
        .get(&key)
        .map_err(|_| Code::Unverified)?;
    match live.as_ref() {
        Some(Leaf::Lock(row)) => {
            let stored_kind = match row.body.kind {
                LockKind::Time { .. } => "time-lock",
                LockKind::Hash { .. } => "hash-lock",
            };
            if stored_kind != kind {
                return Err(Code::Unverified);
            }
        }
        Some(Leaf::Escrow(_)) if tag == 13 => {}
        None => {}
        _ => return Err(Code::Unverified),
    }
    Ok(object([
        ("at", at_value(pin.at())),
        ("id", hash(id)),
        ("kind", text(kind)),
        ("creator", hash(creator)),
        ("to", hash(principal.to)),
        ("asset", hash(principal.asset)),
        ("amount", number(principal.amount)),
        ("height", number(height)),
        ("domain_hash", domain_hash),
        ("digest", digest),
        ("arbiter", arbiter),
        ("settled", Value::Bool(live.is_none())),
    ]))
}

#[cfg(test)]
mod tests {
    use nacre_codec::Encode;
    use nacre_crypto::{SigningMessage, SigningPurpose};
    use nacre_ledger::{BountyTerms, Signer};

    use super::*;
    use crate::local::{
        daemon::tests::payment::{Funded, funded_with_price},
        human_tx::op39::tests::{signed, tx_units},
    };

    #[test]
    fn lock_page_keeps_the_action_index_after_bounty_open() {
        let Funded {
            _tree,
            mut node,
            lock: _lock,
            net,
            sender: (secret, sender),
            ..
        } = funded_with_price(true);
        let account = sender.account;
        let at = node.checked_head().unwrap();
        let opened = at.height + 1;
        let unlock = opened + 3;
        let mut bounty = vec![22];
        BountyTerms {
            amount: 10,
            test_commitment: [42; 32],
            test_cost_units: 1,
            min_gain: 1,
            open_until: opened + 18,
            reveal_by: opened + 19,
        }
        .encode(&mut bounty);
        let mut lock = vec![9];
        Principal {
            asset: [0; 32],
            amount: 500_000,
            to: account,
        }
        .encode(&mut lock);
        unlock.encode(&mut lock);
        let core = tx_units(
            net,
            sender,
            Signer::Master,
            None,
            &[bounty, lock],
            opened,
            1_000_000,
        );
        let message = SigningMessage::from_core(net, SigningPurpose::Tx, &core).unwrap();
        let wire = signed(&core, secret.sign(&message).unwrap());
        let block = node
            .0
            .fixture_payment(at.block_id, account, &[wire])
            .unwrap();
        node.0.stage(block).unwrap();
        node.0.follow([]).unwrap();

        let pin = node.0.read(Select::Head).unwrap();
        let receipt = &pin.receipts()[0];
        assert_eq!(receipt.outcome, Outcome::Success);
        let rows = lock_page(&pin, account, 0, 10).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(
            rows[0],
            object([
                ("at", at_value(pin.at())),
                ("id", hash(nacre_state::object_id(&receipt.tx_id, 1, 0, 4))),
                ("kind", text("time-lock")),
                ("creator", hash(account)),
                ("to", hash(account)),
                ("asset", hash([0; 32])),
                ("amount", number(500_000u128)),
                ("height", number(unlock)),
                ("domain_hash", Value::Null),
                ("digest", Value::Null),
                ("arbiter", Value::Null),
                ("settled", Value::Bool(false)),
            ])
        );
    }
}
