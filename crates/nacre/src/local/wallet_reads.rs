use std::collections::{BTreeMap, btree_map::Entry};

use nacre_codec::{BoundedString, Hash};
use nacre_crypto::Net;
use nacre_ledger::{Ledger, LedgerLeaf, NameEntry};
use nacre_order::node::{At, BranchSnapshot, Select};

use crate::wallet::{
    self,
    public::{self, PublicAccount},
};

use super::{
    admit::{Check, Identity},
    branch::read_code,
    cli::{wallet_custody, wallet_failure},
    codec::{OperationCodec, Value},
    daemon::Node,
    head::Intent,
    manifest::schema::Code,
    page::Page,
    registry::Start,
    roots::Root,
};

type Result<T> = std::result::Result<T, Code>;

#[derive(PartialEq, Eq)]
pub(super) struct Local {
    pub(super) principal: String,
    pub(super) at: At,
    pub(super) branch: BranchSnapshot,
}

pub(super) fn admit_local(node: &Node, check: &Check<'_, (), Intent>) -> Result<Option<Intent>> {
    if !matches!(
        check.operation,
        "wallet/watch-add" | "wallet/watch-remove" | "wallet/payment-request"
    ) {
        return Ok(None);
    }
    let Identity::Scoped { invoking, .. } = check.identity else {
        return Err(Code::PermissionDenied);
    };
    let pin = node
        .0
        .read(Select::Head)
        .map_err(|error| read_code(&error))?;
    Ok(Some(Intent::Wallet(Local {
        principal: invoking.principal.to_owned(),
        at: pin.at(),
        branch: pin.snapshot(),
    })))
}

pub(super) use super::branch::hash;

fn net(at: At) -> Result<Net> {
    Net::new(at.network, at.fork).map_err(|_| Code::Unverified)
}

fn public_account(net: Net, id: Hash, label: String) -> PublicAccount {
    PublicAccount {
        net,
        id,
        label,
        watch_only: true,
    }
}

fn account_value(account: PublicAccount) -> Result<Value> {
    let PublicAccount {
        net,
        id,
        label,
        watch_only,
    } = account;
    let address = wallet::public_address(wallet::Account { net, id }).map_err(wallet_code)?;
    Ok(Value::Object(
        [
            (
                "account".into(),
                Value::String(blake3::Hash::from_bytes(id).to_hex().to_string()),
            ),
            ("label".into(), Value::String(label)),
            ("watch_only".into(), Value::Bool(watch_only)),
            ("address".into(), Value::String(address)),
        ]
        .into(),
    ))
}

fn wallet_code(error: wallet::Error) -> Code {
    match error {
        wallet::Error::InvalidFile | wallet::Error::InvalidDescriptor => Code::Unverified,
        _ => wallet_failure(error).request_code(),
    }
}

fn directory(root: &Root, create: bool) -> Result<Option<wallet::CustodyDir>> {
    match wallet_custody(root, create) {
        Ok(directory) => Ok(Some(directory)),
        Err(error) if !create => match error.request_code() {
            Code::MissingData => Ok(None),
            code => Err(code),
        },
        Err(error) => Err(error.request_code()),
    }
}

/// Whether the data root has a wallet already.
pub(super) fn has_wallet(root: &Root) -> Result<bool> {
    let Some(directory) = directory(root, false)? else {
        return Ok(false);
    };
    public::exists(&directory).map_err(wallet_code)
}

pub(super) fn owns_one(root: &Root, net: Net, ids: &[Hash]) -> Result<bool> {
    let Some(directory) = directory(root, false)? else {
        return Ok(false);
    };
    let _writer = wallet::lock_writer(&directory).map_err(wallet_code)?;
    Ok(public::owned(&directory)
        .map_err(wallet_code)?
        .iter()
        .any(|account| !account.watch_only && account.net == net && ids.contains(&account.id)))
}

pub(super) fn roster(root: &Root, principal: &str, net: Net) -> Result<Vec<PublicAccount>> {
    let Some(directory) = directory(root, false)? else {
        return Ok(Vec::new());
    };
    let _writer = wallet::lock_writer(&directory).map_err(wallet_code)?;
    let mut accounts = public::owned(&directory).map_err(wallet_code)?;
    let list = public::watched(&directory, principal).map_err(wallet_code)?;
    accounts.retain(|account| account.net == net);
    accounts.retain(|entry| {
        !entry.watch_only
            || !list
                .removed
                .contains(&wallet::Account { net, id: entry.id })
    });
    let mut accounts: BTreeMap<_, _> = accounts
        .into_iter()
        .map(|account| (account.id, account))
        .collect();
    for watch in list.added.into_iter().filter(|watch| watch.net == net) {
        match accounts.entry(watch.id) {
            Entry::Occupied(mut entry) if entry.get().watch_only => {
                entry.insert(watch);
            }
            Entry::Vacant(entry) => {
                entry.insert(watch);
            }
            Entry::Occupied(_) => {}
        }
    }
    Ok(accounts.into_values().collect())
}

pub(in crate::local) fn accounts(call: Start<'_>) -> Result<Value> {
    let (node, intent, input) = call.into_parts::<Node>()?;
    let intent = intent.read()?;
    let accounts = roster(&node.2, &intent.principal, net(intent.at)?)?;
    let bytes = public::account_bytes(&accounts).map_err(wallet_code)?;
    let digest = blake3::hash(&bytes);
    let version = u64::from_le_bytes(digest.as_bytes()[..8].try_into().expect("eight bytes"));
    let codec = OperationCodec::new("wallet/accounts")?;
    node.1
        .page_keyed(
            &intent.principal,
            &codec,
            &input,
            (intent.branch, intent.at),
            |limit, after| {
                let start = match after {
                    None => 0,
                    Some((offset, saved)) if saved == version => {
                        usize::try_from(offset).map_err(|_| Code::StaleCursor)?
                    }
                    Some(_) => return Err(Code::StaleCursor),
                };
                let end = accounts.len().min(start.saturating_add(limit as usize));
                let items = accounts
                    .get(start..end)
                    .ok_or(Code::StaleCursor)?
                    .iter()
                    .cloned()
                    .map(account_value)
                    .collect::<Result<Vec<_>>>()?;
                let next = (end < accounts.len()).then_some((end as u64, version));
                Ok((items, next))
            },
        )
        .map(Page::into_value)
}

pub(in crate::local) fn receive(call: Start<'_>) -> Result<Value> {
    let (node, intent, input) = call.into_parts::<Node>()?;
    let intent = intent.read()?;
    let net = net(intent.at)?;
    let id = hash(&input, "account")?;
    let accounts = roster(&node.2, &intent.principal, net)?;
    account_value(
        accounts
            .into_iter()
            .find(|entry| entry.id == id)
            .unwrap_or_else(|| public_account(net, id, String::new())),
    )
}

fn watch_change(
    root: &Root,
    principal: &str,
    net: Net,
    id: Hash,
    label: Option<&str>,
) -> Result<Value> {
    let Some(directory) = directory(root, label.is_some())? else {
        return Ok(ack(false));
    };
    let _writer = wallet::lock_writer(&directory).map_err(wallet_code)?;
    let mut list = public::watched(&directory, principal).map_err(wallet_code)?;
    let account = wallet::Account { net, id };
    let position = list
        .added
        .iter()
        .position(|entry| entry.net == net && entry.id == id);
    let imported = public::owned(&directory)
        .map_err(wallet_code)?
        .into_iter()
        .find(|entry| entry.net == net && entry.id == id);
    if let Some(label) = label {
        if let Some(owned) = imported.filter(|entry| !entry.watch_only) {
            return account_value(owned);
        }
        list.removed.retain(|entry| *entry != account);
        let entry = public_account(net, id, label.into());
        if let Some(position) = position {
            if list.added[position] == entry {
                return account_value(entry);
            }
            list.added[position] = entry.clone();
        } else {
            check_watch_limit(&list)?;
            list.added.push(entry.clone());
        }
        public::save_watched(&directory, principal, &list).map_err(wallet_code)?;
        account_value(entry)
    } else {
        if let Some(position) = position {
            list.added.remove(position);
        }
        let hide_imported =
            imported.is_some_and(|entry| entry.watch_only) && !list.removed.contains(&account);
        if hide_imported {
            check_watch_limit(&list)?;
            list.removed.push(account);
        }
        let changed = hide_imported || position.is_some();
        if changed {
            public::save_watched(&directory, principal, &list).map_err(wallet_code)?;
        }
        Ok(ack(changed))
    }
}

fn check_watch_limit(list: &public::WatchList) -> Result<()> {
    if list.len() as u64 == wallet::MAX_ACCOUNTS {
        return Err(Code::LimitExceeded);
    }
    Ok(())
}

fn ack(accepted: bool) -> Value {
    Value::Object([("accepted".into(), Value::Bool(accepted))].into())
}

pub(in crate::local) fn watch(call: Start<'_>, add: bool) -> Result<Value> {
    let (node, intent, input) = call.into_parts::<Node>()?;
    let intent = intent.wallet()?;
    let id = hash(&input, "account")?;
    let label = if add {
        Some(
            input
                .get("label")
                .and_then(Value::as_str)
                .ok_or(Code::InvalidArgument)?,
        )
    } else {
        None
    };
    watch_change(&node.2, &intent.principal, net(intent.at)?, id, label)
}

fn resolve_name(ledger: &Ledger, height: u64, name: &str) -> Result<Hash> {
    let name = BoundedString::<63>::new(name.into()).map_err(|_| Code::InvalidArgument)?;
    if !NameEntry::valid(&name) {
        return Err(Code::InvalidArgument);
    }
    let entry = ledger
        .get(&NameEntry::key(&name))
        .map_err(|_| Code::Unverified)?;
    resolve_entry(entry, &name, height)
}

fn resolve_entry(entry: Option<LedgerLeaf>, name: &BoundedString<63>, height: u64) -> Result<Hash> {
    match entry {
        Some(LedgerLeaf::Name(entry)) if &entry.body.name == name => {
            if height >= entry.body.expiry {
                return Err(Code::Expired);
            }
            Ok(entry.body.target)
        }
        None => Err(Code::NotFound),
        _ => Err(Code::Unverified),
    }
}

pub(in crate::local) fn resolve(call: Start<'_>) -> Result<Value> {
    let (node, intent, input) = call.into_parts::<Node>()?;
    let intent = intent.read()?;
    let name = input
        .get("name")
        .and_then(Value::as_str)
        .ok_or(Code::InvalidArgument)?;
    let pin = node
        .0
        .read_on(intent.branch, Select::At(intent.at))
        .map_err(|error| intent.execution_error(&error))?;
    let id = resolve_name(pin.ledger().ledger(), pin.at().height, name)?;
    let net = net(pin.at())?;
    let accounts = roster(&node.2, &intent.principal, net)?;
    account_value(
        accounts
            .into_iter()
            .find(|entry| entry.id == id)
            .unwrap_or_else(|| public_account(net, id, name.into())),
    )
}

fn payment_at(input: &Value, at: At) -> Result<Value> {
    let payment = input.get("payment").ok_or(Code::InvalidArgument)?;
    let field = |key| {
        payment
            .get(key)
            .and_then(Value::as_str)
            .ok_or(Code::InvalidArgument)
    };
    if payment.get("network").and_then(Value::as_u32) != Some(at.network)
        || payment.get("fork").and_then(Value::as_u32) != Some(at.fork)
    {
        return Err(Code::WrongBranch);
    }
    if field("valid_until")?
        .parse::<u64>()
        .map_err(|_| Code::InvalidArgument)?
        < at.height
    {
        return Err(Code::Expired);
    }
    Ok(payment.clone())
}

pub(in crate::local) fn payment_request(call: Start<'_>) -> Result<Value> {
    let (node, intent, input) = call.into_parts::<Node>()?;
    let intent = intent.wallet()?;
    let head = node
        .0
        .read_on(intent.branch, Select::Head)
        .map_err(|error| read_code(&error))?;
    payment_at(&input, head.at())
}

#[cfg(test)]
mod tests;
