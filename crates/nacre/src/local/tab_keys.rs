//! `serve/tab-key-create` (spec 09 §7): a fresh fixed total key for a 14 §2 tab.
//!
//! The node keeps the secret half where `serve/tab-total` reads it and
//! returns only the public key and its digest. Each principal has its own
//! index of the keys it created and may hold a bounded number of them that
//! no live tab names. A key alone authorizes nothing: a signed TabOpen binds
//! it to one tab, and only a host tab grant lets a principal sign totals.

use std::collections::BTreeSet;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nacre_codec::Hash;
use nacre_ledger::Ledger;
use nacre_order::node::{At, BranchSnapshot, Select};

use super::{
    admit::{Check, Identity},
    branch::read_code,
    codec::{OperationCodec, Value},
    daemon::Node,
    head::Intent,
    manifest::schema::Code,
    page::Page,
    registry::Start,
};

pub(super) const CREATE: &str = "serve/tab-key-create";

/// The caller and the checked head whose live tabs mark keys as used.
#[derive(Eq, PartialEq)]
pub(super) struct Plan {
    principal: String,
    at: At,
    branch: BranchSnapshot,
}

/// Admit a creation for the scoped caller only. Nothing names a principal.
pub(super) fn admit(node: &Node, check: &Check<'_, (), Intent>) -> Result<Option<Intent>, Code> {
    if check.operation != CREATE {
        return Ok(None);
    }
    let Identity::Scoped { invoking, .. } = check.identity else {
        return Err(Code::PermissionDenied);
    };
    let pin = node
        .0
        .read(Select::Head)
        .map_err(|error| read_code(&error))?;
    Ok(Some(Intent::TabKey(Plan {
        principal: invoking.principal.to_owned(),
        at: pin.at(),
        branch: pin.snapshot(),
    })))
}

/// Digests of the total keys that live tabs name on this ledger.
pub(super) fn live(ledger: &Ledger) -> Result<BTreeSet<Hash>, Code> {
    ledger
        .tabs()
        .map(|tab| {
            let (_, tab) = tab.map_err(|_| Code::Unverified)?;
            Ok(*blake3::hash(tab.body.total_key.as_slice()).as_bytes())
        })
        .collect()
}

/// TabKey: the public key's canonical NBE and the digest that names it.
pub(super) fn value(public: &[u8], digest: Hash) -> Value {
    Value::Object(
        [
            ("key".into(), Value::String(URL_SAFE_NO_PAD.encode(public))),
            (
                "digest".into(),
                Value::String(blake3::Hash::from_bytes(digest).to_hex().to_string()),
            ),
        ]
        .into(),
    )
}

pub(super) fn create(call: Start<'_>) -> Result<Value, Code> {
    let (node, intent, _) = call.into_parts::<Node>()?;
    let Intent::TabKey(plan) = intent else {
        return Err(Code::Internal);
    };
    let live = {
        let pin = node
            .0
            .read_on(plan.branch, Select::At(plan.at))
            .map_err(|error| read_code(&error))?;
        live(pin.ledger().ledger())?
    };
    let (public, digest) = node.19.create_tab_key(&node.2, &plan.principal, &live)?;
    Ok(value(&public, digest))
}

pub(super) fn list(call: Start<'_>) -> Result<Value, Code> {
    let (node, intent, input) = call.into_parts::<Node>()?;
    let read = intent.read()?;
    let pin = node
        .0
        .read_on(read.branch, Select::At(read.at))
        .map_err(|error| read.execution_error(&error))?;
    let live = live(pin.ledger().ledger())?;
    let keys = node.19.unused_tab_keys(&read.principal, &live)?;
    let mut revision = blake3::Hasher::new();
    for (digest, _) in &keys {
        revision.update(digest);
    }
    node.1
        .page_slice(
            &read.principal,
            &OperationCodec::new("serve/tab-keys")?,
            &input,
            (read.branch, read.at),
            (&keys, revision.finalize()),
            |(digest, public)| Ok(value(public, *digest)),
        )
        .map(Page::into_value)
}

#[cfg(test)]
mod tests;
