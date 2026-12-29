//! Bounded views of checked block execution, using the shared read pager.

use nacre_codec::Hash;
use nacre_order::node::{Coordinator, HistoryKind, HistoryMatch, ReadPin, Select};

use crate::status::Objects;

use super::{
    branch::{at_value, hash, read_code},
    codec::{OperationCodec, Value},
    daemon::{Node, object},
    head::ReadIntent,
    manifest::schema::Code,
    objects::Reference,
    registry::Start,
};

type Result<T> = std::result::Result<T, Code>;

fn reopen<'a>(node: &'a Coordinator<Objects>, intent: &ReadIntent) -> Result<ReadPin<'a>> {
    node.read_on(intent.branch, Select::At(intent.at))
        .map_err(|error| intent.execution_error(&error))
}

pub(super) fn blocks(call: Start<'_>) -> Result<Value> {
    let (node, intent, input) = call.into_parts::<Node>()?;
    let intent = intent.read()?;
    node.1
        .page_admitted(
            &intent.principal,
            &OperationCodec::new("chain/blocks")?,
            &input,
            &node.0,
            (intent.branch, intent.at),
            |pin, offset, count| {
                let Some(start) = pin.at().height.checked_sub(offset) else {
                    return Ok(Vec::new());
                };
                (0..=start)
                    .rev()
                    .take(count)
                    .map(|height| {
                        pin.ancestor(height)
                            .map(at_value)
                            .map_err(|e| read_code(&e))
                    })
                    .collect()
            },
        )
        .map(|page| page.into_value())
}

pub(super) fn tx(call: Start<'_>) -> Result<Value> {
    let (node, intent, input) = call.into_parts::<Node>()?;
    let intent = intent.read()?;
    let pin = reopen(&node.0, intent)?;
    let location = first(&pin, hash(&input, "id")?, HistoryKind::Tx)?;
    let tx = pin
        .history_transaction(location.height, location.index)
        .map_err(|e| read_code(&e))?;
    let signed = tx.signed().map_err(|e| read_code(&e))?;
    let mut bytes = signed.as_slice();
    let origin = node
        .0
        .read_on(pin.snapshot(), Select::At(tx.at))
        .map_err(|e| intent.execution_error(&e))?;
    let reference = Reference::declared("SignedTx", tx.signed_len() as u64, tx.signed_id)?;
    node.7
        .publisher_mut()
        .retain_published(&intent.principal, &origin, reference, &mut bytes)
        .map(Reference::into_value)
}

pub(super) fn receipts(call: Start<'_>) -> Result<Value> {
    let (node, intent, input) = call.into_parts::<Node>()?;
    let intent = intent.read()?;
    // Only the returned references are published. Lookahead checks the
    // length of the already executed receipt list.
    let page = node.1.page_admitted(
        &intent.principal,
        &OperationCodec::new("chain/receipts")?,
        &input,
        &node.0,
        (intent.branch, intent.at),
        |pin, offset, count| {
            let start = usize::try_from(offset).map_err(|_| Code::StaleCursor)?;
            Ok((start..pin.receipts().len()).take(count).collect())
        },
    )?;
    let pin = reopen(&node.0, intent)?;
    let mut items = Vec::with_capacity(page.items.len());
    for index in page.items {
        let tx = pin
            .history_transaction(pin.at().height, index)
            .map_err(|e| read_code(&e))?;
        let location = first(&pin, tx.receipt_id, HistoryKind::Receipt)?;
        let origin = node
            .0
            .read_on(pin.snapshot(), Select::Height(location.height))
            .map_err(|e| intent.execution_error(&e))?;
        let bytes = tx.receipt_bytes.to_vec();
        let reference = Reference::declared("Receipt", bytes.len() as u64, tx.receipt_id)?;
        let retained = node.7.publisher_mut().retain_published(
            &intent.principal,
            &origin,
            reference,
            &mut bytes.as_slice(),
        )?;
        items.push(retained.into_value());
    }
    Ok(super::page::Page {
        items,
        next_cursor: page.next_cursor,
    }
    .into_value())
}

pub(super) fn search(call: Start<'_>) -> Result<Value> {
    let (node, intent, input) = call.into_parts::<Node>()?;
    let intent = intent.read()?;
    let id = hash(&input, "id")?;
    node.1
        .page_admitted(
            &intent.principal,
            &OperationCodec::new("chain/search")?,
            &input,
            &node.0,
            (intent.branch, intent.at),
            |pin, offset, count| {
                let offset = usize::try_from(offset).map_err(|_| Code::StaleCursor)?;
                pin.history_matches(id)
                    .iter()
                    .skip(offset)
                    .take(count)
                    .map(|row| {
                        let (at, id, kind, account) = match row.kind {
                            HistoryKind::Block => {
                                let at = pin.ancestor(row.height).map_err(|e| read_code(&e))?;
                                let origin = node
                                    .0
                                    .read_on(pin.snapshot(), Select::At(at))
                                    .map_err(|e| intent.execution_error(&e))?;
                                let account =
                                    origin.header().map_or([0; 32], |header| header.producer);
                                (at, at.block_id, "block", account)
                            }
                            kind => {
                                let tx = pin
                                    .history_transaction(row.height, row.index)
                                    .map_err(|e| read_code(&e))?;
                                let (id, label) = match kind {
                                    HistoryKind::Tx => (tx.receipt.tx_id, "tx"),
                                    HistoryKind::SignedTx => (tx.signed_id, "signed-tx"),
                                    HistoryKind::Receipt => (tx.receipt_id, "receipt"),
                                    HistoryKind::Block => unreachable!(),
                                };
                                (tx.at, id, label, tx.sender)
                            }
                        };
                        let hex =
                            |id| Value::String(blake3::Hash::from_bytes(id).to_hex().to_string());
                        Ok(object([
                            ("at", at_value(at)),
                            ("id", hex(id)),
                            ("kind", Value::String(kind.into())),
                            ("account", hex(account)),
                            ("asset", hex([0; 32])),
                            ("amount", Value::String("0".into())),
                            ("unlock", Value::Null),
                        ]))
                    })
                    .collect()
            },
        )
        .map(|page| page.into_value())
}

fn first(pin: &ReadPin<'_>, id: Hash, kind: HistoryKind) -> Result<HistoryMatch> {
    pin.history_matches(id)
        .first()
        .copied()
        .filter(|row| row.kind == kind)
        .ok_or(Code::NotFound)
}

/// A reference can be read only if it was retained for this principal and
/// its original execution is still on the checked branch.
pub(super) fn object_location<D>(pin: &ReadPin<'_, D>, id: Hash) -> Result<(Select, Reference)> {
    let Some(row) = pin.history_matches(id).first() else {
        let (origin, bytes) = pin.exam_view_origin(id).map_err(|e| read_code(&e))?;
        return Ok((Select::At(origin), Reference::declared("View", bytes, id)?));
    };
    if !matches!(row.kind, HistoryKind::SignedTx | HistoryKind::Receipt) {
        return Err(Code::NotFound);
    }
    let tx = pin
        .history_transaction(row.height, row.index)
        .map_err(|e| read_code(&e))?;
    let (kind, bytes) = if row.kind == HistoryKind::SignedTx {
        ("SignedTx", tx.signed_len())
    } else {
        ("Receipt", tx.receipt_bytes.len())
    };
    Ok((
        Select::At(tx.at),
        Reference::declared(kind, bytes as u64, id)?,
    ))
}
