//! Public fields of the affected stake, name and asset records.

use nacre_codec::Hash;
use nacre_ledger::{AssetKind, LedgerKey, LedgerLeaf, NAME_GRACE, OwnershipChange, Stored};

use super::{codec::Value, manifest::schema::Code};

pub(super) fn object<const N: usize>(fields: [(&str, Value); N]) -> Value {
    Value::Object(
        fields
            .into_iter()
            .map(|(key, value)| (key.to_owned(), value))
            .collect(),
    )
}

pub(super) fn text(value: &str) -> Value {
    Value::String(value.to_owned())
}

pub(super) fn hash(value: Hash) -> Value {
    Value::String(blake3::Hash::from_bytes(value).to_hex().to_string())
}

pub(super) fn number(value: impl ToString) -> Value {
    Value::String(value.to_string())
}

fn stored<T, const N: usize>(row: &Stored<T>, fields: [(&str, Value); N]) -> Value {
    object([
        ("depositor", hash(row.depositor)),
        ("deposit", number(row.deposit)),
        ("record", object(fields)),
    ])
}

pub(super) fn change(change: OwnershipChange) -> Result<Value, Code> {
    let (kind, id) = identity(change.key)?;
    Ok(object([
        ("kind", text(kind)),
        ("id", hash(id)),
        ("before", state(change.key, change.before)?),
        ("after", state(change.key, change.after)?),
    ]))
}

pub(super) fn identity(key: LedgerKey) -> Result<(&'static str, Hash), Code> {
    use LedgerKey as Key;
    Ok(match key {
        Key::Stake(id) => ("stake", id),
        Key::Name(id) => ("name", id),
        Key::Asset(id) => ("asset", id),
        Key::AssetBalance { .. } => ("asset-balance", key.state_key()),
        Key::UniqueItem { .. } => ("unique-item", key.state_key()),
        Key::Provider(id) => ("provider", id),
        _ => return Err(Code::Unverified),
    })
}

pub(super) fn state(key: LedgerKey, leaf: Option<LedgerLeaf>) -> Result<Value, Code> {
    use LedgerKey as Key;
    use LedgerLeaf as Leaf;
    Ok(match (key, leaf) {
        (_, None) => Value::Null,
        (Key::Stake(_), Some(Leaf::Stake(row))) => stored(
            &row,
            [
                ("owner", hash(row.body.owner)),
                ("provider", Value::Bool(row.body.provider)),
                ("amount", number(row.body.amount)),
                ("delay", number(row.body.delay)),
                ("release", row.body.release.map_or(Value::Null, number)),
                ("withdrawal_height", number(row.body.withdrawal_height())),
            ],
        ),
        (Key::Name(_), Some(Leaf::Name(row))) => stored(
            &row,
            [
                ("name", text(row.body.name.as_str())),
                ("owner", hash(row.body.owner)),
                ("target", hash(row.body.target)),
                ("expiry", number(row.body.expiry)),
                (
                    "grace_end",
                    number(row.body.expiry.saturating_add(NAME_GRACE)),
                ),
            ],
        ),
        (Key::Asset(_), Some(Leaf::Asset(row))) => {
            let (kind, decimals, cap) = match row.body.kind {
                AssetKind::Fungible { decimals, cap } => (
                    "fungible",
                    Value::Integer(decimals.into()),
                    cap.map_or(Value::Null, number),
                ),
                AssetKind::Unique { cap } => {
                    ("unique", Value::Null, cap.map_or(Value::Null, number))
                }
            };
            stored(
                &row,
                [
                    ("kind", text(kind)),
                    ("decimals", decimals),
                    ("cap", cap),
                    ("authority", row.body.authority.map_or(Value::Null, hash)),
                    ("metadata", hash(row.body.metadata)),
                    ("outstanding", number(row.body.outstanding)),
                    ("issued", number(row.body.issued)),
                ],
            )
        }
        (Key::AssetBalance { account, asset }, Some(Leaf::AssetBalance(row))) => stored(
            &row,
            [
                ("account", hash(account)),
                ("asset", hash(asset)),
                ("amount", number(row.body)),
            ],
        ),
        (Key::UniqueItem { asset, item }, Some(Leaf::UniqueItem(row))) => stored(
            &row,
            [
                ("asset", hash(asset)),
                ("item", number(item)),
                ("owner", hash(row.body.owner)),
                ("metadata", hash(row.body.metadata)),
            ],
        ),
        (Key::Provider(_), Some(Leaf::Provider(row))) => stored(
            &row,
            [
                ("stake", hash(row.body.stake)),
                ("status", Value::Integer(row.body.status.into())),
                ("frozen", number(row.body.frozen)),
            ],
        ),
        _ => return Err(Code::Unverified),
    })
}
