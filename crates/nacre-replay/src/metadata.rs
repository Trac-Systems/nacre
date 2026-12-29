//! Strict JSON for descriptive metadata. Preserve exact wide integers and
//! reject duplicate members at every nesting level.

use std::collections::BTreeMap;
use std::fmt;

use serde::de::{Error, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::{Value, json, value::RawValue};

// serde_json::Value only stores integer numbers through u64 without changing
// workspace-wide JSON semantics. Reserve this member for wider trace integers.
const WIDE_UNSIGNED: &str = "$nacre::u128";

pub(crate) fn unsigned(value: u128) -> Value {
    match u64::try_from(value) {
        Ok(narrow) => Value::from(narrow),
        Err(_) => json!({ (WIDE_UNSIGNED): value.to_string() }),
    }
}

pub(crate) fn as_unsigned(value: &Value) -> Option<u128> {
    value
        .as_u64()
        .map(u128::from)
        .or_else(|| value.get(WIDE_UNSIGNED)?.as_str()?.parse().ok())
}

#[derive(Debug)]
pub(crate) struct Metadata(pub BTreeMap<String, Value>);

impl Metadata {
    pub(crate) fn insert<E: Error>(
        &mut self,
        key: String,
        raw: &RawValue,
        depth: usize,
    ) -> Result<(), E> {
        use std::collections::btree_map::Entry;
        if key == WIDE_UNSIGNED {
            return Err(E::custom("reserved trace JSON member"));
        }
        match self.0.entry(key) {
            Entry::Vacant(slot) => {
                slot.insert(read_value(raw, depth).map_err(E::custom)?);
            }
            Entry::Occupied(slot) => {
                return Err(E::custom(format!("duplicate JSON key {}", slot.key())));
            }
        }
        Ok(())
    }
}

struct Fields(usize);

impl<'de> Visitor<'de> for Fields {
    type Value = Metadata;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON object with unique keys")
    }

    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Metadata, M::Error> {
        let mut metadata = Metadata(BTreeMap::new());
        while let Some((key, raw)) = map.next_entry::<String, &RawValue>()? {
            metadata.insert(key, raw, self.0)?;
        }
        Ok(metadata)
    }
}

impl<'de> Deserialize<'de> for Metadata {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(Fields(127))
    }
}

fn read_value(raw: &RawValue, depth: usize) -> serde_json::Result<Value> {
    if depth == 0 {
        return Err(serde_json::Error::custom("trace JSON nesting limit"));
    }
    let raw = raw.get();
    match raw.as_bytes().first() {
        Some(b'{') => {
            let mut decoder = serde_json::Deserializer::from_str(raw);
            let value = decoder.deserialize_map(Fields(depth - 1))?;
            Ok(Value::Object(value.0.into_iter().collect()))
        }
        Some(b'[') => serde_json::from_str::<Vec<&RawValue>>(raw)?
            .into_iter()
            .map(|child| read_value(child, depth - 1))
            .collect::<serde_json::Result<_>>()
            .map(Value::Array),
        Some(b'0'..=b'9') if raw.bytes().all(|byte| byte.is_ascii_digit()) => raw
            .parse::<u128>()
            .map(unsigned)
            .map_err(serde_json::Error::custom),
        _ => serde_json::from_str(raw),
    }
}
