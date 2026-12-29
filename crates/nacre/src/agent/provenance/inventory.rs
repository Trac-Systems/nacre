use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    io::{BufReader, Read},
    marker::PhantomData,
};

use serde::{
    Deserializer,
    de::{self, DeserializeOwned, DeserializeSeed, IgnoredAny, MapAccess, Visitor},
};

use super::{Inventory, Review};
use crate::local::agent::{Error, Result};

pub(super) fn read<S: for<'de> DeserializeSeed<'de, Value = T>, T>(
    file: impl Read,
    seed: S,
) -> Result<T> {
    let mut json = serde_json::Deserializer::from_reader(BufReader::new(file));
    let value = seed.deserialize(&mut json).map_err(|_| Error::Provenance)?;
    json.end().map_err(|_| Error::Provenance)?;
    Ok(value)
}

pub(super) struct Typed<T>(pub PhantomData<T>);

impl<'de, T: DeserializeOwned> DeserializeSeed<'de> for Typed<T> {
    type Value = T;

    fn deserialize<D: Deserializer<'de>>(self, input: D) -> std::result::Result<T, D::Error> {
        T::deserialize(input)
    }
}

pub(super) struct Publication<'a, H> {
    pub reviews: &'a BTreeSet<&'a str>,
    pub history: H,
}

impl<'de, H: DeserializeSeed<'de>> DeserializeSeed<'de> for Publication<'_, H> {
    type Value = Inventory<H::Value>;

    fn deserialize<D: Deserializer<'de>>(
        self,
        input: D,
    ) -> std::result::Result<Self::Value, D::Error> {
        input.deserialize_map(self)
    }
}

impl<'de, H: DeserializeSeed<'de>> Visitor<'de> for Publication<'_, H> {
    type Value = Inventory<H::Value>;

    fn expecting(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str("a publication inventory")
    }

    fn visit_map<A: MapAccess<'de>>(
        self,
        mut map: A,
    ) -> std::result::Result<Self::Value, A::Error> {
        let mut version = None;
        let mut scripts = None;
        let mut reviews = None;
        let mut history = None;
        let mut history_seed = Some(self.history);
        while let Some(field) = map.next_key::<String>()? {
            match field.as_str() {
                "version" if version.is_none() => version = Some(map.next_value()?),
                "scripts" if scripts.is_none() => {
                    scripts = Some(map.next_value_seed(Selected::<String>::new(&BTreeSet::new()))?);
                }
                "reviews" if reviews.is_none() => {
                    reviews = Some(map.next_value_seed(Selected::<Review>::new(self.reviews))?);
                }
                "history" if history_seed.is_some() => {
                    history = Some(map.next_value_seed(history_seed.take().expect("checked"))?);
                }
                _ => return Err(de::Error::custom("unexpected inventory field")),
            }
        }
        Ok(Inventory {
            version: version.ok_or_else(|| de::Error::missing_field("version"))?,
            _scripts: scripts.ok_or_else(|| de::Error::missing_field("scripts"))?,
            reviews: reviews.ok_or_else(|| de::Error::missing_field("reviews"))?,
            history: history.ok_or_else(|| de::Error::missing_field("history"))?,
        })
    }
}

pub(super) struct Selected<'a, V> {
    keys: &'a BTreeSet<&'a str>,
    value: PhantomData<V>,
}

impl<'a, V> Selected<'a, V> {
    pub(super) fn new(keys: &'a BTreeSet<&'a str>) -> Self {
        Self {
            keys,
            value: PhantomData,
        }
    }
}

impl<'de, V: DeserializeOwned> DeserializeSeed<'de> for Selected<'_, V> {
    type Value = BTreeMap<String, V>;

    fn deserialize<D: Deserializer<'de>>(
        self,
        input: D,
    ) -> std::result::Result<Self::Value, D::Error> {
        input.deserialize_map(self)
    }
}

impl<'de, V: DeserializeOwned> Visitor<'de> for Selected<'_, V> {
    type Value = BTreeMap<String, V>;

    fn expecting(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str("an inventory map")
    }

    fn visit_map<A: MapAccess<'de>>(
        self,
        mut map: A,
    ) -> std::result::Result<Self::Value, A::Error> {
        let mut selected = BTreeMap::new();
        while let Some(key) = map.next_key::<String>()? {
            let value = map.next_value()?;
            if self.keys.contains(key.as_str()) {
                selected.insert(key, value);
            }
        }
        Ok(selected)
    }
}

pub(super) struct Script<'a>(pub &'a str);

impl<'de> DeserializeSeed<'de> for Script<'_> {
    type Value = (u16, Option<String>);

    fn deserialize<D: Deserializer<'de>>(
        self,
        input: D,
    ) -> std::result::Result<Self::Value, D::Error> {
        input.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for Script<'_> {
    type Value = (u16, Option<String>);

    fn expecting(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str("an inventory with a script map")
    }

    fn visit_map<A: MapAccess<'de>>(
        self,
        mut map: A,
    ) -> std::result::Result<Self::Value, A::Error> {
        let mut version = None;
        let mut scripts = None;
        while let Some(field) = map.next_key::<String>()? {
            match field.as_str() {
                "version" if version.is_none() => version = Some(map.next_value()?),
                "scripts" if scripts.is_none() => {
                    let keys = BTreeSet::from([self.0]);
                    scripts = Some(map.next_value_seed(Selected::<String>::new(&keys))?);
                }
                "version" | "scripts" => return Err(de::Error::custom("repeated inventory field")),
                _ => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        let version = version.ok_or_else(|| de::Error::missing_field("version"))?;
        let mut scripts = scripts.ok_or_else(|| de::Error::missing_field("scripts"))?;
        Ok((version, scripts.remove(self.0)))
    }
}
