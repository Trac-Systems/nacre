use crate::local::Verification as Verify;
use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{Code, Hash};

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) enum Codec {
    #[serde(rename = "none-v1")]
    None,
    #[serde(rename = "gzip-v1")]
    Gzip,
    #[serde(rename = "bzip2-v1")]
    Bzip2,
    #[serde(other)]
    Unknown,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) enum Format {
    #[serde(rename = "text-v1")]
    Text,
    #[serde(rename = "jsonl-v1")]
    Lines,
    #[serde(rename = "json-v1")]
    Json,
    #[serde(rename = "trees-v1")]
    Trees,
    #[serde(rename = "mediawiki-v1")]
    MediaWiki,
    #[serde(rename = "parquet-v1")]
    Parquet,
    #[serde(other)]
    Unknown,
}

pub(super) fn path_name(path: &str) -> Option<&str> {
    if path.contains(['\\', '\0', ':'])
        || path
            .split('/')
            .any(|part| matches!(part, "" | "." | ".." | ".git"))
    {
        return None;
    }
    path.rsplit('/').next()
}

impl Format {
    pub(super) fn check(self, path: &str, codec: Codec, column: Option<&str>) -> Result<(), Code> {
        let basename = path_name(path).ok_or_else(|| Verify::FetchPath.refuse())?;
        let name = match codec {
            Codec::None => Some(basename),
            Codec::Gzip => basename.strip_suffix(".gz"),
            Codec::Bzip2 => basename.strip_suffix(".bz2"),
            Codec::Unknown => return Err(Code::Unsupported),
        }
        .ok_or_else(|| Verify::CompressionSuffix.refuse())?;
        let tree = name == "trees.jsonl" || name.ends_with(".trees.jsonl");
        let matches = match self {
            Self::Text => name.ends_with(".txt") || name.ends_with(".md"),
            Self::Lines => name.ends_with(".jsonl") && !tree,
            Self::Json => name.ends_with(".json"),
            Self::Trees => tree,
            Self::MediaWiki => {
                let digits =
                    |text: &str| !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
                name.ends_with(".xml")
                    || name.rsplit_once(".xml-p").is_some_and(|(_, range)| {
                        range
                            .split_once('p')
                            .is_some_and(|(lo, hi)| digits(lo) && digits(hi))
                    })
            }
            Self::Unknown => return Err(Code::Unsupported),
            Self::Parquet => {
                codec == Codec::None
                    && name.ends_with(".parquet")
                    && column.is_some_and(|column| !column.is_empty() && column != "id")
            }
        };
        if !matches || self != Self::Parquet && column.is_some() {
            return Err(Verify::Format.refuse());
        }
        Ok(())
    }
}

pub(super) fn column<'de, D: serde::Deserializer<'de>>(
    input: D,
) -> Result<Option<String>, D::Error> {
    String::deserialize(input).map(Some)
}

fn sha256<'de, D: serde::Deserializer<'de>>(input: D) -> Result<Hash, D::Error> {
    use serde::de::Error as _;

    let hex = String::deserialize(input)?;
    if !hex
        .bytes()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(D::Error::custom("invalid SHA-256"));
    }
    let digest = blake3::Hash::from_hex(hex).map_err(|_| D::Error::custom("invalid SHA-256"))?;
    Ok(*digest.as_bytes())
}

#[derive(Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct PinRow {
    pub(super) path: String,
    pub(super) bytes: u64,
    #[serde(deserialize_with = "sha256")]
    pub(super) sha256: Hash,
    pub(super) codec: Codec,
    pub(super) format: Format,
    #[serde(default, deserialize_with = "column")]
    pub(super) column: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Pin {
    pub(super) version: u8,
    pub(super) files: Vec<PinRow>,
}

impl Pin {
    pub(super) fn check(&self, size: Option<u64>) -> Result<u64, Code> {
        if self.version != 2 || self.files.is_empty() {
            return Err(Verify::PinVersion.refuse());
        }
        let mut paths = BTreeSet::new();
        let mut total = 0u64;
        for row in &self.files {
            if row.bytes == 0 || !paths.insert(&row.path) {
                return Err(Verify::PinFiles.refuse());
            }
            row.format
                .check(&row.path, row.codec, row.column.as_deref())?;
            total = total.checked_add(row.bytes).ok_or(Code::TooLarge)?;
        }
        if size.is_some_and(|size| size != total) {
            return Err(Verify::PinSize.refuse());
        }
        Ok(total)
    }
}

pub(in crate::local) fn validate_fetch_pin(entry: &Value) -> Result<(), Code> {
    let candidate = &entry["fetch_pin"];
    if candidate.is_null()
        || candidate.is_array()
        || candidate.get("version").is_none() && candidate.get("git").is_some()
    {
        return Ok(());
    }
    let size = match &entry["size_bytes"] {
        Value::Null => None,
        value => Some(
            value
                .as_u64()
                .ok_or_else(|| Verify::ApprovalSize.refuse())?,
        ),
    };
    let pin = Pin::deserialize(candidate).map_err(|_| Verify::PinSchema.refuse())?;
    pin.check(size).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn fetched_pin_requires_version_and_exact_transform_fields() {
        let row = json!({
            "path": "part.parquet", "bytes": 12, "sha256": "00".repeat(32),
            "codec": "none-v1", "format": "parquet-v1", "column": "text",
        });
        let entry = |pin| json!({"size_bytes": 12, "fetch_pin": pin});
        let verified = |row| entry(json!({"version": 2, "files": [row]}));
        assert_eq!(validate_fetch_pin(&verified(row.clone())), Ok(()));
        assert_eq!(
            validate_fetch_pin(&entry(json!({"files": [row.clone()]}))),
            Err(Code::Unverified)
        );
        for column in [Value::Null, json!(""), json!("id"), json!(1)] {
            let mut row = row.clone();
            row["column"] = column;
            assert_eq!(validate_fetch_pin(&verified(row)), Err(Code::Unverified));
        }
        let mut row = row;
        row.as_object_mut().unwrap().remove("column");
        assert_eq!(validate_fetch_pin(&verified(row)), Err(Code::Unverified));
        for legacy in [
            Value::Null,
            json!([{"path": "data.json", "bytes": 12, "sha256": "00".repeat(32)}]),
            json!({"git": "rev", "extensions": [".json"]}),
        ] {
            assert_eq!(validate_fetch_pin(&entry(legacy)), Ok(()));
        }
    }
}
