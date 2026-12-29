//! The public import bundle layout and its separately protected inventory.
//!
//! ```text
//! founding/genesis.nbe                  Genesis
//! founding/parameters.nbe               ParameterTable
//! founding/definition/<document>        UpgradeSpec (report-bearing founding document)
//! founding/definition/00-..15-*.md      FormatDefinition
//! founding/definition/<typed>.nbe       RewardTable, Tokenizer, Scorer, Coefficients, InverseRoot
//! founding/objects/<lowercase-id>       every catalog object reached from Pool and Suites
//! founding/tokenizer/<artifact>         TokenizerArtifact, and TOKENIZER-LICENSE as License
//! ```
//!
//! The installer reads `genesis.nbe`, `parameters.nbe`, `objects/` by bare ID
//! and `tokenizer/`. The `definition/` sources let any host recompute every
//! pin. Nothing else is a member: no stage, custody, archive or private file.

use nacre_codec::Hash;
use nacre_exam::ObjectKind;
use nacre_rules::DEFINITION_FILES;
use serde::{Deserialize, Serialize};

use crate::{Error, Result, derive::TYPED_INPUTS, hex};

pub const BUNDLE_NAME: &str = "founding";
pub const GENESIS: &str = "genesis.nbe";
pub const PARAMETERS: &str = "parameters.nbe";
pub const DEFINITION_DIR: &str = "definition";
pub const OBJECTS_DIR: &str = "objects";
pub const TOKENIZER_DIR: &str = "tokenizer";
pub const LICENSE: &str = "TOKENIZER-LICENSE";
/// The installer bounds for the initial catalog.
pub const MAX_CATALOG_OBJECTS: u64 = 262_144;
pub const MAX_CATALOG_BYTES: u64 = 1024 * 1024 * 1024;
pub const INVENTORY_VERSION: u8 = 1;
/// The release inventory bound: room for a catalog at the object bound
/// (about 232 bytes per listed object).
pub const MAX_INVENTORY_BYTES: u64 = 64 << 20;

pub const CATALOG_KINDS: [ObjectKind; 7] = [
    ObjectKind::Blob,
    ObjectKind::Source,
    ObjectKind::Document,
    ObjectKind::Problem,
    ObjectKind::Shard,
    ObjectKind::Suites,
    ObjectKind::Pool,
];

/// The release inventory: canonical name, kind, length and SHA-256 of
/// every bundle file in byte order of name, with the expected genesis ID.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Inventory {
    pub version: u8,
    pub genesis: String,
    pub source_revision: String,
    pub files: Vec<Entry>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub name: String,
    pub kind: String,
    pub length: u64,
    pub sha256: String,
}

impl Inventory {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut raw = serde_json::to_vec_pretty(self).expect("inventory serializes");
        raw.push(b'\n');
        raw
    }

    pub fn parse(raw: &[u8]) -> Result<Self> {
        if raw.len() as u64 > MAX_INVENTORY_BYTES {
            return Err(Error::refused("inventory is too large"));
        }
        let inventory: Self = serde_json::from_slice(raw)
            .map_err(|error| Error::refused(format!("inventory: {error}")))?;
        if inventory.version != INVENTORY_VERSION {
            return Err(Error::refused("inventory version"));
        }
        for pair in inventory.files.windows(2) {
            if pair[0].name.as_bytes() >= pair[1].name.as_bytes() {
                return Err(Error::refused(format!(
                    "inventory names are not unique and in byte order at {}",
                    pair[1].name
                )));
            }
        }
        if hex::parse_hash(&inventory.genesis).is_none()
            || hex::parse_hash(&inventory.source_revision).is_none()
            || inventory
                .files
                .iter()
                .any(|entry| hex::parse_hash(&entry.sha256).is_none())
        {
            return Err(Error::refused(
                "inventory digests are not lowercase hex IDs",
            ));
        }
        Ok(inventory)
    }

    pub(crate) fn read(path: &std::path::Path) -> Result<Self> {
        Self::parse(&crate::files::read(path, MAX_INVENTORY_BYTES)?)
    }
}

/// The role of one canonical bundle member.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    Genesis,
    Parameters,
    Spec,
    Definition(usize),
    Typed(&'static str),
    Object(Hash),
    Artifact(usize),
    License,
}

impl Role {
    /// Classify a canonical `/`-separated name. Every other name refuses.
    pub fn of(name: &str) -> Result<Self> {
        let unknown = || Error::refused(format!("{name:?} is not a bundle member"));
        match name.split_once('/') {
            None if name == GENESIS => Ok(Self::Genesis),
            None if name == PARAMETERS => Ok(Self::Parameters),
            Some((DEFINITION_DIR, file)) => {
                if let Some(i) = DEFINITION_FILES.iter().position(|&n| n == file) {
                    Ok(Self::Definition(i))
                } else if let Some(&typed) = TYPED_INPUTS[1..].iter().find(|&&n| n == file) {
                    Ok(Self::Typed(typed))
                } else {
                    crate::derive::check_spec_name(file).map_err(|_| unknown())?;
                    Ok(Self::Spec)
                }
            }
            Some((OBJECTS_DIR, file)) => {
                hex::parse_hash(file).map(Self::Object).ok_or_else(unknown)
            }
            Some((TOKENIZER_DIR, LICENSE)) => Ok(Self::License),
            Some((TOKENIZER_DIR, file)) => nacre_text::ARTIFACTS
                .iter()
                .position(|pin| pin.name == file)
                .map(Self::Artifact)
                .ok_or_else(unknown),
            _ => Err(unknown()),
        }
    }

    /// The largest admissible length of this member under its listed kind.
    pub fn max_length(self, kind: &str) -> u64 {
        match self {
            Self::Genesis => nacre_rules::GENESIS_BYTES as u64,
            Self::Parameters => crate::derive::TABLE_BYTES as u64,
            Self::Spec | Self::Definition(_) => nacre_rules::MAX_DOCUMENT_BYTES as u64,
            Self::Typed(name) => {
                crate::derive::Sources::max_length(name, Some(nacre_model::Profile::Nacre))
            }
            Self::Object(_) => catalog_kind(kind).map_or(0, |kind| kind.max_bytes() as u64),
            Self::Artifact(i) => nacre_text::ARTIFACTS[i].length,
            Self::License => nacre_text::TOKENIZER_LICENSE.len() as u64,
        }
    }

    /// The kind of every member except catalog objects, whose kind the
    /// catalog walk establishes.
    pub fn kind(self) -> Option<&'static str> {
        Some(match self {
            Self::Genesis => "Genesis",
            Self::Parameters => "ParameterTable",
            Self::Spec => "UpgradeSpec",
            Self::Definition(_) => "FormatDefinition",
            Self::Typed("reward-table.nbe") => "RewardTable",
            Self::Typed("tokenizer.nbe") => "Tokenizer",
            Self::Typed("scorer.nbe") => "Scorer",
            Self::Typed("coefficients.nbe") => "Coefficients",
            Self::Typed("inverse-root.nbe") => "InverseRoot",
            Self::Typed(_) => unreachable!("typed bundle input"),
            Self::Object(_) => return None,
            Self::Artifact(_) => "TokenizerArtifact",
            Self::License => "License",
        })
    }
}

pub fn catalog_kind(name: &str) -> Option<ObjectKind> {
    CATALOG_KINDS.into_iter().find(|kind| kind.name() == name)
}

pub fn object_name(id: &Hash) -> String {
    format!("{OBJECTS_DIR}/{}", hex::encode(id))
}

#[cfg(test)]
mod inventory_bounds {
    use super::*;

    fn inventory(files: usize) -> Inventory {
        let hash = |i: usize| format!("{i:064x}");
        Inventory {
            version: INVENTORY_VERSION,
            genesis: hash(1),
            source_revision: hash(2),
            files: (0..files)
                .map(|i| Entry {
                    name: format!("{OBJECTS_DIR}/document-{}", hash(i)),
                    kind: "Document".into(),
                    length: 16_777_216,
                    sha256: hash(i),
                })
                .collect(),
        }
    }

    #[test]
    fn inventory_bound_admits_a_catalog_at_the_object_bound() {
        let raw = inventory(MAX_CATALOG_OBJECTS as usize).to_bytes();
        assert!(raw.len() as u64 <= MAX_INVENTORY_BYTES, "{}", raw.len());
        assert!(raw.len() as u64 > 16 << 20);
        assert_eq!(
            Inventory::parse(&raw).unwrap().files.len(),
            MAX_CATALOG_OBJECTS as usize
        );
    }

    #[test]
    fn inventory_bound_edges() {
        let mut raw = inventory(1).to_bytes();
        raw.resize(MAX_INVENTORY_BYTES as usize, b' ');
        assert!(Inventory::parse(&raw).is_ok());
        raw.push(b' ');
        let error = Inventory::parse(&raw).unwrap_err();
        assert!(
            error.to_string().contains("inventory is too large"),
            "{error}"
        );
    }
}
