//! Verify a public founding bundle from the bundle and its inventory alone.
//!
//! Every member is compared with the inventory by name, kind, length and
//! SHA-256 before it is decoded. An extra or missing member refuses. All
//! pins and G are recomputed from the bundled sources, and the catalog is
//! walked from the Pool and Suites roots with the public tokenizer: every
//! object file must be reached exactly once under its listed kind, within
//! the installer bounds.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};

use nacre_codec::{Decode, Hash, HashContext, h};
use nacre_exam::{Catalog, CatalogPins, CatalogSource, ObjectKey, ObjectKind, StagedObject};
use nacre_model::Profile;
use nacre_rules::{DEFINITION_FILES, FoundingDocuments, GENESIS_BYTES, Genesis};
use nacre_store::Manifest;
use sha2::{Digest, Sha256};

use crate::{
    Error, Result,
    bundle::{
        Entry as InventoryEntry, Inventory, LICENSE, MAX_CATALOG_BYTES, MAX_CATALOG_OBJECTS, Role,
        TOKENIZER_DIR, catalog_kind,
    },
    derive::{self, Derived, Settings, Sources},
    files, hex,
};

/// Independently authenticated values to compare with the derivation.
#[derive(Clone, Copy, Debug, Default)]
pub struct Expectations {
    pub genesis: Option<Hash>,
    pub revision: Option<Hash>,
}

/// A verified bundle and the values its report prints.
#[derive(Debug)]
pub struct Verified {
    pub derived: Derived,
    pub settings: Settings,
    pub sources: Sources,
    pub files: u64,
    pub bytes: u64,
    pub catalog_objects: u64,
    pub catalog_bytes: u64,
}

pub(crate) fn sha256(raw: &[u8]) -> String {
    hex::encode(&Sha256::digest(raw))
}

#[derive(Default)]
struct Contents {
    genesis: Option<Vec<u8>>,
    parameters: Option<Vec<u8>>,
    spec: Option<(String, Vec<u8>)>,
    definitions: [Option<Vec<u8>>; 16],
    typed: BTreeMap<&'static str, Vec<u8>>,
    objects: BTreeMap<Hash, Listed>,
    artifacts: [Option<Vec<u8>>; 3],
    license: Option<Vec<u8>>,
}

/// A catalog object checked against the inventory when it was listed. Its
/// bytes stay on disk and are read again only when staging reaches it, so
/// verification never holds the whole catalog in memory.
struct Listed {
    kind: ObjectKind,
    length: u64,
    sha256: String,
    name: String,
}

fn missing(name: &str) -> Error {
    Error::refused(format!("missing bundle member {name}"))
}

impl Contents {
    fn insert(&mut self, entry: &InventoryEntry, role: Role, raw: Vec<u8>) -> Result<()> {
        let (name, kind) = (entry.name.as_str(), entry.kind.as_str());
        match role {
            Role::Genesis => self.genesis = Some(raw),
            Role::Parameters => self.parameters = Some(raw),
            Role::Spec => {
                let file = name.rsplit('/').next().expect("member name");
                if self.spec.replace((file.into(), raw)).is_some() {
                    return Err(Error::refused(
                        "the bundle has more than one founding document",
                    ));
                }
            }
            Role::Definition(i) => self.definitions[i] = Some(raw),
            Role::Typed(file) => {
                self.typed.insert(file, raw);
            }
            Role::Object(id) => {
                let kind = catalog_kind(kind).expect("checked catalog kind");
                self.objects.insert(
                    id,
                    Listed {
                        kind,
                        length: entry.length,
                        sha256: entry.sha256.clone(),
                        name: entry.name.clone(),
                    },
                );
            }
            Role::Artifact(i) => self.artifacts[i] = Some(raw),
            Role::License => self.license = Some(raw),
        }
        Ok(())
    }

    fn sources(&mut self) -> Result<(Vec<u8>, String, Sources)> {
        let genesis = self.genesis.take().ok_or_else(|| missing("genesis.nbe"))?;
        let (spec_name, spec) = self
            .spec
            .take()
            .ok_or_else(|| missing("definition/<founding document>"))?;
        let mut definitions = Vec::with_capacity(16);
        for (raw, name) in self.definitions.iter_mut().zip(DEFINITION_FILES) {
            definitions.push(
                raw.take()
                    .ok_or_else(|| missing(&format!("definition/{name}")))?,
            );
        }
        let mut typed = |name: &str| {
            self.typed
                .remove(name)
                .ok_or_else(|| missing(&format!("definition/{name}")))
        };
        let sources = Sources {
            spec,
            definitions: definitions.try_into().expect("sixteen definitions"),
            parameters: Vec::new(),
            reward_table: typed("reward-table.nbe")?,
            tokenizer: typed("tokenizer.nbe")?,
            scorer: typed("scorer.nbe")?,
            coefficients: typed("coefficients.nbe")?,
            inverse_root: typed("inverse-root.nbe")?,
        };
        let parameters = self
            .parameters
            .take()
            .ok_or_else(|| missing("parameters.nbe"))?;
        let sources = Sources {
            parameters,
            ..sources
        };
        Ok((genesis, spec_name, sources))
    }
}

/// Serve the bundle objects by bare ID from disk and record each reached
/// object. Each read is checked again against its inventory entry.
struct BundleCatalog<'a> {
    bundle: &'a Path,
    objects: &'a BTreeMap<Hash, Listed>,
    retained: BTreeMap<Hash, StagedObject>,
    bytes: u64,
}

impl BundleCatalog<'_> {
    fn read(&self, listed: &Listed) -> Result<Vec<u8>> {
        let raw = files::read(&files::join(self.bundle, &listed.name), listed.length)?;
        if raw.len() as u64 != listed.length || sha256(&raw) != listed.sha256 {
            return Err(Error::refused(format!(
                "{} differs from its inventory length or SHA-256",
                listed.name
            )));
        }
        Ok(raw)
    }
}

impl CatalogSource for BundleCatalog<'_> {
    fn fetch(&mut self, key: ObjectKey, max_bytes: usize) -> nacre_exam::Result<Option<Vec<u8>>> {
        let Some(listed) = self.objects.get(&key.id) else {
            return Ok(None);
        };
        if listed.kind != key.kind {
            return Err(nacre_exam::Error::Storage(format!(
                "objects/{} is listed as {} but reached as {}",
                hex::encode(&key.id),
                listed.kind.name(),
                key.kind.name()
            )));
        }
        if listed.length > max_bytes.min(key.kind.max_bytes()) as u64 {
            return Err(nacre_exam::Error::WrongCopy(key));
        }
        self.read(listed)
            .map(Some)
            .map_err(|error| nacre_exam::Error::Storage(error.to_string()))
    }

    fn retain(&mut self, object: StagedObject, _raw: &[u8]) -> nacre_exam::Result<()> {
        if let Some(previous) = self.retained.insert(object.key.id, object) {
            return Err(nacre_exam::Error::Storage(format!(
                "object ID {} is reached as both {} and {}",
                hex::encode(&object.key.id),
                previous.key.kind.name(),
                object.key.kind.name()
            )));
        }
        self.bytes = self.bytes.saturating_add(object.bytes);
        if self.retained.len() as u64 > MAX_CATALOG_OBJECTS || self.bytes > MAX_CATALOG_BYTES {
            return Err(nacre_exam::Error::Limit("installer catalog bounds"));
        }
        Ok(())
    }
}

fn profile_of(genesis: &Genesis) -> Result<Profile> {
    for profile in [Profile::Nacre, Profile::NacreTiny] {
        if Manifest::genesis(profile)?.model_hash() == genesis.zero_model {
            return Ok(profile);
        }
    }
    Err(Error::refused("genesis zero model is neither profile's"))
}

pub fn verify(bundle: &Path, inventory: &Path, expect: &Expectations) -> Result<Verified> {
    verify_with(bundle, &Inventory::read(inventory)?, expect)
}

pub fn verify_with(
    bundle: &Path,
    inventory: &Inventory,
    expect: &Expectations,
) -> Result<Verified> {
    let names = files::tree(bundle)?;
    let listed: BTreeSet<&str> = inventory.files.iter().map(|e| e.name.as_str()).collect();
    if let Some(extra) = names.iter().find(|name| !listed.contains(name.as_str())) {
        return Err(Error::refused(format!("extra bundle member {extra}")));
    }
    let present: BTreeSet<&str> = names.iter().map(String::as_str).collect();
    if let Some(entry) = inventory
        .files
        .iter()
        .find(|e| !present.contains(e.name.as_str()))
    {
        return Err(missing(&entry.name));
    }

    let mut contents = Contents::default();
    let mut bytes = 0u64;
    for entry in &inventory.files {
        let role = Role::of(&entry.name)?;
        let kind_matches = match role.kind() {
            Some(kind) => kind == entry.kind,
            None => catalog_kind(&entry.kind).is_some(),
        };
        if !kind_matches {
            return Err(Error::refused(format!(
                "{} is listed with kind {}",
                entry.name, entry.kind
            )));
        }
        if entry.length > role.max_length(&entry.kind) {
            return Err(Error::refused(format!(
                "{} is listed with {} bytes, more than its kind admits",
                entry.name, entry.length
            )));
        }
        let raw = files::read(&files::join(bundle, &entry.name), entry.length)?;
        if raw.len() as u64 != entry.length || sha256(&raw) != entry.sha256 {
            return Err(Error::refused(format!(
                "{} differs from its inventory length or SHA-256",
                entry.name
            )));
        }
        bytes += entry.length;
        contents.insert(entry, role, raw)?;
    }

    let (genesis_raw, spec, sources) = contents.sources()?;
    if genesis_raw.len() != GENESIS_BYTES {
        return Err(Error::refused("genesis.nbe is not a 274-byte Genesis"));
    }
    let genesis = Genesis::decode_exact(&genesis_raw)?;
    let profile = profile_of(&genesis)?;
    let revision = FoundingDocuments::from_raw(
        &sources.spec,
        sources.definitions.each_ref().map(Vec::as_slice),
    )?
    .source_revision();
    if expect.revision.is_some_and(|expected| expected != revision)
        || inventory.source_revision != hex::encode(&revision)
    {
        return Err(Error::refused("founding source revision SHA-256 differs"));
    }
    let settings = Settings {
        network: genesis.network.id(),
        fork: 0,
        time_ms: genesis.time_ms,
        profile,
        revision,
        spec,
        calibration: None,
    };
    let mut catalog = BundleCatalog {
        bundle,
        objects: &contents.objects,
        retained: BTreeMap::new(),
        bytes: 0,
    };
    let root = |id: &Hash, kind: ObjectKind| match contents.objects.get(id) {
        Some(listed) if listed.kind == kind => catalog.read(listed),
        _ => Err(missing(&format!(
            "{} objects/{}",
            kind.name(),
            hex::encode(id)
        ))),
    };
    // A bundle carries no measured rate: the production table binds the
    // InitialWork it commits, which the genesis pin authenticates below.
    let derived = derive::derive_committed(
        &settings,
        &sources,
        &root(&genesis.pool, ObjectKind::Pool)?,
        &root(&genesis.guards, ObjectKind::Suites)?,
    )?;
    if derived.pins[5] != genesis_raw {
        return Err(Error::refused(
            "genesis.nbe differs from the founding derivation",
        ));
    }

    for (raw, pin) in contents.artifacts.iter().zip(nacre_text::ARTIFACTS) {
        let raw = raw
            .as_ref()
            .ok_or_else(|| missing(&format!("{TOKENIZER_DIR}/{}", pin.name)))?;
        if raw.len() as u64 != pin.length || Sha256::digest(raw).as_slice() != pin.sha256 {
            return Err(Error::refused(format!(
                "{TOKENIZER_DIR}/{} differs from its pinned artifact",
                pin.name
            )));
        }
    }
    match &contents.license {
        Some(raw) if raw == nacre_text::TOKENIZER_LICENSE => {}
        Some(_) => return Err(Error::refused("the tokenizer license differs")),
        None => return Err(missing(&format!("{TOKENIZER_DIR}/{LICENSE}"))),
    }
    let tokenizer_dir = bundle.join(TOKENIZER_DIR);
    let tokenizer =
        nacre_text::Tokenizer::load_files(|name| fs::File::open(tokenizer_dir.join(name)))?;

    let pins = CatalogPins {
        pool: genesis.pool,
        suites: genesis.guards,
        tokenizer: genesis.tokenizer,
    };
    Catalog::stage(pins, &tokenizer, &mut catalog)?;
    for (id, listed) in &contents.objects {
        match catalog.retained.get(id) {
            Some(object) if object.key.kind == listed.kind && object.bytes == listed.length => {}
            Some(_) => {
                return Err(Error::refused(format!(
                    "objects/{} differs in kind or length from the catalog",
                    hex::encode(id)
                )));
            }
            None => {
                return Err(Error::refused(format!(
                    "objects/{} is not reached from the Pool and Suites roots",
                    hex::encode(id)
                )));
            }
        }
    }

    let genesis_id = derived.genesis_id();
    if inventory.genesis != hex::encode(&genesis_id) {
        return Err(Error::refused(
            "the inventory genesis ID differs from the derivation",
        ));
    }
    if expect
        .genesis
        .is_some_and(|expected| expected != genesis_id)
    {
        return Err(Error::refused(
            "the derived genesis ID differs from the expected G",
        ));
    }
    Ok(Verified {
        derived,
        settings,
        sources,
        files: inventory.files.len() as u64,
        bytes,
        catalog_objects: catalog.retained.len() as u64,
        catalog_bytes: catalog.bytes,
    })
}

impl Verified {
    /// The canonical report. The independent Python verifier prints the
    /// same lines from its own derivation.
    pub fn report(&self) -> String {
        let bundle = &self.derived.bundle;
        let (rules, state, upgrade) = (&bundle.rules, &bundle.state, &bundle.upgrade);
        let mut out = String::new();
        let mut line = |text: String| {
            out.push_str(&text);
            out.push('\n');
        };
        line("nacre-founding-verification 1".into());
        line(format!(
            "source-revision {}",
            hex::encode(&self.derived.source_revision)
        ));
        line(format!("network {}", self.settings.network));
        line(format!("fork {}", self.settings.fork));
        line(format!("time-ms {}", self.settings.time_ms));
        line(format!(
            "profile {}",
            derive::profile_name(self.settings.profile)
        ));
        line(format!("bundle-files {}", self.files));
        line(format!("bundle-bytes {}", self.bytes));
        line(format!("catalog-objects {}", self.catalog_objects));
        line(format!("catalog-bytes {}", self.catalog_bytes));
        line(format!("id UpgradeSpec {}", hex::encode(&rules.spec_hash)));
        for format in self.derived.bundle.formats().catalog() {
            line(format!(
                "id FormatDefinition {:02} {} {}",
                format.file,
                format.version,
                hex::encode(&format.definition)
            ));
        }
        let ids = [
            ("Formats", rules.formats),
            ("ParameterTable", rules.parameters),
            ("RewardTable", rules.reward_table),
            ("Tokenizer", rules.tokenizer),
            ("Scorer", rules.scorer),
            (
                "Coefficients",
                h(HashContext::Coefficients, &self.sources.coefficients),
            ),
            (
                "InverseRoot",
                h(HashContext::InverseRoot, &self.sources.inverse_root),
            ),
            ("Pool", rules.pool),
            ("Suites", rules.guards),
            ("RuleSet", self.derived.ids[4]),
            ("UpgradeState", self.derived.ids[3]),
            ("Manifest", self.derived.ids[1]),
            ("State", self.derived.ids[2]),
            ("Genesis", self.derived.ids[5]),
        ];
        for (kind, id) in ids {
            line(format!("id {kind} {}", hex::encode(&id)));
        }
        line(format!(
            "rules predecessor {}",
            hex::encode(&rules.predecessor)
        ));
        line(format!(
            "rules bridge {}",
            rules.bridge.map_or("none".into(), |id| hex::encode(&id))
        ));
        line(format!("state ledger {}", hex::encode(&state.ledger)));
        line(format!(
            "state balances {}",
            if state.ledger == [0; 32] {
                "0"
            } else {
                "unknown"
            }
        ));
        line(format!("state minimum {}", state.minimum));
        line(format!("state supply {}", state.supply));
        line(format!("state epoch-supply {}", state.epoch_supply));
        line(format!("state tail {}", u8::from(state.tail)));
        line(format!("state base-rate {}", state.base_rate));
        line(format!("upgrade active {}", hex::encode(&upgrade.active)));
        line(format!("upgrade proposals {}", upgrade.proposals().len()));
        let preimages = [
            "Formats",
            "Manifest",
            "State",
            "UpgradeState",
            "RuleSet",
            "Genesis",
        ];
        for (kind, pin) in preimages.iter().zip(&self.derived.pins) {
            line(format!("preimage {kind} {}", hex::encode(pin)));
        }
        line(format!("G {}", hex::encode(&self.derived.genesis_id())));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn object(i: u64, kind: ObjectKind, bytes: u64) -> StagedObject {
        let mut id = [0; 32];
        id[..8].copy_from_slice(&i.to_le_bytes());
        StagedObject {
            key: ObjectKey::new(kind, id),
            bytes,
            parts: 1,
        }
    }

    #[test]
    fn bundle_catalog_refuses_beyond_the_installer_bounds_and_id_collisions() {
        let objects = BTreeMap::new();
        let mut catalog = BundleCatalog {
            bundle: Path::new("."),
            objects: &objects,
            retained: BTreeMap::new(),
            bytes: 0,
        };
        for i in 0..MAX_CATALOG_OBJECTS {
            catalog.retain(object(i, ObjectKind::Blob, 1), &[]).unwrap();
        }
        assert!(matches!(
            catalog.retain(object(MAX_CATALOG_OBJECTS, ObjectKind::Blob, 1), &[]),
            Err(nacre_exam::Error::Limit(_))
        ));

        let mut catalog = BundleCatalog {
            bundle: Path::new("."),
            objects: &objects,
            retained: BTreeMap::new(),
            bytes: 0,
        };
        catalog
            .retain(object(0, ObjectKind::Blob, MAX_CATALOG_BYTES), &[])
            .unwrap();
        assert!(catalog.retain(object(1, ObjectKind::Blob, 1), &[]).is_err());

        let mut catalog = BundleCatalog {
            bundle: Path::new("."),
            objects: &objects,
            retained: BTreeMap::new(),
            bytes: 0,
        };
        catalog.retain(object(7, ObjectKind::Blob, 1), &[]).unwrap();
        assert!(matches!(
            catalog.retain(object(7, ObjectKind::Source, 1), &[]),
            Err(nacre_exam::Error::Storage(_))
        ));
    }

    #[test]
    fn bundle_catalog_refuses_a_kind_other_than_listed() {
        let bundle = std::env::temp_dir().join(format!("nacre-verify-read-{}", std::process::id()));
        fs::create_dir_all(bundle.join("objects")).unwrap();
        let raw = vec![1, 0, 0];
        let name = format!("objects/blob-{}", hex::encode(&[3; 32]));
        fs::write(files::join(&bundle, &name), &raw).unwrap();
        let mut objects = BTreeMap::new();
        objects.insert(
            [3; 32],
            Listed {
                kind: ObjectKind::Blob,
                length: 3,
                sha256: sha256(&raw),
                name: name.clone(),
            },
        );
        let mut catalog = BundleCatalog {
            bundle: &bundle,
            objects: &objects,
            retained: BTreeMap::new(),
            bytes: 0,
        };
        assert!(
            catalog
                .fetch(ObjectKey::new(ObjectKind::Blob, [3; 32]), 16)
                .unwrap()
                .is_some()
        );
        assert!(
            catalog
                .fetch(ObjectKey::new(ObjectKind::Source, [3; 32]), 16)
                .is_err()
        );
        assert!(
            catalog
                .fetch(ObjectKey::new(ObjectKind::Blob, [4; 32]), 16)
                .unwrap()
                .is_none()
        );
        assert!(
            catalog
                .fetch(ObjectKey::new(ObjectKind::Blob, [3; 32]), 2)
                .is_err()
        );
        // A copy changed on disk after listing is refused when it is read.
        fs::write(files::join(&bundle, &name), [1, 0, 1]).unwrap();
        assert!(
            catalog
                .fetch(ObjectKey::new(ObjectKind::Blob, [3; 32]), 16)
                .is_err()
        );
        fs::remove_dir_all(&bundle).unwrap();
    }
}
