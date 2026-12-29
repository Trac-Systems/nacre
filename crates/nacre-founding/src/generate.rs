//! Write the canonical pins and the definition record of one founding
//! network from its reviewed inputs.
//!
//! The output directory has the layout the offline operator commands read:
//! `definition.json` in the `{version,data}` envelope, `pins/` with the six
//! canonical preimages and `raw/` with the founding document, the sixteen
//! definitions and the typed inputs, byte for byte.

use std::path::{Path, PathBuf};

use nacre_codec::Hash;
use nacre_exam::ObjectKind;
use nacre_model::Profile;
use nacre_rules::{DEFINITION_FILES, FOUNDING_FORMAT_VERSION, MAX_DOCUMENT_BYTES, TokenizerBundle};
use serde::{Deserialize, Serialize};

use crate::{
    Error, Result,
    derive::{self, Derived, PIN_FILES, Rate, ReportRoots, Settings, Sources, TYPED_INPUTS},
    files, hex,
};

pub const DEFINITION_RECORD: &str = "definition.json";
pub const PINS_DIR: &str = "pins";
pub const RAW_DIR: &str = "raw";
const RECORD_MAX: u64 = 1 << 20;

/// The private JSON envelope of the operator handoff.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record<T> {
    pub version: u8,
    pub data: T,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProfileName {
    Nacre,
    NacreTiny,
}

impl ProfileName {
    pub fn profile(self) -> Profile {
        match self {
            Self::Nacre => Profile::Nacre,
            Self::NacreTiny => Profile::NacreTiny,
        }
    }

    fn of(profile: Profile) -> Self {
        match profile {
            Profile::Nacre => Self::Nacre,
            Profile::NacreTiny => Self::NacreTiny,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DocumentPin {
    pub name: String,
    pub version: u16,
    pub revision: Hash,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Split {
    pub activation: u64,
    pub parent: Hash,
    pub proposal: Hash,
    pub artifact: Option<Hash>,
    pub digest: Hash,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Calibration {
    pub hashes: u64,
    pub seconds: u64,
}

/// The definition record: revision, document name and hash, network, time,
/// profile, ordered document pins, empty splits, calibration and the six
/// expected IDs in pin order.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DefinitionRecord {
    pub revision: Hash,
    pub spec: String,
    pub spec_hash: Hash,
    pub network: u32,
    pub time_ms: u64,
    pub profile: ProfileName,
    pub documents: Vec<DocumentPin>,
    pub splits: Vec<Split>,
    pub calibration: Option<Calibration>,
    /// formats, manifest, state, upgrade, rules, genesis
    pub expected: [Hash; 6],
}

impl DefinitionRecord {
    fn new(settings: &Settings, derived: &Derived) -> Self {
        Self {
            revision: settings.revision,
            spec: settings.spec.clone(),
            spec_hash: derived.spec_hash,
            network: settings.network,
            time_ms: settings.time_ms,
            profile: ProfileName::of(settings.profile),
            documents: DEFINITION_FILES
                .iter()
                .map(|name| DocumentPin {
                    name: (*name).into(),
                    version: FOUNDING_FORMAT_VERSION,
                    revision: settings.revision,
                })
                .collect(),
            splits: Vec::new(),
            calibration: settings.calibration.map(|rate| Calibration {
                hashes: rate.hashes,
                seconds: rate.seconds,
            }),
            expected: derived.ids,
        }
    }

    /// The explicit settings this record binds. A record with splits, a
    /// different document selector or revision refuses.
    pub fn settings(&self) -> Result<Settings> {
        let documents_match = self.documents.len() == DEFINITION_FILES.len()
            && self
                .documents
                .iter()
                .zip(DEFINITION_FILES)
                .all(|(pin, name)| {
                    pin.name == name
                        && pin.version == FOUNDING_FORMAT_VERSION
                        && pin.revision == self.revision
                });
        if !documents_match {
            return Err(Error::refused(
                "definition record documents are not the sixteen founding selectors",
            ));
        }
        if !self.splits.is_empty() {
            return Err(Error::refused("a founding definition has no splits"));
        }
        Ok(Settings {
            network: self.network,
            fork: 0,
            time_ms: self.time_ms,
            profile: self.profile.profile(),
            revision: self.revision,
            spec: self.spec.clone(),
            calibration: self.calibration.map(|rate| Rate {
                hashes: rate.hashes,
                seconds: rate.seconds,
            }),
        })
    }

    pub fn read(dir: &Path) -> Result<Self> {
        let raw = files::read(&dir.join(DEFINITION_RECORD), RECORD_MAX)?;
        let record: Record<Self> = serde_json::from_slice(&raw)
            .map_err(|error| Error::refused(format!("definition record: {error}")))?;
        if record.version != 1 {
            return Err(Error::refused("definition record version"));
        }
        Ok(record.data)
    }
}

/// Read the founding document, the sixteen definitions and the typed inputs
/// from one directory, each bounded before it is read.
pub fn read_sources(dir: &Path, spec: &str, profile: Profile) -> Result<Sources> {
    files::directory(dir)?;
    derive::check_spec_name(spec)?;
    let document = |name: &str| files::read(&dir.join(name), MAX_DOCUMENT_BYTES as u64);
    let definitions = DEFINITION_FILES
        .map(document)
        .into_iter()
        .collect::<Result<Vec<_>>>()?;
    let mut sources = Sources {
        spec: document(spec)?,
        definitions: definitions.try_into().expect("sixteen definitions"),
        parameters: Vec::new(),
        reward_table: Vec::new(),
        tokenizer: Vec::new(),
        scorer: Vec::new(),
        coefficients: Vec::new(),
        inverse_root: Vec::new(),
    };
    for name in TYPED_INPUTS {
        *sources.typed_mut(name) =
            files::read(&dir.join(name), Sources::max_length(name, Some(profile)))?;
    }
    Ok(sources)
}

/// The staged copy of one catalog object in the `<kind>-<id>` layout of the
/// offline objects workspace.
pub fn staged_name(kind: ObjectKind, id: &Hash) -> String {
    format!("{}-{}", kind as u8, hex::encode(id))
}

/// The Pool 4 and Suites preimages the founding report names.
pub fn staged_roots(objects: &Path, roots: ReportRoots) -> Result<(Vec<u8>, Vec<u8>)> {
    files::directory(objects)?;
    let read = |kind: ObjectKind, id| {
        files::read(
            &objects.join(staged_name(kind, &id)),
            kind.max_bytes() as u64,
        )
    };
    Ok((
        read(ObjectKind::Pool, roots.pool)?,
        read(ObjectKind::Suites, roots.suites)?,
    ))
}

/// Require exactly the pinned tokenizer artifacts in `dir`.
pub fn check_tokenizer_dir(dir: &Path) -> Result<()> {
    files::directory(dir)?;
    TokenizerBundle::pinned()?.verify_files(dir)?;
    Ok(())
}

pub struct Generate {
    pub sources: PathBuf,
    pub objects: PathBuf,
    pub tokenizer: PathBuf,
    pub settings: Settings,
    pub out: PathBuf,
}

/// Derive, check and write one founding definition. Nothing is published
/// unless every check passes.
pub fn generate(args: &Generate) -> Result<Derived> {
    let settings = &args.settings;
    let sources = read_sources(&args.sources, &settings.spec, settings.profile)?;
    let (pool, suites) = staged_roots(&args.objects, derive::report_roots(&sources.spec)?)?;
    let derived = derive::derive(settings, &sources, &pool, &suites)?;
    check_tokenizer_dir(&args.tokenizer)?;

    let publication = files::Publication::new(&args.out)?;
    let root = publication.path();
    let pins = root.join(PINS_DIR);
    let raw = root.join(RAW_DIR);
    files::create_dir(&pins)?;
    files::create_dir(&raw)?;
    for (name, bytes) in PIN_FILES.iter().zip(&derived.pins) {
        files::write_new(&pins.join(name), bytes)?;
    }
    files::write_new(&raw.join(&settings.spec), &sources.spec)?;
    for (name, bytes) in DEFINITION_FILES.iter().zip(&sources.definitions) {
        files::write_new(&raw.join(name), bytes)?;
    }
    for name in TYPED_INPUTS {
        files::write_new(&raw.join(name), sources.typed(name))?;
    }
    let record = Record {
        version: 1,
        data: DefinitionRecord::new(settings, &derived),
    };
    let json = serde_json::to_vec(&record).expect("definition record serializes");
    files::write_new(&root.join(DEFINITION_RECORD), &json)?;
    publication.publish()?;
    Ok(derived)
}

/// The six expected IDs in pin order and G.
pub fn summary(derived: &Derived) -> String {
    let mut text = format!(
        "source-revision {}\n",
        hex::encode(&derived.source_revision)
    );
    for (name, id) in [
        "formats", "manifest", "state", "upgrade", "rules", "genesis",
    ]
    .iter()
    .zip(&derived.ids)
    {
        text.push_str(&format!("{name} {}\n", hex::encode(id)));
    }
    text.push_str(&format!("G {}\n", hex::encode(&derived.genesis_id())));
    text
}
