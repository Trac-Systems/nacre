//! Reader for disposable nacre-tiny replay fixtures.
//!
//! Authenticate the files and derive genesis from the specification. Verify
//! every selected height, including model changes, tiny panel scores, payouts,
//! balance paths and disputes. The order, exam and ledger tests also replay
//! the same bytes with their production codecs and state machines.
#![forbid(unsafe_code)]

mod blocks;
mod definitions;
mod metadata;
mod models;
mod record;

pub use blocks::Block;
pub use definitions::live_documents;
pub use nacre_codec::Hash;
pub use record::Record;

use std::collections::BTreeMap;
use std::fmt;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use serde::de::{Error as _, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::{Value, value::RawValue};
use sha2::{Digest, Sha256};

use metadata::Metadata;
use record::RawRecord;

/// These are fixture-reader limits, independent of the protocol's bulk limits.
pub const MAX_TRACE_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_RECORDS_PER_FILE: usize = 16_384;
const MAX_CHECKSUM_BYTES: usize = 4096;

#[derive(Debug)]
pub struct Error(String);

impl Error {
    fn invalid(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

impl From<nacre_codec::Error> for Error {
    fn from(error: nacre_codec::Error) -> Self {
        Self(error.to_string())
    }
}

impl From<nacre_store::Error> for Error {
    fn from(error: nacre_store::Error) -> Self {
        Self(error.to_string())
    }
}

pub type Result<T> = std::result::Result<T, Error>;

/// Layout selected from the source revision declared by the archive.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Archive {
    First,
    /// The current wire layout, shared by the second historical trace layout and
    /// the current prepared traces.
    Current,
}

/// Source revision of the first historical trace layout.
pub const FIRST_LAYOUT_SOURCE_REVISION: &str =
    "c7075513bac81226c5540477a9eedf60065c18ef60652a50eff4568b4bdcff72";
/// Source revision of the second historical trace layout.
pub const SECOND_LAYOUT_SOURCE_REVISION: &str =
    "c92933728c4ae02add00f7c766faaf58bae74fd7ab04cb5a2eef044ebcfc6c5c";

/// The committed trace set within a checkout.
fn trace_set(root: &Path) -> PathBuf {
    root.join("spec/traces")
}

impl Archive {
    fn from_revision(revision: Hash) -> Result<Self> {
        if revision == parse_hash(FIRST_LAYOUT_SOURCE_REVISION)? {
            Ok(Self::First)
        } else if revision == nacre_rules::SOURCE_REVISION
            || revision == parse_hash(SECOND_LAYOUT_SOURCE_REVISION)?
        {
            Ok(Self::Current)
        } else {
            Err(Error::invalid("unsupported trace source revision"))
        }
    }

    pub const fn height(self, stage: Stage) -> u64 {
        match (self, stage) {
            (_, Stage::Genesis) => 0,
            (Self::First, Stage::MainOne) => 9,
            (Self::First, Stage::MainTwo | Stage::Retry) => 26,
            (Self::Current, Stage::MainOne) => 18,
            (Self::Current, Stage::MainTwo | Stage::Retry) => 36,
        }
    }
}

/// The selected tip and its fixed ancestry within the tiny fixture set.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Stage {
    Genesis,
    MainOne,
    MainTwo,
    Retry,
}

impl Stage {
    pub const ALL: [Self; 4] = [Self::Genesis, Self::MainOne, Self::MainTwo, Self::Retry];

    pub const fn filename(self) -> &'static str {
        match self {
            Self::Genesis => "00-genesis.json",
            Self::MainOne => "01.json",
            Self::MainTwo => "02.json",
            Self::Retry => "01-retry.json",
        }
    }

    /// Legacy height of the first historical trace layout. Use Traces::height for a
    /// loaded archive.
    pub const fn height(self) -> u64 {
        Archive::First.height(self)
    }

    pub const fn parent(self) -> Option<Self> {
        match self {
            Self::Genesis => None,
            Self::MainOne | Self::Retry => Some(Self::Genesis),
            Self::MainTwo => Some(Self::MainOne),
        }
    }
}

struct RawFile {
    block: String,
    height: u64,
    objects: Vec<RawRecord>,
    summary: Metadata,
}

impl<'de> Deserialize<'de> for RawFile {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Records(#[serde(deserialize_with = "bounded_records")] Vec<RawRecord>);

        struct FileVisitor;
        impl<'de> Visitor<'de> for FileVisitor {
            type Value = RawFile;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a trace file")
            }

            fn visit_map<M: MapAccess<'de>>(
                self,
                mut map: M,
            ) -> std::result::Result<RawFile, M::Error> {
                let mut block = None;
                let mut height = None;
                let mut objects = None;
                let mut summary = Metadata(BTreeMap::new());
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "block" if block.is_none() => block = Some(map.next_value()?),
                        "height" if height.is_none() => height = Some(map.next_value()?),
                        "objects" if objects.is_none() => {
                            objects = Some(map.next_value::<Records>()?.0)
                        }
                        "block" | "height" | "objects" => {
                            return Err(M::Error::custom(format!("duplicate JSON key {key}")));
                        }
                        _ => summary.insert(key, map.next_value::<&RawValue>()?, 127)?,
                    }
                }
                Ok(RawFile {
                    block: block.ok_or_else(|| M::Error::missing_field("block"))?,
                    height: height.ok_or_else(|| M::Error::missing_field("height"))?,
                    objects: objects.ok_or_else(|| M::Error::missing_field("objects"))?,
                    summary,
                })
            }
        }
        deserializer.deserialize_map(FileVisitor)
    }
}

fn bounded_records<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Vec<RawRecord>, D::Error> {
    struct RecordsVisitor;
    impl<'de> Visitor<'de> for RecordsVisitor {
        type Value = Vec<RawRecord>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a bounded list of trace records")
        }

        fn visit_seq<S: SeqAccess<'de>>(
            self,
            mut seq: S,
        ) -> std::result::Result<Vec<RawRecord>, S::Error> {
            let mut records = Vec::new();
            while records.len() < MAX_RECORDS_PER_FILE {
                let Some(record) = seq.next_element()? else {
                    return Ok(records);
                };
                records.push(record);
            }
            if seq.next_element::<IgnoredAny>()?.is_some() {
                return Err(S::Error::custom("too many trace records"));
            }
            Ok(records)
        }
    }
    deserializer.deserialize_seq(RecordsVisitor)
}

/// One file's own records and JSON summaries. Lookup on the full trace set
/// includes ancestors; this view is useful for file-local coverage and metadata.
#[derive(Debug)]
pub struct TraceFile {
    tip: Hash,
    blocks: Vec<Block>,
    manifest: nacre_store::Manifest,
    summary: BTreeMap<String, Value>,
    index: BTreeMap<String, BTreeMap<Hash, Record>>,
}

impl TraceFile {
    fn parse(archive: Archive, stage: Stage, json: &[u8]) -> Result<Self> {
        if json.len() > MAX_TRACE_BYTES {
            return Err(Error::invalid("trace JSON exceeds size limit"));
        }
        let mut raw: RawFile = serde_json::from_slice(json)
            .map_err(|error| Error::invalid(format!("{}: {error}", stage.filename())))?;
        if raw.height != archive.height(stage) {
            return Err(Error::invalid(format!(
                "{}: wrong height",
                stage.filename()
            )));
        }
        let expected = match stage {
            Stage::Genesis => &[
                "balance_proofs",
                "base_rate",
                "chainwork",
                "improvements",
                "guards",
                "initial_state",
                "ledger",
                "network",
                "parameters",
                "pool",
                "profile",
                "puzzle",
                "reward_table",
                "rules",
                "seed_coins",
                "source_revision",
                "spendable_subsidy",
                "supply",
                "target",
                "test_only_keys",
                "tokenizer",
                "vector",
                "zero_model",
            ][..],
            Stage::MainOne => &[
                "blocks",
                "chainwork",
                "genesis",
                "improvements",
                "last_target",
                "supply",
            ],
            Stage::MainTwo => &[
                "blocks",
                "chainwork",
                "genesis",
                "improvements",
                "last_target",
                "supply",
                "funded_exam",
            ],
            Stage::Retry => &[
                "blocks",
                "chainwork",
                "genesis",
                "improvements",
                "last_target",
                "supply",
                "fork",
            ],
        };
        if raw.summary.0.len() != expected.len()
            || expected.iter().any(|key| !raw.summary.0.contains_key(*key))
        {
            return Err(Error::invalid(format!(
                "{}: missing or unknown top-level summary field",
                stage.filename()
            )));
        }
        let mut index: BTreeMap<String, BTreeMap<Hash, Record>> = BTreeMap::new();
        for (i, object) in raw.objects.into_iter().enumerate() {
            let description = format!("{} object {i} ({})", stage.filename(), object.kind);
            let record = Record::authenticate_in(archive, object)
                .map_err(|error| Error::invalid(format!("{description}: {error}")))?;
            let records = index.entry(record.kind().to_owned()).or_default();
            if records.insert(record.id(), record).is_some() {
                return Err(Error::invalid(format!("{description}: duplicate record")));
            }
        }
        let blocks = match raw.summary.0.remove("blocks") {
            None if stage == Stage::Genesis => Vec::new(),
            Some(Value::Array(rows))
                if rows.len() as u64
                    == archive.height(stage)
                        - stage.parent().map_or(0, |parent| archive.height(parent)) =>
            {
                rows.into_iter()
                    .map(|row| Block::parse(archive, row))
                    .collect::<Result<_>>()?
            }
            _ => return Err(Error::invalid("missing or incorrect block array")),
        };
        // Each stage publishes one model, shared by all subsequent payment
        // heights until the next successful edit.
        let manifests = index
            .get("Manifest")
            .filter(|m| m.len() == 1)
            .ok_or_else(|| Error::invalid("expected one local manifest"))?;
        let manifest = nacre_store::Manifest::decode(manifests.values().next().unwrap().wire())?;
        Ok(Self {
            manifest,
            blocks,
            tip: parse_hash(&raw.block)?,
            summary: raw.summary.0,
            index,
        })
    }

    /// Consecutive rows introduced by this file, in ascending height order.
    pub fn blocks(&self) -> &[Block] {
        &self.blocks
    }

    pub fn tip(&self) -> Hash {
        self.tip
    }

    pub fn summary(&self, key: &str) -> Option<&Value> {
        self.summary.get(key)
    }

    pub fn records(&self) -> impl Iterator<Item = &Record> {
        self.index.values().flat_map(|records| records.values())
    }

    pub fn get(&self, kind: &str, id: &Hash) -> Option<&Record> {
        self.index.get(kind)?.get(id)
    }
}

/// Shared repository fixture location for the CLI and cross-crate tests.
/// Defaults to the current `spec/traces`; set NACRE_TRACE_DIR at build time to test another set.
pub fn fixture_dir(root: impl AsRef<Path>) -> PathBuf {
    let relative = Path::new(option_env!("NACRE_TRACE_DIR").unwrap_or("spec/traces"));
    // The test suite also calls this for temporary repositories.
    assert!(
        !relative.as_os_str().is_empty()
            && relative
                .components()
                .all(|c| matches!(c, std::path::Component::Normal(_))),
        "NACRE_TRACE_DIR must be a relative path within the repository"
    );
    root.as_ref().join(relative)
}

/// Authenticate the fixed object inventory of the fixture genesis file.
/// Callers constructing new histories must check their own genesis and rules.
pub fn fixture_genesis_objects(root: impl AsRef<Path>) -> Result<TraceFile> {
    let dir = fixture_dir(root);
    let sums = read_bounded(&dir.join("SHA256SUMS"), MAX_CHECKSUM_BYTES)?;
    let pins = parse_checksums(&sums)?;
    let stage = Stage::Genesis;
    let bytes = read_bounded(&dir.join(stage.filename()), MAX_TRACE_BYTES)?;
    let actual: Hash = Sha256::digest(&bytes).into();
    if actual != pins[&stage] {
        return Err(Error::invalid("unchecked fixture genesis inventory"));
    }
    let revision = source_revision(&dir)?;
    let file = TraceFile::parse(Archive::from_revision(revision)?, stage, &bytes)?;
    check_revision(revision, &file)?;
    Ok(file)
}

/// All four files, authenticated against their SHA-256 manifest.
#[derive(Debug)]
pub struct Traces {
    archive: Archive,
    files: [TraceFile; 4],
}

impl Traces {
    /// Use the shared fixture location within a Nacre checkout.
    pub fn load(repo_root: impl AsRef<Path>) -> Result<Self> {
        Self::load_from(&repo_root, fixture_dir(&repo_root))
    }

    /// Verify the official set selected by its source revision.
    pub fn load_revision(repo_root: impl AsRef<Path>, revision: Hash) -> Result<Self> {
        Archive::from_revision(revision)?;
        let directory = trace_set(repo_root.as_ref());
        if source_revision(&directory)? != revision {
            return Err(Error::invalid("unexpected trace source revision"));
        }
        Self::load_from(repo_root, directory)
    }

    /// Keep the trusted specification root independent of the supplied directory.
    /// Check all four file pins before parsing any JSON.
    pub fn load_from(repo_root: impl AsRef<Path>, trace_dir: impl AsRef<Path>) -> Result<Self> {
        let root = repo_root.as_ref();
        let traces = Self::load_records(trace_dir.as_ref())?;
        traces.verify_definitions(Some(root))?;
        traces.verify_histories()?;
        Ok(traces)
    }

    /// Read the committed test vectors for a specific genesis, independently
    /// of the working tree's current definition files. Rebuild genesis from
    /// the definitions in the trace. `load` additionally checks the repository's
    /// definition bytes and fixture history.
    pub fn load_archived(repo_root: impl AsRef<Path>, genesis: Hash) -> Result<Self> {
        let directory = trace_set(repo_root.as_ref());
        let traces = Self::load_records(&directory)?;
        if traces.genesis()?.hash() != genesis {
            return Err(Error::invalid("unexpected archived genesis"));
        }
        traces.verify_definitions(None)?;
        Ok(traces)
    }

    fn load_records(trace_dir: &Path) -> Result<Self> {
        let sums = read_bounded(&trace_dir.join("SHA256SUMS"), MAX_CHECKSUM_BYTES)?;
        let pins = parse_checksums(&sums)?;
        let mut pinned_files = Vec::new();
        for stage in Stage::ALL {
            let path = trace_dir.join(stage.filename());
            let bytes = read_bounded(&path, MAX_TRACE_BYTES)?;
            let actual: Hash = Sha256::digest(&bytes).into();
            if actual != pins[&stage] {
                return Err(Error::invalid(format!(
                    "{}: SHA-256 mismatch; regenerate with python reference/py/make_traces.py --output-dir {}",
                    path.display(),
                    trace_dir.display()
                )));
            }
            pinned_files.push(bytes);
        }
        let revision = source_revision(trace_dir)?;
        let archive = Archive::from_revision(revision)?;
        let files = Stage::ALL
            .into_iter()
            .zip(pinned_files)
            .map(|(stage, bytes)| TraceFile::parse(archive, stage, &bytes))
            .collect::<Result<Vec<_>>>()?;
        let traces = Self {
            archive,
            files: files.try_into().expect("four trace files"),
        };
        check_revision(revision, traces.file(Stage::Genesis))?;
        traces.verify_shared_records()?;
        traces.verify_models()?;
        Ok(traces)
    }

    pub fn archive(&self) -> Archive {
        self.archive
    }

    pub fn height(&self, stage: Stage) -> u64 {
        self.archive.height(stage)
    }

    pub fn file(&self, stage: Stage) -> &TraceFile {
        &self.files[stage as usize]
    }

    /// A positive height on this branch, including earlier stages.
    pub fn block(&self, mut stage: Stage, height: u64) -> Result<&Block> {
        while let Some(parent) = stage.parent() {
            if height > self.height(parent) {
                let offset = height - self.height(parent) - 1;
                return usize::try_from(offset)
                    .ok()
                    .and_then(|i| self.file(stage).blocks().get(i))
                    .ok_or_else(|| Error::invalid("height outside selected history"));
            }
            stage = parent;
        }
        Err(Error::invalid("genesis has no block row"))
    }

    /// Look up a (type, ID) from the selected tip towards genesis. A sibling
    /// branch or a later file is never visible. The most recent occurrence
    /// supplies the JSON annotations when a key is repeated on the path.
    pub fn get(&self, stage: Stage, kind: &str, id: &Hash) -> Result<&Record> {
        for current in std::iter::successors(Some(stage), |stage| stage.parent()) {
            if let Some(record) = self.file(current).get(kind, id) {
                return Ok(record);
            }
        }
        Err(Error::invalid(format!(
            "{}: missing {kind} object {} on selected path",
            stage.filename(),
            hex(id)
        )))
    }

    /// Number of successfully authenticated records per type, counting every
    /// file occurrence once (including shared records on different paths).
    pub fn coverage(&self) -> BTreeMap<&str, usize> {
        let mut counts = BTreeMap::new();
        for file in &self.files {
            for record in file.records() {
                *counts.entry(record.kind()).or_default() += 1;
            }
        }
        counts
    }

    fn verify_shared_records(&self) -> Result<()> {
        for stage in Stage::ALL {
            for ancestor in std::iter::successors(stage.parent(), |stage| stage.parent()) {
                for record in self.file(stage).records() {
                    if let Some(previous) = self.file(ancestor).get(record.kind(), &record.id())
                        && previous.wire() != record.wire()
                    {
                        return Err(Error::invalid("conflicting bytes for a shared record ID"));
                    }
                }
            }
        }
        Ok(())
    }
}

/// Independent expectations for one file in a disposable node history.
/// List the common origin first, then each continuation after its parent file.
#[derive(Clone, Copy, Debug)]
pub struct NodeFilePin<'a> {
    pub name: &'a str,
    pub parent: Option<Hash>,
    pub tip: Hash,
    pub height: u64,
    pub state: Hash,
}

/// The test definition and report authorization supplied by the verifier.
/// Read these pins from a reviewed test recipe, independently of the trace.
#[derive(Clone, Debug)]
pub struct NodePins<'a> {
    pub source_revision: Hash,
    pub genesis: Hash,
    pub activation: Option<NodeActivation>,
    pub files: &'a [NodeFilePin<'a>],
}

#[derive(Clone, Debug)]
pub struct NodeActivation {
    pub proposal: Hash,
    pub evidence: Hash,
    pub registry: nacre_rules::outcome::Registry,
}

#[derive(Debug)]
struct NodeFile {
    parent: Option<usize>,
    blocks: Vec<Value>,
    records: BTreeMap<(String, Hash), Record>,
}

/// Authenticated fixture records and checked branch commitments. This reader
/// checks the archived wire and commitment relationships. Use the node's full
/// replay separately for execution, scoring and state derivation from inputs.
#[derive(Debug)]
pub struct NodeTrace {
    files: Vec<NodeFile>,
}

impl NodeTrace {
    /// Use a separate input directory and explicit test pins. SHA256SUMS
    /// detects container corruption, while the independent pins and embedded
    /// commitments authenticate the history even if that file is regenerated.
    pub fn load(directory: impl AsRef<Path>, pins: &NodePins<'_>) -> Result<Self> {
        let directory = directory.as_ref();
        if pins
            .files
            .first()
            .map(|file| (file.tip, file.height, file.parent))
            != Some((pins.genesis, 0, None))
        {
            return Err(Error::invalid("missing independently pinned test origin"));
        }
        if source_revision(directory)? != pins.source_revision {
            return Err(Error::invalid("test definition source revision"));
        }
        let sums = read_bounded(&directory.join("SHA256SUMS"), MAX_CHECKSUM_BYTES)?;
        let mut sums = checksum_entries(&sums)?;
        let mut indices = BTreeMap::new();
        let mut files = Vec::new();
        for (index, pin) in pins.files.iter().enumerate() {
            if !pin.name.ends_with(".json")
                || !matches!(
                    Path::new(pin.name)
                        .components()
                        .collect::<Vec<_>>()
                        .as_slice(),
                    [std::path::Component::Normal(_)]
                )
                || Path::new(pin.name)
                    .file_name()
                    .and_then(|name| name.to_str())
                    != Some(pin.name)
            {
                return Err(Error::invalid("invalid test trace filename"));
            }
            let checksum = sums
                .remove(pin.name)
                .ok_or_else(|| Error::invalid(format!("missing checksum for {}", pin.name)))?;
            let parent = match pin.parent {
                None if index == 0 => None,
                Some(id) => Some(
                    *indices
                        .get(&id)
                        .ok_or_else(|| Error::invalid("missing preceding test trace parent"))?,
                ),
                None => return Err(Error::invalid("second test origin")),
            };
            if indices.insert(pin.tip, index).is_some() {
                return Err(Error::invalid("duplicate test trace tip"));
            }
            let bytes = read_bounded(&directory.join(pin.name), MAX_TRACE_BYTES)?;
            if Hash::from(Sha256::digest(&bytes)) != checksum {
                return Err(Error::invalid(format!("{}: SHA-256 mismatch", pin.name)));
            }
            let mut raw: RawFile = serde_json::from_slice(&bytes)
                .map_err(|error| Error::invalid(format!("{}: {error}", pin.name)))?;
            if parse_hash(&raw.block)? != pin.tip || raw.height != pin.height {
                return Err(Error::invalid(format!(
                    "{}: wrong pinned tip or height",
                    pin.name
                )));
            }
            let blocks = match raw.summary.0.remove("blocks") {
                Some(Value::Array(rows)) => rows,
                None if index == 0 => Vec::new(),
                _ => return Err(Error::invalid(format!("{}: missing block list", pin.name))),
            };
            let mut records = BTreeMap::new();
            for (occurrence, raw) in raw.objects.into_iter().enumerate() {
                let description = format!("{} object {occurrence} ({})", pin.name, raw.kind);
                let record = Record::authenticate_node(raw)
                    .map_err(|error| Error::invalid(format!("{description}: {error}")))?;
                if records
                    .insert((record.kind().to_owned(), record.id()), record)
                    .is_some()
                {
                    return Err(Error::invalid(format!("{description}: duplicate record")));
                }
            }
            files.push(NodeFile {
                parent,
                blocks,
                records,
            });
        }
        if !sums.is_empty() {
            return Err(Error::invalid("unexpected test trace checksum entry"));
        }
        let trace = Self { files };
        trace.verify_node(pins)?;
        Ok(trace)
    }

    /// Count all validated occurrences, including records repeated across files.
    pub fn coverage(&self) -> BTreeMap<&str, usize> {
        let mut coverage = BTreeMap::new();
        for record in self.files.iter().flat_map(|file| file.records.values()) {
            *coverage.entry(record.kind()).or_default() += 1;
        }
        coverage
    }

    fn node_record(&self, file: usize, kind: &str, id: Hash) -> Result<&Record> {
        let key = (kind.to_owned(), id);
        for index in std::iter::successors(Some(file), |&index| self.files[index].parent) {
            if let Some(record) = self.files[index].records.get(&key) {
                return Ok(record);
            }
        }
        Err(Error::invalid(format!(
            "missing {kind} {} on test trace path",
            hex(&id)
        )))
    }
}

fn checksum_entries(bytes: &[u8]) -> Result<BTreeMap<&str, Hash>> {
    let text = std::str::from_utf8(bytes).map_err(|_| Error::invalid("non-UTF-8 checksum file"))?;
    let mut entries = BTreeMap::new();
    for line in text.lines() {
        let (checksum, name) = line
            .split_once("  ")
            .ok_or_else(|| Error::invalid("checksum line needs two spaces"))?;
        if entries.insert(name, parse_hash(checksum)?).is_some() {
            return Err(Error::invalid("duplicate checksum filename"));
        }
    }
    Ok(entries)
}

fn source_revision(dir: &Path) -> Result<Hash> {
    let path = dir.join("SOURCE_REVISION");
    let bytes = read_bounded(&path, 66)?;
    let text =
        std::str::from_utf8(&bytes).map_err(|_| Error::invalid("invalid SOURCE_REVISION UTF-8"))?;
    parse_hash(text.trim_end_matches(['\r', '\n']))
}

fn check_revision(revision: Hash, genesis: &TraceFile) -> Result<()> {
    if revision != summary_hash(genesis.summary("source_revision"), "source_revision")? {
        return Err(Error::invalid(
            "SOURCE_REVISION differs from genesis summary",
        ));
    }
    Ok(())
}

fn parse_checksums(bytes: &[u8]) -> Result<BTreeMap<Stage, Hash>> {
    let text =
        std::str::from_utf8(bytes).map_err(|_| Error::invalid("invalid SHA256SUMS UTF-8"))?;
    let mut pins = BTreeMap::new();
    for line in text.lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        let [digest, filename] = fields.as_slice() else {
            return Err(Error::invalid("invalid SHA256SUMS line"));
        };
        let stage = Stage::ALL
            .into_iter()
            .find(|stage| stage.filename() == *filename)
            .ok_or_else(|| Error::invalid("unknown SHA256SUMS filename"))?;
        if pins.insert(stage, parse_hash(digest)?).is_some() {
            return Err(Error::invalid("duplicate SHA256SUMS filename"));
        }
    }
    if pins.len() != Stage::ALL.len() {
        return Err(Error::invalid("SHA256SUMS must pin all four trace files"));
    }
    Ok(pins)
}

fn read_bounded(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let file = File::open(path).map_err(|error| {
        let hint = if error.kind() == std::io::ErrorKind::NotFound
            && path.extension().is_some_and(|ext| ext == "json")
        {
            "; run python reference/py/make_traces.py --output-dir <trace-directory>"
        } else {
            ""
        };
        Error::invalid(format!("{}: {error}{hint}", path.display()))
    })?;
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| Error::invalid(format!("{}: {error}", path.display())))?;
    if bytes.len() > limit {
        return Err(Error::invalid(format!(
            "{}: size limit exceeded",
            path.display()
        )));
    }
    Ok(bytes)
}

/// Decode exactly 32 bytes of hexadecimal, without whitespace or padding.
pub fn parse_hash(text: &str) -> Result<Hash> {
    decode_hex(text, 32)?
        .try_into()
        .map_err(|_| Error::invalid("hash must contain exactly 32 bytes"))
}

fn decode_hex(text: &str, limit: usize) -> Result<Vec<u8>> {
    fn nibble(byte: u8) -> Result<u8> {
        match byte {
            b'0'..=b'9' => Ok(byte - b'0'),
            b'a'..=b'f' => Ok(byte - b'a' + 10),
            b'A'..=b'F' => Ok(byte - b'A' + 10),
            _ => Err(Error::invalid("invalid hexadecimal digit")),
        }
    }
    if !text.len().is_multiple_of(2) || text.len() / 2 > limit {
        return Err(Error::invalid("invalid hexadecimal length"));
    }
    text.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| Ok(nibble(pair[0])? * 16 + nibble(pair[1])?))
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(&mut text, "{byte:02x}").expect("string write");
    }
    text
}

fn summary_hash(value: Option<&Value>, field: &str) -> Result<Hash> {
    parse_hash(
        value
            .and_then(Value::as_str)
            .ok_or_else(|| Error::invalid(format!("missing or invalid {field} hash")))?,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use nacre_codec::{HashContext, h};
    use serde_json::json;

    fn block_file() -> Value {
        let wire = [2, 0, 0, 0, 0, 0, 0];
        let digest = hex(&h(HashContext::BlockBody, &wire));
        let record = json!({
            "type": "BlockBody", "tag": "block-body", "id": digest,
            "nbe": hex(&wire), "inputs": {},
        });
        json!({
            "block": digest, "height": 9, "objects": [record], "blocks": [],
            "chainwork": 72, "genesis": digest, "improvements": 1, "last_target": 17180, "supply": 1285802
        })
    }

    #[test]
    fn duplicate_record_and_unknown_top_level_fields_rejected() {
        let mut value = block_file();
        let records = value["objects"].as_array_mut().unwrap();
        records.push(records[0].clone());
        let parse = |value: &Value| {
            TraceFile::parse(Archive::First, Stage::MainOne, value.to_string().as_bytes())
                .unwrap_err()
                .to_string()
        };
        assert!(parse(&value).contains("duplicate record"));
        let mut value = block_file();
        assert!(parse(&value).contains("block array"));
        value["unknown"] = json!(true);
        assert!(parse(&value).contains("top-level"));
        let mut value = block_file();
        value.as_object_mut().unwrap().remove("blocks");
        assert!(parse(&value).contains("top-level"));
        let serialized = block_file().to_string();
        let duplicate = serialized.replace("\"blocks\":[]", "\"blocks\":[],\"blocks\":[]");
        let err =
            TraceFile::parse(Archive::First, Stage::MainOne, duplicate.as_bytes()).unwrap_err();
        assert!(err.to_string().contains("duplicate JSON key"));
    }

    #[test]
    fn checksum_index_requires_exactly_four_unique_names() {
        let mut checksums = String::new();
        for stage in Stage::ALL {
            use std::fmt::Write;
            writeln!(&mut checksums, "{}  {}", hex(&[0; 32]), stage.filename()).unwrap();
        }
        assert!(parse_checksums(checksums.as_bytes()).is_ok());
        assert!(parse_checksums(checksums.lines().next().unwrap().as_bytes()).is_err());
        let duplicate = checksums.replace("01.json", "02.json");
        assert!(parse_checksums(duplicate.as_bytes()).is_err());
        let unknown = checksums.replace("01.json", "../01.json");
        assert!(parse_checksums(unknown.as_bytes()).is_err());
    }
}
