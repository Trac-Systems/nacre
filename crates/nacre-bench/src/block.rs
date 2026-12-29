//! Untimed preflight for the pinned block-corpus example. A checked example
//! provides development evidence. Host admission awaits a public-format reader.

pub mod cases;
pub mod follower;
pub mod producer;

use std::{
    cell::{Cell, RefCell},
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, ErrorKind},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use nacre_codec::{Decode, Encode, Hash, HashContext, Network, h, merkle_root_iter};
use nacre_exam::{CatalogSource, ObjectKey, ObjectKind, StageUsage, StagedObject};
use nacre_model::Profile;
use nacre_order::{
    BlockHeader, Rejection,
    node::{At, BlockInput, Check, Coordinator, Failure, Select},
};
use nacre_rules::{Genesis, GenesisBundle, GenesisDocuments, ParameterTable, PoolCommitments};
use nacre_store::{Manifest, Release, verify_field, zero_hash};
use nacre_text::{ARTIFACTS, Tokenizer};

const PART_BYTES: usize = 1_048_576;

fn scorer_table_lengths(profile: Profile) -> (u64, u64, u64) {
    use nacre_scorer::nonlinear::{Coefficients, InverseRoot, ProductionInverseRoot};
    let roots = match profile {
        Profile::Nacre => ProductionInverseRoot.encode_to_vec().len(),
        Profile::NacreTiny => InverseRoot.encode_to_vec().len(),
    };
    (
        54_118,
        Coefficients.encode_to_vec().len() as u64,
        roots as u64,
    )
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Pin {
    pub id: Hash,
    pub bytes: u64,
}

#[derive(Clone, Copy)]
pub struct Definition<'a> {
    pub genesis: Pin,
    pub source_revision: Hash,
    pub spec_bytes: u64,
    pub definition_bytes: [u64; nacre_rules::DEFINITION_FILES.len()],
    pub parameters: Pin,
    pub reward_bytes: u64,
    pub coefficients_bytes: u64,
    pub inverse_root_bytes: u64,
    pub pool: Hash,
    pub suites: Hash,
    pub profile: Profile,
    pub splits: &'a [Rejection],
    pub split_id: Hash,
    /// Exact roster in typed key order, with one entry per physical object.
    pub catalog: &'a [(ObjectKey, u64)],
    pub catalog_usage: StageUsage,
}

#[derive(Clone, Copy)]
pub struct Model<'a> {
    pub manifest: Pin,
    /// Exact roster of nonsynthesized fields in digest order.
    pub fields: &'a [Pin],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Receipt {
    pub release: Release,
    pub state: Hash,
    pub ledger: Hash,
    pub receipts: Hash,
    pub chainwork: u128,
    pub checkpoint: (u64, Hash),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RejectionReceipt {
    Invalid(&'static str),
    EncodingInvalid(&'static str),
    Mismatch(Hash),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Expected {
    Applied(Receipt),
    Rejected(RejectionReceipt),
}

#[derive(Clone, Copy)]
pub struct Block<'a> {
    pub header: Pin,
    pub body: Pin,
    /// Exact physical inventory in digest order.
    pub detached: &'a [Pin],
    /// One pin per occurrence, in the committed package order.
    pub payloads: &'a [Pin],
    pub expected: Expected,
}

/// Run and attempt join keys. The chain keys are available on the
/// checked receipt. The preflight emits no timing or cost telemetry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Workload {
    pub run: Hash,
    pub controller: Hash,
    pub attempt: Hash,
    pub build: Option<Hash>,
    pub device: Option<Hash>,
    pub parent: At,
    pub block_count: u64,
}

#[derive(Clone, Copy)]
pub struct Example<'a> {
    pub root: &'a Path,
    pub definition: Definition<'a>,
    pub model: Model<'a>,
    pub genesis: Receipt,
    pub workload: Workload,
    pub history: &'a [Block<'a>],
    pub blocks: &'a [Block<'a>],
}

pub enum Case<'a> {
    PinnedExample(&'a Example<'a>),
    HostRecord,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Allowance {
    pub input_bytes: u64,
    pub cold_files: u64,
    pub index_entries: u64,
    /// Byte buffers and retained input bytes covered by the preflight.
    pub memory_bytes: u64,
    /// Logical input bytes reserved for the isolated preflight.
    pub scratch_bytes: u64,
    /// Input bytes and all ordered package bytes passed to verification.
    pub verification_bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Resource {
    Input,
    ColdFiles,
    Index,
    Memory,
    Scratch,
    Verification,
}

#[derive(Debug)]
pub enum Error {
    Damaged(&'static str),
    FileIdentity,
    Length {
        owner: &'static str,
        actual: u64,
        expected: u64,
    },
    Bound {
        owner: &'static str,
        actual: u64,
        minimum: u64,
        maximum: u64,
    },
    Exhausted {
        resource: Resource,
        required: u64,
        available: u64,
    },
    Overflow,
    Unmeasured(&'static str),
    Missing(String),
    Io(io::Error),
    Replay(Failure),
    Catalog(nacre_exam::Error),
    AuthenticatedHeader(nacre_codec::Error),
}

impl std::fmt::Display for Error {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(out, "{self:?}")
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Eq, PartialEq)]
pub struct CheckedExample {
    pub workload: Workload,
    pub usage: Allowance,
    pub parent: Receipt,
    pub outcome: Expected,
}

fn require(condition: bool, label: &'static str) -> Result<()> {
    condition.then_some(()).ok_or(Error::Damaged(label))
}

fn exact(owner: &'static str, actual: u64, expected: u64) -> Result<()> {
    if actual != expected {
        return Err(Error::Length {
            owner,
            actual,
            expected,
        });
    }
    Ok(())
}

pub fn owner_length(owner: &'static str, actual: u64, minimum: u64, maximum: u64) -> Result<()> {
    if !(minimum..=maximum).contains(&actual) {
        return Err(Error::Bound {
            owner,
            actual,
            minimum,
            maximum,
        });
    }
    Ok(())
}

fn add(sum: u64, bytes: u64) -> Result<u64> {
    sum.checked_add(bytes).ok_or(Error::Overflow)
}

/// Logical package length includes every payload occurrence.
pub fn package_bytes(body: u64, payloads: impl IntoIterator<Item = u64>) -> Result<u64> {
    payloads.into_iter().try_fold(body, add)
}

fn header_length(bytes: u64) -> Result<()> {
    if bytes == BlockHeader::MAX_ENCODED_LEN as u64 {
        return Ok(());
    }
    let keyless = BlockHeader::MIN_ENCODED_LEN as u64;
    owner_length("block header", bytes, keyless, keyless)
}

impl Allowance {
    /// Check a preflight demand against the caller's independent ceilings.
    pub fn check(self, limits: Self) -> Result<()> {
        let used = self;
        for (resource, required, available) in [
            (Resource::Input, used.input_bytes, limits.input_bytes),
            (Resource::ColdFiles, used.cold_files, limits.cold_files),
            (Resource::Index, used.index_entries, limits.index_entries),
            (Resource::Memory, used.memory_bytes, limits.memory_bytes),
            (Resource::Scratch, used.scratch_bytes, limits.scratch_bytes),
            (
                Resource::Verification,
                used.verification_bytes,
                limits.verification_bytes,
            ),
        ] {
            if required > available {
                return Err(Error::Exhausted {
                    resource,
                    required,
                    available,
                });
            }
        }
        Ok(())
    }
}

#[derive(Default)]
struct Admission {
    usage: Allowance,
    closure: StageUsage,
    catalog: StageUsage,
}

fn charge_stage(usage: &mut StageUsage, bytes: u64) -> Result<()> {
    usage.bytes = add(usage.bytes, bytes)?;
    usage.objects = add(usage.objects, 1)?;
    usage.parts = add(usage.parts, bytes.div_ceil(PART_BYTES as u64))?;
    Ok(())
}

impl Admission {
    fn read(&mut self, bytes: u64) -> Result<()> {
        self.usage.input_bytes = add(self.usage.input_bytes, bytes)?;
        self.usage.cold_files = add(self.usage.cold_files, 1)?;
        self.usage.verification_bytes = add(self.usage.verification_bytes, bytes)?;
        Ok(())
    }

    fn closure_file(&mut self, bytes: u64) -> Result<()> {
        self.read(bytes)?;
        charge_stage(&mut self.closure, bytes)
    }

    fn index(&mut self, entries: u64) -> Result<()> {
        self.usage.index_entries = add(self.usage.index_entries, entries)?;
        Ok(())
    }
}

fn catalog_pin(catalog: &[(ObjectKey, u64)], key: ObjectKey) -> Result<u64> {
    catalog
        .binary_search_by_key(&key, |(key, _)| *key)
        .map(|index| catalog[index].1)
        .map_err(|_| Error::Damaged("missing typed catalog pin"))
}

impl Example<'_> {
    /// Check descriptor framing and reserve resources before opening members.
    pub fn demand(&self) -> Result<Allowance> {
        Ok(self.admit()?.usage)
    }

    fn admit(&self) -> Result<Admission> {
        exact(
            "history height",
            self.history.len() as u64,
            self.workload.parent.height,
        )?;
        owner_length("case extent", self.workload.block_count, 1, u64::MAX)?;
        exact(
            "case extent",
            self.blocks.len() as u64,
            self.workload.block_count,
        )?;
        add(self.workload.parent.height, self.workload.block_count)?;
        let definition = &self.definition;
        require(
            definition
                .catalog
                .windows(2)
                .all(|pair| pair[0].0 < pair[1].0),
            "catalog key order",
        )?;
        require(
            self.model
                .fields
                .windows(2)
                .all(|pair| pair[0].id < pair[1].id),
            "model key order",
        )?;

        let mut admission = Admission::default();
        for bytes in std::iter::once(definition.spec_bytes).chain(definition.definition_bytes) {
            owner_length(
                "definition document",
                bytes,
                1,
                nacre_rules::MAX_DOCUMENT_BYTES as u64,
            )?;
            admission.closure_file(bytes)?;
        }
        owner_length(
            "parameters",
            definition.parameters.bytes,
            1,
            nacre_rules::MAX_TABLE_BYTES as u64,
        )?;
        exact(
            "genesis",
            definition.genesis.bytes,
            nacre_rules::GENESIS_BYTES as u64,
        )?;
        let (reward, coefficients, roots) = scorer_table_lengths(definition.profile);
        exact("reward table", definition.reward_bytes, reward)?;
        exact(
            "scorer coefficients",
            definition.coefficients_bytes,
            coefficients,
        )?;
        exact("scorer roots", definition.inverse_root_bytes, roots)?;
        for bytes in [
            definition.genesis.bytes,
            definition.parameters.bytes,
            definition.reward_bytes,
            definition.coefficients_bytes,
            definition.inverse_root_bytes,
        ]
        .into_iter()
        .chain(ARTIFACTS.map(|artifact| artifact.length))
        {
            admission.closure_file(bytes)?;
        }
        for &(key, bytes) in definition.catalog {
            owner_length(key.kind.name(), bytes, 1, key.kind.max_bytes() as u64)?;
            admission.closure_file(bytes)?;
            charge_stage(&mut admission.catalog, bytes)?;
        }
        require(
            admission.catalog == definition.catalog_usage,
            "catalog usage pin",
        )?;
        for key in [
            ObjectKey::new(ObjectKind::Pool, definition.pool),
            ObjectKey::new(ObjectKind::Suites, definition.suites),
        ] {
            admission.read(catalog_pin(definition.catalog, key)?)?;
        }
        admission.index(definition.catalog.len() as u64)?;
        admission.index(definition.splits.len() as u64)?;
        owner_length(
            "manifest",
            self.model.manifest.bytes,
            1,
            nacre_store::MAX_MANIFEST_BYTES as u64,
        )?;
        admission.read(self.model.manifest.bytes)?;
        admission.index(self.model.fields.len() as u64)?;
        for field in self.model.fields {
            owner_length(
                "field",
                field.bytes,
                4,
                (4 * nacre_store::CHUNK_ELEMENTS) as u64,
            )?;
            admission.read(field.bytes)?;
        }

        let mut saved = 0;
        let mut part_buffer = 0;
        for block in self.history.iter().chain(self.blocks) {
            header_length(block.header.bytes)?;
            admission.read(block.header.bytes)?;
            owner_length("block body", block.body.bytes, 1, u64::MAX)?;
            admission.read(block.body.bytes)?;
            let package =
                package_bytes(block.body.bytes, block.payloads.iter().map(|pin| pin.bytes))?;
            admission.usage.verification_bytes = add(admission.usage.verification_bytes, package)?;
            part_buffer = part_buffer.max(package.min(PART_BYTES as u64));
            admission.index(add(
                add(1, block.payloads.len() as u64)?,
                block.detached.len() as u64,
            )?)?;
            require(
                block
                    .detached
                    .windows(2)
                    .all(|pair| pair[0].id < pair[1].id),
                "detached key order",
            )?;
            for pin in block.detached {
                admission.read(pin.bytes)?;
            }
            for pin in block.payloads {
                let index = block
                    .detached
                    .binary_search_by_key(&pin.id, |copy| copy.id)
                    .map_err(|_| Error::Damaged("missing detached pin"))?;
                exact(
                    "repeated payload length",
                    pin.bytes,
                    block.detached[index].bytes,
                )?;
            }
            saved = add(saved, add(block.header.bytes, package)?)?;
        }
        admission.usage.scratch_bytes = add(admission.closure.bytes, saved)?;
        admission.usage.memory_bytes = add(admission.usage.input_bytes, part_buffer)?;
        Ok(admission)
    }
}

/// Check the exact archived package bytes and part root for a descriptor's
/// ordering. Consensus independently derives the occurrence order from its body.
pub fn verify_package(
    header: &BlockHeader,
    body: &[u8],
    order: &[Pin],
    payloads: &BTreeMap<Hash, Vec<u8>>,
) -> Result<()> {
    let bytes = package_bytes(body.len() as u64, order.iter().map(|pin| pin.bytes))?;
    exact("package bytes", bytes, header.package_bytes)?;
    for pin in order {
        let raw = payloads
            .get(&pin.id)
            .ok_or(Error::Damaged("missing ordered payload"))?;
        exact("payload length", raw.len() as u64, pin.bytes)?;
    }

    let mut segments = std::iter::once(body)
        .chain(order.iter().map(|pin| payloads[&pin.id].as_slice()))
        .filter(|bytes| !bytes.is_empty());
    let mut rest = segments.next().unwrap_or_default();
    let mut buffer = Vec::new();
    buffer
        .try_reserve_exact(bytes.min(PART_BYTES as u64) as usize)
        .map_err(|_| Error::Unmeasured("package buffer"))?;
    struct Part<'a>(Vec<u8>, &'a RefCell<Vec<u8>>);
    impl AsRef<[u8]> for Part<'_> {
        fn as_ref(&self) -> &[u8] {
            &self.0
        }
    }
    impl Drop for Part<'_> {
        fn drop(&mut self) {
            self.0.clear();
            self.1.replace(std::mem::take(&mut self.0));
        }
    }
    let buffer = RefCell::new(buffer);
    let root = merkle_root_iter(std::iter::from_fn(|| {
        if rest.is_empty() {
            rest = segments.next()?;
        }
        let mut part = buffer.take();
        loop {
            let count = rest.len().min(PART_BYTES - part.len());
            let (prefix, suffix) = rest.split_at(count);
            part.extend_from_slice(prefix);
            rest = suffix;
            if part.len() == PART_BYTES {
                break;
            }
            let Some(next) = segments.next() else { break };
            rest = next;
        }
        Some(Part(part, &buffer))
    }));
    require(root == header.part_root, "ordered package part root")
}

fn content_name(kind: &str, id: Hash) -> String {
    format!("{kind}-{}", crate::hex(&id))
}

struct Corpus {
    completed_bytes: Cell<u64>,
    #[cfg(not(windows))]
    root: PathBuf,
    #[cfg(windows)]
    directory: nacre_host::windows::files::Directory,
}

impl Corpus {
    fn open(root: PathBuf) -> Result<Self> {
        Ok(Self {
            completed_bytes: Cell::new(0),
            #[cfg(windows)]
            directory: nacre_host::windows::files::Directory::open_private(&root)?,
            #[cfg(not(windows))]
            root,
        })
    }

    #[cfg(not(windows))]
    fn size(&self, name: &str) -> Result<u64> {
        let metadata = fs::symlink_metadata(self.root.join(name))?;
        check_member(&metadata)?;
        Ok(metadata.len())
    }

    #[cfg(windows)]
    fn size(&self, name: &str) -> Result<u64> {
        use nacre_host::windows::files::{Name, ReaderShare};
        let file = self
            .directory
            .open_read(&Name::text(name)?, ReaderShare::Pinned)
            .map_err(member_error)?;
        Ok(file.stamp()?.length)
    }

    fn read(&self, name: &str, bytes: u64) -> Result<Vec<u8>> {
        let data = self.read_exact(name, bytes).map_err(|error| match error {
            Error::Io(error) if error.kind() == ErrorKind::NotFound => {
                Error::Missing(name.to_owned())
            }
            error => error,
        })?;
        self.completed_bytes
            .set(add(self.completed_bytes.get(), bytes)?);
        Ok(data)
    }

    #[cfg(not(windows))]
    fn read_exact(&self, name: &str, bytes: u64) -> Result<Vec<u8>> {
        use io::Read as _;
        let path = self.root.join(name);
        let before = fs::symlink_metadata(&path)?;
        check_member(&before)?;
        exact("file bytes", before.len(), bytes)?;
        let mut file = open_regular_member(&path)?;
        let opened = file.metadata()?;
        same_member(&before, &opened)?;
        exact("opened bytes", opened.len(), bytes)?;
        let mut data = buffer(bytes)?;
        file.read_exact(&mut data)?;
        exact("file EOF", file.read(&mut [0])? as u64, 0)?;
        let after = fs::symlink_metadata(path)?;
        same_member(&before, &file.metadata()?)?;
        same_member(&before, &after)?;
        exact("file bytes after read", after.len(), bytes)?;
        Ok(data)
    }

    #[cfg(windows)]
    fn read_exact(&self, name: &str, bytes: u64) -> Result<Vec<u8>> {
        use nacre_host::windows::files::{Name, ReaderShare};
        let name = Name::text(name)?;
        let file = self
            .directory
            .open_read(&name, ReaderShare::Pinned)
            .map_err(member_error)?;
        let before = file.stamp()?;
        exact("file bytes", before.length, bytes)?;
        let mut data = buffer(bytes)?;
        file.io()
            .read_exact_at(0, &mut data)
            .map_err(io::Error::from)?;
        if before != file.stamp().map_err(member_error)?
            || self
                .directory
                .verify_name(&name, before.identity)
                .map_err(member_error)?
                != before
        {
            return Err(Error::FileIdentity);
        }
        Ok(data)
    }

    fn typed(&self, name: &str, context: HashContext, pin: Pin) -> Result<Vec<u8>> {
        let bytes = self.read(name, pin.bytes)?;
        require(h(context, &bytes) == pin.id, "typed file digest")?;
        Ok(bytes)
    }
}

#[cfg(unix)]
fn open_regular_member(path: &Path) -> io::Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
}

#[cfg(not(unix))]
fn open_regular_member(path: &Path) -> io::Result<fs::File> {
    fs::File::open(path)
}

#[cfg(unix)]
fn check_member(metadata: &fs::Metadata) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    if !metadata.is_file() || metadata.nlink() != 1 {
        return Err(Error::FileIdentity);
    }
    Ok(())
}

#[cfg(unix)]
fn same_member(before: &fs::Metadata, after: &fs::Metadata) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    check_member(after)?;
    if (
        before.dev(),
        before.ino(),
        before.len(),
        before.modified()?,
        before.ctime(),
        before.ctime_nsec(),
    ) != (
        after.dev(),
        after.ino(),
        after.len(),
        after.modified()?,
        after.ctime(),
        after.ctime_nsec(),
    ) {
        return Err(Error::FileIdentity);
    }
    Ok(())
}

#[cfg(not(any(unix, windows)))]
fn check_member(_: &fs::Metadata) -> Result<()> {
    Err(Error::Unmeasured("corpus member link count"))
}

#[cfg(not(any(unix, windows)))]
fn same_member(_: &fs::Metadata, after: &fs::Metadata) -> Result<()> {
    check_member(after)
}

#[cfg(windows)]
fn member_error(error: io::Error) -> Error {
    match error.kind() {
        ErrorKind::InvalidData => Error::FileIdentity,
        _ => Error::Io(error),
    }
}

fn buffer(bytes: u64) -> Result<Vec<u8>> {
    let len = usize::try_from(bytes).map_err(|_| Error::Unmeasured("address space"))?;
    let mut buffer = Vec::new();
    buffer
        .try_reserve_exact(len)
        .map_err(|_| Error::Unmeasured("file buffer"))?;
    buffer.resize(len, 0);
    Ok(buffer)
}

struct Scratch(PathBuf);

impl Scratch {
    fn create(parent: &Path) -> Result<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        #[cfg(windows)]
        let directory = nacre_host::windows::files::Directory::open(parent)?;
        loop {
            let number = NEXT.fetch_add(1, Ordering::Relaxed);
            let name = format!("block-preflight-{}-{number}", std::process::id());
            let path = parent.join(&name);
            #[cfg(windows)]
            let made = directory
                .create_private_child(&nacre_host::windows::files::Name::text(&name)?)
                .map(drop);
            #[cfg(unix)]
            let made = {
                use std::os::unix::fs::DirBuilderExt;
                fs::DirBuilder::new().mode(0o700).create(&path)
            };
            #[cfg(not(any(unix, windows)))]
            let made = fs::create_dir(&path);
            match made {
                Ok(()) => return Ok(Self(path)),
                Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error.into()),
            }
        }
    }

    fn finish(mut self) -> Result<()> {
        fs::remove_dir_all(&self.0)?;
        self.0.clear();
        Ok(())
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        if !self.0.as_os_str().is_empty() {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
}

/// Apply the active 10 staging ceilings to the combined base closure.
pub fn check_closure(table: &ParameterTable, usage: StageUsage) -> Result<()> {
    for (name, value) in [
        ("StageBytes", usage.bytes),
        ("StageObjects", usage.objects),
        ("StageParts", usage.parts),
    ] {
        let maximum = table
            .value(10, name)
            .ok_or(Error::Damaged("staging parameter"))?;
        owner_length(name, value, 0, u64::try_from(maximum).unwrap_or(u64::MAX))?;
    }
    Ok(())
}

struct DefinitionFiles<'a> {
    genesis: Pin,
    source_revision: Hash,
    spec_bytes: u64,
    definition_bytes: [u64; nacre_rules::DEFINITION_FILES.len()],
    parameters: Pin,
    reward_bytes: u64,
    coefficients_bytes: u64,
    inverse_root_bytes: u64,
    pool: Hash,
    suites: Hash,
    profile: Profile,
    catalog: &'a [(ObjectKey, u64)],
}

impl<'a> From<&Definition<'a>> for DefinitionFiles<'a> {
    fn from(definition: &Definition<'a>) -> Self {
        Self {
            genesis: definition.genesis,
            source_revision: definition.source_revision,
            spec_bytes: definition.spec_bytes,
            definition_bytes: definition.definition_bytes,
            parameters: definition.parameters,
            reward_bytes: definition.reward_bytes,
            coefficients_bytes: definition.coefficients_bytes,
            inverse_root_bytes: definition.inverse_root_bytes,
            pool: definition.pool,
            suites: definition.suites,
            profile: definition.profile,
            catalog: definition.catalog,
        }
    }
}

fn read_definition(
    corpus: &Corpus,
    definition: &DefinitionFiles<'_>,
    closure: StageUsage,
) -> Result<(GenesisBundle, ParameterTable, nacre_rules::Formats)> {
    let genesis_raw = corpus.typed("Genesis", HashContext::Genesis, definition.genesis)?;
    let genesis =
        Genesis::decode_exact(&genesis_raw).map_err(|_| Error::Damaged("genesis encoding"))?;
    require(
        matches!(genesis.network, Network::Private(_)),
        "private chain definition",
    )?;
    let spec = corpus.read("README.md", definition.spec_bytes)?;
    let docs = nacre_rules::DEFINITION_FILES
        .into_iter()
        .zip(definition.definition_bytes)
        .map(|(name, bytes)| corpus.read(name, bytes))
        .collect::<Result<Vec<_>>>()?;
    let docs: [&[u8]; nacre_rules::DEFINITION_FILES.len()] =
        std::array::from_fn(|i| docs[i].as_slice());
    let documents = GenesisDocuments::from_raw(&spec, docs)
        .map_err(|_| Error::Damaged("raw chain definition"))?;
    documents
        .verify_source_revision(definition.source_revision)
        .map_err(|_| Error::Damaged("chain source revision"))?;
    let raw = corpus.typed(
        "ParameterTable",
        HashContext::Parameters,
        definition.parameters,
    )?;
    let table =
        ParameterTable::decode_exact(&raw).map_err(|_| Error::Damaged("parameter table"))?;
    require(table.hash() == genesis.parameters, "genesis parameters")?;
    check_closure(&table, closure)?;

    let reward = corpus.typed(
        "RewardTable",
        HashContext::RewardTable,
        Pin {
            id: genesis.reward_table,
            bytes: definition.reward_bytes,
        },
    )?;
    nacre_rules::verify_reward_table(&reward).map_err(|_| Error::Damaged("reward table"))?;
    let coefficients = corpus.read("Coefficients", definition.coefficients_bytes)?;
    let roots = corpus.read("InverseRoot", definition.inverse_root_bytes)?;
    nacre_rules::genesis_scorer(definition.profile)
        .and_then(|scorer| scorer.verify_tables(&coefficients, &roots))
        .map_err(|_| Error::Damaged("scorer tables"))?;

    let pool = read_catalog(
        corpus,
        definition.catalog,
        ObjectKey::new(ObjectKind::Pool, definition.pool),
    )?;
    let suites = read_catalog(
        corpus,
        definition.catalog,
        ObjectKey::new(ObjectKind::Suites, definition.suites),
    )?;
    let commitments = PoolCommitments::from_raw(&pool, &suites)
        .map_err(|_| Error::Damaged("direct catalog commitments"))?;
    let bundle = GenesisBundle::build(
        genesis.network,
        genesis.time_ms,
        definition.profile,
        &documents,
        &table,
        commitments,
    )
    .map_err(|_| Error::Damaged("genesis reconstruction"))?;
    require(
        bundle.genesis.encode_to_vec() == genesis_raw,
        "reconstructed genesis bytes",
    )?;
    Ok((bundle, table, documents.formats().clone()))
}

fn read_catalog(corpus: &Corpus, catalog: &[(ObjectKey, u64)], key: ObjectKey) -> Result<Vec<u8>> {
    let bytes = catalog_pin(catalog, key)?;
    corpus.typed(
        &content_name(key.kind.name(), key.id),
        key.kind.context(),
        Pin { id: key.id, bytes },
    )
}

struct CatalogInput<'a> {
    corpus: &'a Corpus,
    definition: &'a Definition<'a>,
    seen: &'a RefCell<BTreeSet<ObjectKey>>,
    problem: &'a RefCell<Option<Error>>,
}

impl CatalogSource for CatalogInput<'_> {
    fn fetch(&mut self, key: ObjectKey, max_bytes: usize) -> nacre_exam::Result<Option<Vec<u8>>> {
        let result = catalog_pin(self.definition.catalog, key).and_then(|bytes| {
            owner_length(key.kind.name(), bytes, 1, max_bytes as u64)?;
            read_catalog(self.corpus, self.definition.catalog, key)
        });
        match result {
            Ok(raw) => Ok(Some(raw)),
            Err(error) => {
                self.problem.replace(Some(error));
                Err(nacre_exam::Error::Missing(key))
            }
        }
    }

    fn admit(&mut self, object: StagedObject) -> nacre_exam::Result<()> {
        if catalog_pin(self.definition.catalog, object.key).ok() != Some(object.bytes)
            || object.parts != object.bytes.div_ceil(PART_BYTES as u64)
            || !self.seen.borrow_mut().insert(object.key)
        {
            return Err(nacre_exam::Error::WrongCopy(object.key));
        }
        Ok(())
    }
}

fn read_model(corpus: &Corpus, model: &Model<'_>) -> Result<Manifest> {
    let pin = model.manifest;
    let bytes = corpus.read(&content_name("Manifest", pin.id), pin.bytes)?;
    let manifest =
        Manifest::decode(&bytes).map_err(|_| Error::Damaged("model manifest encoding"))?;
    require(manifest.model_hash() == pin.id, "model manifest ID")?;
    let mut remaining = model.fields;
    for (&id, &elements) in manifest.fields() {
        if zero_hash(elements).map_err(|_| Error::Damaged("model field geometry"))? == id {
            continue;
        }
        let (pin, rest) = remaining
            .split_first()
            .ok_or(Error::Damaged("missing model field pin"))?;
        require(pin.id == id, "model field key")?;
        exact("model field bytes", pin.bytes, 4 * elements as u64)?;
        let raw = corpus.read(&content_name("Field", id), pin.bytes)?;
        verify_field(id, elements, &raw).map_err(|_| Error::Damaged("model field bytes"))?;
        remaining = rest;
    }
    require(remaining.is_empty(), "extra model field pin")?;
    Ok(manifest)
}

fn replay_failure(error: Failure) -> Error {
    match error {
        Failure::Pending | Failure::MissingData | Failure::NotFound | Failure::Unverified => {
            Error::Unmeasured("replay dependency")
        }
        Failure::Unsupported => Error::Unmeasured("replay rules"),
        Failure::StagingCapacity(reason) => Error::Unmeasured(reason),
        Failure::Exam(error) => Error::Catalog(error),
        error => Error::Replay(error),
    }
}

fn observed(node: &Coordinator<CatalogInput<'_>>) -> Receipt {
    let tip = node.tip();
    Receipt {
        release: tip.release,
        state: tip.ledger.state().hash(),
        ledger: tip.ledger.state().ledger,
        receipts: merkle_root_iter(tip.receipts.iter().map(Encode::encode_to_vec)),
        chainwork: tip.chainwork,
        checkpoint: node.checkpoint(),
    }
}

fn replay(
    node: &mut Coordinator<CatalogInput<'_>>,
    corpus: &Corpus,
    block: &Block<'_>,
    genesis: Hash,
    history: bool,
) -> Result<Expected> {
    let current = node.read(Select::Head).map_err(replay_failure)?.at();
    let raw_header = corpus.typed(
        &content_name("BlockHeader", block.header.id),
        HashContext::BlockHeader,
        block.header,
    )?;
    let header = BlockHeader::decode_exact(&raw_header).map_err(Error::AuthenticatedHeader)?;
    require(header.id() == block.header.id, "header ID")?;
    exact("block height", header.height, add(current.height, 1)?)?;
    require(header.parent == current.block_id, "stale block parent")?;
    require(
        header.network == current.network && header.genesis == genesis,
        "block chain key",
    )?;
    require(header.body_id == block.body.id, "block body key")?;
    let body = corpus.typed(
        &content_name("BlockBody", block.body.id),
        HashContext::BlockBody,
        block.body,
    )?;
    let mut payloads = BTreeMap::new();
    for &pin in block.detached {
        let raw = corpus.typed(
            &content_name("EditPayload", pin.id),
            HashContext::EditPayload,
            pin,
        )?;
        payloads.insert(pin.id, raw);
    }
    let used: BTreeSet<_> = block.payloads.iter().map(|pin| pin.id).collect();
    require(used.len() == payloads.len(), "detached inventory extent")?;
    verify_package(&header, &body, block.payloads, &payloads)?;
    if !block.payloads.is_empty() {
        // Equal package bytes can have different payload boundaries. Only
        // the body owner can attest the IDs and lengths of every occurrence.
        return Err(Error::Unmeasured("checked parent payload occurrence order"));
    }
    let input = BlockInput {
        header: raw_header,
        body,
        payloads,
    };
    match (node.stage(input), block.expected) {
        (Ok(id), Expected::Applied(expected)) => {
            require(id == block.header.id, "checked block ID")?;
            node.follow([]).map_err(replay_failure)?;
            let receipt = observed(node);
            require(receipt == expected, "block receipt")?;
            Ok(Expected::Applied(receipt))
        }
        (Err(error), Expected::Rejected(expected)) if !history => {
            let actual = match error {
                Failure::Invalid(reason) => RejectionReceipt::Invalid(reason),
                Failure::Encoding(nacre_codec::Error::InvalidValue(reason)) => {
                    RejectionReceipt::EncodingInvalid(reason)
                }
                Failure::Mismatch(id) => RejectionReceipt::Mismatch(id),
                other => return Err(replay_failure(other)),
            };
            require(actual == expected, "block rejection receipt")?;
            require(
                node.read(Select::Head).map_err(replay_failure)?.at() == current,
                "rejected block changed head",
            )?;
            Ok(Expected::Rejected(actual))
        }
        (Err(error), _) => Err(replay_failure(error)),
        (Ok(_), _) => Err(Error::Damaged("expected replay rejection")),
    }
}

/// A host record stays unmeasured pending a public-format closure reader.
/// The isolated example archive is deleted before returning its receipt.
pub fn preflight(
    cases: &[Case<'_>],
    scratch_parent: &Path,
    limits: Allowance,
) -> Result<CheckedExample> {
    let case = match cases {
        [Case::PinnedExample(case)] => *case,
        [Case::HostRecord] => return Err(Error::Unmeasured("public-format host reader")),
        _ => return Err(Error::Damaged("expected exactly one case record")),
    };
    let admission = case.admit()?;
    admission.usage.check(limits)?;
    let root = case.root.canonicalize()?;
    let scratch_parent = scratch_parent.canonicalize()?;
    require(!scratch_parent.starts_with(&root), "scratch inside corpus")?;
    let disk = nacre_store::available_disk_bytes(&scratch_parent)
        .map_err(|_| Error::Unmeasured("scratch capacity"))?
        .ok_or(Error::Unmeasured("scratch capacity"))?;
    admission.usage.check(Allowance {
        scratch_bytes: limits
            .scratch_bytes
            .min(u64::try_from(disk).unwrap_or(u64::MAX)),
        ..limits
    })?;
    #[cfg(windows)]
    {
        let available =
            nacre_host::available_memory().map_err(|_| Error::Unmeasured("memory capacity"))?;
        admission.usage.check(Allowance {
            memory_bytes: limits.memory_bytes.min(available),
            ..limits
        })?;
    }

    let corpus = Corpus::open(root)?;
    let scratch = Scratch::create(&scratch_parent)?;
    let result = check_example(case, &corpus, &scratch.0, admission);
    scratch.finish()?;
    result
}

fn check_example(
    case: &Example<'_>,
    corpus: &Corpus,
    scratch: &Path,
    admission: Admission,
) -> Result<CheckedExample> {
    follower::note_model_use();
    let definition = &case.definition;
    let (bundle, table, _) = read_definition(corpus, &definition.into(), admission.closure)?;
    let manifest = read_model(corpus, &case.model)?;
    let tokenizer_dir = scratch.join("tokenizer");
    fs::create_dir(&tokenizer_dir)?;
    for artifact in ARTIFACTS {
        let bytes = corpus.read(artifact.name, artifact.length)?;
        fs::write(tokenizer_dir.join(artifact.name), bytes)?;
    }
    let tokenizer = Tokenizer::load(tokenizer_dir).map_err(|_| Error::Damaged("tokenizer pins"))?;
    let seen = RefCell::new(BTreeSet::new());
    let problem = RefCell::new(None);
    let source = CatalogInput {
        corpus,
        definition,
        seen: &seen,
        problem: &problem,
    };
    let mut node = Coordinator::open(
        &scratch.join("archive"),
        &bundle,
        &table,
        Arc::new(tokenizer),
        source,
        definition.splits.to_vec(),
        Check::All,
    )
    .map_err(|error| problem.take().unwrap_or_else(|| replay_failure(error)))?;
    let head = node.read(Select::Head).map_err(replay_failure)?.snapshot();
    require(head.split_id == definition.split_id, "selected split pin")?;
    require(
        seen.borrow().len() == definition.catalog.len(),
        "catalog roster extent",
    )?;
    require(
        node.tip().exams.catalog_at(0).usage() == admission.catalog,
        "reached catalog usage",
    )?;
    require(observed(&node) == case.genesis, "genesis receipt")?;
    let mut parent = case.genesis;
    for block in case.history {
        let Expected::Applied(receipt) =
            replay(&mut node, corpus, block, definition.genesis.id, true)?
        else {
            return Err(Error::Damaged("history rejection"));
        };
        parent = receipt;
    }
    require(
        node.read(Select::Head).map_err(replay_failure)?.at() == case.workload.parent,
        "checked parent pin",
    )?;
    require(
        parent.release.point.model == manifest.model_hash(),
        "parent model pin",
    )?;
    let mut outcome = Expected::Applied(parent);
    for (i, block) in case.blocks.iter().enumerate() {
        outcome = replay(&mut node, corpus, block, definition.genesis.id, false)?;
        if matches!(outcome, Expected::Rejected(_)) {
            require(
                i + 1 == case.blocks.len(),
                "rejection before final case block",
            )?;
        }
    }
    Ok(CheckedExample {
        workload: case.workload,
        usage: admission.usage,
        parent,
        outcome,
    })
}
