//! Private operator handoff for a reviewed catalog. None of these files are
//! catalog objects or archive inputs.
//!
//! A generation contains `records` followed by `complete`. The directory name
//! is `generation-` plus the hex BLAKE3 of `records`. Completion is that digest
//! and the little-endian u64 record length. Readers are given the generation
//! receipt and the independently approved review, never a directory listing.
//! A reader switching to a new receipt may use the prior receipt if the new
//! directory is still absent. A present but invalid generation is an error.
//!
//! Store the receipt in the private operator handoff. The next invocation
//! supplies the expected review revision and reviewer authority separately.
//! The predecessor, when present, comes from the earlier checked review.
//!
//! Version 1 starts with `NACREREC` and a little-endian u16 version. It stores
//! the review revision, tokenizer directory binding, seven explicit role counts in
//! inventory order, then typed preimages, catalog rows, private split rows,
//! links, optional loss form authority, suites, retained source roles, origin
//! references and the three private approval references, in that order. Lists
//! and byte fields have a u64 length, flags are 0/1, hashes are 32 bytes and
//! typed keys use the existing object tag and ID. Order is preserved. The
//! suite recipe bytes and typed objects retain their existing formats. Private
//! references carry a single portable filename, length and content digest.
//!
//! Roots and the object reader come from the operator. Keep roots under the
//! appropriate owner's control and immutable during a handoff. A directory
//! entry is visible only after all its files and its namespace have been
//! synced. The caller must retain earlier receipts until the new publication
//! has succeeded. A retry removes the pending stage for its own receipt
//! under the writer lease before creating a replacement.

use std::{
    collections::BTreeMap,
    fmt::Write as _,
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

use nacre_codec::{Decode, Hash, Reader};
use nacre_exam::{
    Error, ObjectKey, ObjectKind, Result,
    offline::{
        FamilyCandidate, FamilyLink, FamilyProvenance, FamilyRecord, InventoryEntry, InventoryRole,
        Relationship,
    },
};
use nacre_host::publish::{self, Entry, StorageAllowance, StorageCharge};
use nacre_text::Tokenizer;

use super::{
    build::{
        CatalogLimits, CatalogRecord, FormReviews, FrozenForm, Preimages, ReviewError, ReviewInput,
        SuiteProblem,
    },
    catalog::{Importer, forms::ReviewedGenerator},
    inventory::{
        Approval, IndependentReview, InventoryBudget, InventoryInput, Lineage, Manifest,
        OriginEvidence, OriginFinding, Predecessor, RetainedSource, ReviewAuthority, ReviewRecord,
        SourceRole, prepare_inventory_review,
    },
    prefixes::{Review, Variant},
    report::{self, Observations, ReportInput, ReportedCatalog},
};

const MAGIC: &[u8] = b"NACREREC\x01\x00";
const ROLES: [InventoryRole; 7] = [
    InventoryRole::Proposed,
    InventoryRole::Retained,
    InventoryRole::Retired,
    InventoryRole::Training,
    InventoryRole::Control,
    InventoryRole::Audit,
    InventoryRole::Excluded,
];
const PROVENANCE: [FamilyProvenance; 3] = [
    FamilyProvenance::Cleared,
    FamilyProvenance::Unresolved,
    FamilyProvenance::ExcludedFixture,
];
const RELATIONSHIPS: [Relationship; 7] = [
    Relationship::SameWork,
    Relationship::Revision,
    Relationship::Translation,
    Relationship::RelatedTemplate,
    Relationship::AlternativeBranch,
    Relationship::ConversationTree,
    Relationship::RepositoryTask,
];
const FINDINGS: [OriginFinding; 6] = [
    OriginFinding::Human,
    OriginFinding::EligibleOpen,
    OriginFinding::DeveloperOutput,
    OriginFinding::Fixture,
    OriginFinding::Inseparable,
    OriginFinding::Unknown,
];

/// Remaining cumulative logical allowances per handoff, including duplicate
/// roster visits, raw tokenizer artifacts and bytes passed to the object reader.
/// Host filesystem internals, allocator overhead and review work use
/// their existing bounds and separate review budgets.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Limits {
    pub(crate) visits: usize,
    pub(crate) handles: usize,
    pub(crate) read: usize,
    pub(crate) output: usize,
    pub(crate) retained: usize,
}

fn charge(left: &mut usize, count: usize, width: usize, field: &'static str) -> Result<()> {
    *left = admitted(*left, count, width, field)?;
    Ok(())
}

pub(super) fn admitted(
    left: usize,
    count: usize,
    width: usize,
    field: &'static str,
) -> Result<usize> {
    count
        .checked_mul(width)
        .and_then(|bytes| left.checked_sub(bytes))
        .ok_or(Error::Limit(field))
}

impl Limits {
    fn visit(&mut self, count: usize) -> Result<()> {
        charge(&mut self.visits, count, 1, "private record visits")
    }

    fn handle(&mut self) -> Result<()> {
        charge(&mut self.handles, 1, 1, "private record file handles")
    }

    fn vec<T>(&mut self, count: usize) -> Result<Vec<T>> {
        charge(
            &mut self.retained,
            count,
            size_of::<T>(),
            "private record retained bytes",
        )?;
        let mut values = Vec::new();
        values
            .try_reserve_exact(count)
            .map_err(|_| nacre_codec::Error::AllocationFailed)?;
        Ok(values)
    }

    fn buffer(&mut self, len: usize) -> Result<Vec<u8>> {
        charge(&mut self.read, len, 1, "private record read bytes")?;
        let mut bytes = self.vec(len)?;
        bytes.resize(len, 0);
        Ok(bytes)
    }
}

fn invalid(field: &'static str) -> Error {
    Error::Invalid(field)
}

fn require(ok: bool, field: &'static str) -> Result<()> {
    if ok { Ok(()) } else { Err(invalid(field)) }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Receipt {
    pub(crate) digest: Hash,
    pub(crate) bytes: u64,
}

impl Receipt {
    pub(super) fn directory(self) -> String {
        let mut name = String::from("generation-");
        for byte in self.digest {
            write!(&mut name, "{byte:02x}").expect("writing to String");
        }
        name
    }

    pub(super) fn completion(self) -> [u8; 40] {
        let mut marker = [0; 40];
        marker[..32].copy_from_slice(&self.digest);
        marker[32..].copy_from_slice(&self.bytes.to_le_bytes());
        marker
    }
}

/// The revision and authority are supplied through the approved operator handoff.
/// The digest in the completion file never supplies any part of this approval.
pub(crate) struct Approved<'a> {
    pub(crate) revision: Hash,
    pub(crate) authority: &'a ReviewAuthority<'a>,
}

#[derive(Clone, Copy)]
pub(crate) struct EvidenceRef<'a> {
    pub(crate) name: &'a str,
    pub(crate) bytes: u64,
    pub(crate) digest: Hash,
}

impl<'a> EvidenceRef<'a> {
    pub(crate) fn new(name: &'a str, bytes: &[u8]) -> Result<Self> {
        check_name(name)?;
        Ok(Self {
            name,
            bytes: bytes.len() as u64,
            digest: *blake3::hash(bytes).as_bytes(),
        })
    }
}

#[derive(Clone, Copy)]
pub(crate) struct OriginRef<'a> {
    pub(crate) role: InventoryRole,
    pub(crate) member: Hash,
    pub(crate) finding: OriginFinding,
    pub(crate) evidence: EvidenceRef<'a>,
}

#[derive(Clone, Copy)]
pub(crate) struct Evidence<'a> {
    pub(crate) origins: &'a [OriginRef<'a>],
    pub(crate) operator: EvidenceRef<'a>,
    pub(crate) custodian: EvidenceRef<'a>,
    pub(crate) residual: EvidenceRef<'a>,
}

/// Suite Problem bytes must be available to the supplied typed object reader.
/// `input.preimages` is exactly the inventory's preimage roster. Suite Problems are
/// loaded separately so reopening cannot silently add to that roster.
pub(crate) struct Selection<'a> {
    pub(crate) manifest: &'a Manifest,
    pub(crate) input: ReviewInput<'a>,
    pub(crate) retained_sources: &'a [RetainedSource],
    pub(crate) evidence: Evidence<'a>,
}

/// Bind the approved path and physical directory as well as the tokenizer's
/// pinned ID.
/// The approved path comes from the operator, never from descriptor bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct TokenizerBinding {
    binding: Hash,
    id: Hash,
}

impl TokenizerBinding {
    pub(crate) fn bind(path: &Path, tokenizer: &Tokenizer) -> io::Result<Self> {
        Ok(Self {
            binding: host::binding(path)?,
            id: tokenizer.id(),
        })
    }

    fn check_path(self, path: &Path) -> Result<()> {
        require(
            host::binding(path).map_err(storage)? == self.binding,
            "private tokenizer directory pin",
        )
    }

    fn reopen(
        self,
        path: &Path,
        use_forms: bool,
        limits: &mut Limits,
    ) -> Result<(Tokenizer, Option<Importer>)> {
        require(
            self.id == nacre_text::TOKENIZER_ID,
            "private tokenizer profile pin",
        )?;
        let loads = 1 + usize::from(use_forms);
        charge_handles(limits, loads * nacre_text::ARTIFACTS.len())?;
        for artifact in nacre_text::ARTIFACTS {
            let length = to_size(artifact.length)?;
            charge(&mut limits.read, length, loads, "private record read bytes")?;
            charge(
                &mut limits.retained,
                length,
                loads,
                "private record retained bytes",
            )?;
        }
        let tokenizer = Tokenizer::load(path)?;
        require(tokenizer.id() == self.id, "private tokenizer profile pin")?;
        let importer = use_forms.then(|| Importer::load(path)).transpose()?;
        limits.handle()?;
        self.check_path(path)?;
        Ok((tokenizer, importer))
    }
}

fn storage(error: impl std::fmt::Display) -> Error {
    Error::Storage(error.to_string())
}

/// Flat, portable, exact names for private evidence. The first character and
/// alphabet also exclude separators, namespace prefixes and alternate streams.
fn check_name(name: &str) -> Result<()> {
    let mut bytes = name.bytes();
    let reserved_port = name
        .strip_prefix("com")
        .or_else(|| name.strip_prefix("lpt"))
        .is_some_and(|suffix| suffix.len() == 1 && suffix.as_bytes()[0].is_ascii_digit());
    require(
        bytes.next().is_some_and(|byte| byte.is_ascii_lowercase())
            && bytes.all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
            && !matches!(name, "aux" | "con" | "nul" | "prn")
            && !reserved_port,
        "private evidence member name",
    )
}

struct Encoder<W>(W);

impl<W: Write> Encoder<W> {
    fn raw(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.0.write_all(bytes)
    }
    fn byte(&mut self, value: u8) -> io::Result<()> {
        self.raw(&[value])
    }
    fn count(&mut self, value: usize) -> io::Result<()> {
        self.raw(&(value as u64).to_le_bytes())
    }
    fn bytes(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.count(bytes.len())?;
        self.raw(bytes)
    }
    fn opt<T>(
        &mut self,
        value: Option<T>,
        field: impl FnOnce(&mut Self, T) -> io::Result<()>,
    ) -> io::Result<()> {
        self.byte(u8::from(value.is_some()))?;
        if let Some(value) = value {
            field(self, value)?;
        }
        Ok(())
    }
    fn list<T>(
        &mut self,
        list: &[T],
        mut field: impl FnMut(&mut Self, &T) -> io::Result<()>,
    ) -> io::Result<()> {
        self.count(list.len())?;
        for value in list {
            field(self, value)?;
        }
        Ok(())
    }
    fn key(&mut self, key: ObjectKey) -> io::Result<()> {
        self.byte(key.kind as u8)?;
        self.raw(&key.id)
    }
    fn object(&mut self, key: ObjectKey, length: usize) -> io::Result<()> {
        self.key(key)?;
        self.count(length)
    }
    fn hashes(&mut self, hashes: &[Hash]) -> io::Result<()> {
        self.list(hashes, |out, id| out.raw(id))
    }
    fn role(&mut self, role: InventoryRole) -> io::Result<()> {
        self.byte(tag(ROLES, role))
    }
    fn candidate(&mut self, candidate: FamilyCandidate) -> io::Result<()> {
        match candidate {
            FamilyCandidate::Loss { kind, document } => {
                self.byte(0)?;
                self.byte(kind)?;
                self.raw(&document)
            }
            FamilyCandidate::Behavior { kind } => {
                self.byte(1)?;
                self.byte(kind)
            }
        }
    }
    fn ids(&mut self, ids: &[u32]) -> io::Result<()> {
        self.list(ids, |out, id| out.raw(&id.to_le_bytes()))
    }
    fn evidence(&mut self, evidence: EvidenceRef<'_>) -> io::Result<()> {
        check_name(evidence.name).map_err(io::Error::other)?;
        self.bytes(evidence.name.as_bytes())?;
        self.raw(&evidence.bytes.to_le_bytes())?;
        self.raw(&evidence.digest)
    }
}

fn tag<T: PartialEq, const N: usize>(values: [T; N], value: T) -> u8 {
    values
        .iter()
        .position(|known| *known == value)
        .expect("record tag") as u8
}

fn encode(
    mut out: Encoder<impl Write>,
    selection: &Selection<'_>,
    approved: &Approved<'_>,
    tokenizer_binding: TokenizerBinding,
) -> io::Result<()> {
    let input = &selection.input;
    out.raw(MAGIC)?;
    out.raw(&approved.revision)?;
    out.raw(&tokenizer_binding.binding)?;
    out.raw(&tokenizer_binding.id)?;
    for roster in selection.manifest.roles {
        out.count(roster.expect("approved manifest has every role").count)?;
    }
    out.count(input.preimages.len())?;
    for (key, wire) in input.preimages {
        out.object(*key, wire.len())?;
    }
    out.list(input.catalog, |out, row| {
        out.raw(&row.id)?;
        out.role(row.role)?;
        out.byte(tag(PROVENANCE, row.provenance))?;
        out.opt(row.project, |out, id| out.raw(&id))?;
        out.hashes(row.sources)?;
        out.opt(row.document, |out, id| out.raw(&id))?;
        out.opt(row.candidate, Encoder::candidate)
    })?;
    out.list(&input.other_splits, |out, row| {
        out.raw(&row.entry.id)?;
        out.role(row.entry.role)?;
        out.byte(tag(PROVENANCE, row.provenance))?;
        out.opt(row.project, |out, id| out.raw(&id))?;
        out.opt(row.candidate, Encoder::candidate)?;
        out.opt(row.entry.original, Encoder::bytes)?;
        out.opt(row.entry.rendering, Encoder::bytes)?;
        out.opt(row.entry.tokens, Encoder::ids)?;
        out.list(row.additional_originals, |out, bytes| out.bytes(bytes))?;
        out.list(row.source_tokens, |out, ids| out.ids(ids))
    })?;
    out.list(input.links, |out, link| {
        out.raw(&link.first)?;
        out.raw(&link.second)?;
        out.byte(tag(RELATIONSHIPS, link.relationship))
    })?;
    out.opt(input.forms.as_ref(), |out, forms| {
        out.count(forms.documents.len())?;
        for (id, form) in forms.documents {
            out.raw(id)?;
            out.key(form.document)?;
            out.byte(form.kind)?;
        }
        out.list(forms.approved_generators, |out, generator| {
            out.bytes(generator.model.as_bytes())?;
            out.bytes(generator.open_weight_evidence.as_bytes())
        })
    })?;
    out.list(input.suites, |out, suite| {
        out.object(suite.review.problem, suite.wire.len())?;
        out.list(suite.review.variants, |out, variant| {
            out.raw(&variant.id)?;
            out.hashes(variant.sources)
        })?;
        out.bytes(suite.review.recipes)
    })?;
    out.list(selection.retained_sources, |out, source| {
        out.raw(&source.member)?;
        out.byte(tag(
            [SourceRole::SourceOnly, SourceRole::FormerSuite],
            source.role,
        ))
    })?;
    out.list(selection.evidence.origins, |out, origin| {
        out.role(origin.role)?;
        out.raw(&origin.member)?;
        out.byte(tag(FINDINGS, origin.finding))?;
        out.evidence(origin.evidence)
    })?;
    out.evidence(selection.evidence.operator)?;
    out.evidence(selection.evidence.custodian)?;
    out.evidence(selection.evidence.residual)
}

struct Measure {
    hasher: blake3::Hasher,
    remaining: usize,
}

impl Write for Measure {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.remaining = self
            .remaining
            .checked_sub(bytes.len())
            .ok_or(io::ErrorKind::StorageFull)?;
        self.hasher.update(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn measure(
    selection: &Selection<'_>,
    approved: &Approved<'_>,
    tokenizer_binding: TokenizerBinding,
    output: usize,
) -> Result<Receipt> {
    require(
        selection.manifest.revision()? == approved.revision,
        "private review revision pin",
    )?;
    let available = admitted(output, 40, 1, "private record output bytes")?;
    let mut measure = Measure {
        hasher: blake3::Hasher::new(),
        remaining: available,
    };
    encode(
        Encoder(&mut measure),
        selection,
        approved,
        tokenizer_binding,
    )
    .map_err(|error| {
        if error.kind() == io::ErrorKind::StorageFull {
            Error::Limit("private record output bytes")
        } else {
            storage(error)
        }
    })?;
    Ok(Receipt {
        digest: *measure.hasher.finalize().as_bytes(),
        bytes: (available - measure.remaining) as u64,
    })
}

#[derive(Clone, Copy)]
struct ObjectRef {
    key: ObjectKey,
    length: usize,
}

pub(super) fn object_length(kind: ObjectKind, length: usize) -> Result<()> {
    super::catalog::forms::checked_wire_len(kind, length).map(|_| ())
}

struct Decoder<'a, 'l> {
    wire: Reader<'a>,
    limits: &'l mut Limits,
}

impl<'a> Decoder<'a, '_> {
    fn byte(&mut self) -> Result<u8> {
        Ok(u8::decode(&mut self.wire)?)
    }
    fn count(&mut self) -> Result<usize> {
        to_size(u64::decode(&mut self.wire)?)
    }
    fn bytes(&mut self) -> Result<&'a [u8]> {
        let count = self.count()?;
        Ok(self.wire.take(count)?)
    }
    fn text(&mut self) -> Result<&'a str> {
        std::str::from_utf8(self.bytes()?).map_err(|_| invalid("private record UTF-8"))
    }
    fn value<T: Copy, const N: usize>(&mut self, values: [T; N]) -> Result<T> {
        values
            .get(usize::from(self.byte()?))
            .copied()
            .ok_or(invalid("unsupported private record field"))
    }
    fn hash(&mut self) -> Result<Hash> {
        Ok(Hash::decode(&mut self.wire)?)
    }
    fn opt<T>(&mut self, field: impl FnOnce(&mut Self) -> Result<T>) -> Result<Option<T>> {
        self.value([false, true])?.then(|| field(self)).transpose()
    }
    fn list<T>(&mut self, min: usize, field: impl FnMut(&mut Self) -> Result<T>) -> Result<Vec<T>> {
        self.list_with_max(min, usize::MAX, field)
    }
    fn list_with_max<T>(
        &mut self,
        min: usize,
        max: usize,
        mut field: impl FnMut(&mut Self) -> Result<T>,
    ) -> Result<Vec<T>> {
        let count = self.count()?;
        require(count <= max, "private source roster length")?;
        admitted(
            self.wire.remaining(),
            count,
            min,
            "private record list extent",
        )?;
        self.limits.visit(count)?;
        let mut values = self.limits.vec(count)?;
        for _ in 0..count {
            values.push(field(self)?);
        }
        Ok(values)
    }
    fn sources(&mut self) -> Result<Vec<Hash>> {
        self.list_with_max(32, 4096, Decoder::hash)
    }
    fn ids(&mut self) -> Result<Vec<u32>> {
        self.list(4, |input| Ok(u32::decode(&mut input.wire)?))
    }
    fn key(&mut self) -> Result<ObjectKey> {
        let tag = self.byte()?;
        let kind = [
            ObjectKind::Blob,
            ObjectKind::Source,
            ObjectKind::Document,
            ObjectKind::Problem,
            ObjectKind::Shard,
            ObjectKind::Suites,
            ObjectKind::Pool,
        ]
        .into_iter()
        .find(|kind| *kind as u8 == tag)
        .ok_or(invalid("unsupported private object kind"))?;
        Ok(ObjectKey::new(kind, self.hash()?))
    }
    fn object(&mut self) -> Result<ObjectRef> {
        let key = self.key()?;
        let length = self.count()?;
        object_length(key.kind, length)?;
        Ok(ObjectRef { key, length })
    }
    fn candidate(&mut self) -> Result<FamilyCandidate> {
        let behavior = self.value([false, true])?;
        let kind = self.byte()?;
        if behavior {
            require((7..25).contains(&kind), "private behavior kind")?;
            Ok(FamilyCandidate::Behavior { kind })
        } else {
            require(kind < 7, "private loss kind")?;
            Ok(FamilyCandidate::Loss {
                kind,
                document: self.hash()?,
            })
        }
    }
    fn evidence(&mut self) -> Result<EvidenceRef<'a>> {
        let name = self.text()?;
        check_name(name)?;
        Ok(EvidenceRef {
            name,
            bytes: u64::decode(&mut self.wire)?,
            digest: self.hash()?,
        })
    }
}

fn to_size(value: u64) -> Result<usize> {
    usize::try_from(value).map_err(|_| nacre_codec::Error::LengthOverflow.into())
}

// These owned rows hold only decoded indexing data. Large byte fields borrow
// the charged descriptor buffer and typed wire is read from the object store.
struct Row {
    id: Hash,
    role: InventoryRole,
    provenance: FamilyProvenance,
    project: Option<Hash>,
    candidate: Option<FamilyCandidate>,
}

struct TypedRow {
    row: Row,
    sources: Vec<Hash>,
    document: Option<Hash>,
}

struct SplitRow<'a> {
    row: Row,
    original: Option<&'a [u8]>,
    rendering: Option<&'a [u8]>,
    tokens: Option<Vec<u32>>,
    additional_originals: Vec<&'a [u8]>,
    source_tokens: Vec<Vec<u32>>,
}

struct Suite<'a> {
    problem: ObjectRef,
    variants: Vec<(Hash, Vec<Hash>)>,
    recipes: &'a [u8],
}

struct Forms<'a> {
    documents: BTreeMap<Hash, FrozenForm>,
    generators: Vec<ReviewedGenerator<'a>>,
}

struct Decoded<'a> {
    tokenizer_binding: TokenizerBinding,
    counts: [usize; 7],
    objects: Vec<ObjectRef>,
    catalog: Vec<TypedRow>,
    splits: Vec<SplitRow<'a>>,
    links: Vec<FamilyLink<Hash>>,
    forms: Option<Forms<'a>>,
    suites: Vec<Suite<'a>>,
    retained_sources: Vec<RetainedSource>,
    origins: Vec<OriginRef<'a>>,
    approvals: [EvidenceRef<'a>; 3],
}

fn head(input: &mut Decoder<'_, '_>) -> Result<Row> {
    Ok(Row {
        id: input.hash()?,
        role: input.value(ROLES)?,
        provenance: input.value(PROVENANCE)?,
        project: input.opt(Decoder::hash)?,
        candidate: None,
    })
}

fn decode<'a>(wire: &'a [u8], approved: &Approved<'_>, limits: &mut Limits) -> Result<Decoded<'a>> {
    let mut input = Decoder {
        wire: Reader::new(wire),
        limits,
    };
    require(
        input.wire.take(MAGIC.len())? == MAGIC,
        "unsupported private record version",
    )?;
    require(
        input.hash()? == approved.revision,
        "private review revision pin",
    )?;
    let tokenizer_binding = TokenizerBinding {
        binding: input.hash()?,
        id: input.hash()?,
    };
    let mut counts = [0; ROLES.len()];
    for count in &mut counts {
        *count = input.count()?;
    }
    let objects = input.list(41, Decoder::object)?;
    let catalog = input.list(45, |input| {
        let mut row = head(input)?;
        let sources = input.sources()?;
        super::catalog::forms::document_wire_len(0, sources.len(), 160)?;
        let document = input.opt(Decoder::hash)?;
        row.candidate = input.opt(Decoder::candidate)?;
        Ok(TypedRow {
            row,
            sources,
            document,
        })
    })?;
    let splits = input.list(55, |input| {
        let mut row = head(input)?;
        row.candidate = input.opt(Decoder::candidate)?;
        Ok(SplitRow {
            row,
            original: input.opt(Decoder::bytes)?,
            rendering: input.opt(Decoder::bytes)?,
            tokens: input.opt(Decoder::ids)?,
            additional_originals: input.list(8, Decoder::bytes)?,
            source_tokens: input.list(8, Decoder::ids)?,
        })
    })?;
    let links = input.list(65, |input| {
        Ok(FamilyLink {
            first: input.hash()?,
            second: input.hash()?,
            relationship: input.value(RELATIONSHIPS)?,
        })
    })?;
    let forms = input.opt(|input| {
        let rows = input.list(66, |input| {
            let id = input.hash()?;
            let document = input.key()?;
            let kind = input.byte()?;
            require(
                document.kind == ObjectKind::Document && kind < 7,
                "private frozen form",
            )?;
            Ok((id, FrozenForm { document, kind }))
        })?;
        charge(
            &mut input.limits.retained,
            rows.len(),
            size_of::<(Hash, FrozenForm)>(),
            "private record retained bytes",
        )?;
        let mut documents = BTreeMap::new();
        for (id, form) in rows {
            require(
                documents.insert(id, form).is_none(),
                "repeated private frozen form",
            )?;
        }
        let generators = input.list(16, |input| {
            Ok(ReviewedGenerator {
                model: input.text()?,
                open_weight_evidence: input.text()?,
            })
        })?;
        Ok(Forms {
            documents,
            generators,
        })
    })?;
    let suites = input.list(57, |input| {
        let problem = input.object()?;
        require(
            problem.key.kind == ObjectKind::Problem,
            "private suite problem kind",
        )?;
        let variants = input.list(40, |input| Ok((input.hash()?, input.sources()?)))?;
        Ok(Suite {
            problem,
            variants,
            recipes: input.bytes()?,
        })
    })?;
    let retained_sources = input.list(33, |input| {
        Ok(RetainedSource {
            member: input.hash()?,
            role: input.value([SourceRole::SourceOnly, SourceRole::FormerSuite])?,
        })
    })?;
    let origins = input.list(74, |input| {
        Ok(OriginRef {
            role: input.value(ROLES)?,
            member: input.hash()?,
            finding: input.value(FINDINGS)?,
            evidence: input.evidence()?,
        })
    })?;
    let approvals = [input.evidence()?, input.evidence()?, input.evidence()?];
    require(input.wire.remaining() == 0, "trailing private record bytes")?;
    Ok(Decoded {
        tokenizer_binding,
        counts,
        objects,
        catalog,
        splits,
        links,
        forms,
        suites,
        retained_sources,
        origins,
        approvals,
    })
}

fn read_object<R: Read>(
    object: ObjectRef,
    open: &mut impl FnMut(ObjectKey) -> io::Result<R>,
    limits: &mut Limits,
) -> Result<Vec<u8>> {
    // The limit check precedes the reader callback, allocation and payload read.
    object_length(object.key.kind, object.length)?;
    limits.handle()?;
    let mut bytes = limits.buffer(object.length)?;
    let mut reader = open(object.key).map_err(storage)?;
    reader.read_exact(&mut bytes).map_err(storage)?;
    require(
        reader.read(&mut [0]).map_err(storage)? == 0,
        "private typed object length",
    )?;
    if ObjectKey::from_wire(object.key.kind, &bytes) != object.key {
        return Err(Error::WrongCopy(object.key));
    }
    Ok(bytes)
}

fn preimages<R: Read>(
    objects: &[ObjectRef],
    open: &mut impl FnMut(ObjectKey) -> io::Result<R>,
    limits: &mut Limits,
) -> Result<Preimages> {
    let mut lengths = BTreeMap::new();
    let mut wires = BTreeMap::new();
    for &object in objects {
        if let Some(length) = lengths.get(&object.key) {
            require(
                *length == object.length,
                "repeated conflicting private object key",
            )?;
        } else {
            charge(
                &mut limits.retained,
                1,
                size_of::<(ObjectKey, usize)>() + size_of::<(ObjectKey, Vec<u8>)>(),
                "private record retained bytes",
            )?;
            lengths.insert(object.key, object.length);
        }
    }
    for &object in objects {
        if let std::collections::btree_map::Entry::Vacant(slot) = wires.entry(object.key) {
            slot.insert(read_object(object, open, limits)?);
        }
    }
    Ok(wires)
}

fn read_evidence(
    root: &host::Directory,
    evidence: EvidenceRef<'_>,
    limits: &mut Limits,
) -> Result<Vec<u8>> {
    let bytes = read_member(root, evidence.name, evidence.bytes, limits)?;
    require(
        blake3::hash(&bytes).as_bytes() == &evidence.digest,
        "private evidence content pin",
    )?;
    Ok(bytes)
}

fn read_member(
    dir: &host::Directory,
    name: &str,
    len: u64,
    limits: &mut Limits,
) -> Result<Vec<u8>> {
    let length = to_size(len)?;
    limits.handle()?;
    // Refuse the claim before opening the member or allocating a buffer.
    admitted(limits.read, length, 1, "private record read bytes")?;
    admitted(limits.retained, length, 1, "private record retained bytes")?;
    let member = host::Member::open(dir, name).map_err(storage)?;
    require(member.len() == len, "private member length")?;
    let mut bytes = limits.buffer(length)?;
    member.read(&mut bytes).map_err(storage)?;
    Ok(bytes)
}

pub(crate) struct Roots<'a> {
    pub(crate) generations: &'a Path,
    pub(crate) custodian: &'a Path,
    pub(crate) tokenizer_dir: &'a Path,
}

pub(crate) struct Reopened {
    wire: Vec<u8>,
    pub(crate) receipt: Receipt,
}

impl Reopened {
    /// Open exactly the supplied receipt. A prior receipt is considered only
    /// when the new generation directory is absent.
    pub(crate) fn open(
        root: &Path,
        next: Receipt,
        prior: Option<Receipt>,
        limits: &mut Limits,
    ) -> Result<Self> {
        limits.handle()?;
        let root = host::open(root).map_err(storage)?;
        limits.handle()?;
        let (directory, receipt) = match host::child(&root, &next.directory()) {
            Err(error) if error.kind() == io::ErrorKind::NotFound && prior.is_some() => {
                let prior = prior.expect("checked prior receipt");
                limits.handle()?;
                (
                    host::child(&root, &prior.directory()).map_err(storage)?,
                    prior,
                )
            }
            result => (result.map_err(storage)?, next),
        };
        let wire = read_generation(&directory, receipt, limits)?;
        Ok(Self { wire, receipt })
    }
}

pub(crate) struct Replay<'a, 'h> {
    pub(crate) roots: &'a Roots<'a>,
    pub(crate) approved: &'a Approved<'a>,
    pub(crate) predecessor: Predecessor<'a, 'h>,
    pub(crate) budget: InventoryBudget,
}

pub(crate) struct Build<'a> {
    pub(crate) spec: &'a str,
    pub(crate) observations: Observations<'a>,
    pub(crate) packing: &'a mut CatalogLimits,
    pub(crate) verification: &'a mut CatalogLimits,
}

/// The quotas of a build: 0, or 3 for the text founding base.
pub(crate) const STORED_BUILD: u16 = 0;

impl Reopened {
    /// Rebuild with the review and publication checks. Only the public
    /// catalog, report and typed inventory are returned to staging. The
    /// additions sink stays with the custodian and is discarded on any error.
    pub(crate) fn build<R: Read>(
        &self,
        replay: Replay<'_, '_>,
        open_object: impl FnMut(ObjectKey) -> io::Result<R>,
        limits: &mut Limits,
        build: Build<'_>,
        additions: impl Write,
    ) -> std::result::Result<ReportedCatalog, ReviewError> {
        self.build_for(STORED_BUILD, replay, open_object, limits, build, additions)
    }

    /// [`Self::build`] under one policy's quotas.
    pub(crate) fn build_for<R: Read>(
        &self,
        policy: u16,
        replay: Replay<'_, '_>,
        open_object: impl FnMut(ObjectKey) -> io::Result<R>,
        limits: &mut Limits,
        build: Build<'_>,
        additions: impl Write,
    ) -> std::result::Result<ReportedCatalog, ReviewError> {
        let budget = replay.budget;
        let scratch = replay.roots.custodian;
        self.replay(
            replay,
            open_object,
            limits,
            |inventory, lineage, approval, tokenizer| {
                let (publication, _) = report::rebuild_for(
                    policy,
                    ReportInput {
                        inventory,
                        lineage,
                        approval,
                        observations: build.observations,
                        spec: build.spec,
                    },
                    tokenizer,
                    scratch,
                    budget,
                    (build.packing, build.verification),
                    additions,
                )?;
                Ok(publication)
            },
        )
    }

    /// Reconstruct the inventory and review inputs inside the approved
    /// custodian domain.
    pub(super) fn replay<R: Read, T>(
        &self,
        replay: Replay<'_, '_>,
        mut open_object: impl FnMut(ObjectKey) -> io::Result<R>,
        limits: &mut Limits,
        build: impl FnOnce(
            InventoryInput<'_>,
            &Lineage<'_, '_>,
            Approval<'_>,
            &Tokenizer,
        ) -> std::result::Result<T, ReviewError>,
    ) -> std::result::Result<T, ReviewError> {
        replay_wire(&self.wire, replay, &mut open_object, limits, build)
    }
}

fn replay_wire<R: Read, T>(
    wire: &[u8],
    replay: Replay<'_, '_>,
    open_object: &mut impl FnMut(ObjectKey) -> io::Result<R>,
    limits: &mut Limits,
    build: impl FnOnce(
        InventoryInput<'_>,
        &Lineage<'_, '_>,
        Approval<'_>,
        &Tokenizer,
    ) -> std::result::Result<T, ReviewError>,
) -> std::result::Result<T, ReviewError> {
    let Replay {
        roots,
        approved,
        predecessor,
        budget,
    } = replay;
    let decoded = decode(wire, approved, limits)?;
    limits.handle()?;
    decoded.tokenizer_binding.check_path(roots.tokenizer_dir)?;
    limits.handle()?;
    let custodian = host::open(roots.custodian).map_err(storage)?;
    let [operator, custodian_record, residual] = decoded.approvals;
    let operator = read_evidence(&custodian, operator, limits)?;
    let custodian_record = read_evidence(&custodian, custodian_record, limits)?;
    let residual = read_evidence(&custodian, residual, limits)?;
    require(
        !operator.is_empty() && !custodian_record.is_empty(),
        "missing private approval",
    )?;
    let evidence = IndependentReview {
        operator: ReviewRecord {
            principal: approved.authority.operator,
            revision: approved.revision,
            record: &operator,
        },
        custodian: ReviewRecord {
            principal: approved.authority.custodian,
            revision: approved.revision,
            record: &custodian_record,
        },
        exclusions: approved.authority.excluded_roster,
        residual_relatedness: &residual,
    };
    require(
        evidence.references(&mut { budget.reconciliation })?
            == (
                approved.authority.operator_reference,
                approved.authority.custodian_reference,
            ),
        "private approval references",
    )?;
    let mut origin_bytes = limits.vec(decoded.origins.len())?;
    for origin in &decoded.origins {
        origin_bytes.push(read_evidence(&custodian, origin.evidence, limits)?);
    }
    let mut origins = limits.vec(decoded.origins.len())?;
    for (origin, record) in decoded.origins.iter().zip(&origin_bytes) {
        origins.push(OriginEvidence {
            role: origin.role,
            member: origin.member,
            finding: origin.finding,
            record,
        });
    }
    drop(custodian);
    let preimages = preimages(&decoded.objects, open_object, limits)?;
    let mut catalog = limits.vec(decoded.catalog.len())?;
    for TypedRow {
        row,
        sources,
        document,
    } in &decoded.catalog
    {
        catalog.push(CatalogRecord {
            id: row.id,
            role: row.role,
            provenance: row.provenance,
            project: row.project,
            sources,
            document: *document,
            candidate: row.candidate,
        });
    }
    let mut source_tokens = limits.vec(decoded.splits.len())?;
    for split in &decoded.splits {
        let mut streams = limits.vec(split.source_tokens.len())?;
        streams.extend(split.source_tokens.iter().map(Vec::as_slice));
        source_tokens.push(streams);
    }
    let mut other_splits = limits.vec(decoded.splits.len())?;
    for (split, streams) in decoded.splits.iter().zip(&source_tokens) {
        other_splits.push(FamilyRecord {
            entry: InventoryEntry {
                id: split.row.id,
                role: split.row.role,
                original: split.original,
                rendering: split.rendering,
                tokens: split.tokens.as_deref(),
            },
            additional_originals: &split.additional_originals,
            source_tokens: streams,
            provenance: split.row.provenance,
            project: split.row.project,
            candidate: split.row.candidate,
        });
    }
    let mut variants = limits.vec(decoded.suites.len())?;
    for suite in &decoded.suites {
        let mut roster = limits.vec(suite.variants.len())?;
        roster.extend(
            suite
                .variants
                .iter()
                .map(|(id, sources)| Variant { id: *id, sources }),
        );
        variants.push(roster);
    }
    let mut suites = limits.vec(decoded.suites.len())?;
    for (suite, variants) in decoded.suites.iter().zip(&variants) {
        suites.push(SuiteProblem {
            wire: read_object(suite.problem, open_object, limits)?,
            review: Review {
                problem: suite.problem.key,
                variants,
                recipes: suite.recipes,
            },
        });
    }
    let (tokenizer, importer) =
        decoded
            .tokenizer_binding
            .reopen(roots.tokenizer_dir, decoded.forms.is_some(), limits)?;
    let forms = decoded
        .forms
        .as_ref()
        .zip(importer.as_ref())
        .map(|(forms, importer)| FormReviews {
            importer,
            documents: &forms.documents,
            approved_generators: &forms.generators,
        });
    let input = InventoryInput {
        catalog: ReviewInput {
            preimages: &preimages,
            catalog: &catalog,
            other_splits,
            links: &decoded.links,
            forms,
            suites: &suites,
        },
        origins: &origins,
    };
    let lineage = Lineage {
        predecessor,
        retained_sources: &decoded.retained_sources,
    };
    let prepared = prepare_inventory_review(
        &input,
        &lineage,
        &tokenizer,
        &mut { budget.reconciliation },
        &mut { budget.catalog.preparation },
    )?;
    require(
        prepared.manifest().revision()? == approved.revision,
        "private reconstructed inventory revision",
    )?;
    let frozen = prepared.manifest();
    require(
        frozen
            .roles
            .iter()
            .zip(decoded.counts)
            .all(|(roster, count)| roster.is_some_and(|roster| roster.count == count)),
        "private record role count",
    )?;
    let approval = Approval {
        frozen,
        evidence: &evidence,
        authority: approved.authority,
    };
    build(input, &lineage, approval, &tokenizer)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Point {
    Write,
    FileSync,
    BeforePublish,
    AfterPublish,
    ParentSync,
}

/// Pin the pending generation before publishing it so the caller can keep the
/// prior receipt until the switch succeeds. This inspects only caller inputs.
pub(crate) fn receipt(
    selection: &Selection<'_>,
    approved: &Approved<'_>,
    tokenizer_binding: TokenizerBinding,
    output: usize,
) -> Result<Receipt> {
    measure(selection, approved, tokenizer_binding, output)
}

/// Publish one fully reviewed generation. Import objects must already exist in
/// the supplied object store. The reader is used to check their persisted
/// bytes before making the completion visible.
pub(crate) fn publish<R: Read>(
    selection: &Selection<'_>,
    tokenizer_binding: TokenizerBinding,
    replay: Replay<'_, '_>,
    open_object: impl FnMut(ObjectKey) -> io::Result<R>,
    limits: &mut Limits,
    disk: StorageAllowance,
) -> std::result::Result<Receipt, ReviewError> {
    publish_with(
        selection,
        tokenizer_binding,
        replay,
        open_object,
        limits,
        disk,
        |_| Ok(usize::MAX),
    )
}

pub(super) fn publish_with<R: Read>(
    selection: &Selection<'_>,
    tokenizer_binding: TokenizerBinding,
    replay: Replay<'_, '_>,
    mut open_object: impl FnMut(ObjectKey) -> io::Result<R>,
    limits: &mut Limits,
    disk: StorageAllowance,
    mut checkpoint: impl FnMut(Point) -> io::Result<usize>,
) -> std::result::Result<Receipt, ReviewError> {
    let receipt = measure(selection, replay.approved, tokenizer_binding, limits.output)?;
    let roots = replay.roots;
    let approved = replay.approved;
    limits.handle()?;
    let root = host::open(roots.generations).map_err(storage)?;
    limits.handle()?;
    let custodian = host::open(roots.custodian).map_err(storage)?;
    require(
        host::identity(&root).map_err(storage)? != host::identity(&custodian).map_err(storage)?,
        "private storage root alias",
    )?;
    drop(custodian);
    limits.handle()?;
    match host::child(&root, &receipt.directory()) {
        Ok(existing) => {
            let wire = read_generation(&existing, receipt, limits)?;
            verify_publication(&wire, replay, &mut open_object, limits)?;
            publish::sync_directory(&root).map_err(storage)?;
            return Ok(receipt);
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(storage(error).into()),
    }
    let charge = disk_charge(&root, receipt.bytes).map_err(storage)?;
    disk.check(charge)
        .map_err(|_| Error::Limit("private record disk allowance"))?;
    // Reserve the writer handles before creating a directory or a file. The
    // following reads are independently charged as each member is reached.
    charge_handles(limits, 6)?;
    let _lease = host::lease(&root).map_err(storage)?;
    match host::child(&root, &receipt.directory()) {
        Ok(existing) => {
            let wire = read_generation(&existing, receipt, limits)?;
            verify_publication(&wire, replay, &mut open_object, limits)?;
            publish::sync_directory(&root).map_err(storage)?;
            return Ok(receipt);
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(storage(error).into()),
    }
    let mut stage = Stage::create(&root, receipt, limits)?;
    let result = (|| {
        let staged = stage.directory.as_ref().expect("staging directory");
        let mut writer = host::Writer::create(staged, "records").map_err(storage)?;
        let mut output = Output {
            writer: &mut writer,
            remaining: &mut limits.output,
            checkpoint: &mut checkpoint,
        };
        encode(Encoder(&mut output), selection, approved, tokenizer_binding).map_err(storage)?;
        checkpoint(Point::FileSync).map_err(storage)?;
        writer.sync().map_err(storage)?;
        drop(writer);
        let wire = read_member(staged, "records", receipt.bytes, limits)?;
        require(
            blake3::hash(&wire).as_bytes() == &receipt.digest,
            "private descriptor content pin",
        )?;
        verify_publication(&wire, replay, &mut open_object, limits)?;
        let mut writer = host::Writer::create(staged, "complete").map_err(storage)?;
        let mut output = Output {
            writer: &mut writer,
            remaining: &mut limits.output,
            checkpoint: &mut checkpoint,
        };
        output.write_all(&receipt.completion()).map_err(storage)?;
        checkpoint(Point::FileSync).map_err(storage)?;
        writer.sync().map_err(storage)?;
        drop(writer);
        publish::sync_directory(staged).map_err(storage)?;
        checkpoint(Point::BeforePublish).map_err(ReviewError::Incomplete)?;
        let identity = host::identity(staged).map_err(storage)?;
        drop(stage.directory.take());
        let entry = Entry::open(&root, stage.name.as_ref(), identity).map_err(storage)?;
        publish::publish_directory(&entry, &root, receipt.directory().as_ref()).map_err(storage)?;
        drop(entry);
        stage.published = true;
        checkpoint(Point::AfterPublish).map_err(ReviewError::Incomplete)?;
        checkpoint(Point::ParentSync).map_err(storage)?;
        publish::sync_directory(&root).map_err(storage)?;
        Ok(receipt)
    })();
    // A real process interruption releases the lease but cannot run cleanup.
    // Leave the same pending state when the test stops at that checkpoint.
    if !matches!(&result, Err(ReviewError::Incomplete(error)) if error.kind() == io::ErrorKind::Interrupted)
    {
        stage.cleanup().map_err(storage)?;
    }
    result
}

fn verify_publication<R: Read>(
    wire: &[u8],
    replay: Replay<'_, '_>,
    open_object: &mut impl FnMut(ObjectKey) -> io::Result<R>,
    limits: &mut Limits,
) -> std::result::Result<(), ReviewError> {
    let budget = replay.budget;
    let custodian = replay.roots.custodian;
    replay_wire(
        wire,
        replay,
        open_object,
        limits,
        |input, lineage, approval, tokenizer| {
            super::inventory::review_inventory(
                input, lineage, approval, tokenizer, budget, custodian,
            )?;
            Ok(())
        },
    )
}

fn read_generation(
    dir: &host::Directory,
    receipt: Receipt,
    limits: &mut Limits,
) -> Result<Vec<u8>> {
    require(
        read_member(dir, "complete", 40, limits)? == receipt.completion(),
        "stale private completion",
    )?;
    let wire = read_member(dir, "records", receipt.bytes, limits)?;
    require(
        blake3::hash(&wire).as_bytes() == &receipt.digest,
        "private descriptor content pin",
    )?;
    Ok(wire)
}

fn charge_handles(limits: &mut Limits, count: usize) -> Result<()> {
    charge(&mut limits.handles, count, 1, "private record file handles")
}

fn disk_charge(root: &host::Directory, bytes: u64) -> io::Result<StorageCharge> {
    let allocation_unit = publish::allocation_unit(root)?;
    let unit = allocation_unit.get();
    let allocation_units = bytes
        .div_ceil(unit)
        .checked_add(40u64.div_ceil(unit))
        .and_then(|blocks| blocks.checked_add(1))
        .ok_or(io::ErrorKind::StorageFull)?;
    Ok(StorageCharge {
        allocation_unit,
        allocation_units,
        entries: 4,
    })
}

struct Output<'a, W, H> {
    writer: &'a mut W,
    remaining: &'a mut usize,
    checkpoint: &'a mut H,
}

impl<W: Write, H: FnMut(Point) -> io::Result<usize>> Write for Output<'_, W, H> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        // Bound each transfer. A failure after a partial transfer leaves only
        // private stage bytes, which are removed before returning.
        if bytes.len() > *self.remaining {
            return Err(io::ErrorKind::StorageFull.into());
        }
        let count = (self.checkpoint)(Point::Write)?.min(bytes.len());
        let written = self.writer.write(&bytes[..count])?;
        *self.remaining -= written;
        Ok(written)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.writer.flush()
    }
}

struct Stage<'a> {
    root: &'a host::Directory,
    directory: Option<host::Directory>,
    name: String,
    published: bool,
}

impl<'a> Stage<'a> {
    fn create(root: &'a host::Directory, receipt: Receipt, limits: &mut Limits) -> Result<Self> {
        let name = format!("pending-{}", receipt.directory());
        limits.handle()?;
        match host::child(root, &name) {
            Ok(directory) => Self {
                root,
                directory: Some(directory),
                name: name.clone(),
                published: false,
            }
            .cleanup()
            .map_err(storage)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(storage(error)),
        }
        let directory = host::create(root, &name).map_err(storage)?;
        Ok(Self {
            root,
            directory: Some(directory),
            name,
            published: false,
        })
    }

    fn cleanup(mut self) -> io::Result<()> {
        if self.published {
            return Ok(());
        }
        let directory = match self.directory.take() {
            Some(directory) => directory,
            None => host::child(self.root, &self.name)?,
        };
        let identity = host::identity(&directory)?;
        for name in ["records", "complete"] {
            host::remove_file(&directory, name)?;
        }
        drop(directory);
        publish::remove_entry(Entry::open(self.root, self.name.as_ref(), identity)?)?;
        publish::sync_directory(self.root)?;
        Ok(())
    }
}

fn path_binding(path: &Path, identity: &[u8]) -> io::Result<Hash> {
    let path: PathBuf = path.canonicalize()?;
    let mut digest = blake3::Hasher::new();
    digest.update(identity);
    digest.update(path.as_os_str().as_encoded_bytes());
    Ok(*digest.finalize().as_bytes())
}

#[cfg(not(windows))]
mod host {
    use std::{
        fs::File,
        io::{self, Read},
        path::Path,
    };

    use nacre_host::publish::EntryIdentity;
    use rustix::fs::{self, AtFlags, FileType, Mode, OFlags};

    pub(super) type Directory = File;
    const DIR: OFlags = OFlags::RDONLY
        .union(OFlags::DIRECTORY)
        .union(OFlags::NOFOLLOW)
        .union(OFlags::CLOEXEC);
    const FILE: OFlags = OFlags::NOFOLLOW
        .union(OFlags::CLOEXEC)
        .union(OFlags::NONBLOCK);

    fn private(directory: File) -> io::Result<File> {
        let stat = fs::fstat(&directory)?;
        if stat.st_uid != nix::unistd::geteuid().as_raw() || stat.st_mode & 0o077 != 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(directory)
    }

    pub(super) fn open(path: &Path) -> io::Result<Directory> {
        private(fs::open(path, DIR, Mode::empty())?.into())
    }
    pub(super) fn child(root: &Directory, name: &str) -> io::Result<Directory> {
        private(fs::openat(root, name, DIR, Mode::empty())?.into())
    }
    pub(super) fn create(root: &Directory, name: &str) -> io::Result<Directory> {
        fs::mkdirat(root, name, Mode::RWXU)?;
        match child(root, name) {
            Ok(dir) => Ok(dir),
            Err(error) => {
                fs::unlinkat(root, name, AtFlags::REMOVEDIR)?;
                Err(error)
            }
        }
    }
    pub(super) fn identity(dir: &Directory) -> io::Result<EntryIdentity> {
        Ok(EntryIdentity::from_metadata(&dir.metadata()?))
    }
    pub(super) fn binding(path: &Path) -> io::Result<nacre_codec::Hash> {
        let fd = fs::open(path, DIR, Mode::empty())?;
        let stat = fs::fstat(fd)?;
        let mut id = Vec::new();
        id.extend_from_slice(&stat.st_dev.to_le_bytes());
        id.extend_from_slice(&stat.st_ino.to_le_bytes());
        super::path_binding(path, &id)
    }

    pub(super) struct Member {
        file: File,
        length: u64,
    }
    impl Member {
        pub(super) fn open(root: &Directory, name: &str) -> io::Result<Self> {
            let file = File::from(fs::openat(
                root,
                name,
                FILE | OFlags::RDONLY,
                Mode::empty(),
            )?);
            let stat = fs::fstat(&file)?;
            if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile || stat.st_nlink != 1
            {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let length = u64::try_from(stat.st_size).map_err(|_| io::ErrorKind::InvalidData)?;
            Ok(Self { file, length })
        }
        pub(super) fn len(&self) -> u64 {
            self.length
        }
        pub(super) fn read(mut self, bytes: &mut [u8]) -> io::Result<()> {
            self.file.read_exact(bytes)?;
            if self.file.read(&mut [0])? != 0 || fs::fstat(&self.file)?.st_nlink != 1 {
                return Err(io::ErrorKind::InvalidData.into());
            }
            Ok(())
        }
    }

    pub(super) struct Writer(File);
    impl Writer {
        pub(super) fn create(dir: &Directory, name: &str) -> io::Result<Self> {
            let flags = FILE | OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL;
            Ok(Self(
                fs::openat(dir, name, flags, Mode::RUSR | Mode::WUSR)?.into(),
            ))
        }
        pub(super) fn sync(&self) -> io::Result<()> {
            self.0.sync_all()
        }
    }
    impl io::Write for Writer {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.write(bytes)
        }
        fn flush(&mut self) -> io::Result<()> {
            self.0.flush()
        }
    }

    pub(super) fn lease(dir: &Directory) -> io::Result<File> {
        let flags = FILE | OFlags::CREATE | OFlags::RDWR;
        let file = File::from(fs::openat(
            dir,
            "records-writer",
            flags,
            Mode::RUSR | Mode::WUSR,
        )?);
        let stat = fs::fstat(&file)?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile || stat.st_nlink != 1 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        file.lock()?;
        Ok(file)
    }

    pub(super) fn remove_file(dir: &Directory, name: &str) -> io::Result<()> {
        match fs::unlinkat(dir, name, AtFlags::empty()) {
            Err(rustix::io::Errno::NOENT) => Ok(()),
            result => Ok(result?),
        }
    }
}

#[cfg(windows)]
mod host {
    use std::{io, path::Path};

    pub(super) use nacre_host::windows::files::Directory;
    use nacre_host::{
        publish::{Entry, EntryIdentity, remove_entry},
        windows::files::{Name, PinnedFile, ReaderShare},
    };

    pub(super) fn open(path: &Path) -> io::Result<Directory> {
        Directory::open_private(path)
    }
    pub(super) fn child(root: &Directory, name: &str) -> io::Result<Directory> {
        root.open_private_child(&Name::text(name)?)
    }
    pub(super) fn create(root: &Directory, name: &str) -> io::Result<Directory> {
        root.create_private_child(&Name::text(name)?)
    }
    pub(super) fn identity(dir: &Directory) -> io::Result<EntryIdentity> {
        Ok(dir.identity())
    }
    pub(super) fn binding(path: &Path) -> io::Result<nacre_codec::Hash> {
        let id = Directory::open(path)?.identity();
        let mut identity = [0; 24];
        identity[..8].copy_from_slice(&id.volume_serial.to_le_bytes());
        identity[8..].copy_from_slice(&id.id);
        super::path_binding(path, &identity)
    }

    pub(super) struct Member {
        file: PinnedFile,
        length: u64,
    }
    impl Member {
        pub(super) fn open(root: &Directory, name: &str) -> io::Result<Self> {
            let file = root.open_read(&Name::text(name)?, ReaderShare::Pinned)?;
            let length = file.stamp()?.require_single_link()?.length;
            Ok(Self { file, length })
        }
        pub(super) fn len(&self) -> u64 {
            self.length
        }
        pub(super) fn read(self, bytes: &mut [u8]) -> io::Result<()> {
            self.file.io().read_exact_at(0, bytes)?;
            self.file.stamp()?.require_single_link()?;
            Ok(())
        }
    }

    pub(super) struct Writer {
        file: PinnedFile,
        offset: u64,
        failure: Option<io::Error>,
    }
    impl Writer {
        pub(super) fn create(dir: &Directory, name: &str) -> io::Result<Self> {
            Ok(Self {
                file: dir.create_file(&Name::text(name)?)?,
                offset: 0,
                failure: None,
            })
        }
        pub(super) fn sync(&self) -> io::Result<()> {
            self.file.io().flush()
        }
    }
    impl io::Write for Writer {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if let Some(error) = self.failure.take() {
                return Err(error);
            }
            let count = match self.file.io().write_all_at(self.offset, bytes) {
                Ok(()) => bytes.len(),
                Err(error) if error.transferred == 0 => return Err(error.error),
                Err(error) => {
                    self.failure = Some(error.error);
                    error.transferred
                }
            };
            self.offset += count as u64;
            Ok(count)
        }
        fn flush(&mut self) -> io::Result<()> {
            self.sync()
        }
    }

    pub(super) fn lease(dir: &Directory) -> io::Result<nacre_host::windows::lease::Lease> {
        use nacre_host::windows::lease::{Lease, Mode};
        Lease::acquire(dir, &Name::text("records-writer")?, Mode::Exclusive)
    }

    pub(super) fn remove_file(dir: &Directory, name: &str) -> io::Result<()> {
        let name = Name::text(name)?;
        if let Some(stamp) = dir.probe(&name)? {
            remove_entry(Entry::open(dir, &name.to_os_string(), stamp.identity)?)?;
        }
        Ok(())
    }
}
