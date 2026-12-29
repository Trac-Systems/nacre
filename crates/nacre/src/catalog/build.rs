//! Offline construction from typed preimages and the private family review.

use std::{
    cell::Cell,
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{self, Seek},
    ops::Range,
    rc::Rc,
};

#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
#[cfg(windows)]
use std::{cell::RefCell, io::Read, os::windows::io::AsHandle, path::Path, sync::Arc};

#[cfg(windows)]
use nacre_host::windows::{
    capacity::{DiskBudget, DiskGrowth, DiskReservation, FileIdentity},
    files::{Directory, stamp},
};

use nacre_codec::{Decode, Encode, Hash, List, Reader, SortedSet, VarU64};
use nacre_exam::{
    Blob, Body, Bucket, Catalog, CatalogPins, CatalogSource, Document, Entry, Error, Member,
    ObjectKey, ObjectKind, Pool, Problem, QUOTAS, Result, Shard, Source, Suites,
    offline::{
        Family, FamilyBlock, FamilyBudget, FamilyCandidate, FamilyLink, FamilyProvenance,
        FamilyRecord, FamilyRelationships, FamilyRepresentative, FamilyReview, InventoryEntry,
        InventoryRole, JoinReason, ScratchAllowance, original_blob_id,
        review_families_with_shingle_streams_and_allowance,
    },
};
use nacre_rules::PoolCommitments;
use nacre_text::{ADDED_TOKENS, BASE_VOCAB_SIZE, CALL_OPEN, MAX_TOKENS, Tokenizer};

use super::{
    catalog::{
        Importer, VERBATIM,
        forms::{
            self, CHAT, EXTRACT, FormBudget, FormInput, FormReview, Part, ReviewedGenerator,
            ReviewedOrigin, ReviewedSource, Rights,
        },
    },
    prefixes,
};

pub(crate) type Preimages = BTreeMap<ObjectKey, Vec<u8>>;

/// The operator's record identity survives representative changes. Each
/// catalog row, including retired rows, names its complete source roster.
pub(crate) struct CatalogRecord<'a> {
    pub(crate) id: Hash,
    pub(crate) role: InventoryRole,
    pub(crate) provenance: FamilyProvenance,
    pub(crate) project: Option<Hash>,
    pub(crate) sources: &'a [Hash],
    /// Include the committed document for every loss row, including history.
    pub(crate) document: Option<Hash>,
    pub(crate) candidate: Option<FamilyCandidate>,
}

pub(crate) struct ReviewInput<'a> {
    pub(crate) preimages: &'a Preimages,
    pub(crate) catalog: &'a [CatalogRecord<'a>],
    pub(crate) other_splits: Vec<FamilyRecord<'a, Hash>>,
    pub(crate) links: &'a [FamilyLink<Hash>],
    pub(crate) forms: Option<FormReviews<'a>>,
    /// Pinned Problems and extraction recipes for current and retired suites.
    pub(crate) suites: &'a [SuiteProblem<'a>],
}

/// Authoritative review inputs are separate from the caller's object map.
/// The frozen key also commits to original bytes outside the selected spans.
pub(crate) struct FrozenForm {
    pub(crate) document: ObjectKey,
    pub(crate) kind: u8,
}

pub(crate) struct FormReviews<'a> {
    pub(crate) importer: &'a Importer,
    pub(crate) documents: &'a BTreeMap<Hash, FrozenForm>,
    pub(crate) approved_generators: &'a [ReviewedGenerator<'a>],
}

/// Cumulative logical allowances per operation, excluding caller-owned inputs,
/// allocator overhead and the catalog join's own working storage.
#[derive(Clone, Copy)]
pub(crate) struct CatalogLimits {
    /// Raw inventory rows (including history and links) or packing rows.
    pub(crate) rows: usize,
    /// Source references and replay visits, including repeated archive reads.
    pub(crate) source_visits: usize,
    /// Wire, copied bytes and comparison IDs presented for indexing or replay.
    pub(crate) bytes: usize,
    /// UTF-8 admitted for tokenization and suite prefix reconstruction.
    pub(crate) tokenization_bytes: usize,
    /// Record, index and stream payloads reserved during preparation or packing.
    pub(crate) retained_bytes: usize,
    /// Logical join evidence bytes, or encoded objects and addition tuples.
    pub(crate) output_bytes: usize,
}

impl CatalogLimits {
    pub(super) fn charge(
        remaining: &mut usize,
        count: usize,
        unit: usize,
        name: &'static str,
    ) -> Result<()> {
        *remaining = count
            .checked_mul(unit)
            .and_then(|amount| remaining.checked_sub(amount))
            .ok_or(Error::Limit(name))?;
        Ok(())
    }

    fn rows(&mut self, count: usize) -> Result<()> {
        Self::charge(&mut self.rows, count, 1, "catalog raw rows")
    }

    fn visits(&mut self, count: usize) -> Result<()> {
        Self::charge(&mut self.source_visits, count, 1, "catalog source visits")
    }

    fn bytes(&mut self, count: usize, unit: usize) -> Result<()> {
        Self::charge(&mut self.bytes, count, unit, "catalog input bytes")
    }

    fn tokenize(&mut self, bytes: usize) -> Result<()> {
        Self::charge(
            &mut self.tokenization_bytes,
            bytes,
            1,
            "catalog tokenization bytes",
        )
    }

    fn retain<T>(&mut self, count: usize) -> Result<()> {
        Self::charge(
            &mut self.retained_bytes,
            count,
            size_of::<T>(),
            "catalog retained bytes",
        )
    }

    fn output(&mut self, bytes: usize) -> Result<()> {
        Self::charge(&mut self.output_bytes, bytes, 1, "catalog output bytes")
    }

    fn vec<T>(&mut self, count: usize) -> Result<Vec<T>> {
        self.retain::<T>(count)?;
        let mut values = Vec::new();
        values
            .try_reserve_exact(count)
            .map_err(|error| Error::Storage(error.to_string()))?;
        Ok(values)
    }

    fn reserve<T>(&mut self, values: &mut Vec<T>, count: usize) -> Result<()> {
        let needed = values
            .len()
            .checked_add(count)
            .ok_or(Error::Limit("catalog retained bytes"))?;
        let capacity = values.capacity();
        if needed > capacity {
            let new_capacity = needed.max(capacity.saturating_mul(2));
            self.retain::<T>(new_capacity - capacity)?;
            values
                .try_reserve_exact(new_capacity - values.len())
                .map_err(|error| Error::Storage(error.to_string()))?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub(crate) struct ReviewBudget {
    pub(crate) preparation: CatalogLimits,
    pub(crate) family: FamilyBudget,
}

#[derive(Debug)]
pub(crate) enum ReviewError {
    InvalidRecord(Error),
    InvalidSuite(prefixes::Failure),
    Incomplete(io::Error),
    ScratchCleanup(ScratchCleanup, Option<io::Error>),
    Blocked(FamilyBlock),
}

impl std::fmt::Display for ReviewError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidRecord(error) => error.fmt(f),
            Self::InvalidSuite(error) => error.fmt(f),
            Self::Incomplete(error) => write!(f, "incomplete catalog review: {error}"),
            Self::ScratchCleanup(cleanup, review) => {
                if let Some(review) = review {
                    write!(f, "incomplete catalog review: {review}. ")?;
                }
                cleanup.fmt(f)
            }
            Self::Blocked(reason) => write!(f, "family review blocked: {reason:?}"),
        }
    }
}

impl std::error::Error for ReviewError {}

impl From<Error> for ReviewError {
    fn from(error: Error) -> Self {
        match error {
            Error::Missing(_)
            | Error::Limit(_)
            | Error::Storage(_)
            | Error::Codec(nacre_codec::Error::AllocationFailed)
            | Error::Text(
                nacre_text::Error::Allocation(_)
                | nacre_text::Error::Invalid("token count")
                | nacre_text::Error::PreTokenizerRetryLimit,
            ) => Self::Incomplete(io::Error::other(error)),
            _ => Self::InvalidRecord(error),
        }
    }
}

/// Keep the entire private review alongside the checked inputs. The caller
/// retains the join evidence and discards it if review or building fails.
pub(crate) struct ReviewedCatalog<'a> {
    preimages: &'a Preimages,
    records: &'a [CatalogRecord<'a>],
    families: Vec<Family<Hash>>,
    tokenizer: &'a Tokenizer,
    suites: BTreeMap<Hash, PreparedSuite<'a>>,
    retired_suites: BTreeMap<ObjectKey, &'a SuiteProblem<'a>>,
}

fn catalog_role(role: InventoryRole) -> bool {
    matches!(
        role,
        InventoryRole::Proposed | InventoryRole::Retained | InventoryRole::Retired
    )
}

/// Derive review streams from the exact records that building will use. The
/// caller supplies private random-access scratch opened without append mode
/// and a fallible sink for the complete join transcript. Keep the disk
/// account across calls so a failed cleanup can be retried.
pub(crate) fn review_catalog<'a>(
    input: ReviewInput<'a>,
    tokenizer: &'a Tokenizer,
    budget: ReviewBudget,
    scratch: &mut File,
    disk: &mut ScratchDisk,
    record_join: impl FnMut(&Hash, &Hash, JoinReason) -> io::Result<()>,
) -> std::result::Result<ReviewedCatalog<'a>, ReviewError> {
    review_catalog_with_history(input, None, tokenizer, budget, scratch, disk, record_join)
}

pub(super) struct SuiteHistory<'a, 'r> {
    pub(super) archived: &'r [&'a SuiteProblem<'a>],
    /// Current suites in input order, followed by predecessor-only suites.
    pub(super) entries: Vec<prefixes::SuiteComparisons>,
    pub(super) source_only: &'r [Hash],
}

/// A lineage review supplies its historical replays separately from selection.
/// Standalone review infers retired roles from the supplied catalog rows.
pub(super) fn review_catalog_with_history<'a>(
    input: ReviewInput<'a>,
    historical: Option<SuiteHistory<'a, '_>>,
    tokenizer: &'a Tokenizer,
    budget: ReviewBudget,
    scratch: &mut File,
    disk: &mut ScratchDisk,
    mut record_join: impl FnMut(&Hash, &Hash, JoinReason) -> io::Result<()>,
) -> std::result::Result<ReviewedCatalog<'a>, ReviewError> {
    disk.cleanup(scratch)
        .map_err(|error| ReviewError::ScratchCleanup(error, None))?;
    let ReviewInput {
        preimages,
        catalog,
        other_splits,
        links,
        forms,
        suites,
    } = input;
    let mut limits = budget.preparation;
    limits.rows(catalog.len())?;
    limits.rows(other_splits.len())?;
    limits.rows(links.len())?;
    if let Some(forms) = &forms {
        limits.rows(forms.documents.len())?;
    }

    let mut objects = Objects::new(preimages);
    let mut streams = BTreeMap::new();
    let mut losses = BTreeMap::new();
    let mut identities = BTreeMap::new();
    for row in catalog {
        limits.visits(row.sources.len())?;
        check_record(row)?;
        let identity = (row.sources, row.document);
        if let Some(previous) = identities.get(&row.id) {
            if *previous != identity {
                return Err(Error::Invalid("catalog member history links").into());
            }
        } else {
            limits.retain::<(Hash, (&[Hash], Option<Hash>))>(1)?;
            identities.insert(row.id, identity);
        }
        let frozen = forms
            .as_ref()
            .and_then(|forms| forms.documents.get(&row.id));
        if frozen.is_some_and(|review| {
            row.document.map(|id| ObjectKey::new(ObjectKind::Document, id)) != Some(review.document)
                || matches!(row.candidate, Some(FamilyCandidate::Loss { kind, .. }) if kind != review.kind)
        }) {
            return Err(Error::Invalid("catalog frozen loss binding").into());
        }
        if let Some(id) = row.document {
            limits.bytes(row.sources.len(), size_of::<Hash>())?;
            if let std::collections::btree_map::Entry::Vacant(slot) = losses.entry(id) {
                let document = objects.document(id, row.sources, &mut limits)?;
                for &source in row.sources {
                    objects.source(source, &mut limits)?;
                }
                let loss = verify_loss(
                    document,
                    forms.as_ref().zip(frozen),
                    &objects,
                    tokenizer,
                    &mut streams,
                    &mut limits,
                )
                .map_err(|error| match error {
                    Error::Invalid("excluded form generator in roster") => {
                        ReviewError::Blocked(FamilyBlock::UnresolvedProvenance)
                    }
                    error => error.into(),
                })?;
                limits.retain::<(Hash, CheckedLoss)>(1)?;
                slot.insert(loss);
            }
            let loss = &losses[&id];
            if row.sources != loss.sources {
                return Err(Error::Invalid("catalog loss source links").into());
            }
            if loss.kind != frozen.map(|review| review.kind) {
                return Err(Error::Invalid("catalog frozen loss binding").into());
            }
            limits.bytes(objects.blob_data(loss.rendered).len(), 1)?;
            limits.bytes(
                streams[&(tokenizer.id(), loss.rendered)].len(),
                size_of::<u32>(),
            )?;
        }
        for &id in row.sources {
            let original = objects.source(id, &mut limits)?.original;
            let bytes = objects.blob_data(original);
            let ids = cache_tokens(&mut streams, original, bytes, tokenizer, &mut limits)?;
            limits.bytes(bytes.len(), 1)?;
            limits.bytes(ids.len(), size_of::<u32>())?;
        }
    }
    if forms.as_ref().is_some_and(|forms| {
        forms
            .documents
            .keys()
            .any(|id| !identities.contains_key(id))
    }) {
        return Err(Error::Invalid("unused catalog frozen loss binding").into());
    }
    let PreparedSuites {
        pins: suite_pins,
        retired: retired_suites,
        streams: suite_streams,
        spans: source_spans,
    } = prepare_suites(
        suites,
        historical,
        catalog,
        preimages,
        tokenizer,
        &mut limits,
    )?;

    let mut external = limits.vec(other_splits.len())?;
    for row in &other_splits {
        if catalog_role(row.entry.role) || row.candidate.is_some() {
            return Err(Error::Invalid("catalog member outside typed inventory").into());
        }
        limits.visits(row.additional_originals.len())?;
        limits.visits(row.source_tokens.len())?;
        limits.visits(usize::from(row.entry.original.is_some()))?;
        limits.visits(usize::from(row.entry.rendering.is_some()))?;

        let count = row
            .additional_originals
            .len()
            .checked_add(usize::from(row.entry.original.is_some()))
            .ok_or(Error::Limit("catalog retained bytes"))?;
        let mut originals = limits.vec(count)?;
        for original in row
            .entry
            .original
            .into_iter()
            .chain(row.additional_originals.iter().copied())
        {
            originals.push(external_stream(
                &mut streams,
                original,
                tokenizer,
                &mut limits,
            )?);
        }
        let rendering = row
            .entry
            .rendering
            .map(|bytes| external_stream(&mut streams, bytes, tokenizer, &mut limits))
            .transpose()?;
        if let Some(ids) = row.entry.tokens {
            limits.bytes(ids.len(), size_of::<u32>())?;
            if rendering.is_some_and(|id| streams[&(tokenizer.id(), id)] != ids) {
                return Err(Error::Invalid("comparison rendering token IDs differ").into());
            }
        }
        for ids in row.source_tokens {
            limits.bytes(ids.len(), size_of::<u32>())?;
        }
        external.push((originals, rendering));
    }

    let fragments =
        original_shingle_fragments(source_spans, &objects, &mut streams, tokenizer, &mut limits)?;
    let shingle_streams = family_shingle_streams(
        catalog,
        OriginalShingles {
            objects: &objects,
            streams: &streams,
            losses: &losses,
            fragments: &fragments,
            tokenizer: tokenizer.id(),
        },
        &suite_streams,
        &mut limits,
    )?;

    let mut catalog_streams = limits.vec(catalog.len())?;
    for row in catalog {
        // The first original occupies the existing single-stream field. The
        // join takes the minimum typed Blob ID across all originals for the label.
        let mut additional = limits.vec(row.sources.len() - 1)?;
        let mut tokens = limits.vec(row.sources.len())?;
        for (index, id) in row.sources.iter().enumerate() {
            let original = objects.sources[id].original;
            if index != 0 {
                additional.push(objects.blobs[&original].data.as_slice());
            }
            tokens.push(streams[&(tokenizer.id(), original)].as_slice());
        }
        catalog_streams.push((additional, tokens));
    }
    let mut external_tokens = limits.vec(external.len())?;
    for (row, (originals, _)) in other_splits.iter().zip(&external) {
        let mut tokens = limits.vec(
            originals
                .len()
                .checked_add(row.source_tokens.len())
                .ok_or(Error::Limit("catalog retained bytes"))?,
        )?;
        tokens.extend(
            originals
                .iter()
                .map(|&id| streams[&(tokenizer.id(), id)].as_slice()),
        );
        tokens.extend_from_slice(row.source_tokens);
        external_tokens.push(tokens);
    }

    let count = catalog
        .len()
        .checked_add(other_splits.len())
        .ok_or(Error::Limit("catalog raw rows"))?;
    let mut records = limits.vec(count)?;
    records.extend(
        other_splits
            .into_iter()
            .zip(&external)
            .zip(&external_tokens)
            .map(|((row, (_, rendering)), source_tokens)| FamilyRecord {
                entry: InventoryEntry {
                    tokens: rendering
                        .map(|id| streams[&(tokenizer.id(), id)].as_slice())
                        .or(row.entry.tokens),
                    ..row.entry
                },
                source_tokens,
                ..row
            }),
    );
    records.extend(catalog.iter().zip(&catalog_streams).map(
        |(row, (additional, source_tokens))| {
            let rendered = row.document.map(|id| losses[&id].rendered);
            FamilyRecord {
                entry: InventoryEntry {
                    id: row.id,
                    role: row.role,
                    original: Some(
                        objects.blobs[&objects.sources[&row.sources[0]].original]
                            .data
                            .as_slice(),
                    ),
                    rendering: rendered.map(|id| objects.blobs[&id].data.as_slice()),
                    tokens: rendered.map(|id| streams[&(tokenizer.id(), id)].as_slice()),
                },
                additional_originals: additional,
                source_tokens,
                provenance: row.provenance,
                project: row.project,
                candidate: row.candidate,
            }
        },
    ));
    limits.visits(records.len())?;
    let contained_calls = check_suite_copies(&suite_streams, &records, &mut limits)?;
    let scratch = ScratchUse::new(scratch, disk);
    let result = review_families_with_shingle_streams_and_allowance(
        records,
        |member| shingle_streams.get(member).map(Vec::as_slice),
        FamilyRelationships {
            reviewed: links,
            contained_calls: &contained_calls,
        },
        budget.family,
        scratch.file,
        scratch.spill.clone(),
        |a, b, reason| {
            limits
                .output(size_of::<(Hash, Hash, JoinReason)>())
                .map_err(io::Error::other)?;
            record_join(a, b, reason)
        },
    );
    let result = match scratch.finish() {
        Ok(()) => result.map_err(ReviewError::Incomplete)?,
        Err(cleanup) => return Err(ReviewError::ScratchCleanup(cleanup, result.err())),
    };
    let families = match result {
        FamilyReview::Passed(families) => families,
        FamilyReview::Blocked(reason) => return Err(ReviewError::Blocked(reason)),
    };
    let mut approved = 0;
    for family in &families {
        if let Some(FamilyRepresentative::Behavior { kind, variants }) = &family.representative {
            let pin = suite_pins
                .get(&family.label)
                .ok_or(Error::Invalid("missing reviewed suite pin"))?;
            limits.visits(variants.len())?;
            if *kind != pin.kind
                || !pin
                    .suite
                    .review
                    .variants
                    .iter()
                    .map(|one| one.id)
                    .eq(variants.iter().copied())
            {
                return Err(Error::Invalid("catalog suite variants or kind").into());
            }
            approved += 1;
        }
    }
    if approved != suite_pins.len() {
        return Err(Error::Invalid("suite without approved family").into());
    }
    Ok(ReviewedCatalog {
        preimages,
        records: catalog,
        families,
        tokenizer,
        suites: suite_pins,
        retired_suites,
    })
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct CoverageChange {
    at: usize,
    starts: bool,
    fixed: bool,
}

struct OriginalFragment {
    blob: Hash,
    ids: Range<usize>,
}

fn original_token_boundary(
    byte: usize,
    ids: &[u32],
    cursor: &mut (usize, usize),
    tokenizer: &Tokenizer,
    limits: &mut CatalogLimits,
) -> Result<Option<usize>> {
    while cursor.0 < byte {
        limits.visits(1)?;
        cursor.0 += tokenizer.decoded_token_len(ids[cursor.1])?;
        cursor.1 += 1;
    }
    Ok((cursor.0 == byte).then_some(cursor.1))
}

fn original_shingle_fragments(
    spans: Vec<prefixes::SourceSpan>,
    objects: &Objects<'_>,
    streams: &mut Streams,
    tokenizer: &Tokenizer,
    limits: &mut CatalogLimits,
) -> Result<BTreeMap<Hash, Vec<OriginalFragment>>> {
    use std::collections::btree_map::Entry;
    let mut changes = BTreeMap::<_, Vec<CoverageChange>>::new();
    limits.visits(spans.len())?;
    for span in &spans {
        if span.fixed
            && let Entry::Vacant(slot) = changes.entry(objects.sources[&span.source].original)
        {
            limits.retain::<(Hash, Vec<CoverageChange>)>(1)?;
            slot.insert(Vec::new());
        }
    }
    if changes.is_empty() {
        return Ok(BTreeMap::new());
    }
    limits.visits(spans.len())?;
    for span in spans {
        let original = objects.sources[&span.source].original;
        if let Some(changes) = changes.get_mut(&original) {
            limits.reserve(changes, 2)?;
            changes.extend([
                CoverageChange {
                    at: span.bytes.start,
                    starts: true,
                    fixed: span.fixed,
                },
                CoverageChange {
                    at: span.bytes.end,
                    starts: false,
                    fixed: span.fixed,
                },
            ]);
        }
    }
    let mut selected = BTreeMap::new();
    for (original, mut changes) in changes {
        let bytes = objects.blob_data(original);
        let work = changes
            .len()
            .checked_mul(changes.len().ilog2() as usize + 1)
            .ok_or(Error::Limit("catalog source visits"))?;
        limits.visits(work)?;
        changes.sort_unstable();

        limits.retain::<(Hash, Vec<OriginalFragment>)>(1)?;
        let mut fragments = Vec::new();
        let mut counts = [0usize; 2];
        let mut start = Some(0);
        let mut cursor = (0, 0);
        let mut add_fragment = |range: Range<usize>| -> Result<()> {
            let committed = &streams[&(tokenizer.id(), original)];
            let fragment = if range == (0..bytes.len()) {
                OriginalFragment {
                    blob: original,
                    ids: 0..committed.len(),
                }
            } else if range.len() >= prefixes::SHINGLE_WIDTH {
                let from = original_token_boundary(
                    range.start,
                    committed,
                    &mut cursor,
                    tokenizer,
                    limits,
                )?;
                let to =
                    original_token_boundary(range.end, committed, &mut cursor, tokenizer, limits)?;
                if let Some((from, to)) = from.zip(to) {
                    if to - from < prefixes::SHINGLE_WIDTH {
                        return Ok(());
                    }
                    OriginalFragment {
                        blob: original,
                        ids: from..to,
                    }
                } else {
                    let blob = external_stream(streams, &bytes[range], tokenizer, limits)?;
                    let len = streams[&(tokenizer.id(), blob)].len();
                    if len < prefixes::SHINGLE_WIDTH {
                        return Ok(());
                    }
                    OriginalFragment { blob, ids: 0..len }
                }
            } else {
                return Ok(());
            };
            limits.reserve(&mut fragments, 1)?;
            fragments.push(fragment);
            Ok(())
        };

        // A byte leaves the original only when a row establishes it as fixed
        // and no row uses it as authored text. Group coincident endpoints.
        for at in changes.chunk_by(|a, b| a.at == b.at) {
            for change in at {
                let count = &mut counts[usize::from(change.fixed)];
                if change.starts {
                    *count += 1;
                } else {
                    *count -= 1;
                }
            }
            if counts[1] == 0 || counts[0] > 0 {
                start.get_or_insert(at[0].at);
            } else if let Some(begin) = start.take() {
                add_fragment(begin..at[0].at)?;
            }
        }
        if let Some(begin) = start {
            add_fragment(begin..bytes.len())?;
        }
        selected.insert(original, fragments);
    }
    Ok(selected)
}

struct OriginalShingles<'a> {
    objects: &'a Objects<'a>,
    streams: &'a Streams,
    losses: &'a BTreeMap<Hash, CheckedLoss>,
    fragments: &'a BTreeMap<Hash, Vec<OriginalFragment>>,
    tokenizer: Hash,
}

impl<'a> OriginalShingles<'a> {
    fn ranges(&self, blob: Hash) -> impl Iterator<Item = &'a [u32]> + use<'a> {
        let fragments = self.fragments.get(&blob);
        let streams = self.streams;
        let tokenizer = self.tokenizer;
        let entire = fragments
            .is_none()
            .then(|| streams[&(tokenizer, blob)].as_slice());
        entire.into_iter().chain(
            fragments
                .into_iter()
                .flatten()
                .map(move |fragment| &streams[&(tokenizer, fragment.blob)][fragment.ids.clone()]),
        )
    }
}

fn family_shingle_streams<'a>(
    catalog: &[CatalogRecord<'_>],
    originals: OriginalShingles<'a>,
    suites: &'a BTreeMap<Hash, Vec<prefixes::Comparison>>,
    limits: &mut CatalogLimits,
) -> Result<BTreeMap<Hash, Vec<&'a [u32]>>> {
    use std::collections::btree_map::Entry;
    if suites.is_empty() && originals.fragments.is_empty() {
        return Ok(BTreeMap::new());
    }
    limits.visits(catalog.len())?;
    let mut selected = BTreeMap::new();
    for row in catalog {
        let Entry::Vacant(slot) = selected.entry(row.id) else {
            // The complete source and Document roster was checked for repeats.
            continue;
        };
        limits.retain::<(Hash, Vec<&[u32]>)>(1)?;
        limits.visits(row.sources.len())?;
        let source_blobs = row
            .sources
            .iter()
            .map(|id| originals.objects.sources[id].original);
        let rendering = row.document.map(|id| originals.losses[&id].rendered);
        let fields = suites.get(&row.id).map_or(&[][..], Vec::as_slice);
        limits.visits(fields.len())?;
        let ranges = source_blobs
            .chain(rendering)
            .flat_map(|blob| originals.ranges(blob))
            .chain(
                fields
                    .iter()
                    .map(prefixes::Comparison::shingle_ids)
                    .filter(|ids| !ids.is_empty()),
            );
        let mut selected_ranges = Vec::new();
        for ids in ranges {
            limits.visits(1)?;
            limits.reserve(&mut selected_ranges, 1)?;
            selected_ranges.push(ids);
        }
        slot.insert(selected_ranges);
    }
    Ok(selected)
}

#[cfg(test)]
#[test]
fn original_fragment_inside_token_is_encoded_once_across_sources() {
    let dir = std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").unwrap();
    let tokenizer = Tokenizer::load(std::path::Path::new(&dir)).unwrap();
    let text = "Open the green cupboard and take a photograph of every item on the top shelf, then look behind the curtain for the missing suitcase. Write down the names of all visitors to the gallery at the main entrance on Tuesday morning. Leave the forms on the counter by the cash register at closing time.";
    let blob = original_blob_id(text.as_bytes());
    let source = Source {
        corpus: nacre_codec::BoundedString::new("Inert specimens".into()).unwrap(),
        uri: nacre_codec::BoundedString::new("urn:fixture:fragment".into()).unwrap(),
        revision: nacre_codec::BoundedString::new("1".into()).unwrap(),
        license: nacre_codec::BoundedString::new("CC0-1.0".into()).unwrap(),
        license_uri: nacre_codec::BoundedString::new("urn:fixture:cc0".into()).unwrap(),
        notices: blob,
        provenance: blob,
        original: blob,
        transform: nacre_codec::BoundedString::new(VERBATIM.into()).unwrap(),
    };
    let aliases = [[1; 32], [2; 32]];
    let preimages = Preimages::new();
    let mut objects = Objects::new(&preimages);
    objects.sources = BTreeMap::from([
        (aliases[0], source.clone()),
        (
            aliases[1],
            Source {
                revision: nacre_codec::BoundedString::new("2".into()).unwrap(),
                ..source
            },
        ),
    ]);
    objects.blobs.insert(
        blob,
        Blob {
            data: nacre_codec::BoundedBytes::new(text.as_bytes().to_vec()).unwrap(),
        },
    );
    let tokens = tokenizer.encode(text).unwrap();
    let from = 2;
    let to = text.find("counter").unwrap() + 1;
    assert!(from < tokenizer.decoded_token_len(tokens[0]).unwrap());
    let gap = &text[from..to];
    let expected = tokenizer.encode(gap).unwrap();
    assert_eq!((gap.len(), expected.len()), (248, 50));
    assert_eq!(tokenizer.decode(&expected).unwrap(), gap);

    let budget = CatalogLimits {
        rows: usize::MAX,
        source_visits: usize::MAX,
        bytes: usize::MAX,
        tokenization_bytes: usize::MAX,
        retained_bytes: usize::MAX,
        output_bytes: usize::MAX,
    };
    let selection = |sources: [Hash; 2], streams: &mut Streams, limits: &mut CatalogLimits| {
        original_shingle_fragments(
            vec![
                prefixes::SourceSpan {
                    source: sources[0],
                    bytes: 0..from,
                    fixed: true,
                },
                prefixes::SourceSpan {
                    source: sources[1],
                    bytes: to..text.len(),
                    fixed: true,
                },
            ],
            &objects,
            streams,
            &tokenizer,
            limits,
        )
    };
    let mut streams = Streams::from([((tokenizer.id(), blob), tokens.clone())]);
    let check = |fragments: &BTreeMap<_, _>, streams: &Streams| {
        let originals = OriginalShingles {
            objects: &objects,
            streams,
            losses: &BTreeMap::new(),
            fragments,
            tokenizer: tokenizer.id(),
        };
        let rows = aliases.each_ref().map(|source| CatalogRecord {
            id: *source,
            role: InventoryRole::Proposed,
            provenance: FamilyProvenance::Cleared,
            project: None,
            sources: std::slice::from_ref(source),
            document: None,
            candidate: None,
        });
        let suites = BTreeMap::new();
        let slices = family_shingle_streams(&rows, originals, &suites, &mut { budget }).unwrap();
        let left = slices[&aliases[0]].as_slice();
        let right = slices[&aliases[1]].as_slice();
        assert_eq!(left, &[expected.as_slice()]);
        assert_eq!(right, left);
        assert!(std::ptr::eq(left[0], right[0]));
    };
    let mut cold = budget;
    check(
        &selection(aliases, &mut streams, &mut cold).unwrap(),
        &streams,
    );
    let mut warm = budget;
    check(
        &selection([aliases[1], aliases[0]], &mut streams, &mut warm).unwrap(),
        &streams,
    );
    let input = gap.len() + size_of_val(expected.as_slice());
    assert_eq!(budget.bytes - cold.bytes, input);
    assert_eq!(budget.bytes - warm.bytes, input);
    assert_eq!(
        budget.tokenization_bytes - cold.tokenization_bytes,
        gap.len()
    );
    assert_eq!(warm.tokenization_bytes, budget.tokenization_bytes);
    assert_eq!(streams.len(), 2);

    let encoding_peak = size_of::<(Hash, Vec<CoverageChange>)>()
        + 4 * size_of::<CoverageChange>()
        + size_of::<(Hash, Vec<OriginalFragment>)>()
        + size_of::<((Hash, Hash), Vec<u32>)>()
        + Tokenizer::encoding_scratch_bytes(gap.len(), None).unwrap();
    for (name, field) in [
        (
            "catalog source visits",
            (|l: &mut CatalogLimits| &mut l.source_visits) as fn(&mut CatalogLimits) -> &mut usize,
        ),
        ("catalog input bytes", |l: &mut CatalogLimits| &mut l.bytes),
        ("catalog tokenization bytes", |l: &mut CatalogLimits| {
            &mut l.tokenization_bytes
        }),
        ("catalog retained bytes", |l: &mut CatalogLimits| {
            &mut l.retained_bytes
        }),
    ] {
        let consumed = *field(&mut { budget }) - *field(&mut cold);
        let demand = if name == "catalog retained bytes" {
            encoding_peak.max(consumed)
        } else {
            consumed
        };
        for limit in [demand - 1, demand, demand + 1] {
            let mut limits = budget;
            *field(&mut limits) = limit;
            let mut fresh = Streams::from([((tokenizer.id(), blob), tokens.clone())]);
            match selection(aliases, &mut fresh, &mut limits) {
                Err(Error::Limit(actual)) if limit < demand => assert_eq!(actual, name),
                Ok(fragments) if limit >= demand => check(&fragments, &fresh),
                other => panic!(
                    "{name} at {limit}, expected demand {demand}: {:?}",
                    other.err()
                ),
            }
        }
    }
    println!(
        "original fragment: {} bytes, {} IDs, {input} input bytes on cold and warm, {} tokenization bytes on cold and zero on warm",
        gap.len(),
        expected.len(),
        gap.len()
    );
}

// Include every suite rendering in the exact checks. A call field or
// dialogue span can match a complete raw stream. Matching fields alone
// do not make two framed records identical.
fn check_suite_copies(
    suites: &BTreeMap<Hash, Vec<prefixes::Comparison>>,
    records: &[FamilyRecord<'_, Hash>],
    limits: &mut CatalogLimits,
) -> std::result::Result<Vec<(Hash, Hash)>, ReviewError> {
    if suites.is_empty() {
        return Ok(Vec::new());
    }
    use prefixes::ComparisonForm;
    let mut rendered_ids = BTreeMap::new();
    let mut rendered_bytes = BTreeMap::new();
    let mut field_ids = BTreeMap::new();
    let mut field_bytes = BTreeMap::new();
    let mut call_ids = BTreeMap::new();
    let mut call_bytes = BTreeMap::new();
    let mut call_id_lengths = BTreeSet::new();
    let mut call_byte_lengths = BTreeSet::new();
    let mut normalized = Vec::new();
    for (member, streams) in suites {
        for stream in streams {
            limits.visits(1)?;
            if !stream.checks_exact() {
                continue;
            }
            let ids = stream.exact_ids();
            limits.bytes(ids.len(), size_of::<u32>())?;
            let bytes = suite_comparison_id(stream.rendered.as_bytes(), &mut normalized, limits)?;
            if stream.form == ComparisonForm::Subspan {
                if !ids.is_empty() {
                    insert_suite_field(&mut field_ids, ids, *member, limits)?;
                }
                if !normalized.is_empty() {
                    insert_suite_field(&mut field_bytes, bytes, *member, limits)?;
                }
                continue;
            }
            if !ids.is_empty() {
                insert_suite_stream(&mut rendered_ids, ids, *member, limits)?;
            }
            if !normalized.is_empty() {
                insert_suite_stream(&mut rendered_bytes, bytes, *member, limits)?;
            }
            if stream.form == ComparisonForm::CallBody {
                if !ids.is_empty() {
                    if !call_id_lengths.contains(&ids.len()) {
                        limits.retain::<usize>(1)?;
                        call_id_lengths.insert(ids.len());
                    }
                    insert_suite_stream(&mut call_ids, ids, *member, limits)?;
                }
                if !normalized.is_empty() {
                    if !call_byte_lengths.contains(&normalized.len()) {
                        limits.retain::<usize>(1)?;
                        call_byte_lengths.insert(normalized.len());
                    }
                    insert_suite_stream(&mut call_bytes, bytes, *member, limits)?;
                }
            }
        }
    }

    // Fields can repeat across records. A complete stream with the same
    // content as another member's field still constitutes an exact copy.
    check_suite_fields(&field_ids, &rendered_ids, limits)?;
    check_suite_fields(&field_bytes, &rendered_bytes, limits)?;

    let mut contained = BTreeSet::new();
    let open = ADDED_TOKENS[(CALL_OPEN - BASE_VOCAB_SIZE) as usize].as_bytes();
    for row in records {
        let owner = row.entry.id;
        for ids in row
            .entry
            .tokens
            .into_iter()
            .chain(row.source_tokens.iter().copied())
        {
            limits.visits(1)?;
            if rendered_ids.get(ids).is_some_and(|member| *member != owner)
                || field_ids
                    .get(ids)
                    .is_some_and(|member| *member != Some(owner))
            {
                return Err(ReviewError::Blocked(FamilyBlock::ExactCopyCheck));
            }
            find_contained_calls(
                ids,
                &[CALL_OPEN],
                &call_id_lengths,
                owner,
                &mut contained,
                limits,
                |body| call_ids.get(body).copied(),
            )?;
        }
        for bytes in row
            .entry
            .original
            .into_iter()
            .chain(row.entry.rendering)
            .chain(row.additional_originals.iter().copied())
        {
            limits.visits(1)?;
            let id = suite_comparison_id(bytes, &mut normalized, limits)?;
            if rendered_bytes
                .get(&id)
                .is_some_and(|member| *member != owner)
                || field_bytes
                    .get(&id)
                    .is_some_and(|member| *member != Some(owner))
            {
                return Err(ReviewError::Blocked(FamilyBlock::ExactCopyCheck));
            }
            find_contained_calls(
                &normalized,
                open,
                &call_byte_lengths,
                owner,
                &mut contained,
                limits,
                |body| call_bytes.get(&original_blob_id(body)).copied(),
            )?;
        }
    }
    if !call_id_lengths.is_empty() || !call_byte_lengths.is_empty() {
        for (member, streams) in suites {
            for stream in streams
                .iter()
                .filter(|one| one.form == ComparisonForm::Complete)
            {
                find_contained_calls(
                    stream.exact_ids(),
                    &[CALL_OPEN],
                    &call_id_lengths,
                    *member,
                    &mut contained,
                    limits,
                    |body| call_ids.get(body).copied(),
                )?;
                suite_comparison_id(stream.rendered.as_bytes(), &mut normalized, limits)?;
                find_contained_calls(
                    &normalized,
                    open,
                    &call_byte_lengths,
                    *member,
                    &mut contained,
                    limits,
                    |body| call_bytes.get(&original_blob_id(body)).copied(),
                )?;
            }
        }
    }
    let mut pairs = limits.vec(contained.len())?;
    pairs.extend(contained);
    Ok(pairs)
}

fn check_suite_fields<T: Ord>(
    fields: &BTreeMap<T, Option<Hash>>,
    complete: &BTreeMap<T, Hash>,
    limits: &mut CatalogLimits,
) -> std::result::Result<(), ReviewError> {
    for (field, owner) in fields {
        limits.visits(1)?;
        if complete
            .get(field)
            .is_some_and(|member| *owner != Some(*member))
        {
            return Err(ReviewError::Blocked(FamilyBlock::ExactCopyCheck));
        }
    }
    Ok(())
}

// Check only ranges with the length of a known complete, typed call. This
// searches for that content without inferring any fields in the other record.
fn find_contained_calls<T: PartialEq>(
    stream: &[T],
    opening: &[T],
    lengths: &BTreeSet<usize>,
    owner: Hash,
    pairs: &mut BTreeSet<(Hash, Hash)>,
    limits: &mut CatalogLimits,
    lookup: impl Fn(&[T]) -> Option<Hash>,
) -> Result<()> {
    if lengths.is_empty() {
        return Ok(());
    }
    limits.bytes(stream.len(), size_of::<T>())?;
    for (offset, start) in stream.windows(opening.len()).enumerate() {
        if start != opening {
            continue;
        }
        let rest = &stream[offset..];
        for &length in lengths.range(..=rest.len()) {
            limits.visits(1)?;
            limits.bytes(length, size_of::<T>())?;
            if let Some(other) = lookup(&rest[..length])
                && other != owner
            {
                let pair = (owner.min(other), owner.max(other));
                if !pairs.contains(&pair) {
                    limits.retain::<(Hash, Hash)>(1)?;
                    pairs.insert(pair);
                }
            }
        }
    }
    Ok(())
}

fn insert_suite_field<T: Ord>(
    fields: &mut BTreeMap<T, Option<Hash>>,
    field: T,
    member: Hash,
    limits: &mut CatalogLimits,
) -> Result<()> {
    match fields.entry(field) {
        std::collections::btree_map::Entry::Occupied(mut slot) => {
            if *slot.get() != Some(member) {
                slot.insert(None);
            }
        }
        std::collections::btree_map::Entry::Vacant(slot) => {
            limits.retain::<(T, Option<Hash>)>(1)?;
            slot.insert(Some(member));
        }
    }
    Ok(())
}

fn insert_suite_stream<T: Ord>(
    streams: &mut BTreeMap<T, Hash>,
    stream: T,
    member: Hash,
    limits: &mut CatalogLimits,
) -> std::result::Result<(), ReviewError> {
    match streams.entry(stream) {
        std::collections::btree_map::Entry::Occupied(slot) => {
            if *slot.get() != member {
                return Err(ReviewError::Blocked(FamilyBlock::ExactCopyCheck));
            }
        }
        std::collections::btree_map::Entry::Vacant(slot) => {
            limits.retain::<(T, Hash)>(1)?;
            slot.insert(member);
        }
    }
    Ok(())
}

// Use the same ASCII whitespace set as the family index. Collapsing its
// runs also covers both CRLF and lone CR before hashing the comparison Blob.
fn suite_comparison_id(
    bytes: &[u8],
    normalized: &mut Vec<u8>,
    limits: &mut CatalogLimits,
) -> Result<Hash> {
    limits.bytes(bytes.len(), 1)?;
    normalized.clear();
    limits.retain::<u8>(bytes.len().saturating_sub(normalized.capacity()))?;
    normalized
        .try_reserve_exact(bytes.len())
        .map_err(|error| Error::Storage(error.to_string()))?;
    for word in bytes
        .split(|byte| matches!(byte, 9..=13 | 32))
        .filter(|word| !word.is_empty())
    {
        if !normalized.is_empty() {
            normalized.push(b' ');
        }
        normalized.extend_from_slice(word);
    }
    if !normalized.is_empty() {
        forms::blob_wire_len(normalized.len())?;
    }
    Ok(original_blob_id(normalized))
}

/// The remaining scratch quota and any bytes awaiting cleanup on a specific
/// file. Reopen that file read/write and call cleanup to reclaim the quota.
pub(crate) struct ScratchDisk {
    remaining: u64,
    pending: Option<PendingScratch>,
    #[cfg(windows)]
    volume: Arc<SpillVolume>,
}

#[cfg(unix)]
type ScratchIdentity = (u64, u64);
#[cfg(windows)]
type ScratchIdentity = FileIdentity;

fn scratch_identity(file: &File) -> io::Result<ScratchIdentity> {
    #[cfg(unix)]
    {
        let meta = file.metadata()?;
        Ok((meta.dev(), meta.ino()))
    }
    #[cfg(windows)]
    {
        let evidence = stamp(file.as_handle())?;
        if evidence.links != 1 || evidence.directory {
            return Err(io::Error::other(
                "catalog scratch must be a single-linked file",
            ));
        }
        Ok(evidence.identity)
    }
}

#[cfg(windows)]
struct SpillVolume {
    budget: DiskBudget,
    serial: u64,
}

#[derive(Clone, Copy)]
struct PendingScratch {
    identity: ScratchIdentity,
    bytes: u64,
}

#[derive(Debug)]
pub(crate) struct ScratchCleanup {
    error: io::Error,
    occupied: Option<u64>,
    reserved: u64,
}

impl std::fmt::Display for ScratchCleanup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "catalog scratch cleanup failed ({} bytes reserved",
            self.reserved
        )?;
        if let Some(occupied) = self.occupied {
            write!(f, ", {occupied} bytes occupied")?;
        }
        write!(f, "): {}", self.error)
    }
}

impl ScratchDisk {
    #[cfg(unix)]
    pub(crate) fn new(remaining: u64) -> Self {
        Self {
            remaining,
            pending: None,
        }
    }

    #[cfg(windows)]
    pub(crate) fn in_directory(remaining: u64, directory: &Path) -> io::Result<Self> {
        let directory = Directory::open_private(directory)?;
        let budget = DiskBudget::new(directory.handle().try_clone_to_owned()?)?;
        Ok(Self {
            remaining,
            pending: None,
            volume: Arc::new(SpillVolume {
                budget,
                serial: directory.identity().volume_serial,
            }),
        })
    }

    pub(crate) fn remaining(&self) -> u64 {
        self.remaining
    }

    pub(crate) fn cleanup(&mut self, file: &File) -> std::result::Result<(), ScratchCleanup> {
        let Some(pending) = self.pending else {
            return Ok(());
        };
        let unknown = |error| ScratchCleanup {
            error,
            occupied: None,
            reserved: pending.bytes,
        };
        let meta = file.metadata().map_err(unknown)?;
        if scratch_identity(file).map_err(unknown)? != pending.identity {
            return Err(unknown(io::Error::new(
                io::ErrorKind::InvalidInput,
                "catalog scratch cleanup needs the original file",
            )));
        }
        if meta.len() != 0
            && let Err(error) = file.set_len(0)
        {
            let occupied = file.metadata().ok().map(|meta| meta.len());
            let reserved = occupied.map_or(pending.bytes, |bytes| bytes.min(pending.bytes));
            self.remaining += pending.bytes - reserved;
            self.pending = (reserved != 0).then_some(PendingScratch {
                bytes: reserved,
                ..pending
            });
            return Err(ScratchCleanup {
                error,
                occupied,
                reserved,
            });
        }
        self.remaining += pending.bytes;
        self.pending = None;
        Ok(())
    }
}

#[derive(Default, Clone, Copy)]
struct SpillUsage {
    pending: Option<PendingScratch>,
    #[cfg(unix)]
    phase_extent: u64,
    #[cfg(unix)]
    fragment_size: u64,
}

struct CatalogSpill {
    limit: u64,
    usage: Cell<SpillUsage>,
    #[cfg(windows)]
    volume: Arc<SpillVolume>,
    #[cfg(windows)]
    growth: RefCell<Option<DiskReservation>>,
}

impl ScratchAllowance for CatalogSpill {
    fn start(&self, file: &mut File, append_error: &'static str) -> io::Result<()> {
        let identity = scratch_identity(file)?;
        if !file.metadata()?.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "catalog scratch needs a regular read/write file",
            ));
        }
        #[cfg(unix)]
        {
            use rustix::fs::{OFlags, fcntl_getfl};

            let flags = fcntl_getfl(&*file)?;
            if flags.contains(OFlags::APPEND) {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, append_error));
            }
            if flags & OFlags::ACCMODE != OFlags::RDWR {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "catalog scratch needs a regular read/write file",
                ));
            }
        }
        #[cfg(windows)]
        {
            if identity.volume_serial != self.volume.serial {
                return Err(io::ErrorKind::CrossesDevices.into());
            }
            // Windows append-only handles lack FILE_WRITE_DATA, which is
            // required to change EOF. Check read access before truncating.
            let _ = append_error;
            file.rewind()?;
            match file.read_exact(&mut [0]) {
                Err(error) if error.kind() != io::ErrorKind::UnexpectedEof => return Err(error),
                _ => {}
            }
        }
        file.set_len(0)?;
        file.rewind()?;
        let mut usage = self.usage.get();
        #[cfg(unix)]
        {
            usage.phase_extent = 0;
        }
        #[cfg(windows)]
        self.growth.borrow_mut().take();
        if usage.pending.is_none() {
            usage.pending = Some(PendingScratch { identity, bytes: 0 });
        }
        self.usage.set(usage);
        Ok(())
    }

    fn reserve(&self, file: &File, bytes: u64) -> io::Result<()> {
        let mut usage = self.usage.get();
        let limit = || io::Error::other(Error::Limit("catalog family scratch bytes"));
        if bytes > self.limit {
            return Err(limit());
        }
        #[cfg(unix)]
        {
            let fragment = usage.fragment_size;
            if fragment == 0 || bytes.div_ceil(fragment) > usage.phase_extent.div_ceil(fragment) {
                let volume = rustix::fs::fstatvfs(file)?;
                let fragment = volume.f_frsize.max(1);
                if bytes.div_ceil(fragment) - usage.phase_extent.div_ceil(fragment)
                    > volume.f_bavail
                {
                    return Err(limit());
                }
                usage.fragment_size = fragment;
            }
            usage.phase_extent = bytes;
        }
        #[cfg(windows)]
        {
            // The previous synchronous write has reached the volume reading.
            // Replace its pending charge with the growth of the next extent.
            let mut growth = self.growth.borrow_mut();
            growth.take();
            let measured = self.volume.budget.measure()?;
            let physical = measured.allocation_bytes([bytes])?;
            let current = stamp(file.as_handle())?;
            let growth_request = DiskGrowth {
                physical_bytes: physical.saturating_sub(current.allocated),
                stream_bytes: bytes.saturating_sub(current.length),
            };
            *growth = Some(
                self.volume
                    .budget
                    .try_reserve_growth(&[growth_request])?
                    .ok_or_else(limit)?,
            );
        }
        let pending = usage
            .pending
            .as_mut()
            .expect("spill started before writing");
        pending.bytes = pending.bytes.max(bytes);
        self.usage.set(usage);
        Ok(())
    }
}

/// Hold the account exclusively while the spill enforces its peak allowance.
/// Transfer the hold to the account before cleanup so it survives a failure.
struct ScratchUse<'a> {
    file: &'a mut File,
    disk: &'a mut ScratchDisk,
    spill: Rc<CatalogSpill>,
}

impl<'a> ScratchUse<'a> {
    fn new(file: &'a mut File, disk: &'a mut ScratchDisk) -> Self {
        Self {
            file,
            spill: Rc::new(CatalogSpill {
                limit: disk.remaining(),
                usage: Cell::new(SpillUsage::default()),
                #[cfg(windows)]
                volume: Arc::clone(&disk.volume),
                #[cfg(windows)]
                growth: RefCell::new(None),
            }),
            disk,
        }
    }

    fn finish(mut self) -> std::result::Result<(), ScratchCleanup> {
        self.release()
    }

    fn release(&mut self) -> std::result::Result<(), ScratchCleanup> {
        if let Some(pending) = self
            .spill
            .usage
            .take()
            .pending
            .filter(|pending| pending.bytes != 0)
        {
            self.disk.remaining -= pending.bytes;
            self.disk.pending = Some(pending);
            self.disk.cleanup(self.file)?;
        }
        Ok(())
    }
}

impl Drop for ScratchUse<'_> {
    fn drop(&mut self) {
        let _ = self.release();
    }
}

#[cfg(test)]
#[test]
fn scratch_reconciles_after_failed_truncate() {
    use std::io::Write;

    let tree = super::Scratch::new();
    let mut file = tree.file("partial-spill");
    let mut readonly = File::open(tree.0.join("partial-spill")).unwrap();
    let unrelated = tree.file("another-spill");
    #[cfg(unix)]
    let mut disk = ScratchDisk::new(4);
    #[cfg(windows)]
    let mut disk = ScratchDisk::in_directory(4, &tree.0).unwrap();
    let mut scratch = ScratchUse::new(&mut file, &mut disk);
    scratch
        .spill
        .start(scratch.file, "unexpected append")
        .unwrap();
    scratch.spill.reserve(scratch.file, 4).unwrap();
    scratch.file.write_all(b"abc").unwrap();
    // Reopen the occupied file without write access to force truncation failure.
    scratch.file = &mut readonly;
    let error = scratch.finish().unwrap_err();
    assert_eq!((error.occupied, error.reserved), (Some(3), 3));
    assert_eq!(disk.remaining(), 1);
    assert!(disk.cleanup(&unrelated).is_err());
    assert_eq!(disk.remaining(), 1);
    assert_eq!(file.metadata().unwrap().len(), 3);
    disk.cleanup(&file).unwrap();
    disk.cleanup(&file).unwrap();
    assert_eq!(disk.remaining(), 4);
    assert_eq!(file.metadata().unwrap().len(), 0);
}

fn check_record(row: &CatalogRecord<'_>) -> Result<()> {
    if !catalog_role(row.role) {
        return Err(Error::Invalid("typed catalog inventory role"));
    }
    if match row.candidate {
        Some(FamilyCandidate::Loss { document, .. }) => row.document != Some(document),
        Some(FamilyCandidate::Behavior { .. }) => row.document.is_some(),
        None => false,
    } {
        return Err(Error::Invalid("catalog candidate document link"));
    }
    check_sources(row.sources)
}

struct CheckedLoss {
    sources: Vec<Hash>,
    rendered: Hash,
    kind: Option<u8>,
}

fn verify_loss(
    document: Document,
    review: Option<(&FormReviews<'_>, &FrozenForm)>,
    objects: &Objects<'_>,
    tokenizer: &Tokenizer,
    streams: &mut Streams,
    limits: &mut CatalogLimits,
) -> Result<CheckedLoss> {
    let roster = document.sources.as_slice();
    let rendered = objects.blob_data(document.rendered);
    let ids = document.tokens.as_slice();
    let transform = objects.sources[&roster[0]].transform.as_str();
    let kind = match (transform, review) {
        (VERBATIM, None) => {
            let [source] = roster else {
                return Err(Error::Invalid("catalog loss transformation"));
            };
            let source = &objects.sources[source];
            check_verbatim_evidence(objects, source, limits)?;
            if source.original != document.rendered {
                return Err(Error::Invalid("catalog loss rendered bytes differ"));
            }
            if cache_tokens(streams, source.original, rendered, tokenizer, limits)? != ids {
                return Err(Error::Invalid("catalog loss tokenizer round trip"));
            }
            None
        }
        (EXTRACT | CHAT, Some((authority, frozen))) => {
            forms::document_wire_len(frozen.kind, roster.len(), ids.len())?;
            if ids.len() > MAX_TOKENS {
                return Err(nacre_codec::Error::LengthLimit {
                    length: ids.len() as u64,
                    max: MAX_TOKENS,
                }
                .into());
            }
            let mut generator_inputs = limits.vec(roster.len())?;
            let (sources, parts) = read_form(
                objects,
                roster,
                transform,
                frozen.kind,
                &mut generator_inputs,
                limits,
            )?;
            let mut work = FormBudget {
                rows: limits.rows,
                visits: limits.source_visits,
                copied: limits.bytes,
                tokenization: limits.tokenization_bytes,
                retained: limits.retained_bytes,
                output: limits.output_bytes,
            };
            let reconstructed = authority.importer.replay_form(
                FormInput {
                    kind: frozen.kind,
                    transform,
                    sources: &sources,
                    parts: &parts,
                },
                FormReview {
                    document: frozen.document,
                    rendered,
                    ids,
                    approved_generators: authority.approved_generators,
                },
                tokenizer.id(),
                streams
                    .get(&(tokenizer.id(), document.rendered))
                    .map(Vec::as_slice),
                &mut work,
            );
            *limits = CatalogLimits {
                rows: work.rows,
                source_visits: work.visits,
                bytes: work.copied,
                tokenization_bytes: work.tokenization,
                retained_bytes: work.retained,
                output_bytes: work.output,
            };
            let reconstructed = reconstructed.map_err(form_error)?;
            for (key, wire) in reconstructed.objects() {
                limits.bytes(wire.len(), 1)?;
                if objects.preimages.get(key) != Some(wire) {
                    return Err(Error::WrongCopy(*key));
                }
            }
            Some(frozen.kind)
        }
        (EXTRACT | CHAT, None) => {
            return Err(Error::Invalid("missing catalog frozen loss binding"));
        }
        _ => return Err(Error::Invalid("catalog loss transformation")),
    };
    if let std::collections::btree_map::Entry::Vacant(slot) =
        streams.entry((tokenizer.id(), document.rendered))
    {
        // The Document decoder already reserved the moved token storage.
        limits.retain::<((Hash, Hash), Vec<u32>)>(1)?;
        slot.insert(document.tokens.into_inner());
    }
    Ok(CheckedLoss {
        sources: document.sources.into_inner(),
        rendered: document.rendered,
        kind,
    })
}

fn form_error(error: Error) -> Error {
    match error {
        Error::Limit("form input rows") => Error::Limit("catalog raw rows"),
        Error::Limit("form source visits") => Error::Limit("catalog source visits"),
        Error::Limit("form copied bytes") => Error::Limit("catalog input bytes"),
        Error::Limit("form tokenization bytes") => Error::Limit("catalog tokenization bytes"),
        Error::Limit("form retained bytes") => Error::Limit("catalog retained bytes"),
        Error::Limit("form output bytes") => Error::Limit("catalog output bytes"),
        error => error,
    }
}

fn check_verbatim_evidence(
    objects: &Objects<'_>,
    source: &Source,
    limits: &mut CatalogLimits,
) -> Result<()> {
    let notices = objects.blob_data(source.notices);
    let provenance = objects.blob_data(source.provenance);
    limits.bytes(notices.len(), 1)?;
    limits.bytes(provenance.len(), 1)?;
    let mut reader = Reader::new(provenance);
    if u16::decode(&mut reader)? != 1
        || u8::decode(&mut reader)? > 1
        || notices.iter().all(u8::is_ascii_whitespace)
    {
        return Err(Error::Invalid("catalog verbatim evidence"));
    }
    for _ in 0..2 {
        let bytes = field(&mut reader)?;
        if std::str::from_utf8(bytes).is_ok_and(|text| text.trim().is_empty()) {
            return Err(Error::Invalid("catalog verbatim evidence"));
        }
    }
    end_evidence(&reader)
}

fn count(reader: &mut Reader<'_>) -> Result<usize> {
    usize::try_from(VarU64::decode(reader)?.0)
        .map_err(|_| nacre_codec::Error::LengthOverflow.into())
}

fn field<'a>(reader: &mut Reader<'a>) -> Result<&'a [u8]> {
    let length = count(reader)?;
    Ok(reader.take(length)?)
}

fn text_field<'a>(reader: &mut Reader<'a>) -> Result<&'a str> {
    Ok(std::str::from_utf8(field(reader)?).map_err(nacre_text::Error::from)?)
}

fn end_evidence(reader: &Reader<'_>) -> Result<()> {
    if reader.remaining() != 0 {
        return Err(nacre_codec::Error::TrailingBytes(reader.remaining()).into());
    }
    Ok(())
}

fn read_form<'a>(
    objects: &'a Objects<'_>,
    roster: &[Hash],
    transform: &str,
    kind: u8,
    generator_inputs: &'a mut Vec<Vec<Hash>>,
    limits: &mut CatalogLimits,
) -> Result<(Vec<ReviewedSource<'a>>, Vec<Part<'a>>)> {
    let mut sources = limits.vec(roster.len())?;
    let mut archives = limits.vec(roster.len())?;
    // Read each authenticated Source's v2 header before reconstructing either
    // order. The format stores global part order separately from Source order.
    for id in roster {
        let source = &objects.sources[id];
        let evidence = objects.blob_data(source.provenance);
        limits.bytes(evidence.len(), 1)?;
        if source.transform.as_str() != transform {
            return Err(Error::Invalid("mixed catalog loss transformation"));
        }
        let mut reader = Reader::new(evidence);
        if u16::decode(&mut reader)? != 2 || u8::decode(&mut reader)? != kind {
            return Err(Error::Invalid("catalog form evidence version or kind"));
        }
        let ordinal = count(&mut reader)?;
        let origin = u8::decode(&mut reader)?;
        let mut inputs = Vec::new();
        let generator = match origin {
            0 | 1 => None,
            2 => {
                let model = text_field(&mut reader)?;
                let length = count(&mut reader)?;
                if length >= reader.remaining() / size_of::<Hash>() {
                    return Err(Error::Invalid("catalog form generator inputs"));
                }
                limits.visits(length)?;
                inputs = limits.vec(length)?;
                for _ in 0..length {
                    inputs.push(Hash::decode(&mut reader)?);
                }
                Some((model, Hash::decode(&mut reader)?))
            }
            _ => return Err(Error::Invalid("catalog form origin")),
        };
        generator_inputs.push(inputs);
        archives.push((ordinal, source, origin, generator, reader));
    }
    let mut evidence = limits.vec(archives.len())?;
    let mut total_parts = 0usize;
    for ((ordinal, source, tag, generator, mut reader), inputs) in
        archives.into_iter().zip(generator_inputs.iter())
    {
        let origin = match generator {
            Some((model, request)) => ReviewedOrigin::Generated {
                model,
                inputs,
                request,
            },
            None if tag == 0 => ReviewedOrigin::Human,
            None => ReviewedOrigin::EligibleOpen,
        };
        let license_version = text_field(&mut reader)?;
        let attribution = text_field(&mut reader)?;
        let changes = text_field(&mut reader)?;
        let provenance = text_field(&mut reader)?;
        let clearance = text_field(&mut reader)?;
        let content = text_field(&mut reader)?;
        let database_material = bool::decode(&mut reader)?;
        let rights = Some(if database_material {
            Rights::DatabaseAndContent {
                content,
                database: text_field(&mut reader)?,
            }
        } else {
            Rights::ContentOnly { content }
        });
        let part_count = count(&mut reader)?;
        // Four varints are needed even when all span fields are empty.
        if part_count == 0 || part_count > reader.remaining() / 4 {
            return Err(Error::Invalid("catalog form part count"));
        }
        total_parts = forms::checked_sum([total_parts, part_count])?;
        evidence.push((
            ordinal,
            ReviewedSource {
                corpus: source.corpus.as_str(),
                uri: source.uri.as_str(),
                revision: source.revision.as_str(),
                license: source.license.as_str(),
                license_version,
                license_uri: source.license_uri.as_str(),
                attribution,
                notices: objects.blob_data(source.notices),
                original: objects.blob_data(source.original),
                changes,
                provenance,
                clearance,
                database_material,
                rights,
                origin: Some(origin),
            },
            part_count,
            reader,
        ));
    }
    let rows = forms::checked_sum([1, roster.len(), total_parts])?;
    if rows > limits.rows {
        return Err(Error::Limit("catalog raw rows"));
    }
    let mut indexed = limits.vec(total_parts)?;
    for (ordinal, source, count_parts, mut reader) in evidence {
        limits.visits(count_parts)?;
        for _ in 0..count_parts {
            indexed.push((
                count(&mut reader)?,
                Part {
                    source: ordinal,
                    start: count(&mut reader)?,
                    end: count(&mut reader)?,
                    join: text_field(&mut reader)?,
                },
            ));
        }
        end_evidence(&reader)?;
        sources.push((ordinal, source));
    }
    for count in [sources.len(), indexed.len()] {
        CatalogLimits::charge(
            &mut limits.source_visits,
            count,
            (usize::BITS - count.leading_zeros()) as usize,
            "catalog source visits",
        )?;
    }
    sources.sort_unstable_by_key(|(ordinal, _)| *ordinal);
    indexed.sort_unstable_by_key(|(ordinal, _)| *ordinal);
    let ordered = |ordinals: &mut dyn Iterator<Item = usize>| {
        ordinals
            .enumerate()
            .all(|(expected, actual)| expected == actual)
    };
    if !ordered(&mut sources.iter().map(|(ordinal, _)| *ordinal))
        || !ordered(&mut indexed.iter().map(|(ordinal, _)| *ordinal))
    {
        return Err(Error::Invalid("catalog form evidence order"));
    }
    let mut ordered_sources = limits.vec(sources.len())?;
    ordered_sources.extend(sources.into_iter().map(|(_, source)| source));
    let mut parts = limits.vec(indexed.len())?;
    parts.extend(indexed.into_iter().map(|(_, part)| part));
    Ok((ordered_sources, parts))
}

// The Blob ID authenticates the complete bytes and the tokenizer ID commits
// to all three artifacts. Only successful encodings enter this review's cache.
type Streams = BTreeMap<(Hash, Hash), Vec<u32>>;

fn cache_tokens<'a>(
    streams: &'a mut Streams,
    id: Hash,
    bytes: &[u8],
    tokenizer: &Tokenizer,
    limits: &mut CatalogLimits,
) -> Result<&'a [u32]> {
    use std::collections::btree_map::Entry;
    match streams.entry((tokenizer.id(), id)) {
        Entry::Occupied(slot) => Ok(slot.into_mut()),
        Entry::Vacant(slot) => {
            limits.tokenize(bytes.len())?;
            let scratch = Tokenizer::encoding_scratch_bytes(bytes.len(), None)
                .ok_or(Error::Limit("catalog retained bytes"))?;
            limits.retain::<u8>(scratch)?;
            limits.retain::<((Hash, Hash), Vec<u32>)>(1)?;
            let tokens = tokenizer.encode_bytes(bytes)?;
            if tokens.is_empty() || !tokenizer.matches_decoded_bytes(&tokens, bytes)? {
                return Err(Error::Invalid("catalog original tokenizer round trip"));
            }
            limits.retained_bytes += scratch - tokens.capacity() * size_of::<u32>();
            Ok(slot.insert(tokens))
        }
    }
}

fn external_stream(
    streams: &mut Streams,
    bytes: &[u8],
    tokenizer: &Tokenizer,
    limits: &mut CatalogLimits,
) -> Result<Hash> {
    forms::blob_wire_len(bytes.len())?;
    limits.bytes(bytes.len(), 1)?;
    let id = original_blob_id(bytes);
    let tokens = cache_tokens(streams, id, bytes, tokenizer, limits)?;
    limits.bytes(tokens.len(), size_of::<u32>())?;
    Ok(id)
}

#[cfg_attr(test, derive(Clone))]
pub(crate) struct SuiteProblem<'a> {
    pub(crate) review: prefixes::Review<'a>,
    /// Canonical Problem bytes, so their size can be charged before decode.
    pub(crate) wire: Vec<u8>,
}

struct PreparedSuite<'a> {
    suite: &'a SuiteProblem<'a>,
    kind: u8,
}

struct PreparedSuites<'a> {
    pins: BTreeMap<Hash, PreparedSuite<'a>>,
    retired: BTreeMap<ObjectKey, &'a SuiteProblem<'a>>,
    streams: BTreeMap<Hash, Vec<prefixes::Comparison>>,
    spans: Vec<prefixes::SourceSpan>,
}

struct HistoricalSuiteMember<'a> {
    sources: &'a [Hash],
    retained_candidate: bool,
    needs_pin: bool,
    bound: bool,
}

fn needs_retired_suite(row: &CatalogRecord<'_>) -> bool {
    row.role == InventoryRole::Retired && row.document.is_none()
}

fn prepare_suites<'a>(
    suites: &'a [SuiteProblem<'a>],
    historical: Option<SuiteHistory<'a, '_>>,
    catalog: &[CatalogRecord<'_>],
    preimages: &Preimages,
    tokenizer: &Tokenizer,
    limits: &mut CatalogLimits,
) -> std::result::Result<PreparedSuites<'a>, ReviewError> {
    let mut pins = BTreeMap::new();
    let mut retired = BTreeMap::new();
    let mut streams = BTreeMap::new();
    let mut spans = Vec::new();
    let has_retired_suites = historical.is_none() && catalog.iter().any(needs_retired_suite);
    let (archived, source_only, mut verified_entries) = match historical {
        Some(history) => (
            history.archived,
            history.source_only,
            Some(history.entries.into_iter()),
        ),
        None => (&[][..], &[][..], None),
    };
    if suites.is_empty() && archived.is_empty() {
        if has_retired_suites {
            return Err(Error::Invalid("missing reviewed retired suite pin").into());
        }
        return Ok(PreparedSuites {
            pins,
            retired,
            streams,
            spans,
        });
    }
    limits.rows(suites.len())?;
    limits.rows(archived.len())?;
    let mut active = BTreeMap::new();
    let mut history = BTreeMap::new();
    for row in catalog {
        if row.role != InventoryRole::Retired && row.candidate.is_some() {
            limits.retain::<(Hash, &CatalogRecord<'_>)>(1)?;
            active.insert(row.id, row);
        }
        if (has_retired_suites || !archived.is_empty())
            && row.document.is_none()
            && matches!(row.role, InventoryRole::Retained | InventoryRole::Retired)
        {
            let member = match history.entry(row.id) {
                std::collections::btree_map::Entry::Occupied(slot) => slot.into_mut(),
                std::collections::btree_map::Entry::Vacant(slot) => {
                    limits.retain::<(Hash, HistoricalSuiteMember<'_>)>(1)?;
                    slot.insert(HistoricalSuiteMember {
                        sources: row.sources,
                        retained_candidate: false,
                        needs_pin: false,
                        bound: false,
                    })
                }
            };
            if row.role == InventoryRole::Retired {
                member.needs_pin = source_only.binary_search(&row.id).is_err();
            } else {
                member.retained_candidate |= row.candidate.is_some();
            }
        }
    }
    for (suite, archived) in suites
        .iter()
        .map(|one| (one, false))
        .chain(archived.iter().map(|&one| (one, true)))
    {
        limits.rows(suite.review.variants.len())?;
        limits.bytes(suite.review.recipes.len(), 1)?;
        let problem = decode_problem(&suite.wire, limits)?;
        // A historical recipe may still name variants of a retained suite.
        // Its pin is independent of the current representative and label.
        let standalone_retired = if has_retired_suites {
            limits.visits(suite.review.variants.len())?;
            suite.review.variants.iter().any(|variant| {
                history
                    .get(&variant.id)
                    .is_some_and(|member| member.needs_pin && !member.retained_candidate)
            })
        } else {
            false
        };
        let mut owners = BTreeMap::new();
        for variant in suite.review.variants {
            let unreviewed = Error::Invalid("unreviewed or repeated suite member");
            let sources = if archived || standalone_retired {
                let member = history.get_mut(&variant.id).ok_or(unreviewed)?;
                if standalone_retired
                    && member.needs_pin
                    && !member.retained_candidate
                    && member.bound
                {
                    return Err(Error::Invalid("unreviewed or repeated suite member").into());
                }
                member.bound = true;
                member.sources
            } else {
                let row = active.remove(&variant.id).ok_or(unreviewed)?;
                if row.candidate != Some(FamilyCandidate::Behavior { kind: problem.kind }) {
                    return Err(Error::Invalid("catalog suite variants or kind").into());
                }
                if let Some(member) = history.get_mut(&variant.id) {
                    member.bound = true;
                }
                row.sources
            };
            limits.visits(sources.len())?;
            if variant.sources != sources {
                return Err(Error::Invalid("catalog suite variant source links").into());
            }
            for &source in sources {
                if let std::collections::btree_map::Entry::Vacant(slot) = owners.entry(source) {
                    limits.retain::<(Hash, Hash)>(1)?;
                    slot.insert(variant.id);
                }
            }
        }
        let comparisons = if let Some(entries) = &mut verified_entries {
            entries
                .next()
                .ok_or(Error::Invalid("missing suite comparison list"))?
        } else {
            let mut comparisons = prefixes::SuiteComparisons::default();
            with_suite_budget(limits, |budget| {
                prefixes::compare(
                    tokenizer,
                    preimages,
                    &suite.wire,
                    suite.review,
                    budget,
                    &mut comparisons,
                )
            })?;
            comparisons
        };
        let duplicate = if archived {
            false
        } else if standalone_retired {
            limits.retain::<(ObjectKey, &SuiteProblem<'_>)>(1)?;
            retired.insert(suite.review.problem, suite).is_some()
        } else {
            limits.retain::<(Hash, PreparedSuite<'_>)>(1)?;
            pins.insert(
                problem.family,
                PreparedSuite {
                    suite,
                    kind: problem.kind,
                },
            )
            .is_some()
        };
        if duplicate {
            return Err(Error::Invalid("duplicate suite family").into());
        }
        // A rendered context belongs to the variant that supplied its
        // first root span. A variant may render bytes from its own original.
        limits.reserve(&mut spans, comparisons.spans.len())?;
        spans.extend(comparisons.spans);
        for comparison in comparisons.streams {
            let owner = owners[&comparison.source];
            let owned = match streams.entry(owner) {
                std::collections::btree_map::Entry::Occupied(slot) => slot.into_mut(),
                std::collections::btree_map::Entry::Vacant(slot) => {
                    limits.retain::<(Hash, Vec<prefixes::Comparison>)>(1)?;
                    slot.insert(Vec::new())
                }
            };
            limits.retain::<prefixes::Comparison>(1)?;
            owned
                .try_reserve_exact(1)
                .map_err(|error| Error::Storage(error.to_string()))?;
            owned.push(comparison);
        }
    }
    if history.values().any(|one| one.needs_pin && !one.bound) {
        return Err(Error::Invalid("missing reviewed retired suite pin").into());
    }
    Ok(PreparedSuites {
        pins,
        retired,
        streams,
        spans,
    })
}

#[allow(
    dead_code,
    reason = "The standalone catalog test does not include inventory review"
)]
pub(super) fn suite_exemptions<'a>(
    tokenizer: &Tokenizer,
    preimages: &Preimages,
    suite: &SuiteProblem<'_>,
    limits: &mut CatalogLimits,
    exemptions: impl Into<prefixes::ReviewRows<'a>>,
) -> std::result::Result<(), ReviewError> {
    limits.bytes(suite.review.recipes.len(), 1)?;
    with_suite_budget(limits, |budget| {
        prefixes::list_exemptions(
            tokenizer,
            preimages,
            &suite.wire,
            suite.review,
            budget,
            exemptions,
        )
    })
}

#[allow(
    dead_code,
    reason = "The standalone catalog test does not include inventory review"
)]
pub(super) fn suite_entries<'a>(
    tokenizer: &Tokenizer,
    preimages: &Preimages,
    suite: &SuiteProblem<'_>,
    limits: &mut CatalogLimits,
    comparisons: impl Into<prefixes::ComparisonOutput<'a>>,
    exemptions: impl Into<prefixes::ReviewRows<'a>>,
) -> std::result::Result<(), ReviewError> {
    limits.bytes(suite.review.recipes.len(), 1)?;
    with_suite_budget(limits, |budget| {
        prefixes::compare_and_list_exemptions(
            tokenizer,
            preimages,
            &suite.wire,
            suite.review,
            budget,
            (comparisons, exemptions),
        )
    })
}

fn with_suite_budget<T>(
    limits: &mut CatalogLimits,
    run: impl FnOnce(&mut prefixes::Budget) -> std::result::Result<T, prefixes::Failure>,
) -> std::result::Result<T, ReviewError> {
    let mut budget = prefixes::Budget {
        visits: limits.source_visits,
        // All reconstructed text uses this allowance, including witnesses
        // whose committed IDs are checked by decoding.
        bytes: limits.tokenization_bytes,
        ids: limits.bytes / size_of::<u32>(),
        retained: limits.retained_bytes,
    };
    let result = run(&mut budget);
    limits.source_visits = budget.visits;
    limits.tokenization_bytes = budget.bytes;
    limits.bytes = budget.ids * size_of::<u32>() + limits.bytes % size_of::<u32>();
    limits.retained_bytes = budget.retained;
    result.map_err(|error| {
        let meter = match error.cause {
            Error::Limit("suite visits") => "catalog source visits",
            Error::Limit("suite bytes") => "catalog tokenization bytes",
            Error::Limit("suite IDs") => "catalog input bytes",
            Error::Limit("suite retained bytes" | "suite encoding scratch") => {
                "catalog retained bytes"
            }
            Error::Missing(_)
            | Error::Limit(_)
            | Error::Storage(_)
            | Error::Codec(nacre_codec::Error::AllocationFailed)
            | Error::Text(
                nacre_text::Error::Allocation(_) | nacre_text::Error::PreTokenizerRetryLimit,
            ) => return ReviewError::Incomplete(io::Error::other(error)),
            _ => return ReviewError::InvalidSuite(error),
        };
        Error::Limit(meter).into()
    })
}

impl ReviewedCatalog<'_> {
    pub(crate) fn families(&self) -> &[Family<Hash>] {
        &self.families
    }

    pub(crate) fn problems(
        &self,
        suites: Vec<SuiteProblem<'_>>,
        mut limits: CatalogLimits,
    ) -> std::result::Result<Vec<Problem>, ReviewError> {
        let mut problems = Vec::new();
        self.visit_problems(suites, &mut limits, |problem, _, limits| {
            limits.retain::<Problem>(1)?;
            problems
                .try_reserve(1)
                .map_err(|error| Error::Storage(error.to_string()))?;
            problems.push(problem);
            Ok(())
        })?;
        Ok(problems)
    }

    fn visit_problems(
        &self,
        suites: Vec<SuiteProblem<'_>>,
        limits: &mut CatalogLimits,
        mut visit: impl FnMut(Problem, Option<Vec<u8>>, &mut CatalogLimits) -> Result<()>,
    ) -> std::result::Result<prefixes::StageDecode, ReviewError> {
        let mut stage = prefixes::StageDecode::default();
        limits.rows(suites.len())?;
        limits.rows(self.records.len())?;
        limits.rows(self.families.len())?;
        let mut active = BTreeMap::new();
        for row in self.records.iter().filter(|row| row.candidate.is_some()) {
            limits.retain::<(Hash, &CatalogRecord<'_>)>(1)?;
            active.insert(row.id, row);
        }
        let mut suites_by_family = BTreeMap::new();
        let mut retired = BTreeSet::new();
        for suite in suites {
            limits.rows(suite.review.variants.len())?;
            if let Some(pin) = self.retired_suites.get(&suite.review.problem) {
                limits.bytes(suite.wire.len(), 1)?;
                limits.bytes(suite.review.recipes.len(), 1)?;
                for variant in suite.review.variants {
                    limits.visits(1)?;
                    limits.visits(variant.sources.len())?;
                }
                if suite.review != pin.review || suite.wire != pin.wire {
                    return Err(Error::Invalid("catalog retired suite pin differs").into());
                }
                limits.retain::<ObjectKey>(1)?;
                if !retired.insert(suite.review.problem) {
                    return Err(Error::Invalid("duplicate suite family").into());
                }
                continue;
            }
            let problem = decode_problem(&suite.wire, limits)?;
            limits.retain::<(Hash, Problem, SuiteProblem<'_>)>(1)?;
            if suites_by_family
                .insert(problem.family, (problem, suite))
                .is_some()
            {
                return Err(Error::Invalid("duplicate suite family").into());
            }
        }
        for family in &self.families {
            let (problem, wire) = match &family.representative {
                Some(FamilyRepresentative::Loss {
                    kind,
                    member,
                    document,
                }) => {
                    let row = active
                        .get(member)
                        .ok_or(Error::Invalid("unreviewed loss member"))?;
                    if row.candidate
                        != Some(FamilyCandidate::Loss {
                            kind: *kind,
                            document: *document,
                        })
                    {
                        return Err(Error::Invalid("catalog loss representative").into());
                    }
                    limits.visits(row.sources.len())?;
                    let mut sources = limits.vec(row.sources.len())?;
                    sources.extend_from_slice(row.sources);
                    (
                        Problem {
                            family: family.label,
                            sources: SortedSet::new(sources).map_err(Error::from)?,
                            kind: *kind,
                            body: Body::Loss(*document),
                        },
                        None,
                    )
                }
                Some(FamilyRepresentative::Behavior { kind, variants }) => {
                    let (problem, suite) = suites_by_family
                        .remove(&family.label)
                        .ok_or(Error::Invalid("missing reviewed suite"))?;
                    let supplied = suite.review.variants;
                    if !supplied
                        .iter()
                        .map(|variant| variant.id)
                        .eq(variants.iter().copied())
                        || problem.kind != *kind
                    {
                        return Err(Error::Invalid("catalog suite variants or kind").into());
                    }
                    let mut sources = BTreeSet::new();
                    for variant in supplied {
                        let row = active
                            .get(&variant.id)
                            .ok_or(Error::Invalid("unreviewed suite member"))?;
                        if row.candidate != Some(FamilyCandidate::Behavior { kind: *kind }) {
                            return Err(Error::Invalid("catalog suite representative").into());
                        }
                        limits.visits(row.sources.len())?;
                        if variant.sources != row.sources {
                            return Err(Error::Invalid("catalog suite variant source links").into());
                        }
                        for &source in row.sources {
                            if !sources.contains(&source) {
                                limits.retain::<Hash>(1)?;
                                sources.insert(source);
                            }
                        }
                    }
                    if !sources
                        .into_iter()
                        .eq(problem.sources.as_slice().iter().copied())
                    {
                        return Err(Error::Invalid("catalog suite source coverage").into());
                    }
                    let pin = self.suites[&family.label].suite;
                    limits.bytes(suite.review.recipes.len(), 1)?;
                    if suite.review != pin.review || suite.wire != pin.wire {
                        return Err(Error::Invalid("catalog suite pin differs").into());
                    }
                    let demand = with_suite_budget(limits, |budget| {
                        prefixes::verify_for_stage(
                            self.tokenizer,
                            self.preimages,
                            &suite.wire,
                            suite.review,
                            budget,
                        )
                    })?
                    .1;
                    stage.add(demand.bytes, demand.retained)?;
                    (problem, Some(suite.wire))
                }
                None => continue,
            };
            visit(problem, wire, limits)?;
        }
        if !suites_by_family.is_empty() {
            return Err(Error::Invalid("suite without approved family").into());
        }
        Ok(stage)
    }

    pub(crate) fn build(
        &self,
        suites: Vec<SuiteProblem<'_>>,
        limits: &mut CatalogLimits,
    ) -> std::result::Result<BuiltCatalog, ReviewError> {
        self.build_for(0, suites, limits)
    }

    /// Pack the stored Pool 2 under one policy's quotas: 0 for the stored
    /// base (also the base of the policy 2 founding form) or 3 for the text
    /// founding base, whose quota-0 buckets stay empty. A policy 3 build is
    /// staged through its Pool 4 founding form.
    pub(crate) fn build_for(
        &self,
        policy: u16,
        suites: Vec<SuiteProblem<'_>>,
        limits: &mut CatalogLimits,
    ) -> std::result::Result<BuiltCatalog, ReviewError> {
        if !matches!(policy, 0 | nacre_codec::exam::TEXT_POLICY) {
            return Err(Error::Invalid("catalog build policy").into());
        }
        let mut packing = Packing::new(self.preimages);
        let stage = self.visit_problems(suites, limits, |problem, wire, limits| {
            packing.add(problem, wire, limits)
        })?;
        let built = packing.finish(limits, policy)?;
        let mut admitted = *limits;
        admitted.tokenize(stage.bytes)?;
        admitted.retain::<u8>(stage.retained)?;
        *limits = admitted;
        let founding = (policy == nacre_codec::exam::TEXT_POLICY)
            .then(|| built.founding_pool())
            .transpose()?;
        Catalog::stage(
            CatalogPins {
                pool: founding
                    .as_ref()
                    .map_or(built.commitments.pool(), |(key, _)| key.id),
                suites: built.commitments.guards(),
                tokenizer: self.tokenizer.id(),
            },
            self.tokenizer,
            &mut StageInput {
                objects: &built.objects,
                founding: founding.as_ref(),
                limits,
            },
        )?;
        Ok(built)
    }
}

struct StageInput<'a> {
    objects: &'a Preimages,
    /// The Pool 4 form staged in place of the stored Pool 2.
    founding: Option<&'a (ObjectKey, Vec<u8>)>,
    limits: &'a mut CatalogLimits,
}

impl CatalogSource for StageInput<'_> {
    fn fetch(&mut self, key: ObjectKey, max_bytes: usize) -> Result<Option<Vec<u8>>> {
        let founding = self
            .founding
            .filter(|(founding, _)| *founding == key)
            .map(|(_, wire)| wire);
        let Some(wire) = founding.or_else(|| self.objects.get(&key)) else {
            return Ok(None);
        };
        if wire.len() > max_bytes {
            return Err(Error::WrongCopy(key));
        }
        self.limits.rows(1)?;
        self.limits.bytes(wire.len(), 1)?;
        if key.kind == ObjectKind::Source {
            self.limits.bytes(wire.len(), 1)?;
            self.limits
                .retain::<u8>(forms::source_normalization_scratch(wire)?)?;
        }
        // Stage owns typed objects and the corresponding closure indices.
        // Reserve decode, normalization and index storage before copying.
        CatalogLimits::charge(
            &mut self.limits.retained_bytes,
            wire.len(),
            32,
            "catalog retained bytes",
        )?;
        let mut bytes = self.limits.vec(wire.len())?;
        bytes.extend_from_slice(wire);
        Ok(Some(bytes))
    }

    fn edge(&mut self, _parent: ObjectKey, _child: ObjectKey) -> Result<()> {
        self.limits.visits(1)
    }
}

pub(crate) struct BuiltCatalog {
    pub(crate) commitments: PoolCommitments,
    pub(crate) objects: Preimages,
    members: BTreeMap<Hash, Member>,
    /// The quotas the stored Pool 2 was packed under: 0, or 3 for the text
    /// founding base.
    pub(crate) policy: u16,
}

const ADDITION_BYTES: usize = 67;

impl BuiltCatalog {
    /// The Pool 4 founding form of the stored Pool 2: policy 2 for a build
    /// under the stored quotas and policy 3 for a text founding build, with
    /// the same loss buckets and Suites, generator 1 and quota 8.
    pub(crate) fn founding_pool(&self) -> Result<(ObjectKey, Vec<u8>)> {
        let policy = match self.policy {
            0 => nacre_codec::exam::SAFETY_POLICY,
            policy => policy,
        };
        let stored = &self.objects[&ObjectKey::new(ObjectKind::Pool, self.commitments.pool())];
        let pool = Pool::decode_exact(stored)?;
        let safety = nacre_exam::SafetyPool {
            loss: pool.loss,
            suites: pool.suites,
        };
        let wire = match policy {
            nacre_codec::exam::SAFETY_POLICY => safety.encode_to_vec(),
            nacre_codec::exam::TEXT_POLICY => nacre_exam::TextPool(safety).encode_to_vec(),
            _ => return Err(Error::Invalid("founding Pool policy")),
        };
        Ok((ObjectKey::from_wire(ObjectKind::Pool, &wire), wire))
    }

    /// Stream embedded difference tuples from the empty genesis inventory.
    /// Discard the private output if writing or flushing fails.
    pub(crate) fn write_additions(&self, mut sink: impl io::Write) -> io::Result<()> {
        for (family, member) in &self.members {
            let mut tuple = [0; ADDITION_BYTES];
            tuple[..32].copy_from_slice(family);
            // The old member is absent. The new member contains kind and ID.
            tuple[32..35].copy_from_slice(&[0, 1, member.kind]);
            tuple[35..].copy_from_slice(&member.problem);
            sink.write_all(&tuple)?;
        }
        sink.flush()
    }
}

// Direct packing reproduces the separate test-network fixtures. The reviewed path
// supplies problems through the join's representatives.
#[cfg(test)]
pub(super) fn pack(
    preimages: &Preimages,
    problems: Vec<Vec<u8>>,
    mut limits: CatalogLimits,
) -> Result<BuiltCatalog> {
    limits.rows(problems.len())?;
    let mut packing = Packing::new(preimages);
    for wire in problems {
        let problem = decode_problem(&wire, &mut limits)?;
        packing.add(problem, Some(wire), &mut limits)?;
    }
    packing.finish(&mut limits, 0)
}

#[cfg(test)]
#[test]
fn text_policy_buckets_leave_quota_zero_kinds_empty() {
    use nacre_codec::exam::{QUOTAS, TEXT_POLICY, TEXT_QUOTAS, quotas};
    let mut limits = CatalogLimits {
        rows: usize::MAX,
        source_visits: usize::MAX,
        bytes: usize::MAX,
        tokenization_bytes: usize::MAX,
        retained_bytes: usize::MAX,
        output_bytes: usize::MAX,
    };
    let entries = |kind: u8, count: u32| -> Vec<Entry> {
        (0..count)
            .map(|i| {
                let mut family = [kind; 32];
                family[1..5].copy_from_slice(&i.to_be_bytes());
                let mut problem = family;
                problem[31] ^= 0xff;
                Entry { family, problem }
            })
            .collect()
    };
    let mut objects = Preimages::new();
    let text = quotas(TEXT_POLICY);
    // Empty quota-0 buckets have count 0 and no shards.
    for kind in [5u8, 7, 16, 24] {
        let bucket = shard_bucket_for(kind, Vec::new(), &mut objects, &mut limits, text).unwrap();
        assert_eq!((bucket.count, bucket.shards.as_slice().len()), (0, 0));
        assert!(shard_bucket_for(kind, entries(kind, 1), &mut objects, &mut limits, text).is_err());
    }
    assert!(objects.is_empty());
    for kind in [0u8, 1, 2, 3, 4, 6] {
        let quota = TEXT_QUOTAS[usize::from(kind)];
        let bucket =
            shard_bucket_for(kind, entries(kind, quota), &mut objects, &mut limits, text).unwrap();
        assert_eq!(bucket.count, quota);
        assert!(
            shard_bucket_for(
                kind,
                entries(kind, quota - 1),
                &mut objects,
                &mut limits,
                text
            )
            .is_err()
        );
    }
    // The stored quotas are unchanged: kind 5 and the suites stay required.
    assert!(shard_bucket_for(5, Vec::new(), &mut objects, &mut limits, &QUOTAS).is_err());
    assert!(shard_bucket_for(0, entries(0, 300), &mut objects, &mut limits, &QUOTAS).is_ok());
    assert!(shard_bucket_for(0, entries(0, 300), &mut objects, &mut limits, text).is_err());
}

fn decode_problem(wire: &[u8], limits: &mut CatalogLimits) -> Result<Problem> {
    forms::checked_wire_len(ObjectKind::Problem, wire.len())?;
    limits.bytes(wire.len(), 1)?;
    let mut reader = Reader::new(wire);
    reader.take(2 + size_of::<Hash>())?;
    let sources = count(&mut reader)?;
    if !(1..=4096).contains(&sources) {
        return Err(Error::Invalid("catalog source roster"));
    }
    limits.visits(sources)?;
    CatalogLimits::charge(
        &mut limits.retained_bytes,
        wire.len(),
        32,
        "catalog retained bytes",
    )?;
    Ok(Problem::decode_exact(wire)?)
}

struct Packing<'a> {
    input: Objects<'a>,
    objects: Preimages,
    reached: BTreeSet<ObjectKey>,
    members: BTreeMap<Hash, Member>,
    entries: [Vec<Entry>; QUOTAS.len()],
}

impl<'a> Packing<'a> {
    fn new(preimages: &'a Preimages) -> Self {
        Self {
            input: Objects::new(preimages),
            objects: Preimages::new(),
            reached: BTreeSet::new(),
            members: BTreeMap::new(),
            entries: std::array::from_fn(|_| Vec::new()),
        }
    }

    fn add(
        &mut self,
        problem: Problem,
        wire: Option<Vec<u8>>,
        limits: &mut CatalogLimits,
    ) -> Result<()> {
        let bucket = self
            .entries
            .get_mut(usize::from(problem.kind))
            .ok_or(Error::Invalid("catalog problem kind"))?;
        if self.members.contains_key(&problem.family) {
            return Err(Error::Invalid("duplicate catalog family"));
        }
        let sources = problem.sources.as_slice();
        check_sources(sources)?;
        if let Body::Loss(id) = problem.body {
            let document = self.input.document(id, sources, limits)?;
            reach(&mut self.reached, ObjectKind::Document, id, limits)?;
            reach(
                &mut self.reached,
                ObjectKind::Blob,
                document.rendered,
                limits,
            )?;
        }
        for &id in sources {
            if reach(&mut self.reached, ObjectKind::Source, id, limits)? {
                let source = self.input.source(id, limits)?;
                for blob in [source.original, source.notices, source.provenance] {
                    reach(&mut self.reached, ObjectKind::Blob, blob, limits)?;
                }
            }
        }
        limits.output(ADDITION_BYTES)?;
        let length = wire
            .as_ref()
            .map_or_else(|| 2 + 32 + list_bytes(sources.len(), 32) + 1 + 32, Vec::len);
        limits.output(length)?;
        limits.retain::<(ObjectKey, Vec<u8>)>(1)?;
        limits.retain::<(Hash, Member)>(1)?;
        limits.retain::<Entry>(1)?;
        bucket
            .try_reserve(1)
            .map_err(|error| Error::Storage(error.to_string()))?;
        let wire = match wire {
            Some(wire) => wire,
            None => encode(&problem, length)?,
        };
        let id = insert(&mut self.objects, ObjectKind::Problem, wire);
        self.members.insert(
            problem.family,
            Member {
                kind: problem.kind,
                problem: id,
            },
        );
        bucket.push(Entry {
            family: problem.family,
            problem: id,
        });
        Ok(())
    }

    fn finish(mut self, limits: &mut CatalogLimits, policy: u16) -> Result<BuiltCatalog> {
        let quotas = nacre_codec::exam::quotas(policy);
        let mut buckets = limits.vec(QUOTAS.len())?;
        for (kind, entries) in self.entries.into_iter().enumerate() {
            buckets.push(shard_bucket_for(
                kind as u8,
                entries,
                &mut self.objects,
                limits,
                quotas,
            )?);
        }
        // Charge both lists and their fixed root fields before splitting or encoding.
        let root_bytes = |buckets: &[Bucket]| {
            list_bytes(buckets.len(), 0)
                + buckets
                    .iter()
                    .map(|bucket| 5 + list_bytes(bucket.shards.as_slice().len(), 32))
                    .sum::<usize>()
        };
        let suites_bytes = 2 + root_bytes(&buckets[7..]);
        let pool_bytes = 2 + 3 + root_bytes(&buckets[..7]) + 32;
        limits.output(suites_bytes)?;
        limits.output(pool_bytes)?;
        limits.retain::<Bucket>(buckets.len() - 7)?;
        limits.retain::<(ObjectKey, Vec<u8>)>(2)?;
        let suites = Suites {
            buckets: List::new(buckets.split_off(7))?,
        };
        let suites_id = insert(
            &mut self.objects,
            ObjectKind::Suites,
            encode(&suites, suites_bytes)?,
        );
        let pool = Pool {
            tokenizer: 0,
            policy: 0,
            loss: List::new(buckets)?,
            suites: suites_id,
        };
        let pool_id = insert(
            &mut self.objects,
            ObjectKind::Pool,
            encode(&pool, pool_bytes)?,
        );
        let commitments = PoolCommitments::from_stored_raw(
            &self.objects[&ObjectKey::new(ObjectKind::Pool, pool_id)],
            &self.objects[&ObjectKey::new(ObjectKind::Suites, suites_id)],
            policy,
        )?;
        if commitments.pool() != pool_id || commitments.guards() != suites_id {
            return Err(Error::Invalid("catalog root commitments"));
        }
        for key in self.reached {
            let wire = &self.input.preimages[&key];
            limits.output(wire.len())?;
            limits.retain::<(ObjectKey, Vec<u8>)>(1)?;
            let mut copy = Vec::new();
            copy.try_reserve_exact(wire.len())
                .map_err(|error| Error::Storage(error.to_string()))?;
            copy.extend_from_slice(wire);
            self.objects.insert(key, copy);
        }
        Ok(BuiltCatalog {
            policy,
            commitments,
            objects: self.objects,
            members: self.members,
        })
    }
}

fn reach(
    reached: &mut BTreeSet<ObjectKey>,
    kind: ObjectKind,
    id: Hash,
    limits: &mut CatalogLimits,
) -> Result<bool> {
    let key = ObjectKey::new(kind, id);
    if reached.contains(&key) {
        return Ok(false);
    }
    limits.retain::<ObjectKey>(1)?;
    reached.insert(key);
    Ok(true)
}

// NBE lists use a base-128 length prefix. The callers have already bounded
// these counts by the corresponding format limits.
fn list_bytes(count: usize, element_bytes: usize) -> usize {
    let prefix = ((usize::BITS - count.leading_zeros()) as usize)
        .div_ceil(7)
        .max(1);
    prefix + count * element_bytes
}

pub(super) fn shard_bucket(
    kind: u8,
    entries: Vec<Entry>,
    objects: &mut Preimages,
    limits: &mut CatalogLimits,
) -> Result<Bucket> {
    shard_bucket_for(kind, entries, objects, limits, &QUOTAS)
}

/// A bucket meets its quota; a quota-0 bucket (policy 3) must be empty.
pub(super) fn shard_bucket_for(
    kind: u8,
    mut entries: Vec<Entry>,
    objects: &mut Preimages,
    limits: &mut CatalogLimits,
    quotas: &[u32; 25],
) -> Result<Bucket> {
    const SHARD_ENTRIES: usize = 1024;
    let quota = quotas
        .get(usize::from(kind))
        .ok_or(Error::Invalid("catalog bucket kind"))?;
    let count =
        u32::try_from(entries.len()).map_err(|_| Error::Limit("catalog bucket families"))?;
    if count < *quota || (*quota == 0 && count != 0) {
        return Err(Error::Invalid("catalog bucket quota"));
    }
    if entries.len() > SHARD_ENTRIES * 1024 {
        return Err(Error::Limit("catalog bucket families"));
    }
    entries.sort_unstable_by_key(|entry| entry.family);
    if entries
        .windows(2)
        .any(|pair| pair[0].family == pair[1].family)
    {
        return Err(Error::Invalid("duplicate catalog family"));
    }
    let mut shards = limits.vec(entries.len().div_ceil(SHARD_ENTRIES))?;
    for piece in entries.chunks(SHARD_ENTRIES) {
        let length = 3 + list_bytes(piece.len(), 64);
        limits.output(length)?;
        limits.retain::<(ObjectKey, Vec<u8>)>(1)?;
        let mut entries = limits.vec(piece.len())?;
        entries.extend_from_slice(piece);
        let shard = Shard {
            kind,
            entries: List::new(entries)?,
        };
        shards.push(insert(objects, ObjectKind::Shard, encode(&shard, length)?));
    }
    Ok(Bucket {
        kind,
        count,
        shards: List::new(shards)?,
    })
}

fn check_sources(sources: &[Hash]) -> Result<()> {
    if sources.is_empty()
        || sources.len() > 4096
        || sources.windows(2).any(|pair| pair[0] >= pair[1])
    {
        return Err(Error::Invalid("catalog source roster"));
    }
    Ok(())
}

/// Resolve authenticated Source and Blob preimages in roster order.
#[allow(
    dead_code,
    reason = "The standalone catalog test does not include inventory review"
)]
pub(super) fn source_originals<'a>(
    preimages: &'a Preimages,
    limits: &'a mut CatalogLimits,
) -> impl FnMut(Hash) -> Result<Hash> + 'a {
    let mut objects = Objects::new(preimages);
    move |id| {
        limits.visits(1)?;
        Ok(objects.source(id, limits)?.original)
    }
}

struct Objects<'a> {
    preimages: &'a Preimages,
    sources: BTreeMap<Hash, Source>,
    blobs: BTreeMap<Hash, Blob>,
}

impl<'a> Objects<'a> {
    fn new(preimages: &'a Preimages) -> Self {
        Self {
            preimages,
            sources: BTreeMap::new(),
            blobs: BTreeMap::new(),
        }
    }

    fn source(&mut self, id: Hash, limits: &mut CatalogLimits) -> Result<&Source> {
        if !self.sources.contains_key(&id) {
            let wire = read_wire(self.preimages, ObjectKind::Source, id, limits)?;
            limits.bytes(wire.len(), 1)?;
            let scratch = forms::source_normalization_scratch(wire)?;
            limits.retain::<u8>(scratch)?;
            let source = Source::decode_exact(wire);
            limits.retained_bytes += scratch;
            let source = source?;
            if [
                source.corpus.as_str(),
                source.uri.as_str(),
                source.revision.as_str(),
                source.license.as_str(),
                source.license_uri.as_str(),
                source.transform.as_str(),
            ]
            .iter()
            .any(|field| field.trim().is_empty())
            {
                return Err(Error::Invalid("blank catalog source field"));
            }
            self.blob(source.notices, limits)?;
            self.blob(source.provenance, limits)?;
            self.blob(source.original, limits)?;
            limits.retain::<(Hash, Source)>(1)?;
            self.sources.insert(id, source);
        }
        Ok(&self.sources[&id])
    }

    fn document(
        &mut self,
        id: Hash,
        sources: &[Hash],
        limits: &mut CatalogLimits,
    ) -> Result<Document> {
        let wire = read_wire(self.preimages, ObjectKind::Document, id, limits)?;
        // Both collections have fixed-width elements. Their pre-sized
        // allocations, including the capacities moved into the caches, fit
        // within the wire reservation.
        let mut reader = Reader::new(wire);
        let version = u16::decode(&mut reader)?;
        if version != 1 {
            return Err(nacre_codec::Error::UnsupportedVersion {
                expected: 1,
                actual: version,
            }
            .into());
        }
        let document = Document {
            sources: SortedSet::decode_presized(&mut reader)?,
            rendered: Hash::decode(&mut reader)?,
            tokens: List::decode_presized(&mut reader)?,
        };
        if reader.remaining() != 0 {
            return Err(nacre_codec::Error::TrailingBytes(reader.remaining()).into());
        }
        if document.sources.as_slice() != sources {
            return Err(Error::Invalid("catalog loss source links"));
        }
        self.blob(document.rendered, limits)?;
        let rendered = self.blobs[&document.rendered].data.as_slice();
        limits.bytes(rendered.len(), 1)?;
        if std::str::from_utf8(rendered).is_err() || document.tokens.as_slice().is_empty() {
            return Err(Error::Invalid("catalog loss stream"));
        }
        Ok(document)
    }

    fn blob(&mut self, id: Hash, limits: &mut CatalogLimits) -> Result<()> {
        if let std::collections::btree_map::Entry::Vacant(slot) = self.blobs.entry(id) {
            limits.retain::<(Hash, Blob)>(1)?;
            let wire = read_wire(self.preimages, ObjectKind::Blob, id, limits)?;
            let blob = Blob::decode_exact(wire)?;
            if blob.data.as_slice().is_empty() {
                return Err(Error::Invalid("empty catalog Blob"));
            }
            slot.insert(blob);
        }
        Ok(())
    }

    fn blob_data(&self, id: Hash) -> &[u8] {
        self.blobs[&id].data.as_slice()
    }
}

fn read_wire<'a>(
    preimages: &'a Preimages,
    kind: ObjectKind,
    id: Hash,
    limits: &mut CatalogLimits,
) -> Result<&'a [u8]> {
    let key = ObjectKey::new(kind, id);
    let wire = preimages.get(&key).ok_or(Error::Missing(key))?;
    forms::checked_wire_len(kind, wire.len())?;
    limits.bytes(wire.len(), 1)?;
    limits.retain::<u8>(wire.len())?;
    if ObjectKey::from_wire(kind, wire) != key {
        return Err(Error::WrongCopy(key));
    }
    Ok(wire)
}

fn insert(objects: &mut Preimages, kind: ObjectKind, wire: Vec<u8>) -> Hash {
    let key = ObjectKey::from_wire(kind, &wire);
    objects.insert(key, wire);
    key.id
}

fn encode(object: &impl Encode, length: usize) -> Result<Vec<u8>> {
    let mut wire = Vec::new();
    wire.try_reserve_exact(length)
        .map_err(|error| Error::Storage(error.to_string()))?;
    object.encode(&mut wire);
    debug_assert_eq!(wire.len(), length);
    Ok(wire)
}
