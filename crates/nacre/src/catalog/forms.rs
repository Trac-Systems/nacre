//! Reviewed operator records for ordered extraction and tokenized dialogue.

use std::{
    borrow::Cow,
    mem::{size_of, size_of_val},
};

use nacre_codec::{BoundedString, Decode, Encode, Hash, Hasher, Reader, VarU64};
use nacre_exam::{Error, ObjectKey, ObjectKind, Result};
use nacre_text::{MAX_BYTES, MAX_TOKENS, VOCAB_SIZE};

use super::{Importer, check_limit};

pub(crate) const EXTRACT: &str = "ordered-extraction-v1";
pub(crate) const CHAT: &str = "d3-dialogue-v1";
const MAX_SOURCES: usize = 4096;
const MAX_DOCUMENT_IDS: usize = 2_097_152;
const SOURCE_FIELD_LIMITS: [usize; 6] = [128, 2048, 256, 64, 2048, 4096];

#[derive(Clone, Copy)]
pub(crate) enum ReviewedOrigin<'a> {
    Human,
    EligibleOpen,
    Generated {
        model: &'a str,
        inputs: &'a [Hash],
        request: Hash,
    },
    Uncertain,
    Mixed,
    Excluded,
    Unsupported,
}

#[derive(Clone, Copy)]
pub(crate) enum Rights<'a> {
    /// The reviewer recorded that the source has no applicable database grant.
    ContentOnly {
        content: &'a str,
    },
    DatabaseAndContent {
        content: &'a str,
        database: &'a str,
    },
}

/// The reviewer supplies the immutable revision and documentary evidence.
/// These fields preserve the review alongside the archived source bytes.
#[derive(Clone, Copy)]
pub(crate) struct ReviewedSource<'a> {
    pub(crate) corpus: &'a str,
    pub(crate) uri: &'a str,
    pub(crate) revision: &'a str,
    pub(crate) license: &'a str,
    pub(crate) license_version: &'a str,
    pub(crate) license_uri: &'a str,
    pub(crate) attribution: &'a str,
    pub(crate) notices: &'a [u8],
    pub(crate) original: &'a [u8],
    pub(crate) changes: &'a str,
    pub(crate) provenance: &'a str,
    pub(crate) clearance: &'a str,
    /// The reviewed material includes a database subject to a separate grant.
    pub(crate) database_material: bool,
    pub(crate) rights: Option<Rights<'a>>,
    pub(crate) origin: Option<ReviewedOrigin<'a>>,
}

#[derive(Clone, Copy)]
pub(crate) struct Part<'a> {
    pub(crate) source: usize,
    pub(crate) start: usize,
    pub(crate) end: usize,
    /// Exact UTF-8 bytes between this part and the previous part.
    pub(crate) join: &'a str,
}

#[derive(Clone, Copy)]
pub(crate) struct FormInput<'a> {
    pub(crate) kind: u8,
    pub(crate) transform: &'a str,
    pub(crate) sources: &'a [ReviewedSource<'a>],
    pub(crate) parts: &'a [Part<'a>],
}

/// Values from the independent frozen review, including the Document key
/// committing to every Source, even to original bytes outside selected spans.
#[derive(Clone, Copy)]
pub(crate) struct FormReview<'a> {
    pub(crate) document: ObjectKey,
    pub(crate) rendered: &'a [u8],
    pub(crate) ids: &'a [u32],
    pub(crate) approved_generators: &'a [ReviewedGenerator<'a>],
}

/// An exact identity and its open-weight eligibility evidence from the
/// review authority's approved roster. The review checks the inventory separately.
#[derive(Clone, Copy)]
pub(crate) struct ReviewedGenerator<'a> {
    pub(crate) model: &'a str,
    pub(crate) open_weight_evidence: &'a str,
}

/// Remaining cumulative allowances. Retained bytes charge the admitted
/// high-water mark of each call, including temporary processing storage.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct FormBudget {
    pub(crate) rows: usize,
    pub(crate) visits: usize,
    pub(crate) copied: usize,
    pub(crate) tokenization: usize,
    pub(crate) retained: usize,
    pub(crate) output: usize,
}

impl FormBudget {
    pub(crate) fn charge(
        remaining: &mut usize,
        count: usize,
        width: usize,
        name: &'static str,
    ) -> Result<()> {
        *remaining = count
            .checked_mul(width)
            .and_then(|amount| remaining.checked_sub(amount))
            .ok_or(Error::Limit(name))?;
        Ok(())
    }

    fn visits(&mut self, count: usize) -> Result<()> {
        Self::charge(&mut self.visits, count, 1, "form source visits")
    }

    fn copy(&mut self, count: usize) -> Result<()> {
        Self::charge(&mut self.copied, count, 1, "form copied bytes")
    }

    fn tokenize(&mut self, count: usize) -> Result<()> {
        Self::charge(&mut self.tokenization, count, 1, "form tokenization bytes")
    }

    fn output(&mut self, count: usize) -> Result<()> {
        Self::charge(&mut self.output, count, 1, "form output bytes")
    }
}

struct Admission<'a> {
    budget: &'a mut FormBudget,
    live: usize,
    peak: usize,
}

impl Admission<'_> {
    fn prepare(
        &self,
        bytes: usize,
        charge: impl FnOnce(&mut FormBudget) -> Result<()>,
    ) -> Result<FormBudget> {
        let mut next = *self.budget;
        charge(&mut next)?;
        if bytes > next.retained - self.live {
            return Err(Error::Limit("form retained bytes"));
        }
        Ok(next)
    }

    fn commit(&mut self, bytes: usize, next: FormBudget) {
        *self.budget = next;
        self.live += bytes;
        self.peak = self.peak.max(self.live);
    }

    fn release(&mut self, bytes: usize) {
        self.live -= bytes;
    }

    fn vec<T>(
        &mut self,
        count: usize,
        charge: impl FnOnce(&mut FormBudget) -> Result<()>,
    ) -> Result<Vec<T>> {
        let bytes = count
            .checked_mul(size_of::<T>())
            .ok_or(Error::Limit("form retained bytes"))?;
        let next = self.prepare(bytes, charge)?;
        let vec = allocate(count)?;
        self.commit(bytes, next);
        Ok(vec)
    }

    fn drop_vec<T>(&mut self, vec: Vec<T>) {
        self.release(vec.capacity() * size_of::<T>());
        drop(vec);
    }
}

fn allocate<T>(count: usize) -> Result<Vec<T>> {
    let mut buffer = Vec::new();
    buffer
        .try_reserve_exact(count)
        .map_err(|_| nacre_codec::Error::AllocationFailed)?;
    Ok(buffer)
}

fn require(condition: bool, field: &'static str) -> Result<()> {
    if !condition {
        return Err(Error::Invalid(field));
    }
    Ok(())
}

pub(crate) fn checked_sum(lengths: impl IntoIterator<Item = usize>) -> Result<usize> {
    lengths.into_iter().try_fold(0usize, |total, length| {
        total
            .checked_add(length)
            .ok_or(nacre_codec::Error::LengthOverflow.into())
    })
}

fn var_len(value: usize) -> usize {
    (usize::BITS - (value | 1).leading_zeros()).div_ceil(7) as usize
}

fn framed_len(length: usize) -> Result<usize> {
    checked_sum([var_len(length), length])
}

pub(crate) fn blob_wire_len(data: usize) -> Result<usize> {
    require(data != 0, "empty form Blob")?;
    check_limit(data, MAX_BYTES)?;
    checked_wire_len(ObjectKind::Blob, checked_sum([2, framed_len(data)?])?)
}

pub(crate) fn checked_wire_len(kind: ObjectKind, length: usize) -> Result<usize> {
    require(length != 0, "empty form object wire")?;
    check_limit(length, kind.max_bytes())?;
    Ok(length)
}

pub(crate) fn source_wire_len(fields: [usize; 6]) -> Result<usize> {
    for (length, maximum) in fields.into_iter().zip(SOURCE_FIELD_LIMITS) {
        require(length != 0, "empty form Source field")?;
        check_limit(length, maximum)?;
    }
    let framed = fields.map(framed_len);
    let [corpus, uri, revision, license, license_uri, transform] = framed;
    checked_wire_len(
        ObjectKind::Source,
        checked_sum([
            2 + 3 * size_of::<Hash>(),
            corpus?,
            uri?,
            revision?,
            license?,
            license_uri?,
            transform?,
        ])?,
    )
}

/// Inspect the borrowed Source fields before the codec copies or normalizes
/// them. NFC checks run one field at a time.
#[allow(dead_code, reason = "Used by cold catalog and prefix replay")]
pub(crate) fn source_normalization_scratch(wire: &[u8]) -> Result<usize> {
    let mut reader = Reader::new(wire);
    reader.take(2)?;
    let mut longest = 0;
    for (index, max) in SOURCE_FIELD_LIMITS.into_iter().enumerate() {
        if index == 5 {
            reader.take(3 * size_of::<Hash>())?;
        }
        let length = usize::try_from(VarU64::decode(&mut reader)?.0)
            .map_err(|_| nacre_codec::Error::LengthOverflow)?;
        check_limit(length, max)?;
        let bytes = reader.take(length)?;
        if !bytes.is_ascii() {
            longest = longest.max(bytes.len());
        }
    }
    nfc_scratch(longest)
}

fn nfc_scratch(bytes: usize) -> Result<usize> {
    // Include decomposed scalars, their combining classes, stable sorting,
    // and both buffers during growth. ASCII takes the allocation-free path.
    bytes
        .checked_mul(64)
        .ok_or(Error::Limit("form retained bytes"))
}

fn roster_size(sources: usize) -> Result<()> {
    require(sources != 0, "empty form Source roster")?;
    check_limit(sources, MAX_SOURCES)
}

pub(crate) fn document_wire_len(kind: u8, sources: usize, ids: usize) -> Result<usize> {
    let minimum = match kind {
        0..=5 => 160,
        6 => 2048,
        _ => return Err(Error::Invalid("form loss kind")),
    };
    roster_size(sources)?;
    require(ids >= minimum, "form loss window")?;
    check_limit(ids, MAX_DOCUMENT_IDS)?;
    checked_wire_len(
        ObjectKind::Document,
        checked_sum([
            2 + size_of::<Hash>(),
            var_len(sources),
            sources * size_of::<Hash>(),
            var_len(ids),
            ids * size_of::<u32>(),
        ])?,
    )
}

pub(crate) fn check_ids(ids: &[u32]) -> Result<()> {
    require(ids.iter().all(|&id| id < VOCAB_SIZE), "form token ID")
}

fn framed(bytes: &[u8], out: &mut Vec<u8>) {
    VarU64(bytes.len() as u64).encode(out);
    out.extend_from_slice(bytes);
}

#[derive(Clone, Copy)]
struct IndexedPart<'a> {
    order: usize,
    part: Part<'a>,
}

impl IndexedPart<'_> {
    fn len(self) -> Result<usize> {
        checked_sum([
            var_len(self.order),
            var_len(self.part.start),
            var_len(self.part.end),
            framed_len(self.part.join.len())?,
        ])
    }

    fn write(self, emit: &mut dyn FnMut(&[u8])) {
        emit_count(self.order, emit);
        emit_count(self.part.start, emit);
        emit_count(self.part.end, emit);
        emit_field(self.part.join.as_bytes(), emit);
    }
}

struct Evidence<'a> {
    fields: [&'a str; 6],
    database: Option<&'a str>,
    origin: ReviewedOrigin<'a>,
}

impl<'a> Evidence<'a> {
    fn checked(source: ReviewedSource<'a>, admission: &mut Admission<'_>) -> Result<Self> {
        let (content, database) = match source.rights {
            Some(Rights::ContentOnly { content }) => (content, None),
            Some(Rights::DatabaseAndContent { content, database }) => (content, Some(database)),
            None => return Err(Error::Invalid("missing form rights")),
        };
        let fields = [
            source.license_version,
            source.attribution,
            source.changes,
            source.provenance,
            source.clearance,
            content,
        ];
        let origin = source.origin.ok_or(Error::Invalid("missing form origin"))?;
        let record = Self {
            fields,
            database,
            origin,
        };
        blob_wire_len(record.len()?)?;
        for field in fields {
            checked_string(field, "missing form source evidence", admission)?;
        }
        if let Some(database) = database {
            checked_string(database, "missing form database grant", admission)?;
        }
        check_license(
            source.license,
            source.license_version,
            database.is_some(),
            admission,
        )?;
        if source.database_material {
            require(database.is_some(), "missing form database grant")?;
        } else {
            require(database.is_none(), "contradictory form database grant")?;
        }
        match origin {
            ReviewedOrigin::Human | ReviewedOrigin::EligibleOpen => {}
            ReviewedOrigin::Generated {
                model,
                inputs,
                request,
            } => {
                checked_string(model, "unsupported form generator", admission)?;
                admission.budget.visits(size_of_val(inputs))?;
                require(
                    !inputs.is_empty() && request != [0; 32] && !inputs.contains(&[0; 32]),
                    "missing form generator evidence",
                )?;
            }
            ReviewedOrigin::Uncertain => return Err(Error::Invalid("uncertain form origin")),
            ReviewedOrigin::Mixed => return Err(Error::Invalid("mixed form origin")),
            ReviewedOrigin::Excluded => return Err(Error::Invalid("excluded form origin")),
            ReviewedOrigin::Unsupported => return Err(Error::Invalid("unsupported form origin")),
        }
        Ok(record)
    }

    fn len(&self) -> Result<usize> {
        let mut length = 2; // origin and database applicability tags
        for field in self.fields.into_iter().chain(self.database) {
            length = checked_sum([length, framed_len(field.len())?])?;
        }
        if let ReviewedOrigin::Generated { model, inputs, .. } = self.origin {
            let input_bytes = inputs
                .len()
                .checked_mul(size_of::<Hash>())
                .ok_or(nacre_codec::Error::LengthOverflow)?;
            length = checked_sum([
                length,
                framed_len(model.len())?,
                var_len(inputs.len()),
                input_bytes,
                size_of::<Hash>(),
            ])?;
        }
        Ok(length)
    }

    fn write(&self, emit: &mut dyn FnMut(&[u8])) {
        match self.origin {
            ReviewedOrigin::Human => emit(&[0]),
            ReviewedOrigin::EligibleOpen => emit(&[1]),
            ReviewedOrigin::Generated {
                model,
                inputs,
                request,
            } => {
                emit(&[2]);
                emit_field(model.as_bytes(), emit);
                emit_count(inputs.len(), emit);
                for input in inputs {
                    emit(input);
                }
                emit(&request);
            }
            _ => unreachable!("checked source origin"),
        }
        for field in self.fields {
            emit_field(field.as_bytes(), emit);
        }
        emit(&[u8::from(self.database.is_some())]);
        if let Some(database) = self.database {
            emit_field(database.as_bytes(), emit);
        }
    }
}

fn nonblank(text: &str, budget: &mut FormBudget) -> Result<bool> {
    budget.visits(text.len())?;
    let first = text.char_indices().find(|&(_, c)| !c.is_whitespace());
    if let Some((offset, c)) = first {
        budget.visits += text.len() - offset - c.len_utf8();
    }
    Ok(first.is_some())
}

fn checked_string(text: &str, missing: &'static str, admission: &mut Admission<'_>) -> Result<()> {
    require(nonblank(text, admission.budget)?, missing)?;
    admission.budget.visits(text.len())?;
    if !text.is_ascii() {
        // The codec owns the NFC check. In addition to the owned string,
        // admit the decomposition and combining-mark buffer before calling it.
        let scratch = nfc_scratch(text.len())?;
        let mut bytes = admission.vec(text.len(), |b| b.copy(text.len()))?;
        bytes.extend_from_slice(text.as_bytes());
        let next = admission.prepare(scratch, |b| b.visits(text.len()))?;
        admission.commit(scratch, next);
        let checked = BoundedString::<MAX_BYTES>::new(
            String::from_utf8(bytes)
                .map_err(|error| nacre_text::Error::from(error.utf8_error()))?,
        );
        admission.release(scratch + text.len());
        checked?;
    }
    Ok(())
}

fn check_license(
    license: &str,
    version: &str,
    database: bool,
    admission: &mut Admission<'_>,
) -> Result<()> {
    admission
        .budget
        .visits(checked_sum([license.len(), version.len()])?)?;
    if matches!(
        license,
        "MIT" | "0BSD" | "BSD-2-Clause" | "BSD-3-Clause" | "Public-Domain"
    ) {
        return require(version == "unversioned", "form license version mismatch");
    }
    let (class, embedded_version) = match license {
        "CC-BY" | "CC-BY-SA" | "CC0" | "ODC-By" | "Apache" => (license, None),
        _ => license
            .rsplit_once('-')
            .map_or((license, None), |(class, version)| (class, Some(version))),
    };
    let supported_version = match class {
        "CC-BY" | "CC-BY-SA" => matches!(version, "1.0" | "2.0" | "2.5" | "3.0" | "4.0"),
        "CC0" | "ODC-By" => version == "1.0",
        "Apache" => version == "2.0",
        _ => return Err(Error::Invalid("unsupported form license")),
    };
    require(
        embedded_version.is_none_or(|embedded| embedded == version),
        "form license version mismatch",
    )?;
    require(supported_version, "unsupported form license version")?;
    require(class != "ODC-By" || database, "missing form database grant")
}

fn excluded_generator(model: &str) -> bool {
    model
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|part| {
            let starts = |prefix: &str| {
                part.get(..prefix.len())
                    .is_some_and(|s| s.eq_ignore_ascii_case(prefix))
            };
            starts("gpt")
                || starts("chatgpt")
                || starts("claude")
                || part.eq_ignore_ascii_case("openai")
                || part.eq_ignore_ascii_case("anthropic")
        })
}

fn check_generators(roster: &[ReviewedGenerator<'_>], admission: &mut Admission<'_>) -> Result<()> {
    let mut previous = "";
    for entry in roster {
        checked_string(entry.model, "invalid form generator roster", admission)?;
        checked_string(
            entry.open_weight_evidence,
            "invalid form generator roster",
            admission,
        )?;
        admission.budget.visits(entry.model.len())?;
        require(
            !excluded_generator(entry.model),
            "excluded form generator in roster",
        )?;
        admission
            .budget
            .visits(entry.model.len().min(previous.len()))?;
        require(
            previous < entry.model,
            "invalid form generator roster order",
        )?;
        previous = entry.model;
    }
    Ok(())
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct ImportedForm {
    document: ObjectKey,
    objects: Vec<(ObjectKey, Vec<u8>)>,
}

impl ImportedForm {
    pub(crate) fn document(&self) -> ObjectKey {
        self.document
    }

    pub(crate) fn objects(&self) -> &[(ObjectKey, Vec<u8>)] {
        &self.objects
    }
}

/// The capacity is set once for the largest possible number of distinct
/// objects in the reviewed roster. The sorted entries double as the index.
type Objects = Vec<(ObjectKey, Vec<u8>)>;

fn insert_wire(
    objects: &mut Objects,
    kind: ObjectKind,
    length: usize,
    admission: &mut Admission<'_>,
    write: impl FnOnce(&mut Vec<u8>),
) -> Result<Hash> {
    let mut wire = admission.vec(length, |b| {
        b.output(length)?;
        b.copy(length)?;
        b.visits(checked_sum([length, insertion_work(objects.len())?])?)
    })?;
    write(&mut wire);
    debug_assert_eq!(wire.len(), length);
    let key = ObjectKey::from_wire(kind, &wire);
    let index = objects
        .binary_search_by_key(&key, |(key, _)| *key)
        .err()
        .ok_or(Error::Invalid("duplicate form object"))?;
    debug_assert!(objects.len() < objects.capacity());
    objects.insert(index, (key, wire));
    Ok(key.id)
}

fn search_work(count: usize) -> usize {
    if count == 0 {
        0
    } else {
        count.ilog2() as usize + 2
    }
}

fn insertion_work(count: usize) -> Result<usize> {
    checked_sum([
        count * size_of::<(ObjectKey, Vec<u8>)>(),
        search_work(count) * size_of::<ObjectKey>(),
    ])
}

fn emit_count(mut rest: usize, emit: &mut dyn FnMut(&[u8])) {
    let mut buffer = [0; 10];
    let mut length = 0;
    while rest >= 128 {
        buffer[length] = (rest as u8 & 127) | 128;
        length += 1;
        rest >>= 7;
    }
    buffer[length] = rest as u8;
    emit(&buffer[..=length]);
}

fn emit_field(bytes: &[u8], emit: &mut dyn FnMut(&[u8])) {
    emit_count(bytes.len(), emit);
    emit(bytes);
}

fn add_blob(objects: &mut Objects, data: &[u8], admission: &mut Admission<'_>) -> Result<Hash> {
    add_blob_chunks(objects, data.len(), admission, |emit| emit(data))
}

fn add_blob_chunks(
    objects: &mut Objects,
    data_len: usize,
    admission: &mut Admission<'_>,
    write: impl Fn(&mut dyn FnMut(&[u8])),
) -> Result<Hash> {
    let length = blob_wire_len(data_len)?;
    let wire_chunks = |emit: &mut dyn FnMut(&[u8])| {
        emit(&[1, 0]);
        emit_count(data_len, emit);
        write(emit);
    };
    admission.budget.visits(length)?;
    let mut hasher = Hasher::new(ObjectKind::Blob.context());
    wire_chunks(&mut |bytes| {
        hasher.update(bytes);
    });
    let key = ObjectKey::new(ObjectKind::Blob, hasher.finalize());
    admission
        .budget
        .visits(search_work(objects.len()) * size_of::<ObjectKey>())?;
    if let Err(index) = objects.binary_search_by_key(&key, |(key, _)| *key) {
        let mut wire = admission.vec(length, |b| {
            b.output(length)?;
            b.copy(length)?;
            b.visits((objects.len() - index) * size_of::<(ObjectKey, Vec<u8>)>())
        })?;
        wire_chunks(&mut |bytes| wire.extend_from_slice(bytes));
        debug_assert_eq!(wire.len(), length);
        debug_assert!(objects.len() < objects.capacity());
        objects.insert(index, (key, wire));
    }
    Ok(key.id)
}

fn span<'a>(original: &'a str, part: Part<'_>) -> Result<&'a str> {
    original
        .get(part.start..part.end)
        .filter(|text| !text.is_empty())
        .ok_or(Error::Invalid("form UTF-8 span"))
}

struct SourcePlan<'a> {
    original: &'a str,
    evidence: Evidence<'a>,
    wire_len: usize,
    provenance_len: usize,
    part_count: usize,
}

fn source_fields<'a>(source: ReviewedSource<'a>, transform: &'a str) -> [&'a str; 6] {
    [
        source.corpus,
        source.uri,
        source.revision,
        source.license,
        source.license_uri,
        transform,
    ]
}

fn preflight_sources<'a>(
    input: FormInput<'a>,
    roster: &[ReviewedGenerator<'_>],
    admission: &mut Admission<'_>,
) -> Result<Vec<SourcePlan<'a>>> {
    const FIELDS: [&str; 6] = [
        "missing form corpus",
        "missing form source URI",
        "missing form revision",
        "missing form license",
        "missing form license URI",
        "missing form transformation",
    ];
    let mut sources = admission.vec(input.sources.len(), |_| Ok(()))?;
    let mut identities = admission.vec(input.sources.len(), |_| Ok(()))?;
    let mut roster_checked = false;
    for (ordinal, &source) in input.sources.iter().enumerate() {
        admission.budget.visits(1)?;
        let fields = source_fields(source, input.transform);
        for (text, missing) in fields.into_iter().zip(FIELDS) {
            require(!text.is_empty(), missing)?;
        }
        let wire_len = source_wire_len(fields.map(str::len))?;
        blob_wire_len(source.original.len())?;
        blob_wire_len(source.notices.len())?;
        for (text, missing) in fields.into_iter().zip(FIELDS) {
            checked_string(text, missing, admission)?;
        }
        admission.budget.visits(source.notices.len())?;
        if let Ok(text) = std::str::from_utf8(source.notices) {
            require(nonblank(text, admission.budget)?, "missing form notices")?;
        }
        admission.budget.visits(source.original.len())?;
        let original = std::str::from_utf8(source.original).map_err(nacre_text::Error::from)?;
        let evidence = Evidence::checked(source, admission)?;
        if let ReviewedOrigin::Generated { model, .. } = evidence.origin {
            if !roster_checked {
                check_generators(roster, admission)?;
                roster_checked = true;
            }
            admission
                .budget
                .visits(search_work(roster.len()) * model.len())?;
            require(
                roster
                    .binary_search_by_key(&model, |entry| entry.model)
                    .is_ok(),
                "unsupported form generator",
            )?;
        }
        let identity = (source.corpus, source.uri, source.revision);
        let width = checked_sum([identity.0.len(), identity.1.len(), identity.2.len()])?;
        admission
            .budget
            .visits(search_work(identities.len()) * width)?;
        let index = identities
            .binary_search(&identity)
            .err()
            .ok_or(Error::Invalid("duplicate form Source"))?;
        admission
            .budget
            .visits((identities.len() - index) * size_of::<(&str, &str, &str)>())?;
        identities.insert(index, identity);
        sources.push(SourcePlan {
            original,
            wire_len,
            provenance_len: checked_sum([3, var_len(ordinal), evidence.len()?])?,
            evidence,
            part_count: 0,
        });
    }
    admission.drop_vec(identities);
    Ok(sources)
}

fn sort_work(count: usize, width: usize, budget: &mut FormBudget) -> Result<()> {
    // Reserve comparison and move work before the in-place unstable sort.
    FormBudget::charge(
        &mut budget.visits,
        count,
        search_work(count) * width * 16,
        "form source visits",
    )
}

fn preflight_parts<'a>(
    sources: &mut [SourcePlan<'_>],
    parts: &[Part<'a>],
    admission: &mut Admission<'_>,
) -> Result<(Vec<IndexedPart<'a>>, usize)> {
    let mut indexed = admission.vec(parts.len(), |_| Ok(()))?;
    let mut length = 0;
    for (order, &part) in parts.iter().enumerate() {
        admission.budget.visits(1)?;
        let source = sources
            .get_mut(part.source)
            .ok_or(Error::Invalid("form part Source index"))?;
        require(order != 0 || part.join.is_empty(), "leading form join")?;
        let text = span(source.original, part)?;
        length = checked_sum([length, part.join.len(), text.len()])?;
        check_limit(length, MAX_BYTES)?;
        let entry = IndexedPart { order, part };
        source.provenance_len = checked_sum([source.provenance_len, entry.len()?])?;
        source.part_count += 1;
        indexed.push(entry);
    }
    blob_wire_len(length)?;
    admission.budget.visits(sources.len())?;
    for source in sources {
        require(source.part_count != 0, "unused form Source")?;
        source.provenance_len = checked_sum([source.provenance_len, var_len(source.part_count)])?;
        blob_wire_len(source.provenance_len)?;
    }
    let identity = |entry: &IndexedPart<'_>| (entry.part.source, entry.part.start, entry.part.end);
    sort_work(
        indexed.len(),
        size_of::<IndexedPart<'_>>(),
        admission.budget,
    )?;
    indexed.sort_unstable_by_key(identity);
    admission.budget.visits(indexed.len())?;
    require(
        indexed
            .windows(2)
            .all(|pair| identity(&pair[0]) != identity(&pair[1])),
        "duplicate form span",
    )?;
    sort_work(
        indexed.len(),
        size_of::<IndexedPart<'_>>(),
        admission.budget,
    )?;
    indexed.sort_unstable_by_key(|entry| (entry.part.source, entry.order));
    Ok((indexed, length))
}

fn extract(
    sources: &[SourcePlan<'_>],
    parts: &[Part<'_>],
    length: usize,
    admission: &mut Admission<'_>,
) -> Result<Vec<u8>> {
    let mut bytes = admission.vec(length, |b| {
        b.copy(length)?;
        b.visits(checked_sum([parts.len(), length])?)
    })?;
    for &part in parts {
        bytes.extend_from_slice(part.join.as_bytes());
        bytes.extend_from_slice(span(sources[part.source].original, part)?.as_bytes());
    }
    Ok(bytes)
}

/// Provenance v2 stores the loss kind, Source ordinal, origin and rights
/// evidence, then each part's global ordinal, start, end and byte-exact join.
fn archive_source(
    objects: &mut Objects,
    input: FormInput<'_>,
    ordinal: usize,
    plan: &SourcePlan<'_>,
    parts: &[IndexedPart<'_>],
    admission: &mut Admission<'_>,
) -> Result<Hash> {
    admission.budget.visits(checked_sum([1, parts.len()])?)?;
    let source = input.sources[ordinal];
    let original = add_blob(objects, source.original, admission)?;
    let notices = add_blob(objects, source.notices, admission)?;
    let provenance = add_blob_chunks(objects, plan.provenance_len, admission, |emit| {
        emit(&[2, 0, input.kind]);
        emit_count(ordinal, emit);
        plan.evidence.write(emit);
        emit_count(parts.len(), emit);
        for part in parts {
            part.write(emit);
        }
    })?;
    let fields = source_fields(source, input.transform);
    insert_wire(
        objects,
        ObjectKind::Source,
        plan.wire_len,
        admission,
        |out| {
            1u16.encode(out);
            for field in &fields[..5] {
                framed(field.as_bytes(), out);
            }
            notices.encode(out);
            provenance.encode(out);
            original.encode(out);
            framed(fields[5].as_bytes(), out);
        },
    )
}

impl Importer {
    pub(crate) fn import_form(
        &self,
        input: FormInput<'_>,
        review: FormReview<'_>,
        budget: &mut FormBudget,
    ) -> Result<ImportedForm> {
        self.import_form_with_ids(input, review, None, budget)
    }

    /// Replay evidence using IDs already authenticated for the reviewed Blob
    /// and this tokenizer. All source and rendering bindings still apply.
    #[allow(dead_code, reason = "Used by the cold catalog builder")]
    pub(crate) fn replay_form(
        &self,
        input: FormInput<'_>,
        review: FormReview<'_>,
        pin: Hash,
        cached: Option<&[u32]>,
        budget: &mut FormBudget,
    ) -> Result<ImportedForm> {
        require(self.0.id() == pin, "form tokenizer commitment")?;
        self.import_form_with_ids(input, review, cached, budget)
    }

    fn import_form_with_ids(
        &self,
        input: FormInput<'_>,
        review: FormReview<'_>,
        cached: Option<&[u32]>,
        budget: &mut FormBudget,
    ) -> Result<ImportedForm> {
        let mut admission = Admission {
            budget,
            live: 0,
            peak: 0,
        };
        let result = self.import_form_admitted(input, review, cached, &mut admission);
        admission.budget.retained -= admission.peak;
        result
    }

    fn import_form_admitted(
        &self,
        input: FormInput<'_>,
        review: FormReview<'_>,
        cached: Option<&[u32]>,
        admission: &mut Admission<'_>,
    ) -> Result<ImportedForm> {
        require(
            matches!(input.transform, EXTRACT | CHAT),
            "form transformation",
        )?;
        let wire_len = document_wire_len(input.kind, input.sources.len(), review.ids.len())?;
        blob_wire_len(review.rendered.len())?;
        check_limit(review.ids.len(), MAX_TOKENS)?;
        let next = admission.prepare(0, |b| {
            FormBudget::charge(
                &mut b.rows,
                checked_sum([1, input.sources.len(), input.parts.len()])?,
                1,
                "form input rows",
            )?;
            b.visits(size_of_val(review.ids))
        })?;
        admission.commit(0, next);
        check_ids(review.ids)?;

        let mut plans = preflight_sources(input, review.approved_generators, admission)?;
        let (indexed, length) = preflight_parts(&mut plans, input.parts, admission)?;
        let bytes = extract(&plans, input.parts, length, admission)?;
        let rendered = self.encode_form(input.transform, bytes, review, cached, admission)?;

        // Deduplicate raw Blobs before serializing anything except their fixed
        // hash header. Reserve all object slots before constructing any wire.
        let mut objects = admission.vec(4 * plans.len() + 2, |_| Ok(()))?;
        let mut sources = admission.vec(plans.len(), |_| Ok(()))?;
        let mut offset = 0;
        for (ordinal, plan) in plans.iter().enumerate() {
            let end = offset + plan.part_count;
            sources.push(archive_source(
                &mut objects,
                input,
                ordinal,
                plan,
                &indexed[offset..end],
                admission,
            )?);
            offset = end;
        }
        admission.drop_vec(indexed);
        admission.drop_vec(plans);
        sort_work(sources.len(), size_of::<Hash>(), admission.budget)?;
        sources.sort_unstable();
        let blob = add_blob(&mut objects, &rendered, admission)?;
        admission.drop_vec(rendered);
        let id = insert_wire(
            &mut objects,
            ObjectKind::Document,
            wire_len,
            admission,
            |out| {
                1u16.encode(out);
                VarU64(sources.len() as u64).encode(out);
                for source in sources {
                    source.encode(out);
                }
                blob.encode(out);
                VarU64(review.ids.len() as u64).encode(out);
                for id in review.ids {
                    id.encode(out);
                }
            },
        )?;
        let document = ObjectKey::new(ObjectKind::Document, id);
        if document != review.document {
            return Err(Error::WrongCopy(review.document));
        }
        Ok(ImportedForm { document, objects })
    }

    fn encode_form(
        &self,
        transform: &str,
        bytes: Vec<u8>,
        review: FormReview<'_>,
        cached: Option<&[u32]>,
        admission: &mut Admission<'_>,
    ) -> Result<Vec<u8>> {
        let chat = transform == CHAT;
        let size = review.rendered.len();
        if !chat {
            admission.budget.visits(size.min(bytes.len()))?;
            require(bytes == review.rendered, "form rendered bytes differ")?;
        }
        let encode_size = if cached.is_some() { 0 } else { size };
        let scratch = if !chat && cached.is_some() {
            0
        } else {
            nacre_text::Tokenizer::encoding_scratch_bytes(encode_size, chat.then_some(bytes.len()))
                .ok_or(Error::Limit("form retained bytes"))?
        };
        let encoded_bytes = if cached.is_some() {
            0
        } else {
            size_of_val(review.ids)
        };
        let tokenization = checked_sum([encode_size, if chat { bytes.len() } else { 0 }])?;
        let next = admission.prepare(scratch, |b| {
            b.tokenize(tokenization)?;
            if !chat {
                b.copy(encoded_bytes)?;
            }
            Ok(())
        })?;
        admission.commit(scratch, next);
        let tokenizer = self.0.with_encoding_limits(size, review.ids.len());
        let mut reserved_ids = !chat;
        let result = if chat {
            let mut work = nacre_text::RenderBudget {
                visits: admission.budget.visits,
                copied: admission.budget.copied,
            };
            let rendered = tokenizer.render_chat_json_with_budget(&bytes, &mut work);
            admission.budget.visits = work.visits;
            admission.budget.copied = work.copied;
            admission.drop_vec(bytes);
            rendered.map_err(Error::from).and_then(|rendered| {
                admission.budget.copy(encoded_bytes)?;
                reserved_ids = true;
                let ids = match cached {
                    Some(ids) => Cow::Borrowed(ids),
                    None => Cow::Owned(tokenizer.encode(&rendered)?),
                };
                Ok((rendered.into_bytes(), ids))
            })
        } else if let Some(ids) = cached {
            Ok((bytes, Cow::Borrowed(ids)))
        } else {
            tokenizer
                .encode_bytes(&bytes)
                .map(|ids| (bytes, Cow::Owned(ids)))
                .map_err(Error::from)
        };
        admission.budget.tokenization += encode_size - tokenizer.encoding_attempted_bytes();
        let (rendered, ids) = match result {
            Err(error) => {
                if reserved_ids {
                    admission.budget.copied += encoded_bytes;
                }
                return Err(match error {
                    Error::Text(nacre_text::Error::EncodingLimit) => {
                        Error::Invalid("form rendered bytes differ")
                    }
                    Error::Text(nacre_text::Error::EncodingIdsLimit) => {
                        Error::Invalid("form token IDs differ from profile 0")
                    }
                    Error::Text(nacre_text::Error::RenderVisitLimit) => {
                        Error::Limit("form source visits")
                    }
                    Error::Text(nacre_text::Error::RenderCopyLimit) => {
                        Error::Limit("form copied bytes")
                    }
                    error => error,
                });
            }
            Ok(result) => result,
        };
        let owned_ids = match &ids {
            Cow::Borrowed(_) => 0,
            Cow::Owned(ids) => {
                admission.budget.copied += encoded_bytes - size_of_val(ids.as_slice());
                ids.capacity() * size_of::<u32>()
            }
        };
        let kept = owned_ids + if chat { rendered.capacity() } else { 0 };
        admission.release(scratch - kept);
        admission
            .budget
            .visits(checked_sum([size, size_of_val(review.ids)])?)?;
        require(rendered == review.rendered, "form rendered bytes differ")?;
        require(ids == review.ids, "form token IDs differ from profile 0")?;

        admission
            .budget
            .visits(checked_sum([size, size_of_val(ids.as_ref())])?)?;
        require(
            self.0.matches_decoded_bytes(&ids, &rendered)?,
            "form tokenizer decoded bytes differ",
        )?;
        admission.release(owned_ids);
        Ok(rendered)
    }
}
