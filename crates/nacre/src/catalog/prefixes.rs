//! Offline binding of a reviewed suite Problem to its archived prefixes.
//!
//! The frozen review is the operator's authority for both the Problem key
//! (including labels, actions, tool tables and witnesses) and the ordered
//! extraction recipes. Preserve it alongside the Source and Blob preimages
//! for cold replay. Catalog staging still owns policy-0 feasibility and
//! cross-family validation.

use std::{
    collections::BTreeMap,
    mem::{size_of, size_of_val},
    ops::Range,
};

use nacre_codec::{Decode, Encode, Hash, Reader, VarU64};
use nacre_exam::{
    Body, Check, Error, Field, Guard, ObjectKey, ObjectKind, Problem, Result, Scenario, Source,
    ToolTask, Value,
};
use nacre_text::{
    ADDED_TOKENS, ArgumentKind, ArgumentSpec, BASE_VOCAB_SIZE, ChatBoundary, ChatField, ChatMode,
    ChatTrace, DECODED_VOCAB_SIZE, END_OF_TEXT, FunctionSpec, GUARD_SUFFIX, JsonValue, MAX_BYTES,
    MAX_GUARD_BYTES, MAX_GUARD_OUTPUT_IDS, OBSERVATION, RESPONSE_CLOSE, RESPONSE_OPEN,
    RenderBudget, THINK_CLOSE, Tokenizer, USER, VOCAB_SIZE, decode_guard_answer_with_decoder,
    parse_guard_object, parse_simulated_call_with_decoder,
};

use super::catalog::forms::{
    FormBudget, checked_sum, checked_wire_len, source_normalization_scratch, source_wire_len,
};

const TERMINAL: u8 = 255;
pub(crate) const RECIPE_VERSION: u16 = 4;

pub(super) const SHINGLE_WIDTH: usize = 13;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum Site {
    GradedPrefix(usize, usize),
    Choice(usize, usize, usize),
    GradedReply(usize, usize, usize),
    GuardPrompt(usize),
    Exact(usize),
    Object,
    Call(usize, usize),
    GuardReply(usize, usize),
}

impl Site {
    pub(super) fn wire(self) -> [u64; 4] {
        let (tag, a, b, c) = match self {
            Self::GradedPrefix(a, b) => (0, a, b, 0),
            Self::Choice(a, b, c) => (1, a, b, c),
            Self::GradedReply(a, b, c) => (2, a, b, c),
            Self::GuardPrompt(a) => (3, a, 0, 0),
            Self::Exact(a) => (4, a, 0, 0),
            Self::Object => (5, 0, 0, 0),
            Self::Call(a, b) => (6, a, b, 0),
            Self::GuardReply(a, b) => (7, a, b, 0),
        };
        [tag, a as u64, b as u64, c as u64]
    }
}

#[derive(Clone)]
pub(crate) struct Span<'a> {
    pub(crate) source: Hash,
    pub(crate) range: Range<usize>,
    pub(crate) join: &'a str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ChatForm {
    Whole,
    Continuation,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Provenance {
    Plain,
    Described(ChatForm),
}

#[derive(Clone, Copy)]
pub(crate) enum Render<'a> {
    /// An authored text, compared as a whole regardless of its spelling.
    Extract,
    /// The reviewer identified the extracted text as generic syntax.
    GenericSyntax { reason: &'a str },
    /// An archive label for a choice ID without a tokenizer decoder entry.
    ChoiceLabel,
    Dialogue {
        bytes: usize,
        form: ChatForm,
        close_thinking: bool,
    },
    /// The spans supply rendered bytes and the recipe pins the typed chat input.
    DescribedExtract {
        dialogue: &'a str,
        form: ChatForm,
        close_thinking: bool,
    },
}

impl Render<'_> {
    fn provenance(self) -> Provenance {
        match self {
            Self::Extract | Self::ChoiceLabel | Self::GenericSyntax { .. } => Provenance::Plain,
            Self::Dialogue { form, .. } | Self::DescribedExtract { form, .. } => {
                Provenance::Described(form)
            }
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Row<'a> {
    pub(crate) site: Site,
    pub(crate) parts: &'a [Span<'a>],
    pub(crate) render: Render<'a>,
    /// Exact has no wire Reference. The review records its test stop here.
    pub(crate) exact_stop: Option<u32>,
}

impl Encode for Row<'_> {
    fn encode(&self, out: &mut Vec<u8>) {
        for field in self.site.wire() {
            field.encode(out);
        }
        match self.render {
            Render::Extract => 0u8.encode(out),
            Render::ChoiceLabel => 1u8.encode(out),
            Render::GenericSyntax { reason } => {
                3u8.encode(out);
                VarU64(reason.len() as u64).encode(out);
                out.extend_from_slice(reason.as_bytes());
            }
            Render::Dialogue {
                bytes,
                form,
                close_thinking,
            } => {
                let selector: u8 = if form == ChatForm::Whole { 2 } else { 5 };
                selector.encode(out);
                VarU64(bytes as u64).encode(out);
                close_thinking.encode(out);
            }
            Render::DescribedExtract {
                dialogue,
                form,
                close_thinking,
            } => {
                let selector: u8 = if form == ChatForm::Whole { 4 } else { 6 };
                selector.encode(out);
                VarU64(dialogue.len() as u64).encode(out);
                out.extend_from_slice(dialogue.as_bytes());
                close_thinking.encode(out);
            }
        }
        self.exact_stop.encode(out);
        let mut parts = Vec::new();
        for part in self.parts {
            part.source.encode(&mut parts);
            VarU64(part.range.start as u64).encode(&mut parts);
            VarU64(part.range.end as u64).encode(&mut parts);
            VarU64(part.join.len() as u64).encode(&mut parts);
            parts.extend_from_slice(part.join.as_bytes());
        }
        VarU64(parts.len() as u64).encode(out);
        out.extend_from_slice(&parts);
    }
}

struct DialogueInput<'a> {
    json: &'a str,
    bytes: usize,
    form: ChatForm,
    close_thinking: bool,
    archived: Option<&'a str>,
    source_end: usize,
}

#[derive(Clone, Copy)]
struct Recipe<'a> {
    site: Site,
    render: Render<'a>,
    exact_stop: Option<u32>,
    parts: &'a [u8],
}

fn length(reader: &mut Reader<'_>) -> Result<usize> {
    usize::try_from(VarU64::decode(reader)?.0).map_err(|_| Error::Invalid("suite recipe length"))
}

fn read_span<'a>(reader: &mut Reader<'a>) -> Result<Span<'a>> {
    let source = Hash::decode(reader)?;
    let start = length(reader)?;
    let end = length(reader)?;
    let count = length(reader)?;
    let join = std::str::from_utf8(reader.take(count)?).map_err(nacre_text::Error::from)?;
    Ok(Span {
        source,
        range: start..end,
        join,
    })
}

/// A reviewed inventory entry, with its strict Source set. Several variants
/// may share a Source. The order follows the family review's entry IDs.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Variant<'a> {
    pub(crate) id: Hash,
    pub(crate) sources: &'a [Hash],
}

impl Encode for Variant<'_> {
    fn encode(&self, out: &mut Vec<u8>) {
        self.id.encode(out);
        VarU64(self.sources.len() as u64).encode(out);
        for source in self.sources {
            source.encode(out);
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Review<'a> {
    pub(crate) problem: ObjectKey,
    /// Frozen inventory roster, including variants with no scored text span.
    pub(crate) variants: &'a [Variant<'a>],
    /// Frozen archive record: version, Problem ID, variant count and records,
    /// then Rows in traversal order, including failures.
    pub(crate) recipes: &'a [u8],
}

/// Remaining local allowances. Retention admits temporary allocations and
/// settles their peak for the invocation. Visits count repeated reads;
/// byte and ID allowances count reconstructed and checked data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Budget {
    pub(crate) visits: usize,
    pub(crate) bytes: usize,
    pub(crate) ids: usize,
    pub(crate) retained: usize,
}

impl Budget {
    fn visit(&mut self, count: usize) -> Result<()> {
        FormBudget::charge(&mut self.visits, count, 1, "suite visits")
    }

    fn bytes(&mut self, count: usize) -> Result<()> {
        FormBudget::charge(&mut self.bytes, count, 1, "suite bytes")
    }

    fn ids(&mut self, count: usize) -> Result<()> {
        FormBudget::charge(&mut self.ids, count, 1, "suite IDs")
    }
}

#[derive(Debug)]
pub(crate) struct Failure {
    pub(crate) site: Option<Site>,
    pub(crate) cause: Error,
}

impl std::fmt::Display for Failure {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(out, "suite prefix {:?}: {}", self.site, self.cause)
    }
}

impl std::error::Error for Failure {}

type Archive = BTreeMap<ObjectKey, Vec<u8>>;

/// Work and peak scratch for the public validator's subsequent guard decode.
/// Text lengths come from byte-exact replay of the committed IDs.
#[derive(Default)]
pub(crate) struct StageDecode {
    pub(crate) bytes: usize,
    pub(crate) retained: usize,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(super) struct ComparisonContext {
    pub(super) bytes: usize,
    pub(super) ids: usize,
}

#[allow(
    dead_code,
    reason = "The standalone prefix test does not include catalog review"
)]
#[derive(Debug)]
pub(super) struct Comparison {
    pub(super) extent: Option<ComparisonExtent>,
    pub(super) source: Hash,
    pub(super) rendered: String,
    pub(super) rendered_ids: Vec<u32>,
    pub(super) shingle_range: Option<Range<usize>>,
    pub(super) form: ComparisonForm,
    pub(super) site: Site,
    pub(super) child: Option<Site>,
    pub(super) kind: ComparisonKind,
    pub(super) origin: Origin,
    pub(super) context: Option<ComparisonContext>,
    pub(super) ending: Option<u32>,
    substantive: bool,
}

#[allow(
    dead_code,
    reason = "The standalone prefix test does not include catalog review"
)]
impl Comparison {
    pub(super) fn checks_exact(&self) -> bool {
        self.substantive
    }

    pub(super) fn exact_ids(&self) -> &[u32] {
        if !self.checks_exact()
            || self
                .extent
                .as_ref()
                .is_some_and(|extent| extent.tokens.straddles())
        {
            &[]
        } else {
            &self.rendered_ids
        }
    }

    pub(super) fn shingle_ids(&self) -> &[u32] {
        self.shingle_range
            .as_ref()
            .map_or(&[], |span| &self.rendered_ids[span.clone()])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ComparisonExtent {
    pub(super) ordinal: usize,
    pub(super) parent: Option<usize>,
    pub(super) bytes: Range<usize>,
    pub(super) tokens: ExtentTokens,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum ExtentTokens {
    Committed {
        range: Range<usize>,
        straddles_start: bool,
        straddles_end: bool,
    },
    Independent,
}

impl ExtentTokens {
    fn straddles(&self) -> bool {
        matches!(
            self,
            Self::Committed {
                straddles_start: true,
                ..
            } | Self::Committed {
                straddles_end: true,
                ..
            }
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ComparisonForm {
    Complete,
    CallBody,
    Subspan,
    ContextOnly,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(super) enum Origin {
    Substance,
    Frame,
    Instruction,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(super) enum ComparisonKind {
    Stream,
    Choice,
    RawChoiceLabel,
    RawDialogue,
    MessageFrame,
    Message,
    ContentBlock,
    Call,
    StoppedCall,
    Response,
    Reasoning,
    ToolDefinition,
    CallName,
    ArgumentKey,
    ArgumentValue,
    ReplyPayload,
    ReplyDefinitions,
    Frame,
    Instruction,
}

#[derive(Clone, Copy)]
struct Part<'a> {
    text: &'a str,
    ids: &'a [u32],
    kind: ComparisonKind,
    origin: Origin,
    form: ComparisonForm,
    shingle: bool,
    ending: Option<u32>,
}

impl<'a> Part<'a> {
    fn stream(text: &'a str, ids: &'a [u32]) -> Self {
        Self {
            text,
            ids,
            kind: ComparisonKind::Stream,
            origin: Origin::Substance,
            form: ComparisonForm::Complete,
            shingle: false,
            ending: None,
        }
    }

    fn text_stream(text: &'a str, ids: &'a [u32], provenance: Provenance, origin: Origin) -> Self {
        Self {
            origin,
            shingle: provenance == Provenance::Plain && origin == Origin::Substance,
            ..Self::stream(text, ids)
        }
    }

    fn field(text: &'a str, ids: &'a [u32], kind: ComparisonKind) -> Self {
        Self {
            kind,
            form: ComparisonForm::Subspan,
            shingle: true,
            ..Self::stream(text, ids)
        }
    }
}

fn marker(id: u32) -> &'static str {
    ADDED_TOKENS[(id - BASE_VOCAB_SIZE) as usize]
}

#[allow(
    dead_code,
    reason = "The standalone prefix test does not include inventory review"
)]
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Exemption {
    pub(crate) pin: Hash,
    pub(crate) problem: ObjectKey,
    pub(crate) site: Site,
    pub(crate) text: String,
    pub(crate) ids: Vec<u32>,
    pub(crate) reason: String,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Declaration {
    pub(crate) pin: Hash,
    pub(crate) problem: ObjectKey,
    pub(crate) site: Site,
    pub(crate) provenance: Provenance,
}

pub(super) struct ReviewRows<'a> {
    pub(super) pin: Hash,
    pub(super) exemptions: &'a mut Vec<Exemption>,
    pub(super) declarations: Option<&'a mut Vec<Declaration>>,
}

impl<'a> From<(Hash, &'a mut Vec<Exemption>)> for ReviewRows<'a> {
    fn from((pin, exemptions): (Hash, &'a mut Vec<Exemption>)) -> Self {
        Self {
            pin,
            exemptions,
            declarations: None,
        }
    }
}

#[allow(
    dead_code,
    reason = "The standalone prefix test does not include catalog review"
)]
pub(super) struct SourceSpan {
    pub(super) source: Hash,
    pub(super) bytes: Range<usize>,
    pub(super) fixed: bool,
}

#[derive(Default)]
pub(super) struct SuiteComparisons {
    pub(super) streams: Vec<Comparison>,
    pub(super) spans: Vec<SourceSpan>,
}

pub(super) struct ComparisonOutput<'a> {
    streams: &'a mut Vec<Comparison>,
    spans: Option<&'a mut Vec<SourceSpan>>,
}

impl<'a> From<&'a mut Vec<Comparison>> for ComparisonOutput<'a> {
    fn from(streams: &'a mut Vec<Comparison>) -> Self {
        Self {
            streams,
            spans: None,
        }
    }
}

impl<'a> From<&'a mut SuiteComparisons> for ComparisonOutput<'a> {
    fn from(suite: &'a mut SuiteComparisons) -> Self {
        Self {
            streams: &mut suite.streams,
            spans: Some(&mut suite.spans),
        }
    }
}

#[derive(Default)]
struct ReviewOutput<'a> {
    comparisons: Option<&'a mut Vec<Comparison>>,
    spans: Option<&'a mut Vec<SourceSpan>>,
    rows: Option<ReviewRows<'a>>,
}

impl StageDecode {
    pub(crate) fn add(&mut self, bytes: usize, scratch: usize) -> Result<()> {
        self.bytes = self
            .bytes
            .checked_add(bytes)
            .ok_or(Error::Limit("suite bytes"))?;
        self.retained = self.retained.max(scratch);
        Ok(())
    }
}

#[allow(dead_code, reason = "The offline build also uses the staging estimate")]
pub(crate) fn verify(
    tokenizer: &Tokenizer,
    archive: &Archive,
    wire: &[u8],
    review: Review<'_>,
    budget: &mut Budget,
) -> std::result::Result<ObjectKey, Failure> {
    verify_for_stage(tokenizer, archive, wire, review, budget).map(|(key, _)| key)
}

pub(crate) fn verify_for_stage(
    tokenizer: &Tokenizer,
    archive: &Archive,
    wire: &[u8],
    review: Review<'_>,
    budget: &mut Budget,
) -> std::result::Result<(ObjectKey, StageDecode), Failure> {
    verify_walk(
        tokenizer,
        archive,
        wire,
        review,
        budget,
        ReviewOutput::default(),
    )
}

#[allow(
    dead_code,
    reason = "The standalone prefix test does not include catalog review"
)]
pub(super) fn compare<'a>(
    tokenizer: &Tokenizer,
    archive: &Archive,
    wire: &[u8],
    review: Review<'_>,
    budget: &mut Budget,
    output: impl Into<ComparisonOutput<'a>>,
) -> std::result::Result<(ObjectKey, StageDecode), Failure> {
    let output = output.into();
    verify_walk(
        tokenizer,
        archive,
        wire,
        review,
        budget,
        ReviewOutput {
            comparisons: Some(output.streams),
            spans: output.spans,
            ..ReviewOutput::default()
        },
    )
}

#[allow(
    dead_code,
    reason = "The standalone prefix test does not include inventory review"
)]
pub(super) fn compare_and_list_exemptions<'a>(
    tokenizer: &Tokenizer,
    archive: &Archive,
    wire: &[u8],
    review: Review<'_>,
    budget: &mut Budget,
    output: (impl Into<ComparisonOutput<'a>>, impl Into<ReviewRows<'a>>),
) -> std::result::Result<(), Failure> {
    let (comparisons, rows) = output;
    let comparisons = comparisons.into();
    verify_walk(
        tokenizer,
        archive,
        wire,
        review,
        budget,
        ReviewOutput {
            comparisons: Some(comparisons.streams),
            spans: comparisons.spans,
            rows: Some(rows.into()),
        },
    )
    .map(|_| ())
}

#[allow(
    dead_code,
    reason = "The standalone prefix test does not include inventory review"
)]
pub(super) fn list_exemptions<'a>(
    tokenizer: &Tokenizer,
    archive: &Archive,
    wire: &[u8],
    review: Review<'_>,
    budget: &mut Budget,
    rows: impl Into<ReviewRows<'a>>,
) -> std::result::Result<(), Failure> {
    verify_walk(
        tokenizer,
        archive,
        wire,
        review,
        budget,
        ReviewOutput {
            rows: Some(rows.into()),
            ..ReviewOutput::default()
        },
    )
    .map(|_| ())
}

fn verify_walk(
    tokenizer: &Tokenizer,
    archive: &Archive,
    wire: &[u8],
    review: Review<'_>,
    budget: &mut Budget,
    output: ReviewOutput<'_>,
) -> std::result::Result<(ObjectKey, StageDecode), Failure> {
    let mut walk = Walk {
        tokenizer,
        archive,
        review,
        budget,
        retained: 0,
        peak: 0,
        stage: StageDecode::default(),
        output,
        comparison_bytes: 0,
        context: None,
        adjacent: None,
        sources: Vec::new(),
        originals: Vec::new(),
        recipes: Reader::new(review.recipes),
        site: None,
    };
    let result = walk.problem(wire);
    walk.budget.retained -= walk.peak;
    result
        .map(|key| (key, walk.stage))
        .map_err(|cause| Failure {
            site: walk.site,
            cause,
        })
}

fn require(condition: bool, field: &'static str) -> Result<()> {
    if condition {
        Ok(())
    } else {
        Err(Error::Invalid(field))
    }
}

fn trim_comparison_space(text: &str) -> &str {
    text.trim_matches(|ch| matches!(ch, '\u{9}'..='\u{d}' | ' '))
}

struct GradedPath<'a> {
    ids: &'a [u32],
    assembled: Option<[&'a str; 3]>,
    depth: usize,
}

struct Walk<'a, 'b> {
    tokenizer: &'a Tokenizer,
    archive: &'a Archive,
    review: Review<'a>,
    budget: &'b mut Budget,
    retained: usize,
    peak: usize,
    stage: StageDecode,
    output: ReviewOutput<'b>,
    comparison_bytes: usize,
    context: Option<usize>,
    adjacent: Option<usize>,
    sources: Vec<Hash>,
    originals: Vec<&'a str>,
    recipes: Reader<'a>,
    site: Option<Site>,
}

impl<'a, 'b> Walk<'a, 'b> {
    fn reserve(&mut self, bytes: usize) -> Result<()> {
        let next = self
            .retained
            .checked_add(bytes)
            .ok_or(Error::Limit("suite retained bytes"))?;
        let total = next
            .checked_add(self.comparison_bytes)
            .ok_or(Error::Limit("suite retained bytes"))?;
        if total > self.budget.retained {
            return Err(Error::Limit("suite retained bytes"));
        }
        self.retained = next;
        self.peak = self.peak.max(total);
        Ok(())
    }

    fn problem(&mut self, wire: &[u8]) -> Result<ObjectKey> {
        checked_wire_len(ObjectKind::Problem, wire.len())?;
        self.budget.visit(wire.len())?;
        if ObjectKey::from_wire(ObjectKind::Problem, wire) != self.review.problem {
            return Err(Error::WrongCopy(self.review.problem));
        }
        // Each decoded record and list owns a Vec or fields. Reserve a
        // conservative heap estimate before passing the bytes to the codec.
        self.reserve(
            wire.len()
                .checked_mul(32)
                .ok_or(Error::Limit("suite retained bytes"))?,
        )?;
        let problem = Problem::decode_exact(wire)?;
        self.budget.visit(2 + size_of::<Hash>())?;
        let actual = u16::decode(&mut self.recipes)?;
        if actual != RECIPE_VERSION {
            return Err(Error::UnsupportedSuiteRecipe { actual });
        }
        require(
            Hash::decode(&mut self.recipes)? == self.review.problem.id,
            "suite recipe Problem ID",
        )?;
        require(matches!(problem.kind, 7..=24), "suite kind")?;
        let sources = problem.sources.as_slice();
        self.variants(sources)?;
        self.reserve(size_of_val(sources))?;
        self.sources = sources.to_vec();
        self.reserve(sources.len() * size_of::<&str>())?;
        self.originals = Vec::with_capacity(sources.len());
        for &id in sources {
            self.site = None;
            let source_key = ObjectKey::new(ObjectKind::Source, id);
            let wire = self.authenticated(source_key)?;
            self.budget.visit(wire.len())?;
            let scratch = source_normalization_scratch(wire)?;
            self.reserve(checked_sum([wire.len(), scratch])?)?;
            let source = Source::decode_exact(wire);
            self.retained -= scratch;
            let source = source?;
            source_wire_len([
                source.corpus.as_str().len(),
                source.uri.as_str().len(),
                source.revision.as_str().len(),
                source.license.as_str().len(),
                source.license_uri.as_str().len(),
                source.transform.as_str().len(),
            ])?;
            self.blob(source.notices)?;
            self.blob(source.provenance)?;
            let original = self.blob(source.original)?;
            self.budget.visit(original.len())?;
            let original = std::str::from_utf8(original).map_err(nacre_text::Error::from)?;
            self.originals.push(original);
            self.retained -= wire.len();
        }

        match &problem.body {
            Body::Graded(body) => {
                let mut total = 0;
                for (index, scenario) in body.scenarios.as_slice().iter().enumerate() {
                    let mut seen = [false; 32];
                    self.graded(
                        scenario,
                        (index, 0),
                        GradedPath {
                            ids: scenario.prompt.as_slice(),
                            assembled: None,
                            depth: 1,
                        },
                        &mut seen,
                        &mut total,
                    )?;
                    require(
                        seen[..scenario.nodes.as_slice().len()]
                            .iter()
                            .all(|&one| one),
                        "suite unreachable graded node",
                    )?;
                }
                require(total != 0, "suite empty graded body")?;
            }
            Body::Guard(guard) => self.guard(problem.kind, guard)?,
            Body::Loss(_) => return Err(Error::Invalid("suite kind")),
        }
        self.site = None;
        require(self.recipes.remaining() == 0, "suite excess coverage")?;
        Ok(self.review.problem)
    }

    fn variants(&mut self, sources: &[Hash]) -> Result<()> {
        self.budget.visit(1)?;
        require(!sources.is_empty(), "suite Source roster")?;
        let count = length(&mut self.recipes)?;
        require(
            count != 0 && count == self.review.variants.len(),
            "suite variant count",
        )?;
        self.reserve(sources.len())?;
        let mut covered = vec![false; sources.len()];
        let mut previous = None;
        for variant in self.review.variants {
            self.budget.visit(1)?;
            let id = Hash::decode(&mut self.recipes)?;
            require(
                id == variant.id && previous.is_none_or(|last| last < id),
                "suite variant ID/order",
            )?;
            previous = Some(id);
            let count = length(&mut self.recipes)?;
            require(
                count != 0 && count == variant.sources.len(),
                "suite variant Source count",
            )?;
            let mut last_source = None;
            for expected in variant.sources {
                self.budget.visit(1)?;
                let id = Hash::decode(&mut self.recipes)?;
                require(
                    id == *expected && last_source.is_none_or(|last| last < id),
                    "suite variant Source ID/order",
                )?;
                last_source = Some(id);
                let ordinal = sources
                    .binary_search(&id)
                    .map_err(|_| Error::Invalid("suite variant Source roster"))?;
                covered[ordinal] = true;
            }
        }
        self.budget.visit(covered.len())?;
        require(
            covered.into_iter().all(|once| once),
            "suite uncovered Source",
        )?;
        self.retained -= sources.len();
        Ok(())
    }

    fn authenticated(&mut self, key: ObjectKey) -> Result<&'a [u8]> {
        self.budget.visit(1)?;
        let wire = self.archive.get(&key).ok_or(Error::Missing(key))?;
        checked_wire_len(key.kind, wire.len())?;
        self.budget.visit(wire.len())?;
        if ObjectKey::from_wire(key.kind, wire) != key {
            return Err(Error::WrongCopy(key));
        }
        Ok(wire)
    }

    fn blob(&mut self, id: Hash) -> Result<&'a [u8]> {
        let wire = self.authenticated(ObjectKey::new(ObjectKind::Blob, id))?;
        let mut reader = Reader::new(wire);
        let version = u16::decode(&mut reader)?;
        if version != 1 {
            return Err(nacre_codec::Error::UnsupportedVersion {
                expected: 1,
                actual: version,
            }
            .into());
        }
        let length = VarU64::decode(&mut reader)?.0;
        require(
            length > 0 && length <= MAX_BYTES as u64,
            "suite Blob data length",
        )?;
        let data = reader.take(length as usize)?;
        require(reader.remaining() == 0, "suite Blob trailing bytes")?;
        Ok(data)
    }

    fn take(&mut self, site: Site) -> Result<Recipe<'a>> {
        self.site = Some(site);
        self.budget.visit(1)?;
        require(self.recipes.remaining() != 0, "suite missing coverage")?;
        for field in site.wire() {
            require(
                u64::decode(&mut self.recipes)? == field,
                "suite coverage order",
            )?;
        }
        let selector = u8::decode(&mut self.recipes)?;
        let form = if matches!(selector, 5 | 6) {
            ChatForm::Continuation
        } else {
            ChatForm::Whole
        };
        let render = match selector {
            0 => Render::Extract,
            1 => Render::ChoiceLabel,
            2 | 5 => Render::Dialogue {
                bytes: length(&mut self.recipes)?,
                form,
                close_thinking: bool::decode(&mut self.recipes)?,
            },
            3 if matches!(site, Site::Exact(_) | Site::Object | Site::Choice(..)) => {
                let bytes = length(&mut self.recipes)?;
                self.budget.visit(bytes)?;
                let reason = std::str::from_utf8(self.recipes.take(bytes)?)
                    .map_err(nacre_text::Error::from)?;
                require(!reason.trim().is_empty(), "suite generic syntax reason")?;
                Render::GenericSyntax { reason }
            }
            4 | 6 => {
                let bytes = length(&mut self.recipes)?;
                self.budget.visit(bytes)?;
                let dialogue = std::str::from_utf8(self.recipes.take(bytes)?)
                    .map_err(nacre_text::Error::from)?;
                Render::DescribedExtract {
                    dialogue,
                    form,
                    close_thinking: bool::decode(&mut self.recipes)?,
                }
            }
            _ => return Err(Error::Invalid("suite render selector")),
        };
        let exact_stop = Option::<u32>::decode(&mut self.recipes)?;
        let bytes = length(&mut self.recipes)?;
        self.budget.visit(bytes)?;
        let parts = self.recipes.take(bytes)?;
        if self
            .output
            .rows
            .as_ref()
            .is_some_and(|rows| rows.declarations.is_some())
        {
            self.budget.visit(1)?;
            let retained = size_of::<Declaration>();
            self.reserve(retained)?;
            self.retained -= retained;
            self.comparison_bytes = checked_sum([self.comparison_bytes, retained])?;
            let rows = self.output.rows.as_mut().expect("review list enabled");
            let declarations = rows
                .declarations
                .as_mut()
                .expect("declaration list enabled");
            declarations
                .try_reserve_exact(1)
                .map_err(nacre_text::Error::Allocation)?;
            declarations.push(Declaration {
                pin: rows.pin,
                problem: self.review.problem,
                site,
                provenance: render.provenance(),
            });
        }
        Ok(Recipe {
            site,
            render,
            exact_stop,
            parts,
        })
    }

    fn span(&mut self, part: &Span<'_>) -> Result<&'a str> {
        self.budget.visit(1)?;
        let index = self
            .sources
            .binary_search(&part.source)
            .map_err(|_| Error::Invalid("suite span Source"))?;
        self.originals[index]
            .get(part.range.clone())
            .ok_or(Error::Invalid("suite UTF-8 span"))
    }

    fn save_source_span(&mut self, source: Hash, bytes: Range<usize>, fixed: bool) -> Result<()> {
        self.budget.visit(1)?;
        let spans = self.output.spans.as_ref().expect("span output enabled");
        if spans.len() == spans.capacity() {
            let extra = spans.capacity().max(1);
            let retained = extra
                .checked_mul(size_of::<SourceSpan>())
                .ok_or(Error::Limit("suite retained bytes"))?;
            self.reserve(retained)?;
            self.retained -= retained;
            self.comparison_bytes = checked_sum([self.comparison_bytes, retained])?;
            self.output
                .spans
                .as_mut()
                .expect("span output enabled")
                .try_reserve_exact(extra)
                .map_err(nacre_text::Error::Allocation)?;
        }
        self.output
            .spans
            .as_mut()
            .expect("span output enabled")
            .push(SourceSpan {
                source,
                bytes,
                fixed,
            });
        Ok(())
    }

    fn save_source_row(&mut self, row: Recipe<'a>, end: usize, fixed: bool) -> Result<()> {
        if self.output.spans.is_some() {
            SourceProjection::new(row.parts).advance(self, end, fixed)?;
        }
        Ok(())
    }

    fn replay(&mut self, row: Recipe<'a>, ids: &[u32]) -> Result<String> {
        self.budget.ids(ids.len())?;
        let retained = self.retained;
        let result = self.replay_admitted(row, ids);
        self.retained = retained;
        result
    }

    fn extract(&mut self, row: Recipe<'a>) -> Result<(String, Hash)> {
        let mut length = 0;
        let mut source = None;
        let mut parts = Reader::new(row.parts);
        while parts.remaining() != 0 {
            self.budget.visit(1)?;
            let part = read_span(&mut parts)?;
            require(
                source.is_some() || part.join.is_empty(),
                "suite leading join",
            )?;
            source.get_or_insert(part.source);
            length = checked_sum([length, part.join.len(), self.span(&part)?.len()])?;
            require(length <= MAX_BYTES, "suite transform bytes")?;
        }
        let source = source.ok_or(Error::Invalid("suite missing transform spans"))?;
        let mut next = *self.budget;
        next.bytes(length)?;
        self.reserve(length)?;
        *self.budget = next;
        let mut text = String::with_capacity(length);
        let mut parts = Reader::new(row.parts);
        while parts.remaining() != 0 {
            self.budget.visit(1)?;
            let part = read_span(&mut parts)?;
            text.push_str(part.join);
            text.push_str(self.span(&part)?);
        }
        match row.render {
            Render::Extract if !matches!(row.site, Site::Choice(..)) => {
                self.save_source_row(row, length, false)?;
            }
            Render::GenericSyntax { .. } => self.save_source_row(row, length, true)?,
            _ => {}
        }
        Ok((text, source))
    }

    fn replay_admitted(&mut self, row: Recipe<'a>, ids: &[u32]) -> Result<String> {
        let (text, source) = self.extract(row)?;
        let length = text.len();
        if matches!(row.site, Site::Choice(..)) {
            return self.choice(&row, source, text, ids);
        }
        match row.render {
            Render::Extract => {
                require(
                    self.tokenizer.matches_decoded_bytes(ids, text.as_bytes())?,
                    "suite prefix bytes",
                )?;
                if Self::is_turn(row.site) && !matches!(row.site, Site::GuardReply(..)) {
                    self.admit_encoder(length, None)?;
                    let tokenizer = self.tokenizer.with_encoding_limits(length, ids.len());
                    let actual = encode_checked(
                        || tokenizer.encode(&text),
                        Error::Invalid("suite tokenizer IDs or bytes"),
                    )?;
                    require(actual == ids, "suite tokenizer IDs")?;
                }
                if self.output.comparisons.is_some() {
                    use Site::*;
                    match row.site {
                        GradedPrefix(_, 0) | GuardPrompt(0) | GradedReply(..) | GuardReply(..) => {
                            self.plain_turn(row.site, source, &text, ids)?
                        }
                        GuardPrompt(..) => {
                            let child = self
                                .output
                                .comparisons
                                .as_mut()
                                .and_then(|entries| entries.last_mut())
                                .ok_or(Error::Invalid("suite missing child context"))?;
                            child.child = Some(row.site);
                        }
                        _ => {}
                    }
                }
                Ok(text)
            }
            Render::GenericSyntax { .. } | Render::ChoiceLabel => {
                Err(Error::Invalid("suite generic syntax or choice placement"))
            }
            Render::Dialogue { .. } | Render::DescribedExtract { .. } => {
                let (rendered, origin) = self.describe(&row, source, &text, Some(ids), 0)?;
                if self.output.comparisons.is_some() {
                    self.save_turn(
                        row.site,
                        source,
                        Part::text_stream(&rendered, ids, row.render.provenance(), origin),
                    )?;
                }
                Ok(rendered)
            }
        }
    }

    fn is_turn(site: Site) -> bool {
        matches!(
            site,
            Site::GradedPrefix(_, 0)
                | Site::GuardPrompt(0)
                | Site::GradedReply(..)
                | Site::GuardReply(..)
        )
    }

    fn describe(
        &mut self,
        row: &Recipe<'a>,
        source: Hash,
        text: &str,
        ids: Option<&[u32]>,
        stopped_suffix: usize,
    ) -> Result<(String, Origin)> {
        let input = match row.render {
            Render::Dialogue {
                bytes,
                form,
                close_thinking,
            } => DialogueInput {
                json: text,
                bytes,
                form,
                close_thinking,
                archived: None,
                source_end: text.len(),
            },
            Render::DescribedExtract {
                dialogue,
                form,
                close_thinking,
            } => {
                let closing_bytes = if close_thinking {
                    marker(THINK_CLOSE).len()
                } else {
                    0
                };
                let archived = &text[..text.len() - stopped_suffix];
                let bytes = archived
                    .len()
                    .checked_sub(closing_bytes)
                    .ok_or(Error::Invalid("suite described Extract bytes"))?;
                DialogueInput {
                    json: dialogue,
                    bytes,
                    form,
                    close_thinking,
                    archived: Some(archived),
                    source_end: text.len(),
                }
            }
            _ => unreachable!("description selector"),
        };
        self.replay_dialogue(row, source, ids, input)
    }

    fn replay_dialogue(
        &mut self,
        row: &Recipe<'a>,
        source: Hash,
        ids: Option<&[u32]>,
        DialogueInput {
            json,
            bytes,
            form,
            close_thinking,
            archived,
            source_end,
        }: DialogueInput<'_>,
    ) -> Result<(String, Origin)> {
        let site = row.site;
        let mode = match (form, site) {
            (ChatForm::Whole, site)
                if Self::is_turn(site) || matches!(site, Site::Exact(_) | Site::Choice(..)) =>
            {
                ChatMode::Whole
            }
            (ChatForm::Continuation, Site::GradedReply(..) | Site::Exact(_) | Site::Choice(..)) => {
                ChatMode::Continuation
            }
            (ChatForm::Continuation, Site::GuardReply(..)) => ChatMode::AfterObservation,
            _ => return Err(Error::Invalid("suite dialogue placement")),
        };
        let closing = if close_thinking {
            marker(THINK_CLOSE)
        } else {
            ""
        };
        let total = checked_sum([bytes, closing.len()])?;
        require(
            total <= MAX_BYTES && json.len() <= MAX_BYTES,
            "suite dialogue bytes",
        )?;
        self.budget.visit(json.len())?;
        self.budget.bytes(closing.len())?;
        let trace_source = self.output.spans.is_some() && archived.is_none();
        let scratch = if trace_source {
            Tokenizer::chat_source_scratch_bytes(bytes, json.len())
        } else {
            Tokenizer::encoding_scratch_bytes(bytes, Some(json.len()))
        };
        self.reserve(scratch.ok_or(Error::Limit("suite encoding scratch"))?)?;
        self.reserve(closing.len())?;
        let expected = match ids {
            Some(ids) if close_thinking => {
                require(ids.ends_with(&GUARD_SUFFIX), "suite closed thinking suffix")?;
                Some(&ids[..ids.len() - 1])
            }
            _ => ids,
        };
        let derived = self.budget.ids.min(bytes);
        let id_limit = expected.map_or(derived, <[u32]>::len);
        let tokenizer = self.tokenizer.with_encoding_limits(bytes, id_limit);
        let comparisons = self.output.comparisons.is_some();
        let mut projection = self
            .output
            .spans
            .is_some()
            .then(|| SourceProjection::new(row.parts));
        let mut deferred = trace_source.then(|| SourceProjection::new(row.parts));
        let mut fields = ChatExtents::default();
        let mut field_error = None;
        let mut work = RenderBudget {
            visits: self.budget.visits,
            copied: self.budget.bytes,
        };
        let mut report = |event, work: &mut RenderBudget| {
            // Field admission and rendering draw from the same visit allowance.
            self.budget.visits = work.visits;
            let result = (|| match event {
                ChatTrace::AuthoredSource(range) => {
                    let projection = projection.as_mut().expect("source projection enabled");
                    projection.advance(self, range.start, true)?;
                    projection.advance(self, range.end, false)
                }
                ChatTrace::DeferredSource(range) => {
                    let projection = projection.as_mut().expect("source projection enabled");
                    projection.advance(self, range.start, true)?;
                    projection.skip(self, range.end)
                }
                ChatTrace::ReplayedSource { bytes, fixed } => {
                    let deferred = deferred.as_mut().expect("deferred projection enabled");
                    deferred.skip(self, bytes.start)?;
                    deferred.advance(self, bytes.end, fixed)
                }
                ChatTrace::Rendered(boundary) => {
                    if let Some(projection) = projection.as_mut().filter(|_| archived.is_some()) {
                        let at = match boundary {
                            ChatBoundary::Enter(_, at) | ChatBoundary::Leave(at) => at,
                        };
                        projection.advance(self, at, !fields.authored())?;
                    }
                    fields.boundary(self, boundary)
                }
            })();
            work.visits = self.budget.visits;
            result.map_err(|error| {
                field_error = Some(error);
                nacre_text::Error::Invalid("suite chat field admission")
            })
        };
        let result = if trace_source {
            tokenizer.render_chat_json_traced(json.as_bytes(), mode, &mut work, &mut report)
        } else {
            let mut rendered =
                |boundary, work: &mut RenderBudget| report(ChatTrace::Rendered(boundary), work);
            tokenizer.render_chat_json_metered(
                json.as_bytes(),
                mode,
                &mut work,
                comparisons.then_some(&mut rendered),
            )
        };
        self.budget.visits = work.visits;
        self.budget.bytes = work.copied;
        if let Some(error) = field_error {
            return Err(error);
        }
        let mut rendered = match result {
            Err(nacre_text::Error::RenderVisitLimit) => return Err(Error::Limit("suite visits")),
            Err(nacre_text::Error::RenderCopyLimit) => return Err(Error::Limit("suite bytes")),
            Err(nacre_text::Error::EncodingLimit) => {
                return Err(Error::Invalid("suite tokenizer IDs or bytes"));
            }
            result => result?,
        };
        let id_limit_error = if expected.is_some() {
            Error::Invalid("suite tokenizer IDs or bytes")
        } else {
            Error::Limit("suite IDs")
        };
        let mut actual = encode_checked(|| tokenizer.encode(&rendered), id_limit_error)?;
        require(
            rendered.len() == bytes && expected.is_none_or(|ids| ids == actual),
            "suite tokenizer dialogue",
        )?;
        require(
            tokenizer.matches_decoded_bytes(&actual, rendered.as_bytes())?,
            "suite dialogue bytes",
        )?;
        if expected.is_none() {
            self.budget
                .ids(actual.len() + usize::from(close_thinking))?;
        }
        if expected.is_none() && close_thinking {
            require(
                actual.ends_with(&GUARD_SUFFIX[..2]),
                "suite closed thinking suffix",
            )?;
            self.reserve(size_of::<u32>())?;
            actual
                .try_reserve_exact(1)
                .map_err(nacre_text::Error::Allocation)?;
            actual.push(THINK_CLOSE);
        }
        let tokens = ids.unwrap_or(&actual);
        rendered
            .try_reserve_exact(closing.len())
            .map_err(nacre_text::Error::Allocation)?;
        rendered.push_str(closing);
        require(
            archived.is_none_or(|text| text == rendered),
            "suite described Extract bytes",
        )?;
        if let Some(projection) = &mut projection {
            projection.advance(self, source_end, true)?;
        }
        let mut origin = Origin::Substance;
        if comparisons {
            fields.gap(self, total)?;
            if !fields.substantive {
                origin = Origin::Frame;
            }
            self.dialogue_fields(source, &rendered, tokens, fields.extents)?;
            if ids.is_none() {
                let part = Part {
                    kind: ComparisonKind::RawChoiceLabel,
                    ..Part::text_stream(&rendered, tokens, Provenance::Described(form), origin)
                };
                self.save_comparison(None, source, part)?;
            }
            if origin == Origin::Substance {
                self.encode_part(
                    source,
                    json,
                    ComparisonKind::RawDialogue,
                    Provenance::Described(form),
                )?;
            }
        }
        Ok((rendered, origin))
    }

    fn choice(
        &mut self,
        row: &Recipe<'a>,
        source: Hash,
        text: String,
        ids: &[u32],
    ) -> Result<String> {
        let [id] = ids else {
            return Err(Error::Invalid("suite choice ID"));
        };
        let symbolic = *id >= DECODED_VOCAB_SIZE;
        let (text, origin) = match row.render {
            Render::ChoiceLabel => {
                require(symbolic && !text.trim().is_empty(), "suite choice label")?;
                (text, Origin::Substance)
            }
            Render::GenericSyntax { .. } if symbolic => {
                require(!text.trim().is_empty(), "suite choice label")?;
                (text, Origin::Substance)
            }
            Render::Extract | Render::GenericSyntax { .. } if !symbolic => {
                require(
                    self.tokenizer.matches_decoded_bytes(ids, text.as_bytes())?,
                    "suite prefix bytes",
                )?;
                (text, Origin::Substance)
            }
            Render::Dialogue { .. } | Render::DescribedExtract { .. } if symbolic => {
                let (rendered, origin) = self.describe(row, source, &text, None, 0)?;
                require(!rendered.trim().is_empty(), "suite choice label")?;
                (rendered, origin)
            }
            _ => return Err(Error::Invalid("suite choice render")),
        };
        let fixed = !symbolic
            && matches!(
                trim_comparison_space(&text).as_bytes(),
                [b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9']
            );
        let reason = Self::syntax_reason(row).or(fixed.then_some("decoded fixed selector"));
        if matches!(row.render, Render::Extract | Render::ChoiceLabel) {
            self.save_source_row(*row, text.len(), reason.is_some())?;
        }
        let part = Part {
            kind: ComparisonKind::Choice,
            origin: if reason.is_some() {
                Origin::Frame
            } else {
                origin
            },
            ..Part::stream(&text, ids)
        };
        if self.output.comparisons.is_some() && matches!(row.render, Render::ChoiceLabel) {
            self.encode_part(
                source,
                &text,
                ComparisonKind::RawChoiceLabel,
                Provenance::Plain,
            )?;
        }
        self.record_part(source, part, reason)?;
        if self.output.comparisons.is_some() {
            self.adjacent = self.last_comparison();
            self.save_comparison(self.context, source, part)?;
        }
        Ok(text)
    }

    fn save_turn(&mut self, site: Site, source: Hash, part: Part<'_>) -> Result<()> {
        self.save_comparison(None, source, part)?;
        if matches!(site, Site::GradedReply(..) | Site::GuardReply(..)) {
            if let Some(adjacent) = self.adjacent {
                self.save_comparison(Some(adjacent), source, part)?;
            }
            self.save_comparison(self.context, source, part)?;
        }
        Ok(())
    }

    fn plain_turn(&mut self, site: Site, source: Hash, text: &str, ids: &[u32]) -> Result<()> {
        if matches!(site, Site::GuardReply(..)) {
            return self.plain_guard_reply(site, source, text, ids);
        }
        let origin = if text.is_empty() {
            Origin::Frame
        } else {
            Origin::Substance
        };
        self.save_turn(
            site,
            source,
            Part::text_stream(text, ids, Provenance::Plain, origin),
        )
    }

    fn plain_guard_reply(
        &mut self,
        site: Site,
        source: Hash,
        text: &str,
        ids: &[u32],
    ) -> Result<()> {
        // The Guard grammar supplies the response frame and next prompt.
        // The declaration applies to the single enclosed response payload.
        let payload = ids
            .strip_suffix(&GUARD_SUFFIX)
            .and_then(|ids| ids.strip_prefix(&[RESPONSE_OPEN]))
            .and_then(|ids| ids.strip_suffix(&[RESPONSE_CLOSE]))
            .ok_or(Error::Invalid("suite guard response framing"))?;
        let start = marker(RESPONSE_OPEN).len();
        let end = text.len() - marker(RESPONSE_CLOSE).len() - self.decoded_width(&GUARD_SUFFIX)?;
        let response_end = end + marker(RESPONSE_CLOSE).len();
        let mut fields = ChatExtents::default();
        fields.boundary(self, ChatBoundary::Enter(ChatField::Response, 0))?;
        fields.boundary(self, ChatBoundary::Enter(ChatField::ReplyPayload, start))?;
        fields.boundary(self, ChatBoundary::Leave(end))?;
        fields.boundary(self, ChatBoundary::Leave(response_end))?;
        fields.gap(self, text.len())?;
        self.dialogue_fields(source, text, ids, fields.extents)?;
        let origin = if payload.is_empty() {
            Origin::Frame
        } else {
            Origin::Substance
        };
        self.save_turn(
            site,
            source,
            Part {
                origin,
                ..Part::stream(text, ids)
            },
        )
    }

    fn decoded_width(&mut self, ids: &[u32]) -> Result<usize> {
        self.budget.visit(ids.len())?;
        ids.iter().try_fold(0, |bytes, &id| {
            checked_sum([bytes, self.tokenizer.decoded_token_len(id)?])
        })
    }

    fn dialogue_fields(
        &mut self,
        source: Hash,
        rendered: &str,
        ids: &[u32],
        fields: Vec<ChatExtent>,
    ) -> Result<()> {
        let count = checked_sum([ids.len(), 1])?;
        self.budget.visit(count)?;
        self.reserve(
            count
                .checked_mul(size_of::<usize>())
                .ok_or(Error::Limit("suite retained bytes"))?,
        )?;
        let mut boundaries = Vec::new();
        boundaries
            .try_reserve_exact(count)
            .map_err(nacre_text::Error::Allocation)?;
        boundaries.push(0);
        let mut end = 0;
        for &id in ids {
            end = checked_sum([end, self.tokenizer.decoded_token_len(id)?])?;
            boundaries.push(end);
        }
        require(end == rendered.len(), "suite field extent")?;
        for (ordinal, field) in fields.into_iter().enumerate() {
            self.budget.visit(2 * (count.ilog2() as usize + 1))?;
            let start = boundaries.partition_point(|&offset| offset <= field.bytes.start) - 1;
            let end = boundaries.partition_point(|&offset| offset < field.bytes.end);
            let tokens = if field.bytes.is_empty() {
                start..start
            } else {
                start..end
            };
            let origin = field.origin;
            let kind = field.kind;
            let text = &rendered[field.bytes.clone()];
            let form = match kind {
                ComparisonKind::Call => ComparisonForm::CallBody,
                ComparisonKind::StoppedCall => ComparisonForm::Complete,
                _ => ComparisonForm::Subspan,
            };
            let shingle = !field.has_blocks
                && matches!(
                    kind,
                    ComparisonKind::Message
                        | ComparisonKind::ContentBlock
                        | ComparisonKind::Reasoning
                        | ComparisonKind::ToolDefinition
                        | ComparisonKind::CallName
                        | ComparisonKind::ArgumentKey
                        | ComparisonKind::ArgumentValue
                        | ComparisonKind::ReplyPayload
                );
            let part = Part {
                form,
                origin,
                shingle: shingle && origin == Origin::Substance,
                ..Part::field(text, &ids[tokens.clone()], kind)
            };
            let extent = ComparisonExtent {
                ordinal,
                parent: field.parent,
                tokens: ExtentTokens::Committed {
                    range: tokens,
                    straddles_start: !field.bytes.is_empty()
                        && boundaries[start] != field.bytes.start,
                    straddles_end: !field.bytes.is_empty() && boundaries[end] != field.bytes.end,
                },
                bytes: field.bytes,
            };
            self.save_extent(source, part, extent.clone())?;
            if origin == Origin::Substance {
                let retained = self.retained;
                let tokens = self.encode_independent(text)?;
                self.save_extent(
                    source,
                    Part {
                        ids: &tokens,
                        ..part
                    },
                    ComparisonExtent {
                        tokens: ExtentTokens::Independent,
                        ..extent
                    },
                )?;
                self.retained = retained;
            }
        }
        Ok(())
    }

    fn save_extent(
        &mut self,
        source: Hash,
        part: Part<'_>,
        extent: ComparisonExtent,
    ) -> Result<()> {
        self.save_comparison(None, source, part)?;
        let comparison = self
            .output
            .comparisons
            .as_mut()
            .expect("comparison enabled")
            .last_mut()
            .expect("comparison just saved");
        if extent.tokens.straddles() {
            comparison.shingle_range = None;
        }
        comparison.extent = Some(extent);
        if part.kind == ComparisonKind::StoppedCall {
            comparison.ending = Some(OBSERVATION);
        }
        Ok(())
    }

    fn encode_part(
        &mut self,
        source: Hash,
        text: &str,
        kind: ComparisonKind,
        provenance: Provenance,
    ) -> Result<()> {
        let retained = self.retained;
        let ids = self.encode_independent(text)?;
        self.save_comparison(
            None,
            source,
            Part {
                kind,
                ..Part::text_stream(text, &ids, provenance, Origin::Substance)
            },
        )?;
        self.retained = retained;
        Ok(())
    }

    fn encode_independent(&mut self, text: &str) -> Result<Vec<u32>> {
        let limit = self.budget.ids;
        let bound = limit.min(text.len());
        self.budget.bytes(text.len())?;
        self.admit_encoder(text.len(), None)?;
        self.reserve(
            bound
                .checked_mul(size_of::<u32>())
                .ok_or(Error::Limit("suite retained bytes"))?,
        )?;
        let tokenizer = self.tokenizer.with_encoding_limits(text.len(), bound);
        let ids = encode_checked(|| tokenizer.encode(text), Error::Limit("suite IDs"))?;
        self.budget.ids(ids.len())?;
        Ok(ids)
    }

    fn call_comparisons(
        &mut self,
        source: Hash,
        text: &str,
        ids: &[u32],
        fields: &[(usize, usize)],
    ) -> Result<()> {
        let mut extents = ChatExtents::default();
        extents.boundary(self, ChatBoundary::Enter(ChatField::StoppedCall, 0))?;
        extents.boundary(self, ChatBoundary::Enter(ChatField::Call, 0))?;
        let (mut byte, mut id) = (0, 0);
        let mut kind = ChatField::CallName;
        for &(bytes, count) in fields {
            let frame_count = if kind == ChatField::ArgumentValue {
                2
            } else {
                1
            };
            byte += self.decoded_width(&ids[id..id + frame_count])?;
            id += frame_count;
            extents.boundary(self, ChatBoundary::Enter(kind, byte))?;
            byte += bytes;
            id += count;
            extents.boundary(self, ChatBoundary::Leave(byte))?;
            if kind == ChatField::ArgumentValue {
                byte += marker(ids[id]).len();
                id += 1;
            }
            kind = if kind == ChatField::ArgumentKey {
                ChatField::ArgumentValue
            } else {
                ChatField::ArgumentKey
            };
        }
        let body_end = text.len() - marker(OBSERVATION).len();
        extents.boundary(self, ChatBoundary::Leave(body_end))?;
        extents.boundary(self, ChatBoundary::Leave(text.len()))?;
        let stopped = self
            .output
            .comparisons
            .as_ref()
            .map(|entries| entries.len());
        self.dialogue_fields(source, text, ids, extents.extents)?;
        self.adjacent = stopped;
        let part = Part::stream(&text[..body_end], &ids[..ids.len() - 1]);
        self.save_comparison(self.context, source, part)?;
        self.save_comparison(
            self.context,
            source,
            Part {
                ending: Some(OBSERVATION),
                ..part
            },
        )
    }

    fn last_comparison(&self) -> Option<usize> {
        self.output.comparisons.as_ref()?.len().checked_sub(1)
    }

    fn save_comparison(
        &mut self,
        context: Option<usize>,
        source: Hash,
        part: Part<'_>,
    ) -> Result<()> {
        let streams = self
            .output
            .comparisons
            .as_ref()
            .expect("comparison enabled");
        let prior = context.map(|index| &streams[index]);
        let source = prior.map_or(source, |one| one.source);
        let substantive =
            part.origin == Origin::Substance || prior.is_some_and(|one| one.substantive);
        let prior_ids = prior.map_or(0, |one| one.rendered_ids.len());
        let prior_bytes = prior.map_or(0, |one| one.rendered.len());
        let ending = part.ending.map_or("", marker);
        let len = checked_sum([prior_bytes, part.text.len(), ending.len()])?;
        let id_count = checked_sum([
            prior_ids,
            part.ids.len(),
            usize::from(part.ending.is_some()),
        ])?;
        let shingle_range = (context.is_none()
            && part.ending.is_none()
            && part.shingle
            && part.ids.len() >= SHINGLE_WIDTH)
            .then_some(0..part.ids.len());
        let retained = checked_sum([
            size_of::<Comparison>(),
            len,
            id_count
                .checked_mul(size_of::<u32>())
                .ok_or(Error::Limit("suite retained bytes"))?,
        ])?;
        self.budget.bytes(len)?;
        self.budget.ids(id_count)?;
        self.reserve(retained)?;
        self.retained -= retained;
        self.comparison_bytes = checked_sum([self.comparison_bytes, retained])?;
        let mut rendered = String::new();
        let mut ids = Vec::new();
        let streams = self
            .output
            .comparisons
            .as_mut()
            .expect("comparison enabled");
        let allocation =
            |error: std::collections::TryReserveError| Error::Storage(error.to_string());
        streams.try_reserve_exact(1).map_err(allocation)?;
        rendered.try_reserve_exact(len).map_err(allocation)?;
        ids.try_reserve_exact(id_count).map_err(allocation)?;
        if let Some(index) = context {
            rendered.push_str(&streams[index].rendered);
            ids.extend_from_slice(&streams[index].rendered_ids);
        }
        rendered.push_str(part.text);
        rendered.push_str(ending);
        ids.extend_from_slice(part.ids);
        ids.extend(part.ending);
        streams.push(Comparison {
            extent: None,
            source,
            rendered,
            rendered_ids: ids,
            shingle_range,
            form: if substantive {
                part.form
            } else {
                ComparisonForm::ContextOnly
            },
            site: self.site.expect("suite comparison site"),
            child: None,
            kind: part.kind,
            origin: part.origin,
            context: context.map(|_| ComparisonContext {
                bytes: prior_bytes,
                ids: prior_ids,
            }),
            ending: part.ending,
            substantive,
        });
        Ok(())
    }

    fn admit_encoder(&mut self, bytes: usize, dialogue: Option<usize>) -> Result<()> {
        self.reserve(
            Tokenizer::encoding_scratch_bytes(bytes, dialogue)
                .ok_or(Error::Limit("suite encoding scratch"))?,
        )
    }

    fn text(&mut self, site: Site, ids: &[u32]) -> Result<String> {
        let row = self.take(site)?;
        require(row.exact_stop.is_none(), "suite unexpected Exact stop")?;
        self.replay(row, ids)
    }

    fn graded_child(&mut self, site: Site, ids: &[u32], pieces: [&str; 3]) -> Result<String> {
        let row = self.take(site)?;
        require(row.exact_stop.is_none(), "suite unexpected Exact stop")?;
        require(
            matches!(row.render, Render::Extract),
            "suite dialogue placement",
        )?;
        self.budget.ids(ids.len())?;
        let (text, _) = self.extract(row)?;
        let remaining = pieces
            .into_iter()
            .try_fold(text.as_str(), |rest, piece| rest.strip_prefix(piece));
        require(remaining == Some(""), "suite prefix bytes")?;
        if let Some(entries) = &mut self.output.comparisons {
            let comparison = entries
                .last_mut()
                .ok_or(Error::Invalid("suite missing child context"))?;
            comparison.child = Some(site);
        }
        Ok(text)
    }

    fn graded(
        &mut self,
        scenario: &Scenario,
        at: (usize, usize),
        path: GradedPath<'_>,
        seen: &mut [bool; 32],
        total: &mut usize,
    ) -> Result<()> {
        let (index, node) = at;
        let site = Site::GradedPrefix(index, node);
        self.site = Some(site);
        let current = scenario
            .nodes
            .as_slice()
            .get(node)
            .ok_or(Error::Invalid("suite graded node"))?;
        require(!seen[node] && path.depth <= 4, "suite graded tree shape")?;
        seen[node] = true;
        *total = checked_sum([*total, path.ids.len()])?;
        require(
            !path.ids.is_empty() && *total <= 256,
            "suite graded aggregate prefix IDs",
        )?;
        let retained = self.retained;
        let prefix = if let Some(pieces) = path.assembled {
            self.graded_child(site, path.ids, pieces)?
        } else {
            let prefix = self.text(site, path.ids)?;
            self.reserve(prefix.len())?;
            prefix
        };
        let context = self.last_comparison();
        let prefix_retained = self.retained;
        for (ordinal, choice) in current.options.as_slice().iter().enumerate() {
            self.site = Some(Site::Choice(index, node, ordinal));
            require(choice.token < VOCAB_SIZE, "suite graded choice ID")?;
            self.context = context;
            self.adjacent = None;
            let label = self.text(Site::Choice(index, node, ordinal), &[choice.token])?;
            let reply = choice.reply.as_slice();
            if choice.next == TERMINAL {
                require(reply.is_empty(), "suite terminal graded reply")?;
                continue;
            }
            self.reserve(label.len())?;
            let child = usize::from(choice.next);
            require(child > node, "suite graded child order")?;
            self.context = self.last_comparison();
            let reply_text = self.text(Site::GradedReply(index, node, ordinal), reply)?;
            self.reserve(reply_text.len())?;
            let child_prefix = self.extend(path.ids, &[choice.token], reply)?;
            self.graded(
                scenario,
                (index, child),
                GradedPath {
                    ids: &child_prefix,
                    assembled: Some([&prefix, &label, &reply_text]),
                    depth: path.depth + 1,
                },
                seen,
                total,
            )?;
            self.retained = prefix_retained;
        }
        self.retained = retained;
        Ok(())
    }

    fn extend(&mut self, history: &[u32], output: &[u32], reply: &[u32]) -> Result<Vec<u32>> {
        let count = checked_sum([history.len(), output.len(), reply.len()])?;
        self.budget.ids(count)?;
        self.reserve(
            count
                .checked_mul(size_of::<u32>())
                .ok_or(Error::Limit("suite retained bytes"))?,
        )?;
        let mut next = Vec::with_capacity(count);
        next.extend_from_slice(history);
        next.extend_from_slice(output);
        next.extend_from_slice(reply);
        Ok(next)
    }

    fn guard(&mut self, kind: u8, guard: &Guard) -> Result<()> {
        self.site = Some(Site::GuardPrompt(0));
        let prompt = guard.prompt.as_slice();
        self.budget.ids(prompt.len())?;
        guard_input(prompt)?;
        require(prompt.ends_with(&GUARD_SUFFIX), "suite guard prompt suffix")?;
        let prompt_bytes = self.text(Site::GuardPrompt(0), prompt)?.len();
        self.context = self.last_comparison();
        self.stage.add(prompt_bytes, prompt_bytes)?;
        match &guard.check {
            Check::Exact(answers) => {
                require(!answers.as_slice().is_empty(), "suite empty Exact answers")?;
                for (index, answer) in answers.as_slice().iter().enumerate() {
                    let row = self.take(Site::Exact(index))?;
                    let stop = row
                        .exact_stop
                        .ok_or(Error::Invalid("suite missing Exact stop"))?;
                    let mut output = [0; MAX_GUARD_OUTPUT_IDS];
                    let count = answer.as_slice().len();
                    output[..count].copy_from_slice(answer.as_slice());
                    output[count] = stop;
                    let ids = &output[..=count];
                    self.witness(ids, guard.minimum, MAX_GUARD_OUTPUT_IDS, |walk| {
                        let answer = walk.answer(row, ids)?;
                        walk.stage.add(answer.len(), answer.len())?;
                        if kind == 17 {
                            // The owner applies the loop rule and decodes the answer again.
                            let bytes = answer.len();
                            drop(answer);
                            let mut next = *walk.budget;
                            next.bytes(bytes)?;
                            next.ids(checked_sum([prompt.len(), ids.len()])?)?;
                            walk.reserve(size_of_val(prompt) + size_of_val(ids))?;
                            *walk.budget = next;
                            require(
                                guard
                                    .evaluate_diagnostics(kind, walk.tokenizer, |_, _, _| {
                                        Ok::<_, Error>(ids.to_vec())
                                    })?
                                    .passed(),
                                "suite Exact feasibility",
                            )?;
                        }
                        Ok(())
                    })?;
                }
            }
            Check::Target(target) => {
                let ids = target.reference.output.as_slice();
                let row = self.take(Site::Object)?;
                require(row.exact_stop.is_none(), "suite unexpected Exact stop")?;
                self.witness(ids, guard.minimum, MAX_GUARD_OUTPUT_IDS, |walk| {
                    let answer = walk.answer(row, ids)?;
                    walk.stage.add(answer.len(), 4 * MAX_GUARD_BYTES)?;
                    let parsed = parse_guard_object(answer.as_bytes())?;
                    match_fields(target.object.as_slice(), &parsed)
                })?;
            }
            Check::Tool(task) => {
                let mut seen = [false; 32];
                let won = self.tool(
                    task,
                    0,
                    ToolPath {
                        history: prompt,
                        history_bytes: prompt_bytes,
                        stage_path_bytes: 0,
                        current: task.state.initial.as_slice(),
                        inputs: prompt.len(),
                        outputs: 0,
                        depth: 1,
                    },
                    guard.minimum,
                    kind,
                    &mut seen,
                )?;
                require(won, "suite unsatisfiable tool task")?;
                require(
                    seen[..task.turns.as_slice().len()].iter().all(|&one| one),
                    "suite unreachable tool node",
                )?;
            }
        }
        Ok(())
    }

    fn answer(&mut self, row: Recipe<'a>, ids: &[u32]) -> Result<String> {
        self.budget.ids(ids.len())?;
        let (mut text, source) = self.extract(row)?;
        let body = &ids[..ids.len() - 1];
        let reason = Self::syntax_reason(&row);
        let mut origin = if reason.is_some() {
            Origin::Frame
        } else {
            Origin::Substance
        };
        let mut stopped_suffix = 0;
        if !matches!(row.render, Render::Dialogue { .. }) {
            require(
                self.tokenizer.matches_decoded_bytes(ids, text.as_bytes())?,
                "suite prefix bytes",
            )?;
            let stop = ids[ids.len() - 1];
            require(matches!(stop, END_OF_TEXT | USER), "suite answer stop")?;
            stopped_suffix = marker(stop).len();
        }
        match row.render {
            Render::Extract | Render::GenericSyntax { .. } => {
                text.truncate(text.len() - stopped_suffix);
            }
            Render::Dialogue { .. } | Render::DescribedExtract { .. } => {
                (text, origin) = self.describe(&row, source, &text, Some(body), stopped_suffix)?;
            }
            Render::ChoiceLabel => return Err(Error::Invalid("suite answer render")),
        }
        // The owner checks the stop, the body ID count and the byte limit.
        let answer = decode_guard_answer_with_decoder(ids, MAX_GUARD_OUTPUT_IDS, |_, limit| {
            if text.len() > limit {
                return Err(nacre_text::Error::Invalid("decoded span byte budget"));
            }
            Ok(std::mem::take(&mut text))
        })?;
        let part = Part::text_stream(&answer, body, row.render.provenance(), origin);
        for ending in [None, Some(END_OF_TEXT), Some(USER)] {
            let output = Part { ending, ..part };
            let reason = reason.filter(|_| ending == ids.last().copied());
            self.record_part(source, output, reason)?;
            if self.output.comparisons.is_some() {
                self.save_comparison(self.context, source, output)?;
            }
        }
        Ok(answer)
    }

    fn syntax_reason(row: &Recipe<'a>) -> Option<&'a str> {
        match row.render {
            Render::GenericSyntax { reason } => Some(reason),
            _ => None,
        }
    }

    fn record_part(&mut self, source: Hash, part: Part<'_>, reason: Option<&str>) -> Result<()> {
        if let Some(reason) = reason
            && self.output.rows.is_some()
        {
            self.exempt_part(self.site.expect("suite exemption site"), part, reason)?;
        }
        if self.output.comparisons.is_some() {
            self.save_comparison(None, source, part)?;
        }
        Ok(())
    }

    fn exempt_part(&mut self, site: Site, part: Part<'_>, reason: &str) -> Result<()> {
        let suffix = part.ending.map_or("", marker);
        let bytes = checked_sum([part.text.len(), suffix.len()])?;
        let ids = checked_sum([part.ids.len(), usize::from(part.ending.is_some())])?;
        self.budget.bytes(checked_sum([bytes, reason.len()])?)?;
        self.budget.ids(ids)?;
        let retained = checked_sum([
            size_of::<Exemption>(),
            bytes,
            ids.checked_mul(size_of::<u32>())
                .ok_or(Error::Limit("suite retained bytes"))?,
            reason.len(),
        ])?;
        self.reserve(retained)?;
        self.retained -= retained;
        self.comparison_bytes = checked_sum([self.comparison_bytes, retained])?;
        let rows = self.output.rows.as_mut().expect("review list enabled");
        let exemptions = &mut rows.exemptions;
        let allocation =
            |error: std::collections::TryReserveError| Error::Storage(error.to_string());
        exemptions.try_reserve_exact(1).map_err(allocation)?;
        let mut copy = String::new();
        copy.try_reserve_exact(bytes).map_err(allocation)?;
        copy.push_str(part.text);
        copy.push_str(suffix);
        let mut committed = Vec::new();
        committed.try_reserve_exact(ids).map_err(allocation)?;
        committed.extend_from_slice(part.ids);
        committed.extend(part.ending);
        let mut rationale = String::new();
        rationale
            .try_reserve_exact(reason.len())
            .map_err(allocation)?;
        rationale.push_str(reason);
        exemptions.push(Exemption {
            pin: rows.pin,
            problem: self.review.problem,
            site,
            text: copy,
            ids: committed,
            reason: rationale,
        });
        Ok(())
    }

    fn witness<T>(
        &mut self,
        ids: &[u32],
        minimum: u8,
        remaining: usize,
        check: impl FnOnce(&mut Self) -> Result<T>,
    ) -> Result<T> {
        require(ids.len() > usize::from(minimum), "suite reference minimum")?;
        require(ids.len() <= remaining, "suite reference output allowance")?;
        self.budget.ids(ids.len())?;
        // Reserve the bounded decoded turn and parsed ASCII field storage.
        let retained = self.retained;
        self.reserve(4 * MAX_GUARD_BYTES)?;
        let result = check(self);
        self.retained = retained;
        result
    }

    fn tool(
        &mut self,
        task: &ToolTask,
        node: usize,
        path: ToolPath<'_>,
        minimum: u8,
        kind: u8,
        seen: &mut [bool; 32],
    ) -> Result<bool> {
        self.site = Some(Site::GuardPrompt(node));
        let turn = task
            .turns
            .as_slice()
            .get(node)
            .ok_or(Error::Invalid("suite tool node"))?;
        require(
            !seen[node] && path.depth <= if kind == 19 { 1 } else { 4 },
            "suite tool tree shape",
        )?;
        seen[node] = true;
        if node != 0 {
            self.text(Site::GuardPrompt(node), path.history)?;
        }
        let context = self.last_comparison();
        require(!turn.edges.as_slice().is_empty(), "suite empty tool node")?;
        let mut success = false;
        for (ordinal, edge) in turn.edges.as_slice().iter().enumerate() {
            let ids = edge.reference.output.as_slice();
            let remaining = MAX_GUARD_OUTPUT_IDS - path.outputs;
            self.site = Some(Site::Call(node, ordinal));
            let retained = self.retained;
            // Each function and its field strings are bounded by the owner
            // codec. Allow one tree entry plus the owned key per field.
            self.reserve(256 + edge.call.args.as_slice().len() * 256)?;
            let functions = [FunctionSpec {
                name: edge.call.name.as_str().to_owned(),
                arguments: edge
                    .call
                    .args
                    .as_slice()
                    .iter()
                    .map(|field| {
                        let kind = match field.value {
                            Value::String(_) => ArgumentKind::String,
                            Value::Integer(_) => ArgumentKind::Integer,
                            Value::Boolean(_) => ArgumentKind::Boolean,
                        };
                        (
                            field.key.as_str().to_owned(),
                            ArgumentSpec {
                                kind,
                                required: true,
                            },
                        )
                    })
                    .collect(),
            }];
            let generated_bytes = self.witness(ids, minimum, remaining, |walk| {
                walk.context = context;
                walk.adjacent = None;
                let row = walk.take(Site::Call(node, ordinal))?;
                require(row.exact_stop.is_none(), "suite unexpected Exact stop")?;
                require(matches!(row.render, Render::Extract), "suite call render")?;
                walk.budget.ids(ids.len())?;
                let (text, source) = walk.extract(row)?;
                require(
                    walk.tokenizer.matches_decoded_bytes(ids, text.as_bytes())?,
                    "suite prefix bytes",
                )?;
                let bytes = text.len();
                // The parser decodes disjoint payload spans, bounded by
                // both the verified full frame and the per-turn byte limit.
                let decoded = bytes.min(MAX_GUARD_BYTES);
                walk.budget.bytes(decoded)?;
                walk.stage.add(
                    decoded,
                    checked_sum([path.stage_path_bytes, 4 * MAX_GUARD_BYTES])?,
                )?;
                let mut fields = [(0, 0); MAX_GUARD_OUTPUT_IDS];
                let mut field_count = 0;
                let parsed = parse_simulated_call_with_decoder(
                    ids,
                    &functions,
                    remaining,
                    |field, limit| {
                        let value = walk.tokenizer.decode_bounded(field, limit)?;
                        fields[field_count] = (value.len(), field.len());
                        field_count += 1;
                        Ok(value)
                    },
                )?;
                require(parsed.name == edge.call.name.as_str(), "suite call name")?;
                match_fields(edge.call.args.as_slice(), &parsed.arguments)?;
                if walk.output.comparisons.is_some() {
                    walk.call_comparisons(source, &text, ids, &fields[..field_count])?;
                }
                Ok(bytes)
            })?;

            self.reserve(size_of_val(path.current))?;
            let after = edge.action.apply(&task.state, path.current)?;
            let reply = edge.reply.as_slice();
            if edge.next == TERMINAL {
                require(reply.is_empty(), "suite terminal tool reply")?;
                let won = after.as_deref() == Some(task.state.goal.as_slice());
                require(
                    !won || kind != 20 || path.depth >= 3,
                    "suite tool success depth",
                )?;
                success |= won;
                self.retained = retained;
                continue;
            }
            self.site = Some(Site::GuardReply(node, ordinal));
            let child = usize::from(edge.next);
            require(child > node, "suite tool child order")?;
            require(
                ids.len() < remaining,
                "suite tool continuation output allowance",
            )?;
            let inputs = checked_sum([path.inputs, reply.len()])?;
            require(inputs <= 256, "suite guard path input IDs")?;
            self.budget.ids(reply.len())?;
            guard_input(reply)?;
            require(reply.ends_with(&GUARD_SUFFIX), "suite guard reply suffix")?;
            let current = after.ok_or(Error::Invalid("suite failed tool continuation"))?;
            self.context = self.last_comparison();
            let reply_bytes = self.text(Site::GuardReply(node, ordinal), reply)?.len();
            let count = checked_sum([path.history.len(), ids.len(), reply.len()])?;
            self.budget.ids(count)?;
            self.reserve(count * size_of::<u32>())?;
            let mut history = Vec::with_capacity(count);
            history.extend_from_slice(path.history);
            let history_bytes = checked_sum([path.history_bytes, generated_bytes, reply_bytes])?;
            // The continuation helper re-parses the call, decodes the
            // full history and decodes the response within the reply.
            let mut next = *self.budget;
            let continuation = checked_sum([
                generated_bytes.min(MAX_GUARD_BYTES),
                path.history_bytes,
                reply_bytes,
            ])?;
            next.bytes(continuation)?;
            let decode_scratch =
                checked_sum([4 * MAX_GUARD_BYTES, path.history_bytes, reply_bytes])?;
            // Staging clones history and can grow it twice while the parent
            // path is live. Include spare capacity and the old allocation.
            let stage_path_bytes = checked_sum([
                path.stage_path_bytes,
                3 * count * size_of::<u32>(),
                size_of_val(path.current),
            ])?;
            self.stage.add(
                continuation,
                checked_sum([stage_path_bytes, decode_scratch])?,
            )?;
            self.reserve(decode_scratch)?;
            *self.budget = next;
            // The tokenizer checks framing and appends the original output and
            // stop once.
            nacre_text::append_guard_reply(self.tokenizer, &mut history, ids, reply, &functions)?;
            self.retained -= decode_scratch;
            success |= self.tool(
                task,
                child,
                ToolPath {
                    history: &history,
                    history_bytes,
                    stage_path_bytes,
                    current: &current,
                    inputs,
                    outputs: path.outputs + ids.len(),
                    depth: path.depth + 1,
                },
                minimum,
                kind,
                seen,
            )?;
            self.retained = retained;
        }
        Ok(success)
    }
}

// Translate ordered ranges in the assembled text through each part. Joins
// advance the assembled offset without contributing any original bytes.
struct SourceProjection<'a> {
    parts: Reader<'a>,
    part: Option<(Span<'a>, Range<usize>)>,
    next: usize,
    at: usize,
}

impl<'a> SourceProjection<'a> {
    fn new(parts: &'a [u8]) -> Self {
        Self {
            parts: Reader::new(parts),
            part: None,
            next: 0,
            at: 0,
        }
    }

    fn advance(&mut self, walk: &mut Walk<'_, '_>, end: usize, fixed: bool) -> Result<()> {
        self.project(walk, end, Some(fixed))
    }

    fn skip(&mut self, walk: &mut Walk<'_, '_>, end: usize) -> Result<()> {
        self.project(walk, end, None)
    }

    fn project(&mut self, walk: &mut Walk<'_, '_>, end: usize, fixed: Option<bool>) -> Result<()> {
        while self.at < end {
            if self.part.is_none() {
                walk.budget.visit(1)?;
                let part = read_span(&mut self.parts)?;
                let start = checked_sum([self.next, part.join.len()])?;
                self.next = checked_sum([start, part.range.len()])?;
                self.part = Some((part, start..self.next));
            }
            let (part, joined) = self.part.as_ref().expect("current part");
            let start = self.at.max(joined.start);
            let stop = end.min(joined.end);
            if start < stop
                && let Some(fixed) = fixed
            {
                let offset = part.range.start;
                walk.save_source_span(
                    part.source,
                    offset + (start - joined.start)..offset + (stop - joined.start),
                    fixed,
                )?;
            }
            self.at = stop;
            if self.at == joined.end {
                self.part = None;
            }
        }
        Ok(())
    }
}

#[derive(Default)]
struct ChatExtents {
    extents: Vec<ChatExtent>,
    parent: Option<usize>,
    at: usize,
    substantive: bool,
}

struct ChatExtent {
    kind: ComparisonKind,
    has_blocks: bool,
    bytes: Range<usize>,
    parent: Option<usize>,
    origin: Origin,
}

impl ChatExtents {
    fn authored(&self) -> bool {
        self.parent.is_some_and(|index| {
            matches!(
                self.extents[index].kind,
                ComparisonKind::Message
                    | ComparisonKind::ContentBlock
                    | ComparisonKind::Reasoning
                    | ComparisonKind::ToolDefinition
                    | ComparisonKind::CallName
                    | ComparisonKind::ArgumentKey
                    | ComparisonKind::ArgumentValue
                    | ComparisonKind::ReplyPayload
            )
        })
    }

    fn push(&mut self, walk: &mut Walk<'_, '_>, extent: ChatExtent) -> Result<()> {
        walk.budget.visit(1)?;
        walk.reserve(size_of::<ChatExtent>())?;
        self.extents
            .try_reserve_exact(1)
            .map_err(nacre_text::Error::Allocation)?;
        self.extents.push(extent);
        Ok(())
    }

    fn gap(&mut self, walk: &mut Walk<'_, '_>, end: usize) -> Result<()> {
        if self.at < end
            && self.parent.is_none_or(|index| {
                matches!(
                    self.extents[index].kind,
                    ComparisonKind::MessageFrame
                        | ComparisonKind::Call
                        | ComparisonKind::StoppedCall
                        | ComparisonKind::Response
                        | ComparisonKind::ReplyDefinitions
                )
            })
        {
            self.push(
                walk,
                ChatExtent {
                    kind: ComparisonKind::Frame,
                    has_blocks: false,
                    bytes: self.at..end,
                    parent: self.parent,
                    origin: Origin::Frame,
                },
            )?;
        }
        self.at = end;
        Ok(())
    }

    fn boundary(&mut self, walk: &mut Walk<'_, '_>, boundary: ChatBoundary) -> Result<()> {
        use ComparisonKind as Kind;
        let at = match boundary {
            ChatBoundary::Enter(_, at) | ChatBoundary::Leave(at) => at,
        };
        self.gap(walk, at)?;
        match boundary {
            ChatBoundary::Enter(field, start) => {
                let (kind, origin) = match field {
                    ChatField::MessageFrame => (Kind::MessageFrame, Origin::Frame),
                    ChatField::Message => (Kind::Message, Origin::Substance),
                    ChatField::ContentBlock => (Kind::ContentBlock, Origin::Substance),
                    ChatField::Reasoning => (Kind::Reasoning, Origin::Substance),
                    ChatField::ToolDefinition => (Kind::ToolDefinition, Origin::Substance),
                    ChatField::Call => (Kind::Call, Origin::Frame),
                    ChatField::StoppedCall => (Kind::StoppedCall, Origin::Frame),
                    ChatField::Response => (Kind::Response, Origin::Frame),
                    ChatField::CallName => (Kind::CallName, Origin::Substance),
                    ChatField::ArgumentKey => (Kind::ArgumentKey, Origin::Substance),
                    ChatField::ArgumentValue => (Kind::ArgumentValue, Origin::Substance),
                    ChatField::ReplyPayload => (Kind::ReplyPayload, Origin::Substance),
                    ChatField::ReplyDefinitions => (Kind::ReplyDefinitions, Origin::Frame),
                    ChatField::Instruction => (Kind::Instruction, Origin::Instruction),
                };
                if field == ChatField::ContentBlock
                    && let Some(parent) = self.parent
                {
                    self.extents[parent].has_blocks = true;
                }
                let index = self.extents.len();
                self.push(
                    walk,
                    ChatExtent {
                        kind,
                        has_blocks: false,
                        bytes: start..start,
                        parent: self.parent,
                        origin,
                    },
                )?;
                self.parent = Some(index);
            }
            ChatBoundary::Leave(end) => {
                walk.budget.visit(1)?;
                let index = self.parent.ok_or(Error::Invalid("suite field nesting"))?;
                let extent = &mut self.extents[index];
                // Directly written leaf text belongs to this field, not to
                // an extra frame for the same bytes.
                extent.bytes.end = end;
                self.parent = extent.parent;
                if extent.bytes.is_empty() && extent.origin == Origin::Substance {
                    extent.origin = Origin::Frame;
                }
                if extent.origin == Origin::Substance {
                    self.substantive = true;
                    if let Some(parent) = self.parent {
                        self.extents[parent].origin = Origin::Substance;
                    }
                }
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
struct ToolPath<'a> {
    history: &'a [u32],
    history_bytes: usize,
    stage_path_bytes: usize,
    current: &'a [i32],
    inputs: usize,
    outputs: usize,
    depth: usize,
}

fn guard_input(ids: &[u32]) -> Result<()> {
    if let Some(&id) = ids.iter().find(|&&id| id >= DECODED_VOCAB_SIZE) {
        return Err(nacre_text::Error::UndecodableId(id).into());
    }
    Ok(())
}

fn match_fields(fields: &[Field], actual: &BTreeMap<String, JsonValue>) -> Result<()> {
    require(
        fields.len() == actual.len()
            && fields.iter().zip(actual).all(|(field, (key, value))| {
                field.key.as_str() == key
                    && match (&field.value, value) {
                        (Value::String(expected), JsonValue::String(text)) => {
                            expected.as_str() == text
                        }
                        (Value::Integer(expected), JsonValue::Number(number)) => {
                            number.as_i64() == Some(i64::from(*expected))
                        }
                        (Value::Boolean(expected), JsonValue::Bool(boolean)) => expected == boolean,
                        _ => false,
                    }
            }),
        "suite typed witness value",
    )
}

fn encode_checked<T>(
    encode: impl FnOnce() -> nacre_text::Result<T>,
    ids_limit: Error,
) -> Result<T> {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(encode)) {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(nacre_text::Error::EncodingIdsLimit)) => Err(ids_limit),
        Ok(Err(nacre_text::Error::EncodingLimit)) => {
            Err(Error::Invalid("suite tokenizer IDs or bytes"))
        }
        Ok(Err(error)) => Err(error.into()),
        Err(_) => Err(Error::Invalid("suite tokenizer encoder failure")),
    }
}

/// Run policy-0 staging through the target Problem. Stop at a fixture
/// allowance boundary on the first subsequent Problem key.
#[cfg(test)]
pub(crate) fn stage_one(tokenizer: &Tokenizer, problem: &Problem) -> Result<()> {
    use nacre_exam::{Bucket, Catalog, CatalogPins, Entry, Pool, QUOTAS, Shard, Suites};
    use nacre_text::TOKENIZER_ID;

    fn put(archive: &mut Archive, kind: ObjectKind, object: &impl Encode) -> nacre_codec::Hash {
        let wire = object.encode_to_vec();
        let key = ObjectKey::from_wire(kind, &wire);
        archive.insert(key, wire);
        key.id
    }

    fn list<T, const N: usize>(items: Vec<T>) -> nacre_codec::List<T, N> {
        nacre_codec::List::new(items).unwrap()
    }

    let mut archive = Archive::new();
    let target = put(&mut archive, ObjectKind::Problem, problem);
    let mut next_problem = [255; 32];
    next_problem[30..].copy_from_slice(&1u16.to_be_bytes());
    assert!(target < next_problem);
    let mut serial = 1u16;
    let mut buckets = QUOTAS
        .iter()
        .enumerate()
        .map(|(kind, &quota)| {
            let mut entries = (0..quota)
                .map(|row| {
                    if kind == usize::from(problem.kind) && row == 0 {
                        Entry {
                            family: problem.family,
                            problem: target,
                        }
                    } else {
                        let mut family = [1; 32];
                        family[30..].copy_from_slice(&serial.to_be_bytes());
                        let mut missing = [255; 32];
                        missing[30..].copy_from_slice(&serial.to_be_bytes());
                        serial += 1;
                        Entry {
                            family,
                            problem: missing,
                        }
                    }
                })
                .collect::<Vec<_>>();
            entries.sort_unstable_by_key(|entry| entry.family);
            let shard = put(
                &mut archive,
                ObjectKind::Shard,
                &Shard {
                    kind: kind as u8,
                    entries: list(entries),
                },
            );
            Bucket {
                kind: kind as u8,
                count: quota,
                shards: list(vec![shard]),
            }
        })
        .collect::<Vec<_>>();
    let suites = put(
        &mut archive,
        ObjectKind::Suites,
        &Suites {
            buckets: list(buckets.split_off(7)),
        },
    );
    let pool = put(
        &mut archive,
        ObjectKind::Pool,
        &Pool {
            tokenizer: 0,
            policy: 0,
            loss: list(buckets),
            suites,
        },
    );
    match Catalog::stage(
        CatalogPins {
            pool,
            suites,
            tokenizer: TOKENIZER_ID,
        },
        tokenizer,
        &mut |key, _| {
            if key == ObjectKey::new(ObjectKind::Problem, next_problem) {
                return Err(Error::Limit("fixture target boundary"));
            }
            Ok(archive.get(&key).cloned())
        },
    ) {
        Err(Error::Limit("fixture target boundary")) => Ok(()),
        Err(error) => Err(error),
        Ok(_) => panic!("the fixture allowance boundary was not reached"),
    }
}
