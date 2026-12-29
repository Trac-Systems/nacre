//! Pinned tokenizer and text framing from chapter 01, “Tokenizer, chat and tool calls.”
//!
//! The three upstream files must be provided locally and verified before
//! rendering, encoding or decoding. See the crate README and TOKENIZER-LICENSE.

#![forbid(unsafe_code)]

mod chat;
pub use chat::{ChatBoundary, ChatField, ChatFieldVisitor, ChatMode, ChatTrace};
mod json;
mod pins;
mod tools;

pub use json::{JsonNumber, JsonValue, parse_json};
pub use pins::{ARTIFACTS, Artifact, TOKENIZER_ID, TokenizerBundle, tokenizer_preimage};

pub use tools::{
    ArgumentKind, ArgumentSpec, FunctionSpec, ParsedCall, ParsedOutput, Thinking,
    append_guard_reply, decode_guard_answer_with_decoder, parse_guard_object,
    parse_simulated_call_with_decoder,
};

/// Upstream notice that accompanies copies of the pinned tokenizer files.
pub const TOKENIZER_LICENSE: &[u8] = include_bytes!("../TOKENIZER-LICENSE");

use std::{fmt, mem::size_of, path::Path, sync::Arc};

use nacre_codec::Hash;
use onig::{MatchParam, Regex, Region, SearchOptions};
use tokenizers::{
    DecoderWrapper, ModelWrapper, NormalizerWrapper, Offsets, PostProcessorWrapper,
    PreTokenizedString, PreTokenizer, PreTokenizerWrapper, SplitDelimiterBehavior,
    TokenizerBuilder, TokenizerImpl,
    pre_tokenizers::{byte_level::ByteLevel, split::SplitPattern},
    tokenizer::pattern::Pattern,
};

pub const VOCAB_SIZE: u32 = 154880;
pub const BASE_VOCAB_SIZE: u32 = 154820;
pub const DECODED_VOCAB_SIZE: u32 = 154856;
pub const MAX_TOKENS: usize = 1048576;
pub const MAX_BYTES: usize = 16777216;
pub const MAX_MESSAGES: usize = 4096;
pub const MAX_TOOLS: usize = 128;
pub const MAX_CALLS: usize = 128;
pub const MAX_ARGUMENTS: usize = 128;
pub const MAX_FANOUT: usize = 4096;
pub const MAX_DEPTH: usize = 16;

// Spec 05 limits, independent of the general spec 01 text bounds.
pub const MAX_GUARD_OUTPUT_IDS: usize = 64;
pub const MAX_GUARD_BYTES: usize = 8192;
pub const MAX_GUARD_FIELDS: usize = 16;

pub const END_OF_TEXT: u32 = 154820;
pub const PAD: u32 = END_OF_TEXT;
pub const GMASK: u32 = 154822;
pub const SOP: u32 = 154824;
pub const SYSTEM: u32 = 154826;
pub const USER: u32 = 154827;
pub const ASSISTANT: u32 = 154828;
pub const OBSERVATION: u32 = 154829;
pub const THINK_OPEN: u32 = 154841;
pub const THINK_CLOSE: u32 = 154842;
pub const CALL_OPEN: u32 = 154843;
pub const CALL_CLOSE: u32 = 154844;
pub const RESPONSE_OPEN: u32 = 154845;
pub const RESPONSE_CLOSE: u32 = 154846;
pub const KEY_OPEN: u32 = 154847;
pub const KEY_CLOSE: u32 = 154848;
pub const VALUE_OPEN: u32 = 154849;
pub const VALUE_CLOSE: u32 = 154850;
pub const PREFIX: [u32; 2] = [GMASK, SOP];
pub const GENERATION_SUFFIX: [u32; 2] = [ASSISTANT, THINK_OPEN];
pub const GUARD_SUFFIX: [u32; 3] = [ASSISTANT, THINK_OPEN, THINK_CLOSE];
pub const STOP_IDS: [u32; 3] = [END_OF_TEXT, USER, OBSERVATION];

/// All 36 added tokens, including the ones not flagged special by tokenizers.
pub const ADDED_TOKENS: [&str; 36] = [
    "<|endoftext|>",
    "[MASK]",
    "[gMASK]",
    "[sMASK]",
    "<sop>",
    "<eop>",
    "<|system|>",
    "<|user|>",
    "<|assistant|>",
    "<|observation|>",
    "<|begin_of_image|>",
    "<|end_of_image|>",
    "<|begin_of_video|>",
    "<|end_of_video|>",
    "<|begin_of_audio|>",
    "<|end_of_audio|>",
    "<|begin_of_transcription|>",
    "<|end_of_transcription|>",
    "<|code_prefix|>",
    "<|code_middle|>",
    "<|code_suffix|>",
    "<think>",
    "</think>",
    "<tool_call>",
    "</tool_call>",
    "<tool_response>",
    "</tool_response>",
    "<arg_key>",
    "</arg_key>",
    "<arg_value>",
    "</arg_value>",
    "/nothink",
    "<|begin_of_box|>",
    "<|end_of_box|>",
    "<|image|>",
    "<|video|>",
];

pub fn is_stop(id: u32) -> bool {
    STOP_IDS.contains(&id)
}

/// An added ID reserved by the spec 01 output grammar (roles, stops, thinking and
/// call frames). Outside thinking, generated content ends at any of them.
pub fn is_framing(id: u32) -> bool {
    tools::framing_id(id)
}

/// A model row may be valid for sampling and loss even if it cannot be decoded.
pub fn is_vocab_id(id: u32) -> bool {
    id < VOCAB_SIZE
}

#[derive(Debug)]
pub enum Error {
    Io(std::io::Error),
    Allocation(std::collections::TryReserveError),
    Pin(&'static str),
    Tokenizer(tokenizers::Error),
    Json(serde_json::Error),
    Invalid(&'static str),
    EncodingLimit,
    EncodingIdsLimit,
    RenderVisitLimit,
    RenderCopyLimit,
    PreTokenizerRetryLimit,
    UndecodableId(u32),
    Utf8(std::str::Utf8Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => error.fmt(f),
            Self::Allocation(error) => error.fmt(f),
            Self::Pin(file) => write!(f, "pinned tokenizer length or SHA-256 mismatch: {file}"),
            Self::Tokenizer(error) => error.fmt(f),
            Self::Json(error) => error.fmt(f),
            Self::Invalid(message) => write!(f, "invalid text framing: {message}"),
            Self::PreTokenizerRetryLimit => write!(f, "pinned pre-tokenizer retry limit"),
            Self::EncodingIdsLimit => write!(f, "encoding exceeds the reviewed ID allowance"),
            Self::EncodingLimit => write!(f, "encoding exceeds the reviewed byte allowance"),
            Self::RenderVisitLimit => write!(f, "rendering exceeds the visit allowance"),
            Self::RenderCopyLimit => write!(f, "rendering exceeds the copied byte allowance"),
            Self::UndecodableId(id) => write!(f, "token ID {id} has no decoded entry"),
            Self::Utf8(error) => error.fmt(f),
        }
    }
}
impl std::error::Error for Error {}
impl From<std::io::Error> for Error {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}
impl From<serde_json::Error> for Error {
    fn from(error: serde_json::Error) -> Self {
        Self::Json(error)
    }
}
impl From<std::str::Utf8Error> for Error {
    fn from(error: std::str::Utf8Error) -> Self {
        Self::Utf8(error)
    }
}

pub type Result<T> = std::result::Result<T, Error>;

/// Live Rust heap bytes measured while loading the pinned artifacts with
/// tokenizers 0.23.1. The Nacre integration test checks both measurements.
pub const LOAD_PEAK_HEAP_BYTES: u128 = 211_756_228;
/// Heap bytes still live immediately after the same load returns.
pub const LOAD_RETAINED_HEAP_BYTES: u128 = 34_395_068;

/// Remaining work allowances for chat rendering after JSON ingress.
/// Debits survive both rendering and encoding errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RenderBudget {
    pub visits: usize,
    pub copied: usize,
}

type PinnedEncoder = TokenizerImpl<
    ModelWrapper,
    NormalizerWrapper,
    PinnedPreTokenizer,
    PostProcessorWrapper,
    DecoderWrapper,
>;

struct PinnedPreTokenizer {
    regex: Regex,
    byte_level: ByteLevel,
}

impl PinnedPreTokenizer {
    fn from_artifact(inner: &tokenizers::Tokenizer) -> Result<Self> {
        let Some(PreTokenizerWrapper::Sequence(sequence)) = inner.get_pre_tokenizer() else {
            return Err(Error::Invalid("pinned pre-tokenizer sequence"));
        };
        let [
            PreTokenizerWrapper::Split(split),
            PreTokenizerWrapper::ByteLevel(byte_level),
        ] = sequence.as_ref()
        else {
            return Err(Error::Invalid("pinned pre-tokenizer sequence"));
        };
        let SplitPattern::Regex(pattern) = &split.pattern else {
            return Err(Error::Invalid("pinned pre-tokenizer pattern"));
        };
        if split.invert
            || split.behavior != SplitDelimiterBehavior::Isolated
            || byte_level.use_regex
        {
            return Err(Error::Invalid("pinned pre-tokenizer options"));
        }
        Ok(Self {
            regex: Regex::new(pattern).map_err(|error| Error::Tokenizer(Box::new(error)))?,
            byte_level: *byte_level,
        })
    }
}

impl PreTokenizer for PinnedPreTokenizer {
    fn pre_tokenize(&self, input: &mut PreTokenizedString) -> tokenizers::Result<()> {
        input.split(|_, normalized| normalized.split(self, SplitDelimiterBehavior::Isolated))?;
        self.byte_level.pre_tokenize(input)
    }
}

impl Pattern for &PinnedPreTokenizer {
    fn find_matches(&self, input: &str) -> tokenizers::Result<Vec<(Offsets, bool)>> {
        // Oniguruma's native retry-limit codes, exposed by onig::Error::code.
        const RETRY_LIMIT_IN_MATCH: i32 = -17;
        const RETRY_LIMIT_IN_SEARCH: i32 = -18;

        // The pinned expression always consumes bytes. Use the same search
        // options, match parameters and full input as tokenizers' Onig iterator.
        let mut region = Region::new();
        let mut matches = Vec::new();
        let mut offset = 0;
        while offset < input.len() {
            region.clear();
            let found = self
                .regex
                .search_with_param(
                    input,
                    offset,
                    input.len(),
                    SearchOptions::SEARCH_OPTION_NONE,
                    Some(&mut region),
                    MatchParam::default(),
                )
                .map_err(|error| -> tokenizers::Error {
                    match error.code() {
                        RETRY_LIMIT_IN_MATCH | RETRY_LIMIT_IN_SEARCH => {
                            Box::new(Error::PreTokenizerRetryLimit)
                        }
                        _ => Box::new(error),
                    }
                })?;
            let Some(_) = found else { break };
            let (start, end) = region
                .pos(0)
                .ok_or(Error::Invalid("pinned match offsets"))?;
            if end <= start {
                return Err(Error::Invalid("empty pinned match").into());
            }
            matches.try_reserve(2).map_err(Error::Allocation)?;
            if offset < start {
                matches.push(((offset, start), false));
            }
            matches.push(((start, end), true));
            offset = end;
        }
        if offset < input.len() || input.is_empty() {
            matches.try_reserve(1).map_err(Error::Allocation)?;
            matches.push(((offset, input.len()), false));
        }
        Ok(matches)
    }
}

fn encoding_error(error: tokenizers::Error) -> Error {
    error
        .downcast::<Error>()
        .map_or_else(Error::Tokenizer, |error| *error)
}

/// An immutable, verified tokenizer and chat renderer. Encoding uses tokenizers
/// 0.23.1. The pinned ByteLevel decoder is evaluated with strict UTF-8.
/// Rendering requires a loaded instance.
///
/// ```compile_fail
/// nacre_text::render_chat(&[], &[], false).unwrap();
/// ```
pub struct Tokenizer {
    inner: Arc<PinnedEncoder>,
    decoded: Arc<Vec<Vec<u8>>>,
    id: Hash,
    review: Option<ReviewEncoding>,
}

struct ReviewEncoding {
    bytes: usize,
    ids: usize,
    attempted: std::sync::atomic::AtomicUsize,
}

impl Tokenizer {
    /// Read and verify all three artifacts before initializing the tokenizer.
    pub fn load(directory: impl AsRef<Path>) -> Result<Self> {
        let directory = directory.as_ref();
        Self::load_files(|name| std::fs::File::open(directory.join(name)))
    }

    /// Load the pinned artifacts using the caller's directory capability.
    pub fn load_files(open: impl FnMut(&str) -> std::io::Result<std::fs::File>) -> Result<Self> {
        let (bytes, id) = pins::load_files(open)?;
        Self::from_verified(bytes, id)
    }

    /// Verify that the currently retained files match this initialized tokenizer.
    pub fn verify_files(
        &self,
        open: impl FnMut(&str) -> std::io::Result<std::fs::File>,
    ) -> Result<()> {
        let (_, id) = pins::load_files(open)?;
        if id != self.id {
            return Err(Error::Invalid("tokenizer identity"));
        }
        Ok(())
    }

    /// Initialize from caller-owned reads while still verifying every tokenizer pin.
    pub fn load_artifacts<E: From<Error>>(
        read: impl FnMut(&Artifact) -> std::result::Result<Vec<u8>, E>,
    ) -> std::result::Result<Self, E> {
        let (bytes, id) = pins::load_artifacts(read)?;
        Ok(Self::from_verified(bytes, id)?)
    }

    fn from_verified(bytes: Vec<u8>, id: Hash) -> Result<Self> {
        let pinned = tokenizers::Tokenizer::from_bytes(&bytes).map_err(Error::Tokenizer)?;
        let pre_tokenizer = PinnedPreTokenizer::from_artifact(&pinned)?;
        let inner = TokenizerBuilder::new()
            .with_model(pinned.get_model().clone())
            .with_normalizer(pinned.get_normalizer().cloned())
            .with_pre_tokenizer(Some(pre_tokenizer))
            .with_post_processor(pinned.get_post_processor().cloned())
            .with_decoder(pinned.get_decoder().cloned())
            .with_added_vocabulary(pinned.get_added_vocabulary().clone())
            .build()
            .map_err(Error::Tokenizer)?;
        drop(pinned);
        if inner.get_vocab_size(false) != BASE_VOCAB_SIZE as usize
            || inner.get_vocab_size(true) != DECODED_VOCAB_SIZE as usize
        {
            return Err(Error::Invalid("pinned vocabulary size"));
        }
        // Check the actual encoder's added-token mapping, including adjacent
        // markers and those that aren't flagged special in the upstream JSON.
        let markers = inner
            .encode(ADDED_TOKENS.concat(), false)
            .map_err(encoding_error)?;
        if !markers
            .get_ids()
            .iter()
            .copied()
            .eq(BASE_VOCAB_SIZE..DECODED_VOCAB_SIZE)
        {
            return Err(Error::Invalid("pinned added token encoding"));
        }

        let alphabet = byte_level_inverse();
        let mut decoded = Vec::with_capacity(DECODED_VOCAB_SIZE as usize);
        for id in 0..DECODED_VOCAB_SIZE {
            let token = inner.id_to_token(id).ok_or(Error::UndecodableId(id))?;
            if id < BASE_VOCAB_SIZE {
                let bytes = token
                    .chars()
                    .map(|c| {
                        alphabet
                            .get(c as usize)
                            .copied()
                            .flatten()
                            .ok_or(Error::Invalid("pinned ByteLevel alphabet"))
                    })
                    .collect::<Result<Vec<_>>>()?;
                decoded.push(bytes);
            } else {
                if token != ADDED_TOKENS[(id - BASE_VOCAB_SIZE) as usize]
                    || inner.token_to_id(&token) != Some(id)
                {
                    return Err(Error::Invalid("pinned added token"));
                }
                decoded.push(token.into_bytes());
            }
        }
        Ok(Self {
            inner: Arc::new(inner),
            decoded: Arc::new(decoded),
            id,
            review: None,
        })
    }

    pub fn id(&self) -> Hash {
        self.id
    }

    /// Share the verified tokenizer while bounding the bytes passed to the
    /// encoder by a caller's review. Chat still uses the normal pinned renderer.
    pub fn with_encoding_limits(&self, bytes: usize, ids: usize) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
            decoded: Arc::clone(&self.decoded),
            id: self.id,
            review: Some(ReviewEncoding {
                bytes: self
                    .review
                    .as_ref()
                    .map_or(bytes, |review| review.bytes.min(bytes)),
                ids: self
                    .review
                    .as_ref()
                    .map_or(ids, |review| review.ids.min(ids)),
                attempted: std::sync::atomic::AtomicUsize::new(0),
            }),
        }
    }

    /// Input bytes admitted to the encoder by this bounded tokenizer.
    pub fn encoding_attempted_bytes(&self) -> usize {
        self.review.as_ref().map_or(0, |review| {
            review.attempted.load(std::sync::atomic::Ordering::Relaxed)
        })
    }

    /// Conservative Rust heap admission for the pinned tokenizers and JSON
    /// pipeline, exclusive of the already borrowed input bytes. The encoding
    /// allowance includes split ranges, normalized text and alignments, BPE
    /// symbols and merge queues, token strings, parallel encoding vectors and
    /// the returned IDs. There can be a split and an emitted ID per input byte.
    pub fn encoding_scratch_bytes(rendered: usize, dialogue: Option<usize>) -> Option<usize> {
        Self::scratch_bytes(rendered, dialogue, 32)
    }

    /// Heap admission when replay also resolves original JSON source ranges.
    pub fn chat_source_scratch_bytes(rendered: usize, dialogue: usize) -> Option<usize> {
        // In addition to both JSON trees, allow the lookup table and pending
        // slots their growth slack. Each deferred slot takes at least four
        // source bytes, including member syntax for one-byte scalars. Each
        // authored argument range covers at least one source byte.
        Self::scratch_bytes(rendered, Some(dialogue), 32 + 12)
    }

    fn scratch_bytes(rendered: usize, dialogue: Option<usize>, json_words: usize) -> Option<usize> {
        // Per byte: allow 128 machine words for the simultaneously reachable
        // tokenizer structures, including spare Vec and BPE cache capacity.
        let encoder = rendered
            .checked_mul(128 * size_of::<usize>())?
            .checked_add(65_536)?;
        if let Some(raw) = dialogue {
            // Admit the outer and typed JSON trees and their sparse nodes.
            let json = raw.checked_mul(json_words * size_of::<usize>())?;
            // Tool references can expand a small input up to the MAX_BYTES bound.
            let render = 6 * MAX_BYTES;
            return Some(
                json.checked_add(render)?
                    .max(encoder.checked_add(2 * MAX_BYTES)?),
            );
        }
        Some(encoder)
    }

    /// Direct encoding of an entire plain document or rendered chat.
    pub fn encode(&self, text: &str) -> Result<Vec<u32>> {
        let encoding = self.checked_encoding(text)?;
        let ids = encoding.get_ids();
        if self
            .review
            .as_ref()
            .is_some_and(|review| ids.len() > review.ids)
        {
            return Err(Error::EncodingIdsLimit);
        }
        let mut output = Vec::new();
        output
            .try_reserve_exact(ids.len())
            .map_err(Error::Allocation)?;
        output.extend_from_slice(ids);
        Ok(output)
    }

    fn checked_encoding(&self, text: &str) -> Result<tokenizers::Encoding> {
        if text.len() > MAX_BYTES {
            return Err(Error::Invalid("input bytes"));
        }
        if let Some(review) = &self.review {
            if text.len() > review.bytes {
                return Err(Error::EncodingLimit);
            }
            review
                .attempted
                .store(text.len(), std::sync::atomic::Ordering::Relaxed);
        }
        let encoding = self.inner.encode(text, false).map_err(encoding_error)?;
        self.decoded_len(encoding.get_ids())?;
        Ok(encoding)
    }

    pub fn encode_bytes(&self, text: &[u8]) -> Result<Vec<u32>> {
        if text.len() > MAX_BYTES {
            return Err(Error::Invalid("input bytes"));
        }
        self.encode(std::str::from_utf8(text)?)
    }

    /// Decode one complete span, retaining all special tokens, with no cleanup.
    pub fn decode(&self, ids: &[u32]) -> Result<String> {
        self.decode_bounded(ids, MAX_BYTES)
    }

    /// Decode a span subject to a caller's smaller byte budget. Check the
    /// complete byte length before allocating or decoding the span.
    pub fn decode_bounded(&self, ids: &[u32], max_bytes: usize) -> Result<String> {
        let length = self.decoded_len(ids)?;
        if length > max_bytes {
            return Err(Error::Invalid("decoded span byte budget"));
        }
        let mut bytes = Vec::with_capacity(length);
        for &id in ids {
            bytes.extend_from_slice(&self.decoded[id as usize]);
        }
        String::from_utf8(bytes).map_err(|error| Error::Utf8(error.utf8_error()))
    }

    /// Verify the byte-exact decode without allocating a second copy.
    pub fn matches_decoded_bytes(&self, ids: &[u32], expected: &[u8]) -> Result<bool> {
        if self.decoded_len(ids)? != expected.len() {
            return Ok(false);
        }
        Ok(ids
            .iter()
            .flat_map(|&id| &self.decoded[id as usize])
            .copied()
            .eq(expected.iter().copied()))
    }

    /// The exact bytes one ID decodes to, which may be a UTF-8 fragment.
    /// Concatenating them in order gives [`Self::decode`] of the span.
    pub fn decoded_token(&self, id: u32) -> Result<&[u8]> {
        self.decoded
            .get(id as usize)
            .map(Vec::as_slice)
            .ok_or(Error::UndecodableId(id))
    }

    /// Byte width of one committed ID, including individual UTF-8 fragments.
    pub fn decoded_token_len(&self, id: u32) -> Result<usize> {
        self.decoded
            .get(id as usize)
            .map(Vec::len)
            .ok_or(Error::UndecodableId(id))
    }

    /// Decode a complete ordinary span within the caller's byte budget.
    pub fn decode_ordinary_bounded(&self, ids: &[u32], max_bytes: usize) -> Result<String> {
        Self::check_token_count(ids.len())?;
        if ids.iter().any(|&id| id >= BASE_VOCAB_SIZE) {
            return Err(Error::Invalid("non-ordinary generated span"));
        }
        self.decode_bounded(ids, max_bytes)
    }

    fn check_token_count(count: usize) -> Result<()> {
        if count > MAX_TOKENS {
            return Err(Error::Invalid("token count"));
        }
        Ok(())
    }

    fn decoded_len(&self, ids: &[u32]) -> Result<usize> {
        Self::check_token_count(ids.len())?;
        let mut length = 0;
        for &id in ids {
            let token = self
                .decoded
                .get(id as usize)
                .ok_or(Error::UndecodableId(id))?;
            if token.len() > MAX_BYTES - length {
                return Err(Error::Invalid("decoded bytes"));
            }
            length += token.len();
        }
        Ok(length)
    }
}

// The ByteLevel alphabet leaves visible ASCII and most of Latin-1 alone,
// then maps the remaining byte values in ascending order to U+0100 onwards.
fn byte_level_inverse() -> [Option<u8>; 324] {
    let mut inverse = [None; 324];
    let mut extra = 256;
    for byte in 0..=255u8 {
        let code = match byte {
            33..=126 | 161..=172 | 174..=255 => byte as usize,
            _ => {
                let code = extra;
                extra += 1;
                code
            }
        };
        inverse[code] = Some(byte);
    }
    inverse
}
