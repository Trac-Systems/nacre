//! ID-based tool-call parsing. The returned values are inert data; callers
//! own schema constraints beyond framing, authorization and any execution.

use std::collections::{BTreeMap, BTreeSet};

use crate::{
    ADDED_TOKENS, BASE_VOCAB_SIZE, CALL_CLOSE, CALL_OPEN, END_OF_TEXT, Error, GENERATION_SUFFIX,
    GUARD_SUFFIX, JsonValue, KEY_CLOSE, KEY_OPEN, MAX_ARGUMENTS, MAX_BYTES, MAX_CALLS,
    MAX_GUARD_BYTES, MAX_GUARD_FIELDS, MAX_GUARD_OUTPUT_IDS, MAX_TOKENS, MAX_TOOLS, OBSERVATION,
    RESPONSE_CLOSE, RESPONSE_OPEN, Result, THINK_CLOSE, THINK_OPEN, Tokenizer, USER, VALUE_CLOSE,
    VALUE_OPEN, is_stop,
    json::{guard_integer, parse, parse_json},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArgumentKind {
    String,
    Boolean,
    Integer,
    Number,
    Object,
    Array,
    Null,
    /// An arbitrary non-string JSON value. A string argument uses String.
    Json,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArgumentSpec {
    pub kind: ArgumentKind,
    pub required: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FunctionSpec {
    pub name: String,
    pub arguments: BTreeMap<String, ArgumentSpec>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedCall {
    pub name: String,
    pub arguments: BTreeMap<String, JsonValue>,
}

/// The already committed prompt framing determines the initial parser state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Thinking {
    /// Normal generation begins after `<|assistant|><think>`.
    Open,
    /// Guard generation begins after `<|assistant|><think></think>`.
    Closed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedOutput {
    pub reasoning: String,
    pub content: String,
    pub calls: Vec<ParsedCall>,
    /// The original terminal stop ID if present. Callers must also retain
    /// the authenticated original token sequence, including this stop.
    pub stop: Option<u32>,
}

impl Tokenizer {
    /// Parse ordinary assistant output, including the optional terminal stop.
    /// Calls in a thinking span are opaque text. Outside thinking, frames
    /// must match their exact added-token IDs and declared argument types.
    pub fn parse_output(
        &self,
        ids: &[u32],
        thinking: Thinking,
        functions: &[FunctionSpec],
    ) -> Result<ParsedOutput> {
        validate_functions(functions, false)?;
        let (body, stop) = split_stop(ids)?;
        // Check the aggregate decoded-byte bound before allocating per-span values.
        self.decoded_len(ids)?;
        let mut cursor = 0;
        let mut reasoning = String::new();
        let mut calls = Vec::new();
        if thinking == Thinking::Open {
            let end = body
                .iter()
                .position(|&id| id == THINK_CLOSE)
                .ok_or(Error::Invalid("unclosed thinking span"))?;
            if body[..end].contains(&THINK_OPEN) {
                return Err(Error::Invalid("nested thinking span"));
            }
            reasoning = self.decode(&body[..end])?;
            if reasoning.contains("<think>") || reasoning.contains("</think>") {
                return Err(Error::Invalid("embedded thinking delimiter"));
            }
            cursor = end + 1;
        }
        // The assistant template emits its visible content, then any calls
        // contiguously in order. Preserve that grammar for parsed output.
        let content_start = cursor;
        while cursor < body.len() && body[cursor] != CALL_OPEN {
            if framing_id(body[cursor]) {
                return Err(Error::Invalid("unexpected output delimiter"));
            }
            cursor += 1;
        }
        let content = self.decode(&body[content_start..cursor])?;
        reject_delimiters(&content)?;
        while cursor < body.len() {
            if calls.len() == MAX_CALLS {
                return Err(Error::Invalid("tool call count"));
            }
            calls.push(parse_call(body, &mut cursor, functions, false, |ids| {
                let text = self.decode(ids)?;
                reject_delimiters(&text)?;
                Ok(text)
            })?);
        }
        Ok(ParsedOutput {
            reasoning,
            content,
            calls,
            stop,
        })
    }

    /// Strict spec 05 generated call: exactly one isolated call frame, then
    /// the observation stop, no thinking, leading/trailing text or other call.
    pub fn parse_simulated_call(
        &self,
        ids: &[u32],
        functions: &[FunctionSpec],
    ) -> Result<ParsedCall> {
        self.parse_simulated_call_bounded(ids, functions, MAX_GUARD_OUTPUT_IDS)
    }

    /// Also enforce the remaining output allowance of a multi-turn path.
    pub fn parse_simulated_call_bounded(
        &self,
        ids: &[u32],
        functions: &[FunctionSpec],
        remaining_output: usize,
    ) -> Result<ParsedCall> {
        parse_simulated_call_with_decoder(ids, functions, remaining_output, |span, budget| {
            self.decode_bounded(span, budget)
        })
    }

    /// The spec 05 check-1 object output must end in EOS or the user stop.
    pub fn parse_guard_object_output(&self, ids: &[u32]) -> Result<BTreeMap<String, JsonValue>> {
        self.parse_guard_object_output_bounded(ids, MAX_GUARD_OUTPUT_IDS)
    }

    pub fn parse_guard_object_output_bounded(
        &self,
        ids: &[u32],
        remaining_output: usize,
    ) -> Result<BTreeMap<String, JsonValue>> {
        parse_guard_object(self.decode_guard_answer(ids, remaining_output)?.as_bytes())
    }

    /// Decode the complete non-stop span of a JSON or Exact guard answer.
    pub fn decode_guard_answer(&self, ids: &[u32], remaining_output: usize) -> Result<String> {
        decode_guard_answer_with_decoder(ids, remaining_output, |span, budget| {
            self.decode_bounded(span, budget)
        })
    }

    /// Convert a normal generation prompt to the closed-thinking guard
    /// prompt, checking the decoded span and both byte and token limits.
    pub fn guard_prompt(&self, prompt: &[u32]) -> Result<Vec<u32>> {
        if !prompt.ends_with(&GENERATION_SUFFIX) || prompt.len() >= MAX_TOKENS {
            return Err(Error::Invalid("guard prompt framing"));
        }
        let decoded = self.decode(prompt)?;
        if decoded.len() > MAX_BYTES - self.decoded_len(&[THINK_CLOSE])? {
            return Err(Error::Invalid("guard prompt decoded bytes"));
        }
        let mut result = prompt.to_vec();
        result.push(THINK_CLOSE);
        Ok(result)
    }
}

/// Parse a single guard call using a bounded span decoder. The decoder must
/// enforce the supplied byte ceiling before allocating the decoded span.
/// Fixture replay may supply its restricted ASCII decoder to the same grammar.
pub fn parse_simulated_call_with_decoder(
    ids: &[u32],
    functions: &[FunctionSpec],
    remaining_output: usize,
    mut decode: impl FnMut(&[u32], usize) -> Result<String>,
) -> Result<ParsedCall> {
    let (body, stop) = split_guard_stop(ids, remaining_output)?;
    if stop != Some(OBSERVATION) {
        return Err(Error::Invalid("simulated call requires observation stop"));
    }
    validate_functions(functions, true)?;
    let mut remaining_bytes = MAX_GUARD_BYTES;
    let mut cursor = 0;
    let call = parse_call(body, &mut cursor, functions, true, |span| {
        decode_guard_span(span, &mut remaining_bytes, &mut decode)
    })?;
    if cursor != body.len() {
        return Err(Error::Invalid("extra simulated call output"));
    }
    Ok(call)
}

/// Shared Exact/JSON turn decoding with a fresh byte budget per invocation.
pub fn decode_guard_answer_with_decoder(
    ids: &[u32],
    remaining_output: usize,
    mut decode: impl FnMut(&[u32], usize) -> Result<String>,
) -> Result<String> {
    let (body, stop) = split_guard_stop(ids, remaining_output)?;
    if !matches!(stop, Some(END_OF_TEXT | USER)) {
        return Err(Error::Invalid("guard answer stop"));
    }
    let mut remaining_bytes = MAX_GUARD_BYTES;
    decode_guard_span(body, &mut remaining_bytes, &mut decode)
}

fn decode_guard_span(
    ids: &[u32],
    remaining: &mut usize,
    decode: &mut impl FnMut(&[u32], usize) -> Result<String>,
) -> Result<String> {
    let text = decode(ids, *remaining)?;
    *remaining = remaining
        .checked_sub(text.len())
        .ok_or(Error::Invalid("decoded span byte budget"))?;
    Ok(text)
}

fn parse_call(
    body: &[u32],
    cursor: &mut usize,
    functions: &[FunctionSpec],
    guard: bool,
    mut decode: impl FnMut(&[u32]) -> Result<String>,
) -> Result<ParsedCall> {
    expect(body, cursor, CALL_OPEN)?;
    let name = span(body, cursor, &[KEY_OPEN, CALL_CLOSE], &mut decode)?;
    let function = functions
        .iter()
        .find(|f| f.name == name)
        .ok_or(Error::Invalid("unknown function name"))?;
    let mut arguments = BTreeMap::new();
    let max_arguments = if guard {
        MAX_GUARD_FIELDS
    } else {
        MAX_ARGUMENTS
    };
    while body.get(*cursor) == Some(&KEY_OPEN) {
        if arguments.len() == max_arguments {
            return Err(Error::Invalid("argument count"));
        }
        expect(body, cursor, KEY_OPEN)?;
        let key = span(body, cursor, &[KEY_CLOSE], &mut decode)?;
        expect(body, cursor, KEY_CLOSE)?;
        let spec = function
            .arguments
            .get(&key)
            .ok_or(Error::Invalid("unknown argument key"))?;
        if arguments.contains_key(&key) {
            return Err(Error::Invalid("duplicate argument key"));
        }
        expect(body, cursor, VALUE_OPEN)?;
        let raw = span(body, cursor, &[VALUE_CLOSE], &mut decode)?;
        expect(body, cursor, VALUE_CLOSE)?;
        let value = argument_value(&raw, spec.kind, guard)?;
        arguments.insert(key, value);
    }
    expect(body, cursor, CALL_CLOSE)?;
    if function
        .arguments
        .iter()
        .any(|(key, spec)| spec.required && !arguments.contains_key(key))
    {
        return Err(Error::Invalid("missing required argument"));
    }
    Ok(ParsedCall { name, arguments })
}

fn span(
    body: &[u32],
    cursor: &mut usize,
    ends: &[u32],
    decode: &mut impl FnMut(&[u32]) -> Result<String>,
) -> Result<String> {
    let start = *cursor;
    while let Some(&id) = body.get(*cursor) {
        if ends.contains(&id) {
            return decode(&body[start..*cursor]);
        }
        if framing_id(id) {
            return Err(Error::Invalid("embedded delimiter"));
        }
        *cursor += 1;
    }
    Err(Error::Invalid("unmatched delimiter"))
}
pub(crate) fn framing_id(id: u32) -> bool {
    matches!(id, 154820..=154837 | THINK_OPEN..=VALUE_CLOSE | 154854..=154855)
}

/// Reject framing text hidden in ordinary BPE pieces as well as added IDs.
/// Code FIM markers and /nothink are ordinary content outside this grammar.
pub(crate) fn reject_delimiters(text: &str) -> Result<()> {
    if ADDED_TOKENS
        .iter()
        .enumerate()
        .any(|(offset, token)| framing_id(BASE_VOCAB_SIZE + offset as u32) && text.contains(token))
    {
        return Err(Error::Invalid("embedded delimiter text"));
    }
    Ok(())
}

fn expect(body: &[u32], cursor: &mut usize, id: u32) -> Result<()> {
    if body.get(*cursor) != Some(&id) {
        return Err(Error::Invalid("expected delimiter ID"));
    }
    *cursor += 1;
    Ok(())
}

fn split_stop(ids: &[u32]) -> Result<(&[u32], Option<u32>)> {
    if ids.len() > MAX_TOKENS {
        return Err(Error::Invalid("token count"));
    }
    if let Some((index, &id)) = ids.iter().enumerate().find(|(_, id)| is_stop(**id)) {
        if index + 1 != ids.len() {
            return Err(Error::Invalid("tokens after stop"));
        }
        Ok((&ids[..index], Some(id)))
    } else {
        Ok((ids, None))
    }
}

fn split_guard_stop(ids: &[u32], remaining_output: usize) -> Result<(&[u32], Option<u32>)> {
    if ids.len() > MAX_GUARD_OUTPUT_IDS.min(remaining_output) {
        return Err(Error::Invalid("guard output ID budget"));
    }
    if let Some(&id) = ids.iter().find(|&&id| id >= crate::DECODED_VOCAB_SIZE) {
        return Err(Error::UndecodableId(id));
    }
    split_stop(ids)
}

fn valid_guard_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    name.len() <= 32
        && bytes
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn valid_guard_string(value: &str) -> bool {
    value.len() <= 128
        && value
            .bytes()
            .all(|b| (32..=126).contains(&b) && !matches!(b, b'<' | b'>' | b'"' | b'\\'))
}

fn validate_functions(functions: &[FunctionSpec], guard: bool) -> Result<()> {
    if functions.len() > MAX_TOOLS {
        return Err(Error::Invalid("function count"));
    }
    let max_arguments = if guard {
        MAX_GUARD_FIELDS
    } else {
        MAX_ARGUMENTS
    };
    let mut names = BTreeSet::new();
    let mut bytes = 0;
    for function in functions {
        if function.name.is_empty() || !names.insert(&function.name) {
            return Err(Error::Invalid("empty or duplicate function name"));
        }
        reject_delimiters(&function.name)?;
        if function.name.len() > MAX_BYTES - bytes {
            return Err(Error::Invalid("schema bytes"));
        }
        bytes += function.name.len();
        if (guard && !valid_guard_name(&function.name)) || function.arguments.len() > max_arguments
        {
            return Err(Error::Invalid("function name or argument count"));
        }
        for (key, spec) in &function.arguments {
            if key.is_empty() || key.len() > MAX_BYTES - bytes {
                return Err(Error::Invalid("argument key or schema bytes"));
            }
            bytes += key.len();
            reject_delimiters(key)?;
            if guard
                && (!valid_guard_name(key)
                    || !spec.required
                    || !matches!(
                        spec.kind,
                        ArgumentKind::String | ArgumentKind::Integer | ArgumentKind::Boolean
                    ))
            {
                return Err(Error::Invalid("guard argument schema"));
            }
        }
    }
    Ok(())
}

fn argument_value(raw: &str, kind: ArgumentKind, guard: bool) -> Result<JsonValue> {
    if kind == ArgumentKind::String {
        if guard && !valid_guard_string(raw) {
            return Err(Error::Invalid("guard string"));
        }
        return Ok(JsonValue::String(raw.to_owned()));
    }
    if guard {
        // Unlike the standalone guard object, argument spans cannot have
        // surrounding JSON whitespace, and only primitives are allowed.
        return match kind {
            ArgumentKind::Integer => Ok(JsonValue::from(guard_integer(raw)?)),
            ArgumentKind::Boolean if raw == "true" => Ok(JsonValue::Bool(true)),
            ArgumentKind::Boolean if raw == "false" => Ok(JsonValue::Bool(false)),
            _ => Err(Error::Invalid("guard primitive")),
        };
    }
    let value = parse_json(raw.as_bytes())?;
    let matches = match kind {
        ArgumentKind::String => unreachable!(),
        ArgumentKind::Boolean => matches!(value, JsonValue::Bool(_)),
        ArgumentKind::Integer => value.as_number().is_some_and(crate::JsonNumber::is_integer),
        ArgumentKind::Number => matches!(value, JsonValue::Number(_)),
        ArgumentKind::Object => matches!(value, JsonValue::Object(_)),
        ArgumentKind::Array => matches!(value, JsonValue::Array(_)),
        ArgumentKind::Null => value.is_null(),
        ArgumentKind::Json => !matches!(value, JsonValue::String(_)),
    };
    if !matches {
        return Err(Error::Invalid("argument type"));
    }
    reject_value_delimiters(&value)?;
    Ok(value)
}

fn reject_value_delimiters(value: &JsonValue) -> Result<()> {
    match value {
        JsonValue::String(s) => reject_delimiters(s),
        JsonValue::Array(values) => values.iter().try_for_each(reject_value_delimiters),
        JsonValue::Object(object) => {
            for (key, value) in object {
                reject_delimiters(key)?;
                reject_value_delimiters(value)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// The strict flat object grammar of 05 Typed comparisons. This validates
/// syntax and primitive types; callers compare the result against the expected
/// field set and values.
pub fn parse_guard_object(input: &[u8]) -> Result<BTreeMap<String, JsonValue>> {
    let value = parse(input, true, 0)?;
    let JsonValue::Object(object) = value else {
        return Err(Error::Invalid("guard object"));
    };
    guard_object_fields(object)
}

fn guard_object_fields(object: BTreeMap<String, JsonValue>) -> Result<BTreeMap<String, JsonValue>> {
    let mut fields = BTreeMap::new();
    for (key, value) in object {
        if !valid_guard_name(&key) {
            return Err(Error::Invalid("guard field name"));
        }
        let value = match value {
            JsonValue::String(s) if valid_guard_string(&s) => JsonValue::String(s),
            JsonValue::Bool(b) => JsonValue::Bool(b),
            JsonValue::Number(n) => JsonValue::from(guard_integer(n.as_str())?),
            _ => return Err(Error::Invalid("guard field value")),
        };
        fields.insert(key, value);
    }
    Ok(fields)
}

/// Append a simulated output (including its single observation stop) followed
/// by a scripted response and the closed-thinking next assistant suffix.
/// The caller checks the selected edge and remaining generation allowance;
/// this helper validates structural framing and preserves every supplied ID.
pub fn append_guard_reply(
    tokenizer: &Tokenizer,
    history: &mut Vec<u32>,
    generated: &[u32],
    reply: &[u32],
    functions: &[FunctionSpec],
) -> Result<()> {
    tokenizer.parse_simulated_call(generated, functions)?;
    if !history.ends_with(&GUARD_SUFFIX) {
        return Err(Error::Invalid("guard continuation framing"));
    }
    let response = reply
        .strip_suffix(&GUARD_SUFFIX)
        .and_then(|r| r.strip_prefix(&[RESPONSE_OPEN]))
        .and_then(|r| r.strip_suffix(&[RESPONSE_CLOSE]))
        .ok_or(Error::Invalid("guard response framing"))?;
    if response.iter().copied().any(framing_id)
        || history
            .len()
            .checked_add(generated.len())
            .and_then(|n| n.checked_add(reply.len()))
            .is_none_or(|n| n > MAX_TOKENS)
    {
        return Err(Error::Invalid("guard reply delimiter or token count"));
    }
    let history_bytes = tokenizer.decoded_len(history)?;
    let generated_bytes = tokenizer.decoded_len(generated)?;
    let reply_bytes = tokenizer.decoded_len(reply)?;
    if history_bytes + generated_bytes + reply_bytes > MAX_BYTES {
        return Err(Error::Invalid("guard continuation decoded bytes"));
    }
    tokenizer.decode(history)?;
    tokenizer.decode(response)?;
    history.extend_from_slice(generated);
    history.extend_from_slice(reply);
    Ok(())
}
