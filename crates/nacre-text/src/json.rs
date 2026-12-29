//! Strict, bounded JSON ingress and the pinned Jinja `tojson` formatting.
//!
//! Keep exact integers and Python float spellings in a local JSON value.
//! serde_json is used for individual strings and finite float formatting,
//! with its ordinary workspace-wide Number and Value semantics.

use std::{
    collections::{BTreeMap, HashMap},
    ops::{Index, Range},
};

use crate::{
    Error, MAX_BYTES, MAX_DEPTH, MAX_FANOUT, MAX_GUARD_BYTES, MAX_GUARD_FIELDS, RenderBudget,
    Result,
    chat::{ChatTrace, SourceField},
};

/// A JSON number with canonical Python spelling. Integers retain every digit;
/// real numbers have been rounded to finite binary64 as in CPython.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JsonNumber(String);

impl JsonNumber {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn is_integer(&self) -> bool {
        !self.0.contains(['.', 'e'])
    }

    pub fn as_i64(&self) -> Option<i64> {
        self.0.parse().ok()
    }

    pub fn as_u64(&self) -> Option<u64> {
        self.0.parse().ok()
    }

    pub fn as_f64(&self) -> Option<f64> {
        self.0.parse::<f64>().ok().filter(|n| n.is_finite())
    }

    fn from_raw(raw: &str) -> Result<Self> {
        if raw.contains(['.', 'e', 'E']) {
            let value = raw
                .parse::<f64>()
                .map_err(|_| Error::Invalid("JSON number"))?;
            return Ok(Self(python_float(value)?));
        }
        if raw.trim_start_matches('-').len() > 4300 {
            return Err(Error::Invalid("JSON integer digit count"));
        }
        Ok(Self(if raw == "-0" { "0" } else { raw }.to_owned()))
    }
}

/// Nacre's exact JSON tree for chat input and parsed tool arguments.
/// Objects are sorted by key and numbers preserve their integer/real kind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Number(JsonNumber),
    String(String),
    Array(Vec<Self>),
    Object(BTreeMap<String, Self>),
}

impl JsonValue {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&Vec<Self>> {
        match self {
            Self::Array(a) => Some(a),
            _ => None,
        }
    }

    pub fn as_object(&self) -> Option<&BTreeMap<String, Self>> {
        match self {
            Self::Object(o) => Some(o),
            _ => None,
        }
    }

    pub fn as_number(&self) -> Option<&JsonNumber> {
        match self {
            Self::Number(n) => Some(n),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        self.as_number()?.as_i64()
    }

    pub fn as_u64(&self) -> Option<u64> {
        self.as_number()?.as_u64()
    }

    pub fn as_f64(&self) -> Option<f64> {
        self.as_number()?.as_f64()
    }

    pub fn get(&self, key: &str) -> Option<&Self> {
        self.as_object()?.get(key)
    }

    pub fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }

    /// Serialize compact JSON while retaining exact integer digits and
    /// checking the same size, depth and fanout limits as rendering.
    pub fn to_json(&self) -> Result<String> {
        let mut out = Text::default();
        out.compact_json_at(self, 0)?;
        Ok(out.finish())
    }
}

impl Index<&str> for JsonValue {
    type Output = Self;

    fn index(&self, key: &str) -> &Self {
        self.get(key).unwrap_or(&Self::Null)
    }
}

impl From<i32> for JsonValue {
    fn from(value: i32) -> Self {
        Self::Number(JsonNumber(value.to_string()))
    }
}

pub fn parse_json(input: &[u8]) -> Result<JsonValue> {
    parse_json_at(input, 0)
}

/// Parse a JSON-as-text value at its enclosing template input depth.
pub(crate) fn parse_json_at(input: &[u8], depth: usize) -> Result<JsonValue> {
    parse(input, false, depth)
}

pub(crate) fn parse(input: &[u8], guard: bool, depth: usize) -> Result<JsonValue> {
    parse_with_source(input, guard, depth, SourceField::Authored, None)
}

/// Identity of a deferred slot while its parsed tree is alive. Decoded keys
/// and argument strings own their buffers, which stay put as the tree moves.
/// A bare item is identified by its containing member and array index.
#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub(crate) struct SourceSlot {
    address: usize,
    item: usize,
}

impl SourceSlot {
    pub(crate) fn member(key: &str) -> Self {
        Self {
            address: key.as_ptr() as usize,
            item: 0,
        }
    }

    pub(crate) fn argument(raw: &str) -> Self {
        Self::member(raw)
    }

    pub(crate) fn item(self, index: usize) -> Self {
        Self {
            item: index + 1,
            ..self
        }
    }
}

pub(crate) type SourceVisitor<'a> = dyn FnMut(Range<usize>, Option<SourceSlot>) -> Result<()> + 'a;

pub(crate) fn parse_chat_source(input: &[u8], source: &mut SourceVisitor<'_>) -> Result<JsonValue> {
    parse_with_source(input, false, 0, SourceField::Chat, Some(source))
}

fn parse_argument_source(
    raw: &str,
    spelling: &[u8],
    depth: usize,
    mut report: impl FnMut(Range<usize>, bool) -> Result<()>,
) -> Result<JsonValue> {
    let mut position = StringPosition {
        decoded: raw,
        spelling,
        at: 0,
        original: 0,
    };
    let value = parse_with_source(
        raw.as_bytes(),
        false,
        depth,
        SourceField::Authored,
        Some(&mut |range, _| {
            let before = position.original;
            let start = position.advance(range.start);
            let end = position.advance(range.end);
            report(before..start, true)?;
            report(start..end, false)
        }),
    )?;
    report(position.original..spelling.len(), true)?;
    Ok(value)
}

/// Translate decoded UTF-8 boundaries through an already validated JSON
/// string interior. The JSON string reader supplies the scalars and validates
/// every escape. Here only their original widths are needed.
struct StringPosition<'a> {
    decoded: &'a str,
    spelling: &'a [u8],
    at: usize,
    original: usize,
}

impl StringPosition<'_> {
    fn advance(&mut self, end: usize) -> usize {
        for ch in self.decoded[self.at..end].chars() {
            self.original += match self.spelling[self.original..] {
                [b'\\', b'u', ..] if ch.len_utf8() == 4 => 12,
                [b'\\', b'u', ..] => 6,
                [b'\\', ..] => 2,
                _ => ch.len_utf8(),
            };
        }
        self.at = end;
        self.original
    }
}

fn parse_with_source(
    input: &[u8],
    guard: bool,
    depth: usize,
    field: SourceField,
    source: Option<&mut SourceVisitor<'_>>,
) -> Result<JsonValue> {
    let max_bytes = if guard { MAX_GUARD_BYTES } else { MAX_BYTES };
    if input.len() > max_bytes {
        return Err(Error::Invalid("JSON input bytes"));
    }
    let input = std::str::from_utf8(input)?;
    let mut parser = Parser {
        input,
        pos: 0,
        guard,
        source,
    };
    let value = parser.value(depth, field, None)?;
    parser.whitespace();
    if parser.pos != input.len() {
        return Err(Error::Invalid("trailing JSON bytes"));
    }
    Ok(value)
}

struct Parser<'a, 'b, 'c> {
    input: &'a str,
    pos: usize,
    guard: bool,
    source: Option<&'b mut SourceVisitor<'c>>,
}

impl Parser<'_, '_, '_> {
    fn source(&mut self, range: Range<usize>, slot: Option<SourceSlot>) -> Result<()> {
        if !range.is_empty()
            && let Some(source) = &mut self.source
        {
            source(range, slot)?;
        }
        Ok(())
    }

    fn peek(&self) -> Option<u8> {
        self.input.as_bytes().get(self.pos).copied()
    }

    fn whitespace(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\r' | b'\n' | b'\t')) {
            self.pos += 1;
        }
    }

    fn consume(&mut self, byte: u8) -> bool {
        if self.peek() == Some(byte) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn expect(&mut self, byte: u8) -> Result<()> {
        if self.consume(byte) {
            Ok(())
        } else {
            Err(Error::Invalid("JSON punctuation"))
        }
    }

    fn string(&mut self) -> Result<String> {
        let start = self.pos;
        self.expect(b'"')?;
        while let Some(byte) = self.peek() {
            self.pos += 1;
            match byte {
                b'"' => return Ok(serde_json::from_str(&self.input[start..self.pos])?),
                b'\\' if self.guard => return Err(Error::Invalid("guard string escape")),
                b'\\' if self.peek().is_some() => self.pos += 1,
                _ => {}
            }
        }
        Err(Error::Invalid("unterminated JSON string"))
    }

    fn literal(&mut self, literal: &str, value: JsonValue) -> Result<JsonValue> {
        if self.input.as_bytes()[self.pos..].starts_with(literal.as_bytes()) {
            self.pos += literal.len();
            Ok(value)
        } else {
            Err(Error::Invalid("JSON literal"))
        }
    }

    fn digits(&mut self) -> Result<()> {
        let start = self.pos;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.pos += 1;
        }
        if self.pos == start {
            return Err(Error::Invalid("JSON number digits"));
        }
        Ok(())
    }

    fn number(&mut self) -> Result<JsonValue> {
        let start = self.pos;
        self.consume(b'-');
        if !self.consume(b'0') {
            self.digits()?;
        }
        if self.consume(b'.') {
            self.digits()?;
        }
        if self.consume(b'e') || self.consume(b'E') {
            if !self.consume(b'+') {
                self.consume(b'-');
            }
            self.digits()?;
        }
        let raw = &self.input[start..self.pos];
        if self.guard {
            return Ok(JsonValue::from(guard_integer(raw)?));
        }
        Ok(JsonValue::Number(JsonNumber::from_raw(raw)?))
    }

    fn value(
        &mut self,
        depth: usize,
        field: SourceField,
        slot: Option<SourceSlot>,
    ) -> Result<JsonValue> {
        self.whitespace();
        let start = self.pos;
        let value = match self.peek() {
            Some(b'{') if depth < MAX_DEPTH && (!self.guard || depth == 0) => {
                return self.object(depth + 1, field);
            }
            Some(b'[') if depth < MAX_DEPTH && !self.guard => {
                return self.array(depth + 1, field, slot);
            }
            Some(b'"') => self.string().map(JsonValue::String),
            Some(b't') => self.literal("true", JsonValue::Bool(true)),
            Some(b'f') => self.literal("false", JsonValue::Bool(false)),
            Some(b'n') if !self.guard => self.literal("null", JsonValue::Null),
            Some(b'-' | b'0'..=b'9') => self.number(),
            _ => Err(Error::Invalid("JSON value or nesting depth")),
        }?;
        if self.source.is_some() && !field.fixed_value(&value) {
            let quote = usize::from(matches!(value, JsonValue::String(_)));
            self.source(
                start + quote..self.pos - quote,
                field.deferred_slot(&value, &self.input[start..self.pos], slot),
            )?;
        }
        Ok(value)
    }

    fn object(&mut self, depth: usize, field: SourceField) -> Result<JsonValue> {
        self.expect(b'{')?;
        self.whitespace();
        let mut fields = BTreeMap::new();
        let max_fields = if self.guard {
            MAX_GUARD_FIELDS
        } else {
            MAX_FANOUT
        };
        if !self.consume(b'}') {
            loop {
                if fields.len() == max_fields {
                    return Err(Error::Invalid("JSON object fanout"));
                }
                self.whitespace();
                let start = self.pos;
                let key = self.string()?;
                if fields.contains_key(&key) {
                    return Err(Error::Invalid("duplicate JSON key"));
                }
                let (child, fixed_key) = if self.source.is_some() {
                    field.member(&key)
                } else {
                    (SourceField::Authored, true)
                };
                if !fixed_key {
                    self.source(start + 1..self.pos - 1, None)?;
                }
                self.whitespace();
                self.expect(b':')?;
                let value = self.value(depth, child, Some(SourceSlot::member(&key)))?;
                fields.insert(key, value);
                self.whitespace();
                if self.consume(b'}') {
                    break;
                }
                self.expect(b',')?;
            }
        }
        Ok(JsonValue::Object(fields))
    }

    fn array(
        &mut self,
        depth: usize,
        field: SourceField,
        slot: Option<SourceSlot>,
    ) -> Result<JsonValue> {
        self.expect(b'[')?;
        self.whitespace();
        let mut values = Vec::new();
        if !self.consume(b']') {
            loop {
                if values.len() == MAX_FANOUT {
                    return Err(Error::Invalid("JSON array fanout"));
                }
                values.push(self.value(
                    depth,
                    field.element(),
                    slot.map(|slot| slot.item(values.len())),
                )?);
                self.whitespace();
                if self.consume(b']') {
                    break;
                }
                self.expect(b',')?;
            }
        }
        Ok(JsonValue::Array(values))
    }
}

pub(crate) fn guard_integer(raw: &str) -> Result<i32> {
    let digits = raw.strip_prefix('-').unwrap_or(raw);
    if raw != "0"
        && (digits.is_empty()
            || digits.starts_with('0')
            || !digits.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(Error::Invalid("guard integer syntax"));
    }
    raw.parse::<i32>()
        .map_err(|_| Error::Invalid("guard integer range"))
}

type ChatVisitor<'a> = dyn FnMut(ChatTrace, Option<&mut RenderBudget>) -> Result<()> + 'a;

pub(crate) struct ReplaySources<'a> {
    json: &'a [u8],
    slots: HashMap<SourceSlot, usize>,
    pending: Vec<(Range<usize>, SourceUse)>,
    authored_arguments: Vec<Range<usize>>,
}

enum SourceUse {
    Unused,
    Fixed,
    Argument(Range<usize>),
}

impl<'a> ReplaySources<'a> {
    pub(crate) fn new(json: &'a [u8]) -> Self {
        Self {
            json,
            slots: HashMap::new(),
            pending: Vec::new(),
            authored_arguments: Vec::new(),
        }
    }

    pub(crate) fn defer(&mut self, slot: SourceSlot, bytes: Range<usize>) -> Result<()> {
        self.slots.try_reserve(1).map_err(Error::Allocation)?;
        self.pending.try_reserve(1).map_err(Error::Allocation)?;
        let prior = self.slots.insert(slot, self.pending.len());
        debug_assert!(prior.is_none());
        self.pending.push((bytes, SourceUse::Unused));
        Ok(())
    }

    fn fix(&mut self, slot: SourceSlot) {
        if let Some(&index) = self.slots.get(&slot) {
            self.pending[index].1 = SourceUse::Fixed;
        }
    }

    fn parse_arguments(&mut self, raw: &str, depth: usize) -> Result<JsonValue> {
        let index = self.slots[&SourceSlot::argument(raw)];
        let (bytes, usage) = &mut self.pending[index];
        let authored = &mut self.authored_arguments;
        let start = authored.len();
        let value =
            parse_argument_source(raw, &self.json[bytes.clone()], depth, |range, fixed| {
                if !fixed {
                    authored.try_reserve(1).map_err(Error::Allocation)?;
                    authored.push(bytes.start + range.start..bytes.start + range.end);
                }
                Ok(())
            })?;
        *usage = SourceUse::Argument(start..authored.len());
        Ok(value)
    }

    fn finish(&self, mut report: impl FnMut(Range<usize>, bool) -> Result<()>) -> Result<()> {
        for (bytes, usage) in &self.pending {
            match usage {
                SourceUse::Unused => report(bytes.clone(), false)?,
                SourceUse::Fixed => report(bytes.clone(), true)?,
                SourceUse::Argument(ranges) => {
                    let mut at = bytes.start;
                    for range in &self.authored_arguments[ranges.clone()] {
                        if at < range.start {
                            report(at..range.start, true)?;
                        }
                        report(range.clone(), false)?;
                        at = range.end;
                    }
                    if at < bytes.end {
                        report(at..bytes.end, true)?;
                    }
                }
            }
        }
        Ok(())
    }
}

/// Checked text builder. The rendered limit also applies to JSON subframes.
pub(crate) struct Text<'a> {
    text: String,
    reviewed: Option<usize>,
    budget: Option<&'a mut RenderBudget>,
    chat_trace: Option<&'a mut ChatVisitor<'a>>,
    sources: Option<&'a mut ReplaySources<'a>>,
}

impl Default for Text<'_> {
    fn default() -> Self {
        Self::new(None, None)
    }
}

impl<'a> Text<'a> {
    pub(crate) fn new(reviewed: Option<usize>, budget: Option<&'a mut RenderBudget>) -> Self {
        Self {
            text: String::new(),
            reviewed: reviewed.filter(|&limit| limit < MAX_BYTES),
            budget,
            chat_trace: None,
            sources: None,
        }
    }

    pub(crate) fn with_chat_trace(mut self, trace: &'a mut ChatVisitor<'a>) -> Self {
        self.chat_trace = Some(trace);
        self
    }

    pub(crate) fn with_sources(mut self, sources: &'a mut ReplaySources<'a>) -> Self {
        self.sources = Some(sources);
        self
    }

    pub(crate) fn fixed_slot(&mut self, slot: SourceSlot) {
        if let Some(sources) = &mut self.sources {
            sources.fix(slot);
        }
    }

    pub(crate) fn read_member<'v>(
        &mut self,
        object: &'v BTreeMap<String, JsonValue>,
        key: &str,
        fixed: impl FnOnce(&JsonValue) -> bool,
    ) -> Option<&'v JsonValue> {
        if self.sources.is_some() {
            let (key, value) = object.get_key_value(key)?;
            if fixed(value) {
                self.fixed_slot(SourceSlot::member(key));
            }
            Some(value)
        } else {
            object.get(key)
        }
    }

    pub(crate) fn parse_arguments(&mut self, raw: &str, depth: usize) -> Result<JsonValue> {
        // The typed parser reads these bytes once. Its trace cursor advances
        // alongside it and touches at most one source spelling per scalar.
        self.visit(raw.len())?;
        if let Some(sources) = self.sources.as_deref_mut().filter(|_| !raw.is_empty()) {
            sources.parse_arguments(raw, depth)
        } else {
            parse_json_at(raw.as_bytes(), depth)
        }
    }

    pub(crate) fn finish_sources(&mut self) -> Result<()> {
        if let Some(sources) = &self.sources {
            let trace = self.chat_trace.as_mut().expect("replay source visitor");
            sources.finish(|bytes, fixed| {
                trace(
                    ChatTrace::ReplayedSource { bytes, fixed },
                    self.budget.as_deref_mut(),
                )
            })?;
        }
        Ok(())
    }

    pub(crate) fn chat_field(
        &mut self,
        kind: crate::chat::ChatField,
        write: impl FnOnce(&mut Self) -> Result<()>,
    ) -> Result<()> {
        use crate::chat::ChatBoundary;
        if let Some(fields) = &mut self.chat_trace {
            fields(
                ChatTrace::Rendered(ChatBoundary::Enter(kind, self.text.len())),
                self.budget.as_deref_mut(),
            )?;
        }
        write(self)?;
        if let Some(fields) = &mut self.chat_trace {
            fields(
                ChatTrace::Rendered(ChatBoundary::Leave(self.text.len())),
                self.budget.as_deref_mut(),
            )?;
        }
        Ok(())
    }

    pub(crate) fn traces_chat(&self) -> bool {
        self.chat_trace.is_some()
    }

    pub(crate) fn scratch(&mut self) -> Text<'_> {
        Text::new(None, self.budget.as_deref_mut())
    }

    pub(crate) fn visit(&mut self, count: usize) -> Result<()> {
        if let Some(budget) = &mut self.budget {
            budget.visits = budget
                .visits
                .checked_sub(count)
                .ok_or(Error::RenderVisitLimit)?;
        }
        Ok(())
    }

    fn remaining(&self) -> usize {
        self.reviewed.unwrap_or(MAX_BYTES) - self.text.len()
    }

    pub(crate) fn require_remaining(&self, bytes: usize) -> Result<()> {
        if bytes <= self.remaining() {
            Ok(())
        } else if self.reviewed.is_some() {
            Err(Error::EncodingLimit)
        } else {
            Err(Error::Invalid("rendered bytes"))
        }
    }

    pub(crate) fn push(&mut self, text: &str) -> Result<()> {
        self.visit(1)?;
        let remaining = self.remaining();
        if text.len() <= remaining {
            return self.copy(text);
        }
        if self.reviewed.is_some() {
            self.copy(&text[..text.floor_char_boundary(remaining)])?;
            return Err(Error::EncodingLimit);
        }
        Err(Error::Invalid("rendered bytes"))
    }

    fn copy(&mut self, text: &str) -> Result<()> {
        if self
            .budget
            .as_ref()
            .is_some_and(|budget| budget.copied < text.len())
        {
            return Err(Error::RenderCopyLimit);
        }
        self.text
            .try_reserve(text.len())
            .map_err(Error::Allocation)?;
        if let Some(budget) = &mut self.budget {
            budget.copied -= text.len();
        }
        self.text.push_str(text);
        Ok(())
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.text
    }

    pub(crate) fn finish(self) -> String {
        self.text
    }

    pub(crate) fn equal_text(&mut self, left: &str, right: &str) -> Result<bool> {
        if left.len() != right.len() {
            return Ok(false);
        }
        self.visit(left.len())?;
        Ok(left == right)
    }

    pub(crate) fn equal_objects(
        &mut self,
        left: &BTreeMap<String, JsonValue>,
        right: &BTreeMap<String, JsonValue>,
    ) -> Result<bool> {
        if left.len() != right.len() {
            return Ok(false);
        }
        for ((key, value), (other_key, other_value)) in left.iter().zip(right) {
            self.visit(1)?;
            if !self.equal_text(key, other_key)? || !self.equal_json(value, other_value)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn equal_json(&mut self, left: &JsonValue, right: &JsonValue) -> Result<bool> {
        self.visit(1)?;
        match (left, right) {
            (JsonValue::Object(left), JsonValue::Object(right)) => self.equal_objects(left, right),
            (JsonValue::Array(left), JsonValue::Array(right)) if left.len() == right.len() => {
                for (left, right) in left.iter().zip(right) {
                    if !self.equal_json(left, right)? {
                        return Ok(false);
                    }
                }
                Ok(true)
            }
            (JsonValue::String(left), JsonValue::String(right)) => self.equal_text(left, right),
            (JsonValue::Number(left), JsonValue::Number(right)) => {
                self.equal_text(left.as_str(), right.as_str())
            }
            _ => Ok(left == right),
        }
    }

    fn quoted(&mut self, string: &str) -> Result<()> {
        if self.reviewed.is_none() && string.len() > self.remaining() {
            return Err(Error::Invalid("JSON string bytes"));
        }
        // CPython json.dumps(ensure_ascii=False): escape JSON punctuation and
        // controls, retaining non-ASCII scalars. Check the bound as we emit.
        self.push("\"")?;
        let mut start = 0;
        let mut i = 0;
        while i < string.len() {
            self.visit(1)?;
            let c = string[i..]
                .chars()
                .next()
                .expect("nonempty JSON string suffix");
            let escape = match c {
                '"' => "\\\"",
                '\\' => "\\\\",
                '\u{0008}' => "\\b",
                '\u{000c}' => "\\f",
                '\n' => "\\n",
                '\r' => "\\r",
                '\t' => "\\t",
                c if c < ' ' => {
                    self.push(&string[start..i])?;
                    self.push(&format!("\\u{:04x}", c as u32))?;
                    start = i + 1;
                    i += 1;
                    continue;
                }
                _ => "",
            };
            let end = i + c.len_utf8();
            if !escape.is_empty() {
                self.push(&string[start..i])?;
                self.push(escape)?;
                start = end;
            } else if end - start > self.remaining() {
                return self.push(&string[start..end]);
            }
            i = end;
        }
        self.push(&string[start..])?;
        self.push("\"")
    }

    pub(crate) fn json(&mut self, value: &JsonValue) -> Result<()> {
        self.json_at(value, 0, true)
    }

    /// Validate typed chat input, including a compact JSON byte bound. This
    /// shares the recursive depth/fanout and number checks with rendering.
    pub(crate) fn compact_json_at(&mut self, value: &JsonValue, depth: usize) -> Result<()> {
        self.json_at(value, depth, false)
    }

    pub(crate) fn json_key(&mut self, key: &str) -> Result<()> {
        self.quoted(key)
    }

    fn json_at(&mut self, value: &JsonValue, depth: usize, spaced: bool) -> Result<()> {
        self.visit(1)?;
        let comma = if spaced { ", " } else { "," };
        let colon = if spaced { ": " } else { ":" };
        match value {
            JsonValue::Null => self.push("null"),
            JsonValue::Bool(b) => self.push(if *b { "true" } else { "false" }),
            JsonValue::Number(number) => self.push(number.as_str()),
            JsonValue::String(string) => self.quoted(string),
            JsonValue::Array(values) => {
                if depth >= MAX_DEPTH || values.len() > MAX_FANOUT {
                    return Err(Error::Invalid("JSON array depth or fanout"));
                }
                self.push("[")?;
                for (i, item) in values.iter().enumerate() {
                    if i != 0 {
                        self.push(comma)?;
                    }
                    self.json_at(item, depth + 1, spaced)?;
                }
                self.push("]")
            }
            JsonValue::Object(object) => {
                if depth >= MAX_DEPTH || object.len() > MAX_FANOUT {
                    return Err(Error::Invalid("JSON object depth or fanout"));
                }
                self.push("{")?;
                for (i, (key, item)) in object.iter().enumerate() {
                    if i != 0 {
                        self.push(comma)?;
                    }
                    self.quoted(key)?;
                    self.push(colon)?;
                    self.json_at(item, depth + 1, spaced)?;
                }
                self.push("}")
            }
        }
    }
}

/// Python's JSON encoder emits finite floats in their shortest round-tripping
/// form, with an explicit sign and at least two exponent digits.
fn python_float(value: f64) -> Result<String> {
    // serde_json's pinned shortest-decimal formatter uses nearest, ties to
    // even. Rust's std Debug can choose the other decimal at a midpoint.
    let rendered = serde_json::Number::from_f64(value)
        .ok_or(Error::Invalid("nonfinite JSON number"))?
        .to_string();
    let rendered = rendered.as_str();
    if let Some((mantissa, exponent)) = rendered.split_once('e') {
        let exponent = exponent
            .parse::<i32>()
            .map_err(|_| Error::Invalid("JSON exponent"))?;
        Ok(format!("{mantissa}e{exponent:+03}"))
    } else {
        // The JSON formatter uses fixed notation through decimal exponent -5;
        // CPython switches to scientific notation at -5.
        let (sign, unsigned) = rendered
            .strip_prefix('-')
            .map_or(("", rendered), |s| ("-", s));
        if let Some(digits) = unsigned.strip_prefix("0.0000").filter(|s| {
            s.as_bytes()
                .first()
                .is_some_and(|b| matches!(b, b'1'..=b'9'))
        }) {
            let (first, rest) = digits.split_at(1);
            let point = if rest.is_empty() { "" } else { "." };
            Ok(format!("{sign}{first}{point}{rest}e-05"))
        } else {
            Ok(rendered.to_owned())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typed_argument_ranges_cover_the_original_escapes() {
        let spelling = r#"\u0009\u007b \"na\u006de\uD834\uDD1E\" \u003a [\u0022é\\n\\u00df\/\uD834\uDD1E\u0022, 1.00e+2], \"x\": fa\u006cse\u007d\r"#;
        let decoded: String = serde_json::from_str(&format!("\"{spelling}\"")).unwrap();
        let mut at = 0;
        let mut authored = Vec::new();
        let value = parse_argument_source(&decoded, spelling.as_bytes(), 6, |range, fixed| {
            assert_eq!(range.start, at);
            at = range.end;
            if !fixed {
                authored.push(&spelling[range]);
            }
            Ok(())
        })
        .unwrap();
        assert_eq!(at, spelling.len());
        assert_eq!(value, parse_json_at(decoded.as_bytes(), 6).unwrap());
        assert_eq!(
            authored,
            [
                r"na\u006de\uD834\uDD1E",
                r"é\\n\\u00df\/\uD834\uDD1E",
                "1.00e+2",
                "x",
                r"fa\u006cse",
            ]
        );
    }
}
