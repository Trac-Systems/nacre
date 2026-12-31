//! Interpretation of the schema dictionary shapes (spec 13 §1.1) and
//! validation over raw JSON tokens.

use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    str,
};

use super::{
    codec::Value,
    manifest::{
        Field, Operation, Output,
        schema::{
            ACTION_BATCH_MIN, Code, ENUM_VALUES, HASH_HEX_CHARS, JSON_DEPTH, LABEL_BYTES, PAGE_MAX,
            PAGE_MIN, READ_BYTES, READ_MIN, SCHEMAS, SUBMIT_LANES, TEMPLATE_ARGUMENTS,
            TEMPLATE_DEPTH, TEMPLATE_FANOUT, TEXT_BYTES,
        },
    },
};

mod json_schema;
pub(super) mod wire;

type Result<T> = std::result::Result<T, Code>;
const INVALID: Code = Code::InvalidArgument;
const LARGE: Code = Code::TooLarge;
// Include the operation wrapper in the template depth measured from the JSON root.
const TEMPLATE_REQUEST_DEPTH: usize = TEMPLATE_DEPTH + 1;

pub(super) enum Shape<'a> {
    AnyOf(Vec<Self>),
    Object(Vec<Member<'a>>),
    PairedNulls {
        fields: Vec<Member<'a>>,
        pair: [&'a str; 2],
    },
    Array(Box<Self>, usize, usize),
    Text(usize, TextRule<'a>),
    Bytes(usize),
    Wire {
        owner: wire::Owner,
        name: &'a str,
        tag: Option<u8>,
    },
    Bool,
    True,
    False,
    Null,
    U32(usize, usize),
    Json(usize),
}

pub(super) struct Member<'a> {
    name: &'a str,
    required: bool,
    shape: Shape<'a>,
}

pub(super) enum TextRule<'a> {
    Plain,
    U64,
    PositiveU64,
    U128,
    I128,
    Hash,
    Literal(&'a str),
    Enum(&'static [&'static str]),
    Arguments,
}

// Only trusted declarations enter this compiler. Delimiters inside a nested
// record, array or generic parameter belong to that expression.
fn split<'a>(shape: &'a str, separator: &'static str) -> impl Iterator<Item = &'a str> {
    let mut rest = Some(shape);
    std::iter::from_fn(move || {
        let input = rest.take()?;
        let mut depth = 0;
        let mut quoted = false;
        for (index, ch) in input.char_indices() {
            if depth == 0 && !quoted && input[index..].starts_with(separator) {
                rest = Some(&input[index + separator.len()..]);
                return Some(&input[..index]);
            }
            match ch {
                '"' => quoted = !quoted,
                '{' | '[' | '<' if !quoted => depth += 1,
                '}' | ']' | '>' if !quoted => depth -= 1,
                _ => {}
            }
        }
        Some(input)
    })
}

fn dictionary(name: &str) -> Option<&'static str> {
    SCHEMAS
        .iter()
        .find(|(key, _)| *key == name)
        .map(|(_, shape)| *shape)
}

impl<'a> Shape<'a> {
    fn enum_field(owner: &str, name: &str) -> Option<Self> {
        ENUM_VALUES
            .iter()
            .find(|(key, _)| key.split_once('.') == Some((owner, name)))
            .map(|(_, values)| Self::Text(LABEL_BYTES, TextRule::Enum(values)))
    }

    pub(super) fn fields(fields: &[Field]) -> Result<Shape<'static>> {
        fields
            .iter()
            .map(Member::compile)
            .collect::<Result<Vec<_>>>()
            .map(Shape::Object)
    }

    pub(super) fn compile(expression: &'a str) -> Result<Self> {
        Self::compile_with(expression, "", None)
    }

    fn compile_with(expression: &'a str, owner: &str, parameter: Option<&'a str>) -> Result<Self> {
        let expression = expression.trim();
        let mut alternatives = split(expression, " or ")
            .flat_map(|alt| split(alt, "|"))
            .peekable();
        let first = alternatives.next().ok_or(Code::Internal)?;
        if alternatives.peek().is_some() {
            return std::iter::once(first)
                .chain(alternatives)
                .map(|alt| Self::compile_with(alt, owner, parameter))
                .collect::<Result<_>>()
                .map(Self::AnyOf);
        }
        if let Some(record) = expression
            .strip_prefix('{')
            .and_then(|s| s.strip_suffix('}'))
        {
            let fields = split(record, ",")
                .filter(|field| !field.is_empty())
                .map(|field| {
                    let (name, expression) = field.split_once(':').ok_or(Code::Internal)?;
                    let name = name.trim();
                    let (name, required) =
                        name.strip_suffix('?').map_or((name, true), |n| (n, false));
                    let mut shape = Self::compile_with(expression, "", parameter)?;
                    if let Some(enumerated) = Self::enum_field(owner, name) {
                        shape = enumerated;
                    }
                    if matches!(owner, "Submit" | "TransferSubmit") && name == "lane" {
                        shape = Self::U32(0, SUBMIT_LANES - 1);
                    }
                    if owner == "Ref<T>" && name == "type" {
                        shape = Self::Text(
                            LABEL_BYTES,
                            TextRule::Literal(parameter.ok_or(Code::Internal)?),
                        );
                    }
                    if owner == "Tool" && name == "function" {
                        let Self::Object(fields) = &mut shape else {
                            return Err(Code::Internal);
                        };
                        let parameters = fields
                            .iter_mut()
                            .find(|field| field.name == "parameters")
                            .ok_or(Code::Internal)?;
                        parameters.shape = Self::Json(TEMPLATE_REQUEST_DEPTH);
                    }
                    // §1.1 embeds strict JSON inside the Text field of a Call.
                    if owner == "Call" && name == "function" {
                        let Self::Object(fields) = &mut shape else {
                            return Err(Code::Internal);
                        };
                        let arguments = fields
                            .iter_mut()
                            .find(|field| field.name == "arguments")
                            .ok_or(Code::Internal)?;
                        arguments.shape = Self::Text(TEXT_BYTES, TextRule::Arguments);
                    }
                    Ok(Member {
                        name,
                        required,
                        shape,
                    })
                })
                .collect::<Result<Vec<_>>>()?;
            return Ok(if matches!(owner, "Submit" | "TransferSubmit") {
                Self::PairedNulls {
                    fields,
                    pair: ["sponsor", "payer_proof"],
                }
            } else {
                Self::Object(fields)
            });
        }
        if let Some(array) = expression
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
        {
            let mut parts = split(array, ",");
            let item = Self::compile_with(parts.next().ok_or(Code::Internal)?, "", parameter)?;
            let max = parts
                .next()
                .and_then(|n| n.parse().ok())
                .ok_or(Code::Internal)?;
            return Ok(Self::Array(Box::new(item), 0, max));
        }
        if let Some((kind, arg)) = expression.split_once('<') {
            let arg = arg.strip_suffix('>').ok_or(Code::Internal)?;
            return match kind {
                "Ref" | "Page" => {
                    let name = if kind == "Ref" { "Ref<T>" } else { "Page<T>" };
                    Self::compile_with(dictionary(name).ok_or(Code::Internal)?, name, Some(arg))
                }
                "bytes" => Ok(Self::Bytes(arg.parse().map_err(|_| Code::Internal)?)),
                "Text" => Ok(Self::Text(
                    arg.parse().map_err(|_| Code::Internal)?,
                    TextRule::Plain,
                )),
                "Wire" => Ok(Self::Wire {
                    owner: wire::Owner::named(arg).ok_or(Code::Internal)?,
                    name: arg,
                    tag: None,
                }),
                _ => Err(Code::Internal),
            };
        }
        if let Some(literal) = expression
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
        {
            return Ok(Self::Text(literal.len(), TextRule::Literal(literal)));
        }
        Ok(match expression {
            "U" => Self::U32(0, u32::MAX as usize),
            "N" => Self::Text(20, TextRule::U64),
            "A" => Self::Text(39, TextRule::U128),
            "i128" => Self::Text(40, TextRule::I128),
            "H" => Self::Text(HASH_HEX_CHARS, TextRule::Hash),
            "Label" => Self::Text(LABEL_BYTES, TextRule::Plain),
            "Text" => Self::Text(TEXT_BYTES, TextRule::Plain),
            "Code" => Self::Text(LABEL_BYTES, TextRule::Enum(Code::ALL)),
            "B" => Self::Bool,
            "true" => Self::True,
            "false" => Self::False,
            "null" => Self::Null,
            "JSON" => Self::Json(JSON_DEPTH),
            "T" | "Result" => Self::compile(parameter.ok_or(Code::Internal)?)?,
            name => Self::compile_with(dictionary(name).ok_or(Code::Internal)?, name, parameter)?,
        })
    }

    pub(super) fn request(operation: &Operation) -> Result<Self> {
        let fields = operation
            .fields()
            .map(|field| {
                let mut member = Member::compile(field)?;
                if let Some(enumerated) = Self::enum_field(operation.name, field.name) {
                    member.shape = enumerated;
                }
                match (field.name, operation.name, &mut member.shape) {
                    ("action", _, Self::Wire { tag, .. }) => *tag = operation.tag(),
                    ("items", "wallet/training-request", Self::Array(_, min, _)) => *min = 1,
                    ("actions", "wallet/actions", Self::Array(_, min, _)) => {
                        *min = ACTION_BATCH_MIN
                    }
                    ("limit", _, Self::U32(min, max)) => (*min, *max) = (PAGE_MIN, PAGE_MAX),
                    ("length", "jobs/read", Self::U32(min, max)) => {
                        (*min, *max) = (READ_MIN, READ_BYTES)
                    }
                    ("mode", "node/relay-set", Self::U32(_, max)) => *max = 2,
                    _ => {}
                }
                Ok(member)
            })
            .collect::<Result<Vec<_>>>()?;
        if operation.name == "model/follow" {
            return Ok(Self::AnyOf(
                fields
                    .into_iter()
                    .map(|field| {
                        Self::Object(vec![Member {
                            required: true,
                            shape: if field.name == "head" {
                                Self::True
                            } else {
                                Self::Text(20, TextRule::PositiveU64)
                            },
                            ..field
                        }])
                    })
                    .collect(),
            ));
        }
        Ok(Self::Object(fields))
    }

    pub(super) fn result(operation: &Operation) -> Result<Shape<'static>> {
        match operation.output {
            Output::Immediate(name) => Shape::compile(name),
            // The live connections page also reports the blind relay mode,
            // list size and relayed peers (11 §7).
            Output::Page(item) if operation.name == "node/relay-status" => {
                let Shape::Object(mut members) = Shape::page(item)? else {
                    return Err(Code::Internal);
                };
                members.push(Member {
                    name: "relaying",
                    required: false,
                    shape: Shape::compile("Relaying")?,
                });
                Ok(Shape::Object(members))
            }
            Output::Page(item) => Shape::page(item),
            Output::Job(_) | Output::StoredCollection(_) => Shape::compile("Job"),
            Output::StoredPage(first, second) => Ok(Shape::AnyOf(vec![
                Shape::page(first)?,
                Shape::page(second)?,
            ])),
        }
    }

    /// Job outputs naming owner objects are handled by those owner's writers.
    pub(super) fn local_result(name: &'a str) -> Result<Self> {
        dictionary(name).ok_or(Code::Unsupported)?;
        Self::compile(name)
    }

    pub(super) fn page(item: &'a str) -> Result<Self> {
        Self::compile_with(
            dictionary("Page<T>").ok_or(Code::Internal)?,
            "Page<T>",
            Some(item),
        )
    }

    pub(super) fn response(result: Self) -> Result<Self> {
        use super::manifest::schema::RESPONSE_ENVELOPE;
        let (success, failure) = RESPONSE_ENVELOPE.split_once(" or ").ok_or(Code::Internal)?;
        let Self::Object(mut fields) = Self::compile_with(success, "", Some("null"))? else {
            return Err(Code::Internal);
        };
        let data = fields
            .iter_mut()
            .find(|field| field.name == "data")
            .ok_or(Code::Internal)?;
        data.shape = result;
        Ok(Self::AnyOf(vec![
            Self::Object(fields),
            Self::compile(failure)?,
        ]))
    }
}

impl<'a> Member<'a> {
    fn compile(field: &Field) -> Result<Self> {
        Ok(Self {
            name: field.name,
            required: field.required,
            shape: Shape::compile(field.schema)?,
        })
    }
}

pub(super) fn validate(input: &str, shape: &Shape<'_>) -> Result<()> {
    Parser::new(input).complete(shape)
}

pub(super) fn decode(input: &str, shape: &Shape<'_>) -> Result<Value> {
    after_validation(input, shape, || Parser::new(input).materialize())
}

/// Visit checked rows in a host document without building a value tree for the
/// entire array. The caller supplies the document's byte and row bounds.
pub(super) fn visit_versioned_rows(
    input: &str,
    collection: &str,
    row: Shape<'_>,
    max_rows: usize,
    mut visit: impl FnMut(Value) -> Result<()>,
) -> Result<()> {
    let fields = [
        Member {
            name: "version",
            required: true,
            shape: Shape::U32(1, 1),
        },
        Member {
            name: collection,
            required: true,
            shape: Shape::Array(Box::new(row), 0, max_rows),
        },
    ];
    let mut parser = Parser::new(input);
    parser.whitespace();
    parser.object_fields(&fields, 1, |parser, field| match &field.shape {
        Shape::Array(item, _, max) => {
            limit(2, JSON_DEPTH)?;
            parser.whitespace();
            parser.container(b'[', b']', *max, LARGE, |parser| {
                let mut row = *parser;
                parser.value(item, 2)?;
                visit(row.materialize()?)
            })?;
            Ok(())
        }
        shape => parser.value(shape, 1),
    })?;
    parser.whitespace();
    check(parser.pos == input.len())
}

fn after_validation<T>(
    input: &str,
    shape: &Shape<'_>,
    build: impl FnOnce() -> Result<T>,
) -> Result<T> {
    validate(input, shape)?;
    build()
}

#[derive(Clone, Copy)]
struct Parser<'a> {
    raw: &'a str,
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(raw: &'a str) -> Self {
        Self { raw, pos: 0 }
    }

    fn complete(&mut self, shape: &Shape<'_>) -> Result<()> {
        self.value(shape, 0)?;
        self.whitespace();
        check(self.pos == self.raw.len())
    }

    fn peek(&self) -> Option<u8> {
        self.raw.as_bytes().get(self.pos).copied()
    }

    fn whitespace(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\r' | b'\n' | b'\t')) {
            self.pos += 1;
        }
    }

    fn consume(&mut self, byte: u8) -> bool {
        if self.peek() != Some(byte) {
            return false;
        }
        self.pos += 1;
        true
    }

    fn expect(&mut self, byte: u8) -> Result<()> {
        check(self.consume(byte))
    }

    fn literal(&mut self, literal: &str) -> Result<()> {
        check(self.raw[self.pos..].starts_with(literal))?;
        self.pos += literal.len();
        Ok(())
    }

    fn token(&mut self) -> &'a str {
        let start = self.pos;
        while matches!(
            self.peek(),
            Some(b'-' | b'+' | b'.' | b'0'..=b'9' | b'e' | b'E')
        ) {
            self.pos += 1;
        }
        &self.raw[start..self.pos]
    }

    // Count decoded UTF-8 bytes before unescaping. Unescaped strings borrow
    // directly from the request. Escaped strings can allocate only after passing.
    fn string_token(&mut self, max: usize) -> Result<(&'a str, bool)> {
        self.expect(b'"')?;
        let start = self.pos - 1;
        let mut escaped = false;
        let mut length = 0;
        loop {
            let byte = self.peek().ok_or(INVALID)?;
            self.pos += 1;
            length += match byte {
                b'"' => return Ok((&self.raw[start..self.pos], escaped)),
                b'\\' => {
                    escaped = true;
                    self.escape_len()?
                }
                0..=31 => return Err(INVALID),
                // The whole input is UTF-8. Each unescaped byte counts once.
                _ => 1,
            };
            limit(length, max)?;
        }
    }

    fn escape_len(&mut self) -> Result<usize> {
        let escape = self.peek().ok_or(INVALID)?;
        self.pos += 1;
        match escape {
            b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => Ok(1),
            b'u' => match self.hex_quad()? {
                0..=0x7f => Ok(1),
                0x80..=0x7ff => Ok(2),
                0xd800..=0xdbff => {
                    self.expect(b'\\')?;
                    self.expect(b'u')?;
                    check(matches!(self.hex_quad()?, 0xdc00..=0xdfff))?;
                    Ok(4)
                }
                0xdc00..=0xdfff => Err(INVALID),
                _ => Ok(3),
            },
            _ => Err(INVALID),
        }
    }

    fn hex_quad(&mut self) -> Result<u16> {
        let mut value = 0;
        for _ in 0..4 {
            let nibble = match self.peek() {
                Some(byte @ b'0'..=b'9') => byte - b'0',
                Some(byte @ b'a'..=b'f') => byte - b'a' + 10,
                Some(byte @ b'A'..=b'F') => byte - b'A' + 10,
                _ => return Err(INVALID),
            };
            self.pos += 1;
            value = (value << 4) + u16::from(nibble);
        }
        Ok(value)
    }

    fn string(&mut self, max: usize) -> Result<Cow<'a, str>> {
        let (token, escaped) = self.string_token(max)?;
        if escaped {
            match nacre_text::parse_json(token.as_bytes()) {
                Ok(nacre_text::JsonValue::String(value)) => Ok(Cow::Owned(value)),
                _ => Err(INVALID),
            }
        } else {
            Ok(Cow::Borrowed(&token[1..token.len() - 1]))
        }
    }

    fn value(&mut self, shape: &Shape<'_>, depth: usize) -> Result<()> {
        self.whitespace();
        match shape {
            Shape::AnyOf(shapes) => {
                let mut error = INVALID;
                for shape in shapes {
                    let mut trial = *self;
                    match trial.value(shape, depth) {
                        Ok(()) => {
                            *self = trial;
                            return Ok(());
                        }
                        Err(LARGE) => error = LARGE,
                        Err(Code::Internal) => return Err(Code::Internal),
                        Err(_) => {}
                    }
                }
                Err(error)
            }
            Shape::Object(fields) => self.object_fields(fields, depth + 1, |parser, field| {
                parser.value(&field.shape, depth + 1)
            }),
            Shape::PairedNulls { fields, pair } => {
                let mut nulls = 0;
                self.object_fields(fields, depth + 1, |parser, field| {
                    parser.whitespace();
                    if pair.contains(&field.name) && parser.peek() == Some(b'n') {
                        nulls += 1;
                    }
                    parser.value(&field.shape, depth + 1)
                })?;
                check(nulls == 0 || nulls == pair.len())
            }
            Shape::Array(item, min, max) => {
                limit(depth + 1, JSON_DEPTH)?;
                let count = self.container(b'[', b']', *max, LARGE, |parser| {
                    parser.value(item, depth + 1)
                })?;
                check(count >= *min)
            }
            Shape::Text(max, rule) => self.text(*max, rule, depth),
            Shape::Bytes(max) => {
                let text = self.string(wire::base64_len(*max))?;
                wire::base64_size(&text, *max).map(|_| ())
            }
            Shape::Wire { owner, tag, .. } => {
                let text = self.string(wire::base64_len(owner.max()))?;
                owner.validate(&text, *tag)
            }
            Shape::Bool => self.boolean(),
            Shape::True => self.literal("true"),
            Shape::False => self.literal("false"),
            Shape::Null => self.literal("null"),
            Shape::U32(min, max) => {
                let value = decimal::<u32>(self.token(), false)? as usize;
                check((*min..=*max).contains(&value))
            }
            Shape::Json(max_depth) => self.embedded(depth, TEMPLATE_FANOUT, *max_depth),
        }
    }

    fn text(&mut self, max: usize, rule: &TextRule<'_>, depth: usize) -> Result<()> {
        let result = self.string(max);
        // Representation widths are syntax, while Text and Label are byte caps.
        let text = match rule {
            TextRule::Plain | TextRule::Enum(_) | TextRule::Arguments => result?,
            _ => result.map_err(|_| INVALID)?,
        };
        match rule {
            TextRule::Plain => Ok(()),
            TextRule::U64 => decimal::<u64>(&text, false).map(|_| ()),
            TextRule::PositiveU64 => check(decimal::<u64>(&text, false)? > 0),
            TextRule::U128 => decimal::<u128>(&text, false).map(|_| ()),
            TextRule::I128 => decimal::<i128>(&text, true).map(|_| ()),
            TextRule::Hash => check(
                text.len() == HASH_HEX_CHARS
                    && text
                        .bytes()
                        .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')),
            ),
            TextRule::Literal(value) => check(text == *value),
            TextRule::Enum(values) => check(values.contains(&text.as_ref())),
            TextRule::Arguments => {
                let mut parser = Parser::new(&text);
                parser.whitespace();
                parser.embedded(depth, TEMPLATE_ARGUMENTS, TEMPLATE_REQUEST_DEPTH)?;
                parser.whitespace();
                check(parser.pos == text.len())
            }
        }
    }

    fn boolean(&mut self) -> Result<()> {
        if self.peek() == Some(b't') {
            self.literal("true")
        } else {
            self.literal("false")
        }
    }

    // Check the next member count before walking either its name or value.
    // The Rust value tree is built only after this complete pass succeeds.
    fn container(
        &mut self,
        open: u8,
        close: u8,
        max: usize,
        overflow: Code,
        mut member: impl FnMut(&mut Self) -> Result<()>,
    ) -> Result<usize> {
        self.expect(open)?;
        self.whitespace();
        if self.consume(close) {
            return Ok(0);
        }
        let mut count = 0;
        loop {
            count += 1;
            if count > max {
                return Err(overflow);
            }
            member(self)?;
            self.whitespace();
            if self.consume(close) {
                return Ok(count);
            }
            self.expect(b',')?;
            self.whitespace();
            check(self.peek() != Some(close))?;
        }
    }

    fn object_fields(
        &mut self,
        fields: &[Member<'_>],
        depth: usize,
        mut member: impl FnMut(&mut Self, &Member<'_>) -> Result<()>,
    ) -> Result<()> {
        limit(depth, JSON_DEPTH)?;
        if fields.len() > u64::BITS as usize {
            return Err(Code::Internal);
        }
        let max_key = fields
            .iter()
            .map(|field| field.name.len())
            .max()
            .unwrap_or(0);
        let mut seen = 0u64;
        self.container(b'{', b'}', fields.len(), INVALID, |parser| {
            let key = parser.string(max_key).map_err(|_| INVALID)?;
            let index = fields
                .iter()
                .position(|field| field.name == key)
                .ok_or(INVALID)?;
            let bit = 1 << index;
            check(seen & bit == 0)?;
            seen |= bit;
            parser.whitespace();
            parser.expect(b':')?;
            member(parser, &fields[index])
        })?;
        check(
            fields
                .iter()
                .enumerate()
                .all(|(i, field)| !field.required || seen & (1 << i) != 0),
        )
    }

    // Only called on a completely checked value. Allocations here therefore
    // use counts and string lengths already accepted by the raw walk.
    fn materialize(&mut self) -> Result<Value> {
        self.whitespace();
        match self.peek() {
            Some(b'{') => {
                let mut fields = BTreeMap::new();
                self.container(b'{', b'}', usize::MAX, INVALID, |parser| {
                    let key = parser.string(usize::MAX)?.into_owned();
                    parser.whitespace();
                    parser.expect(b':')?;
                    fields.insert(key, parser.materialize()?);
                    Ok(())
                })?;
                Ok(Value::Object(fields))
            }
            Some(b'[') => {
                let mut items = Vec::new();
                self.container(b'[', b']', usize::MAX, INVALID, |parser| {
                    items.push(parser.materialize()?);
                    Ok(())
                })?;
                Ok(Value::Array(items))
            }
            Some(b'"') => Ok(Value::String(self.string(usize::MAX)?.into_owned())),
            Some(b't') => self.literal("true").map(|()| Value::Bool(true)),
            Some(b'f') => self.literal("false").map(|()| Value::Bool(false)),
            Some(b'n') => self.literal("null").map(|()| Value::Null),
            _ => self
                .token()
                .parse()
                .map(Value::Integer)
                .map_err(|_| INVALID),
        }
    }

    fn embedded(&mut self, depth: usize, root_fields: usize, max_depth: usize) -> Result<()> {
        check(self.peek() == Some(b'{'))?;
        // These open objects have no static keys. Check all counts and string
        // syntax on a borrowed cursor before allocating a set for duplicates.
        let mut counts = *self;
        counts.json(depth, root_fields, false, max_depth)?;
        self.json(depth, root_fields, true, max_depth)
    }

    fn json(&mut self, depth: usize, max: usize, keys: bool, max_depth: usize) -> Result<()> {
        self.whitespace();
        match self.peek() {
            Some(b'{') => {
                limit(depth + 1, max_depth.min(JSON_DEPTH))?;
                let mut seen = BTreeSet::new();
                self.container(b'{', b'}', max, LARGE, |parser| {
                    if keys {
                        check(seen.insert(parser.string(super::manifest::schema::JSON_BYTES)?))?;
                    } else {
                        parser.string_token(super::manifest::schema::JSON_BYTES)?;
                    }
                    parser.whitespace();
                    parser.expect(b':')?;
                    parser.json(depth + 1, TEMPLATE_FANOUT, keys, max_depth)
                })
                .map(|_| ())
            }
            Some(b'[') => {
                limit(depth + 1, max_depth.min(JSON_DEPTH))?;
                self.container(b'[', b']', max, LARGE, |parser| {
                    parser.json(depth + 1, TEMPLATE_FANOUT, keys, max_depth)
                })
                .map(|_| ())
            }
            Some(b'"') => self
                .string_token(super::manifest::schema::JSON_BYTES)
                .map(|_| ()),
            Some(b't' | b'f') => self.boolean(),
            Some(b'n') => self.literal("null"),
            Some(b'-') => decimal::<i32>(self.token(), true).map(|_| ()),
            Some(b'0'..=b'9') => decimal::<u32>(self.token(), false).map(|_| ()),
            _ => Err(INVALID),
        }
    }
}

fn decimal<T: str::FromStr>(text: &str, signed: bool) -> Result<T> {
    if text != "0" {
        let digits = if signed {
            text.strip_prefix('-').unwrap_or(text)
        } else {
            text
        };
        check(
            matches!(digits.as_bytes().first(), Some(b'1'..=b'9'))
                && digits.bytes().all(|byte| byte.is_ascii_digit()),
        )?;
    }
    text.parse().map_err(|_| INVALID)
}

fn check(valid: bool) -> Result<()> {
    if valid { Ok(()) } else { Err(INVALID) }
}

fn limit(size: usize, max: usize) -> Result<()> {
    if size <= max { Ok(()) } else { Err(LARGE) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oversized_counts_do_not_enter_the_value_allocator() {
        let array = Shape::compile("{items:[U,2]}").unwrap();
        let input = r#"{"items":[1,2,"wrong type"]}"#;
        assert_eq!(
            after_validation(input, &array, || -> Result<Value> {
                panic!("array materialization must not run")
            }),
            Err(LARGE)
        );
        assert!(decode(r#"{"items":[1,2]}"#, &array).is_ok());

        let object = Shape::compile("{x:U}").unwrap();
        assert_eq!(
            after_validation(r#"{"x":0,"second":0}"#, &object, || -> Result<Value> {
                panic!("object materialization must not run")
            }),
            Err(INVALID)
        );

        let fields = (0..=TEMPLATE_FANOUT)
            .map(|i| format!(r#""{i}":0"#))
            .collect::<Vec<_>>();
        let json = Shape::Json(JSON_DEPTH);
        assert!(
            decode(
                &format!("{{{}}}", fields[..TEMPLATE_FANOUT].join(",")),
                &json
            )
            .is_ok()
        );
        assert_eq!(
            after_validation(
                &format!("{{{}}}", fields.join(",")),
                &json,
                || -> Result<Value> { panic!("open object materialization must not run") }
            ),
            Err(LARGE)
        );
    }
}
