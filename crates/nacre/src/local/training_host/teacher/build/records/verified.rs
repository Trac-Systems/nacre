use crate::local::Verification as Verify;
use std::{
    cell::Cell,
    io::{BufRead, BufReader, Read},
    rc::Rc,
    time::{Duration, Instant},
};

use serde::Deserialize;
use tokio::sync::watch;

use super::super::super::super::FetchLimits;
use super::{
    Code, Digest, Hash, Sha256,
    checked::{BLOCK, check_live, io_code},
    fetch_pin::{Codec, Format, column},
    strict_json::{Arena, Json, Node, signed_integer, whitespace},
};

pub(super) mod parquet;
mod stream;
mod wiki;

#[derive(Clone)]
pub(super) struct Resources {
    memory: nacre_host::alloc::Scope,
    deadline: Instant,
    stop: Option<watch::Receiver<bool>>,
    host_memory: Rc<Cell<Option<(Instant, u64)>>>,
}

impl Resources {
    pub(super) fn new(
        memory: &nacre_host::alloc::Scope,
        deadline: Instant,
        stop: Option<watch::Receiver<bool>>,
    ) -> Self {
        Self {
            memory: memory.clone(),
            deadline,
            stop,
            host_memory: Rc::new(Cell::new(None)),
        }
    }

    pub(super) fn check(&self, bytes: u128) -> Result<(), Code> {
        check_live(self.deadline, self.stop.as_ref())?;
        let live = self.memory.live() as u128;
        if bytes.checked_add(live).ok_or(Code::TooLarge)? > self.memory.limit() as u128 {
            return Err(Code::LimitExceeded);
        }
        if self.stop.is_some() {
            let now = Instant::now();
            let available = match self.host_memory.get() {
                Some((last, available))
                    if now.duration_since(last) < Duration::from_millis(100) =>
                {
                    available
                }
                _ => {
                    let available =
                        nacre_host::available_memory().map_err(|_| Code::Unavailable)?;
                    self.host_memory.set(Some((now, available)));
                    available
                }
            };
            if bytes > u128::from(available / 8) {
                return Err(Code::LimitExceeded);
            }
        }
        Ok(())
    }

    pub(super) fn vec_room<T>(&self, values: &mut Vec<T>, count: usize) -> Result<(), Code> {
        let needed = values.len().checked_add(count).ok_or(Code::TooLarge)?;
        if needed > values.capacity() {
            let capacity = needed.max(values.capacity().saturating_mul(2)).max(4);
            let bytes = nacre_host::alloc::collection_bytes::<T>(capacity).ok_or(Code::TooLarge)?;
            self.check(bytes)?;
            values
                .try_reserve_exact(capacity - values.len())
                .map_err(|_| Code::LimitExceeded)?;
        }
        Ok(())
    }
}

struct Budget<'a> {
    remaining: &'a Cell<u64>,
    file: u128,
    ratio: u64,
}

impl<'a> Budget<'a> {
    fn new(remaining: &'a Cell<u64>, stored: u64, ratio: u64) -> Self {
        Self {
            remaining,
            file: u128::from(stored) * u128::from(ratio),
            ratio,
        }
    }

    fn allowance(&self) -> u64 {
        self.file.min(u128::from(self.remaining.get())) as u64
    }

    fn charge(&mut self, size: u64) -> Result<(), Code> {
        if size > self.allowance() {
            return Err(Code::TooLarge);
        }
        self.remaining.set(self.remaining.get() - size);
        self.file -= u128::from(size);
        Ok(())
    }

    fn ratio(&self, stored: u64, expanded: u64) -> Result<(), Code> {
        if u128::from(expanded) > u128::from(stored) * u128::from(self.ratio) {
            return Err(Code::TooLarge);
        }
        Ok(())
    }
}

#[derive(Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct ResultPin {
    pub(super) members: u64,
    pub(super) decoded_bytes: u64,
    pub(super) decoded_sha256: Hash,
    pub(super) records: u64,
    pub(super) records_sha256: Hash,
    #[serde(default, deserialize_with = "present")]
    pub(super) row_groups: Option<Vec<u64>>,
    #[serde(default, deserialize_with = "present")]
    pub(super) id_type: Option<IdType>,
    #[serde(default, deserialize_with = "present")]
    pub(super) page_bytes: Option<u64>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
pub(super) enum IdType {
    Absent,
    String,
    Int32,
    Int64,
}

fn present<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    input: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(input).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct FilePin {
    pub(super) path: String,
    pub(super) bytes: u64,
    pub(super) digest: Hash,
    pub(super) sha256: Hash,
    pub(super) codec: Codec,
    pub(super) format: Format,
    #[serde(default, deserialize_with = "column")]
    pub(super) column: Option<String>,
    pub(super) result: ResultPin,
}

impl FilePin {
    pub(super) fn check(&self) -> Result<(), Code> {
        self.format
            .check(&self.path, self.codec, self.column.as_deref())?;
        let parquet = self.format == Format::Parquet;
        if self.bytes == 0
            || self.result.row_groups.is_some() != parquet
            || self.result.id_type.is_some() != parquet
            || self.result.page_bytes.is_some() != parquet
            || (self.codec == Codec::None) != (self.result.members == 0)
        {
            return Err(Verify::FileResult.refuse());
        }
        Ok(())
    }
}

struct Documents<F> {
    read: F,
    count: u64,
    hash: Sha256,
    record_bytes: u64,
}

impl<F: FnMut(u64, &str, &str) -> Result<(), Code>> Documents<F> {
    fn emit(&mut self, position: u64, name: &str, text: &str) -> Result<(), Code> {
        if name.is_empty() || name.contains('\0') {
            return Err(Verify::DocumentName.refuse());
        }
        if name.len() as u128 + text.len() as u128 > u128::from(self.record_bytes) {
            return Err(Code::TooLarge);
        }
        self.count = self.count.checked_add(1).ok_or(Code::TooLarge)?;
        self.hash.update(position.to_le_bytes());
        hash_string(&mut self.hash, name);
        hash_string(&mut self.hash, text);
        (self.read)(position, name, text)
    }
}

fn hash_string(hash: &mut Sha256, text: &str) {
    hash.update((text.len() as u64).to_le_bytes());
    hash.update(text.as_bytes());
}

#[derive(Debug, Eq, PartialEq)]
struct Decoded {
    members: u64,
    bytes: u64,
    hash: Hash,
}

pub(super) struct Replay<'a> {
    pub(super) limits: FetchLimits,
    pub(super) remaining: &'a Cell<u64>,
    pub(super) resources: &'a Resources,
}

impl Replay<'_> {
    pub(super) fn byte_stream(
        &self,
        input: impl Read,
        pin: &FilePin,
        chunk: usize,
        read: impl FnMut(u64, &str, &str) -> Result<(), Code>,
    ) -> Result<ResultPin, Code> {
        let limits = self.limits;
        let name = pin
            .path
            .rsplit('/')
            .next()
            .ok_or_else(|| Verify::FetchPath.refuse())?;
        let mut documents = Documents {
            read,
            count: 0,
            hash: Sha256::new(),
            record_bytes: limits.record_bytes,
        };
        if chunk == 0 || chunk > BLOCK {
            return Err(Code::LimitExceeded);
        }
        self.resources.check(2 * chunk as u128 + 256)?;
        let budget = Budget::new(self.remaining, pin.bytes, limits.ratio);
        let stored = BufReader::with_capacity(chunk, input);
        let decoder = stream::Stream::new(stored, pin.codec, budget, self.resources);
        let mut decoded = BufReader::with_capacity(chunk, decoder);
        match pin.format {
            Format::Text => text(&mut decoded, name, &mut documents, self.resources)?,
            Format::Lines | Format::Trees => {
                lines(
                    &mut decoded,
                    name,
                    pin.format,
                    limits.depth,
                    &mut documents,
                    self.resources,
                )?;
            }
            Format::Json => array(
                &mut decoded,
                name,
                limits.depth,
                &mut documents,
                self.resources,
            )?,
            Format::MediaWiki => {
                wiki::read(&mut decoded, limits.depth, &mut documents, self.resources)?;
            }
            Format::Parquet => return Err(Verify::ParquetReader.refuse()),
            Format::Unknown => return Err(Code::Unsupported),
        }
        if !decoded.fill_buf().map_err(io_code)?.is_empty() {
            return Err(Verify::DecodedEnd.refuse());
        }
        let Decoded {
            members,
            bytes,
            hash,
        } = decoded.into_inner().result();
        Ok(ResultPin {
            members,
            decoded_bytes: bytes,
            decoded_sha256: hash,
            records: documents.count,
            records_sha256: documents.hash.finalize().into(),
            row_groups: None,
            id_type: None,
            page_bytes: None,
        })
    }
}

fn blank(text: &str) -> bool {
    text.chars().all(|character| {
        matches!(character,
            '\u{0009}'..='\u{000d}' | '\u{0020}' | '\u{0085}' | '\u{00a0}' | '\u{1680}'
            | '\u{2000}'..='\u{200a}' | '\u{2028}' | '\u{2029}' | '\u{202f}' | '\u{205f}' | '\u{3000}')
    })
}

fn normalize_lines(text: &str) -> String {
    text.replace("\r\n", "\n").replace('\r', "\n")
}

fn extend(
    buffer: &mut Vec<u8>,
    part: &[u8],
    record_bytes: u64,
    resources: &Resources,
) -> Result<(), Code> {
    let len = buffer.len().checked_add(part.len()).ok_or(Code::TooLarge)?;
    if len as u64 > record_bytes {
        return Err(Code::TooLarge);
    }
    if len > buffer.capacity() {
        let desired = len
            .max(buffer.capacity().saturating_mul(2))
            .min(record_bytes.try_into().unwrap_or(usize::MAX));
        resources.check(desired as u128 + 64)?;
        buffer
            .try_reserve_exact(desired - buffer.len())
            .map_err(|_| Code::LimitExceeded)?;
    }
    buffer.extend_from_slice(part);
    Ok(())
}

fn text<F: FnMut(u64, &str, &str) -> Result<(), Code>>(
    decoded: &mut impl BufRead,
    name: &str,
    documents: &mut Documents<F>,
    resources: &Resources,
) -> Result<(), Code> {
    let mut buffer = Vec::new();
    loop {
        let next = decoded.fill_buf().map_err(io_code)?;
        if next.is_empty() {
            break;
        }
        let count = next.len();
        extend(&mut buffer, next, documents.record_bytes, resources)?;
        decoded.consume(count);
    }
    let text = std::str::from_utf8(&buffer).map_err(|_| Verify::FetchedUtf8.refuse())?;
    if !blank(text) {
        resources.check(text.len() as u128 * 2)?;
        documents.emit(0, name, &normalize_lines(text))?;
    }
    Ok(())
}

fn line(
    decoded: &mut impl BufRead,
    buffer: &mut Vec<u8>,
    record_bytes: u64,
    resources: &Resources,
) -> Result<bool, Code> {
    buffer.clear();
    loop {
        let next = decoded.fill_buf().map_err(io_code)?;
        if next.is_empty() {
            return Ok(!buffer.is_empty());
        }
        if let Some(end) = next.iter().position(|byte| *byte == b'\n') {
            extend(buffer, &next[..end], record_bytes, resources)?;
            decoded.consume(end + 1);
            if buffer.last() == Some(&b'\r') {
                buffer.pop();
            }
            return Ok(true);
        }
        let count = next.len();
        extend(buffer, next, record_bytes, resources)?;
        decoded.consume(count);
    }
}

fn lines<F: FnMut(u64, &str, &str) -> Result<(), Code>>(
    decoded: &mut impl BufRead,
    name: &str,
    format: Format,
    depth: u64,
    documents: &mut Documents<F>,
    resources: &Resources,
) -> Result<(), Code> {
    let mut position = 0u64;
    let mut buffer = Vec::new();
    while line(decoded, &mut buffer, documents.record_bytes, resources)? {
        if !buffer.iter().copied().all(whitespace) {
            let mut parser = Json::new(buffer.as_slice(), depth, Some(resources.clone()));
            let arena = parser.value(0, None, true)?;
            if parser.space()?.is_some() || !matches!(arena.get(0), Node::Object(_)) {
                return Err(Verify::JsonLine.refuse());
            }
            if format == Format::Trees {
                tree(&arena, position, documents, resources)?;
            } else {
                flat(&arena, name, position, documents)?;
            }
        }
        position = position.checked_add(1).ok_or(Code::TooLarge)?;
    }
    Ok(())
}

fn array<F: FnMut(u64, &str, &str) -> Result<(), Code>>(
    decoded: &mut impl BufRead,
    name: &str,
    depth: u64,
    documents: &mut Documents<F>,
    resources: &Resources,
) -> Result<(), Code> {
    let mut parser = Json::new(decoded, depth, Some(resources.clone()));
    match parser.space()? {
        Some(b'[') => items(&mut parser, 1, name, documents)?,
        Some(b'{') => {
            parser.depth(1)?;
            parser.expect(b'{')?;
            let mut fields = std::collections::BTreeSet::new();
            let mut data = false;
            loop {
                parser.space()?;
                let key = parser.string()?;
                resources.check(1024)?;
                if !fields.insert(key.clone()) {
                    return Err(Verify::JsonKeys.refuse());
                }
                parser.space()?;
                parser.expect(b':')?;
                if key == "data" {
                    parser.space()?;
                    items(&mut parser, 2, name, documents)?;
                    data = true;
                } else {
                    parser.value(1, None, false)?;
                }
                if parser.space()? == Some(b'}') {
                    parser.expect(b'}')?;
                    break;
                }
                parser.expect(b',')?;
            }
            if !data {
                return Err(Verify::DataArray.refuse());
            }
        }
        _ => return Err(Verify::JsonContainer.refuse()),
    }
    if parser.space()?.is_some() {
        return Err(Verify::JsonEnd.refuse());
    }
    Ok(())
}

fn items<F: FnMut(u64, &str, &str) -> Result<(), Code>>(
    parser: &mut Json<impl BufRead>,
    depth: u64,
    name: &str,
    documents: &mut Documents<F>,
) -> Result<(), Code> {
    parser.depth(depth)?;
    parser.expect(b'[')?;
    if parser.space()? == Some(b']') {
        return parser.expect(b']');
    }
    let mut position = 0u64;
    loop {
        let arena = parser.value(depth, Some(documents.record_bytes), true)?;
        if !matches!(arena.get(0), Node::Object(_)) {
            return Err(Verify::JsonItem.refuse());
        }
        flat(&arena, name, position, documents)?;
        position = position.checked_add(1).ok_or(Code::TooLarge)?;
        if parser.space()? == Some(b']') {
            return parser.expect(b']');
        }
        parser.expect(b',')?;
    }
}

fn flat<F: FnMut(u64, &str, &str) -> Result<(), Code>>(
    arena: &Arena,
    basename: &str,
    position: u64,
    documents: &mut Documents<F>,
) -> Result<(), Code> {
    let text = match arena.field(0, "text").map(|index| arena.get(index)) {
        None | Some(Node::Null) => return Ok(()),
        Some(Node::String(text)) if blank(text) => return Ok(()),
        Some(Node::String(text)) => text,
        _ => return Err(Verify::TextField.refuse()),
    };
    match arena.field(0, "id").map(|index| arena.get(index)) {
        None => documents.emit(position, &format!("{basename}:{position}"), text),
        Some(Node::String(id)) => documents.emit(position, id, text),
        Some(Node::Number(id)) if signed_integer(id) => documents.emit(position, id, text),
        _ => Err(Verify::FlatId.refuse()),
    }
}

fn tree<F: FnMut(u64, &str, &str) -> Result<(), Code>>(
    arena: &Arena,
    position: u64,
    documents: &mut Documents<F>,
    resources: &Resources,
) -> Result<(), Code> {
    let prompt = arena
        .field(0, "prompt")
        .ok_or_else(|| Verify::TreePrompt.refuse())?;
    let mut pending = Vec::new();
    resources.vec_room(&mut pending, 1)?;
    pending.push((prompt, true));
    let mut text = String::new();
    let mut turns = 0u64;
    rank(arena, prompt)?;
    while let Some((node, keep)) = pending.pop() {
        resources.check(0)?;
        let field = |key| {
            arena
                .field(node, key)
                .ok_or_else(|| Verify::TurnField.refuse())
        };
        let role = match arena.string(field("role")?)? {
            "prompter" => "User: ",
            "assistant" => "Assistant: ",
            _ => return Err(Verify::TurnRole.refuse()),
        };
        let turn = arena.string(field("text")?)?;
        if keep {
            let separator = if turns == 0 { "" } else { "\n\n" };
            let add = separator.len() as u128 + role.len() as u128 + turn.len() as u128;
            if text.len() as u128 + add > u128::from(documents.record_bytes) {
                return Err(Code::TooLarge);
            }
            resources.check(add + text.len() as u128)?;
            text.try_reserve_exact(usize::try_from(add).map_err(|_| Code::TooLarge)?)
                .map_err(|_| Code::LimitExceeded)?;
            text.push_str(separator);
            text.push_str(role);
            text.push_str(turn);
            turns = turns.checked_add(1).ok_or(Code::TooLarge)?;
        }
        let children = match arena.field(node, "replies").map(|index| arena.get(index)) {
            None | Some(Node::Null) => continue,
            Some(Node::Array(children)) => children,
            _ => return Err(Verify::Replies.refuse()),
        };
        let mut best = None;
        for &child in children {
            let rank = rank(arena, child)?;
            let order = (rank.is_none(), rank.map(str::len), rank);
            if best.is_none_or(|(current, _)| order < current) {
                best = Some((order, child));
            }
        }
        resources.vec_room(&mut pending, children.len())?;
        pending.extend(children.iter().rev().map(|&child| {
            (
                child,
                keep && best.is_some_and(|(_, winner)| child == winner),
            )
        }));
    }
    if turns < 2 {
        return Ok(());
    }
    let fallback = || {
        arena.string(
            arena
                .field(prompt, "message_id")
                .ok_or_else(|| Verify::MessageId.refuse())?,
        )
    };
    let name = match arena
        .field(0, "message_tree_id")
        .map(|index| arena.get(index))
    {
        None | Some(Node::Null) => fallback()?,
        Some(Node::String(id)) if id.is_empty() => fallback()?,
        Some(Node::String(id)) => id,
        _ => return Err(Verify::MessageTreeId.refuse()),
    };
    documents.emit(position, name, &text)
}

fn rank(arena: &Arena, index: usize) -> Result<Option<&str>, Code> {
    match arena.field(index, "rank").map(|index| arena.get(index)) {
        None | Some(Node::Null) => Ok(None),
        Some(Node::Number(rank)) if rank.bytes().all(|byte| byte.is_ascii_digit()) => {
            Ok(Some(rank))
        }
        _ => Err(Verify::ReplyRank.refuse()),
    }
}

#[cfg(test)]
pub(super) mod tests;
