//! Strict JSON framing with bounded, individual values and original number spellings.

use crate::local::Verification as Verify;
use std::{collections::BTreeMap, io::BufRead};

use super::{Code, checked::io_code, verified::Resources};

pub(super) fn whitespace(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | b'\r')
}

#[derive(Debug)]
pub(super) enum Node {
    Null,
    String(String),
    Number(String),
    Object(BTreeMap<String, usize>),
    Array(Vec<usize>),
    Other,
}

pub(super) struct Arena(Vec<Node>);

impl Arena {
    pub(super) fn get(&self, index: usize) -> &Node {
        &self.0[index]
    }

    pub(super) fn field(&self, index: usize, name: &str) -> Option<usize> {
        match self.get(index) {
            Node::Object(fields) => fields.get(name).copied(),
            _ => None,
        }
    }

    pub(super) fn string(&self, index: usize) -> Result<&str, Code> {
        match self.get(index) {
            Node::String(text) => Ok(text),
            _ => Err(Verify::JsonStringType.refuse()),
        }
    }
}

struct Frame {
    slot: usize,
    contents: Node,
    first: bool,
}

pub(super) struct Json<R> {
    input: R,
    offset: u64,
    end: Option<u128>,
    depth: u64,
    resources: Option<Resources>,
}

impl<R: BufRead> Json<R> {
    pub(super) fn new(input: R, depth: u64, resources: Option<Resources>) -> Self {
        Self {
            input,
            offset: 0,
            end: None,
            depth,
            resources,
        }
    }

    fn reserve(&self, bytes: usize) -> Result<(), Code> {
        self.resources
            .as_ref()
            .map_or(Ok(()), |resources| resources.check(bytes as u128))
    }

    fn vec_room<T>(&self, values: &mut Vec<T>, count: usize) -> Result<(), Code> {
        if let Some(resources) = &self.resources {
            resources.vec_room(values, count)
        } else {
            values.try_reserve(count).map_err(|_| Code::LimitExceeded)
        }
    }

    fn peek(&mut self) -> Result<Option<u8>, Code> {
        self.reserve(0)?;
        Ok(self.input.fill_buf().map_err(io_code)?.first().copied())
    }

    fn take(&mut self) -> Result<u8, Code> {
        let byte = self.peek()?.ok_or_else(|| Verify::JsonEof.refuse())?;
        let offset = self.offset.checked_add(1).ok_or(Code::TooLarge)?;
        if self.end.is_some_and(|end| u128::from(offset) > end) {
            return Err(Code::TooLarge);
        }
        self.input.consume(1);
        self.offset = offset;
        Ok(byte)
    }

    pub(super) fn space(&mut self) -> Result<Option<u8>, Code> {
        while self.peek()?.is_some_and(whitespace) {
            self.take()?;
        }
        self.peek()
    }

    pub(super) fn expect(&mut self, expected: u8) -> Result<(), Code> {
        if self.take()? != expected {
            return Err(Verify::JsonSyntax.refuse());
        }
        Ok(())
    }

    pub(super) fn depth(&self, depth: u64) -> Result<(), Code> {
        if depth > self.depth {
            return Err(Code::TooLarge);
        }
        Ok(())
    }

    pub(super) fn string(&mut self) -> Result<String, Code> {
        self.expect(b'"')?;
        let mut raw = Vec::new();
        self.vec_room(&mut raw, 1)?;
        raw.push(b'"');
        loop {
            self.vec_room(&mut raw, 2)?;
            let byte = self.take()?;
            raw.push(byte);
            match byte {
                b'"' => break,
                b'\\' => raw.push(self.take()?),
                0..=31 => return Err(Verify::JsonControl.refuse()),
                _ => {}
            }
        }
        self.reserve(
            raw.len()
                .checked_mul(3)
                .and_then(|bytes| bytes.checked_add(128))
                .ok_or(Code::TooLarge)?,
        )?;
        serde_json::from_slice(&raw).map_err(|_| Verify::JsonString.refuse())
    }

    fn hex(&mut self) -> Result<u16, Code> {
        let mut unit = 0u16;
        for _ in 0..4 {
            let value = char::from(self.take()?)
                .to_digit(16)
                .ok_or_else(|| Verify::JsonHex.refuse())?;
            unit = (unit << 4) | value as u16;
        }
        Ok(unit)
    }

    fn skip_string(&mut self) -> Result<(), Code> {
        self.expect(b'"')?;
        loop {
            let first = self.take()?;
            match first {
                b'"' => return Ok(()),
                b'\\' => match self.take()? {
                    b'u' => match self.hex()? {
                        0xd800..=0xdbff => {
                            self.expect(b'\\')?;
                            self.expect(b'u')?;
                            if !(0xdc00..=0xdfff).contains(&self.hex()?) {
                                return Err(Verify::JsonPair.refuse());
                            }
                        }
                        0xdc00..=0xdfff => return Err(Verify::JsonSurrogate.refuse()),
                        _ => {}
                    },
                    b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => {}
                    _ => return Err(Verify::JsonEscape.refuse()),
                },
                0..=31 => return Err(Verify::JsonControl.refuse()),
                32..=127 => {}
                _ => {
                    let width = match first {
                        0xc2..=0xdf => 2,
                        0xe0..=0xef => 3,
                        0xf0..=0xf4 => 4,
                        _ => return Err(Verify::JsonLeading.refuse()),
                    };
                    let mut raw = [first; 4];
                    for byte in &mut raw[1..width] {
                        *byte = self.take()?;
                    }
                    std::str::from_utf8(&raw[..width]).map_err(|_| Verify::JsonUtf8.refuse())?;
                }
            }
        }
    }

    fn number_byte(&mut self, raw: &mut Option<Vec<u8>>) -> Result<(), Code> {
        let byte = self.take()?;
        if let Some(raw) = raw {
            self.vec_room(raw, 1)?;
            raw.push(byte);
        }
        Ok(())
    }

    fn number_digits(&mut self, raw: &mut Option<Vec<u8>>) -> Result<(), Code> {
        if !self.peek()?.is_some_and(|byte| byte.is_ascii_digit()) {
            return Err(Verify::JsonDigits.refuse());
        }
        while self.peek()?.is_some_and(|byte| byte.is_ascii_digit()) {
            self.number_byte(raw)?;
        }
        Ok(())
    }

    fn number(&mut self, capture: bool) -> Result<Node, Code> {
        let mut raw = capture.then(Vec::new);
        if self.peek()? == Some(b'-') {
            self.number_byte(&mut raw)?;
        }
        if self.peek()? == Some(b'0') {
            self.number_byte(&mut raw)?;
        } else {
            self.number_digits(&mut raw)?;
        }
        if self.peek()? == Some(b'.') {
            self.number_byte(&mut raw)?;
            self.number_digits(&mut raw)?;
        }
        if matches!(self.peek()?, Some(b'e' | b'E')) {
            self.number_byte(&mut raw)?;
            if matches!(self.peek()?, Some(b'+' | b'-')) {
                self.number_byte(&mut raw)?;
            }
            self.number_digits(&mut raw)?;
        }
        Ok(match raw {
            Some(raw) => {
                Node::Number(String::from_utf8(raw).map_err(|_| Verify::JsonNumber.refuse())?)
            }
            None => Node::Other,
        })
    }

    fn begin(
        &mut self,
        arena: &mut Arena,
        stack: &mut Vec<Frame>,
        outer_depth: u64,
        capture: bool,
    ) -> Result<usize, Code> {
        let slot = arena.0.len();
        if capture {
            self.vec_room(&mut arena.0, 1)?;
        }
        let node = match self.space()?.ok_or_else(|| Verify::JsonValue.refuse())? {
            b'{' | b'[' => {
                let depth = outer_depth
                    .checked_add(stack.len() as u64 + 1)
                    .ok_or(Code::TooLarge)?;
                self.depth(depth)?;
                self.vec_room(stack, 1)?;
                let contents = if self.take()? == b'{' {
                    Node::Object(BTreeMap::new())
                } else {
                    Node::Array(Vec::new())
                };
                stack.push(Frame {
                    slot,
                    contents,
                    first: true,
                });
                Node::Other
            }
            b'"' if capture => Node::String(self.string()?),
            b'"' => {
                self.skip_string()?;
                Node::Other
            }
            b'-' | b'0'..=b'9' => self.number(capture)?,
            byte @ (b't' | b'f' | b'n') => {
                let literal: &[u8] = match byte {
                    b't' => b"true",
                    b'f' => b"false",
                    _ => b"null",
                };
                for &part in literal {
                    self.expect(part)?;
                }
                if byte == b'n' {
                    Node::Null
                } else {
                    Node::Other
                }
            }
            _ => return Err(Verify::JsonStart.refuse()),
        };
        if capture {
            arena.0.push(node);
        }
        Ok(slot)
    }

    pub(super) fn value(
        &mut self,
        outer_depth: u64,
        bytes: Option<u64>,
        capture: bool,
    ) -> Result<Arena, Code> {
        self.space()?;
        self.end = bytes.map(|bytes| u128::from(self.offset) + u128::from(bytes));
        let mut arena = Arena(Vec::new());
        let mut stack = Vec::new();
        self.begin(&mut arena, &mut stack, outer_depth, capture)?;
        while let Some(mut frame) = stack.pop() {
            let close = if matches!(frame.contents, Node::Object(_)) {
                b'}'
            } else {
                b']'
            };
            if self.space()? == Some(close) {
                self.expect(close)?;
                if capture {
                    arena.0[frame.slot] = frame.contents;
                }
                continue;
            }
            if !frame.first {
                self.expect(b',')?;
                self.space()?;
            }
            frame.first = false;
            let child_slot = arena.0.len();
            match &mut frame.contents {
                Node::Object(fields) => {
                    let key = self.string()?;
                    self.space()?;
                    self.expect(b':')?;
                    self.reserve(1024)?;
                    if fields.insert(key, child_slot).is_some() {
                        return Err(Verify::JsonKeys.refuse());
                    }
                }
                Node::Array(values) if capture => {
                    self.vec_room(values, 1)?;
                    values.push(child_slot);
                }
                _ => {}
            }
            stack.push(frame);
            self.begin(&mut arena, &mut stack, outer_depth, capture)?;
        }
        self.end = None;
        Ok(arena)
    }
}

pub(super) fn signed_integer(text: &str) -> bool {
    if text == "0" {
        return true;
    }
    let digits = text.strip_prefix('-').unwrap_or(text);
    !digits.is_empty()
        && !digits.starts_with('0')
        && digits.bytes().all(|byte| byte.is_ascii_digit())
}

pub(in crate::local) fn validate_unique_json(bytes: &[u8]) -> Result<(), Code> {
    let mut json = Json::new(bytes, u64::MAX, None);
    json.value(0, None, false)?;
    if json.space()?.is_some() {
        return Err(Verify::JsonEnd.refuse());
    }
    Ok(())
}
