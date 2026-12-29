//! Strict validation of the bounded WebAuthn client-data JSON grammar.

use std::collections::HashSet;

use crate::{Error, Result, types::CLIENT_DATA_JSON_MAX};

pub(crate) struct ClientData {
    pub(crate) kind: String,
    pub(crate) challenge: String,
    pub(crate) origin: Option<String>,
}

impl ClientData {
    pub(crate) fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > CLIENT_DATA_JSON_MAX || std::str::from_utf8(bytes).is_err() {
            return Err(Error::InvalidSignature);
        }
        let mut parser = Parser {
            remaining: bytes,
            kind: None,
            challenge: None,
            origin: None,
        };
        parser.whitespace();
        parser.object(true)?;
        parser.whitespace();
        if !parser.remaining.is_empty() {
            return Err(Error::InvalidSignature);
        }
        Ok(Self {
            kind: parser.kind.ok_or(Error::InvalidSignature)?,
            challenge: parser.challenge.ok_or(Error::InvalidSignature)?,
            origin: parser.origin,
        })
    }
}

// The 1024-byte cap bounds the total recursion depth and allocation. JSON
// numbers are checked lexically, without converting them to a numeric type.
struct Parser<'a> {
    remaining: &'a [u8],
    kind: Option<String>,
    challenge: Option<String>,
    origin: Option<String>,
}

impl Parser<'_> {
    fn whitespace(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.remaining = &self.remaining[1..];
        }
    }

    fn peek(&self) -> Option<u8> {
        self.remaining.first().copied()
    }

    fn consume(&mut self, byte: u8) -> bool {
        if self.peek() == Some(byte) {
            self.remaining = &self.remaining[1..];
            true
        } else {
            false
        }
    }

    fn expect(&mut self, byte: u8) -> Result<()> {
        if self.consume(byte) {
            Ok(())
        } else {
            Err(Error::InvalidSignature)
        }
    }

    fn object(&mut self, top: bool) -> Result<()> {
        self.expect(b'{')?;
        self.whitespace();
        if self.consume(b'}') {
            return Ok(());
        }
        let mut keys = HashSet::new();
        loop {
            let key = self.string()?;
            if !keys.insert(key.clone()) {
                return Err(Error::InvalidSignature);
            }
            self.whitespace();
            self.expect(b':')?;
            let value = self.value()?;
            if top {
                match key.as_str() {
                    "type" => self.kind = value,
                    "challenge" => self.challenge = value,
                    "origin" => self.origin = value,
                    _ => {}
                }
            }
            self.whitespace();
            if self.consume(b'}') {
                return Ok(());
            }
            self.expect(b',')?;
            self.whitespace();
        }
    }

    fn array(&mut self) -> Result<()> {
        self.expect(b'[')?;
        self.whitespace();
        if self.consume(b']') {
            return Ok(());
        }
        loop {
            self.value()?;
            self.whitespace();
            if self.consume(b']') {
                return Ok(());
            }
            self.expect(b',')?;
        }
    }

    fn value(&mut self) -> Result<Option<String>> {
        self.whitespace();
        match self.peek() {
            Some(b'"') => return self.string().map(Some),
            Some(b'{') => self.object(false)?,
            Some(b'[') => self.array()?,
            Some(b'-' | b'0'..=b'9') => self.number()?,
            Some(b't') => self.literal(b"true")?,
            Some(b'f') => self.literal(b"false")?,
            Some(b'n') => self.literal(b"null")?,
            _ => return Err(Error::InvalidSignature),
        }
        Ok(None)
    }

    fn literal(&mut self, literal: &[u8]) -> Result<()> {
        self.remaining = self
            .remaining
            .strip_prefix(literal)
            .ok_or(Error::InvalidSignature)?;
        Ok(())
    }

    fn number(&mut self) -> Result<()> {
        self.consume(b'-');
        if !self.consume(b'0') {
            if !matches!(self.peek(), Some(b'1'..=b'9')) {
                return Err(Error::InvalidSignature);
            }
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
        Ok(())
    }

    fn digits(&mut self) -> Result<()> {
        let len = self
            .remaining
            .iter()
            .take_while(|byte| byte.is_ascii_digit())
            .count();
        if len == 0 {
            return Err(Error::InvalidSignature);
        }
        self.remaining = &self.remaining[len..];
        Ok(())
    }

    fn string(&mut self) -> Result<String> {
        // Find the closing unescaped quote. Let serde_json validate and decode
        // the complete string token, including Unicode escapes and surrogates.
        let start = self.remaining;
        self.expect(b'"')?;
        while let Some(byte) = self.peek() {
            self.remaining = &self.remaining[1..];
            match byte {
                b'"' => {
                    let token = &start[..start.len() - self.remaining.len()];
                    return serde_json::from_slice(token).map_err(|_| Error::InvalidSignature);
                }
                b'\\' => {
                    self.remaining = self.remaining.get(1..).ok_or(Error::InvalidSignature)?;
                }
                _ => {}
            }
        }
        Err(Error::InvalidSignature)
    }
}
