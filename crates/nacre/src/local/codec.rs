//! Shared request and response boundary for canonical manifest operation names.

use std::{
    collections::BTreeMap,
    io::{self, Write},
    str,
};

use crate::failure::JsonString;

use super::{
    manifest::{
        OPERATIONS, Operation, Output,
        schema::{Code, JSON_BYTES, JSON_DEPTH, RESPONSE_ENVELOPE},
    },
    schema::{self, Shape},
};

pub(super) fn api_hasher(kind: &str) -> nacre_codec::Hasher {
    use nacre_codec::{Encode, HashContext, Hasher};

    let mut hash = Hasher::new(HashContext::ApiObject);
    hash.update(&nacre_codec::VarU64(kind.len() as u64).encode_to_vec());
    hash.update(kind.as_bytes());
    hash
}

/// Local JSON values. Narrow integers retain their exact numeric value and
/// wider integers retain the declared decimal-string representation.
#[cfg_attr(test, derive(Debug))]
#[derive(Clone, PartialEq, Eq)]
pub(crate) enum Value {
    Null,
    Bool(bool),
    Integer(i64),
    String(String),
    Array(Vec<Self>),
    Object(BTreeMap<String, Self>),
}

impl Value {
    pub(super) fn as_u32(&self) -> Option<u32> {
        match self {
            Self::Integer(value) => u32::try_from(*value).ok(),
            _ => None,
        }
    }

    pub(crate) fn as_str(&self) -> Option<&str> {
        if let Self::String(value) = self {
            Some(value)
        } else {
            None
        }
    }

    pub(crate) fn as_bool(&self) -> Option<bool> {
        if let Self::Bool(value) = self {
            Some(*value)
        } else {
            None
        }
    }

    pub(crate) fn as_array(&self) -> Option<&[Self]> {
        if let Self::Array(value) = self {
            Some(value)
        } else {
            None
        }
    }

    pub(crate) fn as_object(&self) -> Option<&BTreeMap<String, Self>> {
        if let Self::Object(value) = self {
            Some(value)
        } else {
            None
        }
    }

    pub(crate) fn get(&self, field: &str) -> Option<&Self> {
        self.as_object()?.get(field)
    }
}

type Result<T> = std::result::Result<T, Code>;
const SUCCESS_PREFIX: &[u8] = b"{\"ok\":true,\"data\":";
const ERROR_PREFIX: &[u8] = b"{\"ok\":false,\"error\":";
const ENVELOPE_SUFFIX: &[u8] = b"}";
pub(super) const STORED_PAGE_BYTES: usize =
    JSON_BYTES - SUCCESS_PREFIX.len() - ENVELOPE_SUFFIX.len();

/// Reuse this row selection for a request and its response. Transport framing,
/// authentication, effect admission and dispatch stay with the caller.
pub(crate) struct OperationCodec(&'static Operation);

impl OperationCodec {
    pub(crate) fn new(name: &str) -> Result<Self> {
        OPERATIONS
            .iter()
            .find(|row| row.name == name)
            .map(Self)
            .ok_or(Code::InvalidArgument)
    }

    pub(super) fn operation(&self) -> &'static Operation {
        self.0
    }

    /// The caller can check a declared body length with `check_size` before
    /// buffering. This also checks the actual bytes supplied by any transport.
    pub(crate) fn decode_request(&self, raw: &[u8]) -> Result<Value> {
        let input = checked_input(raw)?;
        let value = schema::decode(input, &Shape::request(self.0)?)?;
        self.check_request_fields(&value)?;
        Ok(value)
    }

    pub(super) fn encode_request(&self, value: &Value) -> Result<Vec<u8>> {
        let body = encode(
            |out| write_value(out, value, 0),
            b"",
            b"",
            &Shape::request(self.0)?,
        )?;
        self.check_request_fields(value)?;
        Ok(body)
    }

    fn check_request_fields(&self, value: &Value) -> Result<()> {
        if self.0.name == "wallet/actions" {
            let actions = value
                .get("actions")
                .and_then(Value::as_array)
                .ok_or(Code::Internal)?;
            let mut disclose = false;
            for action in actions {
                let tag = action
                    .as_str()
                    .and_then(schema::wire::first_byte)
                    .ok_or(Code::Internal)?;
                disclose |= self.0.disclosure_tags().contains(&tag);
                if actions.len() > 1 && matches!(tag, 2..=8 | 42 | 43 | 53 | 55..=57) {
                    return Err(Code::InvalidArgument);
                }
            }
            if disclose && value.get("disclose").is_none() {
                return Err(Code::InvalidArgument);
            }
        }
        Ok(())
    }

    /// Encode the immediate reply, including the Page or Job wrapper when
    /// declared. A result from a handler with the wrong shape is internal.
    pub(crate) fn encode_result(&self, value: &Value) -> Result<Vec<u8>> {
        let shape = Shape::response(Shape::result(self.0)?)?;
        encode(
            |out| write_value(out, value, 1),
            SUCCESS_PREFIX,
            ENVELOPE_SUFFIX,
            &shape,
        )
    }

    /// Read a transport reply as a closed success/error envelope for the row.
    pub(crate) fn decode_response(&self, raw: &[u8]) -> Result<Value> {
        let input = checked_input(raw)?;
        schema::decode(input, &Shape::response(Shape::result(self.0)?)?)
    }

    /// Encode bare local JSON stored for a job. Stored pages must also fit
    /// inside the success envelope used by jobs/page when returned later.
    pub(crate) fn encode_job_result(&self, value: &Value) -> Result<Vec<u8>> {
        let (shape, frame_bytes) = match self.0.output {
            Output::StoredCollection(item) => (
                Shape::page(item)?,
                SUCCESS_PREFIX.len() + ENVELOPE_SUFFIX.len(),
            ),
            Output::Job(owner) => (Shape::local_result(owner)?, 0),
            _ => return Err(Code::Internal),
        };
        let write = |out: &mut dyn Write| write_value(out, value, usize::from(frame_bytes != 0));
        let size = encoded_size(write, frame_bytes)? - frame_bytes;
        encode_sized(write, b"", b"", size, &shape)
    }
}

/// Check Content-Length (or the accumulated frame size) before reserving space.
pub(crate) fn check_size(bytes: usize) -> Result<()> {
    if bytes <= JSON_BYTES {
        Ok(())
    } else {
        Err(Code::TooLarge)
    }
}

fn checked_input(raw: &[u8]) -> Result<&str> {
    check_size(raw.len())?;
    str::from_utf8(raw).map_err(|_| Code::InvalidArgument)
}

pub(super) fn decode_document(raw: &[u8], shape: &str) -> Result<Value> {
    schema::decode(checked_input(raw)?, &Shape::compile(shape)?)
}

pub(super) fn encode_document(value: &Value, shape: &str) -> Result<Vec<u8>> {
    encode(
        |out| write_value(out, value, 0),
        b"",
        b"",
        &Shape::compile(shape)?,
    )
}

#[allow(dead_code)]
pub(super) struct ControlCodec(pub(super) &'static super::manifest::entries::Control);

#[allow(dead_code)]
impl ControlCodec {
    pub(super) fn encode_request(&self, value: &Value) -> Result<Vec<u8>> {
        encode(
            |out| write_value(out, value, 0),
            b"",
            b"",
            &Shape::fields(self.0.fields)?,
        )
    }

    pub(super) fn decode_request(&self, raw: &[u8]) -> Result<Value> {
        schema::decode(checked_input(raw)?, &Shape::fields(self.0.fields)?)
    }

    fn response_shape(&self) -> Result<Shape<'static>> {
        Shape::response(Shape::compile(self.0.result)?)
    }

    pub(super) fn encode_result(&self, value: &Value) -> Result<Vec<u8>> {
        encode(
            |out| write_value(out, value, 1),
            SUCCESS_PREFIX,
            ENVELOPE_SUFFIX,
            &self.response_shape()?,
        )
    }

    pub(super) fn decode_response(&self, raw: &[u8]) -> Result<Value> {
        schema::decode(checked_input(raw)?, &self.response_shape()?)
    }
}

/// Only fixed, public messages are serialized. The caller can supply the
/// declared Deadline for a guarded stop.
pub(crate) fn encode_error(code: Code, deadline: Option<&Value>) -> Result<Vec<u8>> {
    encode_error_with_text(code, deadline, crate::failure::interface_error_text(code))
}

pub(super) fn encode_error_with_text(
    code: Code,
    deadline: Option<&Value>,
    (message, hint): (&str, &str),
) -> Result<Vec<u8>> {
    let write = |out: &mut dyn Write| {
        write!(
            out,
            r#"{{"code":{},"message":{},"hint":{},"deadline":"#,
            JsonString(code.as_str()),
            JsonString(message),
            JsonString(hint)
        )?;
        write_value(out, deadline.unwrap_or(&Value::Null), 2)?;
        out.write_all(b"}")
    };
    let (_, failure) = RESPONSE_ENVELOPE.split_once(" or ").ok_or(Code::Internal)?;
    encode(
        write,
        ERROR_PREFIX,
        ENVELOPE_SUFFIX,
        &Shape::compile(failure)?,
    )
}

pub(super) fn write_value(out: &mut dyn Write, value: &Value, depth: usize) -> io::Result<()> {
    match value {
        Value::Null => out.write_all(b"null"),
        Value::Bool(value) => write!(out, "{value}"),
        Value::Integer(value) => write!(out, "{value}"),
        Value::String(value) => write!(out, "{}", JsonString(value)),
        Value::Array(values) => {
            check_depth(depth)?;
            out.write_all(b"[")?;
            for (index, item) in values.iter().enumerate() {
                if index > 0 {
                    out.write_all(b",")?;
                }
                write_value(out, item, depth + 1)?;
            }
            out.write_all(b"]")
        }
        Value::Object(fields) => {
            check_depth(depth)?;
            out.write_all(b"{")?;
            for (index, (key, value)) in fields.iter().enumerate() {
                if index > 0 {
                    out.write_all(b",")?;
                }
                write!(out, "{}:", JsonString(key))?;
                write_value(out, value, depth + 1)?;
            }
            out.write_all(b"}")
        }
    }
}

fn check_depth(parent_depth: usize) -> io::Result<()> {
    if parent_depth < JSON_DEPTH {
        Ok(())
    } else {
        Err(io::ErrorKind::FileTooLarge.into())
    }
}

#[derive(Default)]
pub(crate) struct JsonSize(usize);

impl Write for JsonSize {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let next = self
            .0
            .checked_add(bytes.len())
            .ok_or(io::ErrorKind::FileTooLarge)?;
        check_size(next).map_err(|_| io::ErrorKind::FileTooLarge)?;
        self.0 = next;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn encoded_size(
    write: impl FnOnce(&mut dyn Write) -> io::Result<()>,
    frame_bytes: usize,
) -> Result<usize> {
    let mut size = JsonSize(frame_bytes);
    write(&mut size).map_err(|error| {
        if error.kind() == io::ErrorKind::FileTooLarge {
            Code::TooLarge
        } else {
            Code::Internal
        }
    })?;
    Ok(size.0)
}

fn encode(
    write: impl Fn(&mut dyn Write) -> io::Result<()>,
    prefix: &[u8],
    suffix: &[u8],
    shape: &Shape<'_>,
) -> Result<Vec<u8>> {
    let size = encoded_size(&write, prefix.len() + suffix.len())?;
    encode_sized(write, prefix, suffix, size, shape)
}

fn encode_sized(
    write: impl FnOnce(&mut dyn Write) -> io::Result<()>,
    prefix: &[u8],
    suffix: &[u8],
    size: usize,
    shape: &Shape<'_>,
) -> Result<Vec<u8>> {
    let mut output = Vec::new();
    output.try_reserve_exact(size).map_err(|_| Code::Internal)?;
    output.extend_from_slice(prefix);
    write(&mut output).map_err(|_| Code::Internal)?;
    output.extend_from_slice(suffix);
    schema::validate(checked_input(&output)?, shape).map_err(|error| match error {
        Code::TooLarge => Code::TooLarge,
        _ => Code::Internal,
    })?;
    Ok(output)
}

#[cfg(test)]
mod tests;
