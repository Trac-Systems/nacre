use std::io::{Read, Write};

use nacre_codec::{BoundedString, Encode, Reader, VarU64};

pub(crate) use nacre_store::WireReader;

use crate::{Error, Result, add, bound, host, mul};

/// NBE writer that checks encoded size before extending its buffer.
/// The bound also applies when constructing an object from an in-memory value.
pub(crate) struct Writer<'a> {
    bytes: Vec<u8>,
    sink: Option<&'a mut dyn Write>,
    used: u128,
    limit: u128,
}

impl<'a> Writer<'a> {
    pub(crate) fn new(limit: u128) -> Self {
        Self {
            bytes: Vec::new(),
            sink: None,
            used: 0,
            limit,
        }
    }
    pub(crate) fn streaming(sink: &'a mut dyn Write, limit: u128) -> Self {
        Self {
            sink: Some(sink),
            ..Self::new(limit)
        }
    }
    pub(crate) fn len(&self) -> u128 {
        self.used
    }
    pub(crate) fn finish(self) -> Vec<u8> {
        self.bytes
    }
    pub(crate) fn require(&self, n: u128) -> Result<()> {
        bound(
            add(self.used, n)?,
            self.limit.min(u64::MAX as u128),
            "encoded bytes",
        )
    }
    pub(crate) fn raw(&mut self, data: &[u8]) -> Result<()> {
        self.require(data.len() as u128)?;
        if let Some(sink) = &mut self.sink {
            sink.write_all(data)?;
        } else {
            self.bytes
                .try_reserve(data.len())
                .map_err(|_| Error::Limit("allocation"))?;
            self.bytes.extend_from_slice(data);
        }
        self.used += data.len() as u128;
        Ok(())
    }
    pub(crate) fn u8(&mut self, v: u8) -> Result<()> {
        self.raw(&[v])
    }
    pub(crate) fn u16(&mut self, v: u16) -> Result<()> {
        self.raw(&v.to_le_bytes())
    }
    pub(crate) fn u32(&mut self, v: u32) -> Result<()> {
        self.raw(&v.to_le_bytes())
    }
    pub(crate) fn u64(&mut self, v: u64) -> Result<()> {
        self.raw(&v.to_le_bytes())
    }
    pub(crate) fn count(&mut self, n: usize, cap: u128) -> Result<()> {
        bound(n as u128, cap, "count")?;
        let n = u64::try_from(n).map_err(|_| Error::Limit("count"))?;
        self.raw(&VarU64(n).encode_to_vec())
    }
    pub(crate) fn blob(&mut self, data: &[u8], cap: u128) -> Result<()> {
        self.count(data.len(), cap)?;
        self.raw(data)
    }
    pub(crate) fn text(&mut self, value: &str, cap: u128) -> Result<()> {
        bound(value.len() as u128, cap, "string bytes")?;
        validate_text(value)?;
        self.blob(value.as_bytes(), cap)
    }
}

pub(crate) fn version(reader: &mut WireReader<impl Read>, expected: u16) -> Result<()> {
    let actual = reader.u16()?;
    if actual != expected {
        return Err(nacre_codec::Error::UnsupportedVersion { expected, actual }.into());
    }
    Ok(())
}

pub(crate) fn exact<T, R: Read>(
    input: R,
    length: u64,
    cap: u128,
    decode: impl FnOnce(&mut WireReader<R>) -> Result<T>,
) -> Result<T> {
    let length = u128::from(length);
    bound(length, cap, "encoded bytes")?;
    let mut input = WireReader::new(input, length);
    let value = decode(&mut input)?;
    if input.used() != length {
        return Err(Error::Invalid("encoded length mismatch"));
    }
    input.finish()?;
    Ok(value)
}

/// The outer cursor advances only after the nested object validates.
pub(crate) fn embedded<T>(
    reader: &mut Reader<'_>,
    cap: u128,
    decode: impl FnOnce(&mut WireReader<&[u8]>) -> Result<T>,
) -> Result<T> {
    let length = (reader.remaining() as u128).min(cap);
    let mut inner = WireReader::new(reader.remaining_bytes(), length);
    let value = decode(&mut inner)?;
    reader.take(host(inner.used())?)?;
    Ok(value)
}

pub(crate) fn unknown(tag: u8) -> Error {
    nacre_codec::Error::UnknownEnumTag(tag).into()
}

pub(crate) fn count(
    reader: &mut WireReader<impl Read>,
    cap: u128,
    min_size: u128,
) -> Result<usize> {
    let n = reader.count(cap)?;
    reader.require(mul(n as u128, min_size)?)?;
    Ok(n)
}

pub(crate) fn blob(reader: &mut WireReader<impl Read>, cap: u128) -> Result<Vec<u8>> {
    let n = count(reader, cap, 1)?;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(n)
        .map_err(|_| Error::Limit("allocation"))?;
    bytes.resize(n, 0);
    reader.exact(&mut bytes)?;
    Ok(bytes)
}
fn validate_text(value: &str) -> Result<()> {
    if value.is_empty() {
        return Err(Error::Invalid("empty string"));
    }
    BoundedString::<4096>::new(value.to_owned())?;
    Ok(())
}
pub(crate) fn text(reader: &mut WireReader<impl Read>, cap: u128) -> Result<String> {
    let bytes = blob(reader, cap)?;
    let value = String::from_utf8(bytes).map_err(|_| nacre_codec::Error::InvalidUtf8)?;
    validate_text(&value)?;
    Ok(value)
}
pub(crate) fn list<T, R: Read>(
    reader: &mut WireReader<R>,
    cap: u128,
    min_size: u128,
    mut decode: impl FnMut(&mut WireReader<R>) -> Result<T>,
) -> Result<Vec<T>> {
    let n = count(reader, cap, min_size)?;
    let mut items = Vec::new();
    items
        .try_reserve_exact(n)
        .map_err(|_| Error::Limit("allocation"))?;
    for _ in 0..n {
        items.push(decode(reader)?);
    }
    Ok(items)
}
