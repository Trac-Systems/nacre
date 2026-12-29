//! Streaming NBE primitives. Limits are enforced on consumed bytes, including nested records.
use std::io::{Read, Write};

use nacre_codec::{Decode, Encode, Reader, VarU64};

use crate::{Error, FORMAT, Result, add, host};

/// Bounded reader for NBE objects with an explicit size limit.
pub struct Input<R> {
    read: R,
    used: u128,
    limit: u128,
}

impl<R: Read> Input<R> {
    pub fn new(read: R, limit: u128) -> Self {
        Self {
            read,
            used: 0,
            limit,
        }
    }
    pub fn used(&self) -> u128 {
        self.used
    }
    pub fn with_limit<T, E: From<Error>>(
        &mut self,
        limit: u128,
        decode: impl FnOnce(&mut Self) -> std::result::Result<T, E>,
    ) -> std::result::Result<T, E> {
        let outer = self.limit;
        self.limit = outer.min(add(self.used, limit)?);
        let value = decode(self);
        self.limit = outer;
        value
    }

    pub fn require(&self, bytes: u128) -> Result<()> {
        if add(self.used, bytes)? > self.limit {
            return Err(Error::Limit("encoded bytes"));
        }
        Ok(())
    }
    pub fn exact(&mut self, buf: &mut [u8]) -> Result<()> {
        self.require(buf.len() as u128)?;
        self.read.read_exact(buf)?;
        self.used = add(self.used, buf.len() as u128)?;
        Ok(())
    }
    pub fn fixed<const N: usize>(&mut self) -> Result<[u8; N]> {
        let mut buf = [0; N];
        self.exact(&mut buf)?;
        Ok(buf)
    }
    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.fixed::<1>()?[0])
    }
    pub fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_le_bytes(self.fixed()?))
    }
    pub fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.fixed()?))
    }
    pub fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.fixed()?))
    }
    pub fn bool(&mut self) -> Result<bool> {
        Ok(bool::decode_exact(&[self.u8()?])?)
    }
    pub fn version(&mut self) -> Result<()> {
        let actual = self.u16()?;
        if actual != FORMAT {
            return Err(nacre_codec::Error::UnsupportedVersion {
                expected: FORMAT,
                actual,
            }
            .into());
        }
        Ok(())
    }
    pub fn count(&mut self, max: u128) -> Result<usize> {
        let mut bytes = [0; 10];
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = self.u8()?;
            if *b & 0x80 == 0 || i == 9 {
                let value = VarU64::decode(&mut Reader::new(&bytes[..=i]))?.0 as u128;
                if value > max {
                    return Err(Error::Limit("list or byte count"));
                }
                return host(value);
            }
        }
        unreachable!()
    }
    pub fn finish(mut self) -> Result<()> {
        let mut trailing = [0];
        if self.read.read(&mut trailing)? != 0 {
            return Err(Error::Invalid("trailing bytes"));
        }
        Ok(())
    }
}

pub(crate) fn count(out: &mut impl Write, n: usize) -> Result<()> {
    let n = u64::try_from(n).map_err(|_| Error::Limit("list count"))?;
    out.write_all(&VarU64(n).encode_to_vec())?;
    Ok(())
}
pub(crate) fn var_len(mut n: u128) -> u128 {
    let mut bytes = 1;
    while n >= 128 {
        n >>= 7;
        bytes += 1;
    }
    bytes
}
