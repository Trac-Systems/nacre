//! Bounded Compact Protocol parsing for the Parquet fields checked before decoding.

use crate::local::Verification as Verify;
use std::{
    collections::BTreeSet,
    io::{self, Read},
};

use super::{Code, Resources, io_code};

pub(super) const TRUE: u8 = 1;
pub(super) const FALSE: u8 = 2;
pub(super) const I32: u8 = 5;
pub(super) const I64: u8 = 6;
pub(super) const BINARY: u8 = 8;
pub(super) const LIST: u8 = 9;
pub(super) const STRUCT: u8 = 12;

pub(super) struct Compact<'a, R> {
    input: R,
    pub(super) remaining: u64,
    resources: &'a Resources,
}

impl<'a, R: Read> Compact<'a, R> {
    pub(super) fn new(input: R, remaining: u64, resources: &'a Resources) -> Self {
        Self {
            input,
            remaining,
            resources,
        }
    }

    fn exact(&mut self, data: &mut [u8]) -> Result<(), Code> {
        self.remaining = self
            .remaining
            .checked_sub(data.len() as u64)
            .ok_or_else(|| Verify::CompactLength.refuse())?;
        self.input.read_exact(data).map_err(|error| {
            if error.kind() == io::ErrorKind::UnexpectedEof {
                Verify::CompactRead.refuse()
            } else {
                io_code(error)
            }
        })
    }

    fn byte(&mut self) -> Result<u8, Code> {
        let mut byte = [0];
        self.exact(&mut byte)?;
        Ok(byte[0])
    }

    pub(super) fn i8(&mut self) -> Result<i8, Code> {
        self.byte().map(|value| value as i8)
    }

    fn unsigned(&mut self) -> Result<u64, Code> {
        let mut value = 0u64;
        for shift in (0..64).step_by(7) {
            let byte = self.byte()?;
            if shift == 63 && byte > 1 {
                break;
            }
            value |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Ok(value);
            }
        }
        Err(Verify::CompactVarint.refuse())
    }

    fn signed(&mut self) -> Result<i64, Code> {
        let value = self.unsigned()?;
        Ok((value >> 1) as i64 ^ -((value & 1) as i64))
    }

    pub(super) fn integer(&mut self, kind: u8) -> Result<i64, Code> {
        let value = self.signed()?;
        match kind {
            4 if i16::try_from(value).is_ok() => Ok(value),
            I32 if i32::try_from(value).is_ok() => Ok(value),
            I64 => Ok(value),
            _ => Err(Verify::CompactInt.refuse()),
        }
    }

    fn length(&mut self) -> Result<u32, Code> {
        let size = i32::try_from(self.unsigned()?).map_err(|_| Code::TooLarge)? as u32;
        if u64::from(size) > self.remaining {
            return Err(Verify::CompactSize.refuse());
        }
        Ok(size)
    }

    pub(super) fn list(&mut self) -> Result<(u8, u32), Code> {
        let header = self.byte()?;
        let kind = header & 15;
        if !(TRUE..=13).contains(&kind) {
            return Err(Verify::CompactItem.refuse());
        }
        let count = if header >> 4 == 15 {
            self.length()?
        } else {
            u32::from(header >> 4)
        };
        if u64::from(count) > self.remaining {
            return Err(Verify::CompactCount.refuse());
        }
        Ok((kind, count))
    }

    fn discard(&mut self, mut count: u32) -> Result<(), Code> {
        let mut block = [0; super::super::super::checked::BLOCK];
        while count != 0 {
            self.resources.check(0)?;
            let n = count.min(block.len() as u32);
            self.exact(&mut block[..n as usize])?;
            count -= n;
        }
        Ok(())
    }

    pub(super) fn skip(&mut self, kind: u8) -> Result<(), Code> {
        enum Pending {
            Value(u8),
            Fields(Fields),
            Items { count: u32, kind: u8 },
            Entries { count: u32, key: u8, value: u8 },
        }
        let mut stack = Vec::new();
        self.resources.vec_room(&mut stack, 1)?;
        stack.push(Pending::Value(kind));
        while let Some(next) = stack.pop() {
            self.resources.check(0)?;
            self.resources.vec_room(&mut stack, 3)?;
            match next {
                Pending::Value(TRUE | FALSE) => {}
                Pending::Value(3) => self.discard(1)?,
                Pending::Value(kind @ 4..=6) => {
                    self.integer(kind)?;
                }
                Pending::Value(7) => self.discard(8)?,
                Pending::Value(BINARY) => {
                    let count = self.length()?;
                    self.discard(count)?;
                }
                Pending::Value(LIST | 10) => {
                    let (kind, count) = self.list()?;
                    stack.push(Pending::Items { count, kind });
                }
                Pending::Value(11) => {
                    let count = self.length()?;
                    if count != 0 {
                        let kinds = self.byte()?;
                        stack.push(Pending::Entries {
                            count,
                            key: kinds >> 4,
                            value: kinds & 15,
                        });
                    }
                }
                Pending::Value(STRUCT) => stack.push(Pending::Fields(Fields::default())),
                Pending::Value(13) => self.discard(16)?,
                Pending::Value(_) => return Err(Verify::CompactType.refuse()),
                Pending::Fields(mut fields) => {
                    if let Some((_, kind)) = fields.next(self)? {
                        stack.push(Pending::Fields(fields));
                        stack.push(Pending::Value(kind));
                    }
                }
                Pending::Items { count, kind } if count != 0 => {
                    stack.push(Pending::Items {
                        count: count - 1,
                        kind,
                    });
                    if matches!(kind, TRUE | FALSE) {
                        if !matches!(self.byte()?, TRUE | FALSE) {
                            return Err(Verify::CompactBool.refuse());
                        }
                    } else {
                        stack.push(Pending::Value(kind));
                    }
                }
                Pending::Entries { count, key, value } if count != 0 => {
                    stack.push(Pending::Entries {
                        count: count - 1,
                        key,
                        value,
                    });
                    // Boolean collection members carry their own byte.
                    stack.push(Pending::Items {
                        count: 1,
                        kind: value,
                    });
                    stack.push(Pending::Items {
                        count: 1,
                        kind: key,
                    });
                }
                Pending::Items { .. } | Pending::Entries { .. } => {}
            }
        }
        Ok(())
    }
}

#[derive(Default)]
pub(super) struct Fields {
    previous: i16,
    low: u64,
    high: BTreeSet<i16>,
}

impl Fields {
    pub(super) fn next(
        &mut self,
        input: &mut Compact<'_, impl Read>,
    ) -> Result<Option<(i16, u8)>, Code> {
        input.resources.check(0)?;
        let header = input.byte()?;
        if header == 0 {
            return Ok(None);
        }
        let kind = header & 15;
        if !(TRUE..=13).contains(&kind) {
            return Err(Verify::CompactField.refuse());
        }
        let delta = i16::from(header >> 4);
        let id = if delta == 0 {
            i16::try_from(input.integer(4)?).map_err(|_| Verify::CompactId.refuse())?
        } else {
            self.previous
                .checked_add(delta)
                .ok_or_else(|| Verify::CompactDelta.refuse())?
        };
        let duplicate = match id {
            ..=0 => return Err(Verify::CompactPositive.refuse()),
            1..=64 => {
                let bit = 1 << (id - 1);
                let duplicate = self.low & bit != 0;
                self.low |= bit;
                duplicate
            }
            _ => {
                input.resources.check(512)?;
                !self.high.insert(id)
            }
        };
        if duplicate {
            return Err(Verify::CompactDuplicate.refuse());
        }
        self.previous = id;
        Ok(Some((id, kind)))
    }
}

#[derive(Clone, Copy)]
pub(super) struct Wire<'a> {
    pub(super) kind: u8,
    bytes: &'a [u8],
}

impl<'a> Wire<'a> {
    pub(super) fn input(
        self,
        kind: u8,
        resources: &'a Resources,
    ) -> Result<Compact<'a, &'a [u8]>, Code> {
        if self.kind != kind {
            return Err(Verify::CompactExpected.refuse());
        }
        Ok(Compact::new(self.bytes, self.bytes.len() as u64, resources))
    }

    pub(super) fn int(self, kind: u8, resources: &Resources) -> Result<i64, Code> {
        self.input(kind, resources)?.integer(kind)
    }

    pub(super) fn text(self, resources: &'a Resources) -> Result<&'a str, Code> {
        self.input(BINARY, resources)?.text()
    }

    pub(super) fn list(
        self,
        kind: u8,
        resources: &'a Resources,
    ) -> Result<(u32, Compact<'a, &'a [u8]>), Code> {
        let mut input = self.input(LIST, resources)?;
        let (actual, count) = input.list()?;
        if actual != kind {
            return Err(Verify::CompactExpectedList.refuse());
        }
        Ok((count, input))
    }
}

impl<'a> Compact<'a, &'a [u8]> {
    pub(super) fn text(&mut self) -> Result<&'a str, Code> {
        let length = self.length()? as usize;
        let (value, rest) = self.input.split_at(length);
        self.input = rest;
        self.remaining -= length as u64;
        std::str::from_utf8(value).map_err(|_| Verify::CompactString.refuse())
    }

    pub(super) fn fields<const N: usize>(&mut self) -> Result<[Option<Wire<'a>>; N], Code> {
        let mut fields = Fields::default();
        let mut values = [None; N];
        while let Some((id, kind)) = fields.next(self)? {
            let start = self.input;
            self.skip(kind)?;
            if let Some(slot) = values.get_mut(id as usize - 1) {
                *slot = Some(Wire {
                    kind,
                    bytes: &start[..start.len() - self.input.len()],
                });
            }
        }
        Ok(values)
    }
}

pub(super) fn required(wire: Option<Wire<'_>>) -> Result<Wire<'_>, Code> {
    wire.ok_or_else(|| Verify::CompactRequired.refuse())
}
