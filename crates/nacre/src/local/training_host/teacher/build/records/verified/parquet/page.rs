use crate::local::Verification as Verify;
use std::{
    borrow::Cow,
    io::{Read, Seek, SeekFrom},
    ops::Range,
    sync::Arc,
};

use flate2::Crc;
use parquet::{
    basic::{Compression, Type as Physical},
    column::page::{Page, PageReader},
    file::{
        metadata::ColumnChunkMetaData,
        reader::{ChunkReader, SerializedPageReader},
    },
    schema::types::{ColumnDescriptor, ColumnPath, Type},
};

use super::{
    Budget, Code, IdType, Resources,
    compact::{Compact, FALSE, Fields, I32, STRUCT, TRUE},
    footer::Chunk,
    io_code, read_bytes,
};

const PLAIN: i32 = 0;
const PLAIN_DICTIONARY: i32 = 2;
const RLE: i32 = 3;
const RLE_DICTIONARY: i32 = 8;

#[derive(Clone, Copy)]
enum Payload {
    Data {
        rows: u32,
        encoding: i32,
        version: Version,
    },
    Dictionary {
        values: u32,
    },
    Index,
}

#[derive(Clone, Copy)]
enum Version {
    One {
        definitions: i32,
    },
    Two {
        nulls: u32,
        levels: usize,
        compressed: bool,
    },
}

struct Header {
    stored: usize,
    expanded: usize,
    crc: Option<u32>,
    payload: Payload,
}

fn number(fields: &[Option<i32>], index: usize) -> Result<i32, Code> {
    fields[index].ok_or_else(|| Verify::PageNumber.refuse())
}

fn count(value: i32) -> Result<u32, Code> {
    u32::try_from(value).map_err(|_| Verify::PageCount.refuse())
}

fn payload(input: &mut Compact<'_, impl Read>, id: i16) -> Result<Payload, Code> {
    let mut fields = Fields::default();
    let mut integers = [None; 6];
    let mut compressed = true;
    while let Some((field, kind)) = fields.next(input)? {
        match (id, field, kind) {
            (8, 7, TRUE | FALSE) => compressed = kind == TRUE,
            (8, 7, _) => return Err(Verify::PageCompression.refuse()),
            (5, 1..=4, I32) | (7, 1..=2, I32) | (8, 1..=6, I32) => {
                integers[field as usize - 1] = Some(input.integer(I32)? as i32);
            }
            (5, 1..=4, _) | (7, 1..=2, _) | (8, 1..=6, _) => {
                return Err(Verify::PageFields.refuse());
            }
            _ => input.skip(kind)?,
        }
    }
    let get = |index| number(&integers, index);
    match id {
        5 => {
            get(3)?;
            Ok(Payload::Data {
                rows: count(get(0)?)?,
                encoding: get(1)?,
                version: Version::One {
                    definitions: get(2)?,
                },
            })
        }
        6 => Ok(Payload::Index),
        7 => {
            let values = count(get(0)?)?;
            if get(1)? != PLAIN {
                return Err(Code::Unsupported);
            }
            Ok(Payload::Dictionary { values })
        }
        8 => {
            let values = count(get(0)?)?;
            let nulls = count(get(1)?)?;
            let rows = count(get(2)?)?;
            if rows != values || nulls > rows || get(5)? != 0 {
                return Err(Verify::PageCounts.refuse());
            }
            Ok(Payload::Data {
                rows,
                encoding: get(3)?,
                version: Version::Two {
                    nulls,
                    levels: count(get(4)?)? as usize,
                    compressed,
                },
            })
        }
        _ => unreachable!(),
    }
}

fn header(
    reader: &mut impl Read,
    extent: u64,
    resources: &Resources,
) -> Result<(Header, u64), Code> {
    let mut input = Compact::new(reader, extent, resources);
    let mut fields = Fields::default();
    let mut integers = [None; 4];
    let mut decoded = None;
    while let Some((id, kind)) = fields.next(&mut input)? {
        match (id, kind) {
            (1..=4, I32) => integers[id as usize - 1] = Some(input.integer(I32)? as i32),
            (5..=8, STRUCT) if decoded.is_none() => decoded = Some((id, payload(&mut input, id)?)),
            (1..=8, _) => return Err(Verify::PageHeader.refuse()),
            _ => input.skip(kind)?,
        }
    }
    let (id, payload) = decoded.ok_or_else(|| Verify::PagePayload.refuse())?;
    match number(&integers, 0)? {
        0 if id == 5 => {}
        1 if id == 6 => {}
        2 if id == 7 => {}
        3 if id == 8 => {}
        0..=3 => return Err(Verify::PageType.refuse()),
        _ => return Err(Code::Unsupported),
    }
    let expanded = count(number(&integers, 1)?)? as usize;
    let stored = count(number(&integers, 2)?)? as usize;
    if stored as u64 > input.remaining {
        return Err(Verify::PageStored.refuse());
    }
    Ok((
        Header {
            stored,
            expanded,
            crc: integers[3].map(|crc| crc as u32),
            payload,
        },
        extent - input.remaining,
    ))
}

fn put_compact_i32(bytes: &mut Vec<u8>, field: u8, value: u32) {
    bytes.push((field << 4) | I32);
    let mut value = value << 1;
    while value >= 128 {
        bytes.push(value as u8 | 0x80);
        value >>= 7;
    }
    bytes.push(value as u8);
}

fn snappy_page<B: From<Vec<u8>> + ChunkReader + 'static>(
    wire: Vec<u8>,
    _: fn(&Page) -> &B,
) -> Result<Page, Code> {
    let length = wire.len() as i64;
    let column = Arc::new(ColumnDescriptor::new(
        Arc::new(
            Type::primitive_type_builder("value", Physical::INT32)
                .build()
                .map_err(|_| Code::Unavailable)?,
        ),
        0,
        0,
        ColumnPath::new(vec!["value".into()]),
    ));
    let meta = ColumnChunkMetaData::builder(column)
        .set_compression(Compression::SNAPPY)
        .set_data_page_offset(0)
        .set_total_compressed_size(length)
        .build()
        .map_err(|_| Code::Unavailable)?;
    let mut pages = SerializedPageReader::new(Arc::new(B::from(wire)), &meta, 0, None)
        .map_err(|_| Code::Unavailable)?;
    pages
        .get_next_page()
        .map_err(|_| Verify::SnappyDecode.refuse())?
        .ok_or_else(|| Verify::SnappyPage.refuse())
}

fn expand_snappy(raw: &[u8], expanded: usize) -> Result<Option<Page>, Code> {
    if expanded == 0 {
        // V2 writers may omit the compressed values when they are all null.
        // A raw Snappy block for zero bytes has only a zero-length prefix.
        return if raw.is_empty()
            || raw.len() <= 5
                && raw.split_last().is_some_and(|(&last, prefix)| {
                    last == 0 && prefix.iter().all(|&byte| byte == 0x80)
                })
        {
            Ok(None)
        } else {
            Err(Verify::SnappyEmpty.refuse())
        };
    }
    // The crate exposes Snappy through its page reader. Supply the checked
    // values as one dictionary body, separate from the original page header
    // and the uncompressed V2 levels. The dictionary values are never read.
    let mut wire = Vec::new();
    wire.try_reserve_exact(raw.len() + 24)
        .map_err(|_| Code::LimitExceeded)?;
    put_compact_i32(&mut wire, 1, 2);
    put_compact_i32(&mut wire, 1, expanded as u32);
    put_compact_i32(&mut wire, 1, raw.len() as u32);
    wire.push((4 << 4) | STRUCT);
    put_compact_i32(&mut wire, 1, 0);
    put_compact_i32(&mut wire, 1, 0);
    wire.extend_from_slice(&[0, 0]);
    wire.extend_from_slice(raw);
    let page = snappy_page(wire, Page::buffer)?;
    if page.buffer().len() != expanded {
        return Err(Verify::SnappySize.refuse());
    }
    Ok(Some(page))
}

fn body(
    reader: &mut impl Read,
    header: &Header,
    snappy: bool,
    budget: &mut Budget<'_>,
    resources: &Resources,
) -> Result<Vec<u8>, Code> {
    let (levels, compressed) = match header.payload {
        Payload::Data {
            version: Version::Two {
                levels, compressed, ..
            },
            ..
        } => (levels, compressed),
        _ => (0, true),
    };
    let compressed = snappy && compressed;
    if levels > header.stored
        || levels > header.expanded
        || !compressed && header.stored != header.expanded
    {
        return Err(Verify::PageSize.refuse());
    }
    budget.ratio(header.stored as u64, header.expanded as u64)?;
    budget.charge(header.expanded as u64)?;
    if compressed {
        resources.check(2 * header.stored as u128 + 2 * header.expanded as u128 + 64 * 1024)?;
    }
    let mut stored = read_bytes(reader, header.stored, resources)?;
    if let Some(expected) = header.crc {
        let mut crc = Crc::new();
        for block in stored.chunks(super::super::super::checked::BLOCK) {
            resources.check(0)?;
            crc.update(block);
        }
        if crc.sum() != expected {
            return Err(Verify::PageCrc.refuse());
        }
    }
    if compressed {
        let expanded = expand_snappy(&stored[levels..], header.expanded - levels)?;
        resources.check(0)?;
        stored.truncate(levels);
        if let Some(page) = expanded {
            let bytes = page.buffer();
            if stored.capacity() < header.expanded {
                resources.check(header.expanded as u128)?;
                stored
                    .try_reserve_exact(bytes.len())
                    .map_err(|_| Code::LimitExceeded)?;
            }
            stored.extend_from_slice(bytes);
        }
    }
    Ok(stored)
}

#[derive(Default)]
struct Hybrid {
    width: u8,
    cursor: usize,
    run: Run,
}

#[derive(Default)]
enum Run {
    #[default]
    Empty,
    Repeated {
        value: u32,
        remaining: u32,
    },
    Packed {
        start: usize,
        used: u32,
        remaining: u32,
    },
}

fn take<'a>(data: &'a [u8], cursor: &mut usize, bytes: usize) -> Result<&'a [u8], Code> {
    let end = cursor.checked_add(bytes).ok_or(Code::TooLarge)?;
    let part = data
        .get(*cursor..end)
        .ok_or_else(|| Verify::PageSlice.refuse())?;
    *cursor = end;
    Ok(part)
}

fn varint(data: &[u8], cursor: &mut usize) -> Result<u32, Code> {
    let mut value = 0;
    for shift in (0..32).step_by(7) {
        let byte = take(data, cursor, 1)?[0];
        if shift == 28 && byte > 15 {
            break;
        }
        value |= u32::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
    }
    Err(Verify::PageVarint.refuse())
}

impl Hybrid {
    fn new(width: u8) -> Result<Self, Code> {
        if width > 32 {
            return Err(Verify::BitWidth.refuse());
        }
        Ok(Self {
            width,
            ..Self::default()
        })
    }

    fn next(&mut self, data: &[u8]) -> Result<u32, Code> {
        if matches!(self.run, Run::Empty) {
            let header = varint(data, &mut self.cursor)?;
            let units = header >> 1;
            if units == 0 {
                return Err(Verify::RunLength.refuse());
            }
            self.run = if header & 1 == 0 {
                let mut wire = [0; 4];
                let width_bytes = usize::from(self.width.div_ceil(8));
                wire[..width_bytes].copy_from_slice(take(data, &mut self.cursor, width_bytes)?);
                let value = u32::from_le_bytes(wire);
                if u64::from(value) >= 1u64 << self.width {
                    return Err(Verify::RunValue.refuse());
                }
                Run::Repeated {
                    value,
                    remaining: units,
                }
            } else {
                let start = self.cursor;
                let bytes = (units as usize)
                    .checked_mul(self.width as usize)
                    .ok_or(Code::TooLarge)?;
                take(data, &mut self.cursor, bytes)?;
                let remaining = units.checked_mul(8).ok_or(Code::TooLarge)?;
                Run::Packed {
                    start,
                    used: 0,
                    remaining,
                }
            };
        }
        let (value, left) = match &mut self.run {
            Run::Repeated { value, remaining } => {
                *remaining -= 1;
                (*value, *remaining)
            }
            Run::Packed {
                start,
                used,
                remaining,
            } => {
                let bit = u64::from(*used) * u64::from(self.width);
                let offset = usize::try_from(bit / 8).map_err(|_| Code::TooLarge)?;
                let mut position = start.checked_add(offset).ok_or(Code::TooLarge)?;
                let shift = (bit % 8) as u8;
                let mut wire = [0; 8];
                let bytes = ((shift + self.width).div_ceil(8)) as usize;
                wire[..bytes].copy_from_slice(take(data, &mut position, bytes)?);
                let value = (u64::from_le_bytes(wire) >> shift) & ((1u64 << self.width) - 1);
                *used += 1;
                *remaining -= 1;
                (value as u32, *remaining)
            }
            Run::Empty => unreachable!(),
        };
        if left == 0 {
            self.run = Run::Empty;
        }
        Ok(value)
    }

    fn finish(&self, len: usize) -> Result<(), Code> {
        if self.cursor != len
            || !matches!(
                self.run,
                Run::Empty
                    | Run::Packed {
                        remaining: 1..=7,
                        ..
                    }
            )
        {
            return Err(Verify::RunEnd.refuse());
        }
        Ok(())
    }
}

fn value_range(
    kind: IdType,
    data: &[u8],
    cursor: &mut usize,
    limit: u64,
) -> Result<Range<usize>, Code> {
    let size = match kind {
        IdType::String => {
            let raw = take(data, cursor, 4)?;
            let size = u32::from_le_bytes(raw.try_into().expect("four bytes"));
            if u64::from(size) > limit {
                return Err(Code::TooLarge);
            }
            size as usize
        }
        IdType::Int32 => 4,
        IdType::Int64 => 8,
        IdType::Absent => unreachable!(),
    };
    let start = *cursor;
    take(data, cursor, size)?;
    Ok(start..*cursor)
}

fn value(kind: IdType, data: &[u8], limit: u64) -> Result<Cow<'_, str>, Code> {
    let output = match kind {
        IdType::String => {
            Cow::Borrowed(std::str::from_utf8(data).map_err(|_| Verify::PageUtf8.refuse())?)
        }
        IdType::Int32 => {
            Cow::Owned(i32::from_le_bytes(data.try_into().expect("four bytes")).to_string())
        }
        IdType::Int64 => {
            Cow::Owned(i64::from_le_bytes(data.try_into().expect("eight bytes")).to_string())
        }
        IdType::Absent => unreachable!(),
    };
    if output.len() as u64 > limit {
        return Err(Code::TooLarge);
    }
    Ok(output)
}

struct Dictionary {
    raw: Vec<u8>,
    values: Vec<Range<usize>>,
}

impl Dictionary {
    fn read(
        raw: Vec<u8>,
        count: u32,
        kind: IdType,
        limit: u64,
        resources: &Resources,
    ) -> Result<Self, Code> {
        let minimum = if kind == IdType::Int64 { 8 } else { 4 };
        if u64::from(count) * minimum > raw.len() as u64 {
            return Err(Verify::DictionarySize.refuse());
        }
        let mut values = Vec::new();
        resources.vec_room(&mut values, count as usize)?;
        let mut cursor = 0;
        for _ in 0..count {
            resources.check(32)?;
            let range = value_range(kind, &raw, &mut cursor, limit)?;
            value(kind, &raw[range.clone()], limit)?;
            values.push(range);
        }
        if cursor != raw.len() {
            return Err(Verify::DictionaryEnd.refuse());
        }
        Ok(Self { raw, values })
    }
}

struct DataPage {
    raw: Vec<u8>,
    level_range: Option<Range<usize>>,
    level: Hybrid,
    offset: usize,
    index: Option<Hybrid>,
    cursor: usize,
    rows: u32,
    nulls: u32,
    expected_nulls: Option<u32>,
}

impl DataPage {
    fn new(
        raw: Vec<u8>,
        rows: u32,
        version: Version,
        encoding: i32,
        optional: bool,
        dictionary: bool,
    ) -> Result<Self, Code> {
        let (level_range, mut offset, expected_nulls) = match version {
            Version::One { definitions } if optional => {
                if definitions != RLE {
                    return Err(Code::Unsupported);
                }
                let length = raw
                    .get(..4)
                    .ok_or_else(|| Verify::DefinitionSize.refuse())?;
                let length = u32::from_le_bytes(length.try_into().expect("four bytes"));
                let end = (length as usize).checked_add(4).ok_or(Code::TooLarge)?;
                (Some(4..end), end, None)
            }
            Version::One { .. } => (None, 0, None),
            Version::Two { nulls, levels, .. } if optional => {
                (Some(0..levels), levels, Some(nulls))
            }
            Version::Two {
                nulls: 0,
                levels: 0,
                ..
            } => (None, 0, Some(0)),
            Version::Two { .. } => return Err(Verify::RequiredLevels.refuse()),
        };
        let index = match encoding {
            PLAIN => None,
            PLAIN_DICTIONARY | RLE_DICTIONARY if dictionary => {
                let width = if offset == raw.len() {
                    // An all-null V2 page may omit all value bytes.
                    0
                } else {
                    take(&raw, &mut offset, 1)?[0]
                };
                Some(Hybrid::new(width)?)
            }
            PLAIN_DICTIONARY | RLE_DICTIONARY => return Err(Verify::DictionaryEncoding.refuse()),
            _ => return Err(Code::Unsupported),
        };
        if offset > raw.len() {
            return Err(Verify::LevelOffset.refuse());
        }
        Ok(Self {
            raw,
            level_range,
            level: Hybrid::new(1)?,
            offset,
            index,
            cursor: 0,
            rows,
            nulls: 0,
            expected_nulls,
        })
    }

    fn finish(&self) -> Result<(), Code> {
        if self.expected_nulls.is_some_and(|nulls| nulls != self.nulls) {
            return Err(Verify::NullCount.refuse());
        }
        if let Some(range) = &self.level_range {
            self.level.finish(range.len())?;
        }
        let bytes = self.raw.len() - self.offset;
        match &self.index {
            Some(index) => index.finish(bytes),
            None if self.cursor == bytes => Ok(()),
            None => Err(Verify::ValueEnd.refuse()),
        }
    }

    fn next<'a>(
        &'a mut self,
        dictionary: Option<&'a Dictionary>,
        kind: IdType,
        limit: u64,
    ) -> Result<Option<Cow<'a, str>>, Code> {
        self.rows -= 1;
        if let Some(range) = &self.level_range
            && self.level.next(&self.raw[range.clone()])? == 0
        {
            self.nulls += 1;
            return Ok(None);
        }
        let raw = &self.raw[self.offset..];
        if let Some(index) = &mut self.index {
            let index = index.next(raw)? as usize;
            let dict = dictionary.ok_or_else(|| Verify::Dictionary.refuse())?;
            let range = dict
                .values
                .get(index)
                .ok_or_else(|| Verify::DictionaryIndex.refuse())?;
            // Dictionary borrows are retained by the column between pages.
            return value(kind, &dict.raw[range.clone()], limit).map(Some);
        }
        let range = value_range(kind, raw, &mut self.cursor, limit)?;
        value(kind, &raw[range], limit).map(Some)
    }
}

pub(super) struct Column {
    chunk: Chunk,
    position: u64,
    uncompressed: u64,
    left: u64,
    dictionary: Option<Dictionary>,
    page: Option<DataPage>,
    saw_data: bool,
    saw_index: bool,
    pub(super) page_bytes: u64,
}

impl Column {
    pub(super) fn new(chunk: Chunk, rows: u64) -> Self {
        Self {
            position: chunk.range.start,
            chunk,
            left: rows,
            uncompressed: 0,
            dictionary: None,
            page: None,
            saw_data: false,
            saw_index: false,
            page_bytes: 0,
        }
    }

    fn load(
        &mut self,
        input: &mut (impl Read + Seek),
        budget: &mut Budget<'_>,
        limit: u64,
        resources: &Resources,
    ) -> Result<bool, Code> {
        loop {
            resources.check(0)?;
            if self.position == self.chunk.range.end {
                if self.left != 0
                    || self.uncompressed != self.chunk.unpacked
                    || self.dictionary.is_some() != self.chunk.dictionary.is_some()
                    || self.saw_index != self.chunk.index.is_some()
                    || !self.saw_data && !self.chunk.range.is_empty()
                {
                    return Err(Verify::ChunkEnd.refuse());
                }
                return Ok(false);
            }
            let start = self.position;
            input.seek(SeekFrom::Start(start)).map_err(io_code)?;
            let (header, bytes) = header(input, self.chunk.range.end - start, resources)?;
            let data_page = match &header.payload {
                Payload::Dictionary { .. } => {
                    if self.saw_data
                        || self.dictionary.is_some()
                        || self.chunk.dictionary != Some(start)
                    {
                        return Err(Verify::DictionaryPosition.refuse());
                    }
                    false
                }
                Payload::Data { rows, .. } => {
                    if u64::from(*rows) > self.left || !self.saw_data && self.chunk.data != start {
                        return Err(Verify::DataPosition.refuse());
                    }
                    self.saw_data = true;
                    true
                }
                Payload::Index => {
                    if self.saw_index || self.chunk.index != Some(start) {
                        return Err(Verify::IndexPosition.refuse());
                    }
                    self.saw_index = true;
                    false
                }
            };
            self.position += bytes + header.stored as u64;
            self.uncompressed = self
                .uncompressed
                .checked_add(bytes + header.expanded as u64)
                .ok_or(Code::TooLarge)?;
            let raw = body(input, &header, self.chunk.snappy, budget, resources)?;
            self.page_bytes = self
                .page_bytes
                .checked_add(header.expanded as u64)
                .ok_or(Code::TooLarge)?;
            match header.payload {
                Payload::Data {
                    rows,
                    encoding,
                    version,
                } => {
                    self.left -= u64::from(rows);
                    self.page = Some(DataPage::new(
                        raw,
                        rows,
                        version,
                        encoding,
                        self.chunk.optional,
                        self.dictionary.is_some(),
                    )?);
                }
                Payload::Dictionary { values } => {
                    self.dictionary = Some(Dictionary::read(
                        raw,
                        values,
                        self.chunk.kind,
                        limit,
                        resources,
                    )?);
                }
                Payload::Index => {}
            }
            if data_page {
                return Ok(true);
            }
        }
    }

    pub(super) fn next(
        &mut self,
        input: &mut (impl Read + Seek),
        budget: &mut Budget<'_>,
        limit: u64,
        resources: &Resources,
    ) -> Result<Option<Option<Cow<'_, str>>>, Code> {
        loop {
            resources.check(32)?;
            if self.page.as_ref().is_some_and(|page| page.rows != 0) {
                break;
            }
            if let Some(page) = self.page.take() {
                page.finish()?;
            }
            if !self.load(input, budget, limit, resources)? {
                return Ok(None);
            }
        }
        self.page
            .as_mut()
            .expect("active data page")
            .next(self.dictionary.as_ref(), self.chunk.kind, limit)
            .map(Some)
    }
}
