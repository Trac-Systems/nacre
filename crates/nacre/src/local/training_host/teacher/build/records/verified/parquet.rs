use crate::local::Verification as Verify;
use std::io::{self, Read, Seek, SeekFrom};

use super::{
    Budget, Code, Digest, Documents, FilePin, IdType, Replay, Resources, ResultPin, Sha256, blank,
    hash_string, io_code,
};

mod compact;
mod footer;
mod page;

fn io_read(error: io::Error) -> Code {
    if error.kind() == io::ErrorKind::UnexpectedEof {
        Verify::ParquetEof.refuse()
    } else {
        io_code(error)
    }
}

fn read_bytes(
    reader: &mut impl Read,
    count: usize,
    resources: &Resources,
) -> Result<Vec<u8>, Code> {
    resources.check(count as u128 + 64)?;
    let mut buffer = Vec::new();
    buffer
        .try_reserve_exact(count)
        .map_err(|_| Code::LimitExceeded)?;
    buffer.resize(count, 0);
    reader.read_exact(&mut buffer).map_err(io_read)?;
    Ok(buffer)
}

fn metadata(
    input: &mut (impl Read + Seek),
    pin: &FilePin,
    resources: &Resources,
) -> Result<footer::Footer, Code> {
    const MAGIC: [u8; 4] = *b"PAR1";
    if pin.bytes < 12 {
        return Err(Verify::ParquetLength.refuse());
    }
    input.seek(SeekFrom::Start(0)).map_err(io_code)?;
    let mut marker = [0; 4];
    input.read_exact(&mut marker).map_err(io_read)?;
    if marker != MAGIC {
        return Err(Verify::ParquetStart.refuse());
    }
    input
        .seek(SeekFrom::Start(pin.bytes - 8))
        .map_err(io_code)?;
    let mut length = [0; 4];
    input.read_exact(&mut length).map_err(io_read)?;
    input.read_exact(&mut marker).map_err(io_read)?;
    if marker != MAGIC {
        return Err(Verify::ParquetEnd.refuse());
    }
    let size = u32::from_le_bytes(length);
    let start = (pin.bytes - 8)
        .checked_sub(u64::from(size))
        .filter(|&start| start >= 4)
        .ok_or_else(|| Verify::FooterLength.refuse())?;
    input.seek(SeekFrom::Start(start)).map_err(io_code)?;
    let raw = read_bytes(input, size as usize, resources)?;
    let name = pin
        .column
        .as_deref()
        .ok_or_else(|| Verify::TextPin.refuse())?;
    footer::read(&raw, start, name, resources)
}

pub(in super::super) fn read(
    input: &mut (impl Read + Seek),
    pin: &FilePin,
    replay: &Replay<'_>,
    read: impl FnMut(u64, &str, &str) -> Result<(), Code>,
) -> Result<ResultPin, Code> {
    let resources = replay.resources;
    let limit = replay.limits.record_bytes;
    let basename = pin
        .path
        .rsplit('/')
        .next()
        .ok_or_else(|| Verify::FetchPath.refuse())?;
    let mut budget = Budget::new(replay.remaining, pin.bytes, replay.limits.ratio);
    let footer = metadata(input, pin, resources)?;
    if u128::from(footer.rows) * 2 > u128::from(budget.allowance()) {
        return Err(Code::TooLarge);
    }

    let mut documents = Documents {
        read,
        count: 0,
        hash: Sha256::new(),
        record_bytes: limit,
    };
    let mut hash = Sha256::new();
    let mut decoded_bytes = 0u64;
    let mut page_bytes = 0u64;
    let mut position = 0u64;
    let mut row_groups = Vec::new();
    resources.vec_room(&mut row_groups, footer.groups.len())?;
    for group in footer.groups {
        row_groups.push(group.rows);
        let mut text = page::Column::new(group.text, group.rows);
        let mut id = group.id.map(|chunk| page::Column::new(chunk, group.rows));
        for _ in 0..group.rows {
            resources.check(0)?;
            let text = text
                .next(input, &mut budget, limit, resources)?
                .ok_or_else(|| Verify::TextRows.refuse())?;
            let id = match &mut id {
                Some(id) => id
                    .next(input, &mut budget, limit, resources)?
                    .ok_or_else(|| Verify::IdRows.refuse())?,
                None => None,
            };
            for value in [text.as_deref(), id.as_deref()] {
                let bytes = match value {
                    None => 1,
                    Some(value) => (value.len() as u64).checked_add(9).ok_or(Code::TooLarge)?,
                };
                budget.charge(bytes)?;
                decoded_bytes = decoded_bytes.checked_add(bytes).ok_or(Code::TooLarge)?;
                match value {
                    None => hash.update([0]),
                    Some(value) => {
                        hash.update([1]);
                        hash_string(&mut hash, value);
                    }
                }
            }
            if let Some(text) = text.as_deref().filter(|text| !blank(text)) {
                if let Some(id) = id.as_deref() {
                    documents.emit(position, id, text)?;
                } else {
                    resources.check(basename.len() as u128 + 32)?;
                    documents.emit(position, &format!("{basename}:{position}"), text)?;
                }
            }
            position = position.checked_add(1).ok_or(Code::TooLarge)?;
        }
        for column in std::iter::once(&mut text).chain(id.as_mut()) {
            if column.next(input, &mut budget, limit, resources)?.is_some() {
                return Err(Verify::ColumnEnd.refuse());
            }
            page_bytes = page_bytes
                .checked_add(column.page_bytes)
                .ok_or(Code::TooLarge)?;
        }
    }
    Ok(ResultPin {
        members: 0,
        decoded_bytes,
        decoded_sha256: hash.finalize().into(),
        records: documents.count,
        records_sha256: documents.hash.finalize().into(),
        row_groups: Some(row_groups),
        id_type: Some(footer.id_type),
        page_bytes: Some(page_bytes),
    })
}

#[cfg(test)]
pub(in super::super) mod tests;
