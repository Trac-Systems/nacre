//! Logical byte offsets over one body and the ordered payload occurrences.

use super::super::{Failure, Result, require};

struct Occurrence<'a> {
    end: u64,
    raw: &'a [u8],
}

#[derive(Default)]
pub(in crate::node) struct PackageRanges<'a> {
    occurrences: Vec<Occurrence<'a>>,
    len: u64,
}

impl<'a> PackageRanges<'a> {
    /// Append the exact bytes for an occurrence. Reuses the shared slice when
    /// an ID repeats, while giving each occurrence its own logical offset.
    pub fn push(&mut self, raw: &'a [u8]) -> Result<()> {
        let end = u64::try_from(u128::from(self.len) + raw.len() as u128)
            .map_err(|_| Failure::Invalid("package length overflow"))?;
        self.occurrences
            .try_reserve(1)
            .map_err(|_| Failure::Pending)?;
        self.occurrences.push(Occurrence { end, raw });
        self.len = end;
        Ok(())
    }

    pub fn len(&self) -> u64 {
        self.len
    }

    pub fn segments(&self) -> impl Iterator<Item = &'a [u8]> + '_ {
        self.occurrences.iter().map(|occurrence| occurrence.raw)
    }

    /// Read exactly the requested span, including across occurrences. Check
    /// the entire span first so an invalid range leaves the destination intact.
    pub fn read_exact_at(&self, offset: u64, mut out: &mut [u8]) -> Result<()> {
        require(
            u128::from(offset) + out.len() as u128 <= u128::from(self.len),
            "package range",
        )?;
        if out.is_empty() {
            return Ok(());
        }
        let first = self
            .occurrences
            .partition_point(|entry| entry.end <= offset);
        let mut start = offset;
        for occurrence in &self.occurrences[first..] {
            let base = occurrence.end - occurrence.raw.len() as u64;
            let suffix = &occurrence.raw[(start - base) as usize..];
            let (destination, rest) = out.split_at_mut(out.len().min(suffix.len()));
            destination.copy_from_slice(&suffix[..destination.len()]);
            if rest.is_empty() {
                break;
            }
            start = occurrence.end;
            out = rest;
        }
        Ok(())
    }
}
