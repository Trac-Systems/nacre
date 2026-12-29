//! Canonical item rows over an authenticated body range and frozen draw.

use std::{collections::BTreeMap, io::Write};

use nacre_codec::{Decode, Error, Reader, VarU64, exam::QUOTAS};
use nacre_rules::{admission::RegistrationStart, outcome::Schedule};
use nacre_scorer::F;

use crate::{BlockVersion, ComparisonShape, HeaderEnvelope};

use super::super::{
    Failure, Result as NodeResult, Rules,
    body::{Body, BodyBounds, BodyPrefix, check_package_length},
    require,
};

const STORED: u64 = crate::shape::STORED_ROWS;
const BINDING: Error = Error::InvalidValue("item draw row");
const COUNT: Error = Error::InvalidValue("comparison row count");
const SPAN: Error = Error::InvalidValue("item row span");

fn check_count(kind: u8) -> usize {
    match kind {
        9 | 15 => 1,
        16 => 2,
        _ => 0,
    }
}

fn check_score(
    kind: u8,
    value: u64,
    count: u64,
    mut checks: impl Iterator<Item = u64>,
) -> Result<(), Error> {
    if count != check_count(kind) as u64 {
        return Err(Error::InvalidValue("item check count"));
    }
    let valid = match kind {
        0..=6 => value <= 128 * 525 * F,
        7..=16 => value <= F,
        17..=26 => matches!(value, 0 | F),
        _ => false,
    };
    if !valid {
        return Err(Error::InvalidValue("item score value"));
    }
    if checks.any(|check| check > F || (kind != 9 && !matches!(check, 0 | F))) {
        return Err(Error::InvalidValue("item diagnostic value"));
    }
    Ok(())
}

fn ids_in_range(mut ids: impl Iterator<Item = u32>) -> Result<(), Error> {
    if ids.any(|id| id >= nacre_text::VOCAB_SIZE) {
        return Err(Error::InvalidValue("item history ID"));
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::node) struct ScoreRow<'a> {
    pub value: u64,
    /// Full canonical score bytes, for projection and adjacent endpoint checks.
    pub raw: &'a [u8],
}

impl<'a> ScoreRow<'a> {
    pub fn read(r: &mut Reader<'a>, kind: u8) -> Result<Self, Error> {
        let start = r.remaining_bytes();
        let value = u64::decode(r)?;
        let count = VarU64::decode(r)?.0;
        if count != check_count(kind) as u64 {
            return Err(Error::InvalidValue("item check count"));
        }
        r.take(count as usize * 8)?;
        let row = Self {
            value,
            raw: &start[..start.len() - r.remaining()],
        };
        check_score(kind, value, count, row.checks())?;
        Ok(row)
    }

    pub fn checks(self) -> impl Iterator<Item = u64> + 'a {
        // The only legal counts in a checked score use one byte.
        self.raw[9..]
            .as_chunks::<8>()
            .0
            .iter()
            .copied()
            .map(u64::from_le_bytes)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::node) struct History<'a> {
    /// Includes the count for a present history. Absent histories use no bytes.
    pub raw: &'a [u8],
    ids: &'a [u8],
}

impl<'a> History<'a> {
    fn read(r: &mut Reader<'a>, cap: usize) -> Result<Self, Error> {
        if cap == 0 {
            return Ok(Self { raw: &[], ids: &[] });
        }
        let start = r.remaining_bytes();
        let count = VarU64::decode(r)?.0;
        if count == 0 || count > cap as u64 {
            return Err(Error::InvalidValue("item history count"));
        }
        let ids = r.take(count as usize * 4)?;
        let history = Self {
            raw: &start[..start.len() - r.remaining()],
            ids,
        };
        ids_in_range(history.tokens())?;
        Ok(history)
    }

    pub fn tokens(self) -> impl ExactSizeIterator<Item = u32> + 'a {
        self.ids
            .as_chunks::<4>()
            .0
            .iter()
            .copied()
            .map(u32::from_le_bytes)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::node) struct ItemRow<'a> {
    pub comparison: u64,
    pub position: u64,
    pub kind: u8,
    pub ordinal: u32,
    pub scores: [ScoreRow<'a>; 2],
    pub histories: [History<'a>; 2],
    pub raw: &'a [u8],
}

/// Fixed bytes of one wide row: comparison, position, kind, ordinal and the
/// two empty check lists.
pub(in crate::node) const ROW_FIXED_BYTES: u128 = 8 + 8 + 1 + 4 + 2 * (8 + 1);
/// A founding safety row (kind 26) has one history entry on each side.
pub(in crate::node) const SAFETY_ROW_MIN_BYTES: u128 = ROW_FIXED_BYTES + 2 * (1 + 4);

/// Least and greatest bytes of one comparison's stored rows under the
/// per-kind `quotas`: kinds 9 and 15 carry one check per side and kind 16
/// two; kinds 17 and above carry 1..=64 history entries per side.
pub(in crate::node) fn stored_pair_bytes(quotas: &[u32; 25]) -> (u128, u128) {
    quotas
        .iter()
        .enumerate()
        .fold((0, 0), |(min, max), (kind, &quota)| {
            let checks = match kind {
                9 | 15 => 1,
                16 => 2,
                _ => 0,
            };
            let base = ROW_FIXED_BYTES + 2 * 8 * checks;
            let (low, high) = if kind >= 17 {
                (base + 2 * (1 + 4), base + 2 * (1 + 64 * 4))
            } else {
                (base, base)
            };
            let quota = u128::from(quota);
            (min + quota * low, max + quota * high)
        })
}

/// Least and greatest bytes of one founding comparison under `policy`: its
/// stored rows, then one minimal or maximal kind 26 row per safety job.
pub(in crate::node) fn safety_pair_bytes(policy: u16) -> (u128, u128) {
    let (min, max) = stored_pair_bytes(nacre_codec::exam::quotas(policy));
    let jobs = u128::from(nacre_codec::exam::SAFETY_QUOTA);
    (
        min + SAFETY_ROW_MIN_BYTES * jobs,
        max + nacre_codec::exam::SAFETY_ITEM_BYTES as u128 * jobs,
    )
}

/// The stored ordinals come from local draw selection, before bucket swaps.
/// The stored kinds follow the fixed quotas in both historical versions.
#[derive(Clone, Copy)]
pub(in crate::node) struct RowLayout<'a> {
    pub version: BlockVersion,
    pub schedule: Option<&'a Schedule>,
    ordinals: &'a [u32],
    safety: bool,
}

impl<'a> RowLayout<'a> {
    pub fn new(
        version: BlockVersion,
        schedule: Option<&'a Schedule>,
        ordinals: &'a [u32],
    ) -> Result<Self, Error> {
        if ordinals.len() != STORED as usize
            || (version == BlockVersion::Active) != schedule.is_some()
        {
            return Err(BINDING);
        }
        Ok(Self {
            version,
            schedule,
            ordinals,
            safety: false,
        })
    }

    /// The stored ordinals of a policy 2 (1544) or policy 3 (1000) draw.
    pub fn safety(version: BlockVersion, ordinals: &'a [u32]) -> Result<Self, Error> {
        if nacre_codec::exam::safety_policy_by_stored_rows(ordinals.len()).is_none() {
            return Err(BINDING);
        }
        Ok(Self {
            version,
            ordinals,
            schedule: None,
            safety: true,
        })
    }

    pub fn is_safety(self) -> bool {
        self.safety
    }

    pub fn wide(self) -> bool {
        self.safety || self.version == BlockVersion::Active
    }

    pub fn result_version(self) -> u16 {
        if self.safety {
            nacre_codec::exam::SAFETY_RESULT_VERSION
        } else if self.wide() {
            3
        } else {
            2
        }
    }

    /// The founding Pool policy, read from the stored row count.
    fn safety_policy(self) -> Option<u16> {
        if !self.safety {
            return None;
        }
        nacre_codec::exam::safety_policy_by_stored_rows(self.ordinals.len())
    }

    fn stored(self) -> u64 {
        if self.safety {
            self.ordinals.len() as u64
        } else {
            STORED
        }
    }

    pub fn rows(self) -> u64 {
        if self.safety {
            (self.ordinals.len() + nacre_codec::exam::SAFETY_QUOTA as usize) as u64
        } else {
            self.schedule.map_or(STORED, Schedule::rows)
        }
    }

    pub fn pair_bounds(self) -> (u128, u128) {
        if let Some(policy) = self.safety_policy() {
            return safety_pair_bytes(policy);
        }
        let Some(schedule) = self.schedule else {
            return (54_856, 70_984);
        };
        let generated_max: u128 = schedule
            .bands()
            .iter()
            .map(|band| u128::from(band.quota()) * (43 + 1024 * u128::from(band.factor())))
            .sum();
        (
            64_120 + 49 * u128::from(schedule.rows() - STORED),
            80_248 + generated_max,
        )
    }

    fn recipe(self, position: u64) -> Result<(u8, u32, usize), Error> {
        let stored = self.stored();
        if position < stored {
            let quotas = self
                .safety_policy()
                .map_or(&QUOTAS, nacre_codec::exam::quotas);
            let mut end = 0;
            let kind = quotas
                .iter()
                .position(|&quota| {
                    end += u64::from(quota);
                    position < end
                })
                .expect("stored quotas cover the draw") as u8;
            let ordinal = self.ordinals[position as usize];
            return Ok((kind, ordinal, if kind >= 17 { 64 } else { 0 }));
        }
        if self.safety && position < self.rows() {
            return Ok((nacre_exam::safety::KIND, (position - stored) as u32, 64));
        }
        let schedule = self
            .schedule
            .filter(|s| position < s.rows())
            .ok_or(BINDING)?;
        let bands = schedule.bands();
        let band = bands[bands.partition_point(|band| band.first() <= position) - 1];
        let ordinal = u32::try_from(position - band.first()).map_err(|_| BINDING)?;
        Ok((25, ordinal, band.output_ids()))
    }

    /// Read one row from a bounded slice at the caller's checked coordinates.
    pub fn read_row<'wire>(
        self,
        r: &mut Reader<'wire>,
        comparison: u64,
        position: u64,
    ) -> Result<ItemRow<'wire>, Error> {
        let start = r.remaining_bytes();
        if u64::decode(r)? != comparison {
            return Err(Error::InvalidValue("item comparison"));
        }
        let actual = if self.wide() {
            u64::decode(r)?
        } else {
            u64::from(u16::decode(r)?)
        };
        if actual != position {
            return Err(Error::InvalidValue("item position"));
        }
        let (kind, ordinal, cap) = self.recipe(position)?;
        if u8::decode(r)? != kind || u32::decode(r)? != ordinal {
            return Err(BINDING);
        }
        let scores = [ScoreRow::read(r, kind)?, ScoreRow::read(r, kind)?];
        let histories = [History::read(r, cap)?, History::read(r, cap)?];
        Ok(ItemRow {
            comparison,
            position,
            kind,
            ordinal,
            scores,
            histories,
            raw: &start[..start.len() - r.remaining()],
        })
    }

    pub fn read_exact_row<'wire>(
        self,
        raw: &'wire [u8],
        comparison: u64,
        position: u64,
    ) -> Result<ItemRow<'wire>, Error> {
        let mut reader = Reader::new(raw);
        let row = self.read_row(&mut reader, comparison, position)?;
        if reader.remaining() != 0 {
            return Err(Error::TrailingBytes(reader.remaining()));
        }
        Ok(row)
    }

    pub fn write_row(
        self,
        sink: &mut impl Write,
        comparison: u64,
        position: u64,
        scores: [(u64, &[u64]); 2],
        histories: [&[u32]; 2],
    ) -> NodeResult<()> {
        let (kind, ordinal, cap) = self.recipe(position)?;
        for (value, checks) in scores {
            check_score(kind, value, checks.len() as u64, checks.iter().copied())?;
        }
        for ids in histories {
            if (cap == 0 && !ids.is_empty()) || (cap != 0 && !(1..=cap).contains(&ids.len())) {
                return Err(Error::InvalidValue("item history count").into());
            }
            ids_in_range(ids.iter().copied())?;
        }
        sink.write_all(&comparison.to_le_bytes())?;
        if self.wide() {
            sink.write_all(&position.to_le_bytes())?;
        } else {
            sink.write_all(&(position as u16).to_le_bytes())?;
        }
        sink.write_all(&[kind])?;
        sink.write_all(&ordinal.to_le_bytes())?;
        for (value, checks) in scores {
            sink.write_all(&value.to_le_bytes())?;
            sink.write_all(&[checks.len() as u8])?;
            for check in checks {
                sink.write_all(&check.to_le_bytes())?;
            }
        }
        if cap != 0 {
            for ids in histories {
                write_count(sink, ids.len() as u64)?;
                for id in ids {
                    sink.write_all(&id.to_le_bytes())?;
                }
            }
        }
        Ok(())
    }
}

fn write_count(sink: &mut impl Write, mut count: u64) -> std::io::Result<()> {
    let mut bytes = [0; 10];
    let mut length = 0;
    while count >= 128 {
        bytes[length] = count as u8 | 128;
        count >>= 7;
        length += 1;
    }
    bytes[length] = count as u8;
    sink.write_all(&bytes[..=length])
}

fn layout_bounds(
    layout: Option<RowLayout<'_>>,
    shape: ComparisonShape,
) -> Result<(u128, u128), Error> {
    if shape.item_count() == 0 {
        return Ok((0, 0));
    }
    let layout = layout.ok_or(BINDING)?;
    let pairs = u128::from(shape.comparisons());
    if layout.is_safety() != shape.is_safety()
        || u128::from(layout.rows()) * pairs != u128::from(shape.item_count())
    {
        return Err(COUNT);
    }
    let (min, max) = layout.pair_bounds();
    Ok((min * pairs, max * pairs))
}

/// Framed body prefix and borrowed final field. Replay resolves the frozen draw
/// from the prefix and selected branch before opening the row cursor.
pub(in crate::node) struct ContextualBody<'a> {
    pub prefix: BodyPrefix<'a>,
    pub item_bytes: &'a [u8],
    version: BlockVersion,
    header_count: u64,
    migration: bool,
}

impl<'a> ContextualBody<'a> {
    pub fn read(
        raw: &'a [u8],
        header: &HeaderEnvelope,
        rules: &Rules,
        starts: &BTreeMap<u64, RegistrationStart>,
        bounds: BodyBounds,
    ) -> NodeResult<Self> {
        let (body, detached) = Self::read_prefix(raw, header, rules, starts, bounds)?;
        check_package_length(raw, header.fields(), detached)?;
        Ok(body)
    }

    /// [`Self::read`] for a retained body: `item_bytes` keeps the trailer of
    /// a BlockBody 8, whose page adds its supplement to the package, so the
    /// opening lengths are returned for the caller to complete the package
    /// length after the rows. Earlier bodies are checked exactly here.
    pub fn read_retained(
        raw: &'a [u8],
        header: &HeaderEnvelope,
        rules: &Rules,
        starts: &BTreeMap<u64, RegistrationStart>,
        bounds: BodyBounds,
    ) -> NodeResult<(Self, u128)> {
        // The founding preflight allows one live PayloadBudget for a page.
        let (body, detached) = Self::read_prefix(raw, header, rules, starts, bounds)?;
        let package = u128::from(header.fields().package_bytes);
        if body.version == BlockVersion::Founding {
            require(raw.len() as u128 + detached <= package, "package length")?;
        } else {
            check_package_length(raw, header.fields(), detached)?;
        }
        Ok((body, detached))
    }

    /// The framed prefix of a copy within the live limits and the opening
    /// lengths.
    fn read_prefix(
        raw: &'a [u8],
        header: &HeaderEnvelope,
        rules: &Rules,
        starts: &BTreeMap<u64, RegistrationStart>,
        bounds: BodyBounds,
    ) -> NodeResult<(Self, u128)> {
        let version = header.version();
        let header = header.fields();
        Body::check_range_copy(raw, header, bounds.live, version)?;
        require(
            version as u16 == rules.terms.block_version(),
            "body rule version",
        )?;
        let (prefix, items, detached) =
            BodyPrefix::read(raw, header, rules, starts, &bounds, version)?;
        require(
            !bounds.migration || prefix.transition.is_some(),
            "missing migration transition",
        )?;
        Ok((
            Self {
                prefix,
                item_bytes: items.remaining_bytes(),
                version,
                header_count: header.item_count,
                migration: bounds.migration,
            },
            detached,
        ))
    }

    pub fn rows<'draw>(
        &self,
        layout: Option<RowLayout<'draw>>,
    ) -> Result<ItemRows<'a, 'draw>, Error> {
        if let Some(layout) = layout {
            self.version.check(layout.version)?;
        }
        let shape = if let Some(improvement) = &self.prefix.improvement {
            let accepted = u64::try_from(improvement.edits.len()).map_err(|_| COUNT)?;
            ComparisonShape::regular(self.version, layout.and_then(|l| l.schedule), accepted)?
        } else if self.migration {
            ComparisonShape::migration()
        } else {
            ComparisonShape::ordinary()
        };
        ItemRows::new(self.item_bytes, self.header_count, shape, layout)
    }
}

/// One pass over the final body field. No allocation depends on the count or
/// any history length. Callers must propagate errors from the full scan.
pub(in crate::node) struct ItemRows<'wire, 'draw> {
    reader: Reader<'wire>,
    shape: ComparisonShape,
    layout: Option<RowLayout<'draw>>,
    index: u64,
    /// The bytes the list may leave after its last row.
    trailer: (u128, u128),
}

impl<'wire, 'draw> ItemRows<'wire, 'draw> {
    pub fn new(
        raw: &'wire [u8],
        header_count: u64,
        shape: ComparisonShape,
        layout: Option<RowLayout<'draw>>,
    ) -> Result<Self, Error> {
        Self::with_trailer(raw, header_count, shape, layout, (0, 0))
    }

    /// The counted item list followed by `trailer` bytes, such as the
    /// coverage option of a retained BlockBody 8. The caller decodes
    /// [`Self::trailer`] after the last row.
    pub fn with_trailer(
        raw: &'wire [u8],
        header_count: u64,
        shape: ComparisonShape,
        layout: Option<RowLayout<'draw>>,
        trailer: (u128, u128),
    ) -> Result<Self, Error> {
        let mut reader = Reader::new(raw);
        shape.check_counts(header_count, VarU64::decode(&mut reader)?.0)?;
        let (min, max) = layout_bounds(layout, shape)?;
        let len = reader.remaining() as u128;
        if !(min + trailer.0..=max + trailer.1).contains(&len) {
            return Err(SPAN);
        }
        Ok(Self {
            reader,
            shape,
            layout,
            index: 0,
            trailer,
        })
    }

    /// The bytes after the last row once every row has been read.
    pub fn trailer(&self) -> &'wire [u8] {
        if self.index == self.shape.item_count() {
            self.reader.remaining_bytes()
        } else {
            &[]
        }
    }

    fn read_next(&mut self) -> Result<ItemRow<'wire>, Error> {
        let (comparison, position) = self.shape.locate(self.index)?;
        let layout = self.layout.ok_or(BINDING)?;
        let row = layout.read_row(&mut self.reader, comparison, position)?;
        self.index += 1;
        let rest = self.reader.remaining() as u128;
        if self.index == self.shape.item_count()
            && !(self.trailer.0..=self.trailer.1).contains(&rest)
        {
            return Err(Error::TrailingBytes(self.reader.remaining()));
        }
        Ok(row)
    }
}

impl<'wire> Iterator for ItemRows<'wire, '_> {
    type Item = Result<ItemRow<'wire>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.index == self.shape.item_count() {
            return None;
        }
        let row = self.read_next();
        if row.is_err() {
            self.index = self.shape.item_count();
        }
        Some(row)
    }
}

/// Counted producer output. Keep the staging sink private until finish succeeds.
pub(in crate::node) struct ItemWriter<'draw, W> {
    sink: W,
    shape: ComparisonShape,
    layout: Option<RowLayout<'draw>>,
    index: u64,
}

impl<'draw, W: Write> ItemWriter<'draw, W> {
    pub fn new(
        mut sink: W,
        shape: ComparisonShape,
        layout: Option<RowLayout<'draw>>,
    ) -> NodeResult<Self> {
        layout_bounds(layout, shape)?;
        write_count(&mut sink, shape.item_count())?;
        Ok(Self {
            sink,
            shape,
            layout,
            index: 0,
        })
    }

    pub fn push(&mut self, scores: [(u64, &[u64]); 2], histories: [&[u32]; 2]) -> NodeResult<()> {
        let (comparison, position) = self.shape.locate(self.index)?;
        let result = self.layout.ok_or(BINDING)?.write_row(
            &mut self.sink,
            comparison,
            position,
            scores,
            histories,
        );
        if matches!(result, Err(Failure::Io(_))) {
            // A partial row cannot be retried on the same sink.
            self.layout = None;
        }
        result?;
        self.index += 1;
        Ok(())
    }

    pub fn finish(mut self) -> NodeResult<W> {
        self.shape.check_counts(self.index, self.index)?;
        self.sink.flush()?;
        Ok(self.sink)
    }
}

#[cfg(test)]
#[path = "../tests/suite/row_codec.rs"]
mod r12;

#[cfg(test)]
#[test]
fn pair_bytes_follow_the_policy_quotas() {
    use nacre_codec::exam::{SAFETY_ITEM_BYTES, SAFETY_PAIR_BYTES, TEXT_QUOTAS};
    // Policy 2 keeps the stored and founding pair bounds of the wire.
    assert_eq!(stored_pair_bytes(&QUOTAS), (64_120, 80_248));
    assert_eq!(
        80_248 + SAFETY_ITEM_BYTES as u128 * 8,
        SAFETY_PAIR_BYTES as u128
    );
    assert_eq!(SAFETY_ROW_MIN_BYTES, 49);
    assert_eq!(
        safety_pair_bytes(2),
        (64_120 + 8 * 49, SAFETY_PAIR_BYTES as u128)
    );
    // Policy 3 stores 1000 loss rows of kinds 0..4 and 6 only.
    assert_eq!(stored_pair_bytes(&TEXT_QUOTAS), (39_000, 39_000));
    assert_eq!(safety_pair_bytes(3), (39_000 + 8 * 49, 39_000 + 8 * 553));
}
