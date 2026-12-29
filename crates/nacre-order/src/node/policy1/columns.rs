//! B/S commitments over the committed rows (00:199–234,
//! 05:1459–1518,1648–1663, 06:181–190). One linear scan over an
//! authenticated item-list range derives, without retaining a row, an ID
//! array or a level:
//!
//! * both Scores records of every comparison, hashed incrementally under
//!   exam-scores on the raw ScoreRow bytes (Scores 2, or 1 when narrow);
//! * each exam-result ID over the 98-byte prefix and the raw row bytes;
//! * the ordered item root over the raw 32-byte IDs, each hashed once as
//!   a leaf, with the odd tail promoted; and
//! * byte equality of every shared endpoint, compared through a second
//!   cursor over the previous comparison's already scanned bytes.
//!
//! The stored kinds and bucket ordinals come from the selected draw and the
//! generated bands from the frozen schedule, never from a row. Histories
//! are framed and range checked here. Their verdicts and the causal choice
//! of every ID are separate checks.

use std::io::Write;

use nacre_codec::{Decode, Error, Hash, HashContext, Hasher, MerkleFrontier, Reader, VarU64};
use nacre_exam::{DRAW_ROWS, Draw, QUOTAS};
use nacre_rules::outcome::{Band, Schedule};

use crate::ComparisonShape;

const F: u64 = 1 << 32;
const LOSS_MAX: u64 = 128 * 525 * F;
const V: u32 = nacre_text::VOCAB_SIZE;
const STORED: u64 = DRAW_ROWS as u64;
const GENERATED: u8 = 25;
const GUARD_IDS: u64 = 64;
/// Stored rows of one comparison before outer framing, inclusive.
const NARROW_STORED: (u128, u128) = (54_856, 70_984);
const WIDE_STORED: (u128, u128) = (64_120, 80_248);
const GENERATED_MIN: u128 = 49;
/// ScoreRow check bytes of the 1544 stored rows: 8×(48+48+2×64).
const SCORE_CHECK_BYTES: u128 = 1792;

fn require(ok: bool, stage: &'static str) -> Result<(), Error> {
    if ok {
        Ok(())
    } else {
        Err(Error::InvalidValue(stage))
    }
}

/// The row grammar of one draw.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Width {
    /// Policy 0: `position:u16`, exam-result 2, Scores 1.
    Narrow,
    /// Policy 1: `position:u64`, exam-result 3, Scores 2.
    Wide,
}

impl Width {
    fn position_bytes(self) -> usize {
        match self {
            Self::Narrow => 2,
            Self::Wide => 8,
        }
    }

    fn header_bytes(self) -> usize {
        13 + self.position_bytes()
    }

    fn result_version(self) -> u16 {
        match self {
            Self::Narrow => 2,
            Self::Wide => 3,
        }
    }

    fn scores_version(self) -> u16 {
        match self {
            Self::Narrow => 1,
            Self::Wide => 2,
        }
    }
}

/// The Entry selected at a stored position.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct StoredEntry {
    pub(crate) kind: u8,
    /// Zero-based index in the effective bucket before swaps, distinct
    /// from the draw row's `i` used for window and turn seeds.
    pub(crate) ordinal: u32,
}

/// The stored selections of a derived draw, in position order.
pub(crate) fn stored_selection<D>(draw: &Draw<D>) -> Vec<StoredEntry> {
    draw.items()
        .iter()
        .map(|item| StoredEntry {
            kind: item.row.kind,
            ordinal: item.ordinal,
        })
        .collect()
}

#[derive(Clone, Copy, Debug)]
struct Recipe {
    kind: u8,
    ordinal: u32,
    /// Inclusive history cap per side, zero for no histories.
    cap: u64,
}

fn check_count(kind: u8) -> u64 {
    match kind {
        9 | 15 => 1,
        16 => 2,
        _ => 0,
    }
}

/// The resolved rows of one draw: R positions with the stored selection at
/// 0..1543 and the frozen bands at 1544..R−1.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct RowLayout {
    width: Width,
    draw: Hash,
    stored: Box<[StoredEntry]>,
    bands: Box<[Band]>,
    rows: u64,
}

impl RowLayout {
    /// Policy-0 rows of a Draw 1 landing or migration.
    pub(crate) fn narrow(draw: Hash, stored: &[StoredEntry]) -> Result<Self, Error> {
        Self::new(Width::Narrow, draw, stored, &[], STORED)
    }

    /// A policy-1 executed migration: wide rows on the small draw, R=1544.
    pub(crate) fn migration(draw: Hash, stored: &[StoredEntry]) -> Result<Self, Error> {
        Self::new(Width::Wide, draw, stored, &[], STORED)
    }

    /// A policy-1 regular landing on the anchor's frozen schedule, including
    /// scale zero with R=1544.
    pub(crate) fn regular(
        draw: Hash,
        stored: &[StoredEntry],
        schedule: &Schedule,
    ) -> Result<Self, Error> {
        Self::new(Width::Wide, draw, stored, schedule.bands(), schedule.rows())
    }

    fn new(
        width: Width,
        draw: Hash,
        stored: &[StoredEntry],
        bands: &[Band],
        rows: u64,
    ) -> Result<Self, Error> {
        // A draw's selection lists exactly the 05 quotas in kind order.
        let mut kinds = (0u8..)
            .zip(QUOTAS)
            .flat_map(|(kind, quota)| std::iter::repeat_n(kind, quota as usize));
        require(
            stored.len() == DRAW_ROWS && stored.iter().all(|e| kinds.next() == Some(e.kind)),
            "stored draw rows",
        )?;
        let mut next = STORED;
        for band in bands {
            require(band.first() == next && band.quota() > 0, "generated bands")?;
            next = next
                .checked_add(u64::from(band.quota()))
                .ok_or(Error::LengthOverflow)?;
        }
        require(next == rows, "draw row count")?;
        Ok(Self {
            width,
            draw,
            stored: stored.into(),
            bands: bands.into(),
            rows,
        })
    }

    pub(crate) fn width(&self) -> Width {
        self.width
    }

    pub(crate) fn draw(&self) -> Hash {
        self.draw
    }

    /// R, rows per comparison.
    pub(crate) fn rows(&self) -> u64 {
        self.rows
    }

    /// Inclusive bytes of one comparison's rows before outer framing:
    /// `64120+49(R−1544)..rows_bytes`, or 54856..70984 when narrow.
    pub(crate) fn pair_bounds(&self) -> (u128, u128) {
        let (minimum, maximum) = match self.width {
            Width::Narrow => NARROW_STORED,
            Width::Wide => WIDE_STORED,
        };
        let generated = self
            .bands
            .iter()
            .map(|band| u128::from(band.quota()) * (43 + 1024 * u128::from(band.factor())))
            .sum::<u128>();
        (
            minimum + GENERATED_MIN * u128::from(self.rows - STORED),
            maximum + generated,
        )
    }

    /// `(v, draw, before, after)` ahead of each ItemResult, outside the row.
    pub(crate) fn result_prefix(&self, before: &Hash, after: &Hash) -> [u8; 98] {
        let mut prefix = [0; 98];
        prefix[..2].copy_from_slice(&self.width.result_version().to_le_bytes());
        prefix[2..34].copy_from_slice(&self.draw);
        prefix[34..66].copy_from_slice(before);
        prefix[66..].copy_from_slice(after);
        prefix
    }

    fn recipes(&self) -> impl Iterator<Item = Recipe> + '_ {
        let stored = self.stored.iter().map(|entry| Recipe {
            kind: entry.kind,
            ordinal: entry.ordinal,
            cap: if entry.kind >= 17 { GUARD_IDS } else { 0 },
        });
        let generated = self.bands.iter().flat_map(|band| {
            let cap = band.output_ids() as u64;
            (0..band.quota()).map(move |ordinal| Recipe {
                kind: GENERATED,
                ordinal,
                cap,
            })
        });
        stored.chain(generated)
    }
}

/// A bounded cursor over an immutable range. A failed read leaves the
/// remaining bytes untouched only for the varint; any failure ends a scan.
#[derive(Clone, Copy)]
struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
    end: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8], pos: usize, end: usize) -> Self {
        Self { bytes, pos, end }
    }

    fn remaining(&self) -> usize {
        self.end - self.pos
    }

    fn take(&mut self, count: usize) -> Result<&'a [u8], Error> {
        if count > self.remaining() {
            return Err(Error::UnexpectedEof {
                needed: count,
                remaining: self.remaining(),
            });
        }
        let bytes = &self.bytes[self.pos..self.pos + count];
        self.pos += count;
        Ok(bytes)
    }

    fn uint<const N: usize>(&mut self) -> Result<u64, Error> {
        let mut word = [0; 8];
        word[..N].copy_from_slice(self.take(N)?);
        Ok(u64::from_le_bytes(word))
    }

    fn varint(&mut self) -> Result<u64, Error> {
        let mut reader = Reader::new(&self.bytes[self.pos..self.end]);
        let value = VarU64::decode(&mut reader)?.0;
        self.pos = self.end - reader.remaining();
        Ok(value)
    }

    /// A minimal count checked against its cap and the remaining bytes
    /// before any element is read.
    fn count(&mut self, cap: u64, unit: u64, stage: &'static str) -> Result<u64, Error> {
        let count = self.varint()?;
        require(
            count <= cap && u128::from(count) * u128::from(unit) <= self.remaining() as u128,
            stage,
        )?;
        Ok(count)
    }

    fn since(&self, start: usize) -> &'a [u8] {
        &self.bytes[start..self.pos]
    }
}

/// One checked ScoreRow.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ScoreView {
    pub(crate) value: u64,
    checks: [u64; 2],
    count: u8,
}

impl ScoreView {
    pub(crate) fn checks(&self) -> &[u64] {
        &self.checks[..usize::from(self.count)]
    }
}

/// One checked row, lent to a visitor while scanning. The histories are
/// the raw little-endian IDs without their counts.
#[derive(Clone, Copy, Debug)]
pub(crate) struct RowView<'a> {
    pub(crate) comparison: u64,
    pub(crate) position: u64,
    pub(crate) kind: u8,
    pub(crate) ordinal: u32,
    pub(crate) baseline: ScoreView,
    pub(crate) child: ScoreView,
    pub(crate) before_ids: &'a [u8],
    pub(crate) after_ids: &'a [u8],
}

/// The 4-byte IDs of a history span.
pub(crate) fn history_ids(raw: &[u8]) -> impl Iterator<Item = u32> + '_ {
    raw.as_chunks::<4>()
        .0
        .iter()
        .copied()
        .map(u32::from_le_bytes)
}

struct Row<'a> {
    view: RowView<'a>,
    raw: &'a [u8],
    baseline: &'a [u8],
    child: &'a [u8],
    /// Counted history bytes, empty for kinds 0..16.
    before: &'a [u8],
    after: &'a [u8],
}

fn read_score<'a>(c: &mut Cursor<'a>, kind: u8) -> Result<(ScoreView, &'a [u8]), Error> {
    let start = c.pos;
    let value = c.uint::<8>()?;
    let count = c.count(4, 8, "check count")?;
    require(count == check_count(kind), "check count")?;
    let mut checks = [0; 2];
    for check in &mut checks[..count as usize] {
        *check = c.uint::<8>()?;
    }
    require(
        match kind {
            0..=6 => value <= LOSS_MAX,
            7..=16 => value <= F,
            _ => matches!(value, 0 | F),
        },
        "row domain",
    )?;
    require(
        checks[..count as usize].iter().all(|&check| {
            if kind == 9 {
                check <= F
            } else {
                matches!(check, 0 | F)
            }
        }),
        "row checks",
    )?;
    let view = ScoreView {
        value,
        checks,
        count: count as u8,
    };
    Ok((view, c.since(start)))
}

/// Returns the counted span and the raw IDs.
fn read_history<'a>(c: &mut Cursor<'a>, cap: u64) -> Result<(&'a [u8], &'a [u8]), Error> {
    let start = c.pos;
    let count = c.count(cap, 4, "history count")?;
    require(count > 0, "history count")?;
    // The count times four was checked against the remaining bytes.
    let ids = c.take(count as usize * 4)?;
    require(history_ids(ids).all(|id| id < V), "history ID")?;
    Ok((c.since(start), ids))
}

fn read_row<'a>(
    c: &mut Cursor<'a>,
    width: Width,
    comparison: u64,
    position: u64,
    recipe: Recipe,
) -> Result<Row<'a>, Error> {
    let start = c.pos;
    require(c.uint::<8>()? == comparison, "item comparison")?;
    let wire_position = match width {
        Width::Narrow => c.uint::<2>()?,
        Width::Wide => c.uint::<8>()?,
    };
    require(wire_position == position, "item position")?;
    let kind = c.uint::<1>()? as u8;
    let ordinal = c.uint::<4>()? as u32;
    require(kind == recipe.kind && ordinal == recipe.ordinal, "draw row")?;
    let (baseline_view, baseline) = read_score(c, kind)?;
    let (child_view, child) = read_score(c, kind)?;
    let ((before, before_ids), (after, after_ids)) = if recipe.cap > 0 {
        (read_history(c, recipe.cap)?, read_history(c, recipe.cap)?)
    } else {
        ((&[][..], &[][..]), (&[][..], &[][..]))
    };
    Ok(Row {
        view: RowView {
            comparison,
            position,
            kind,
            ordinal,
            baseline: baseline_view,
            child: child_view,
            before_ids,
            after_ids,
        },
        raw: c.since(start),
        baseline,
        child,
        before,
        after,
    })
}

/// The child ScoreRow and counted after history of an already scanned row.
fn previous_child<'a>(
    c: &mut Cursor<'a>,
    width: Width,
    recipe: Recipe,
) -> Result<(&'a [u8], &'a [u8]), Error> {
    let score = 9 + 8 * check_count(recipe.kind) as usize;
    c.take(width.header_bytes() + score)?;
    let child = c.take(score)?;
    if recipe.cap == 0 {
        return Ok((child, &[]));
    }
    let skipped = c.count(recipe.cap, 4, "history count")?;
    c.take(skipped as usize * 4)?;
    let start = c.pos;
    let count = c.count(recipe.cap, 4, "history count")?;
    c.take(count as usize * 4)?;
    Ok((child, c.since(start)))
}

/// The commitments of one scanned comparison. Offsets are relative to the
/// start of the item list, including its count.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ComparisonColumns {
    pub(crate) comparison: u64,
    pub(crate) start: u64,
    pub(crate) end: u64,
    pub(crate) before: Hash,
    pub(crate) after: Hash,
    pub(crate) before_scores: Hash,
    pub(crate) after_scores: Hash,
}

/// The result of a complete scan, published only after the root matched.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Columns {
    pub(crate) count: u64,
    pub(crate) root: Hash,
    pub(crate) comparisons: Vec<ComparisonColumns>,
}

/// Scan an authenticated item list without a row visitor.
pub(crate) fn scan(
    list: &[u8],
    layout: &RowLayout,
    first: u64,
    models: &[Hash],
    header_count: u64,
    expected_root: &Hash,
) -> Result<Columns, Error> {
    scan_with(
        list,
        layout,
        first,
        models,
        header_count,
        expected_root,
        |_| Ok(()),
    )
}

/// Scan against the contextual shape the header was admitted with.
pub(crate) fn scan_shape(
    list: &[u8],
    layout: &RowLayout,
    shape: ComparisonShape,
    models: &[Hash],
    header_count: u64,
    expected_root: &Hash,
) -> Result<Columns, Error> {
    let pairs = models.len().saturating_sub(1) as u64;
    require(shape.comparisons() == pairs, "comparison order")?;
    let first = if pairs == 0 {
        1
    } else {
        let last = shape.item_count() - 1;
        let (first, start) = shape.locate(0)?;
        require(
            start == 0 && shape.locate(last)? == (first + pairs - 1, layout.rows - 1),
            "item count",
        )?;
        first
    };
    scan(list, layout, first, models, header_count, expected_root)
}

/// Scan the exact item list `count:varint, rows` of a body: comparisons
/// `first..first+n` from the consecutive models `M[0..=n]`, positions
/// 0..R−1 in each. The visitor sees every row after its own checks and
/// its shared-endpoint comparison but before the root is known. Its effects
/// stay tentative until this returns Ok.
pub(crate) fn scan_with(
    list: &[u8],
    layout: &RowLayout,
    first: u64,
    models: &[Hash],
    header_count: u64,
    expected_root: &Hash,
    mut visit: impl FnMut(&RowView<'_>) -> Result<(), Error>,
) -> Result<Columns, Error> {
    let pairs = models.len().saturating_sub(1) as u64;
    require(first <= 1, "comparison order")?;
    require(
        first == 1 || (pairs == 1 && layout.rows == STORED),
        "migration comparison",
    )?;
    let total = u64::try_from(u128::from(layout.rows) * u128::from(pairs))
        .map_err(|_| Error::InvalidValue("item count"))?;
    let mut rows = Cursor::new(list, 0, list.len());
    let listed = rows.varint()?;
    require(header_count == total && listed == total, "item count")?;
    let (minimum, maximum) = if pairs == 0 {
        (0, 0)
    } else {
        layout.pair_bounds()
    };
    let span = rows.remaining() as u128;
    require(
        minimum * u128::from(pairs) <= span && span <= maximum * u128::from(pairs),
        "item length",
    )?;
    let mut frontier = MerkleFrontier::new();
    let mut comparisons: Vec<ComparisonColumns> = Vec::with_capacity(pairs as usize);
    for (j, window) in (0u64..).zip(models.windows(2)) {
        let (before, after) = (window[0], window[1]);
        let comparison = first + j;
        let start = rows.pos;
        // Leave the minimum of every later comparison unread.
        let reserved = minimum * u128::from(pairs - j - 1);
        let limit = maximum.min((rows.remaining() as u128).saturating_sub(reserved));
        let mut current = Cursor::new(list, start, start + limit as usize);
        let mut previous = comparisons
            .last()
            .map(|prior| Cursor::new(list, prior.start as usize, prior.end as usize));
        let mut result = Hasher::new(HashContext::ExamResult);
        result.update(&layout.result_prefix(&before, &after));
        let mut before_scores = previous.is_none().then(|| scores_hasher(layout, &before));
        let mut after_scores = scores_hasher(layout, &after);
        for (position, recipe) in (0u64..).zip(layout.recipes()) {
            let row = read_row(&mut current, layout.width, comparison, position, recipe)?;
            if let Some(previous) = &mut previous {
                let (child, after_history) = previous_child(previous, layout.width, recipe)?;
                require(
                    row.baseline == child && row.before == after_history,
                    "prefix result",
                )?;
            }
            if let Some(hasher) = &mut before_scores {
                hasher.update(row.baseline);
            }
            after_scores.update(row.child);
            visit(&row.view)?;
            let mut id = result.clone();
            id.update(row.raw);
            frontier.push(&id.finalize())?;
        }
        if let Some(previous) = &previous {
            require(previous.remaining() == 0, "prefix result")?;
        }
        let consumed = (current.pos - start) as u128;
        require((minimum..=maximum).contains(&consumed), "item pair length")?;
        let before_scores = match (before_scores, comparisons.last()) {
            (Some(hasher), _) => hasher.finalize(),
            (None, Some(prior)) => prior.after_scores,
            (None, None) => unreachable!("the first comparison hashes its baseline"),
        };
        comparisons.push(ComparisonColumns {
            comparison,
            start: start as u64,
            end: current.pos as u64,
            before,
            after,
            before_scores,
            after_scores: after_scores.finalize(),
        });
        rows.pos = current.pos;
    }
    if rows.remaining() != 0 {
        return Err(Error::TrailingBytes(rows.remaining()));
    }
    let root = frontier.root();
    require(root == *expected_root, "item root")?;
    Ok(Columns {
        count: total,
        root,
        comparisons,
    })
}

fn scores_header(layout: &RowLayout, model: &Hash) -> Vec<u8> {
    let mut header = layout.width.scores_version().to_le_bytes().to_vec();
    header.extend_from_slice(&layout.draw);
    header.extend_from_slice(model);
    nacre_codec::Encode::encode(&VarU64(layout.rows), &mut header);
    header
}

fn scores_hasher(layout: &RowLayout, model: &Hash) -> Hasher {
    let mut hasher = Hasher::new(HashContext::ExamScores);
    hasher.update(&scores_header(layout, model));
    hasher
}

/// Exact length of one derived Scores record: `66+b(R)+9R+1792`.
pub(crate) fn scores_bytes(layout: &RowLayout) -> u128 {
    scores_header(layout, &[0; 32]).len() as u128 + 9 * u128::from(layout.rows) + SCORE_CHECK_BYTES
}

/// Check a supplied Scores receipt's exact framing and row domains on the
/// layout, then its ID against the one derived from the committed columns.
pub(crate) fn verify_scores(
    layout: &RowLayout,
    model: &Hash,
    receipt: &[u8],
    expected: &Hash,
) -> Result<(), Error> {
    require(
        receipt.len() as u128 == scores_bytes(layout),
        "score receipt length",
    )?;
    let mut c = Cursor::new(receipt, 0, receipt.len());
    require(
        c.uint::<2>()? == u64::from(layout.width.scores_version()),
        "score version",
    )?;
    require(c.take(32)? == layout.draw.as_slice(), "score draw")?;
    require(c.take(32)? == model.as_slice(), "score model")?;
    require(c.varint()? == layout.rows, "score row count")?;
    let mut hasher = scores_hasher(layout, model);
    for recipe in layout.recipes() {
        hasher.update(read_score(&mut c, recipe.kind)?.1);
    }
    if c.remaining() != 0 {
        return Err(Error::TrailingBytes(c.remaining()));
    }
    require(hasher.finalize() == *expected, "score projection")
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Side {
    Baseline,
    Child,
}

/// Export one derived Scores record of a scanned comparison by rereading
/// its range, and return the record's ID after matching the scan.
pub(crate) fn export_scores(
    list: &[u8],
    layout: &RowLayout,
    columns: &ComparisonColumns,
    side: Side,
    out: &mut impl Write,
) -> Result<Hash, Error> {
    let (model, expected) = match side {
        Side::Baseline => (columns.before, columns.before_scores),
        Side::Child => (columns.after, columns.after_scores),
    };
    let header = scores_header(layout, &model);
    let mut hasher = Hasher::new(HashContext::ExamScores);
    let mut emit = |bytes: &[u8]| {
        hasher.update(bytes);
        out.write_all(bytes)
            .map_err(|_| Error::InvalidValue("score export"))
    };
    emit(&header)?;
    let end = usize::try_from(columns.end).map_err(|_| Error::LengthOverflow)?;
    let start = usize::try_from(columns.start).map_err(|_| Error::LengthOverflow)?;
    require(start <= end && end <= list.len(), "score export")?;
    let mut c = Cursor::new(list, start, end);
    for (position, recipe) in (0u64..).zip(layout.recipes()) {
        let row = read_row(&mut c, layout.width, columns.comparison, position, recipe)?;
        emit(match side {
            Side::Baseline => row.baseline,
            Side::Child => row.child,
        })?;
    }
    require(c.remaining() == 0, "score export")?;
    let id = hasher.finalize();
    require(id == expected, "score projection")?;
    Ok(id)
}
