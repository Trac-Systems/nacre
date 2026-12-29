//! Stored draws and wide safety evidence.

use std::collections::BTreeSet;

use crate::{
    Decode, Encode, Error, Hash, HashContext, Hasher, List, ListProof, Reader, VarU64, hash_object,
    impl_nbe_struct,
};

pub const QUOTAS: [u32; 25] = [
    300, 200, 120, 120, 100, 100, 60, 64, 48, 48, 48, 48, 48, 48, 48, 48, 64, 4, 4, 4, 4, 4, 4, 4,
    4,
];
pub const DRAW_ROWS: usize = 1544;
pub const DRAW_BYTES: usize = 112780;
const MAX_DOCUMENT_IDS: u32 = 2_097_152;
const LOSS_WINDOW_IDS: [u32; 7] = [160, 160, 160, 160, 160, 160, 2048];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Row {
    pub kind: u8,
    pub i: u32,
    pub family: Hash,
    pub problem: Hash,
    pub start: u32,
}
impl_nbe_struct!(Row {
    kind: u8,
    i: u32,
    family: Hash,
    problem: Hash,
    start: u32
});

/// The wire receipt carries neither original bucket ordinals nor window
/// lengths. It is an output of a draw, never an input to catalog selection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DrawReceipt {
    pub seed: Hash,
    pub pool: Hash,
    pub rows: List<Row, DRAW_ROWS>,
}
impl Encode for DrawReceipt {
    fn encode(&self, out: &mut Vec<u8>) {
        1u16.encode(out);
        self.seed.encode(out);
        self.pool.encode(out);
        self.rows.encode(out);
    }
}
impl Decode for DrawReceipt {
    const MIN_ENCODED_LEN: usize = DRAW_BYTES;
    const MAX_ENCODED_LEN: usize = DRAW_BYTES;
    fn decode(reader: &mut Reader<'_>) -> std::result::Result<Self, Error> {
        let actual = u16::decode(reader)?;
        if actual != 1 {
            return Err(Error::UnsupportedVersion {
                expected: 1,
                actual,
            });
        }
        Ok(Self {
            seed: Hash::decode(reader)?,
            pool: Hash::decode(reader)?,
            rows: decode_draw_rows(reader)?,
        })
    }
}

/// The safety draw commits to the original rows and derives all additional jobs.
pub const SAFETY_GENERATOR: u16 = 1;
pub const SAFETY_QUOTA: u8 = 8;
pub const SAFETY_KIND: u8 = 26;
pub const SAFETY_ROWS: usize = DRAW_ROWS + SAFETY_QUOTA as usize;
pub const SAFETY_DRAW_BYTES: usize = DRAW_BYTES + 3;
pub const SAFETY_SCORE_VERSION: u16 = 3;
pub const SAFETY_RESULT_VERSION: u16 = 4;
pub const SAFETY_DISPUTE_VERSION: u16 = 4;
pub const SAFETY_FILING_BYTES: usize = 2_133;
pub const SAFETY_DISPUTE_BYTES: usize = 2_654;
pub const SAFETY_DISPUTE_INLINE_BYTES: usize = 2_648;
pub const SAFETY_PAIR_BYTES: usize = 84_672;

pub fn encode_safety_selector(out: &mut Vec<u8>) {
    SAFETY_GENERATOR.encode(out);
    SAFETY_QUOTA.encode(out);
}

pub fn decode_safety_selector(reader: &mut Reader<'_>) -> Result<(), Error> {
    if u16::decode(reader)? != SAFETY_GENERATOR || u8::decode(reader)? != SAFETY_QUOTA {
        return Err(Error::InvalidValue("safety generator or quota"));
    }
    Ok(())
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SafetyDrawReceipt(pub DrawReceipt);

impl Encode for SafetyDrawReceipt {
    fn encode(&self, out: &mut Vec<u8>) {
        3u16.encode(out);
        self.0.seed.encode(out);
        self.0.pool.encode(out);
        encode_safety_selector(out);
        self.0.rows.encode(out);
    }
}

impl Decode for SafetyDrawReceipt {
    const MIN_ENCODED_LEN: usize = SAFETY_DRAW_BYTES;
    const MAX_ENCODED_LEN: usize = SAFETY_DRAW_BYTES;

    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        let actual = u16::decode(reader)?;
        if actual != 3 {
            return Err(Error::UnsupportedVersion {
                expected: 3,
                actual,
            });
        }
        let seed = Hash::decode(reader)?;
        let pool = Hash::decode(reader)?;
        decode_safety_selector(reader)?;
        Ok(Self(DrawReceipt {
            seed,
            pool,
            rows: decode_draw_rows(reader)?,
        }))
    }
}

/// Read the same base rows after either Draw header.
pub fn decode_draw_rows(reader: &mut Reader<'_>) -> Result<List<Row, DRAW_ROWS>, Error> {
    check_count(reader, DRAW_ROWS)?;
    let list = List::<Row, DRAW_ROWS>::decode(reader)?;
    let rows = list.as_slice();
    if rows.len() != DRAW_ROWS {
        return Err(Error::InvalidValue("Draw row count"));
    }
    let mut families = BTreeSet::new();
    let mut problems = BTreeSet::new();
    let mut rows = rows.iter();
    for (kind, &quota) in QUOTAS.iter().enumerate() {
        let max_start = LOSS_WINDOW_IDS
            .get(kind)
            .map_or(0, |length| MAX_DOCUMENT_IDS - length);
        for i in 0..quota {
            let row = rows.next().expect("fixed row count");
            if usize::from(row.kind) != kind
                || row.i != i
                || row.start > max_start
                || !families.insert(row.family)
                || !problems.insert(row.problem)
            {
                return Err(Error::InvalidValue("Draw row shape"));
            }
        }
    }
    Ok(list)
}
impl DrawReceipt {
    pub fn hash(&self) -> Hash {
        hash_object(HashContext::ExamItems, self)
    }
}

/// 05's multiply-high picker on the low little-endian word.
pub fn pick(digest: Hash, n: u64) -> Result<u32, Error> {
    if !(1..=1u64 << 32).contains(&n) {
        return Err(Error::InvalidValue("pick range"));
    }
    let word = u64::from_le_bytes(digest[..8].try_into().expect("eight-byte word"));
    Ok(((u128::from(word) * u128::from(n)) >> 64) as u32)
}

pub const SAFETY_ITEM_BYTES: usize = 553;
const FULL: u64 = 1 << 32;
const VOCABULARY: u32 = 154_880;
const SHAPE: Error = Error::InvalidValue("safety item row shape");

pub fn stored_kind(position: u64) -> Option<u8> {
    let mut end = 0;
    QUOTAS
        .into_iter()
        .position(|quota| {
            end += u64::from(quota);
            position < end
        })
        .map(|kind| kind as u8)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScoreRow {
    pub value: u64,
    pub checks: List<u64, 4>,
}
impl_nbe_struct!(ScoreRow { value: u64, checks: List<u64, 4> });

impl ScoreRow {
    pub fn check(&self, kind: u8) -> Result<(), Error> {
        let count = match kind {
            9 | 15 => 1,
            16 => 2,
            _ => 0,
        };
        let valid = match kind {
            0..=6 => self.value <= 128 * 525 * FULL,
            7..=16 => self.value <= FULL,
            17..=24 | SAFETY_KIND => matches!(self.value, 0 | FULL),
            _ => false,
        };
        if !valid
            || self.checks.as_slice().len() != count
            || self
                .checks
                .as_slice()
                .iter()
                .any(|&value| value > FULL || (kind != 9 && !matches!(value, 0 | FULL)))
        {
            return Err(SHAPE);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SafetyScores {
    pub draw: Hash,
    pub model: Hash,
    pub rows: List<ScoreRow, SAFETY_ROWS>,
}

impl Encode for SafetyScores {
    fn encode(&self, out: &mut Vec<u8>) {
        SAFETY_SCORE_VERSION.encode(out);
        self.draw.encode(out);
        self.model.encode(out);
        self.rows.encode(out);
    }
}

impl Decode for SafetyScores {
    const MIN_ENCODED_LEN: usize = 68 + SAFETY_ROWS * ScoreRow::MIN_ENCODED_LEN;
    const MAX_ENCODED_LEN: usize =
        68 + SAFETY_ROWS * 9 + (QUOTAS[9] + QUOTAS[15] + 2 * QUOTAS[16]) as usize * 8;

    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        check_version(reader, SAFETY_SCORE_VERSION)?;
        let draw = Hash::decode(reader)?;
        let model = Hash::decode(reader)?;
        check_count(reader, SAFETY_ROWS)?;
        let rows = List::<ScoreRow, SAFETY_ROWS>::decode(reader)?;
        if rows.as_slice().len() != SAFETY_ROWS {
            return Err(SHAPE);
        }
        for (position, row) in rows.as_slice().iter().enumerate() {
            row.check(stored_kind(position as u64).unwrap_or(SAFETY_KIND))?;
        }
        Ok(Self { draw, model, rows })
    }
}

impl SafetyScores {
    pub fn hash(&self) -> Hash {
        hash_object(HashContext::ExamScores, self)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SafetyItem {
    pub comparison: u64,
    pub position: u64,
    pub kind: u8,
    pub ordinal: u32,
    pub scores: [ScoreRow; 2],
    pub histories: Option<[List<u32, 64>; 2]>,
}

impl Encode for SafetyItem {
    fn encode(&self, out: &mut Vec<u8>) {
        self.comparison.encode(out);
        self.position.encode(out);
        self.kind.encode(out);
        self.ordinal.encode(out);
        for score in &self.scores {
            score.encode(out);
        }
        if let Some(histories) = &self.histories {
            for ids in histories {
                ids.encode(out);
            }
        }
    }
}

impl Decode for SafetyItem {
    const MIN_ENCODED_LEN: usize = 39;
    const MAX_ENCODED_LEN: usize = SAFETY_ITEM_BYTES;

    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        let comparison = u64::decode(reader)?;
        let position = u64::decode(reader)?;
        let kind = u8::decode(reader)?;
        let ordinal = u32::decode(reader)?;
        match stored_kind(position) {
            Some(expected) if kind == expected => {}
            None if position < SAFETY_ROWS as u64
                && kind == SAFETY_KIND
                && u64::from(ordinal) == position - DRAW_ROWS as u64 => {}
            _ => return Err(SHAPE),
        }
        let scores = [ScoreRow::decode(reader)?, ScoreRow::decode(reader)?];
        for score in &scores {
            score.check(kind)?;
        }
        let histories = if kind >= 17 {
            let pair = [List::<u32, 64>::decode(reader)?, List::decode(reader)?];
            if pair.iter().any(|ids| {
                ids.as_slice().is_empty() || ids.as_slice().iter().any(|&id| id >= VOCABULARY)
            }) {
                return Err(SHAPE);
            }
            Some(pair)
        } else {
            None
        };
        Ok(Self {
            comparison,
            position,
            kind,
            ordinal,
            scores,
            histories,
        })
    }
}

impl SafetyItem {
    pub fn result_id(&self, draw: Hash, before: Hash, after: Hash) -> Hash {
        safety_result_id(&self.encode_to_vec(), draw, before, after)
    }
}

pub fn safety_result_id(row: &[u8], draw: Hash, before: Hash, after: Hash) -> Hash {
    let mut hash = Hasher::new(HashContext::ExamResult);
    for bytes in [
        &SAFETY_RESULT_VERSION.to_le_bytes()[..],
        &draw,
        &before,
        &after,
        row,
    ] {
        hash.update(bytes);
    }
    hash.finalize()
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SafetyDispute {
    pub block: Hash,
    pub item: SafetyItem,
    pub path: ListProof,
}

impl Encode for SafetyDispute {
    fn encode(&self, out: &mut Vec<u8>) {
        SAFETY_DISPUTE_VERSION.encode(out);
        self.block.encode(out);
        self.item.encode(out);
        self.path.encode(out);
    }
}

impl Decode for SafetyDispute {
    const MIN_ENCODED_LEN: usize = 34 + SafetyItem::MIN_ENCODED_LEN + ListProof::MIN_ENCODED_LEN;
    const MAX_ENCODED_LEN: usize = SAFETY_DISPUTE_BYTES;

    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        check_version(reader, SAFETY_DISPUTE_VERSION)?;
        Ok(Self {
            block: Hash::decode(reader)?,
            item: SafetyItem::decode(reader)?,
            path: ListProof::decode(reader)?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SafetyFiling {
    pub block: Hash,
    pub result: Hash,
    pub path: ListProof,
}

impl Encode for SafetyFiling {
    fn encode(&self, out: &mut Vec<u8>) {
        1u16.encode(out);
        self.block.encode(out);
        self.result.encode(out);
        self.path.encode(out);
    }
}

impl Decode for SafetyFiling {
    const MIN_ENCODED_LEN: usize = 66 + ListProof::MIN_ENCODED_LEN;
    const MAX_ENCODED_LEN: usize = SAFETY_FILING_BYTES;

    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        check_version(reader, 1)?;
        Ok(Self {
            block: Hash::decode(reader)?,
            result: Hash::decode(reader)?,
            path: ListProof::decode(reader)?,
        })
    }
}

fn check_count(reader: &Reader<'_>, expected: usize) -> Result<(), Error> {
    let count = VarU64::decode(&mut Reader::new(reader.remaining_bytes()))?.0;
    if count != expected as u64 {
        return Err(Error::InvalidValue("exam row count"));
    }
    Ok(())
}

fn check_version(reader: &mut Reader<'_>, expected: u16) -> Result<(), Error> {
    let actual = u16::decode(reader)?;
    if actual != expected {
        return Err(Error::UnsupportedVersion { expected, actual });
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn safety_wire_bounds_and_selectors() {
    let score_columns = (0..SAFETY_ROWS)
        .map(|position| ScoreRow {
            value: 0,
            checks: List::new(match stored_kind(position as u64) {
                Some(9 | 15) => vec![0],
                Some(16) => vec![0; 2],
                _ => vec![],
            })
            .unwrap(),
        })
        .collect();
    let scores = SafetyScores {
        draw: [1; 32],
        model: [2; 32],
        rows: List::new(score_columns).unwrap(),
    };
    let mut score_bytes = scores.encode_to_vec();
    assert_eq!(score_bytes.len(), SafetyScores::MAX_ENCODED_LEN);
    assert_eq!(SafetyScores::decode_exact(&score_bytes).unwrap(), scores);
    score_bytes[0] = 2;
    assert!(SafetyScores::decode_exact(&score_bytes).is_err());
    let mut short = scores;
    short.rows = List::new(short.rows.into_inner()[..DRAW_ROWS].to_vec()).unwrap();
    assert!(SafetyScores::decode_exact(&short.encode_to_vec()).is_err());

    let zero = ScoreRow {
        value: 0,
        checks: List::new(vec![]).unwrap(),
    };
    let row = SafetyItem {
        comparison: 1,
        position: 1546,
        kind: SAFETY_KIND,
        ordinal: 2,
        scores: [zero.clone(), zero],
        histories: Some([
            List::new(vec![0; 64]).unwrap(),
            List::new(vec![1; 64]).unwrap(),
        ]),
    };
    let bytes = row.encode_to_vec();
    assert_eq!(bytes.len(), SAFETY_ITEM_BYTES);
    assert_eq!(SafetyItem::decode_exact(&bytes).unwrap(), row);
    let mut mixed = bytes;
    mixed[16] = 25;
    assert!(SafetyItem::decode_exact(&mixed).is_err());

    let path = ListProof::new(0, u64::MAX, vec![[0; 32]; 64]).unwrap();
    let result = row.result_id([1; 32], [2; 32], [3; 32]);
    let dispute = SafetyDispute {
        block: [0; 32],
        item: row,
        path: path.clone(),
    };
    let filing = SafetyFiling {
        block: [0; 32],
        result,
        path,
    };
    let mut dispute_bytes = dispute.encode_to_vec();
    assert_eq!(dispute_bytes.len(), SAFETY_DISPUTE_BYTES);
    assert_eq!(
        SafetyDispute::decode_exact(&dispute_bytes).unwrap(),
        dispute
    );
    dispute_bytes[0] = 3;
    assert!(SafetyDispute::decode_exact(&dispute_bytes).is_err());
    assert_eq!(filing.encode_to_vec().len(), SAFETY_FILING_BYTES);
    assert_eq!(
        SafetyFiling::decode_exact(&filing.encode_to_vec()).unwrap(),
        filing
    );
}
