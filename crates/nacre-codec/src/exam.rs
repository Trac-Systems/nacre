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

/// The Pool policy with the founding safety jobs and the stored quotas.
pub const SAFETY_POLICY: u16 = 2;
/// The text founding base: the safety profile with text-only quotas.
pub const TEXT_POLICY: u16 = 3;
/// Policy 3 quotas: kind 5 and every suite kind are empty and unpaid.
pub const TEXT_QUOTAS: [u32; 25] = [
    333, 222, 133, 133, 111, 0, 68, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];
pub const TEXT_DRAW_ROWS: usize = stored_rows(TEXT_POLICY);
const ROW_BYTES: usize = 73;
const DRAW_HEADER_BYTES: usize = DRAW_BYTES - DRAW_ROWS * ROW_BYTES;

/// The per-kind draw quotas of a Pool policy. Policies 0, 1 and 2 share the
/// stored quotas; policy 3 has its own table.
pub const fn quotas(policy: u16) -> &'static [u32; 25] {
    match policy {
        TEXT_POLICY => &TEXT_QUOTAS,
        _ => &QUOTAS,
    }
}

/// Whether the policy appends the generated safety jobs to the stored rows.
pub const fn is_safety_policy(policy: u16) -> bool {
    matches!(policy, SAFETY_POLICY | TEXT_POLICY)
}

/// Encoded stored rows of one base draw.
pub const fn stored_rows(policy: u16) -> usize {
    let quotas = quotas(policy);
    let mut total = 0;
    let mut kind = 0;
    while kind < quotas.len() {
        total += quotas[kind] as usize;
        kind += 1;
    }
    total
}

/// Logical rows per comparison: the stored rows plus any generated safety jobs.
pub const fn rows(policy: u16) -> usize {
    stored_rows(policy)
        + if is_safety_policy(policy) {
            SAFETY_QUOTA as usize
        } else {
            0
        }
}

/// The safety policy whose stored row count is `count`, if any.
pub fn safety_policy_by_stored_rows(count: usize) -> Option<u16> {
    [SAFETY_POLICY, TEXT_POLICY]
        .into_iter()
        .find(|&policy| stored_rows(policy) == count)
}

/// The safety policy whose logical row count is `count`, if any.
pub fn safety_policy_by_rows(count: usize) -> Option<u16> {
    [SAFETY_POLICY, TEXT_POLICY]
        .into_iter()
        .find(|&policy| rows(policy) == count)
}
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
pub const SAFETY_ROWS: usize = rows(SAFETY_POLICY);
pub const TEXT_ROWS: usize = rows(TEXT_POLICY);
pub const SAFETY_DRAW_BYTES: usize = DRAW_BYTES + 3;
pub const TEXT_DRAW_BYTES: usize = DRAW_HEADER_BYTES + TEXT_DRAW_ROWS * ROW_BYTES + 3;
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

impl SafetyDrawReceipt {
    /// The safety policy selected by the stored row count (2 or 3). The Draw
    /// binds its Pool, whose policy the caller compares with this one.
    pub fn policy(&self) -> u16 {
        safety_policy_by_stored_rows(self.0.rows.as_slice().len()).unwrap_or(SAFETY_POLICY)
    }
}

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
    const MIN_ENCODED_LEN: usize = TEXT_DRAW_BYTES;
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
        let policy = safety_policy_by_stored_rows(peek_count(reader)?)
            .ok_or(Error::InvalidValue("exam row count"))?;
        Ok(Self(DrawReceipt {
            seed,
            pool,
            rows: decode_policy_rows(reader, policy)?,
        }))
    }
}

/// Read the same base rows after either Draw header.
pub fn decode_draw_rows(reader: &mut Reader<'_>) -> Result<List<Row, DRAW_ROWS>, Error> {
    decode_policy_rows(reader, 0)
}

/// Read the stored rows of one policy's base draw, in kind then i order.
/// A quota-0 kind contributes no row.
pub fn decode_policy_rows(
    reader: &mut Reader<'_>,
    policy: u16,
) -> Result<List<Row, DRAW_ROWS>, Error> {
    let expected = stored_rows(policy);
    check_count(reader, expected)?;
    let list = List::<Row, DRAW_ROWS>::decode(reader)?;
    let rows = list.as_slice();
    if rows.len() != expected {
        return Err(Error::InvalidValue("Draw row count"));
    }
    let mut families = BTreeSet::new();
    let mut problems = BTreeSet::new();
    let mut rows = rows.iter();
    for (kind, &quota) in quotas(policy).iter().enumerate() {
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
    policy_stored_kind(SAFETY_POLICY, position)
}

/// The stored kind at a draw position under one policy's quotas, or None
/// past the stored rows. A quota-0 kind owns no position.
pub fn policy_stored_kind(policy: u16, position: u64) -> Option<u8> {
    let mut end = 0;
    quotas(policy)
        .iter()
        .copied()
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
    const MIN_ENCODED_LEN: usize = 68 + TEXT_ROWS * ScoreRow::MIN_ENCODED_LEN;
    const MAX_ENCODED_LEN: usize =
        68 + SAFETY_ROWS * 9 + (QUOTAS[9] + QUOTAS[15] + 2 * QUOTAS[16]) as usize * 8;

    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        check_version(reader, SAFETY_SCORE_VERSION)?;
        let draw = Hash::decode(reader)?;
        let model = Hash::decode(reader)?;
        let policy = safety_policy_by_rows(peek_count(reader)?)
            .ok_or(Error::InvalidValue("exam row count"))?;
        let rows = List::<ScoreRow, SAFETY_ROWS>::decode(reader)?;
        if rows.as_slice().len() != self::rows(policy) {
            return Err(SHAPE);
        }
        for (position, row) in rows.as_slice().iter().enumerate() {
            row.check(policy_stored_kind(policy, position as u64).unwrap_or(SAFETY_KIND))?;
        }
        Ok(Self { draw, model, rows })
    }
}

impl SafetyScores {
    pub fn hash(&self) -> Hash {
        hash_object(HashContext::ExamScores, self)
    }

    /// The safety policy selected by the row count (2 or 3).
    pub fn policy(&self) -> u16 {
        safety_policy_by_rows(self.rows.as_slice().len()).unwrap_or(SAFETY_POLICY)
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
        // The policy is not on the wire; the committed result root binds the
        // item to its draw. Accept a shape valid under either safety policy
        // and check the exact policy with `check_policy` where it is known.
        if !item_shape(SAFETY_POLICY, position, kind, ordinal)
            && !item_shape(TEXT_POLICY, position, kind, ordinal)
        {
            return Err(SHAPE);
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

/// Whether a (position, kind, ordinal) triple is a logical row of the policy.
fn item_shape(policy: u16, position: u64, kind: u8, ordinal: u32) -> bool {
    let stored = stored_rows(policy) as u64;
    match policy_stored_kind(policy, position) {
        Some(expected) => kind == expected,
        None => {
            position < rows(policy) as u64
                && kind == SAFETY_KIND
                && u64::from(ordinal) == position - stored
        }
    }
}

impl SafetyItem {
    /// Require this item's position, kind and ordinal under one policy.
    pub fn check_policy(&self, policy: u16) -> Result<(), Error> {
        if !is_safety_policy(policy) || !item_shape(policy, self.position, self.kind, self.ordinal)
        {
            return Err(SHAPE);
        }
        Ok(())
    }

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
    if peek_count(reader)? != expected {
        return Err(Error::InvalidValue("exam row count"));
    }
    Ok(())
}

fn peek_count(reader: &Reader<'_>) -> Result<usize, Error> {
    let count = VarU64::decode(&mut Reader::new(reader.remaining_bytes()))?.0;
    usize::try_from(count).map_err(|_| Error::InvalidValue("exam row count"))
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

#[cfg(test)]
#[test]
fn text_policy_rows_and_wire_shapes() {
    assert_eq!(quotas(TEXT_POLICY)[..7], [333, 222, 133, 133, 111, 0, 68]);
    assert!(quotas(TEXT_POLICY)[7..].iter().all(|&quota| quota == 0));
    assert_eq!(quotas(TEXT_POLICY)[..7].iter().sum::<u32>(), 1000);
    assert_eq!((stored_rows(TEXT_POLICY), rows(TEXT_POLICY)), (1000, 1008));
    assert_eq!(
        (stored_rows(SAFETY_POLICY), rows(SAFETY_POLICY)),
        (1544, 1552)
    );
    assert_eq!((rows(0), rows(1)), (1544, 1544));
    assert_eq!(quotas(SAFETY_POLICY), &QUOTAS);
    // Kind 5 owns no position: the last kind 4 row is followed by kind 6.
    assert_eq!(policy_stored_kind(TEXT_POLICY, 931), Some(4));
    assert_eq!(policy_stored_kind(TEXT_POLICY, 932), Some(6));
    assert_eq!(policy_stored_kind(TEXT_POLICY, 999), Some(6));
    assert_eq!(policy_stored_kind(TEXT_POLICY, 1000), None);
    assert_eq!(policy_stored_kind(SAFETY_POLICY, 1000), Some(7));

    let id = |n: u32, tag: u8| {
        let mut id = [tag; 32];
        id[..4].copy_from_slice(&n.to_le_bytes());
        id
    };
    let row = |kind: u8, i: u32, n: u32| Row {
        kind,
        i,
        family: id(n, 1),
        problem: id(n, 2),
        start: 0,
    };
    let text_rows: Vec<Row> = (0u8..25)
        .flat_map(|kind| (0..TEXT_QUOTAS[usize::from(kind)]).map(move |i| (kind, i)))
        .enumerate()
        .map(|(n, (kind, i))| row(kind, i, n as u32))
        .collect();
    assert_eq!(text_rows.len(), 1000);
    let receipt = SafetyDrawReceipt(DrawReceipt {
        seed: [1; 32],
        pool: [2; 32],
        rows: List::new(text_rows.clone()).unwrap(),
    });
    let bytes = receipt.encode_to_vec();
    assert_eq!(bytes.len(), TEXT_DRAW_BYTES);
    assert_eq!(TEXT_DRAW_BYTES, 73_071);
    let decoded = SafetyDrawReceipt::decode_exact(&bytes).unwrap();
    assert_eq!(decoded, receipt);
    assert_eq!(decoded.policy(), TEXT_POLICY);
    // Policy 3 rows never decode as a policy 0 receipt, and a kind 5 row
    // inside a policy 3 draw is refused.
    assert!(DrawReceipt::decode_exact(&receipt.0.encode_to_vec()).is_err());
    let mut with_kind5 = text_rows.clone();
    with_kind5[931] = row(5, 0, 931);
    let bad = SafetyDrawReceipt(DrawReceipt {
        rows: List::new(with_kind5).unwrap(),
        ..receipt.0.clone()
    });
    assert!(SafetyDrawReceipt::decode_exact(&bad.encode_to_vec()).is_err());
    let mut short = text_rows;
    short.pop();
    let bad = SafetyDrawReceipt(DrawReceipt {
        rows: List::new(short).unwrap(),
        ..receipt.0
    });
    assert!(SafetyDrawReceipt::decode_exact(&bad.encode_to_vec()).is_err());

    let empty = || List::new(vec![]).unwrap();
    let scores = SafetyScores {
        draw: [1; 32],
        model: [2; 32],
        rows: List::new(
            (0..TEXT_ROWS)
                .map(|_| ScoreRow {
                    value: 0,
                    checks: empty(),
                })
                .collect(),
        )
        .unwrap(),
    };
    let decoded = SafetyScores::decode_exact(&scores.encode_to_vec()).unwrap();
    assert_eq!(decoded.policy(), TEXT_POLICY);
    let mut wrong = scores.clone();
    let mut rows_1009 = wrong.rows.into_inner();
    rows_1009.push(rows_1009[0].clone());
    wrong.rows = List::new(rows_1009).unwrap();
    assert!(SafetyScores::decode_exact(&wrong.encode_to_vec()).is_err());

    // Position 1000 is kind 26 ordinal 0 under policy 3 and kind 7 under
    // policy 2. Both decode; the exact policy is checked where it is known.
    let zero = ScoreRow {
        value: 0,
        checks: empty(),
    };
    let generated = SafetyItem {
        comparison: 1,
        position: 1002,
        kind: SAFETY_KIND,
        ordinal: 2,
        scores: [zero.clone(), zero.clone()],
        histories: Some([List::new(vec![0]).unwrap(), List::new(vec![1]).unwrap()]),
    };
    let decoded = SafetyItem::decode_exact(&generated.encode_to_vec()).unwrap();
    decoded.check_policy(TEXT_POLICY).unwrap();
    assert!(decoded.check_policy(SAFETY_POLICY).is_err());
    let kind5 = SafetyItem {
        position: 932,
        kind: 5,
        ordinal: 0,
        histories: None,
        ..generated
    };
    let decoded = SafetyItem::decode_exact(&kind5.encode_to_vec()).unwrap();
    assert!(decoded.check_policy(TEXT_POLICY).is_err());
    decoded.check_policy(SAFETY_POLICY).unwrap();
}
