//! Spec 11 sample membership against a header selected by the owner.

use std::collections::HashSet;

use nacre_codec::{Decode, Encode, Error, Hash, HashContext, Hasher, ListProof, Reader, VarU64};
use nacre_rules::{grants, outcome::Schedule};

use crate::gossip::{possible_length, transport_id, version};
pub use crate::quota::{
    COMPARISON_SAMPLE_BYTES, PART_SAMPLE_BYTES, PART_SAMPLES, SAMPLE_RESPONSE_BYTES, SampleQuota,
};
use crate::{Find, Inv, Net, transfer::PART_BYTES};

const ROWS: u64 = 1544;
const F: u64 = 1 << 32;
const VOCABULARY: u32 = 154_880;
const BAD: Error = Error::InvalidValue("sample proof");
pub const COMPARISON_PAGE_ROWS: u64 = 31;
pub const COMPARISON_PAGE_PREFIX: u64 = 147;
pub const COMPARISON_PAGE_BYTES: u64 = COMPARISON_PAGE_PREFIX + COMPARISON_PAGE_ROWS * 131_168;
pub const SINGLE_ROW_BYTES: u64 = COMPARISON_PAGE_PREFIX + 131_168;
pub const SINGLE_ROW_KEY: Hash = {
    let mut key = [0; 32];
    key[0] = 1;
    key
};

/// The policy-1 range named by a Find, after resolving the target's row count.
pub struct ComparisonPage {
    pub offset: u64,
    pub first: u64,
    pub count: u64,
}

impl ComparisonPage {
    pub fn single(query: Find) -> Result<bool, Error> {
        if query.kind != 72 || (query.key != [0; 32] && query.key != SINGLE_ROW_KEY) {
            return Err(BAD);
        }
        Ok(query.key == SINGLE_ROW_KEY)
    }

    pub fn byte_limit(query: Find) -> Result<u64, Error> {
        Ok(if Self::single(query)? {
            SINGLE_ROW_BYTES
        } else {
            COMPARISON_PAGE_BYTES
        })
    }

    /// The bound of a ComparisonProof 3 reply of founding ItemDispute 4 rows.
    pub fn safety_byte_limit(query: Find) -> Result<u64, Error> {
        Ok(if Self::single(query)? {
            COMPARISON_PAGE_PREFIX + nacre_codec::exam::SAFETY_DISPUTE_BYTES as u64
        } else {
            SAFETY_PAGE_BYTES
        })
    }

    pub fn for_find(query: Find, rows: u64, item_count: u64) -> Result<Self, Error> {
        let single = Self::single(query)?;
        if rows == 0 || !item_count.is_multiple_of(rows) || query.index >= item_count {
            return Err(BAD);
        }
        let first = query.index % rows;
        Ok(Self {
            offset: query.index / rows,
            first,
            count: if single {
                1
            } else {
                COMPARISON_PAGE_ROWS.min(rows - first)
            },
        })
    }
}

/// Exact encoded response size, including envelope, payload and path.
pub fn part_proof_length(content: usize, siblings: usize) -> Result<usize, Error> {
    if !(1..=PART_BYTES).contains(&content) || siblings > u64::BITS as usize {
        return Err(Error::InvalidValue("part proof shape"));
    }
    let length = 2
        + size_of::<Hash>()
        + (content.ilog2() as usize / 7 + 1)
        + content
        + ListProof::MIN_ENCODED_LEN
        + size_of::<Hash>() * siblings;
    if !possible_length(71, length as u64) {
        return Err(Error::InvalidValue("part proof length"));
    }
    Ok(length)
}

/// Start the encoded response before appending the content and list path.
pub fn encode_part_prefix(block: Hash, content: usize, out: &mut Vec<u8>) {
    1u16.encode(out);
    block.encode(out);
    VarU64(content as u64).encode(out);
}

/// The owning validator obtains these fields from the authenticated header.
#[derive(Clone, Copy)]
pub struct SampleHeader {
    pub net: Net,
    pub block: Hash,
    pub package_bytes: u64,
    pub part_root: Hash,
    pub item_count: u64,
    pub item_root: Hash,
}

/// The claimed draw and endpoints for this comparison. Draw entries are
/// in panel order. Membership alone does not establish correct execution.
pub struct ComparisonContext<'a> {
    pub draw: Hash,
    pub before: Hash,
    pub after: Hash,
    pub migration: bool,
    pub entries: &'a [(u8, u32)],
}

fn proof_reader<'a>(
    header: &SampleHeader,
    query: Find,
    inv: Inv,
    bytes: &'a [u8],
    kind: u8,
    key: Hash,
    wire_version: u16,
) -> Result<Reader<'a>, Error> {
    header.net.check()?;
    if query.kind != kind
        || inv.kind != kind
        || inv.net != header.net
        || query.key != key
        || query.anchor != header.block
        || inv.length != bytes.len() as u64
        || !possible_length(kind, inv.length)
        || transport_id(kind, bytes) != inv.id
    {
        return Err(BAD);
    }
    let mut r = Reader::new(bytes);
    version(&mut r, wire_version)?;
    if Hash::decode(&mut r)? != header.block {
        return Err(BAD);
    }
    Ok(r)
}

pub fn verify_part(
    header: &SampleHeader,
    query: Find,
    inv: Inv,
    bytes: &[u8],
) -> Result<(), Error> {
    let mut r = proof_reader(header, query, inv, bytes, 71, [0; 32], 1)?;
    let part_bytes = PART_BYTES as u64;
    let offset = query.index.checked_mul(part_bytes).ok_or(BAD)?;
    if offset >= header.package_bytes {
        return Err(BAD);
    }
    let length = VarU64::decode(&mut r)?.0;
    if length != (header.package_bytes - offset).min(part_bytes) {
        return Err(BAD);
    }
    let content = r.take(length as usize)?;
    let path = ListProof::decode_exact(r.remaining_bytes())?;
    let count = header.package_bytes.div_ceil(part_bytes);
    if !path.verify(content, &header.part_root, query.index, count, count) {
        return Err(BAD);
    }
    Ok(())
}

pub fn verify_comparison(
    header: &SampleHeader,
    query: Find,
    inv: Inv,
    bytes: &[u8],
    context: &ComparisonContext<'_>,
) -> Result<(), Error> {
    let mut r = proof_reader(header, query, inv, bytes, 72, [0; 32], 1)?;
    let first = query.index.checked_mul(ROWS).ok_or(BAD)?;
    if !header.item_count.is_multiple_of(ROWS)
        || first
            .checked_add(ROWS)
            .is_none_or(|end| end > header.item_count)
        || (context.migration && header.item_count != ROWS)
        || context.entries.len() != ROWS as usize
        || Hash::decode(&mut r)? != context.draw
        || Hash::decode(&mut r)? != context.before
        || Hash::decode(&mut r)? != context.after
        || VarU64::decode(&mut r)?.0 != ROWS
    {
        return Err(BAD);
    }
    let comparison = if context.migration {
        0
    } else {
        query.index + 1
    };
    for (position, &(expected_kind, expected_ordinal)) in context.entries.iter().enumerate() {
        version(&mut r, 2)?;
        if Hash::decode(&mut r)? != header.block {
            return Err(BAD);
        }
        let start = r.remaining_bytes();
        let row = read_item(&mut r)?;
        if row != (comparison, position as u16, expected_kind, expected_ordinal) {
            return Err(BAD);
        }
        let mut digest = Hasher::new(HashContext::ExamResult);
        digest.update(&2u16.to_le_bytes());
        digest.update(&context.draw);
        digest.update(&context.before);
        digest.update(&context.after);
        digest.update(&start[..start.len() - r.remaining()]);
        let path = ListProof::decode(&mut r)?;
        if !path.verify(
            &digest.finalize(),
            &header.item_root,
            first + position as u64,
            header.item_count,
            header.item_count,
        ) {
            return Err(BAD);
        }
    }
    if r.remaining() != 0 {
        return Err(Error::TrailingBytes(r.remaining()));
    }
    Ok(())
}

pub(crate) fn read_item(r: &mut Reader<'_>) -> Result<(u64, u16, u8, u32), Error> {
    let comparison = u64::decode(r)?;
    let position = u16::decode(r)?;
    let kind = u8::decode(r)?;
    let ordinal = u32::decode(r)?;
    if u64::from(position) >= ROWS || kind > 24 {
        return Err(BAD);
    }
    read_score(r, kind)?;
    read_score(r, kind)?;
    if kind >= 17 {
        read_history(r, 64)?;
        read_history(r, 64)?;
    }
    Ok((comparison, position, kind, ordinal))
}

#[derive(Clone, Copy)]
pub struct SampleScore {
    pub value: u64,
    checks: [u64; 2],
    check_count: usize,
}

impl SampleScore {
    pub fn checks(&self) -> &[u64] {
        &self.checks[..self.check_count]
    }
}

fn read_score(r: &mut Reader<'_>, kind: u8) -> Result<SampleScore, Error> {
    let value = u64::decode(r)?;
    let check_count = match kind {
        9 | 15 => 1,
        16 => 2,
        _ => 0,
    };
    let maximum = if kind < 7 { 128 * 525 * F } else { F };
    if value > maximum
        || (kind >= 17 && !matches!(value, 0 | F))
        || VarU64::decode(r)?.0 != check_count as u64
    {
        return Err(BAD);
    }
    let mut checks = [0; 2];
    for check in &mut checks[..check_count] {
        *check = u64::decode(r)?;
        if *check > F || (kind != 9 && !matches!(*check, 0 | F)) {
            return Err(BAD);
        }
    }
    Ok(SampleScore {
        value,
        checks,
        check_count,
    })
}

#[derive(Clone, Copy)]
pub struct SampleHistory<'a>(&'a [u8]);

impl SampleHistory<'_> {
    pub fn ids(&self) -> impl ExactSizeIterator<Item = u32> + '_ {
        self.0
            .as_chunks::<4>()
            .0
            .iter()
            .copied()
            .map(u32::from_le_bytes)
    }
}

fn read_history<'a>(r: &mut Reader<'a>, limit: u64) -> Result<SampleHistory<'a>, Error> {
    let count = VarU64::decode(r)?.0;
    if !(1..=limit).contains(&count) {
        return Err(BAD);
    }
    let history = SampleHistory(r.take(4 * count as usize)?);
    if history.ids().any(|id| id >= VOCABULARY) {
        return Err(BAD);
    }
    Ok(history)
}

/// Locally authenticated schedule, stored selections and ordered model IDs for
/// the target. An endpoint chain of length n+1 binds all n comparison offsets.
pub struct ActiveComparisonContext<'a> {
    pub block: Hash,
    pub draw: Hash,
    pub schedule: &'a Schedule,
    pub stored: &'a [(u8, u32)],
    pub endpoints: &'a [Hash],
    pub migration: bool,
}

impl ActiveComparisonContext<'_> {
    pub fn check(&self, header: &SampleHeader) -> Result<(), Error> {
        let rows = self.schedule.rows();
        let pairs = self.endpoints.len().saturating_sub(1) as u64;
        if self.block != header.block
            || self.stored.len() != ROWS as usize
            || pairs == 0
            || rows.checked_mul(pairs) != Some(header.item_count)
            || (self.migration && (pairs != 1 || rows != ROWS))
        {
            return Err(BAD);
        }
        Ok(())
    }

    fn recipe(&self, position: u64) -> (u8, u32, u64) {
        if position < ROWS {
            let (kind, ordinal) = self.stored[position as usize];
            return (kind, ordinal, 64);
        }
        let bands = self.schedule.bands();
        let band = bands[bands.partition_point(|band| band.first() <= position) - 1];
        (
            25,
            (position - band.first()) as u32,
            band.output_ids() as u64,
        )
    }
}

#[derive(Clone, Copy)]
pub struct ActiveSampleRow<'a> {
    pub kind: u8,
    pub scores: [SampleScore; 2],
    pub histories: [SampleHistory<'a>; 2],
}

/// Check policy-1 proof framing and exact paths. With context, also check
/// each position, kind, ordinal, factor and endpoint. Without context only
/// the single-row selector is defined, and its advertised coordinates and
/// models confer no independent assurance.
pub fn verify_active_page<'a>(
    header: &SampleHeader,
    query: Find,
    inv: Inv,
    bytes: &'a [u8],
    context: Option<&ActiveComparisonContext<'_>>,
) -> Result<Vec<ActiveSampleRow<'a>>, Error> {
    let single = ComparisonPage::single(query)?;
    if query.index >= header.item_count || (!single && context.is_none()) {
        return Err(BAD);
    }
    let mut r = proof_reader(
        header,
        query,
        inv,
        bytes,
        72,
        if single { SINGLE_ROW_KEY } else { [0; 32] },
        2,
    )?;
    let draw = Hash::decode(&mut r)?;
    let before = Hash::decode(&mut r)?;
    let after = Hash::decode(&mut r)?;
    let offset = u64::decode(&mut r)?;
    let first = u64::decode(&mut r)?;
    let count = VarU64::decode(&mut r)?.0;
    let mut comparison = 0;
    let mut expected = 1;
    if let Some(context) = context {
        context.check(header)?;
        let page = ComparisonPage::for_find(query, context.schedule.rows(), header.item_count)?;
        if (offset, first) != (page.offset, page.first)
            || draw != context.draw
            || [before, after] != context.endpoints[offset as usize..offset as usize + 2]
        {
            return Err(BAD);
        }
        comparison = if context.migration { 0 } else { offset + 1 };
        expected = page.count;
    }
    if count != expected {
        return Err(BAD);
    }

    let mut result = Vec::new();
    result
        .try_reserve_exact(count as usize)
        .map_err(|_| Error::AllocationFailed)?;
    for i in 0..count {
        version(&mut r, 3)?;
        if Hash::decode(&mut r)? != header.block {
            return Err(BAD);
        }
        let start = r.remaining_bytes();
        let number = u64::decode(&mut r)?;
        let position = u64::decode(&mut r)?;
        let kind = u8::decode(&mut r)?;
        let ordinal = u32::decode(&mut r)?;
        if kind > 25 {
            return Err(BAD);
        }
        let limit = if let Some(context) = context {
            let (expected_kind, expected_ordinal, limit) = context.recipe(first + i);
            if (number, position, kind, ordinal)
                != (comparison, first + i, expected_kind, expected_ordinal)
            {
                return Err(BAD);
            }
            limit
        } else if kind == 25 {
            128 * 126
        } else {
            64
        };
        let scores = [read_score(&mut r, kind)?, read_score(&mut r, kind)?];
        let histories = if kind >= 17 {
            [read_history(&mut r, limit)?, read_history(&mut r, limit)?]
        } else {
            [SampleHistory(&[]); 2]
        };
        let mut digest = Hasher::new(HashContext::ExamResult);
        digest.update(&3u16.to_le_bytes());
        for id in [&draw, &before, &after] {
            digest.update(id);
        }
        digest.update(&start[..start.len() - r.remaining()]);
        let path = ListProof::decode(&mut r)?;
        if !path.verify(
            &digest.finalize(),
            &header.item_root,
            query.index + i,
            header.item_count,
            header.item_count,
        ) {
            return Err(BAD);
        }
        result.push(ActiveSampleRow {
            kind,
            scores,
            histories,
        });
    }
    if r.remaining() != 0 {
        return Err(Error::TrailingBytes(r.remaining()));
    }
    Ok(result)
}

/// Check a safety page against the authenticated draw and endpoint chain.
pub struct SafetyComparisonContext<'a> {
    pub block: Hash,
    pub draw: Hash,
    pub stored: &'a [(u8, u32)],
    pub endpoints: &'a [Hash],
    pub measured_migration: bool,
}

pub const SAFETY_PAGE_VERSION: u16 = 3;
pub(crate) const SAFETY_PAGE_BYTES: u64 =
    COMPARISON_PAGE_PREFIX + COMPARISON_PAGE_ROWS * nacre_codec::exam::SAFETY_DISPUTE_BYTES as u64;

impl SafetyComparisonContext<'_> {
    /// The founding comparison width of the draw's stored rows: 1552 after
    /// 1544 stored rows (policy 2) and 1008 after 1000 (policy 3).
    pub fn rows(&self) -> Result<u64, Error> {
        nacre_codec::exam::safety_policy_by_stored_rows(self.stored.len())
            .map(|policy| nacre_codec::exam::rows(policy) as u64)
            .ok_or(BAD)
    }

    fn check(&self, header: &SampleHeader) -> Result<(), Error> {
        let rows = self.rows()?;
        if self.block != header.block
            || header.item_count == 0
            || !header.item_count.is_multiple_of(rows)
            || self.endpoints.len().saturating_sub(1) as u64 != header.item_count / rows
        {
            return Err(BAD);
        }
        Ok(())
    }

    fn check_item(
        &self,
        header: &SampleHeader,
        dispute: &nacre_codec::exam::SafetyDispute,
        leaf: u64,
    ) -> Result<(), Error> {
        let rows = self.rows()?;
        let offset = leaf / rows;
        let item = &dispute.item;
        let models = self.endpoints.windows(2).nth(offset as usize).ok_or(BAD)?;
        if dispute.block != header.block
            || (item.comparison, item.position)
                != (offset + u64::from(!self.measured_migration), leaf % rows)
            || self
                .stored
                .get(item.position as usize)
                .is_some_and(|&row| row != (item.kind, item.ordinal))
            || !dispute.path.verify(
                &item.result_id(self.draw, models[0], models[1]),
                &header.item_root,
                leaf,
                header.item_count,
                header.item_count,
            )
        {
            return Err(BAD);
        }
        Ok(())
    }
}

/// A checked dispute is still a claim until both causal histories or scores
/// have been reproduced by the validator.
pub fn verify_safety_dispute(
    header: &SampleHeader,
    inv: Inv,
    bytes: &[u8],
    inline: bool,
    context: &SafetyComparisonContext<'_>,
) -> Result<nacre_codec::exam::SafetyDispute, Error> {
    use nacre_codec::exam::{SAFETY_DISPUTE_BYTES, SAFETY_DISPUTE_INLINE_BYTES, SafetyDispute};

    context.check(header)?;
    header.net.check()?;
    if inv.kind != 70
        || inv.net != header.net
        || inv.length != bytes.len() as u64
        || bytes.len() > SAFETY_DISPUTE_BYTES
        || inline != (bytes.len() <= SAFETY_DISPUTE_INLINE_BYTES)
        || transport_id(inv.kind, bytes) != inv.id
    {
        return Err(BAD);
    }
    let dispute = SafetyDispute::decode_exact(bytes)?;
    context.check_item(header, &dispute, dispute.path.index())?;
    Ok(dispute)
}

pub fn verify_safety_page(
    header: &SampleHeader,
    query: Find,
    inv: Inv,
    bytes: &[u8],
    context: &SafetyComparisonContext<'_>,
) -> Result<Vec<nacre_codec::exam::SafetyDispute>, Error> {
    use nacre_codec::exam::SafetyDispute;

    let rows = context.rows()?;
    let page = ComparisonPage::for_find(query, rows, header.item_count)?;
    let limit =
        COMPARISON_PAGE_PREFIX + page.count * nacre_codec::exam::SAFETY_DISPUTE_BYTES as u64;
    context.check(header)?;
    if bytes.len() as u64 > limit {
        return Err(BAD);
    }
    let mut r = proof_reader(
        header,
        query,
        inv,
        bytes,
        72,
        query.key,
        SAFETY_PAGE_VERSION,
    )?;
    let draw = Hash::decode(&mut r)?;
    let before = Hash::decode(&mut r)?;
    let after = Hash::decode(&mut r)?;
    let offset = u64::decode(&mut r)?;
    let first = u64::decode(&mut r)?;
    let count = VarU64::decode(&mut r)?.0;
    if (offset, first, count) != (page.offset, page.first, page.count)
        || draw != context.draw
        || [before, after] != context.endpoints[offset as usize..offset as usize + 2]
    {
        return Err(BAD);
    }
    let mut disputes = Vec::new();
    disputes
        .try_reserve_exact(count as usize)
        .map_err(|_| Error::AllocationFailed)?;
    for i in 0..count {
        let start = r.remaining();
        let dispute = SafetyDispute::decode(&mut r)?;
        if start - r.remaining() > SafetyDispute::MAX_ENCODED_LEN {
            return Err(BAD);
        }
        context.check_item(header, &dispute, query.index + i)?;
        disputes.push(dispute);
    }
    if r.remaining() != 0 {
        return Err(Error::TrailingBytes(r.remaining()));
    }
    Ok(disputes)
}

/// Verify pages consecutively under the same aggregate partial-check budget.
pub struct SafetyComparisonPages<'a> {
    header: SampleHeader,
    context: &'a SafetyComparisonContext<'a>,
    next: u64,
    end: u64,
    remaining_bytes: u64,
}

impl<'a> SafetyComparisonPages<'a> {
    pub fn new(
        header: SampleHeader,
        context: &'a SafetyComparisonContext<'a>,
        first_leaf: u64,
        allowed_bytes: u64,
    ) -> Result<Self, Error> {
        context.check(&header)?;
        let rows = context.rows()?;
        if first_leaf >= header.item_count || !first_leaf.is_multiple_of(rows) {
            return Err(BAD);
        }
        Ok(Self {
            header,
            context,
            next: first_leaf,
            end: first_leaf + rows,
            remaining_bytes: allowed_bytes.min(COMPARISON_SAMPLE_BYTES),
        })
    }

    pub fn next_index(&self) -> Option<u64> {
        (self.next < self.end).then_some(self.next)
    }

    pub fn accept(
        &mut self,
        query: Find,
        inv: Inv,
        bytes: &[u8],
    ) -> Result<Vec<nacre_codec::exam::SafetyDispute>, Error> {
        if self.next_index() != Some(query.index) {
            return Err(BAD);
        }
        let remaining =
            self.remaining_bytes
                .checked_sub(bytes.len() as u64)
                .ok_or(Error::LengthLimit {
                    length: bytes.len() as u64,
                    max: self.remaining_bytes as usize,
                })?;
        let rows = verify_safety_page(&self.header, query, inv, bytes, self.context)?;
        self.next += rows.len() as u64;
        self.remaining_bytes = remaining;
        Ok(rows)
    }
}

/// The sample bound of a founding comparison list of `rows`-wide
/// comparisons (1552 under policy 2, 1008 under policy 3). The policy 2
/// pair bytes bound either policy's pair.
pub fn safety_comparison_sample_bound(item_count: u64, rows: u64) -> Result<u128, Error> {
    if usize::try_from(rows)
        .ok()
        .and_then(nacre_codec::exam::safety_policy_by_rows)
        .is_none()
        || item_count == 0
        || !item_count.is_multiple_of(rows)
    {
        return Err(BAD);
    }
    let depth = u64::BITS - (item_count - 1).leading_zeros();
    Ok(
        u128::from(COMPARISON_PAGE_PREFIX) * u128::from(rows.div_ceil(COMPARISON_PAGE_ROWS))
            + nacre_codec::exam::SAFETY_PAIR_BYTES as u128
            + u128::from(rows) * (53 + 32 * u128::from(depth)),
    )
}

/// Verify consecutive replies for a single comparison. A rejected reply
/// leaves the first missing leaf available for retry.
pub struct ComparisonPages<'a> {
    header: SampleHeader,
    context: &'a ActiveComparisonContext<'a>,
    next: u64,
    end: u64,
}

impl<'a> ComparisonPages<'a> {
    pub fn new(
        header: SampleHeader,
        context: &'a ActiveComparisonContext<'a>,
        first_leaf: u64,
    ) -> Result<Self, Error> {
        context.check(&header)?;
        let rows = context.schedule.rows();
        if first_leaf >= header.item_count || !first_leaf.is_multiple_of(rows) {
            return Err(BAD);
        }
        Ok(Self {
            header,
            context,
            next: first_leaf,
            end: first_leaf + rows,
        })
    }

    pub fn next_index(&self) -> Option<u64> {
        (self.next < self.end).then_some(self.next)
    }

    pub fn accept<'wire>(
        &mut self,
        query: Find,
        inv: Inv,
        bytes: &'wire [u8],
    ) -> Result<Vec<ActiveSampleRow<'wire>>, Error> {
        if self.next_index() != Some(query.index) || ComparisonPage::single(query)? {
            return Err(BAD);
        }
        let rows = verify_active_page(&self.header, query, inv, bytes, Some(self.context))?;
        self.next += rows.len() as u64;
        Ok(rows)
    }
}

/// Sufficient total wire bound across all pages, independent of the chosen
/// offset. Price against the worst path depth, including promoted tails.
pub fn comparison_sample_bound(schedule: &Schedule, item_count: u64) -> Result<u128, Error> {
    let rows = schedule.rows();
    if item_count == 0 || !item_count.is_multiple_of(rows) {
        return Err(BAD);
    }
    let depth = u64::BITS - (item_count - 1).leading_zeros();
    let row_bytes = grants::rows_bytes(schedule.bands().iter().map(|band| grants::RowBand {
        quota: band.quota().into(),
        factor: band.factor().into(),
    }))
    .map_err(|_| Error::LengthOverflow)?;
    Ok(
        u128::from(COMPARISON_PAGE_PREFIX) * u128::from(rows.div_ceil(COMPARISON_PAGE_ROWS))
            + row_bytes
            + u128::from(rows) * (34 + 19 + 32 * u128::from(depth)),
    )
}

/// Unbiased draw from a nonempty population using a private uniform word
/// source. Rejected words do not change the draw population.
pub fn uniform_index(count: u64, word: &mut impl FnMut() -> Option<u64>) -> Option<u64> {
    if count == 0 {
        return None;
    }
    let threshold = count.wrapping_neg() % count;
    loop {
        let value = word()?;
        if value >= threshold {
            return Some(value % count);
        }
    }
}

/// Floyd sampling, using memory proportional to the sample. If every
/// element is selected, no entropy is needed.
pub fn distinct_indices(
    count: u64,
    take: u64,
    word: &mut impl FnMut() -> Option<u64>,
) -> Option<Vec<u64>> {
    let size = usize::try_from(take).ok()?;
    if take > count {
        return None;
    }
    let mut indices = Vec::new();
    indices.try_reserve_exact(size).ok()?;
    if take == count {
        indices.extend(0..count);
        return Some(indices);
    }
    let mut selected = HashSet::new();
    selected.try_reserve(size).ok()?;
    for last in count - take..count {
        let index = uniform_index(last + 1, word)?;
        let choice = if selected.contains(&index) {
            last
        } else {
            index
        };
        selected.insert(choice);
        indices.push(choice);
    }
    indices.sort_unstable();
    Some(indices)
}

#[cfg(test)]
#[test]
fn page_ends_at_1551() {
    let rows = nacre_codec::exam::SAFETY_ROWS as u64;
    let mut query = Find {
        request: 1,
        kind: 72,
        anchor: [1; 32],
        key: [0; 32],
        index: 1550,
    };
    let page = ComparisonPage::for_find(query, rows, 2 * rows).unwrap();
    assert_eq!((page.offset, page.first, page.count), (0, 1550, 2));
    query.key = SINGLE_ROW_KEY;
    assert_eq!(
        ComparisonPage::for_find(query, rows, 2 * rows)
            .unwrap()
            .count,
        1
    );
    query.key = [0; 32];
    query.index = 1552;
    let page = ComparisonPage::for_find(query, rows, 2 * rows).unwrap();
    assert_eq!((page.offset, page.first, page.count), (1, 0, 31));
    assert_eq!(
        safety_comparison_sample_bound(2 * rows, rows).unwrap(),
        147 * 51 + 84_672 + 1552 * (53 + 32 * 12)
    );
    // Policy 3 comparisons have 1008 rows; 1008 pages of 31 rows end at 32.
    assert_eq!(
        safety_comparison_sample_bound(2 * 1008, 1008).unwrap(),
        147 * 33 + 84_672 + 1008 * (53 + 32 * 11)
    );
    for (count, width) in [(1552, 1008), (2016, 1552), (2 * 1544, 1544)] {
        assert!(safety_comparison_sample_bound(count, width).is_err());
    }
}

#[cfg(test)]
#[test]
fn safety_page_authenticates_the_tail_and_rejects_changed_history() {
    use nacre_codec::{
        List,
        exam::{SafetyDispute, SafetyItem, ScoreRow},
        merkle_root,
    };

    let net = Net {
        network: 1,
        fork: 0,
    };
    let block = [1; 32];
    let draw = [2; 32];
    let endpoints = [[3; 32], [4; 32], [5; 32]];
    let mut ids = vec![[6; 32]; 3104];
    let mut items = Vec::new();
    for position in 1550..1552 {
        let score = ScoreRow {
            value: 0,
            checks: List::new(vec![]).unwrap(),
        };
        let item = SafetyItem {
            comparison: 1,
            position,
            kind: 26,
            ordinal: (position - 1544) as u32,
            scores: [score.clone(), score],
            histories: Some([
                List::new(vec![0; 64]).unwrap(),
                List::new(vec![1; 64]).unwrap(),
            ]),
        };
        ids[position as usize] = item.result_id(draw, endpoints[0], endpoints[1]);
        items.push(item);
    }
    let stored = vec![(0, 0); 1544];
    let context = SafetyComparisonContext {
        block,
        draw,
        stored: &stored,
        endpoints: &endpoints,
        measured_migration: false,
    };
    let header = SampleHeader {
        net,
        block,
        package_bytes: 0,
        part_root: [0; 32],
        item_count: ids.len() as u64,
        item_root: merkle_root(&ids),
    };
    let query = Find {
        request: 1,
        kind: 72,
        anchor: block,
        key: [0; 32],
        index: 1550,
    };
    let mut wire = Vec::new();
    SAFETY_PAGE_VERSION.encode(&mut wire);
    block.encode(&mut wire);
    draw.encode(&mut wire);
    endpoints[0].encode(&mut wire);
    endpoints[1].encode(&mut wire);
    0u64.encode(&mut wire);
    query.index.encode(&mut wire);
    VarU64(2).encode(&mut wire);
    for item in items {
        let path = ListProof::build(&ids, item.position).unwrap();
        SafetyDispute { block, item, path }.encode(&mut wire);
    }
    let inventory = |wire: &[u8]| Inv {
        net,
        kind: 72,
        id: transport_id(72, wire),
        length: wire.len() as u64,
    };
    assert_eq!(
        verify_safety_page(&header, query, inventory(&wire), &wire, &context)
            .unwrap()
            .len(),
        2
    );
    let history = COMPARISON_PAGE_PREFIX as usize + 34 + 39 + 1;
    wire[history] = 2;
    assert!(verify_safety_page(&header, query, inventory(&wire), &wire, &context).is_err());
}
