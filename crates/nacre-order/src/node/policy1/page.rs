//! Assemble a kind-72 reply from one scan of the retained ItemResult range.

use std::io::Read;

use nacre_codec::{Decode, Encode, Hash, HashContext, Hasher, ListProof, VarU64, h};
use nacre_p2p::{
    Find,
    sample::{
        COMPARISON_PAGE_PREFIX, COMPARISON_PAGE_ROWS, COMPARISON_SAMPLE_BYTES, ComparisonPage,
        SAFETY_PAGE_VERSION, SINGLE_ROW_BYTES, comparison_sample_bound,
        safety_comparison_sample_bound,
    },
};

use super::row::RowLayout;
use crate::{
    BlockHeader, BlockVersion, ComparisonShape,
    node::{Failure, Result, coverage::Page, require},
};

pub(in crate::node) const MAX_ROW: usize = SINGLE_ROW_BYTES as usize
    - COMPARISON_PAGE_PREFIX as usize
    - 2
    - size_of::<Hash>()
    - ListProof::MIN_ENCODED_LEN
    - 64 * size_of::<Hash>();

/// The bytes a retained body keeps after its item list: the coverage option
/// that ends a BlockBody 8 (a zero tag, or a one tag and a page), and nothing
/// after the rows of an earlier body.
pub(in crate::node) fn trailer_bounds(version: BlockVersion) -> (u128, u128) {
    if version == BlockVersion::Founding {
        (1, 1 + crate::node::coverage::PAGE_BYTES as u128)
    } else {
        (0, 0)
    }
}

/// Check the bytes after the last row: `buffered` already read, then
/// `remaining` more from `wire`. Returns the coverage page a BlockBody 8
/// lists there.
pub(in crate::node) fn check_trailer(
    version: BlockVersion,
    buffered: &[u8],
    mut wire: impl Read,
    remaining: u64,
    reason: &'static str,
) -> Result<Option<Page>> {
    let (_, max) = trailer_bounds(version);
    require(
        buffered.len() as u128 + u128::from(remaining) <= max,
        reason,
    )?;
    let mut tail = buffered.to_vec();
    tail.resize(buffered.len() + remaining as usize, 0);
    wire.read_exact(&mut tail[buffered.len()..])?;
    let founding = version == BlockVersion::Founding;
    match tail.as_slice() {
        [] if !founding => Ok(None),
        [0] if founding => Ok(None),
        [1, page @ ..] if founding && page.len() == crate::node::coverage::PAGE_BYTES => {
            Ok(Some(Page::decode_exact(page)?))
        }
        _ => Err(Failure::Invalid(reason)),
    }
}

/// The package of a retained body as far as it is known before the rows:
/// the body and opening lengths and the limits of its replay. A BlockBody 8
/// page adds its supplement, which only the trailer after the rows names.
#[derive(Clone, Copy, Debug)]
pub(in crate::node) struct RetainedPackage {
    pub body: u64,
    pub detached: u128,
    /// BlockBytes of the body and openings: the landing limit for a landing.
    pub block: u128,
    /// One live PayloadBudget: the supplement bound and the additional
    /// allowance of a listed page (16 Coverage and availability).
    pub payload: u128,
}

impl RetainedPackage {
    /// The package of a bare item-list fixture whose header names exactly
    /// these bytes.
    #[cfg(test)]
    pub fn exact(package_bytes: u64) -> Self {
        Self {
            body: package_bytes,
            detached: 0,
            block: u128::MAX,
            payload: 0,
        }
    }

    /// The exact package length once the trailer is decoded, with the
    /// manifest and chunk lengths of a listed page and its allowance.
    pub fn finish(&self, header: &BlockHeader, page: Option<&Page>) -> Result<()> {
        let supplement = match page {
            Some(page) => u128::from(page.supplement_bytes()?),
            None => 0,
        };
        require(supplement <= self.payload, "page supplement budget")?;
        let allowance = if page.is_some() {
            self.block.saturating_add(self.payload)
        } else {
            self.block
        };
        let package = u128::from(header.package_bytes);
        require(
            u128::from(self.body) + self.detached + supplement == package
                && package + header.encoded_len() as u128 <= allowance,
            "package length",
        )
    }
}

pub(in crate::node) struct Source<'a, R> {
    pub wire: R,
    pub length: u64,
    pub shape: ComparisonShape,
    pub layout: RowLayout<'a>,
    pub draw: Hash,
    pub models: &'a [Hash],
    /// Completed once the scan has decoded the trailer.
    pub package: RetainedPackage,
}

impl<'a, R> Source<'a, R> {
    pub fn reborrow(&mut self) -> Source<'a, &mut R> {
        Source {
            wire: &mut self.wire,
            length: self.length,
            shape: self.shape,
            layout: self.layout,
            draw: self.draw,
            models: self.models,
            package: self.package,
        }
    }
}

fn selection(
    query: Find,
    header: &BlockHeader,
    source: &Source<'_, impl Read>,
) -> Result<(ComparisonPage, [Hash; 2])> {
    if !source.layout.is_safety() {
        BlockVersion::Active.check(source.layout.version)?;
    }
    source
        .shape
        .check_counts(header.item_count, header.item_count)?;
    source.shape.locate(query.index)?;
    let rows = source.shape.item_count() / source.shape.comparisons();
    let page = ComparisonPage::for_find(query, rows, header.item_count)?;
    let offset = usize::try_from(page.offset).map_err(|_| Failure::Unverified)?;
    let pair = source
        .models
        .windows(2)
        .nth(offset)
        .ok_or(Failure::Unverified)?;
    Ok((page, [pair[0], pair[1]]))
}

struct Dispute {
    row: Vec<u8>,
    path: ListProof,
}

fn collect(
    query: Find,
    header: &BlockHeader,
    source: Source<'_, impl Read>,
    count: u64,
    limit: usize,
) -> Result<impl Iterator<Item = Dispute>> {
    let (comparison, first) = source.shape.locate(query.index)?;
    let mut selected = Vec::with_capacity(count as usize);
    let mut minimum = 0;
    let range = query.index..query.index + count;
    let mut visit = |row: super::row::ItemRow<'_>| {
        if row.comparison == comparison && (first..first + count).contains(&row.position) {
            minimum += 2 + size_of::<Hash>() + row.raw.len() + ListProof::MIN_ENCODED_LEN;
            if minimum > limit {
                return Err(Failure::StagingCapacity("comparison page response bytes"));
            }
            selected.push(row.raw.to_vec());
        }
        Ok(())
    };
    let package = source.package;
    let (paths, page) = if source.layout.is_safety() {
        scan_safety(source, header, range, &mut visit)?
    } else {
        source.scan_page(header, range, count, visit)?
    };
    package.finish(header, page.as_ref())?;
    require(selected.len() == paths.len(), "retained page rows")?;
    Ok(selected
        .into_iter()
        .zip(paths)
        .map(|(row, path)| Dispute { row, path }))
}

/// Keep only Merkle peaks and the paths for the requested range. Also
/// returns the coverage page of the trailer.
fn scan_safety(
    source: Source<'_, impl Read>,
    header: &BlockHeader,
    range: std::ops::Range<u64>,
    visit: &mut impl FnMut(super::row::ItemRow<'_>) -> Result<()>,
) -> Result<(Vec<ListProof>, Option<Page>)> {
    struct Peak {
        hash: Hash,
        targets: std::ops::Range<usize>,
    }

    let depth = u64::BITS - (header.item_count - 1).leading_zeros();
    let mut siblings: Vec<_> = range
        .clone()
        .map(|_| Vec::with_capacity(depth as usize))
        .collect();
    let mut peaks: [Option<Peak>; 64] = std::array::from_fn(|_| None);
    let mut merge = |left: Peak, right: Peak| {
        for (targets, sibling) in [(&left.targets, right.hash), (&right.targets, left.hash)] {
            for path in &mut siblings[targets.clone()] {
                path.push(sibling);
            }
        }
        let targets = match (left.targets.is_empty(), right.targets.is_empty()) {
            (_, true) => left.targets,
            (true, false) => right.targets,
            (false, false) => left.targets.start..right.targets.end,
        };
        let mut digest = Hasher::new(HashContext::MerkleNode);
        digest.update(&left.hash);
        digest.update(&right.hash);
        Peak {
            hash: digest.finalize(),
            targets,
        }
    };
    let mut wire = source.wire;
    let mut remaining = source.length;
    let mut buffer = [0; 2 * nacre_codec::exam::SAFETY_ITEM_BYTES];
    let mut end = remaining.min(buffer.len() as u64) as usize;
    wire.read_exact(&mut buffer[..end])?;
    remaining -= end as u64;
    let mut input = nacre_codec::Reader::new(&buffer[..end]);
    let count = VarU64::decode(&mut input)?.0;
    source.shape.check_counts(header.item_count, count)?;
    let mut start = end - input.remaining();
    let span = u128::from(remaining) + input.remaining() as u128;
    let (min, max) = source.layout.pair_bounds();
    let pairs = u128::from(source.shape.comparisons());
    let (tail_min, tail_max) = trailer_bounds(source.layout.version);
    require(
        (min * pairs + tail_min..=max * pairs + tail_max).contains(&span),
        "retained safety item span",
    )?;
    for index in 0..count {
        if end - start < nacre_codec::exam::SAFETY_ITEM_BYTES && remaining != 0 {
            buffer.copy_within(start..end, 0);
            end -= start;
            start = 0;
            let more = remaining.min((buffer.len() - end) as u64) as usize;
            wire.read_exact(&mut buffer[end..end + more])?;
            remaining -= more as u64;
            end += more;
        }
        let (comparison, position) = source.shape.locate(index)?;
        let mut input = nacre_codec::Reader::new(&buffer[start..end]);
        let row = source.layout.read_row(&mut input, comparison, position)?;
        start += row.raw.len();
        let pair = usize::try_from(index / source.shape.rows_per_comparison())
            .map_err(|_| Failure::Unverified)?;
        let models = source
            .models
            .windows(2)
            .nth(pair)
            .ok_or(Failure::Unverified)?;
        let id = nacre_codec::exam::safety_result_id(row.raw, source.draw, models[0], models[1]);
        let targets = if range.contains(&index) {
            let first = (index - range.start) as usize;
            visit(row)?;
            first..first + 1
        } else {
            0..0
        };
        let mut carry = Peak {
            hash: h(HashContext::MerkleLeaf, &id),
            targets,
        };
        let level = index.trailing_ones() as usize;
        for peak in &mut peaks[..level] {
            carry = merge(peak.take().expect("consecutive retained leaves"), carry);
        }
        peaks[level] = Some(carry);
    }
    let page = check_trailer(
        source.layout.version,
        &buffer[start..end],
        &mut wire,
        remaining,
        "retained safety item suffix",
    )?;
    let root = peaks
        .into_iter()
        .flatten()
        .reduce(|right, left| merge(left, right));
    require(
        root.is_some_and(|p| p.hash == header.item_root),
        "retained item root",
    )?;
    let paths = range
        .zip(siblings)
        .map(|(index, path)| Ok(ListProof::new(index, header.item_count, path)?))
        .collect::<Result<_>>()?;
    Ok((paths, page))
}

pub(in crate::node) fn encode(
    query: Find,
    header: &BlockHeader,
    source: Source<'_, impl Read>,
    response_limit: usize,
) -> Result<Vec<u8>> {
    let (page, pair) = selection(query, header, &source)?;
    let limit = response_limit.min(ComparisonPage::byte_limit(query)? as usize);
    let available = limit
        .checked_sub(COMPARISON_PAGE_PREFIX as usize)
        .ok_or(Failure::StagingCapacity("comparison page response bytes"))?;
    let draw = source.draw;
    let safety = source.layout.is_safety();
    let disputes = collect(query, header, source, page.count, available)?.collect::<Vec<_>>();
    encode_disputes(
        query.anchor,
        draw,
        pair,
        page.offset,
        page.first,
        &disputes,
        limit,
        safety,
    )
}

/// Small comparisons can serve the entire sequential exchange with one body
/// scan. The fixed wire bound limits both the retained proof buffers and the
/// request's transient paths. Larger comparisons use one bounded page scan.
pub(in crate::node) fn encode_batch(
    query: Find,
    header: &BlockHeader,
    source: Source<'_, impl Read>,
) -> Result<Option<Vec<Vec<u8>>>> {
    let rows = source.shape.rows_per_comparison();
    let page = ComparisonPage::for_find(query, rows, header.item_count)?;
    let bound = if source.layout.is_safety() {
        safety_comparison_sample_bound(header.item_count, rows)?
    } else {
        comparison_sample_bound(
            source.layout.schedule.ok_or(Failure::Unverified)?,
            header.item_count,
        )?
    };
    if ComparisonPage::single(query)?
        || page.first != 0
        || bound > u128::from(COMPARISON_SAMPLE_BYTES)
    {
        return Ok(None);
    }
    let (_, pair) = selection(query, header, &source)?;
    let draw = source.draw;
    let safety = source.layout.is_safety();
    let mut disputes = collect(
        query,
        header,
        source,
        rows,
        COMPARISON_SAMPLE_BYTES as usize,
    )?;
    let mut pages = Vec::with_capacity(rows.div_ceil(COMPARISON_PAGE_ROWS) as usize);
    let mut first = 0;
    let mut remaining = COMPARISON_SAMPLE_BYTES as usize;
    let mut chunk = Vec::with_capacity(COMPARISON_PAGE_ROWS as usize);
    while first < rows {
        chunk.extend(disputes.by_ref().take(COMPARISON_PAGE_ROWS as usize));
        require(!chunk.is_empty(), "retained page rows")?;
        let reply = encode_disputes(
            query.anchor,
            draw,
            pair,
            page.offset,
            first,
            &chunk,
            remaining,
            safety,
        )?;
        remaining -= reply.len();
        pages.push(reply);
        first += chunk.len() as u64;
        chunk.clear();
    }
    Ok(Some(pages))
}

#[allow(clippy::too_many_arguments)]
fn encode_disputes(
    block: Hash,
    draw: Hash,
    pair: [Hash; 2],
    offset: u64,
    first: u64,
    disputes: &[Dispute],
    limit: usize,
    safety: bool,
) -> Result<Vec<u8>> {
    let size = COMPARISON_PAGE_PREFIX as usize
        + disputes
            .iter()
            .map(|dispute| {
                2 + size_of::<Hash>()
                    + dispute.row.len()
                    + ListProof::MIN_ENCODED_LEN
                    + size_of_val(dispute.path.siblings())
            })
            .sum::<usize>();
    if size > limit {
        return Err(Failure::StagingCapacity("comparison page response bytes"));
    }
    let mut reply = Vec::with_capacity(size);
    (if safety { SAFETY_PAGE_VERSION } else { 2 }).encode(&mut reply);
    block.encode(&mut reply);
    draw.encode(&mut reply);
    pair[0].encode(&mut reply);
    pair[1].encode(&mut reply);
    offset.encode(&mut reply);
    first.encode(&mut reply);
    VarU64(disputes.len() as u64).encode(&mut reply);
    for dispute in disputes {
        (if safety {
            nacre_codec::exam::SAFETY_DISPUTE_VERSION
        } else {
            3
        })
        .encode(&mut reply);
        block.encode(&mut reply);
        reply.extend_from_slice(&dispute.row);
        dispute.path.encode(&mut reply);
    }
    debug_assert_eq!(reply.len(), size);
    Ok(reply)
}

#[cfg(test)]
#[test]
fn retained_safety_page_uses_wide_result_ids() {
    use nacre_codec::exam::{SAFETY_POLICY, TEXT_POLICY};

    // Each founding Pool policy at its own width: policy 3 has 1000 stored
    // and 1008 logical rows, policy 2 has 1544 and 1552.
    for policy in [TEXT_POLICY, SAFETY_POLICY] {
        retained_safety_page_at_policy_width(policy);
    }
}

#[cfg(test)]
fn retained_safety_page_at_policy_width(policy: u16) {
    use nacre_codec::{exam::SafetyDispute, merkle_root};
    use nacre_scorer::F;

    let stored = nacre_codec::exam::stored_rows(policy);
    let rows = nacre_codec::exam::rows(policy) as u64;
    let ordinals = vec![0; stored];
    let layout = RowLayout::safety(BlockVersion::Prepared, &ordinals).unwrap();
    let shape = ComparisonShape::safety_rows(rows, false, 2).unwrap();
    assert_eq!(shape.item_count(), 2 * rows);
    let draw = [1; 32];
    let models = [[2; 32], [3; 32], [4; 32]];
    let mut wire = VarU64(shape.item_count()).encode_to_vec();
    let mut ids = Vec::new();
    for index in 0..shape.item_count() {
        let (comparison, position) = shape.locate(index).unwrap();
        let kind = nacre_codec::exam::policy_stored_kind(policy, position)
            .unwrap_or(nacre_exam::safety::KIND);
        let checks: &[_] = match kind {
            9 | 15 => &[F],
            16 => &[F, F],
            _ => &[],
        };
        let history: &[_] = if kind >= 17 { &[17] } else { &[] };
        let start = wire.len();
        layout
            .write_row(
                &mut wire,
                comparison,
                position,
                [(0, checks); 2],
                [history; 2],
            )
            .unwrap();
        ids.push(nacre_codec::exam::safety_result_id(
            &wire[start..],
            draw,
            models[comparison as usize - 1],
            models[comparison as usize],
        ));
    }
    let mut header = super::super::archive::tests::header();
    header.item_count = shape.item_count();
    header.item_root = merkle_root(&ids);
    header.package_bytes = wire.len() as u64;
    let query = Find {
        request: 1,
        kind: 72,
        anchor: header.id(),
        key: [0; 32],
        index: rows - 2,
    };
    let source = || Source {
        wire: wire.as_slice(),
        length: wire.len() as u64,
        shape,
        layout,
        draw,
        models: &models,
        package: RetainedPackage::exact(wire.len() as u64),
    };
    let page = encode(query, &header, source(), 8_192).unwrap();
    assert_eq!(&page[..2], &SAFETY_PAGE_VERSION.to_le_bytes());
    assert_eq!(page[COMPARISON_PAGE_PREFIX as usize - 1], 2);
    let route = nacre_p2p::Route {
        genesis: header.genesis,
        net: nacre_p2p::Net {
            network: header.network,
            fork: header.fork,
        },
    };
    let inventory = |bytes: &[u8]| {
        let mut digest = nacre_p2p::gossip::transport_hasher(query.kind).unwrap();
        digest.update(bytes);
        nacre_p2p::Inv {
            net: route.net,
            kind: query.kind,
            id: digest.finalize(),
            length: bytes.len() as u64,
        }
    };
    let policy = nacre_p2p::gossip::WireProfile::Safety;
    inventory(&page)
        .check_historical_copy(route, route.net, policy, &page)
        .unwrap();
    query.check_proof_selector(policy, &page).unwrap();
    let single = Find {
        key: nacre_p2p::sample::SINGLE_ROW_KEY,
        ..query
    };
    assert!(single.check_proof_selector(policy, &page).is_err());
    let single_page = encode(single, &header, source(), 8_192).unwrap();
    inventory(&single_page)
        .check_historical_copy(route, route.net, policy, &single_page)
        .unwrap();
    single.check_proof_selector(policy, &single_page).unwrap();
    assert!(query.check_proof_selector(policy, &single_page).is_err());
    let resumed = Find {
        index: rows,
        ..query
    };
    let resumed_page = encode(resumed, &header, source(), 32_768).unwrap();
    resumed.check_proof_selector(policy, &resumed_page).unwrap();
    assert!(query.check_proof_selector(policy, &resumed_page).is_err());

    let mut reader = nacre_codec::Reader::new(&page[COMPARISON_PAGE_PREFIX as usize..]);
    for leaf in rows - 2..rows {
        let dispute = SafetyDispute::decode(&mut reader).unwrap();
        assert_eq!(dispute.item.position, leaf);
        assert!(dispute.path.verify(
            &ids[leaf as usize],
            &header.item_root,
            leaf,
            header.item_count,
            header.item_count,
        ));
    }
    assert_eq!(reader.remaining(), 0);
}
