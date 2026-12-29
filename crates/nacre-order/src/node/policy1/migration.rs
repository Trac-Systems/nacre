//! The predecessor's stored-only migration draw and active comparison 0.

use nacre_codec::{Decode, Encode, Hash, HashContext, Hasher, List, ListProof, Reader, h};
use nacre_exam::{Catalog, DRAW_ROWS, Draw};

use super::row::{ContextualBody, ItemRow, ItemRows, RowLayout};
use crate::{
    BlockHeader, BlockVersion, ComparisonShape,
    node::{
        Failure, Net, Result,
        body::{Body, Item, Score},
        require,
    },
};

pub(in crate::node) fn draw<D>(
    base: &Catalog<D>,
    net: Net,
    proposal: Hash,
    parent: Hash,
) -> Result<Draw<D>> {
    let mut raw = 1u16.encode_to_vec();
    net.network_id().encode(&mut raw);
    net.fork_id().encode(&mut raw);
    proposal.encode(&mut raw);
    parent.encode(&mut raw);
    Ok(base.migration_draw(h(HashContext::MigrationDraw, &raw))?)
}

pub(in crate::node) enum Rows<'a> {
    Prepared(&'a mut Vec<Item>),
    Wide(&'a [u8], &'a crate::HeaderEnvelope),
}

/// Keep package verification shared with the historical path while giving
/// activation the original active item-list bytes.
pub(in crate::node) fn split_body(body: ContextualBody<'_>) -> (Body<'_>, &[u8]) {
    let prefix = body.prefix;
    (
        Body {
            registrations: prefix.registrations,
            txs: prefix.txs,
            transition: prefix.transition,
            improvement: prefix.improvement,
            items: Vec::new(),
            item_wire_len: body.item_bytes.len(),
            coverage: prefix.coverage,
        },
        body.item_bytes,
    )
}

/// Open the same cursor used by active landings and retained proofs. The
/// fixed stored comparison can use the existing stored jobs and replay panel.
pub(in crate::node) fn read<D>(
    raw: &[u8],
    draw: &Draw<D>,
    [before, after]: [Hash; 2],
    header: &BlockHeader,
) -> Result<(Vec<Item>, Vec<Hash>)> {
    let schedule = draw
        .schedule()
        .ok_or(Failure::Invalid("active migration draw"))?;
    require(
        schedule.bands().is_empty()
            && draw
                .plan()
                .is_some_and(|plan| plan.scale() == 0 && plan.levels().iter().all(|&d| d == 0)),
        "active migration plan",
    )?;
    let ordinals: Vec<_> = draw.items().iter().map(|item| item.ordinal).collect();
    let layout = RowLayout::new(BlockVersion::Active, Some(schedule), &ordinals)?;
    let rows = ItemRows::new(
        raw,
        header.item_count,
        ComparisonShape::migration(),
        Some(layout),
    )?;
    let mut result = Hasher::new(HashContext::ExamResult);
    result.update(&3u16.to_le_bytes());
    result.update(&draw.hash());
    result.update(&before);
    result.update(&after);
    let mut items = Vec::with_capacity(DRAW_ROWS);
    let mut ids = Vec::with_capacity(DRAW_ROWS);
    for row in rows {
        let row = row?;
        let mut digest = result.clone();
        digest.update(row.raw);
        ids.push(digest.finalize());
        items.push(stored_item(row)?);
    }
    require(
        nacre_codec::merkle_root(&ids) == header.item_root,
        "migration item root",
    )?;
    Ok((items, ids))
}

fn stored_item(row: ItemRow<'_>) -> Result<Item> {
    let score = |score: super::row::ScoreRow<'_>| -> Result<Score> {
        Ok(Score {
            value: score.value,
            checks: List::new(score.checks().collect())?,
        })
    };
    let histories = if row.kind >= 17 {
        let [before, after] = row.histories;
        Some([
            List::new(before.tokens().collect())?,
            List::new(after.tokens().collect())?,
        ])
    } else {
        None
    };
    Ok(Item {
        comparison: row.comparison,
        position: u16::try_from(row.position).map_err(|_| crate::ARITHMETIC)?,
        kind: row.kind,
        ordinal: row.ordinal,
        baseline: score(row.scores[0])?,
        child: score(row.scores[1])?,
        histories,
    })
}

/// The stored row fields have the same encoding after the position. Only
/// the position widens on the active wire.
pub(in crate::node) fn encode_item(item: &Item, out: &mut Vec<u8>) {
    let start = out.len();
    item.encode(out);
    out.splice(
        start + 8..start + 10,
        u64::from(item.position).to_le_bytes(),
    );
}

pub(in crate::node) fn authenticate(
    header: &BlockHeader,
    proof: &[u8],
    items: &[Item],
    ids: &[Hash],
) -> Result<usize> {
    require(proof.len() <= 2654, "proof length")?;
    let mut reader = Reader::new(proof);
    crate::require_version(&mut reader, 3)?;
    require(
        Hash::decode(&mut reader)? == header.id_for(BlockVersion::Active),
        "proof target",
    )?;
    let mut coords = Reader::new(reader.remaining_bytes());
    let shape = ComparisonShape::migration();
    let index = shape.index(u64::decode(&mut coords)?, u64::decode(&mut coords)?)?;
    let offset = index as usize;
    let item = items.get(offset).ok_or(Failure::Invalid("item proof"))?;
    let mut expected = Vec::new();
    encode_item(item, &mut expected);
    require(reader.take(expected.len())? == expected, "item proof")?;
    let path = ListProof::decode_exact(reader.remaining_bytes())?;
    super::proof::check_path(&path, &ids[offset], header, index)?;
    Ok(offset)
}

pub(in crate::node) fn passes(d: i128, se: u128, guards_pass: bool) -> bool {
    guards_pass
        && u128::try_from(d).is_ok_and(|d| se.checked_mul(8).is_some_and(|minimum| d >= minimum))
}
