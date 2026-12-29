//! Comparison membership on a retained, selected block.

use super::*;
use crate::node::body::{BodyBounds, Item};
use nacre_codec::{ListProof, VarU64};
use nacre_exam::{DRAW_BYTES, DRAW_ROWS, Draw, DrawKey};

const ROWS: u64 = DRAW_ROWS as u64;
const ITEM_PROOF_LIMIT: usize = 2_648;
const PROOF_PREFIX: usize = 2 + 4 * size_of::<Hash>() + 2;
const PROOF_LIMIT: usize = 4_194_304;

fn debit(work: &mut u128, demand: u128) -> Result<()> {
    *work = work
        .checked_sub(demand)
        .ok_or(Failure::StagingCapacity("comparison proof work"))?;
    Ok(())
}

fn draw_work() -> u128 {
    // At most two keyed picks per row, the full receipt hash, and a
    // per-row traversal charge. Debit before drawing or allocating its rows.
    DRAW_BYTES as u128 + u128::from(ROWS) * (2 * DrawKey::MIN_ENCODED_LEN as u128 + 1)
}

/// `draw_work` for a founding comparison of `rows` rows: policy 3 rebuilds
/// 1000 stored rows and a Draw 3 of `TEXT_DRAW_BYTES`; policy 2 keeps the
/// 1544-row charge.
fn safety_draw_work(rows: u64) -> u128 {
    let text = nacre_codec::exam::TEXT_POLICY;
    if usize::try_from(rows)
        .ok()
        .and_then(nacre_codec::exam::safety_policy_by_rows)
        == Some(text)
    {
        nacre_codec::exam::TEXT_DRAW_BYTES as u128
            + nacre_codec::exam::stored_rows(text) as u128
                * (2 * DrawKey::MIN_ENCODED_LEN as u128 + 1)
    } else {
        draw_work()
    }
}

fn bounds(count: u64, offset: u64) -> Result<std::ops::Range<usize>> {
    rows_of(ROWS, count, offset)
}

/// The leaves of comparison `offset` in a list of `rows`-row comparisons.
fn rows_of(rows: u64, count: u64, offset: u64) -> Result<std::ops::Range<usize>> {
    if !count.is_multiple_of(rows) {
        return Err(Failure::Invalid("comparison item count"));
    }
    let first = offset.checked_mul(rows).ok_or(crate::ARITHMETIC)?;
    let end = first.checked_add(rows).ok_or(crate::ARITHMETIC)?;
    if end > count {
        return Err(Failure::NotFound);
    }
    Ok(usize::try_from(first).map_err(|_| crate::ARITHMETIC)?
        ..usize::try_from(end).map_err(|_| crate::ARITHMETIC)?)
}

fn siblings(mut index: u64, mut width: u64) -> usize {
    let mut total = 0;
    while width > 1 {
        total += usize::from((index ^ 1) < width);
        width = width.div_ceil(2);
        index /= 2;
    }
    total
}

fn score_bytes(item: &Item) -> usize {
    Item::MIN_ENCODED_LEN
        + size_of::<u64>()
            * (item.baseline.checks.as_slice().len() + item.child.checks.as_slice().len())
        + item.histories.as_ref().map_or(0, |histories| {
            2 + size_of::<u32>() * (histories[0].as_slice().len() + histories[1].as_slice().len())
        })
}

/// One globally indexed item and the resources needed to write its proof.
pub struct ItemProof<'a> {
    panel: &'a Panel,
    header: &'a BlockHeader,
    index: usize,
    length: usize,
    scratch: u128,
}

impl ItemProof<'_> {
    pub fn length(&self) -> usize {
        self.length
    }

    pub fn scratch_bytes(&self) -> u128 {
        self.scratch
    }

    pub fn encode(&self, work: &mut u128, scratch_bytes: u128) -> Result<Vec<u8>> {
        if self.scratch > scratch_bytes {
            return Err(Failure::StagingCapacity("item proof scratch bytes"));
        }
        let leaves = u128::from(self.header.item_count);
        debit(work, 32 * leaves + 64 * (leaves - 1) + self.length as u128)?;
        let bytes = self.panel.proof(self.header.id(), self.index)?;
        require(bytes.len() == self.length, "item proof response length")?;
        Ok(bytes)
    }
}

/// A checked row against the retained state of both historical endpoints.
/// Checking it borrows the node and leaves the filing journal untouched.
pub struct ItemCheck<'a> {
    panel: &'a Panel,
    env: &'a Environment,
    index: usize,
}

impl ItemCheck<'_> {
    pub fn verify(&self, side: ScoreSide) -> Result<bool> {
        self.panel.check_endpoint(self.index, side, self.env)
    }
}

/// Historical inputs for a single comparison. The panel remains borrowed
/// from the selected entry for the lifetime of this read.
pub struct Comparison<'a> {
    panel: &'a Panel,
    block: Hash,
    count: u64,
    range: std::ops::Range<usize>,
    binding: [Hash; 5],
    migration: bool,
    entries: Vec<(u8, u32)>,
    /// The checked endpoint chain of every comparison of a founding block,
    /// which ComparisonProof 3 rows bind by their flat leaf.
    endpoints: Option<Vec<Hash>>,
}

impl<S: CatalogSource, D: Clone> Coordinator<S, D> {
    /// Resolve a comparison's mined ID on the selected checked branch.
    pub fn read_comparison_block(&self, block: Hash) -> Result<ReadPin<'_, D>> {
        self.read_block(Some(block))
    }

    /// Authenticate a full row proof against its exact selected snapshot
    /// and charge the work for both endpoint checks before dispatch.
    pub fn check_retained_item(
        &self,
        snapshot: BranchSnapshot,
        at: At,
        index: u64,
        bytes: &[u8],
        work: &mut u128,
    ) -> Result<ItemCheck<'_>> {
        let pin = self.read_on(snapshot, Select::At(at))?;
        let item = pin.item_proof(index)?;
        require(bytes.len() == item.length, "item proof response length")?;
        debit(
            work,
            bytes.len() as u128 + 64 * siblings(index, item.header.item_count) as u128,
        )?;
        require(
            item.panel.authenticate(item.header, bytes)? == item.index,
            "item proof selection",
        )?;
        debit(work, item.panel.pair_work(item.index)?)?;
        Ok(ItemCheck {
            panel: item.panel,
            env: &self.env,
            index: item.index,
        })
    }
}

impl<'a, D> ReadPin<'a, D> {
    pub fn item_proof(&self, index: u64) -> Result<ItemProof<'a>> {
        let entry = self.entry;
        let header = entry.header()?;
        let index = usize::try_from(index).map_err(|_| Failure::NotFound)?;
        let panel = entry.panel.as_ref().ok_or(Failure::NotFound)?;
        let item = panel.items.get(index).ok_or(Failure::NotFound)?;
        let depth = u64::BITS - (header.item_count - 1).leading_zeros();
        let row = score_bytes(item);
        let length = 2
            + size_of::<Hash>()
            + row
            + ListProof::MIN_ENCODED_LEN
            + size_of::<Hash>() * siblings(index as u64, header.item_count);
        require(length <= ITEM_PROOF_LIMIT, "item proof length")?;
        let leaves = u128::from(header.item_count);
        let scratch = (leaves + leaves.div_ceil(2) + u128::from(depth.next_power_of_two()))
            * size_of::<Hash>() as u128;
        Ok(ItemProof {
            panel,
            header,
            index,
            length,
            scratch,
        })
    }

    /// Resolve the draw using the historical rules and View used at replay.
    /// No source fetch or endpoint execution is needed.
    pub fn comparison(&self, offset: u64, work: &mut u128) -> Result<Comparison<'_>> {
        if self.block_version() == BlockVersion::Founding {
            return self.safety_comparison(offset, work);
        }
        let block = self.entry.block.as_ref().ok_or(Failure::NotFound)?;
        let header = block.header();
        let range = bounds(header.item_count, offset)?;
        let panel = self.entry.panel.as_ref().ok_or(Failure::MissingData)?;
        let migration = block.scheduled_transition();
        require(
            !migration || header.item_count == ROWS,
            "migration comparison count",
        )?;
        let pair = range.start / DRAW_ROWS;
        require(
            panel.items.len() as u64 == header.item_count
                && panel.models.len() == panel.items.len() / DRAW_ROWS + 1,
            "retained comparison shape",
        )?;
        let parent_height = header.height.checked_sub(1).ok_or(crate::ARITHMETIC)?;
        let parent = &self.entry_at(parent_height)?.state;
        require(
            parent.release.block_id == header.parent && block.id() == self.at().block_id,
            "comparison block",
        )?;
        let rules = self
            .order
            .block(parent_height)
            .map_or(self.genesis.rules, |b| b.header().rules);
        let before = panel.models[pair].model_hash();
        let after = panel.models[pair + 1].model_hash();
        require(
            panel.models[0].model_hash() == parent.release.point.model
                && (migration
                    || panel
                        .models
                        .last()
                        .is_some_and(|model| model.model_hash() == header.model)),
            "comparison endpoints",
        )?;

        let (draw, draw_id) = if migration {
            let due = parent
                .upgrades
                .due(header.height)
                .ok_or(Failure::MissingData)?;
            let mut raw = 1u16.encode_to_vec();
            header.network.encode(&mut raw);
            header.fork.encode(&mut raw);
            due.row.id.encode(&mut raw);
            header.parent.encode(&mut raw);
            debit(work, raw.len() as u128 + draw_work())?;
            let draw = parent
                .exams
                .active()
                .migration_draw(h(HashContext::MigrationDraw, &raw))?;
            let id = draw.hash();
            (draw, id)
        } else {
            require(header.rules == rules, "comparison historical rules")?;
            self.regular_comparison_draw(header, parent, panel, work)?
        };
        let entries = draw
            .items()
            .iter()
            .map(|item| (item.row.kind, item.ordinal))
            .collect();
        let comparison = if migration { 0 } else { pair + 1 };
        for (position, item) in panel.items[range.clone()].iter().enumerate() {
            item.validate(&draw, comparison, position)?;
        }
        Ok(Comparison {
            panel,
            block: block.id(),
            count: header.item_count,
            range,
            binding: [rules, draw.pool(), draw_id, before, after],
            migration,
            entries,
            endpoints: None,
        })
    }

    /// A founding comparison of the Pool policy's rows, 1552 under policy 2
    /// and 1008 under policy 3 (16 Rows and evidence): the draw
    /// replay checked, rebuilt by the retained row context from the
    /// founding start's View and seed without a Plan, or the safety
    /// migration draw from the predecessor base, with the endpoint chain.
    fn safety_comparison(&self, offset: u64, work: &mut u128) -> Result<Comparison<'_>> {
        let block = self.entry.block.as_ref().ok_or(Failure::NotFound)?;
        let header = block.header();
        let panel = self.entry.panel.as_ref().ok_or(Failure::MissingData)?;
        require(panel.is_safety(), "founding comparison context")?;
        let rows = panel.rows_per_comparison();
        let range = rows_of(rows, header.item_count, offset)?;
        let migration = block.scheduled_transition();
        require(
            !migration || header.item_count == rows,
            "migration comparison count",
        )?;
        require(
            panel.items.len() as u64 == header.item_count
                && panel.models.len() as u64 == header.item_count / rows + 1,
            "retained comparison shape",
        )?;
        let parent_height = header.height.checked_sub(1).ok_or(crate::ARITHMETIC)?;
        let rules = self
            .order
            .block(parent_height)
            .map_or(self.genesis.rules, |b| b.header().rules);
        // The body prefix read and the draw rebuilt from its View and seed.
        debit(
            work,
            safety_draw_work(rows)
                + nacre_exam::View::MAX_ENCODED_LEN as u128
                + (archive::RECORD_BUFFER_BYTES + BlockHeader::MAX_ENCODED_LEN) as u128,
        )?;
        let (draw, pool, entries, endpoints) = self.with_exam_body_stream(
            (2 * policy1::page::MAX_ROW + 128 * 1024) as u128,
            |_, context, _, _| {
                require(
                    context.version == BlockVersion::Founding && context.shape.is_safety(),
                    "founding comparison context",
                )?;
                Ok((
                    context.draw,
                    context.pool,
                    context.entries.clone(),
                    context.models.clone(),
                ))
            },
        )?;
        require(
            endpoints.len() == panel.models.len()
                && endpoints
                    .iter()
                    .zip(&panel.models)
                    .all(|(id, model)| *id == model.model_hash()),
            "comparison endpoints",
        )?;
        let pair = range.start / rows as usize;
        for (position, item) in panel.items[range.clone()].iter().enumerate() {
            if let Some(&entry) = entries.get(position) {
                require((item.kind, item.ordinal) == entry, "comparison draw row")?;
            }
        }
        Ok(Comparison {
            panel,
            block: block.id(),
            count: header.item_count,
            range,
            binding: [rules, pool, draw, endpoints[pair], endpoints[pair + 1]],
            migration,
            entries,
            endpoints: Some(endpoints),
        })
    }

    fn regular_comparison_draw(
        &self,
        header: &BlockHeader,
        parent: &Snapshot<D>,
        panel: &Panel,
        work: &mut u128,
    ) -> Result<(Draw<D>, Hash)> {
        let height = header.height - 1;
        let rules = &parent.rules;
        let last_transition = self.order.last_transition_at(height);
        let due = rules
            .order
            .trials()
            .due_with_maturity(
                header.height,
                last_transition,
                rules.order.value(7, "Maturity") as u64,
            )
            .map_err(|_| Failure::Invalid("comparison landing schedule"))?
            .ok_or(Failure::MissingData)?;
        let (trial, _) = self.order.start_trial_at(due.start, height)?;
        let view = parent
            .trial_exams
            .get(&due.start)
            .and_then(|history| history.view(exam_trial(trial)))
            .ok_or(Failure::MissingData)?;
        let id = self.at().block_id;
        let record = self.inputs.record(&id).ok_or(Failure::MissingData)?;
        let body_bytes = u128::from(record.body_bytes);
        // The body-only reader streams the rest of the record into its digest.
        // Include both the retained body check and the decoder's body check.
        let record_bytes = u128::from(record.bytes);
        self.admit_exam_read(
            body_bytes * 8
                + (archive::RECORD_BUFFER_BYTES + 2 * BlockHeader::MAX_ENCODED_LEN) as u128,
        )?;
        debit(work, 2 * (record_bytes + body_bytes))?;
        let raw = self.inputs.load_body(&id)?;
        let starts: BTreeMap<_, _> = rules
            .order
            .trials()
            .registering_starts(header.height, last_transition)
            .map_err(|_| Failure::Invalid("comparison registration schedule"))?
            .into_iter()
            .flatten()
            .map(|start| {
                self.order
                    .start_trial_at(start, height)
                    .map(|(_, terms)| (start, terms))
            })
            .collect::<std::result::Result<_, _>>()?;
        let budget = self.entry.state.budget();
        require(budget.frozen.is_some(), "comparison landing limits")?;
        let wire = |effective| {
            rules.order.capacity().wire_limits(
                effective,
                starts.values().map(|start| start.frozen.registration),
            )
        };
        // Replay already authenticated the delay, block ID and registrations
        // under these predecessor limits. Reuse its body decoder to recover
        // the checked seed from those same retained bytes.
        let body = Body::read_with_bounds(
            &raw,
            header,
            rules,
            &starts,
            BodyBounds {
                live: wire(budget.live),
                landing: Some(wire(budget.effective)),
                max_edits: budget.slots,
                migration: false,
            },
        )?;
        let improvement = body.improvement.ok_or(Failure::MissingData)?;
        require(
            improvement.trial.anchor == trial.anchor
                && improvement.trial.start == due.start
                && improvement.trial.trial == trial.heights.j
                && improvement.trial.draw_height == trial.heights.s
                && self.order.id_at(trial.heights.s) == Some(improvement.trial.draw_block)
                && improvement.edits.len() + 1 == panel.models.len()
                && improvement
                    .edits
                    .iter()
                    .zip(&panel.models[1..])
                    .all(|(edit, model)| edit.after == model.model_hash()),
            "comparison historical landing",
        )?;
        debit(
            work,
            draw_work() + nacre_exam::View::MAX_ENCODED_LEN as u128,
        )?;
        let draw = view.draw(improvement.trial.seed)?;
        let id = draw.hash();
        require(
            improvement.view == draw.pool() && improvement.draw == id,
            "comparison historical draw",
        )?;
        Ok((draw, id))
    }
}

impl Comparison<'_> {
    /// Predecessor rules, View (predecessor base for migration), draw,
    /// baseline model and child model, in that order.
    pub fn binding(&self) -> [Hash; 5] {
        self.binding
    }

    pub fn migration(&self) -> bool {
        self.migration
    }

    pub fn entries(&self) -> &[(u8, u32)] {
        &self.entries
    }

    /// The checked context a requester verifies a founding ComparisonProof 3
    /// page or single row against. None for a prepared comparison.
    pub fn safety_context(&self) -> Option<nacre_p2p::sample::SafetyComparisonContext<'_>> {
        Some(nacre_p2p::sample::SafetyComparisonContext {
            block: self.block,
            draw: self.binding[2],
            stored: &self.entries,
            endpoints: self.endpoints.as_deref()?,
            measured_migration: self.migration,
        })
    }

    /// Plan the complete response before the caller reserves its buffer.
    /// Founding rows are paged by the archive scan instead.
    pub fn plan(&self, work: &mut u128, scratch_bytes: u128) -> Result<Proof<'_, '_>> {
        require(self.endpoints.is_none(), "prepared comparison proof")?;
        debit(work, u128::from(ROWS) * u128::from(self.count.ilog2() + 1))?;
        let (length, widest_row) = self.range.clone().try_fold(
            (PROOF_PREFIX, 0),
            |(total, widest), index| -> Result<_> {
                let row = 2
                    + size_of::<Hash>()
                    + score_bytes(&self.panel.items[index])
                    + ListProof::MIN_ENCODED_LEN
                    + size_of::<Hash>() * siblings(index as u64, self.count);
                require(row <= ITEM_PROOF_LIMIT, "comparison row proof length")?;
                let total = total.checked_add(row).ok_or(crate::ARITHMETIC)?;
                Ok((total, widest.max(row)))
            },
        )?;
        require(length <= PROOF_LIMIT, "comparison proof length")?;
        // ListProof::build holds the current and next levels and grows a
        // sibling vector. The item writer grows one temporary row buffer.
        let leaves = u128::from(self.count);
        let widest = leaves + leaves.div_ceil(2);
        let depth = u64::BITS - (self.count - 1).leading_zeros();
        let scratch = widest * size_of::<Hash>() as u128
            + 2 * widest_row as u128
            + u128::from(depth.next_power_of_two()) * size_of::<Hash>() as u128;
        if scratch > scratch_bytes {
            return Err(Failure::StagingCapacity("comparison proof scratch bytes"));
        }
        // Every call hashes the full set of leaves and count−1 pairs.
        // Include the row encoding, copying, and inventory hash.
        let construction =
            u128::from(ROWS) * (32 * leaves + 64 * (leaves - 1)) + 3 * length as u128;
        Ok(Proof {
            comparison: self,
            length,
            construction,
            scratch,
        })
    }
}

/// A sized proof with the work and scratch required by the existing writer.
pub struct Proof<'a, 'panel> {
    comparison: &'a Comparison<'panel>,
    length: usize,
    construction: u128,
    scratch: u128,
}

impl Proof<'_, '_> {
    pub fn length(&self) -> usize {
        self.length
    }

    pub fn scratch_bytes(&self) -> u128 {
        self.scratch
    }

    pub fn encode(self, work: &mut u128) -> Result<Vec<u8>> {
        debit(work, self.construction)?;
        let comparison = self.comparison;
        let length = self.length;
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(length)
            .map_err(|_| Failure::StagingCapacity("comparison response allocation"))?;
        1u16.encode(&mut bytes);
        comparison.block.encode(&mut bytes);
        for hash in &comparison.binding[2..] {
            hash.encode(&mut bytes);
        }
        VarU64(ROWS).encode(&mut bytes);
        for index in comparison.range.clone() {
            bytes.extend_from_slice(&comparison.panel.proof(comparison.block, index)?);
        }
        require(bytes.len() == length, "comparison encoded length")?;
        Ok(bytes)
    }
}

#[cfg(test)]
#[test]
fn founding_draw_work_follows_the_pool_policy() {
    let per_row = 2 * DrawKey::MIN_ENCODED_LEN as u128 + 1;
    // Policy 2 keeps the 1544-row charge; policy 3 charges its own draw.
    assert_eq!(safety_draw_work(1552), draw_work());
    assert_eq!(draw_work(), 112_780 + 1544 * per_row);
    assert_eq!(safety_draw_work(1008), 73_071 + 1000 * per_row);
    assert!(safety_draw_work(1008) < draw_work());
}
