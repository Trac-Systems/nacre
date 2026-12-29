//! Arithmetic for reviewing a growth payload before signing.

use nacre_rules::capacity::Exponents;
use nacre_store::Manifest;

use super::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Projection {
    load_before: u128,
    load_after: u128,
    panel_before: u128,
    panel_after: u128,
    service_after: u128,
    post_decay_pair_work: u128,
    post_decay_work: u128,
    post_decay_budget: u128,
    candidate_work: u128,
    candidate_fits_unit: bool,
    dense: Dense,
}

impl Projection {
    pub(super) fn new(
        before: &Manifest,
        after: &Manifest,
        (panel_before, panel_after, service_after): (u128, u128, u128),
        charge: &ResourceCharge,
        terms: &Terms,
    ) -> Assessment<Self> {
        let post_decay_work = forward_reserve(panel_after, service_after, service_after)
            .map_err(|_| Refusal::Invalid("post-decay work arithmetic"))?;
        let post_decay_pair_work = post_decay_work - service_after;
        let post_decay_budget = terms.capacity.score_unit.max(post_decay_work);
        let load = |manifest: &Manifest| {
            let stats = manifest.stats();
            // 03 charges the allocated cells and the canonical manifest once per endpoint.
            16_384 * stats.parameters + 4_096 * stats.encoded_bytes
        };
        let unit = terms.unit;
        let candidate_fits_unit = charge.cells <= unit.cells
            && charge.source_cells <= unit.cells
            && charge.structural_cells <= unit.structural_cells
            && charge.rank <= unit.rank
            && charge.operations <= unit.operations
            && charge.uses <= unit.uses
            && charge.declaration_bytes <= unit.declaration_bytes
            && charge.values <= unit.values
            && charge.positions <= unit.chunks.positions
            && charge.chunk_bytes <= unit.chunks.bytes
            && charge.products <= unit.block_products
            && charge.payload_bytes <= unit.block_payload_bytes;
        Ok(Self {
            load_before: load(before),
            load_after: load(after),
            panel_before,
            panel_after,
            service_after,
            post_decay_pair_work,
            post_decay_work,
            post_decay_budget,
            candidate_work: charge.work,
            candidate_fits_unit,
            dense: Dense::new(after, panel_after, post_decay_budget, terms)?,
        })
    }

    pub(super) fn value<D>(&self, head: &ReadPin<'_, D>, model: Hash, tips: u128) -> Result<Value> {
        let ledger = head.ledger();
        let ordinal = ledger
            .improvements()
            .checked_add(1)
            .ok_or(Code::Unverified)?;
        let subsidy = ledger
            .next_improvement_subsidy()
            .map_err(|_| Code::Unverified)?;
        let grant = head.mining_grant_parameters();
        let required = |tips| {
            grant
                .required(subsidy, tips)
                .map_err(|_| Code::InvalidArgument)
        };
        let dense = self.dense;
        let fields = [
            ("load_before", self.load_before),
            ("load_after", self.load_after),
            ("panel_before", self.panel_before),
            ("panel_after", self.panel_after),
            ("service_after", self.service_after),
            ("post_decay_pair_work", self.post_decay_pair_work),
            ("post_decay_work", self.post_decay_work),
            ("post_decay_budget", self.post_decay_budget),
            ("next_ordinal", ordinal.into()),
            ("next_subsidy", subsidy),
            ("proposed_tips", tips),
            ("grant_zero_tips", required(0)?),
            ("grant_proposed_tips", required(tips)?),
            ("candidate_work", self.candidate_work),
            ("unbonded_work_limit", grant.unbonded_budget),
            ("dense_cells", dense.cells),
            ("dense_payload_bytes", dense.payload_bytes),
            ("dense_positions", dense.positions),
            ("dense_position_bytes", dense.position_bytes),
            ("dense_operations", dense.operations),
            ("dense_declaration_bytes", dense.declaration_bytes),
            ("dense_work", dense.work),
            ("dense_score_exponent", dense.first.score.into()),
            ("dense_data_exponent", dense.first.data.into()),
            ("dense_position_exponent", dense.first.positions.into()),
            (
                "dense_registration_exponent",
                dense.first.registration.into(),
            ),
        ];
        let mut value: std::collections::BTreeMap<_, _> = fields
            .into_iter()
            .map(|(name, amount)| (name.into(), Value::String(amount.to_string())))
            .collect();
        value.extend([
            ("at".into(), branch::at_value(head.at())),
            (
                "model".into(),
                Value::String(blake3::Hash::from_bytes(model).to_hex().to_string()),
            ),
            ("arithmetic_only".into(), Value::Bool(true)),
            (
                "small_panel_keyless".into(),
                Value::Bool(
                    self.candidate_fits_unit && self.candidate_work <= grant.unbonded_budget,
                ),
            ),
            (
                "post_decay_small_panel_keyless".into(),
                Value::Bool(self.post_decay_pair_work <= grant.unbonded_budget),
            ),
        ]);
        Ok(Value::Object(value))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Dense {
    cells: u128,
    payload_bytes: u128,
    positions: u128,
    position_bytes: u128,
    operations: u128,
    declaration_bytes: u128,
    work: u128,
    first: Exponents,
}

impl Dense {
    fn new(after: &Manifest, panel: u128, floor: u128, terms: &Terms) -> Assessment<Self> {
        let stats = after.stats();
        let cells = stats.parameters;
        let positions = stats.chunk_references as u128;
        let position_bytes = 8 * cells; // Every old and new field once.
        let work = work_charge(&[panel, panel], positions)
            .map_err(|_| Refusal::Invalid("dense work arithmetic"))?;

        // One Replace per tensor, or per allocated router row. Include Slot,
        // axis and word count framing and a minimal 47-byte Script recipe.
        let (mut operations, mut replace, mut uses) = (0, 0, 0);
        for (name, geometry) in after.geometries() {
            let shape = geometry.shape();
            let router = name.ends_with(".mlp.gate.weight")
                || name.ends_with(".mlp.gate.e_score_correction_bias");
            let expert = name.contains(".mlp.experts.");
            let regions = if router { shape[0] as u128 } else { 1 };
            let region_bytes = 10 + 4 * u128::from(router || expert) + 8 * shape.len() as u128;
            operations += regions;
            replace += regions * (1 + region_bytes + var_bytes(geometry.elements() / regions));
            uses += regions * (9 + region_bytes);
        }
        let payload_bytes = 4 + var_bytes(operations) + replace + 4 * cells + 47;
        let declaration_bytes = 12 + var_bytes(operations) + uses;
        let unit = terms.unit;
        let capacity = terms.capacity;
        // 244 bytes for the v6 record around the declaration, plus a
        // counted Single(Hybrid) authority, no sponsor, and its group count.
        let commit_bytes = 244 + declaration_bytes + (2 + 4 + 1 + 1985 + 1 + 3374) + 1;
        let first = Exponents {
            score: if work <= floor {
                0
            } else {
                exponent(work, capacity.score_unit)
            },
            data: exponent(payload_bytes, unit.block_payload_bytes)
                .max(exponent(cells, unit.cells)),
            positions: exponent(positions, unit.chunks.positions)
                .max(exponent(position_bytes, unit.chunks.bytes)),
            registration: exponent(operations, unit.operations.min(unit.uses))
                .max(exponent(declaration_bytes, unit.declaration_bytes))
                .max(exponent(commit_bytes, terms.commit_unit))
                .max(exponent(commit_bytes + 1, capacity.registration_bytes)),
        };
        Ok(Self {
            cells,
            payload_bytes,
            positions,
            position_bytes,
            operations,
            declaration_bytes,
            work,
            first,
        })
    }
}

fn var_bytes(value: u128) -> u128 {
    (u128::BITS - value.leading_zeros())
        .max(1)
        .div_ceil(7)
        .into()
}

fn exponent(required: u128, unit: u128) -> u64 {
    (u128::BITS - required.div_ceil(unit).saturating_sub(1).leading_zeros()).into()
}
