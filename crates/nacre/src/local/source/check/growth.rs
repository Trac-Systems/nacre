//! Arithmetic for reviewing a growth payload before signing.

use crate::local::Verification as Verify;
use nacre_rules::capacity::{Exponents, PanelPrice};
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
        (panel_before, price_after, service_after): (u128, PanelPrice, u128),
        charge: &ResourceCharge,
        terms: &Terms,
    ) -> Assessment<Self> {
        let panel_after = price_after.panel;
        let (post_decay_pair_work, post_decay_work) = post_decay(price_after, service_after)?;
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
            .ok_or_else(|| Verify::GrowthOrdinal.refuse())?;
        let subsidy = ledger
            .next_improvement_subsidy()
            .map_err(|_| Verify::Subsidy.refuse())?;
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

/// The post-decay pair and forward work of X on the shared endpoint price:
/// each panel includes 8 A(X) under the founding rules, and the forward sum
/// adds the 4 A(X) test reserve. The pair is two panels and one position,
/// before any uncovered test.
fn post_decay(price: PanelPrice, service: u128) -> Assessment<(u128, u128)> {
    let arithmetic = || Refusal::Invalid("post-decay work arithmetic");
    let work = price.forward(service, service).map_err(|_| arithmetic())?;
    let pair = price
        .panel
        .checked_mul(2)
        .and_then(|pair| pair.checked_add(POSITION_COST))
        .ok_or_else(arithmetic)?;
    Ok((pair, work))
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

#[cfg(test)]
mod tests {
    //! The local preview prices a grown layout as registration and landing
    //! do (16 Capacity, 06 Forward capacity). Layouts are the production
    //! founding layout with the stated dense widths.

    use nacre_model::{Config, FeedForward, Profile};
    use nacre_rules::{
        ParameterTable, SafetyMoney,
        capacity::{CapacityParameters, ForwardTerms, PanelPrice, endpoint_price},
    };
    use nacre_store::{Manifest, ShapeMap};

    use super::*;

    const T: u128 = 1_000_000_000_000;

    fn dense(width: usize) -> Config {
        let mut config = Manifest::genesis(Profile::Nacre).unwrap().config().clone();
        let FeedForward::Dense { width: current } = &mut config.layers[0].feed_forward else {
            panic!("dense layer");
        };
        *current = width;
        config
    }

    fn milli(work: u128) -> u128 {
        (work + T / 2000) / (T / 1000)
    }

    fn price(config: &Config) -> PanelPrice {
        endpoint_price(config, true).unwrap()
    }

    /// The production founding capacity, V and B at the launch parent.
    fn parent(score_budget: u128) -> (CapacityParameters, Limits, ForwardTerms) {
        let table = ParameterTable::founding(SafetyMoney::default()).unwrap();
        let launch = Manifest::genesis(Profile::Nacre).unwrap();
        let live = Limits {
            score_budget,
            historical_job_work: launch.config().service_work().unwrap(),
            ..Limits::default()
        };
        let forward = ForwardTerms {
            safety: true,
            standalone: price(launch.config()).single,
        };
        (CapacityParameters::from_table(&table), live, forward)
    }

    fn check(width: usize, score_budget: u128) -> Assessment<()> {
        let (capacity, live, forward) = parent(score_budget);
        check_grown_layout(
            &ShapeMap::new(dense(width)).unwrap(),
            capacity,
            &live,
            forward,
        )
    }

    #[test]
    fn local_check_refuses_the_221184_widening_that_landing_refuses() {
        let x = dense(221_184);
        let (_, live, _) = parent(720 * T);
        let v = live.historical_job_work;
        let stored = 2 * x.worst_panel_work().unwrap()
            + nacre_rules::capacity::POSITION_COST
            + v.max(x.service_work().unwrap());
        assert_eq!(milli(stored), 695_084);
        let full = price(&x).forward(v, x.service_work().unwrap()).unwrap();
        assert_eq!(milli(full), 742_884);
        assert_eq!(
            check(221_184, 720 * T),
            Err(Refusal::Invalid("forward service reserve"))
        );
    }

    #[test]
    fn an_idle_bounty_promise_does_not_block_the_208896_widening() {
        let x = dense(208_896);
        let (_, live, _) = parent(720 * T);
        let full = price(&x)
            .forward(live.historical_job_work, x.service_work().unwrap())
            .unwrap();
        assert_eq!(milli(full), 717_975);
        // The landing ceiling fits; the ceiling reduced by a 72T promise did not.
        assert_eq!(check(208_896, 720 * T), Ok(()));
        assert_eq!(
            check(208_896, 648 * T),
            Err(Refusal::Invalid("forward service reserve"))
        );
    }

    #[test]
    fn post_decay_pair_includes_eight_tests_per_panel() {
        let x = dense(16_384);
        let service = x.service_work().unwrap();
        let stored = 2 * x.worst_panel_work().unwrap() + nacre_rules::capacity::POSITION_COST;
        assert_eq!(milli(stored), 289_867);
        let (pair, work) = post_decay(price(&x), service).unwrap();
        assert_eq!(milli(pair), 306_202);
        assert_eq!(work, pair + 4 * price(&x).test + service);
    }
}
