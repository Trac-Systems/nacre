//! Consensus terms for a sole edit priced at the next registration anchor.

use super::*;
use nacre_rules::capacity::{
    CapacityParameters, Exponents, WireLimits, safety_slot_bytes, slot_limit,
};

pub struct EditCapacityProjection {
    pub next: NextRegistration,
    pub scales: Exponents,
    pub coefficients: CapacityParameters,
    pub policy: u32,
    pub slots: u128,
    pub work: u128,
    pub promised: u128,
    pub historical_service: u128,
    pub historical_job: u128,
    pub wire: WireLimits,
    pub delay_segments: u64,
    pub comparison_rows: u64,
    pub comparison_bytes: u128,
    pub uncovered_tests: u64,
    pub demand: u64,
    pub author_award: u128,
}

impl<D> ReadPin<'_, D> {
    /// Resolve the next registration and landing allowances at P = A.
    pub fn edit_capacity_projection(&self) -> Result<EditCapacityProjection> {
        require(self.at() == self.published_head(), "capacity head")?;
        let next = self.next_registration()?;
        let parent = &self.entry.state;
        let rules = &parent.rules;
        let catalog = self.contributor_catalog();
        require(catalog.pins().pool == next.pool, "capacity pool")?;
        let policy = catalog.policy();
        let founding = next.wire.authority.safety;
        match (policy, founding, BlockVersion::for_terms(&rules.terms)) {
            (0, false, BlockVersion::Prepared) | (2 | 3, true, BlockVersion::Founding) => {}
            (1, _, _) => return Err(Failure::Unsupported),
            _ => return Err(Failure::Unverified),
        }
        let scales = parent.capacity.exponents();
        require(scales == next.start.frozen, "capacity exponents")?;
        let coefficients = rules.order.capacity();
        let price = parent.parent_delivery;
        let slots = slot_limit(
            coefficients.score_unit,
            scales.score,
            price.price().reserve()?,
            if founding {
                Some(safety_slot_bytes(next.wire.authority.reveal_bytes as u128)?)
            } else {
                None
            },
        )?;
        let work = self.next_score_budget()?;
        require(work == next.wire.edit.score_budget, "capacity score budget")?;
        let wire = self.order.ordinary_wire_limits()?;
        let safety = self.ledger().ledger().safety_terms();
        require(founding == safety.is_some(), "capacity safety profile")?;
        let author_award = self.ledger().next_author_award()?;
        let (rows, comparison_bytes, uncovered_tests) = if founding {
            (
                rules.order.safety_rows(),
                nacre_rules::capacity::SAFETY_PAIR_BYTES,
                rules.order.get("CoveragePage"),
            )
        } else {
            (
                crate::wire::ROWS_PER_COMPARISON,
                super::super::body::PAIR_BYTES,
                0,
            )
        };
        let comparison_rows = catalog.rows() as u64;
        require(comparison_rows == rows, "capacity comparison rows")?;
        Ok(EditCapacityProjection {
            promised: self
                .ledger()
                .ledger()
                .promised_bounty_work(next.trial.heights.a)?,
            slots: u128::from(slots),
            next,
            scales,
            coefficients,
            policy: u32::from(policy),
            work,
            historical_service: price.service,
            historical_job: self.forward_terms().standalone,
            wire,
            delay_segments: rules.order.get("Segments"),
            comparison_rows,
            comparison_bytes,
            uncovered_tests,
            demand: self.order.demand()?,
            author_award,
        })
    }
}
