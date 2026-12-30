//! Select the block and transaction grammar from the checked parent and the
//! scheduled outcome. The common header can identify a prospective migration
//! result, which replay must confirm from comparison 0.

use super::super::{
    Failure, Result, Rules, body, require,
    upgrade::{Prepared, Staged},
};
use super::row::ContextualBody;
use crate::{ActiveRules, BlockVersion, HeaderEnvelope};
use nacre_rules::{Transition, capacity::WireLimits};
use std::sync::Arc;

pub(in crate::node) struct DecodePath {
    pub active: ActiveRules,
    pub rules: Arc<Rules>,
    pub migration: bool,
}

impl DecodePath {
    pub fn select<D>(
        header: &HeaderEnvelope,
        predecessor: &ActiveRules,
        prior_rules: &Arc<Rules>,
        prepared: Option<&Prepared<D>>,
        fork: u32,
    ) -> Result<Self> {
        let migration = prepared.is_some_and(|p| p.comparison.is_some());
        let next = prepared.and_then(|p| p.successor.as_ref());
        let selected = if migration && header.fields().rules == predecessor.rules {
            None
        } else {
            next
        };
        let path = Self::for_outcome(predecessor, prior_rules, selected, fork, migration);
        let active = &path.active;
        if prepared.is_some() {
            let fields = header.fields();
            require(
                fields.rules == active.rules
                    && fields.parameters == active.parameters.hash()
                    && fields.pool == active.pool
                    && fields.guards == active.guards,
                "block domain",
            )?;
        }
        let version = BlockVersion::for_parameters(&active.parameters);
        version.check(header.version())?;
        if migration {
            // The predecessor comparison contract is common to both layouts.
            require(
                version == BlockVersion::for_parameters(&predecessor.parameters),
                "migration block version",
            )?;
        }
        Ok(path)
    }

    pub(in crate::node) fn for_outcome<D>(
        predecessor: &ActiveRules,
        prior_rules: &Arc<Rules>,
        selected: Option<&Staged<D>>,
        fork: u32,
        migration: bool,
    ) -> Self {
        let mut active = predecessor.clone();
        active.fork = fork;
        let mut rules = Arc::clone(prior_rules);
        if let Some(next) = selected {
            active.rules = next.definition.hash();
            active.pool = next.definition.pool;
            active.guards = next.definition.guards;
            active.parameters = next.rules.order.clone();
            rules = Arc::clone(&next.rules);
        }
        Self {
            active,
            rules,
            migration,
        }
    }

    pub fn confirm(
        &self,
        transition: Option<&Transition>,
        commitment: Option<nacre_codec::Hash>,
    ) -> Result<()> {
        require(
            commitment == transition.map(Transition::hash),
            "activation schedule",
        )?;
        require(
            transition.is_none_or(|t| t.rules == self.active.rules),
            "activation outcome rules",
        )
    }

    pub fn check_body_bounds(
        &self,
        raw: &[u8],
        header: &HeaderEnvelope,
        live: WireLimits,
    ) -> Result<()> {
        let fields = header.fields();
        fields.validate_common(&self.active.parameters, true)?;
        // Before the coverage option is decoded a BlockBody 8 may still
        // list a page, whose supplement adds one live PayloadBudget.
        let block = body::PackageLimits::preflight(live, header.version()).block(true);
        require(
            raw.len() as u128 <= live.body
                && u128::from(fields.package_bytes) + fields.encoded_len() as u128 <= block,
            "selected block bytes",
        )?;
        header.check_body_prefix(raw)?;
        Ok(())
    }

    /// Decode under the selected version. A rowless active body takes the
    /// existing zero-row path. An active landing or migration keeps its
    /// checked prefix and the borrowed final field: the caller opens the row
    /// cursor with the frozen schedule and the stored draw ordinals.
    pub fn decode_body<'a>(
        &self,
        raw: &'a [u8],
        header: &HeaderEnvelope,
        starts: &std::collections::BTreeMap<u64, nacre_rules::admission::RegistrationStart>,
        bounds: body::BodyBounds,
    ) -> Result<DecodedBody<'a>> {
        self.decode_rows(raw, header, starts, bounds, body::Rows::Full)
    }

    /// [`Self::decode_body`] for an 08 §6.5 sibling. A v6 sibling frames
    /// each row as the 05 kind at its position and leaves the history-ID
    /// range to the disputed row. An active body takes the same
    /// contextual path as a regular one.
    pub fn decode_sibling_body<'a>(
        &self,
        raw: &'a [u8],
        header: &HeaderEnvelope,
        starts: &std::collections::BTreeMap<u64, nacre_rules::admission::RegistrationStart>,
        bounds: body::BodyBounds,
    ) -> Result<DecodedBody<'a>> {
        self.decode_rows(raw, header, starts, bounds, body::Rows::Sibling)
    }

    fn decode_rows<'a>(
        &self,
        raw: &'a [u8],
        header: &HeaderEnvelope,
        starts: &std::collections::BTreeMap<u64, nacre_rules::admission::RegistrationStart>,
        bounds: body::BodyBounds,
        rows: body::Rows,
    ) -> Result<DecodedBody<'a>> {
        match header.version() {
            BlockVersion::Prepared | BlockVersion::Founding => Ok(DecodedBody::Framed(
                body::Body::read_rows(raw, header.fields(), &self.rules, starts, bounds, rows)?,
            )),
            BlockVersion::Active => {
                let framed = ContextualBody::read(raw, header, &self.rules, starts, bounds)?;
                if self.migration || framed.prefix.improvement.is_some() {
                    return Ok(DecodedBody::Contextual(framed));
                }
                framed.rows(None)?;
                let body::BodyPrefix {
                    registrations,
                    txs,
                    transition,
                    improvement,
                    coverage,
                } = framed.prefix;
                Ok(DecodedBody::Framed(body::Body {
                    registrations,
                    txs,
                    transition,
                    improvement,
                    items: Vec::new(),
                    item_wire_len: framed.item_bytes.len(),
                    coverage,
                }))
            }
        }
    }

    /// A body whose rows, if any, are stored items. The contextual row range
    /// of an active landing or migration is refused here.
    pub fn read_body<'a>(
        &self,
        raw: &'a [u8],
        header: &HeaderEnvelope,
        starts: &std::collections::BTreeMap<u64, nacre_rules::admission::RegistrationStart>,
        bounds: body::BodyBounds,
    ) -> Result<body::Body<'a>> {
        match self.decode_body(raw, header, starts, bounds)? {
            DecodedBody::Framed(body) => Ok(body),
            DecodedBody::Contextual(_) => Err(Failure::Unsupported),
        }
    }
}

/// A body decoded on the selected [`DecodePath`].
pub(in crate::node) enum DecodedBody<'a> {
    /// A v6 body, or an active body without rows.
    Framed(body::Body<'a>),
    /// An active body with rows: the checked prefix and the borrowed item
    /// range, read with `RowLayout::new(Active, schedule, ordinals)`.
    Contextual(ContextualBody<'a>),
}

pub(in crate::node) fn intersect_wire(left: WireLimits, right: WireLimits) -> WireLimits {
    WireLimits {
        body: left.body.min(right.body),
        block: left.block.min(right.block),
        payload: left.payload.min(right.payload),
    }
}

/// Preflight has established all three applicable layout/ceiling combinations.
/// Use the remaining work room for the prescribed migration comparison.
pub(in crate::node) struct MigrationPreflight {
    pub charge: nacre_store::Charge,
    pub one_unit: u128,
    pub forward_room: u128,
}

impl MigrationPreflight {
    /// Require M, the job with its candidate tail, within the one-unit
    /// budget and the forward room of every outcome. Returns the panel and
    /// position work billed as the migration panel. The tail is billed
    /// separately as executed tests.
    pub fn check(&self, job: nacre_rules::capacity::MigrationWork) -> Result<u128> {
        require(
            job.positions == self.charge.positions()?,
            "migration positions",
        )?;
        let m = job.total()?;
        require(m <= self.one_unit, "one-unit migration work")?;
        require(m <= self.forward_room, "forward capacity")?;
        Ok(nacre_rules::capacity::work_charge(
            &job.panels,
            job.positions,
        )?)
    }

    /// A job of two panels summing to `pair` without a candidate tail.
    #[cfg(test)]
    pub fn check_pair(&self, pair: u128) -> Result<u128> {
        self.check(nacre_rules::capacity::MigrationWork {
            positions: self.charge.positions()?,
            panels: [pair, 0],
            tail: 0,
        })
    }
}
