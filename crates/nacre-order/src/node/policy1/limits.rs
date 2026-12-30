//! Policy-1 registration, landing and growth limits.

use nacre_codec::{Decode, Error};
use nacre_edit::Error as EditError;
use nacre_rules::{
    capacity::{
        Exponents, SLOT_BYTES, ScoreEnvelope, check_after_decay, forward_reserve, score_envelope,
    },
    outcome::{Price, Schedule},
    trials::RevealCore,
};
use nacre_store::{Config, Layout, Region, ShapeMap, Span};

use super::super::Rules;
use crate::BlockHeader;

const STORED_ROW_BYTES: u128 = 80_248;
const EDIT_BYTES: u128 = 76;
const DECLARATION_BYTES: u128 = 40;
// Filled Single(ML) authority: epoch, rule tag and key, proof count and witness.
const ML_KEY_BYTES: usize = 1 + 1952 + 32;
const ML_WITNESS_BYTES: usize = 1 + 3309 + 64;
const AUTHORITY_BYTES: u128 = (4 + 1 + ML_KEY_BYTES + 1 + ML_WITNESS_BYTES) as u128;
const COUNTED_AUTHORITY_BYTES: u128 = 2 + AUTHORITY_BYTES;
const COMMIT_BYTES: u128 = 244 + DECLARATION_BYTES + COUNTED_AUTHORITY_BYTES + 1;
const REVEAL_BYTES: u128 = RevealCore::BYTES as u128 + COUNTED_AUTHORITY_BYTES;

pub(in crate::node) fn envelope(
    rules: &Rules,
    schedule: &Schedule,
    parent: &Config,
    historical_service: u128,
    live: Exponents,
    effective: Exponents,
    promised: u128,
) -> Result<ScoreEnvelope, Error> {
    let price = price(rules, parent, effective)?;
    let reserve = price.panel(schedule)?;
    u64::try_from(reserve.comparison_bytes)
        .map_err(|_| Error::InvalidValue("scheduled comparison bytes"))?;
    let budgets = score_envelope(
        rules.order.capacity().score_unit,
        live,
        effective,
        price.base_panel(),
        historical_service,
        promised,
    )?;
    Ok(ScoreEnvelope {
        slots: price.slots(reserve)?,
        ..budgets
    })
}

fn price(rules: &Rules, config: &Config, effective: Exponents) -> Result<Price, Error> {
    Price::new(
        config,
        0,
        rules.order.value(6, "RevealBytes"),
        rules.order.capacity().score_unit,
        effective.score,
    )
}

pub(in crate::node) fn outcome_work(
    rules: &Rules,
    schedule: &Schedule,
    endpoint: &Config,
    effective: Exponents,
) -> Result<u128, Error> {
    let price = price(rules, endpoint, effective)?;
    Ok(price.panel(schedule)?.work - price.base_panel())
}

/// Check the result of one growth step on its shape map before touching weights.
/// Return its exact reserve so zero-bond admission can repeat the work test
/// under the one-unit ceiling even when a later operation shrinks the layout.
pub(in crate::node) fn check_growth(
    rules: &Rules,
    schedule: &Schedule,
    config: &Config,
    effective: Exponents,
    envelope: ScoreEnvelope,
    historical_service: u128,
) -> nacre_edit::Result<u128> {
    let price = price(rules, config, effective)?;
    let service = config.service_work().map_err(nacre_store::Error::from)?;
    let reserve = forward_reserve(price.panel(schedule)?.work, historical_service, service)?;
    if reserve > envelope.landing {
        return Err(EditError::Limit("scheduled forward score capacity"));
    }
    let layout = ShapeMap::new(config.clone())?;
    let shortest = shortest_field(&layout)?;
    check_recovery(rules, price.base_panel(), service, shortest)?;
    Ok(reserve)
}

pub(in crate::node) fn shortest_field(layout: &impl Layout) -> nacre_edit::Result<u128> {
    let mut shortest = None;
    for (ordinal, (_, geometry)) in layout.geometries().enumerate() {
        if geometry.shape().len() != 1 {
            continue;
        }
        let region = Region {
            tensor_id: ordinal as u64,
            slot: None,
            axes: vec![Span { lo: 0, hi: 1 }],
        };
        if region.resolve(layout).is_ok() {
            let bytes = 4 * geometry.chunk_elements(geometry.chunk_count() - 1)? as u128;
            shortest = Some(shortest.map_or(bytes, |current: u128| current.min(bytes)));
        }
    }
    shortest.ok_or(EditError::Invalid("no editable rank-one field"))
}

pub(in crate::node) fn check_recovery(
    rules: &Rules,
    small_panel: u128,
    service: u128,
    shortest: u128,
) -> nacre_edit::Result<()> {
    let one = Exponents::default();
    let capacity = rules.order.capacity();
    let edit = rules.scaled_limits(one);
    check_after_decay(
        capacity,
        nacre_rules::capacity::PanelPrice::plain(small_panel),
        nacre_rules::capacity::Maxima { service, job: 0 },
        shortest,
        edit.text_bytes,
    )?;
    let authority = rules.terms.authority_policy();
    let wire = capacity.wire_limits(one, []);
    let body = comparison_overhead(rules, crate::wire::ROWS_PER_COMPARISON)
        + REVEAL_BYTES
        + 56
        + STORED_ROW_BYTES;
    let header = BlockHeader::MAX_ENCODED_LEN as u128;
    if edit.declaration_bytes < DECLARATION_BYTES
        || edit.block_payload_bytes < EDIT_BYTES
        || edit.recipe_bytes < 47
        || edit.operations < 1
        || edit.uses < 1
        || capacity.registrations < 1
        || COMMIT_BYTES > rules.registrations.record_bytes
        || COMMIT_BYTES + 1 > rules.registrations.group_bytes
        || AUTHORITY_BYTES > authority.caps.authority_bytes as u128
        || ML_KEY_BYTES > authority.caps.key_bytes
        || ML_WITNESS_BYTES > authority.caps.sig_bytes
        || REVEAL_BYTES > authority.reveal_bytes as u128
        || comparison_overhead(rules, crate::wire::ROWS_PER_COMPARISON) > capacity.body_base
        || REVEAL_BYTES + 56 + STORED_ROW_BYTES > SLOT_BYTES
        || header > capacity.header_bytes
        || body > wire.body
        || header + body + EDIT_BYTES > wire.block
    {
        return Err(EditError::Limit("post-decay edit framing"));
    }
    Ok(())
}

/// Delay, Improvement fields and list counts that share BodyBase with the
/// basic body framing. A comparison's Reveal, 56-byte suffix and rows are
/// all charged separately to its slot.
pub(in crate::node) fn comparison_overhead(rules: &Rules, rows: u64) -> u128 {
    let ends = rules.order.get("Segments");
    let count_bytes = |n: u64| u128::from((u64::BITS - n.leading_zeros()).max(1).div_ceil(7));
    // Body version, empty registrations and Tx lists, two option tags,
    // 184 fixed Improvement bytes, DelayProof, registration root and count,
    // and the item list count.
    6 + 184 + 2 + count_bytes(ends) + 32 * u128::from(ends) + 32 + 1 + count_bytes(rows)
}

/// Exclude only the Improvement and item framing that is in BodyBase.
pub(in crate::node) fn one_unit_comparison_fits(
    rules: &Rules,
    rows: u64,
    encoded_improvement_and_items: usize,
) -> bool {
    let overhead = comparison_overhead(rules, rows) - 6;
    (encoded_improvement_and_items as u128)
        .checked_sub(overhead)
        .is_some_and(|comparison| comparison <= SLOT_BYTES)
}
