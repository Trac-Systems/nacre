//! Active scored template production.

use super::{
    super::*,
    produce::{self, ComparisonEvent},
};
use crate::outcome_settlement::Statistic;
use nacre_rules::capacity::ScoreEnvelope;
use nacre_scorer::allowance::Cancellation;
use scoring::DrawJobs;

/// Score the pinned causal endpoints of a private prefix. The producer
/// spools its columns as unnamed files in `spool`, an existing directory that
/// must be private on Windows (12 §6).
pub(in crate::node) fn produce_active<D>(
    (env, spool): (&Environment, &std::path::Path),
    parent: &Snapshot<D>,
    jobs: &DrawJobs<D>,
    (commitment, models): (Hash, &[Manifest]),
    (effective, envelope): (Exponents, ScoreEnvelope),
    (positions, demand, progress): (u128, u64, Option<&scoring::RowProgress>),
    mut compared: impl FnMut(LandingDecision),
) -> Result<Option<produce::Produced>> {
    require(models.len() == 2, "comparison model count")?;
    let pins = models
        .iter()
        .map(|model| {
            let mut release = parent.release;
            release.point.model = model.model_hash();
            env.store
                .pin(&release, |_| Ok(()))
                .map_err(|error| env.store_error(error))
        })
        .collect::<Result<Vec<_>>>()?;
    let mut guards = Vec::new();
    let rules = &parent.rules.order;
    produce::produce_with_decisions(
        jobs,
        &pins,
        &produce::Terms {
            rules: &parent.rules,
            source: env.capacity_source.as_ref(),
            tokenizer: env.tokenizer.as_deref(),
            cancellation: &Cancellation::default(),
            scratch: spool,
            parent: parent.release.point.model,
            minimum: parent.ledger.state().minimum,
            demand,
            slots: envelope.slots,
            score_budget: envelope.landing.min(envelope.live),
            positions,
            effective,
            progress,
        },
        |_, event| match event {
            ComparisonEvent::Statistic(Statistic::StoredGuard {
                kind,
                column,
                sums: [baseline, child],
                passed,
            }) => {
                let rows = u64::from(nacre_exam::QUOTAS[kind]);
                let mut guard = items::GuardResult {
                    kind: kind as u8,
                    column: column as u8,
                    rows,
                    baseline,
                    child,
                    allowance: 0,
                    pass: passed,
                };
                guard.allowance = i128::from(rows) * rules.value(5, guard.margin_name()) as i128;
                guards.push(guard);
            }
            ComparisonEvent::Decided(binding, decision, tally) => {
                let measured = decision.measured;
                compared(LandingDecision {
                    commitment,
                    parent: parent.release.into(),
                    draw: binding.draw,
                    models: [binding.before, binding.after],
                    gain: measured.quality,
                    standard_error: measured.se,
                    floor: rules.value(6, "Floor"),
                    z_score: rules.value(6, "ZScore"),
                    required_gain: measured.threshold,
                    gain_pass: measured.quality_pass,
                    guards: std::mem::take(&mut guards),
                    guards_pass: measured.guards_pass,
                    credit: decision.price.credit,
                    credited_gain: decision.credited,
                    demand,
                    accepted_gain: decision.gain().filter(|&gain| gain >= demand),
                    tally,
                });
            }
            ComparisonEvent::Statistic(_) => {}
        },
    )
}
