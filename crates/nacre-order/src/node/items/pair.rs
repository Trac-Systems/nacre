//! Pre-settlement decisions over complete regular CPU columns.
use super::*;
use crate::node::policy1::admit::{self, Credited, Measured, Refusal};
use nacre_codec::List;
use nacre_edit::EditPrice;
use scoring::{DrawJobs, ScoredColumn};

#[derive(Debug, PartialEq, Eq)]
pub(in crate::node) struct PairDecision {
    pub quality: i64,
    pub se: u64,
    pub guards_pass: bool,
    pub quality_pass: bool,
    pub credit: u64,
    pub qualifying_gain: Option<u64>,
}

pub(in crate::node) struct AcceptedPairs {
    pub rows: Vec<Item>,
    pub ids: Vec<Hash>,
    pub root: Hash,
    pub gain: u64,
    pub minimum: u128,
}

pub(in crate::node) struct Comparison {
    pub decisions: Vec<PairDecision>,
    /// The statistics and credited gain behind each decision, in order.
    pub details: Vec<PairDetail>,
    pub draw: Hash,
    pub demand: u64,
    pub accepted: Option<AcceptedPairs>,
}

/// What `evaluate` measured for one pair, as it decided.
#[derive(Debug, PartialEq, Eq)]
pub(in crate::node) struct PairDetail {
    pub statistics: PairedStatistics,
    /// G = D + C, computed only once the guards, sign and size rules hold.
    pub credited: Option<u64>,
    pub floor: u128,
    pub z_score: u128,
    /// Floor + ZScore x se.
    pub required: u128,
}

#[derive(Debug, PartialEq, Eq)]
pub(in crate::node) struct AcceptedGain {
    pub gain: u64,
    pub minimum: u128,
}

/// Derive the active claim only after the complete paired measurement,
/// through the one credited decision on the preceding record: S and
/// the record low the previous accepted comparison left, and S′.
pub(in crate::node) fn active_claim(
    stats: &crate::outcome_settlement::PairedStatistics,
    sizes: [u128; 2],
    minimum: u128,
    params: &OrderParameters,
    compared: impl FnOnce(admit::Decision),
) -> Result<Option<(crate::outcome_settlement::Claim, u128)>> {
    let price = EditPrice::new(
        sizes[0],
        minimum,
        sizes[1],
        params.value(4, "CellsPerTick"),
        params.growth(),
    )?;
    let decision = admit::decide(Measured::policy1(stats), price.into());
    if decision.refusal == Some(Refusal::GainWidth) {
        return Err(nacre_edit::Error::Limit("credited gain").into());
    }
    compared(decision);
    let Some(gain) = decision.gain() else {
        return Ok(None);
    };
    Ok(Some((
        crate::outcome_settlement::Claim {
            after: stats.binding.after,
            quality: stats.quality,
            credit: decision.price.credit,
            gain,
        },
        price.next().1,
    )))
}

/// Models must be the manifest sequence from the selected private edit prefix,
/// beginning at the live parent's model.
pub(in crate::node) fn compare<D>(
    jobs: &DrawJobs<D>,
    models: &[Manifest],
    columns: &[ScoredColumn],
    parent: &Snapshot<D>,
    order: &BlockHistory,
    tokenizer: Option<&Tokenizer>,
) -> Result<Comparison> {
    compare_with_demand(jobs, models, columns, parent, order, tokenizer, None)
}

/// As [`compare`], with the demand the landing parent will have. A local
/// dry run before the landing parent supplies it. `None` reads the parent.
pub(in crate::node) fn compare_with_demand<D>(
    jobs: &DrawJobs<D>,
    models: &[Manifest],
    columns: &[ScoredColumn],
    parent: &Snapshot<D>,
    order: &BlockHistory,
    tokenizer: Option<&Tokenizer>,
    demand: Option<u64>,
) -> Result<Comparison> {
    compare_mode(
        jobs, models, columns, parent, order, tokenizer, demand, false,
    )
}

/// A founding standalone repair: one comparison numbered 1 with all rows.
/// It requires all old guards and graded margins, the fresh vetoes, D≥0
/// and a changed manifest. Strict shrink, positive credit, quality_pass,
/// the floor and block demand are waived; the claim has zero credit and
/// gain (16 Edit and repair acceptance).
pub(in crate::node) fn compare_repair<D>(
    jobs: &DrawJobs<D>,
    models: &[Manifest],
    columns: &[ScoredColumn],
    parent: &Snapshot<D>,
    order: &BlockHistory,
    tokenizer: Option<&Tokenizer>,
) -> Result<Comparison> {
    require(
        models.len() == 2 && jobs.draw().is_safety(),
        "standalone repair comparison",
    )?;
    compare_mode(jobs, models, columns, parent, order, tokenizer, None, true)
}

#[allow(clippy::too_many_arguments, reason = "the two comparison modes")]
fn compare_mode<D>(
    jobs: &DrawJobs<D>,
    models: &[Manifest],
    columns: &[ScoredColumn],
    parent: &Snapshot<D>,
    order: &BlockHistory,
    tokenizer: Option<&Tokenizer>,
    demand: Option<u64>,
    repair: bool,
) -> Result<Comparison> {
    let draw = jobs.draw();
    require(draw.plan().is_none(), "prepared pair comparison")?;
    // The stored rows of the draw's Pool policy: 1544, or 1000 on policy 3.
    let stored = nacre_codec::exam::stored_rows(draw.policy());
    require(
        draw.items().len() == stored && jobs.jobs().len() == stored,
        "draw positions",
    )?;
    require(
        models.len() >= 2 && columns.len() == models.len(),
        "comparison model count",
    )?;
    require(
        parent.release.block_id == order.tip_id()
            && parent.release.point.model == models[0].model_hash(),
        "comparison parent",
    )?;
    let draw_id = draw.hash();
    let mut rows = Vec::new();
    let mut vetoes = Vec::new();
    let ids = if draw.is_safety() {
        for (column, model) in columns.iter().zip(models) {
            column.rows_for(draw_id, model.model_hash(), draw.rows())?;
        }
        let mut ids = Vec::new();
        for (index, (ends, models)) in columns.windows(2).zip(models.windows(2)).enumerate() {
            let comparison = index + 1;
            let (wide, pass) = ends[0].safety_pair(&ends[1], draw, comparison as u64, true)?;
            vetoes.push(pass);
            for (position, row) in wide.into_iter().enumerate() {
                ids.push(row.result_id(draw_id, models[0].model_hash(), models[1].model_hash()));
                let row = Item::from_safety(row)?;
                row.validate(draw, comparison, position)?;
                rows.push(row);
            }
        }
        ids
    } else {
        let columns = columns
            .iter()
            .zip(models)
            .map(|(column, model)| column.rows_for(draw_id, model.model_hash(), draw.rows()))
            .collect::<Result<Vec<_>>>()?;
        for (pair, ends) in columns.windows(2).enumerate() {
            rows.extend(stored_rows(draw, [ends[0], ends[1]], pair as u64 + 1)?);
        }
        Panel::regular_ids(draw, jobs.jobs(), models, &rows, tokenizer)?
    };

    let sizes: Vec<_> = models
        .iter()
        .map(|model| model.stats().parameters)
        .collect();
    let demand = demand.map_or_else(|| order.demand(), Ok)?;
    let minimum = parent.ledger.state().minimum;
    let (decisions, details, accepted) = evaluate_profile(
        &rows,
        &sizes,
        draw.rows(),
        &vetoes,
        minimum,
        &order.active().parameters,
        demand,
    )?;
    let accepted = if repair {
        let decision = &decisions[0];
        let changed = models[0].model_hash() != models[1].model_hash();
        // A standalone repair may not grow the model.
        let kept = sizes[1] <= sizes[0];
        (decision.guards_pass && decision.quality >= 0 && changed && kept).then(|| AcceptedGain {
            gain: 0,
            minimum: minimum.min(sizes[1]),
        })
    } else {
        accepted
    };
    Ok(Comparison {
        decisions,
        details,
        draw: draw_id,
        demand,
        accepted: accepted.map(|gain| AcceptedPairs {
            root: merkle_root(&ids),
            rows,
            ids,
            gain: gain.gain,
            minimum: gain.minimum,
        }),
    })
}

/// Form one stored comparison from the two measured columns.
pub(in crate::node) fn stored_rows<D>(
    draw: &Draw<D>,
    columns: [&[scoring::JobOutput]; 2],
    comparison: u64,
) -> Result<Vec<Item>> {
    draw.items()
        .iter()
        .enumerate()
        .map(|(pos, item)| {
            let (before, left, _) = &columns[0][pos];
            let (after, right, _) = &columns[1][pos];
            let kind = item.row.kind;
            let histories = if kind >= 17 {
                Some([List::new(left.clone())?, List::new(right.clone())?])
            } else {
                require(left.is_empty() && right.is_empty(), "unexpected histories")?;
                None
            };
            Ok(Item {
                comparison,
                position: pos as u16,
                kind,
                ordinal: item.ordinal,
                baseline: copy_score(before),
                child: copy_score(after),
                histories,
            })
        })
        .collect()
}

fn copy_score(score: &Score) -> Score {
    Score {
        value: score.value,
        checks: score.checks.clone(),
    }
}

/// The caller checks all row domains, ordering and histories first.
pub(in crate::node) fn evaluate(
    rows: &[Item],
    sizes: &[u128],
    minimum: u128,
    params: &OrderParameters,
    demand: u64,
) -> Result<(Vec<PairDecision>, Option<AcceptedGain>)> {
    let (decisions, _, accepted) = evaluate_detailed(rows, sizes, minimum, params, demand)?;
    Ok((decisions, accepted))
}

/// [`evaluate`] with the statistics and credited gain behind each decision.
/// Each pair goes through the one credited decision on the record the
/// previous accepted pair left; the first refusal ends the prefix.
pub(in crate::node) fn evaluate_detailed(
    rows: &[Item],
    sizes: &[u128],
    minimum: u128,
    params: &OrderParameters,
    demand: u64,
) -> Result<(Vec<PairDecision>, Vec<PairDetail>, Option<AcceptedGain>)> {
    evaluate_profile(rows, sizes, DRAW_ROWS, &[], minimum, params, demand)
}

fn evaluate_profile(
    rows: &[Item],
    sizes: &[u128],
    count: usize,
    vetoes: &[bool],
    minimum: u128,
    params: &OrderParameters,
    demand: u64,
) -> Result<(Vec<PairDecision>, Vec<PairDetail>, Option<AcceptedGain>)> {
    let pairs = rows.chunks_exact(count);
    require(
        pairs.len() != 0
            && pairs.remainder().is_empty()
            && sizes.len() == pairs.len() + 1
            && (vetoes.is_empty() || vetoes.len() == pairs.len()),
        "comparison row count",
    )?;
    let mut prefix = Credited::new(sizes[0], minimum, params).map_err(Failure::Invalid)?;
    let mut decisions = Vec::with_capacity(pairs.len());
    let mut details = Vec::with_capacity(pairs.len());
    for (index, (rows, sizes)) in pairs.zip(sizes.windows(2)).enumerate() {
        let mut statistics = paired_statistics(rows, params)?;
        statistics.guards_pass &= vetoes.get(index).copied().unwrap_or(true);
        let measured = Measured::policy0(&statistics, params)?;
        let price = prefix.price(sizes[1])?;
        let decision = prefix.decide(measured, price).map_err(Failure::Invalid)?;
        if decision.refusal == Some(Refusal::GainWidth) {
            return Err(nacre_edit::Error::Limit("credited gain").into());
        }
        decisions.push(PairDecision {
            quality: measured.quality,
            se: measured.se,
            guards_pass: measured.guards_pass,
            quality_pass: measured.quality_pass,
            credit: price.credit.credit,
            qualifying_gain: decision.gain(),
        });
        details.push(PairDetail {
            statistics,
            credited: decision.credited,
            floor: params.value(6, "Floor"),
            z_score: params.value(6, "ZScore"),
            required: measured.threshold,
        });
        if decision.gain().is_none() {
            return Ok((decisions, details, None));
        }
    }
    let gain = prefix
        .gain()
        .map_err(|_| Failure::Invalid("total gain range"))?;
    Ok((
        decisions,
        details,
        (gain >= demand).then_some(AcceptedGain {
            gain,
            minimum: prefix.record().minimum,
        }),
    ))
}
