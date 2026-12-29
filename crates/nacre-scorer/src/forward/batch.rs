//! Layer-wise prefill. Each slab carries a bounded number of independent
//! projection inputs and preserves position order inside every causal cache.
use std::{any::Any, borrow::Cow, collections::BTreeMap, rc::Rc};

use nacre_model::LayerConfig;

use super::device::{
    ExpertBatch, HeadSelection, KdaBatch, MixCollapse, ResidentOutput, RmsProjection, RoutedBlock,
    RoutedSlot, SparseBatch, SparseShape, WarmInput, WarmKda, WarmRoutedBlock,
    WarmSlab as SlabRows, WarmSparse, WarmStreams,
};
use super::*;
use crate::weights::{
    PreparedProjectionInput, ProjectionPath, ProjectionWeights, project_batch_outputs,
    project_depthwise_checked, project_shared_checked, record_batch_fallback,
};

pub(super) const FORWARD_ROWS: usize = 8;
// Keep the full-vocabulary output working set in smaller slabs. A caller
// can request fewer rows, for example to limit scratch on a checker.
pub(super) const HEAD_ROWS: usize = 8;
// Keep long causal caches on the single-sequence path. Short items can
// share the slab while holding at most this many context IDs live.
pub const SHARED_CONTEXT_IDS: usize = 2048;

struct Item<'a, P> {
    index: usize,
    ids: &'a [u32],
    first: usize,
    session: Session<'a, P>,
    loss: u64,
}

struct Position {
    item: usize,
    id: u32,
    target: Option<u32>,
    counts: SaturationCounts,
}

struct Prediction<'a> {
    item: usize,
    target: u32,
    hidden: PredictionRow<'a>,
}

enum PredictionRow<'a> {
    Host {
        row: Vec<i32>,
        _capacity: crate::allowance::LiveCapacity<'a>,
    },
    Resident {
        storage: Rc<dyn Any>,
        index: u32,
    },
}

impl PredictionRow<'_> {
    fn host(&self) -> Result<&[i32]> {
        match self {
            Self::Host { row, .. } => Ok(row),
            Self::Resident { .. } => Err(Error::Projection("expected host vocabulary input")),
        }
    }

    fn shares_storage(&self, other: &Self) -> bool {
        matches!((self, other), (Self::Resident { storage: a, .. }, Self::Resident { storage: b, .. })
            if Rc::ptr_eq(a, b))
    }
}

enum DeviceAttention<'a> {
    Linear(DeviceKda<'a>),
    Sparse(Box<dyn WarmSparse + 'a>),
}

struct DeviceKda<'a> {
    layer: KdaLayer<'a>,
    heads: usize,
    width: usize,
}

enum KdaLayer<'a> {
    HostSteps(Box<dyn kda::PrefillLayer + 'a>),
    Resident(Box<dyn WarmKda + 'a>),
}

pub(super) struct HeadPlan<'a> {
    pub rows: usize,
    pub compact: bool,
    pub admitted_state_ids: Option<usize>,
    pub scratch: HostAllocations<'a>,
    pub logits: Option<LogitScratch<'a>>,
}

pub(super) fn score<P: Projector>(
    scorer: &Scorer<P>,
    mut items: &[Sequence],
    head: ProjectionWeights<'_>,
    rows: usize,
    plan: HeadPlan<'_>,
    mut counters: Option<&mut StageCounters>,
) -> Result<Vec<ScoredLoss>> {
    let HeadPlan {
        rows: head_rows,
        compact,
        admitted_state_ids,
        scratch,
        mut logits,
    } = plan;
    let state_ids = admitted_state_ids.unwrap_or(SHARED_CONTEXT_IDS);
    let mut losses = buffer(items.len())?;
    let (mut pending, mut pending_capacity) = scratch.vector::<Prediction<'_>>(head_rows)?;
    let kda = scorer
        .prefill_kda
        .filter(|_| compact)
        .map(|kda| kda(&scorer.projector));
    let body = scorer.projector.warm_body().filter(|_| compact);
    let device_kda = body.is_some() || kda.is_some();
    while let Some(first) = items.first() {
        let mut ids = first.ids.len();
        let mut count = 1;
        for item in &items[1..items.len().min(rows)] {
            if item.ids.len() > state_ids.saturating_sub(ids) {
                break;
            }
            ids += item.ids.len();
            count += 1;
        }
        let (group, rest) = items.split_at(count);
        let head_rows = if body.is_some() {
            scorer
                .projector
                .resident_head_batch_rows(head, head_rows, count)
                .min(admitted_state_ids.map_or(SHARED_CONTEXT_IDS, |_| head_rows))
        } else {
            head_rows
        };
        if head_rows == 0 {
            return Err(Error::Projection("zero resident head slab limit"));
        }
        if body.is_some() {
            scratch.grow(&mut pending, &mut pending_capacity, head_rows)?;
        }
        items = rest;
        let (mut active, _active) = scratch.vector(group.len())?;
        for (offset, item) in group.iter().enumerate() {
            active.push(Item {
                index: losses.len() + offset,
                ids: &item.ids,
                first: item.first as usize,
                session: scorer.session_with_host_kda(!device_kda)?,
                loss: 0,
            });
        }
        let (mut device_layers, _device) =
            scratch.vector(if device_kda { scorer.config().n } else { 0 })?;
        if device_kda {
            let config = scorer.config();
            let (mut sequence_lengths, _lengths) = scratch.vector(group.len())?;
            sequence_lengths.extend(group.iter().map(|item| item.ids.len() - 1));
            for layer in &config.layers {
                let state = match layer.shape {
                    AttentionShape::Linear { b, c } if !layer.bypass => {
                        let layer = if let Some(body) = body {
                            KdaLayer::Resident(body.kda_layer(group.len(), b, c)?)
                        } else {
                            KdaLayer::HostSteps(
                                kda.ok_or(Error::Projection("missing warm recurrence backend"))?
                                    .new_layer(group.len(), b, c)?,
                            )
                        };
                        Some(DeviceAttention::Linear(DeviceKda {
                            layer,
                            heads: b,
                            width: c,
                        }))
                    }
                    AttentionShape::Sparse { a, u, w, j, i, .. } if !layer.bypass => body
                        .map(|backend| {
                            backend.sparse_layer(
                                &sequence_lengths,
                                SparseShape {
                                    heads: a,
                                    key_width: u,
                                    value_width: w,
                                    index_heads: j,
                                    index_width: i,
                                    initial_key_width: config.u,
                                    initial_index_heads: config.j,
                                    initial_index_width: config.i,
                                },
                            )
                        })
                        .transpose()?
                        .map(DeviceAttention::Sparse),
                    _ => None,
                };
                device_layers.push(state);
            }
        }
        let (mut positions, _positions) = scratch.vector(rows)?;
        let mut caches = scratch.track(0)?;
        let state_capacity = |active: &[Item<'_, P>]| {
            active
                .iter()
                .map(|item| item.session.prefill_capacity())
                .sum()
        };
        if scratch.enabled() {
            caches.resize(state_capacity(&active))?;
        }
        loop {
            crate::allowance::checkpoint()?;
            positions.clear();
            let mut live = active
                .iter()
                .filter(|item| item.session.position < item.ids.len() - 1)
                .count();
            // Keep each sequence's contribution contiguous so its state
            // stays hot through consecutive recurrent and attention steps.
            for (index, item) in active.iter_mut().enumerate() {
                let start = item.session.position;
                let remaining = item.ids.len() - 1 - start;
                if remaining == 0 {
                    continue;
                }
                let end = start + remaining.min((rows - positions.len()).div_ceil(live));
                for pos in start..end {
                    positions.push(Position {
                        item: index,
                        id: item.ids[pos],
                        target: (pos + 1 >= item.first).then_some(item.ids[pos + 1]),
                        counts: SaturationCounts::default(),
                    });
                }
                item.session.position = end;
                live -= 1;
            }
            if positions.is_empty() {
                break;
            }
            let hidden = forward(
                scorer,
                &mut active,
                &mut positions,
                &mut device_layers,
                counters.as_deref_mut(),
            )?;
            if scratch.enabled() {
                caches.resize(state_capacity(&active))?;
            }
            let _hidden_index = scratch.track(match &hidden {
                SlabRows::Host(rows) => capacity_bytes::<Vec<i32>>(rows.capacity()),
                SlabRows::Resident(_) => 0,
            })?;
            let (mut host, resident) = match hidden {
                SlabRows::Host(rows) => (Some(rows.into_iter()), None),
                SlabRows::Resident(storage) => (None, Some(Rc::<dyn Any>::from(storage))),
            };
            for (index, pos) in positions.iter().enumerate() {
                let hidden = if let Some(storage) = &resident {
                    PredictionRow::Resident {
                        storage: storage.clone(),
                        index: index as u32,
                    }
                } else {
                    let row = host
                        .as_mut()
                        .and_then(Iterator::next)
                        .ok_or(Error::Projection("warm head row count"))?;
                    let capacity = scratch.track(capacity_bytes::<i32>(row.capacity()))?;
                    PredictionRow::Host {
                        row,
                        _capacity: capacity,
                    }
                };
                add_counts(&mut active[pos.item].session.diagnostics, pos.counts)?;
                if let Some(target) = pos.target {
                    pending.push(Prediction {
                        item: pos.item,
                        target,
                        hidden,
                    });
                    if pending.len() == head_rows {
                        score_predictions(
                            scorer,
                            head,
                            &mut active,
                            &mut pending,
                            (compact, scratch, logits.as_mut()),
                            counters.as_deref_mut(),
                        )?;
                    }
                }
            }
        }
        score_predictions(
            scorer,
            head,
            &mut active,
            &mut pending,
            (compact, scratch, logits.as_mut()),
            counters.as_deref_mut(),
        )?;
        losses.extend(active.into_iter().map(|item| ScoredLoss {
            loss: item.loss,
            saturations: item.session.diagnostics,
        }));
    }
    Ok(losses)
}

/// Advance `session` through `ids` in slabs of up to `rows` positions, each
/// slab layer by layer, and return the last hidden state. Each position
/// computes what [`Session::push_hidden`] computes for it, and every cache
/// advances in position order, so the caches, the hidden state and the
/// saturation counts equal a serial prefill. A failure poisons the session.
pub(super) fn prefill<P: Projector>(
    session: &mut Session<'_, P>,
    ids: &[u32],
    rows: usize,
) -> Result<Vec<i32>> {
    let scorer = session.scorer;
    // An unwinding slab leaves the session poisoned and without caches.
    let placeholder = Session {
        scorer,
        layers: Vec::new(),
        position: session.position,
        poisoned: true,
        diagnostics: SaturationCounts::default(),
    };
    let Session {
        layers,
        position,
        diagnostics,
        ..
    } = std::mem::replace(session, placeholder);
    let mut items = [Item {
        index: 0,
        ids,
        first: usize::MAX,
        session: Session {
            scorer,
            layers,
            position,
            poisoned: true,
            diagnostics,
        },
        loss: 0,
    }];
    let result = prefill_slabs(scorer, &mut items, ids, rows);
    let [Item { session: item, .. }] = items;
    *session = Session {
        scorer,
        layers: item.layers,
        position: item.position,
        poisoned: result.is_err(),
        diagnostics: item.diagnostics,
    };
    result
}

fn prefill_slabs<P: Projector>(
    scorer: &Scorer<P>,
    items: &mut [Item<'_, P>],
    ids: &[u32],
    rows: usize,
) -> Result<Vec<i32>> {
    let mut hidden = Vec::new();
    for slab in ids.chunks(rows) {
        let mut positions = buffer(slab.len())?;
        positions.extend(slab.iter().map(|&id| Position {
            item: 0,
            id,
            target: None,
            counts: SaturationCounts::default(),
        }));
        let SlabRows::Host(mut output) = forward(scorer, items, &mut positions, &mut [], None)?
        else {
            return Err(Error::Projection("expected host prefill rows"));
        };
        if output.len() != slab.len() {
            return Err(Error::Projection("prefill row count"));
        }
        let session = &mut items[0].session;
        session.position += slab.len();
        for pos in &positions {
            add_counts(&mut session.diagnostics, pos.counts)?;
        }
        hidden = output.pop().expect("nonempty prefill slab");
    }
    Ok(hidden)
}

fn score_predictions<P: Projector>(
    scorer: &Scorer<P>,
    head: ProjectionWeights<'_>,
    items: &mut [Item<'_, P>],
    pending: &mut Vec<Prediction<'_>>,
    (compact, scratch, logits): (bool, HostAllocations<'_>, Option<&mut LogitScratch<'_>>),
    mut counters: Option<&mut StageCounters>,
) -> Result<()> {
    if pending.is_empty() {
        return Ok(());
    }
    if let Some(spill) = logits {
        let body = scorer
            .projector
            .warm_body()
            .ok_or(Error::Projection("missing resident logit spill backend"))?;
        for pos in pending.drain(..) {
            let PredictionRow::Resident { storage, index } = pos.hidden else {
                return Err(Error::Projection("expected resident logit spill input"));
            };
            let item = &mut items[pos.item];
            let tick = timed(counters.as_deref_mut().map(|c| &mut c.head), || {
                let row = body.logit_row(head, &*storage, index)?;
                loss_from_spilled_logits(head.rows, pos.target, spill, scratch, |first, tile| {
                    let clamps = row.project_tile(first, tile)?;
                    if clamps > tile.len() as u64 {
                        return Err(Error::Projection("invalid resident vocabulary tile count"));
                    }
                    item.session.diagnostics.head.add(clamps.into())
                })
            })?;
            add_prediction(item, tick, 0, counters.as_deref_mut())?;
        }
        return Ok(());
    }
    if compact {
        let (mut targets, _targets) = scratch.vector(pending.len())?;
        targets.extend(pending.iter().map(|pos| pos.target));
        let result = timed(counters.as_deref_mut().map(|c| &mut c.head), || {
            let output = if let Some(body) = scorer.projector.warm_body() {
                let mut groups = buffer(pending.len())?;
                for group in pending.chunk_by(|a, b| a.hidden.shares_storage(&b.hidden)) {
                    let PredictionRow::Resident { storage, .. } = &group[0].hidden else {
                        return Err(Error::Projection("expected resident vocabulary input"));
                    };
                    let indices = try_collect_buffer(group.iter().map(|pos| match &pos.hidden {
                        PredictionRow::Resident { index, .. } => Ok(*index),
                        _ => Err(Error::Projection("mixed resident vocabulary input")),
                    }))?;
                    groups.push((&**storage, indices));
                }
                let selection =
                    collect_buffer(groups.iter().map(|(storage, indices)| HeadSelection {
                        storage: *storage,
                        indices,
                    }))?;
                body.head_loss(head, &selection, &targets)?
            } else {
                let inputs = try_collect_buffer(pending.iter().map(|pos| pos.hidden.host()))?;
                scorer
                    .projector
                    .compact_head_loss(head, &inputs, &targets)?
            };
            if output.len() != pending.len()
                || output.iter().any(|&(_, clamps)| clamps > head.rows as u64)
            {
                return Err(Error::Projection("invalid compact head loss result"));
            }
            Ok(output)
        });
        match result {
            Ok(output) => {
                let started = counters.as_ref().map(|_| Instant::now());
                for (pos, (loss, saturations)) in pending.drain(..).zip(output) {
                    add_prediction(
                        &mut items[pos.item],
                        loss,
                        saturations,
                        counters.as_deref_mut(),
                    )?;
                }
                if let Some((counts, started)) = counters.zip(started) {
                    counts.loss += started.elapsed();
                }
                return Ok(());
            }
            Err(error) => {
                let error = crate::allowance::retry_projection(error)?;
                scorer.projector.projection_fallback(head, &error)?;
                record_batch_fallback(pending.len());
            }
        }
        // Bound full-vocabulary host scratch even after a large compact batch.
        for batch in pending.chunks(HEAD_ROWS) {
            score_logits(
                &GroupProjector,
                head,
                items,
                batch,
                counters.as_deref_mut(),
                scratch,
            )?;
        }
    } else {
        score_logits(&scorer.projector, head, items, pending, counters, scratch)?;
    }
    pending.clear();
    Ok(())
}

fn score_logits(
    projector: &impl Projector,
    head: ProjectionWeights<'_>,
    items: &mut [Item<'_, impl Projector>],
    pending: &[Prediction<'_>],
    mut counters: Option<&mut StageCounters>,
    scratch: HostAllocations<'_>,
) -> Result<()> {
    // Collect scored positions across forward slabs so a short scored
    // suffix can share the vocabulary pass with other pending positions.
    let (mut inputs, _inputs) = scratch.vector(pending.len())?;
    for pos in pending {
        inputs.push(pos.hidden.host()?);
    }
    let bytes = projection_output_bytes::<crate::ProjectionOutput>(head, inputs.len())?;
    let mut logits_capacity = scratch.track(bytes)?;
    check_heap(bytes)?;
    let logits = timed(counters.as_deref_mut().map(|c| &mut c.head), || {
        project_batch_outputs(projector, head, &inputs)
    })?;
    check_heap(0)?;
    logits_capacity.resize(
        capacity_bytes::<crate::ProjectionOutput>(logits.capacity())
            + logits
                .iter()
                .map(|output| capacity_bytes::<i32>(output.values.capacity()))
                .sum::<u128>(),
    )?;
    let started = counters.as_ref().map(|_| Instant::now());
    for (pos, output) in pending.iter().zip(logits) {
        let loss = jobs::token_loss(&output.values, pos.target)?;
        add_prediction(
            &mut items[pos.item],
            loss,
            output.saturations,
            counters.as_deref_mut(),
        )?;
    }
    if let Some((counts, started)) = counters.zip(started) {
        counts.loss += started.elapsed();
    }
    Ok(())
}

fn add_prediction(
    item: &mut Item<'_, impl Projector>,
    loss: u64,
    saturations: u64,
    counters: Option<&mut StageCounters>,
) -> Result<()> {
    if let Some(counts) = counters {
        counts.record_target(item.index, loss);
    }
    item.session.diagnostics.head.add(u128::from(saturations))?;
    item.loss = item
        .loss
        .checked_add(loss)
        .ok_or(Error::Overflow("sequence loss"))?;
    Ok(())
}

fn add_counts(total: &mut SaturationCounts, delta: SaturationCounts) -> Result<()> {
    total.embedding.add(delta.embedding.count())?;
    total.mixing.add(delta.mixing.count())?;
    total.kda.add(delta.kda.count())?;
    total.sparse.add(delta.sparse.count())?;
    total.feed_forward.add(delta.feed_forward.count())?;
    total.head.add(delta.head.count())
}

fn forward<P: Projector>(
    scorer: &Scorer<P>,
    items: &mut [Item<'_, P>],
    positions: &mut [Position],
    device_layers: &mut [Option<DeviceAttention<'_>>],
    mut counters: Option<&mut StageCounters>,
) -> Result<SlabRows> {
    let config = scorer.config();
    let initial = time_host_stage(&scorer.projector, HostStage::Embedding, || {
        try_collect_buffer(
            positions
                .iter_mut()
                .map(|pos| embedding_streams(scorer.embedding(pos.id, &mut pos.counts.embedding)?)),
        )
    })?;
    let mut streams = match scorer.projector.warm_body() {
        Some(backend) => Streams::Device(backend.streams(initial)?),
        None => Streams::Host {
            rows: initial,
            mix: None,
        },
    };
    for (index, layer) in config.layers.iter().enumerate() {
        if layer.bypass {
            continue;
        }
        let scope = Scope::new(scorer, format!("layers.{index}"));
        let mut counters = counters.as_deref_mut().map(|c| &mut c.layers[index]);
        let mut counts = collect_buffer(positions.iter_mut().map(|pos| &mut pos.counts.mixing))?;
        let x = timed(counters.as_deref_mut().map(|c| &mut c.mixing), || {
            streams.collapse(&scope, layer, "attn", "input_layernorm.weight", &mut counts)
        })?;
        let attention = scope.sub("self_attn");
        let device = device_layers.get_mut(index).and_then(Option::as_mut);
        let output = timed(
            counters.as_deref_mut().map(|c| &mut c.attention),
            || match (layer.attention, device) {
                (AttentionKind::Linear, Some(DeviceAttention::Linear(state))) => {
                    linear(&attention, &x, items, index, positions, Some(state))
                }
                (AttentionKind::Linear, _) => linear(&attention, &x, items, index, positions, None),
                (AttentionKind::Sparse, Some(DeviceAttention::Sparse(state))) => {
                    sparse_resident(&attention, &x, positions, &mut **state)
                }
                (AttentionKind::Sparse, _) if matches!(streams, Streams::Device(_)) => Err(
                    Error::Projection("missing resident sparse attention backend"),
                ),
                (AttentionKind::Sparse, _) => {
                    sparse(&attention, layer.shape, &x, items, index, positions)
                }
            },
        )?;
        let mut counts = collect_buffer(positions.iter_mut().map(|pos| &mut pos.counts.mixing))?;
        let x = timed(counters.as_deref_mut().map(|c| &mut c.mixing), || {
            streams.update(&scorer.projector, output, &mut counts)?;
            streams.collapse(
                &scope,
                layer,
                "ffn",
                "post_attention_layernorm.weight",
                &mut counts,
            )
        })?;
        let mut counts =
            collect_buffer(positions.iter_mut().map(|pos| &mut pos.counts.feed_forward))?;
        let (elapsed, routes) = match counters.as_deref_mut() {
            Some(c) => (Some(&mut c.feed_forward), Some(&mut c.routes)),
            None => (None, None),
        };
        let output = timed(elapsed, || {
            feed_forward_layer(
                &scope.sub("mlp"),
                &layer.feed_forward,
                &x,
                &mut counts,
                routes,
            )
        })?;
        let mut counts = collect_buffer(positions.iter_mut().map(|pos| &mut pos.counts.mixing))?;
        timed(counters.map(|c| &mut c.mixing), || {
            streams.update(&scorer.projector, output, &mut counts)
        })?;
    }
    let gain = time_host_stage(&scorer.projector, HostStage::Conversions, || {
        scorer.weights.direct("norm.weight")
    })?;
    match streams {
        Streams::Device(device) => {
            let (outputs, mixing) = device.finish(&gain, config.initial_h())?;
            let mut counts =
                collect_buffer(positions.iter_mut().map(|pos| &mut pos.counts.mixing))?;
            apply_saturations(&mixing, &mut counts)?;
            let mut counts = collect_buffer(positions.iter_mut().map(|pos| &mut pos.counts.head))?;
            retain_output(outputs, &mut counts)
        }
        Streams::Host { rows, .. } => time_host_stage(&scorer.projector, HostStage::Norms, || {
            try_collect_buffer(rows.into_iter().zip(positions).map(|(streams, pos)| {
                rms_fixed(
                    &mixing::head_mean(&streams)?,
                    Some(&gain),
                    config.initial_h(),
                    &mut pos.counts.head,
                )
            }))
            .map(SlabRows::Host)
        }),
    }
}

fn project<R: AsRef<[i32]>>(
    scope: &Scope<'_, impl Projector>,
    suffix: &str,
    rows: &[R],
    counts: &mut [&mut SaturationCounter],
) -> Result<Vec<Vec<i32>>> {
    let name = scope.name(suffix);
    let weights = scope.scorer.weights.matrix(&name)?;
    let inputs = collect_buffer(rows.iter().map(AsRef::as_ref))?;
    check_heap(projection_output_bytes::<crate::ProjectionOutput>(
        weights,
        inputs.len(),
    )?)?;
    let outputs = project_batch_outputs(&scope.scorer.projector, weights, &inputs)?;
    apply_outputs(outputs, counts)
}

fn apply_outputs(
    outputs: Vec<crate::ProjectionOutput>,
    counts: &mut [&mut SaturationCounter],
) -> Result<Vec<Vec<i32>>> {
    if outputs.len() != counts.len() {
        return Err(Error::Projection("warm output row count"));
    }
    try_collect_buffer(outputs.into_iter().zip(counts).map(|(output, count)| {
        count.add(u128::from(output.saturations))?;
        Ok(output.values)
    }))
}

fn project_paths<const N: usize>(
    scope: &Scope<'_, impl Projector>,
    paths: [(&str, Option<&str>); N],
    rows: &[impl AsRef<[i32]>],
    counts: &mut [&mut SaturationCounter],
) -> Result<[Vec<Vec<i32>>; N]> {
    project_paths_selected(scope, paths, rows, counts, None)
}

type Selection<'a> = (&'a dyn PreparedProjectionInput, Option<&'a [usize]>);

fn project_paths_selected<const N: usize>(
    scope: &Scope<'_, impl Projector>,
    paths: [(&str, Option<&str>); N],
    rows: &[impl AsRef<[i32]>],
    counts: &mut [&mut SaturationCounter],
    selected: Option<Selection<'_>>,
) -> Result<[Vec<Vec<i32>>; N]> {
    let inputs = collect_buffer(rows.iter().map(AsRef::as_ref))?;
    let names = paths.map(|(first, next)| (scope.name(first), next.map(|name| scope.name(name))));
    let weights = |name| scope.scorer.weights.matrix(name);
    let paths = try_collect_buffer(names.iter().map(|(first, next)| {
        Ok(ProjectionPath {
            first: weights(first)?,
            next: next.as_deref().map(weights).transpose()?,
        })
    }))?;
    let outputs = project_shared_checked(&scope.scorer.projector, &paths, &inputs, selected)?;
    try_collect_buffer(outputs.into_iter().map(|outputs| {
        try_collect_buffer(
            outputs
                .into_iter()
                .zip(counts.iter_mut())
                .map(|(result, count)| {
                    count.add(
                        u128::from(result.intermediate_saturations)
                            + u128::from(result.output.saturations),
                    )?;
                    Ok(result.output.values)
                }),
        )
    }))?
    .try_into()
    .map_err(|_| Error::Projection("shared projection path count"))
}

impl SlabRows {
    fn host(&self, projector: &impl Projector) -> Result<Cow<'_, [Vec<i32>]>> {
        match self {
            Self::Host(rows) => Ok(Cow::Borrowed(rows)),
            Self::Resident(rows) => {
                let body = projector
                    .warm_body()
                    .ok_or(Error::Projection("missing warm body backend"))?;
                Ok(Cow::Owned(body.readback(&**rows)?))
            }
        }
    }
}

fn retain_output(
    output: ResidentOutput,
    counts: &mut [&mut SaturationCounter],
) -> Result<SlabRows> {
    apply_saturations(&output.saturations, counts)?;
    Ok(SlabRows::Resident(output.storage))
}

fn apply_saturations(saturations: &[u64], counts: &mut [&mut SaturationCounter]) -> Result<()> {
    if saturations.len() != counts.len() {
        return Err(Error::Projection("warm saturation row count"));
    }
    for (&saturation, count) in saturations.iter().zip(counts) {
        count.add(saturation.into())?;
    }
    Ok(())
}

enum Streams<'a> {
    Host {
        rows: Vec<Vec<i32>>,
        mix: Option<Vec<Mix>>,
    },
    Device(Box<dyn WarmStreams + 'a>),
}

impl Streams<'_> {
    fn collapse(
        &mut self,
        scope: &Scope<'_, impl Projector>,
        layer: &LayerConfig,
        site: &str,
        norm: &str,
        counts: &mut [&mut SaturationCounter],
    ) -> Result<SlabRows> {
        match self {
            Self::Host { rows, mix } => {
                let (hidden, coefficients) = collapse_host(scope, layer, site, norm, rows, counts)?;
                *mix = Some(coefficients);
                Ok(SlabRows::Host(hidden))
            }
            Self::Device(device) => {
                let name = scope.name(&format!("hc_{site}_fn"));
                let projection = scope.scorer.weights.matrix(&name)?;
                retain_output(
                    device.collapse(MixCollapse {
                        projection,
                        scale: &scope.direct(&format!("hc_{site}_scale"))?,
                        base: &scope.direct(&format!("hc_{site}_base"))?,
                        gain: &scope.direct(norm)?,
                        initial_width: scope.scorer.config().initial_h(),
                    })?,
                    counts,
                )
            }
        }
    }

    fn update(
        &mut self,
        projector: &impl Projector,
        output: SlabRows,
        counts: &mut [&mut SaturationCounter],
    ) -> Result<()> {
        match self {
            Self::Host { rows, mix } => {
                let mix = mix
                    .take()
                    .ok_or(Error::Projection("missing host stream coefficients"))?;
                *rows = time_host_stage(projector, HostStage::Mixing, || {
                    let SlabRows::Host(output) = output else {
                        return Err(Error::Projection("expected host stream update"));
                    };
                    update_host(std::mem::take(rows), mix, output, counts)
                })?;
            }
            Self::Device(device) => {
                device.update(output)?;
            }
        }
        Ok(())
    }
}

fn collapse_host(
    scope: &Scope<'_, impl Projector>,
    layer: &LayerConfig,
    site: &str,
    norm: &str,
    streams: &[Vec<i32>],
    counts: &mut [&mut SaturationCounter],
) -> Result<(Vec<Vec<i32>>, Vec<Mix>)> {
    let config = scope.scorer.config();
    let local = time_host_stage(&scope.scorer.projector, HostStage::Norms, || {
        try_collect_buffer(
            streams
                .iter()
                .zip(counts.iter_mut())
                .map(|(streams, count)| collapse_input(config, streams, layer.h, count)),
        )
    })?;
    let projected = project(scope, &format!("hc_{site}_fn"), &local, counts)?;
    let scale = scope.direct(&format!("hc_{site}_scale"))?;
    let base = scope.direct(&format!("hc_{site}_base"))?;
    let gain = scope.direct(norm)?;
    let mut rows = buffer(streams.len())?;
    let mut mixes = buffer(streams.len())?;
    for ((streams, projected), count) in streams.iter().zip(projected).zip(counts) {
        let (row, mix) = collapse_output(scope, streams, &projected, &scale, &base, &gain, count)?;
        rows.push(row);
        mixes.push(mix);
    }
    Ok((rows, mixes))
}

fn update_host(
    streams: Vec<Vec<i32>>,
    mix: Vec<Mix>,
    outputs: Vec<Vec<i32>>,
    counts: &mut [&mut SaturationCounter],
) -> Result<Vec<Vec<i32>>> {
    try_collect_buffer(
        streams
            .into_iter()
            .zip(mix)
            .zip(outputs)
            .zip(counts)
            .map(|(((streams, mix), output), count)| mix.update(&streams, &output, count)),
    )
}

pub(super) fn project_linear(
    scope: &Scope<'_, impl Projector>,
    x: &[impl AsRef<[i32]>],
    counts: &mut [&mut SaturationCounter],
) -> Result<LinearInputs<Vec<Vec<i32>>>> {
    let [q, k, v, f, beta, gate] = project_paths(
        scope,
        [
            ("q_proj.weight", None),
            ("k_proj.weight", None),
            ("v_proj.weight", None),
            ("f_a_proj.weight", Some("f_b_proj.weight")),
            ("b_proj.weight", None),
            ("g_a_proj.weight", Some("g_b_proj.weight")),
        ],
        x,
        counts,
    )?;
    Ok(LinearInputs {
        q,
        k,
        v,
        f,
        beta,
        gate,
    })
}

fn linear<P: Projector>(
    scope: &Scope<'_, P>,
    x: &SlabRows,
    items: &mut [Item<'_, P>],
    layer: usize,
    positions: &mut [Position],
    device: Option<&mut DeviceKda<'_>>,
) -> Result<SlabRows> {
    if let Some(DeviceKda {
        layer: KdaLayer::Resident(backend),
        ..
    }) = device
    {
        return linear_resident(scope, x, positions, &mut **backend);
    }
    let x = x.host(&scope.scorer.projector)?;
    let mut counts = collect_buffer(positions.iter_mut().map(|pos| &mut pos.counts.kda))?;
    let LinearInputs {
        q,
        k,
        v,
        f,
        beta,
        gate,
    } = if scope.scorer.projector.supports_shared_projections() {
        project_linear(scope, x.as_ref(), &mut counts)?
    } else {
        LinearInputs::project(x.as_ref(), |name, rows| {
            project(scope, name, rows, &mut counts)
        })?
    };
    // The q/k/v and gate matrices already project the whole slab. Tap
    // windows depend only on earlier projections in their own sequence,
    // so prepare them in causal order and likewise batch the convolutions.
    // The recurrence below still advances every head in position order.
    let q = convolve(scope, ("q", 0), q, items, layer, positions)?;
    let k = convolve(scope, ("k", 1), k, items, layer, positions)?;
    let v = convolve(scope, ("v", 2), v, items, layer, positions)?;
    let parameters = LinearParameters::new(scope)?;
    let inputs = q.into_iter().zip(k).zip(v).zip(f).zip(beta).zip(gate).map(
        |(((((q, k), v), f), beta), gate)| LinearInputs {
            q,
            k,
            v,
            f,
            beta,
            gate,
        },
    );
    let heads = if let Some(device) = device {
        device.read(scope, &mut collect_buffer(inputs)?, positions, &parameters)?
    } else {
        let mut heads = buffer(positions.len())?;
        for (pos, input) in positions.iter_mut().zip(inputs) {
            let LayerState::Linear(cache) = &mut items[pos.item].session.layers[layer] else {
                return Err(Error::Shape("linear cache"));
            };
            heads.push(cache.read_projected(
                &scope.scorer.projector,
                scope.scorer.config(),
                input,
                &parameters,
                &mut pos.counts.kda,
            )?);
        }
        heads
    };
    let mut counts = collect_buffer(positions.iter_mut().map(|pos| &mut pos.counts.kda))?;
    project(scope, "o_proj.weight", &heads, &mut counts).map(SlabRows::Host)
}

impl DeviceKda<'_> {
    fn read(
        &mut self,
        scope: &Scope<'_, impl Projector>,
        inputs: &mut [LinearInputs<Vec<i32>>],
        positions: &mut [Position],
        parameters: &LinearParameters,
    ) -> Result<Vec<Vec<i32>>> {
        let projector = &scope.scorer.projector;
        let initial_channels = scope.scorer.config().c;
        let channels = self.heads * self.width;
        let mut steps = buffer(inputs.len() * self.heads)?;
        for (pos, input) in positions.iter_mut().zip(&mut *inputs) {
            residual(&mut input.f, &parameters.bias, &mut pos.counts.kda)?;
            for head in 0..self.heads {
                let range = head * self.width..(head + 1) * self.width;
                let normalized = time_host_stage(projector, HostStage::Norms, || {
                    kda::normalize_scaled(
                        &input.q[range.clone()],
                        &input.k[range.clone()],
                        initial_channels,
                    )
                })?;
                let (decay, beta) = time_host_stage(projector, HostStage::RecurrentState, || {
                    Ok::<_, Error>((
                        kda::decays(parameters.a_log[head], &input.f[range.clone()])?,
                        sig_a(input.beta[head])?,
                    ))
                })?;
                steps.push(kda::Step {
                    normalized,
                    value: &input.v[range],
                    decay,
                    beta,
                });
            }
        }
        let KdaLayer::HostSteps(layer) = &mut self.layer else {
            return Err(Error::Projection("expected host-prepared recurrence steps"));
        };
        let reads = layer.advance(&attention_runs(positions)?, &steps)?;
        if reads.len() != positions.len() {
            return Err(Error::Projection("KDA read row count"));
        }
        let mut heads = buffer(reads.len())?;
        for ((pos, read), input) in positions.iter_mut().zip(reads).zip(inputs) {
            if read.values.len() != channels || read.saturations as u128 > channels as u128 {
                return Err(Error::Projection("KDA read width or saturation count"));
            }
            let saturation = &mut pos.counts.kda;
            saturation.add(read.saturations.into())?;
            let mut row = buffer(channels)?;
            for (read, gate) in read
                .values
                .chunks_exact(self.width)
                .zip(input.gate.chunks_exact(self.width))
            {
                append_linear_head(
                    projector,
                    initial_channels,
                    &parameters.gain,
                    read,
                    gate,
                    saturation,
                    &mut row,
                )?;
            }
            heads.push(row);
        }
        Ok(heads)
    }
}

fn attention_runs(positions: &[Position]) -> Result<Vec<kda::Run>> {
    let mut runs = buffer(positions.len())?;
    let mut start = 0;
    for group in positions.chunk_by(|a, b| a.item == b.item) {
        let end = start + group.len();
        runs.push(kda::Run {
            sequence: group[0].item,
            rows: start..end,
        });
        start = end;
    }
    Ok(runs)
}

fn linear_resident<P: Projector>(
    scope: &Scope<'_, P>,
    x: &SlabRows,
    positions: &mut [Position],
    backend: &mut dyn WarmKda,
) -> Result<SlabRows> {
    let names = ["q_proj.weight", "k_proj.weight", "v_proj.weight"].map(|name| scope.name(name));
    let [q, k, v] = names
        .each_ref()
        .map(|name| scope.scorer.weights.matrix(name));
    let parameters = LinearParameters::new(scope)?;
    let taps =
        ["q_conv1d.weight", "k_conv1d.weight", "v_conv1d.weight"].map(|name| scope.name(name));
    let [q_tap, k_tap, v_tap] = taps
        .each_ref()
        .map(|name| scope.scorer.weights.convolution(name));
    let gates = [
        "f_a_proj.weight",
        "f_b_proj.weight",
        "b_proj.weight",
        "g_a_proj.weight",
        "g_b_proj.weight",
    ]
    .map(|name| scope.name(name));
    let [f_a, f, beta, g_a, gate] = gates
        .each_ref()
        .map(|name| scope.scorer.weights.matrix(name));
    let out_name = scope.name("o_proj.weight");
    let runs = time_host_stage(&scope.scorer.projector, HostStage::RecurrentState, || {
        attention_runs(positions)
    })?;
    let output = backend.advance(
        &runs,
        KdaBatch {
            hidden: x.input(),
            qkv_weights: [q?, k?, v?],
            tap_weights: [q_tap?, k_tap?, v_tap?],
            gate_weights: [f_a?, f?, beta?, g_a?, gate?],
            output: scope.scorer.weights.matrix(&out_name)?,
            bias: &parameters.bias,
            a_log: &parameters.a_log,
            gain: &parameters.gain,
            initial_width: scope.scorer.config().c,
        },
    )?;
    let mut counts = collect_buffer(positions.iter_mut().map(|pos| &mut pos.counts.kda))?;
    retain_output(output, &mut counts)
}

fn convolution_inputs<P: Projector>(
    projected: Vec<Vec<i32>>,
    items: &mut [Item<'_, P>],
    layer: usize,
    positions: &[Position],
    convolution: usize,
) -> Result<Vec<Vec<[i32; 4]>>> {
    let mut inputs = buffer(positions.len())?;
    for (pos, row) in positions.iter().zip(projected) {
        let LayerState::Linear(cache) = &mut items[pos.item].session.layers[layer] else {
            return Err(Error::Shape("linear cache"));
        };
        let history = &mut cache.convolution[convolution];
        let mut taps = buffer(row.len())?;
        taps.extend(row.iter().enumerate().map(|(i, &x)| history.taps(i, x)));
        history.remember(row)?;
        inputs.push(taps);
    }
    Ok(inputs)
}

fn convolve<P: Projector>(
    scope: &Scope<'_, P>,
    (name, index): (&str, usize),
    projected: Vec<Vec<i32>>,
    items: &mut [Item<'_, P>],
    layer: usize,
    positions: &mut [Position],
) -> Result<Vec<Vec<i32>>> {
    let kernel = scope.name(&format!("{name}_conv1d.weight"));
    let weights = scope.scorer.weights.convolution(&kernel)?;
    let inputs = time_host_stage(
        &scope.scorer.projector,
        HostStage::ConvolutionHistory,
        || convolution_inputs(projected, items, layer, positions, index),
    )?;
    if let Some(backend) = scope.scorer.projector.warm_body() {
        let mut counts = collect_buffer(positions.iter_mut().map(|pos| &mut pos.counts.kda))?;
        return apply_outputs(backend.depthwise_silu(weights, &inputs)?, &mut counts);
    }
    let outputs = project_depthwise_checked(&scope.scorer.projector, weights, &inputs)?;
    time_host_stage(&scope.scorer.projector, HostStage::Activations, || {
        try_collect_buffer(positions.iter_mut().zip(outputs).map(|(pos, output)| {
            let saturation = &mut pos.counts.kda;
            saturation.add(u128::from(output.saturations))?;
            let mut values = output.values;
            for value in &mut values {
                *value = silu(*value, saturation)?;
            }
            Ok(values)
        }))
    })
}

fn sparse<P: Projector>(
    scope: &Scope<'_, P>,
    shape: AttentionShape,
    x: &SlabRows,
    items: &mut [Item<'_, P>],
    layer: usize,
    positions: &mut [Position],
) -> Result<SlabRows> {
    let config = scope.scorer.config();
    let mut counts = collect_buffer(positions.iter_mut().map(|pos| &mut pos.counts.sparse))?;
    let index = scope.sub("indexer");
    let x = x.host(&scope.scorer.projector)?;
    let SparseInputs {
        q,
        kv,
        query,
        key,
        gate,
        weights,
    } = sparse_host(scope, &index, x.as_ref(), &mut counts)?;
    let parameters = SparseParameters::new(&index)?;
    let heads = time_host_stage(&scope.scorer.projector, HostStage::SparseAttention, || {
        let mut heads = buffer(positions.len())?;
        let mut probes = ProbeRecorder::default();
        let mut site = probes.site(0, layer as u32);
        for (pos, (((((q, kv), query), key), gate), weights)) in positions.iter_mut().zip(
            q.into_iter()
                .zip(kv)
                .zip(query)
                .zip(key)
                .zip(gate)
                .zip(weights),
        ) {
            let LayerState::Sparse(cache) = &mut items[pos.item].session.layers[layer] else {
                return Err(Error::Shape("sparse cache"));
            };
            let input = SparseInputs {
                q,
                kv,
                query,
                key,
                gate,
                weights,
            };
            let saturation = &mut pos.counts.sparse;
            heads.push(cache.read(config, shape, input, &parameters, saturation, &mut site)?);
        }
        Ok::<_, Error>(heads)
    })?;
    let mut counts = collect_buffer(positions.iter_mut().map(|pos| &mut pos.counts.sparse))?;
    project(scope, "o_proj.weight", &heads, &mut counts).map(SlabRows::Host)
}

fn sparse_resident<P: Projector>(
    scope: &Scope<'_, P>,
    x: &SlabRows,
    positions: &mut [Position],
    state: &mut dyn WarmSparse,
) -> Result<SlabRows> {
    let config = scope.scorer.config();
    let index = scope.sub("indexer");
    let matrix = |name| scope.scorer.weights.matrix(name);
    let q_a = scope.name("q_a_proj.weight");
    let q_b = scope.name("q_b_proj.weight");
    let wq_b = index.name("wq_b.weight");
    let kv_a = scope.name("kv_a_proj_with_mqa.weight");
    let kv_b = scope.name("kv_b_proj.weight");
    let parameters = SparseParameters::new(&index)?;
    let key_name = index.name("wk.weight");
    let gate_name = index.name("index_kpool_compress_gate");
    let weight_name = index.name("weights_proj.weight");
    let runs = attention_runs(positions)?;
    let output = state.advance(
        &runs,
        SparseBatch {
            query: RmsProjection {
                projection: matrix(&q_a)?,
                next: &[matrix(&q_b)?, matrix(&wq_b)?],
                gain: &scope.direct("q_a_layernorm.weight")?,
                divisor: config.q,
            },
            key_value: RmsProjection {
                projection: matrix(&kv_a)?,
                next: &[matrix(&kv_b)?],
                gain: &scope.direct("kv_a_layernorm.weight")?,
                divisor: config.k,
            },
            index_key: matrix(&key_name)?,
            index_gain: &parameters.gain,
            index_bias: &parameters.bias,
            index_branches: [matrix(&gate_name)?, matrix(&weight_name)?],
            ape: &parameters.ape,
            output: matrix(&scope.name("o_proj.weight"))?,
        },
        x.input(),
    )?;
    if output.saturations.len() != runs.len() {
        return Err(Error::Projection("resident sparse run count mismatch"));
    }
    // Every run belongs to one sequence. Carry its total on the first row
    // so the normal per-sequence diagnostic folding counts it once.
    for (run, &count) in runs.iter().zip(output.saturations.iter()) {
        positions[run.rows.start].counts.sparse.add(count.into())?;
    }
    Ok(SlabRows::Resident(output.storage))
}

fn sparse_host<P: Projector>(
    scope: &Scope<'_, P>,
    index: &Scope<'_, P>,
    x: &[Vec<i32>],
    counts: &mut [&mut SaturationCounter],
) -> Result<SparseInputs<Vec<Vec<i32>>>> {
    let config = scope.scorer.config();
    let shared = scope.scorer.projector.supports_shared_projections();
    let (mut a, mut z, index_input) = if shared {
        let [a, z, key, gate, weights] = project_paths(
            scope,
            [
                ("q_a_proj.weight", None),
                ("kv_a_proj_with_mqa.weight", None),
                ("indexer.wk.weight", None),
                ("indexer.index_kpool_compress_gate", None),
                ("indexer.weights_proj.weight", None),
            ],
            x,
            counts,
        )?;
        (a, z, Some([key, gate, weights]))
    } else {
        let a = project(scope, "q_a_proj.weight", x, counts)?;
        let z = project(scope, "kv_a_proj_with_mqa.weight", x, counts)?;
        (a, z, None)
    };
    let a_gain = scope.direct("q_a_layernorm.weight")?;
    let z_gain = scope.direct("kv_a_layernorm.weight")?;
    time_host_stage(&scope.scorer.projector, HostStage::Norms, || {
        for ((a, z), count) in a.iter_mut().zip(&mut z).zip(counts.iter_mut()) {
            *a = rms_fixed(a, Some(&a_gain), config.q, count)?;
            *z = rms_fixed(z, Some(&z_gain), config.k, count)?;
        }
        Ok::<_, Error>(())
    })?;
    let (q, kv, query, key, gate, weights) = if let Some([key, gate, weights]) = index_input {
        let [q, query] = project_paths(
            scope,
            [("q_b_proj.weight", None), ("indexer.wq_b.weight", None)],
            &a,
            counts,
        )?;
        let kv = project(scope, "kv_b_proj.weight", &z, counts)?;
        (q, kv, query, key, gate, weights)
    } else {
        let q = project(scope, "q_b_proj.weight", &a, counts)?;
        let kv = project(scope, "kv_b_proj.weight", &z, counts)?;
        let query = project(index, "wq_b.weight", &a, counts)?;
        let key = project(index, "wk.weight", x, counts)?;
        let gate = project(index, "index_kpool_compress_gate", x, counts)?;
        let weights = project(index, "weights_proj.weight", x, counts)?;
        (q, kv, query, key, gate, weights)
    };
    Ok(SparseInputs {
        q,
        kv,
        query,
        key,
        gate,
        weights,
    })
}

fn network<R: AsRef<[i32]>>(
    scope: &Scope<'_, impl Projector>,
    x: &[R],
    counts: &mut [&mut SaturationCounter],
    selected: Option<Selection<'_>>,
) -> Result<Vec<Vec<i32>>> {
    let [gate, up] = if scope.scorer.projector.supports_shared_projections() {
        project_paths_selected(
            scope,
            [("gate_proj.weight", None), ("up_proj.weight", None)],
            x,
            counts,
            selected,
        )?
    } else {
        [
            project(scope, "gate_proj.weight", x, counts)?,
            project(scope, "up_proj.weight", x, counts)?,
        ]
    };
    let intermediate = time_host_stage(&scope.scorer.projector, HostStage::Activations, || {
        try_collect_buffer(
            gate.iter()
                .zip(&up)
                .zip(counts.iter_mut())
                .map(|((gate, up), count)| routing::swiglu(gate, up, count)),
        )
    })?;
    project(scope, "down_proj.weight", &intermediate, counts)
}

fn network_names(scope: &Scope<'_, impl Projector>) -> [String; 3] {
    ["gate_proj.weight", "up_proj.weight", "down_proj.weight"].map(|name| scope.name(name))
}

fn network_weights<'a>(
    scope: &'a Scope<'_, impl Projector>,
    names: &'a [String; 3],
) -> Result<[ProjectionWeights<'a>; 3]> {
    let [gate, up, down] = names
        .each_ref()
        .map(|name| scope.scorer.weights.matrix(name));
    Ok([gate?, up?, down?])
}

fn feed_forward_layer(
    scope: &Scope<'_, impl Projector>,
    ff: &FeedForward,
    x: &SlabRows,
    counts: &mut [&mut SaturationCounter],
    histogram: Option<&mut BTreeMap<u32, u64>>,
) -> Result<SlabRows> {
    if !matches!(ff, FeedForward::Moe { .. })
        && let Some(backend) = scope.scorer.projector.warm_body()
    {
        let names = network_names(scope);
        let output = backend.swiglu_resident(network_weights(scope, &names)?, x.input())?;
        return retain_output(output, counts);
    }
    feed_forward(scope, ff, x.input(), counts, histogram)
}

fn feed_forward(
    scope: &Scope<'_, impl Projector>,
    ff: &FeedForward,
    x: WarmInput<'_>,
    counts: &mut [&mut SaturationCounter],
    histogram: Option<&mut BTreeMap<u32, u64>>,
) -> Result<SlabRows> {
    let host = match x {
        WarmInput::Host(rows) => Some(rows),
        WarmInput::Resident(_) => None,
    };
    let FeedForward::Moe { slots, .. } = ff else {
        return network(
            scope,
            host.ok_or(Error::Projection("expected host dense input"))?,
            counts,
            None,
        )
        .map(SlabRows::Host);
    };
    let projector = &scope.scorer.projector;
    let backend = projector.warm_body();
    if let Some(resident) = backend.and_then(|body| body.routed_block()) {
        return route_resident(scope, resident, x, slots, counts, histogram);
    }
    let prepared = if let Some(host) = host
        && backend.is_none()
        && projector.supports_shared_projections()
    {
        let name = scope.name("gate.weight");
        let weights = scope.scorer.weights.matrix(&name)?;
        let inputs = collect_buffer(host.iter().map(Vec::as_slice))?;
        match projector.prepare_projection_input(weights, &inputs) {
            Some(Ok(prepared)) => Some(prepared),
            Some(Err(error)) => {
                let error = crate::allowance::retry_projection(error)?;
                projector.projection_fallback(weights, &error)?;
                None
            }
            None => None,
        }
    } else {
        None
    };
    let (logits, bias) = if let Some(backend) = backend {
        let name = scope.name("gate.weight");
        let weights = scope.scorer.weights.matrix(&name)?;
        let bias = scope.direct("gate.e_score_correction_bias")?;
        (
            apply_outputs(backend.moe_router(weights, x)?, counts)?,
            bias,
        )
    } else {
        let x = host.ok_or(Error::Projection("expected host router input"))?;
        let logits = if let Some(prepared) = prepared.as_deref() {
            let [logits] = project_paths_selected(
                scope,
                [("gate.weight", None)],
                x,
                counts,
                Some((prepared, None)),
            )?;
            logits
        } else {
            project(scope, "gate.weight", x, counts)?
        };
        (logits, scope.direct("gate.e_score_correction_bias")?)
    };
    let (by_slot, routes, mut routed) =
        time_host_stage(&scope.scorer.projector, HostStage::Routing, || {
            let mut by_slot = BTreeMap::<_, Vec<(usize, u32)>>::new();
            let mut routes = buffer(logits.len())?;
            let mut routed = buffer(logits.len())?;
            for (row, logits) in logits.iter().enumerate() {
                let mut choices = routing::route(logits, &bias, slots)?;
                choices.sort_unstable_by_key(|choice| choice.slot);
                for choice in &choices {
                    let weight =
                        u32::try_from(choice.weight).map_err(|_| Error::Domain("router weight"))?;
                    let bucket = by_slot.entry(choice.slot).or_default();
                    grow_buffer(bucket, 1)?;
                    bucket.push((row, weight));
                }
                routed.push(buffer(choices.len())?);
                routes.push(choices);
            }
            if let Some(histogram) = histogram {
                for (&slot, rows) in &by_slot {
                    *histogram.entry(slot).or_default() += rows.len() as u64;
                }
            }
            Ok::<_, Error>((by_slot, routes, routed))
        })?;
    if let Some(backend) = backend {
        return resident_experts(scope, backend, x, &by_slot, counts);
    }
    let run_expert = |expert: &Scope<'_, _>,
                      counts: &mut [&mut SaturationCounter],
                      selected: Option<&[usize]>| {
        let x = host.ok_or(Error::Projection("expected host expert input"))?;
        let inputs = match selected {
            Some(rows) => collect_buffer(rows.iter().map(|&row| x[row].as_slice()))?,
            None => collect_buffer(x.iter().map(Vec::as_slice))?,
        };
        network(
            expert,
            &inputs,
            counts,
            prepared.as_deref().map(|packed| (packed, selected)),
        )
    };
    // Append each row to its selected slots in slab order. Visiting those
    // buckets in ascending slot order makes routed[row] align with
    // routes[row], so combine keeps the same weights and single rounding.
    for (slot, rows) in by_slot {
        let expert = scope.sub(&format!("experts.{slot}"));
        let rows = collect_buffer(rows.into_iter().map(|(row, _)| row))?;
        let mut pending = buffer(rows.len())?;
        pending.resize(rows.len(), SaturationCounter::default());
        let outputs = run_expert(
            &expert,
            &mut collect_buffer(pending.iter_mut())?,
            Some(&rows),
        )?;
        for ((row, output), count) in rows.into_iter().zip(outputs).zip(pending) {
            routed[row].push(output);
            counts[row].add(count.count())?;
        }
    }
    let shared = run_expert(&scope.sub("shared_experts"), counts, None)?;
    time_host_stage(&scope.scorer.projector, HostStage::Routing, || {
        try_collect_buffer(routes.iter().zip(&routed).zip(&shared).zip(counts).map(
            |(((route, routed), shared), count)| routing::combine(route, routed, shared, count),
        ))
    })
    .map(SlabRows::Host)
}

fn route_resident(
    scope: &Scope<'_, impl Projector>,
    backend: &dyn WarmRoutedBlock,
    input: WarmInput<'_>,
    slots: &[nacre_model::ExpertSlot],
    counts: &mut [&mut SaturationCounter],
    histogram: Option<&mut BTreeMap<u32, u64>>,
) -> Result<SlabRows> {
    let mut names = buffer(slots.len())?;
    for slot in slots {
        names.push(
            slot.enabled
                .then(|| network_names(&scope.sub(&format!("experts.{}", slot.id)))),
        );
    }
    let mut metadata = buffer(slots.len())?;
    for (&slot, names) in slots.iter().zip(&names) {
        let projections = names
            .as_ref()
            .map(|names| network_weights(scope, names))
            .transpose()?;
        metadata.push(RoutedSlot { slot, projections });
    }
    let router = scope.name("gate.weight");
    let shared = network_names(&scope.sub("shared_experts"));
    let bias = scope.direct("gate.e_score_correction_bias")?;
    let result = backend.run(
        input,
        RoutedBlock {
            router: scope.scorer.weights.matrix(&router)?,
            correction_bias: &bias,
            slots: &metadata,
            shared: network_weights(scope, &shared)?,
        },
        histogram.is_some(),
    )?;
    if let Some(histogram) = histogram {
        let assignments = counts.len() as u128 * routing::WINNERS as u128;
        if result.histogram.len() != slots.len()
            || result
                .histogram
                .iter()
                .map(|&n| u128::from(n))
                .sum::<u128>()
                != assignments
            || slots.iter().zip(result.histogram.iter()).any(|(slot, &n)| {
                n > counts.len() as u64
                    || (!slot.enabled && n != 0)
                    || histogram
                        .get(&slot.id)
                        .is_some_and(|old| old.checked_add(n).is_none())
            })
        {
            return Err(Error::Projection("resident router histogram"));
        }
        let output = retain_output(result.output, counts)?;
        for (slot, &n) in slots
            .iter()
            .zip(result.histogram.iter())
            .filter(|(_, n)| **n != 0)
        {
            *histogram.entry(slot.id).or_default() += n;
        }
        return Ok(output);
    }
    if !result.histogram.is_empty() {
        return Err(Error::Projection("unexpected resident router histogram"));
    }
    retain_output(result.output, counts)
}

fn resident_experts(
    scope: &Scope<'_, impl Projector>,
    backend: &dyn super::device::WarmBody,
    input: WarmInput<'_>,
    by_slot: &BTreeMap<u32, Vec<(usize, u32)>>,
    counts: &mut [&mut SaturationCounter],
) -> Result<SlabRows> {
    let names = collect_buffer(
        by_slot
            .keys()
            .map(|slot| network_names(&scope.sub(&format!("experts.{slot}")))),
    )?;
    let experts = try_collect_buffer(by_slot.values().zip(&names).map(|(rows, names)| {
        let weights = network_weights(scope, names)?;
        Ok(ExpertBatch { weights, rows })
    }))?;
    let shared_names = network_names(&scope.sub("shared_experts"));
    let shared = network_weights(scope, &shared_names)?;
    retain_output(backend.moe_experts(input, &experts, shared)?, counts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    use crate::weights::ProjectionPathOutput;
    use crate::{A, ProjectionOutput};

    #[derive(Default)]
    struct SharedCpu {
        chains: Cell<usize>,
        selections: Cell<usize>,
        reject_chain_once: Cell<bool>,
    }

    struct PreparedCpu<'a> {
        projector: &'a SharedCpu,
        rows: Vec<Vec<i32>>,
    }

    impl PreparedProjectionInput for PreparedCpu<'_> {
        fn project(
            &self,
            paths: &[ProjectionPath<'_>],
            indices: Option<&[usize]>,
        ) -> Result<Vec<Vec<ProjectionPathOutput>>> {
            let inputs = if let Some(indices) = indices {
                self.projector.selections.update(|count| count + 1);
                indices
                    .iter()
                    .map(|&row| self.rows[row].as_slice())
                    .collect::<Vec<_>>()
            } else {
                self.rows.iter().map(Vec::as_slice).collect()
            };
            self.projector.project_shared(paths, &inputs)
        }
    }

    impl Projector for SharedCpu {
        fn project(
            &self,
            weights: ProjectionWeights<'_>,
            input: &[i32],
        ) -> Result<ProjectionOutput> {
            GroupProjector.project(weights, input)
        }

        fn batches_prefill_layers(&self) -> bool {
            true
        }

        fn supports_shared_projections(&self) -> bool {
            true
        }

        fn project_shared(
            &self,
            paths: &[ProjectionPath<'_>],
            inputs: &[&[i32]],
        ) -> Result<Vec<Vec<ProjectionPathOutput>>> {
            if paths.iter().any(|path| path.next.is_some()) {
                self.chains.update(|count| count + 1);
                if self.reject_chain_once.replace(false) {
                    return Err(Error::Projection("shared path test failure"));
                }
            }
            paths
                .iter()
                .map(|path| {
                    GroupProjector
                        .project_batch(path.first, inputs)?
                        .into_iter()
                        .map(|output| {
                            let result = if let Some(next) = path.next {
                                ProjectionPathOutput {
                                    output: GroupProjector.project(next, &output.values)?,
                                    intermediate_saturations: output.saturations,
                                }
                            } else {
                                ProjectionPathOutput {
                                    output,
                                    intermediate_saturations: 0,
                                }
                            };
                            Ok(result)
                        })
                        .collect()
                })
                .collect()
        }

        fn prepare_projection_input(
            &self,
            _weights: ProjectionWeights<'_>,
            inputs: &[&[i32]],
        ) -> Option<Result<Box<dyn PreparedProjectionInput + '_>>> {
            Some(Ok(Box::new(PreparedCpu {
                projector: self,
                rows: inputs.iter().map(|row| row.to_vec()).collect(),
            })))
        }
    }

    #[test]
    fn shared_paths_and_retry_match_reference_prefill() {
        let mut weights = Weights::zero(Config::nacre_tiny()).unwrap();
        let names = weights
            .table()
            .iter()
            .map(|tensor| tensor.name.clone())
            .collect::<Vec<_>>();
        for (tensor, name) in names.iter().enumerate() {
            for (index, weight) in weights.tensor_mut(name).unwrap().iter_mut().enumerate() {
                *weight = if name.ends_with("norm.weight") {
                    1.0
                } else {
                    [0.125, -0.5, 0.25, 1.0, -0.25][(index + index / 17 + tensor) % 5]
                };
            }
        }
        let inputs = [
            Sequence {
                ids: vec![1, 0, 3, 5, 2],
                first: 1,
            },
            Sequence {
                ids: vec![4, 6, 2, 1],
                first: 2,
            },
        ];
        let reference = Scorer::from_weights(&weights)
            .unwrap()
            .score_prefill(&inputs, 3)
            .unwrap();
        let projector = SharedCpu {
            reject_chain_once: Cell::new(true),
            ..Default::default()
        };
        let scorer = Scorer::new(&weights, projector).unwrap();
        assert_eq!(scorer.score_prefill(&inputs, 3).unwrap(), reference);
        assert!(scorer.projector().chains.get() > 1);
        assert!(scorer.projector().selections.get() > 0);
        assert!(!scorer.projector().reject_chain_once.get());
    }

    #[test]
    fn expert_buckets_match_scalar_routing_with_hot_and_disabled_slots() {
        let mut config = Config::nacre_tiny();
        let layer = config
            .layers
            .iter_mut()
            .position(|layer| {
                if let FeedForward::Moe { slots, .. } = &mut layer.feed_forward {
                    slots[1].enabled = false;
                    true
                } else {
                    false
                }
            })
            .unwrap();
        let h = config.layers[layer].h;
        let mut weights = Weights::zero(config).unwrap();
        let prefix = format!("layers.{layer}.mlp");
        let router = weights
            .tensor_mut(&format!("{prefix}.gate.weight"))
            .unwrap();
        for (slot, row) in router.chunks_exact_mut(h).enumerate() {
            row[0] = (slot as f32 - 6.0) / 4.0;
        }
        weights
            .tensor_mut(&format!("{prefix}.gate.e_score_correction_bias"))
            .unwrap()[..2]
            .fill(16.0);
        let names = weights
            .table()
            .iter()
            .filter(|spec| spec.name.starts_with(&prefix) && spec.name.ends_with("_proj.weight"))
            .map(|spec| spec.name.clone())
            .collect::<Vec<_>>();
        for (tensor, name) in names.iter().enumerate() {
            for (i, weight) in weights.tensor_mut(name).unwrap().iter_mut().enumerate() {
                *weight = [0.125, -0.5, 0.25, 1.0, -0.25][(i + i / 17 + tensor) % 5];
            }
        }
        let scorer = Scorer::from_weights(&weights).unwrap();
        let scope = Scope::new(&scorer, prefix);
        let ff = &scorer.config().layers[layer].feed_forward;
        let inputs = (0..FORWARD_ROWS)
            .map(|row| (0..h).map(|i| A * ((i + row) as i32 % 4 - 2)).collect())
            .collect::<Vec<_>>();
        let mut histogram = BTreeMap::new();
        let mut counts = [SaturationCounter::default(); FORWARD_ROWS];
        let outputs = feed_forward(
            &scope,
            ff,
            WarmInput::Host(&inputs),
            &mut counts.iter_mut().collect::<Vec<_>>(),
            Some(&mut histogram),
        )
        .unwrap();
        let SlabRows::Host(outputs) = outputs else {
            panic!("expected host expert outputs");
        };
        assert_eq!(histogram[&0], FORWARD_ROWS as u64);
        assert!(!histogram.contains_key(&1));
        assert!(histogram.values().any(|&count| count < FORWARD_ROWS as u64));
        let mut expected_histogram = BTreeMap::new();
        let mut probes = ProbeRecorder::default();
        let mut site = probes.site(0, layer as u32);
        for ((input, output), count) in inputs.iter().zip(outputs).zip(counts) {
            let mut expected_count = SaturationCounter::default();
            let expected = super::super::feed_forward(
                &scope,
                ff,
                input,
                &mut expected_count,
                &mut site,
                |choices| {
                    for choice in choices {
                        *expected_histogram.entry(choice.slot).or_default() += 1;
                    }
                },
            )
            .unwrap();
            assert_eq!(output, expected);
            assert_eq!(count, expected_count);
        }
        assert_eq!(histogram, expected_histogram);
    }
}
