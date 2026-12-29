//! Spec 03 forward wiring with one growing cache per independent sequence.
mod batch;
pub use batch::SHARED_CONTEXT_IDS;
#[doc(hidden)]
pub mod device;
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Read, Seek, Write};
use std::sync::Arc;
use std::time::{Duration, Instant};

use nacre_model::{AttentionKind, AttentionShape, Config, FeedForward, Weights};

use crate::allowance::{
    HostAllocations, PrefillGrant, buffer, capacity_bytes, check_heap, collect_buffer, grow_buffer,
    try_collect_buffer,
};
use crate::arithmetic::activations;
use crate::jobs::{self, ChoiceJob, validate_ids};
use crate::kda::{self, HeadState};
use crate::mixing::{self, Mix, STREAMS};
use crate::nonlinear::{Softmax, layer_norm, rms_fixed, sig_a, silu, softmax};
use crate::routing;
use crate::sparse::{self, POOL_SIZE};
use crate::vector::{Answer, Case, MODEL_WIDE, ProbeRecorder, ProbeSite};
use crate::weights::{
    FallbackCounts, GroupProjector, HostStage, ProjectionWeights, Projector, QuantizedWeights,
    count_fallbacks, embedding_checked, project_batch_checked, project_checked, time_host_stage,
};
use crate::{Choices, Error, Generation, Mode, Result, SaturationCounter, Sequence};

// Bound the live returned i32 vocabulary logits even when the caller asks
// for all T positions at once. Backend scratch and the causal cache have
// their own allocation policies.
const PREFILL_LOGIT_BYTES: usize = 64 * 1024 * 1024;

/// The most prompt positions one session prefill slab holds, when a job's
/// admission allows that many forward rows. Wider slabs let the routed
/// experts' projections batch and divide; at launch shape 128 rows measured
/// slower than 64 (the slab's activations leave the caches).
pub const SESSION_PREFILL_ROWS: usize = 64;
/// Forward-row bytes one session prefill slab holds at most.
const SESSION_PREFILL_BYTES: u128 = 96 << 20;

/// Rows of one session prefill slab for `config`: [`SESSION_PREFILL_ROWS`],
/// or fewer where their forward rows exceed 96 MiB. A job admits this many
/// rows of [`PrefillMemory::per_forward_row`] bytes, or steps down.
pub fn session_prefill_rows(config: &Config) -> usize {
    let row = prefill_memory(config).per_forward_row.max(1);
    (SESSION_PREFILL_BYTES / row).clamp(1, SESSION_PREFILL_ROWS as u128) as usize
}

thread_local! {
    /// Forward rows a session prefill on this thread may hold at once.
    static PREFILL_ROWS: std::cell::Cell<usize> = const { std::cell::Cell::new(1) };
}

/// Run `work` with every session prefill on this thread taking up to `rows`
/// known prompt positions per slab, layer by layer, on backends that batch
/// prefill layers on the host. The caller has admitted `rows` forward rows
/// ([`PrefillMemory::per_forward_row`] each) for the job. Caches, hidden
/// states, saturation counts and every later output equal the serial path,
/// which one row (the default) keeps.
pub fn with_prefill_rows<T>(rows: usize, work: impl FnOnce() -> T) -> T {
    struct Restore(usize);
    impl Drop for Restore {
        fn drop(&mut self) {
            PREFILL_ROWS.set(self.0);
        }
    }
    let _restore = Restore(PREFILL_ROWS.replace(rows.max(1)));
    work()
}

/// The forward rows a session prefill on this thread may hold at once.
pub fn prefill_rows() -> usize {
    PREFILL_ROWS.get()
}

/// Conservative live host sizes derived from the validated layer geometry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrefillMemory {
    pub per_context_id: u128,
    pub per_sequence: u128,
    pub per_forward_row: u128,
}

pub fn prefill_memory(config: &Config) -> PrefillMemory {
    use nacre_model::{AttentionShape, FeedForward};
    let word = size_of::<i32>() as u128;
    let vec = size_of::<Vec<i32>>() as u128;
    let mut id = 0;
    let mut fixed = 0;
    let mut row = config.h as u128 * word * 4;
    for layer in &config.layers {
        if layer.bypass {
            continue;
        }
        // Per-layer state and the growth slack of Vec-backed causal caches.
        let attention = match layer.shape {
            AttentionShape::Linear { b, c } => {
                let (b, c) = (b as u128, c as u128);
                fixed +=
                    b * (vec + c * c * size_of::<i64>() as u128) + 3 * 4 * (vec + b * c * word);
                b * c * 12
            }
            AttentionShape::Sparse {
                a,
                u,
                w,
                q,
                k,
                j,
                i,
            } => {
                let (a, u, w, q, k, j, i) = (
                    a as u128, u as u128, w as u128, q as u128, k as u128, j as u128, i as u128,
                );
                id += 2 * (vec + a * (u + w) * word) + (2 * (vec + i * word)).div_ceil(4);
                id += size_of::<(i32, usize)>() as u128;
                fixed += 8 * (vec + i * word);
                4 * (a * (u + w) + q + k + j * i + j)
            }
        };
        let ff = match &layer.feed_forward {
            FeedForward::Dense { width } => 4 * *width as u128,
            FeedForward::Moe { width, slots } => 4 * *width as u128 * 5 + slots.len() as u128 * 3,
        };
        row += word * (attention + ff + 12 * layer.h as u128) + 32 * vec;
    }
    PrefillMemory {
        per_context_id: id,
        per_sequence: fixed + (config.n as u128 + 1) * 16 * vec,
        per_forward_row: row,
    }
}

fn prefill_slab_rows(rows: usize, requested: usize, byte_budget: usize) -> Result<usize> {
    if requested == 0 {
        return Err(Error::InvalidInput("zero prefill batch size"));
    }
    let row_bytes = rows
        .checked_mul(size_of::<i32>())
        .ok_or(Error::Allocation("prefill logit row"))?;
    if row_bytes == 0 || row_bytes > byte_budget {
        return Err(Error::Allocation("prefill logit budget"));
    }
    // Divide first so even usize::MAX requests cannot overflow the sizing.
    Ok(requested.min(byte_budget / row_bytes))
}

/// A preallocated file for a single CPU vocabulary row, reused in target order.
pub struct LogitScratch<'a> {
    pub file: &'a mut File,
    pub tile_words: usize,
    pub completed_rows: &'a mut usize,
}

#[derive(Default)]
pub struct PrefillWorkspace<'a> {
    pub scratch: HostAllocations<'a>,
    pub logits: Option<LogitScratch<'a>>,
}

fn nested_capacity<T>(rows: &Vec<Vec<T>>) -> u128 {
    capacity_bytes::<Vec<T>>(rows.capacity())
        + rows
            .iter()
            .map(|row| capacity_bytes::<T>(row.capacity()))
            .sum::<u128>()
}

fn embedding_streams(row: Vec<i32>) -> Result<Vec<i32>> {
    let mut streams = buffer(row.len() * STREAMS)?;
    for _ in 0..STREAMS {
        streams.extend_from_slice(&row);
    }
    Ok(streams)
}

fn generation_buffers(limit: u32, mode: Mode) -> Result<jobs::GenerationBuffers> {
    let rows = if matches!(mode, Mode::Seeded(_)) {
        crate::V
    } else {
        0
    };
    check_heap(capacity_bytes::<u32>(rows) + capacity_bytes::<u32>(limit as usize))?;
    let buffers = jobs::GenerationBuffers::new(limit, mode)?;
    check_heap(0)?;
    Ok(buffers)
}

fn projection_output_bytes<T>(weights: ProjectionWeights<'_>, rows: usize) -> Result<u128> {
    capacity_bytes::<i32>(weights.rows)
        .checked_mul(rows as u128)
        .and_then(|bytes| bytes.checked_add(capacity_bytes::<T>(rows)))
        .ok_or_else(|| {
            use crate::allowance::{Cause, ResourceKind::HostBytes, local_resource};
            local_resource(HostBytes, Cause::SizeOverflow, u128::MAX)
        })
}

fn spill_io(error: io::Error) -> Error {
    use crate::allowance::{Cause, ResourceKind::StorageBytes};
    let cause = match error.kind() {
        io::ErrorKind::StorageFull => Cause::Limit,
        _ => Cause::Allocation,
    };
    crate::allowance::local_resource(StorageBytes, cause, capacity_bytes::<i32>(crate::V))
}

fn spill_loss(
    projector: &impl Projector,
    matrix: ProjectionWeights<'_>,
    input: &[i32],
    target: u32,
    saturation: &mut SaturationCounter,
    spill: &mut LogitScratch<'_>,
    account: HostAllocations<'_>,
) -> Result<u64> {
    loss_from_spilled_logits(matrix.rows, target, spill, account, |first, tile| {
        let mut weights = matrix;
        weights.first_row += first;
        weights.rows = tile.len();
        let bytes = capacity_bytes::<i32>(weights.rows);
        let mut logits_capacity = account.track(bytes)?;
        check_heap(bytes)?;
        let logits = project_checked(projector, weights, input, saturation)?;
        check_heap(0)?;
        logits_capacity.resize(capacity_bytes::<i32>(logits.capacity()))?;
        for (out, value) in tile.iter_mut().zip(logits) {
            *out = value.to_le_bytes();
        }
        Ok(())
    })
}

fn loss_from_spilled_logits(
    rows: usize,
    target: u32,
    spill: &mut LogitScratch<'_>,
    account: HostAllocations<'_>,
    mut project: impl FnMut(usize, &mut [[u8; 4]]) -> Result<()>,
) -> Result<u64> {
    let completed = spill
        .completed_rows
        .checked_add(1)
        .ok_or(Error::Overflow("completed file-backed vocabulary rows"))?;
    let width = spill.tile_words.min(rows);
    if width == 0 {
        return Err(Error::InvalidInput("zero file-backed logit tile"));
    }
    let (mut tile, _tile) = account.vector::<[u8; 4]>(width)?;
    let mut maximum = i32::MIN;
    let mut target_value = None;
    spill.file.rewind().map_err(spill_io)?;
    for first in (0..rows).step_by(width) {
        tile.resize(width.min(rows - first), [0; 4]);
        project(first, &mut tile)?;
        for word in &tile {
            maximum = maximum.max(i32::from_le_bytes(*word));
        }
        if let Some(value) = (target as usize)
            .checked_sub(first)
            .and_then(|i| tile.get(i))
        {
            target_value = Some(i32::from_le_bytes(*value));
        }
        spill
            .file
            .write_all(tile.as_flattened())
            .map_err(spill_io)?;
    }
    spill.file.rewind().map_err(spill_io)?;
    let (mut values, _values) = account.vector::<i32>(width)?;
    let mut sum = 0;
    for first in (0..rows).step_by(width) {
        crate::allowance::checkpoint()?;
        tile.resize(width.min(rows - first), [0; 4]);
        spill
            .file
            .read_exact(tile.as_flattened_mut())
            .map_err(spill_io)?;
        values.clear();
        values.extend(tile.iter().copied().map(i32::from_le_bytes));
        sum += crate::nonlinear::softmax_sum(&values, maximum)?;
    }
    let tick = jobs::token_loss_from_denominator(
        maximum,
        target_value.ok_or(Error::InvalidInput("target ID"))?,
        sum,
    )?;
    *spill.completed_rows = completed;
    Ok(tick)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SaturationCounts {
    pub embedding: SaturationCounter,
    pub mixing: SaturationCounter,
    pub kda: SaturationCounter,
    pub sparse: SaturationCounter,
    pub feed_forward: SaturationCounter,
    pub head: SaturationCounter,
    pub mtp: SaturationCounter,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScoredLoss {
    pub loss: u64,
    pub saturations: SaturationCounts,
}

/// Exclusive elapsed time in each part of a non-bypassed layer, plus selected
/// token/slot pairs. Attention and feed-forward kinds are given by the config.
#[derive(Debug, Default)]
pub struct LayerStageCounters {
    pub mixing: Duration,
    pub attention: Duration,
    pub feed_forward: Duration,
    pub routes: BTreeMap<u32, u64>,
}

/// Exclusive intervals on the calling thread, including synchronous CPU
/// retries. Time outside the listed stages can be derived by the caller.
#[derive(Debug, Default)]
pub struct StageCounters {
    pub layers: Vec<LayerStageCounters>,
    pub head: Duration,
    pub loss: Duration,
    pub fallbacks: FallbackCounts,
    /// Scored ticks in target order, with context omitted.
    pub target_ticks: Vec<Vec<u64>>,
}

impl StageCounters {
    fn record_target(&mut self, sequence: usize, loss: u64) {
        if let Some(ticks) = self.target_ticks.get_mut(sequence) {
            ticks.push(loss);
        }
    }
}

fn timed<T>(elapsed: Option<&mut Duration>, run: impl FnOnce() -> T) -> T {
    if let Some(elapsed) = elapsed {
        let start = Instant::now();
        let result = run();
        *elapsed += start.elapsed();
        result
    } else {
        run()
    }
}

/// One immutable, fully weight-validated model and its projection backend.
/// The caller resolves the authenticated manifest to the supplied weights.
pub struct Scorer<P = GroupProjector> {
    weights: Arc<QuantizedWeights>,
    projector: P,
    prefill_kda: Option<fn(&P) -> &dyn kda::PrefillBackend>,
}

impl Scorer {
    /// Construct the production integer reference scorer for an authenticated model.
    pub fn from_weights(weights: &Weights) -> Result<Self> {
        Self::new(weights, GroupProjector)
    }

    pub fn from_quantized(weights: QuantizedWeights) -> Self {
        Self::with_quantized(weights, GroupProjector)
    }

    pub fn from_store(
        store: &nacre_store::Store,
        manifest: &nacre_store::Manifest,
    ) -> Result<Self> {
        Ok(Self::from_quantized(QuantizedWeights::from_store(
            store, manifest,
        )?))
    }

    /// Load a snapshot under an authenticated definition selection, such as
    /// the archived historical selector set when replaying its own network.
    pub fn from_store_with_definitions(
        store: &nacre_store::Store,
        manifest: &nacre_store::Manifest,
        definitions: crate::ScorerDefinitions,
    ) -> Result<Self> {
        Ok(Self::from_quantized(
            QuantizedWeights::from_store_with_definitions(store, manifest, definitions)?,
        ))
    }

    /// Quantize the exact version already authenticated and pinned by the
    /// store. Sessions retain this immutable snapshot through head changes.
    pub fn from_pinned(version: &nacre_store::PinnedVersion) -> Result<Self> {
        Self::from_store(version.store(), version.manifest())
    }

    pub fn requantize(
        &self,
        store: &nacre_store::Store,
        patch: &nacre_store::VerifiedPatch<'_>,
    ) -> Result<Self> {
        Ok(Self::from_quantized(self.weights.requantize(store, patch)?))
    }
}

impl<P: Projector> Scorer<P> {
    pub fn new(weights: &Weights, projector: P) -> Result<Self> {
        Ok(Self::with_quantized(
            QuantizedWeights::new(weights)?,
            projector,
        ))
    }

    /// Attach a backend built from this immutable snapshot without
    /// quantizing or reading model fields again (same as `with_quantized`).
    pub fn from_quantized_with_projector(weights: QuantizedWeights, projector: P) -> Self {
        Self::with_quantized(weights, projector)
    }

    /// Use an already validated snapshot with a projection backend prepared
    /// for that version (including snapshots loaded or patched via the store).
    pub fn with_quantized(weights: QuantizedWeights, projector: P) -> Self {
        Self::with_shared_quantized(Arc::new(weights), projector)
    }

    /// Use the same validated snapshot with independent backend instances.
    pub fn with_shared_quantized(weights: Arc<QuantizedWeights>, projector: P) -> Self {
        Self {
            weights,
            projector,
            prefill_kda: None,
        }
    }

    /// Reuse this validated snapshot with another projection backend.
    pub fn with_projector<Q: Projector>(&self, projector: Q) -> Scorer<Q> {
        Scorer::with_shared_quantized(Arc::clone(&self.weights), projector)
    }

    /// Use a device recurrence for layer-wise compact prefill.
    pub fn with_prefill_kda(mut self, backend: fn(&P) -> &dyn kda::PrefillBackend) -> Self {
        self.prefill_kda = Some(backend);
        self
    }

    pub fn config(&self) -> &Config {
        self.weights.config()
    }

    pub fn quantized_weights(&self) -> &QuantizedWeights {
        &self.weights
    }

    /// The shared snapshot, for a projection crew over these weights.
    pub fn shared_quantized(&self) -> Arc<QuantizedWeights> {
        Arc::clone(&self.weights)
    }

    /// Access the prepared backend when constructing a new version while
    /// sessions continue to borrow this immutable scorer.
    pub fn projector(&self) -> &P {
        &self.projector
    }

    pub fn into_projector(self) -> P {
        self.projector
    }

    pub fn session(&self) -> Result<Session<'_, P>> {
        self.session_with_host_kda(true)
    }

    fn session_with_host_kda(&self, host_kda: bool) -> Result<Session<'_, P>> {
        let mut layers = buffer(self.config().n)?;
        for layer in &self.config().layers {
            let state = if layer.bypass {
                LayerState::Bypass
            } else {
                match layer.attention {
                    AttentionKind::Linear => {
                        LayerState::Linear(LinearCache::new(layer.shape, host_kda)?)
                    }
                    AttentionKind::Sparse => LayerState::Sparse(SparseCache::default()),
                }
            };
            layers.push(state);
        }
        Ok(Session {
            scorer: self,
            layers,
            position: 0,
            poisoned: false,
            diagnostics: SaturationCounts::default(),
        })
    }

    pub fn draft_session(&self) -> DraftSession<'_, P> {
        DraftSession {
            scorer: self,
            cache: SparseCache::default(),
            position: 0,
            poisoned: false,
            diagnostics: SaturationCounts::default(),
        }
    }

    fn embedding(&self, id: u32, saturation: &mut SaturationCounter) -> Result<Vec<i32>> {
        let weights = self.weights.row("embed_tokens.weight", id as usize)?;
        embedding_checked(&self.projector, weights, saturation)
    }

    fn head(&self, hidden: &[i32], saturation: &mut SaturationCounter) -> Result<Vec<i32>> {
        let weights = self.weights.matrix("lm_head.weight")?;
        check_heap(capacity_bytes::<i32>(weights.rows))?;
        let output = project_checked(&self.projector, weights, hidden, saturation)?;
        check_heap(0)?;
        Ok(output)
    }

    /// Compute losses in input order. Each item starts from a new cache, and
    /// earlier unscored context advances state without a vocabulary projection.
    pub fn score(&self, items: &[Sequence]) -> Result<Vec<u64>> {
        collect_buffer(
            self.score_with_diagnostics(items)?
                .into_iter()
                .map(|item| item.loss),
        )
    }

    pub fn score_with_diagnostics(&self, items: &[Sequence]) -> Result<Vec<ScoredLoss>> {
        if self.projector.batches_prefill_layers() {
            return self.score_prefill(items, 32);
        }
        jobs::validate_sequences(items)?;
        let mut losses = buffer(items.len())?;
        for item in items {
            losses.push(self.score_item(item, &mut ProbeRecorder::default())?);
        }
        Ok(losses)
    }

    fn score_item(&self, item: &Sequence, probes: &mut ProbeRecorder<'_>) -> Result<ScoredLoss> {
        let mut session = self.session()?;
        let mut loss = 0u64;
        for (position, &id) in item.ids[..item.ids.len() - 1].iter().enumerate() {
            let hidden = session.push_hidden_with_probes(id, probes)?;
            if position + 1 >= item.first as usize {
                let logits = session.logits_for(&hidden)?;
                check_heap(capacity_bytes::<u32>(logits.len()))?;
                let (nll, full) =
                    jobs::token_loss_with_distribution(&logits, item.ids[position + 1])?;
                record_prediction(probes, position, &logits, Some((&full, nll)))?;
                loss = loss
                    .checked_add(nll)
                    .ok_or(Error::Overflow("sequence loss"))?;
            }
        }
        Ok(ScoredLoss {
            loss,
            saturations: *session.diagnostics(),
        })
    }

    /// Causal prefill with a batched vocabulary projection. Backends may
    /// share model weights across positions and independent sequences, while
    /// recurrence and attention advance in position order for each sequence.
    /// Full-vocabulary host slabs hold at most 64 MiB of i32 logits.
    pub fn score_prefill(&self, items: &[Sequence], batch_size: usize) -> Result<Vec<ScoredLoss>> {
        self.score_prefill_with_budget(items, batch_size, PREFILL_LOGIT_BYTES, None, None)
    }

    /// Score through the same prefill path and collect per-stage diagnostics.
    pub fn score_prefill_profiled(
        &self,
        items: &[Sequence],
        batch_size: usize,
    ) -> Result<(Vec<ScoredLoss>, StageCounters)> {
        let mut counters = StageCounters {
            layers: collect_buffer((0..self.config().n).map(|_| LayerStageCounters::default()))?,
            ..StageCounters::default()
        };
        let (scores, fallbacks) = count_fallbacks(|| {
            self.score_prefill_with_budget(
                items,
                batch_size,
                PREFILL_LOGIT_BYTES,
                None,
                Some(&mut counters),
            )
        });
        counters.fallbacks = fallbacks;
        Ok((scores?, counters))
    }

    /// Execute an admitted plan. The caller retains its reservation through
    /// completion. On error the caller can still read attempted fallback counts.
    pub fn score_prefill_admitted(
        &self,
        items: &[Sequence],
        grant: PrefillGrant,
        target_ticks: bool,
        counters: &mut StageCounters,
    ) -> Result<Vec<ScoredLoss>> {
        self.score_prefill_workspace(
            items,
            grant,
            target_ticks,
            counters,
            PrefillWorkspace::default(),
        )
    }

    pub fn score_prefill_workspace(
        &self,
        items: &[Sequence],
        grant: PrefillGrant,
        target_ticks: bool,
        counters: &mut StageCounters,
        workspace: PrefillWorkspace<'_>,
    ) -> Result<Vec<ScoredLoss>> {
        jobs::validate_sequences(items)?;
        let memory = prefill_memory(self.config());
        let state_bytes = memory.per_context_id * grant.state_ids as u128
            + memory.per_sequence * grant.rows.min(items.len()) as u128;
        if state_bytes > grant.state_bytes {
            return Err(Error::Allocation("prefill state byte budget"));
        }
        *counters = StageCounters::default();
        counters.layers = buffer(self.config().n)?;
        counters
            .layers
            .resize_with(self.config().n, LayerStageCounters::default);
        if target_ticks {
            counters.target_ticks = buffer(items.len())?;
            for item in items {
                counters
                    .target_ticks
                    .push(buffer(item.ids.len() - item.first as usize)?);
            }
        }
        let (result, fallbacks) = count_fallbacks(|| {
            self.score_prefill_with_workspace(
                items,
                grant.rows,
                grant.logit_bytes,
                Some(grant.state_ids),
                Some(counters),
                workspace,
            )
        });
        counters.fallbacks = fallbacks;
        if result.is_err() {
            counters.target_ticks.clear();
        }
        result
    }

    fn score_prefill_with_budget(
        &self,
        items: &[Sequence],
        batch_size: usize,
        byte_budget: usize,
        admitted_state_ids: Option<usize>,
        counters: Option<&mut StageCounters>,
    ) -> Result<Vec<ScoredLoss>> {
        self.score_prefill_with_workspace(
            items,
            batch_size,
            byte_budget,
            admitted_state_ids,
            counters,
            PrefillWorkspace::default(),
        )
    }

    fn score_prefill_with_workspace(
        &self,
        items: &[Sequence],
        batch_size: usize,
        byte_budget: usize,
        admitted_state_ids: Option<usize>,
        mut counters: Option<&mut StageCounters>,
        mut workspace: PrefillWorkspace<'_>,
    ) -> Result<Vec<ScoredLoss>> {
        jobs::validate_sequences(items)?;
        if batch_size == 0 {
            return Err(Error::InvalidInput("zero prefill batch size"));
        }
        let head = self.weights.matrix("lm_head.weight")?;
        if admitted_state_ids.is_some_and(|ids| items.iter().any(|item| item.ids.len() > ids)) {
            return Err(Error::Allocation("prefill state budget"));
        }
        let slab_rows = if workspace.logits.is_some() {
            1
        } else {
            prefill_slab_rows(head.rows, batch_size, byte_budget)?
        };
        let admitted_rows = admitted_state_ids.map(|_| slab_rows);
        if let Some((body, compact_head)) = self.projector.compact_prefill_limits()
            && (workspace.logits.is_none()
                || self
                    .projector
                    .warm_body()
                    .is_some_and(|body| body.supports_logit_spill()))
        {
            let batch_size = admitted_rows.unwrap_or(batch_size);
            let rows = batch_size.min(body);
            let head_rows = batch_size.min(compact_head);
            if rows == 0 || head_rows == 0 {
                return Err(Error::Projection("zero compact prefill slab limit"));
            }
            return batch::score(
                self,
                items,
                head,
                rows,
                batch::HeadPlan {
                    rows: head_rows,
                    compact: true,
                    admitted_state_ids,
                    scratch: workspace.scratch,
                    logits: workspace.logits,
                },
                counters,
            );
        }
        if slab_rows > 1 && self.projector.batches_prefill_layers() {
            return batch::score(
                self,
                items,
                head,
                admitted_rows.unwrap_or(slab_rows.min(batch::FORWARD_ROWS)),
                batch::HeadPlan {
                    rows: admitted_rows.unwrap_or(slab_rows.min(batch::HEAD_ROWS)),
                    compact: false,
                    admitted_state_ids,
                    scratch: workspace.scratch,
                    logits: None,
                },
                counters,
            );
        }
        let mut losses = buffer(items.len())?;
        for (sequence, item) in items.iter().enumerate() {
            let mut session = self.session()?;
            let mut state = workspace.scratch.track(0)?;
            if workspace.scratch.enabled() {
                state.resize(session.prefill_capacity())?;
            }
            let mut loss = 0u64;
            let ids = &item.ids[..item.ids.len() - 1];
            // Advance unscored context without calculating head logits.
            let (context, scored) = ids.split_at(item.first as usize - 1);
            for &id in context {
                session.push_hidden_counted(id, counters.as_deref_mut())?;
                if workspace.scratch.enabled() {
                    state.resize(session.prefill_capacity())?;
                }
            }
            let mut start = item.first as usize;
            for batch in scored.chunks(slab_rows) {
                let (mut hidden, _hidden_index) = workspace.scratch.vector(batch.len())?;
                for &id in batch {
                    hidden.push(session.push_hidden_counted(id, counters.as_deref_mut())?);
                    if workspace.scratch.enabled() {
                        state.resize(session.prefill_capacity())?;
                    }
                }
                let _hidden = workspace.scratch.track(
                    hidden
                        .iter()
                        .map(|row| capacity_bytes::<i32>(row.capacity()))
                        .sum(),
                )?;
                if let Some(spill) = workspace.logits.as_mut() {
                    let tick = timed(counters.as_deref_mut().map(|c| &mut c.head), || {
                        spill_loss(
                            &self.projector,
                            head,
                            &hidden[0],
                            item.ids[start],
                            &mut session.diagnostics.head,
                            spill,
                            workspace.scratch,
                        )
                    })?;
                    if let Some(counts) = counters.as_deref_mut() {
                        counts.record_target(sequence, tick);
                    }
                    loss = loss
                        .checked_add(tick)
                        .ok_or(Error::Overflow("sequence loss"))?;
                    start += 1;
                    continue;
                }
                let (mut inputs, _inputs) = workspace.scratch.vector(hidden.len())?;
                inputs.extend(hidden.iter().map(Vec::as_slice));
                let bytes = projection_output_bytes::<Vec<i32>>(head, inputs.len())?;
                let mut logits_capacity = workspace.scratch.track(bytes)?;
                check_heap(bytes)?;
                let logits = timed(counters.as_deref_mut().map(|c| &mut c.head), || {
                    project_batch_checked(
                        &self.projector,
                        head,
                        &inputs,
                        &mut session.diagnostics.head,
                    )
                })?;
                check_heap(0)?;
                logits_capacity.resize(nested_capacity(&logits))?;
                let end = start + batch.len();
                let started = counters.as_ref().map(|_| Instant::now());
                {
                    for (row, &target) in logits.into_iter().zip(&item.ids[start..end]) {
                        let tick = jobs::token_loss(&row, target)?;
                        if let Some(counts) = counters.as_deref_mut() {
                            counts.record_target(sequence, tick);
                        }
                        loss = loss
                            .checked_add(tick)
                            .ok_or(Error::Overflow("sequence loss"))?;
                    }
                }
                if let Some((counts, started)) = counters.as_deref_mut().zip(started) {
                    counts.loss += started.elapsed();
                }
                start = end;
            }
            losses.push(ScoredLoss {
                loss,
                saturations: *session.diagnostics(),
            });
        }
        Ok(losses)
    }

    pub fn choices(&self, prefix: &[u32], alternatives: &[u32]) -> Result<Choices> {
        Ok(self.choices_with_diagnostics(prefix, alternatives)?.0)
    }

    pub fn choices_with_diagnostics(
        &self,
        prefix: &[u32],
        alternatives: &[u32],
    ) -> Result<(Choices, SaturationCounts)> {
        let job = ChoiceJob {
            prefix,
            alternatives,
        };
        job.validate()?;
        self.choice_job(job, &mut ProbeRecorder::default())
    }

    /// Validate every job before creating any forward cache or projecting
    /// any weights, then return restricted masses in caller order.
    pub fn choices_batch(&self, items: &[ChoiceJob<'_>]) -> Result<Vec<Choices>> {
        jobs::validate_choice_batch(items)?;
        let mut answers = buffer(items.len())?;
        for &item in items {
            answers.push(self.choice_job(item, &mut ProbeRecorder::default())?.0);
        }
        Ok(answers)
    }

    fn choice_job(
        &self,
        job: ChoiceJob<'_>,
        probes: &mut ProbeRecorder<'_>,
    ) -> Result<(Choices, SaturationCounts)> {
        let mut session = self.session()?;
        let mut hidden = Vec::new();
        if probes.is_empty() {
            hidden = session.prefill_hidden(job.prefix)?;
        } else {
            for &id in job.prefix {
                hidden = session.push_hidden_with_probes(id, probes)?;
            }
        }
        let logits = session.logits_for(&hidden)?;
        record_prediction(probes, job.prefix.len() - 1, &logits, None)?;
        let answer = jobs::choices(&logits, job.alternatives)?;
        Ok((answer, *session.diagnostics()))
    }

    pub fn generate(&self, prompt: &[u32], limit: u32, mode: Mode) -> Result<Generation> {
        Ok(self.generate_with_diagnostics(prompt, limit, mode)?.0)
    }

    pub fn verify_generation(
        &self,
        prompt: &[u32],
        limit: u32,
        mode: Mode,
        claimed: &Generation,
    ) -> Result<()> {
        jobs::validate_generation(prompt, limit)?;
        let mut session = self.session()?;
        if prompt.len() > 1 {
            session.prefill_hidden(&prompt[..prompt.len() - 1])?;
        }
        jobs::verify_generation(&prompt[prompt.len() - 1..], limit, mode, claimed, |id| {
            session.push(id)
        })
    }

    pub fn generate_with_diagnostics(
        &self,
        prompt: &[u32],
        limit: u32,
        mode: Mode,
    ) -> Result<(Generation, SaturationCounts)> {
        jobs::validate_generation(prompt, limit)?;
        self.generate_job(prompt, limit, mode, &mut ProbeRecorder::default())
    }

    fn generate_job(
        &self,
        prompt: &[u32],
        limit: u32,
        mode: Mode,
        probes: &mut ProbeRecorder<'_>,
    ) -> Result<(Generation, SaturationCounts)> {
        let generation = generation_buffers(limit, mode)?;
        let mut session = self.session()?;
        // Pre-fill preceding prompt positions without unnecessary logits.
        let context = &prompt[..prompt.len() - 1];
        if probes.is_empty() {
            if !context.is_empty() {
                session.prefill_hidden(context)?;
            }
        } else {
            for &id in context {
                session.push_hidden_with_probes(id, probes)?;
            }
        }
        let answer = generation.run(&prompt[prompt.len() - 1..], |id| {
            let hidden = session.push_hidden_with_probes(id, probes)?;
            let logits = session.logits_for(&hidden)?;
            record_prediction(probes, session.position() - 1, &logits, None)?;
            Ok(logits)
        })?;
        Ok((answer, *session.diagnostics()))
    }

    /// Execute a validated fixture using the same single-job routines as
    /// ordinary scoring, choices and generation.
    pub(crate) fn evaluate_case(
        &self,
        job: &Case,
        probes: &mut ProbeRecorder<'_>,
    ) -> Result<Answer> {
        Ok(match job {
            Case::Sequence(sequence) => Answer::Loss {
                loss: self.score_item(sequence, probes)?.loss,
            },
            Case::Choices {
                prefix,
                alternatives,
            } => {
                let (choices, _) = self.choice_job(
                    ChoiceJob {
                        prefix,
                        alternatives,
                    },
                    probes,
                )?;
                Answer::Choices {
                    masses: choices.masses,
                    sum: choices.sum,
                }
            }
            Case::Generate {
                prompt,
                limit,
                mode,
            } => Answer::Generation(self.generate_job(prompt, *limit, *mode, probes)?.0),
        })
    }

    pub(crate) fn evaluate_draft(
        &self,
        job: &Case,
        answer: &Answer,
        probes: &mut ProbeRecorder<'_>,
    ) -> Result<()> {
        if let Some(last) = probes.last_position(self.config().n as u32) {
            // MTP is optional and cannot change the main answer. Replay only
            // actual adjacent pairs, including the final target/output when
            // one exists, to advance the independent draft cache causally.
            let (prefix, suffix): (&[u32], &[u32]) = match (job, answer) {
                (Case::Sequence(sequence), _) => (&sequence.ids, &[]),
                (Case::Choices { prefix, .. }, _) => (prefix, &[]),
                (Case::Generate { prompt, .. }, Answer::Generation(generation)) => {
                    (prompt, &generation.ids)
                }
                _ => return Err(Error::Fixture("job and answer tag")),
            };
            let mut main = self.session()?;
            let mut draft = self.draft_session();
            let mut pairs = prefix.iter().chain(suffix).copied().peekable();
            for _ in 0..=last {
                let Some(id) = pairs.next() else { break };
                let Some(&next) = pairs.peek() else { break };
                let hidden = main.push_hidden(id)?;
                draft.push_hidden_with_probes(&hidden, next, probes)?;
            }
        }
        Ok(())
    }
}

fn record_prediction(
    probes: &mut ProbeRecorder<'_>,
    position: usize,
    logits: &[i32],
    scored: Option<(&Softmax, u64)>,
) -> Result<()> {
    let mut site = probes.site(position, MODEL_WIDE);
    site.record("logit", |c| {
        logits.get(c[0] as usize).copied().map(i128::from)
    });
    if site.requested("mass") || site.requested("sum") {
        // Use the distribution that actually produced the scored NLL.
        // Choices and greedy generation need the full softmax for probes
        // only, so compute it from their raw logits on demand.
        let computed;
        let full = if let Some((full, _)) = scored {
            full
        } else {
            computed = softmax(logits)?;
            &computed
        };
        site.record("mass", |c| {
            full.masses().get(c[0] as usize).copied().map(i128::from)
        });
        site.record("sum", |_| Some(i128::from(full.sum())));
    }
    if let Some((_, nll)) = scored {
        site.record("nll", |_| Some(i128::from(nll)));
    }
    Ok(())
}

/// Phases of one layer exposed for benchmark attribution.
#[derive(Clone, Copy, Debug)]
pub enum ForwardPhase {
    Mixing,
    Attention,
    FeedForward,
}

enum ForwardEvent<'a> {
    Timing(ForwardPhase, Duration),
    Routes(&'a [routing::RouterChoice]),
}

/// Exact cache state for a single main-model sequence. A forward failure may
/// have advanced some layers, so the session is poisoned and cannot be reused.
/// A caller can always create a new session and replay with a working backend.
pub struct Session<'a, P> {
    scorer: &'a Scorer<P>,
    layers: Vec<LayerState>,
    position: usize,
    poisoned: bool,
    diagnostics: SaturationCounts,
}

impl<P: Projector> Session<'_, P> {
    fn prefill_capacity(&self) -> u128 {
        capacity_bytes::<LayerState>(self.layers.capacity())
            + self
                .layers
                .iter()
                .map(|layer| match layer {
                    LayerState::Bypass => 0,
                    LayerState::Linear(cache) => {
                        capacity_bytes::<HeadState>(cache.heads.capacity())
                            + cache
                                .convolution
                                .iter()
                                .map(|history| {
                                    capacity_bytes::<Vec<i32>>(history.previous.capacity())
                                        + history
                                            .previous
                                            .iter()
                                            .map(|row| capacity_bytes::<i32>(row.capacity()))
                                            .sum::<u128>()
                                })
                                .sum::<u128>()
                    }
                    LayerState::Sparse(cache) => {
                        capacity_bytes::<Vec<i32>>(cache.kv.capacity())
                            + capacity_bytes::<Vec<i32>>(cache.pools.capacity())
                            + cache.retained_payload
                            + nested_capacity(&cache.pending_keys)
                            + nested_capacity(&cache.pending_gates)
                    }
                })
                .sum::<u128>()
    }
    pub fn model_hash(&self) -> nacre_store::Hash {
        self.scorer.weights.model_hash()
    }

    pub const fn position(&self) -> usize {
        self.position
    }
    pub const fn diagnostics(&self) -> &SaturationCounts {
        &self.diagnostics
    }

    /// Consume an input ID and return h[t], the main normalized hidden state.
    pub fn push_hidden(&mut self, id: u32) -> Result<Vec<i32>> {
        self.push_hidden_with_probes(id, &mut ProbeRecorder::default())
    }

    fn push_hidden_with_probes(
        &mut self,
        id: u32,
        probes: &mut ProbeRecorder<'_>,
    ) -> Result<Vec<i32>> {
        self.push_hidden_observed::<false>(id, probes, |_, _| {})
    }

    /// Advance one position while timing layer work for the CPU benchmark.
    #[doc(hidden)]
    pub fn push_hidden_profiled(
        &mut self,
        id: u32,
        mut observe: impl FnMut(usize, ForwardPhase, Duration),
    ) -> Result<Vec<i32>> {
        self.push_hidden_observed::<true>(id, &mut ProbeRecorder::default(), |layer, event| {
            if let ForwardEvent::Timing(phase, elapsed) = event {
                observe(layer, phase, elapsed);
            }
        })
    }

    fn push_hidden_counted(
        &mut self,
        id: u32,
        counters: Option<&mut StageCounters>,
    ) -> Result<Vec<i32>> {
        let Some(counters) = counters else {
            return self.push_hidden(id);
        };
        self.push_hidden_observed::<true>(id, &mut ProbeRecorder::default(), |layer, event| {
            let counters = &mut counters.layers[layer];
            match event {
                ForwardEvent::Timing(ForwardPhase::Mixing, elapsed) => counters.mixing += elapsed,
                ForwardEvent::Timing(ForwardPhase::Attention, elapsed) => {
                    counters.attention += elapsed
                }
                ForwardEvent::Timing(ForwardPhase::FeedForward, elapsed) => {
                    counters.feed_forward += elapsed
                }
                ForwardEvent::Routes(routes) => {
                    for route in routes {
                        *counters.routes.entry(route.slot).or_default() += 1;
                    }
                }
            }
        })
    }

    fn push_hidden_observed<const PROFILE: bool>(
        &mut self,
        id: u32,
        probes: &mut ProbeRecorder<'_>,
        observe: impl FnMut(usize, ForwardEvent<'_>),
    ) -> Result<Vec<i32>> {
        if self.poisoned {
            return Err(Error::Projection("invalidated forward cache"));
        }
        if self.position >= self.scorer.config().t || id as usize >= self.scorer.config().v {
            return Err(Error::InvalidInput("sequence position or token ID"));
        }
        // A callback or backend can unwind after some layers have advanced.
        self.poisoned = true;
        let hidden = self.advance::<PROFILE>(id, probes, observe)?;
        self.position += 1;
        self.poisoned = false;
        Ok(hidden)
    }

    /// Consume a nonempty chunk of context in causal order and return its
    /// last hidden state. The cache and all rounded recurrent states are
    /// retained across subsequent calls. Under [`with_prefill_rows`] the
    /// positions advance in slabs, layer by layer, with the same result.
    pub fn prefill_hidden(&mut self, ids: &[u32]) -> Result<Vec<i32>> {
        if self.poisoned {
            return Err(Error::Projection("invalidated forward cache"));
        }
        validate_ids(ids, 1, self.scorer.config().t - self.position)?;
        let rows = self.prefill_slab_rows(ids.len());
        if rows > 1 {
            return batch::prefill(self, ids, rows);
        }
        let mut hidden = Vec::new();
        for &id in ids {
            hidden = self.push_hidden(id)?;
        }
        Ok(hidden)
    }

    /// Positions per slab of a prefill of `ids` positions: the thread's
    /// admitted rows, halved until the operation's heap admits their forward
    /// rows. One row is the serial path, as is any backend that does not
    /// batch prefill layers on the host.
    fn prefill_slab_rows(&self, ids: usize) -> usize {
        let projector = &self.scorer.projector;
        if !projector.batches_prefill_layers() || projector.warm_body().is_some() {
            return 1;
        }
        let row = prefill_memory(self.scorer.config()).per_forward_row;
        let mut rows = PREFILL_ROWS.get().min(ids);
        while rows > 1 && check_heap(row.saturating_mul(rows as u128)).is_err() {
            rows /= 2;
        }
        rows
    }

    /// Project a hidden state through the untied vocabulary head.
    pub fn logits_for(&mut self, hidden: &[i32]) -> Result<Vec<i32>> {
        if self.poisoned {
            return Err(Error::Projection("invalidated forward cache"));
        }
        self.scorer.head(hidden, &mut self.diagnostics.head)
    }

    pub fn push(&mut self, id: u32) -> Result<Vec<i32>> {
        let hidden = self.push_hidden(id)?;
        self.poisoned = true;
        let logits = self.scorer.head(&hidden, &mut self.diagnostics.head)?;
        self.poisoned = false;
        Ok(logits)
    }

    /// Continue with the unconsumed suffix of the prompt. The previous
    /// invocation leaves its last output ID unconsumed. Sampling restarts
    /// at position zero while the model cache keeps growing.
    pub fn generate_turn(&mut self, suffix: &[u32], limit: u32, mode: Mode) -> Result<Generation> {
        jobs::validate_generation(suffix, limit)?;
        if self.position + suffix.len() + limit as usize > crate::T {
            return Err(Error::InvalidInput("generation limit"));
        }
        if self.poisoned {
            return Err(Error::Projection("invalidated forward cache"));
        }
        let generation = generation_buffers(limit, mode)?;
        let (last, prefill) = suffix.split_last().expect("validated generation suffix");
        if !prefill.is_empty() {
            self.prefill_hidden(prefill)?;
        }
        let result = generation.run(std::slice::from_ref(last), |id| self.push(id));
        self.poisoned = result.is_err();
        result
    }

    fn advance<const PROFILE: bool>(
        &mut self,
        id: u32,
        probes: &mut ProbeRecorder<'_>,
        mut observe: impl FnMut(usize, ForwardEvent<'_>),
    ) -> Result<Vec<i32>> {
        let scorer = self.scorer;
        let config = scorer.config();
        let diagnostics = &mut self.diagnostics;
        let embedding = scorer.embedding(id, &mut diagnostics.embedding)?;
        probes
            .site(self.position, MODEL_WIDE)
            .record("embedding", |c| {
                embedding.get(c[0] as usize).copied().map(i128::from)
            });
        let mut streams = embedding_streams(embedding)?;
        for (index, (layer, cache)) in config.layers.iter().zip(&mut self.layers).enumerate() {
            if layer.bypass {
                continue;
            }
            let mut site = probes.site(self.position, index as u32);
            let scope = Scope::new(scorer, format!("layers.{index}"));
            let started = PROFILE.then(Instant::now);
            let (x, mix) = collapse(
                &scope,
                "attn",
                "input_layernorm.weight",
                &streams,
                layer.h,
                &mut diagnostics.mixing,
            )?;
            site.record("attn.mix", |c| {
                Some(i128::from(mix.matrix[c[0] as usize][c[1] as usize]))
            });
            if let Some(started) = started {
                observe(
                    index,
                    ForwardEvent::Timing(ForwardPhase::Mixing, started.elapsed()),
                );
            }
            let started = PROFILE.then(Instant::now);
            let attention = scope.sub("self_attn");
            let y = match cache {
                LayerState::Linear(cache) => cache.step(
                    config,
                    layer.shape,
                    &attention,
                    &x,
                    &mut diagnostics.kda,
                    &mut site,
                )?,
                LayerState::Sparse(cache) => cache.step(
                    config,
                    layer.shape,
                    &attention,
                    &x,
                    &mut diagnostics.sparse,
                    &mut site,
                )?,
                LayerState::Bypass => return Err(Error::Shape("layer cache")),
            };
            if let Some(started) = started {
                observe(
                    index,
                    ForwardEvent::Timing(ForwardPhase::Attention, started.elapsed()),
                );
            }
            let started = PROFILE.then(Instant::now);
            streams = mix.update(&streams, &y, &mut diagnostics.mixing)?;
            let (x, mix) = collapse(
                &scope,
                "ffn",
                "post_attention_layernorm.weight",
                &streams,
                layer.h,
                &mut diagnostics.mixing,
            )?;
            site.record("ffn.mix", |c| {
                Some(i128::from(mix.matrix[c[0] as usize][c[1] as usize]))
            });
            if let Some(started) = started {
                observe(
                    index,
                    ForwardEvent::Timing(ForwardPhase::Mixing, started.elapsed()),
                );
            }
            let started = PROFILE.then(Instant::now);
            let y = feed_forward(
                &scope.sub("mlp"),
                &layer.feed_forward,
                &x,
                &mut diagnostics.feed_forward,
                &mut site,
                |routes| {
                    if PROFILE {
                        observe(index, ForwardEvent::Routes(routes));
                    }
                },
            )?;
            if let Some(started) = started {
                observe(
                    index,
                    ForwardEvent::Timing(ForwardPhase::FeedForward, started.elapsed()),
                );
            }
            let started = PROFILE.then(Instant::now);
            streams = mix.update(&streams, &y, &mut diagnostics.mixing)?;
            if let Some(started) = started {
                observe(
                    index,
                    ForwardEvent::Timing(ForwardPhase::Mixing, started.elapsed()),
                );
            }
        }
        let mean = mixing::head_mean(&streams)?;
        let hidden = rms_fixed(
            &mean,
            Some(&scorer.weights.direct("norm.weight")?),
            config.initial_h(),
            &mut diagnostics.head,
        )?;
        probes
            .site(self.position, MODEL_WIDE)
            .record("hidden", |c| {
                hidden.get(c[0] as usize).copied().map(i128::from)
            });
        Ok(hidden)
    }
}

/// One independent MTP cache, evaluated on real adjacent input pairs only.
/// Its output has no effect on main scoring or sampling.
pub struct DraftSession<'a, P> {
    scorer: &'a Scorer<P>,
    cache: SparseCache,
    position: usize,
    poisoned: bool,
    diagnostics: SaturationCounts,
}

impl<P: Projector> DraftSession<'_, P> {
    pub fn model_hash(&self) -> nacre_store::Hash {
        self.scorer.weights.model_hash()
    }

    pub const fn position(&self) -> usize {
        self.position
    }
    pub const fn diagnostics(&self) -> &SaturationCounts {
        &self.diagnostics
    }

    /// Pair h[t] with token t+1, substituting only the embedding at t=0.
    pub fn push_hidden(&mut self, hidden: &[i32], next_id: u32) -> Result<Vec<i32>> {
        self.push_hidden_with_probes(hidden, next_id, &mut ProbeRecorder::default())
    }

    fn push_hidden_with_probes(
        &mut self,
        hidden: &[i32],
        next_id: u32,
        probes: &mut ProbeRecorder<'_>,
    ) -> Result<Vec<i32>> {
        if self.poisoned {
            return Err(Error::Projection("invalidated MTP cache"));
        }
        let config = self.scorer.config();
        if self.position >= config.t - 1 || next_id as usize >= config.v || hidden.len() != config.h
        {
            return Err(Error::InvalidInput("MTP pair"));
        }
        activations(hidden, config.h)?;
        self.poisoned = true;
        let draft = self.advance(hidden, next_id, probes)?;
        self.position += 1;
        self.poisoned = false;
        Ok(draft)
    }

    pub fn push(&mut self, hidden: &[i32], next_id: u32) -> Result<Vec<i32>> {
        let draft = self.push_hidden(hidden, next_id)?;
        self.poisoned = true;
        let logits = self.scorer.head(&draft, &mut self.diagnostics.mtp)?;
        self.poisoned = false;
        Ok(logits)
    }

    fn advance(
        &mut self,
        hidden: &[i32],
        next_id: u32,
        probes: &mut ProbeRecorder<'_>,
    ) -> Result<Vec<i32>> {
        let scorer = self.scorer;
        let config = scorer.config();
        let saturation = &mut self.diagnostics.mtp;
        let mut site = probes.site(self.position, config.n as u32);
        let scope = Scope::new(scorer, "mtp".into());
        let embedding = if self.position == 0 {
            let mut row = buffer(config.h)?;
            row.resize(config.h, 0);
            row
        } else {
            scorer.embedding(next_id, saturation)?
        };
        let divisor = config.initial_h();
        let mut joined = scope.rms("enorm.weight", &embedding, divisor, saturation)?;
        let hidden = scope.rms("hnorm.weight", hidden, divisor, saturation)?;
        grow_buffer(&mut joined, hidden.len())?;
        joined.extend(hidden);
        let mut x = scope.project("eh_proj.weight", &joined, saturation)?;
        let padding = config.h.saturating_sub(x.len());
        grow_buffer(&mut x, padding)?;
        x.resize(config.h, 0);
        let normalized = scope.rms("input_layernorm.weight", &x, divisor, saturation)?;
        let y = self.cache.step(
            config,
            config.mtp.shape,
            &scope.sub("self_attn"),
            &normalized,
            saturation,
            &mut site,
        )?;
        residual(&mut x, &y, saturation)?;
        let normalized = scope.rms("post_attention_layernorm.weight", &x, divisor, saturation)?;
        let y = feed_forward(
            &scope.sub("mlp"),
            &config.mtp.feed_forward,
            &normalized,
            saturation,
            &mut site,
            |_| {},
        )?;
        residual(&mut x, &y, saturation)?;
        let mut draft = scope.rms("shared_head.norm.weight", &x, divisor, saturation)?;
        let padding = config.h.saturating_sub(draft.len());
        grow_buffer(&mut draft, padding)?;
        draft.resize(config.h, 0);
        Ok(draft)
    }
}

fn residual(x: &mut [i32], y: &[i32], saturation: &mut SaturationCounter) -> Result<()> {
    if x.len() < y.len() {
        return Err(Error::Shape("residual output"));
    }
    for (x, &y) in x.iter_mut().zip(y) {
        *x = saturation.sat(i128::from(*x) + i128::from(y))?;
    }
    Ok(())
}

struct Scope<'a, P> {
    scorer: &'a Scorer<P>,
    prefix: String,
}

impl<'a, P: Projector> Scope<'a, P> {
    fn new(scorer: &'a Scorer<P>, prefix: String) -> Self {
        Self { scorer, prefix }
    }
    fn sub(&self, suffix: &str) -> Self {
        Self::new(self.scorer, self.name(suffix))
    }
    fn name(&self, suffix: &str) -> String {
        format!("{}.{suffix}", self.prefix)
    }
    fn direct(&self, suffix: &str) -> Result<Vec<i32>> {
        time_host_stage(&self.scorer.projector, HostStage::Conversions, || {
            self.scorer.weights.direct(&self.name(suffix))
        })
    }
    fn project(
        &self,
        suffix: &str,
        x: &[i32],
        saturation: &mut SaturationCounter,
    ) -> Result<Vec<i32>> {
        let name = self.name(suffix);
        let weights = self.scorer.weights.matrix(&name)?;
        check_heap(capacity_bytes::<i32>(weights.rows))?;
        project_checked(&self.scorer.projector, weights, x, saturation)
    }
    fn rms(
        &self,
        gain: &str,
        x: &[i32],
        divisor: usize,
        saturation: &mut SaturationCounter,
    ) -> Result<Vec<i32>> {
        rms_fixed(x, Some(&self.direct(gain)?), divisor, saturation)
    }
}

fn collapse(
    scope: &Scope<'_, impl Projector>,
    site: &str,
    norm: &str,
    streams: &[i32],
    h: usize,
    saturation: &mut SaturationCounter,
) -> Result<(Vec<i32>, Mix)> {
    let local = collapse_input(scope.scorer.config(), streams, h, saturation)?;
    let projected = scope.project(&format!("hc_{site}_fn"), &local, saturation)?;
    let scale = scope.direct(&format!("hc_{site}_scale"))?;
    let base = scope.direct(&format!("hc_{site}_base"))?;
    let gain = scope.direct(norm)?;
    collapse_output(scope, streams, &projected, &scale, &base, &gain, saturation)
}

fn collapse_input(
    config: &Config,
    streams: &[i32],
    h: usize,
    saturation: &mut SaturationCounter,
) -> Result<Vec<i32>> {
    let normalized = rms_fixed(streams, None, STREAMS * config.initial_h(), saturation)?;
    let mut local = buffer(STREAMS * h)?;
    for stream in normalized.chunks_exact(config.h) {
        local.extend_from_slice(&stream[..h]);
    }
    Ok(local)
}

fn collapse_output(
    scope: &Scope<'_, impl Projector>,
    streams: &[i32],
    projected: &[i32],
    scale: &[i32],
    base: &[i32],
    gain: &[i32],
    saturation: &mut SaturationCounter,
) -> Result<(Vec<i32>, Mix)> {
    let (collapsed, mix) = time_host_stage(&scope.scorer.projector, HostStage::Mixing, || {
        let mix = mixing::mix(projected, scale, base, saturation)?;
        Ok::<_, Error>((mix.collapse(streams, saturation)?, mix))
    })?;
    let row = time_host_stage(&scope.scorer.projector, HostStage::Norms, || {
        rms_fixed(
            &collapsed,
            Some(gain),
            scope.scorer.config().initial_h(),
            saturation,
        )
    })?;
    Ok((row, mix))
}

#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
enum LayerState {
    Bypass,
    Linear(LinearCache),
    Sparse(SparseCache),
}

#[derive(Default)]
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
struct ConvHistory {
    previous: Vec<Vec<i32>>,
}

impl ConvHistory {
    fn taps(&self, channel: usize, current: i32) -> [i32; 4] {
        let mut taps = [0; 4];
        let start = 3 - self.previous.len();
        for (offset, past) in self.previous.iter().enumerate() {
            taps[start + offset] = past[channel];
        }
        taps[3] = current;
        taps
    }

    fn remember(&mut self, projected: Vec<i32>) -> Result<()> {
        if self.previous.len() == 3 {
            self.previous.rotate_left(1);
            self.previous[2] = projected;
        } else {
            if self.previous.is_empty() {
                self.previous = buffer(3)?;
            }
            self.previous.push(projected);
        }
        Ok(())
    }

    fn step(
        &mut self,
        scope: &Scope<'_, impl Projector>,
        name: &str,
        projected: Vec<i32>,
        saturation: &mut SaturationCounter,
    ) -> Result<Vec<i32>> {
        let kernel = scope.name(&format!("{name}_conv1d.weight"));
        let weights = scope.scorer.weights.convolution(&kernel)?;
        let mut output = buffer(projected.len())?;
        for (i, &current) in projected.iter().enumerate() {
            let value = project_checked(
                &scope.scorer.projector,
                weights.single_row(i)?,
                &self.taps(i, current),
                saturation,
            )?;
            output.push(silu(value[0], saturation)?);
        }
        self.remember(projected)?;
        Ok(output)
    }
}

#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
struct LinearCache {
    convolution: [ConvHistory; 3],
    heads: Vec<HeadState>,
}

impl LinearCache {
    fn new(shape: AttentionShape, host_kda: bool) -> Result<Self> {
        let AttentionShape::Linear { b, c } = shape else {
            return Err(Error::Shape("linear cache"));
        };
        let mut heads = buffer(if host_kda { b } else { 0 })?;
        if host_kda {
            let cells = c
                .checked_mul(c)
                .ok_or(Error::Allocation("KDA state cells"))?;
            for _ in 0..b {
                check_heap(capacity_bytes::<i64>(cells))?;
                heads.push(HeadState::new(c)?);
            }
        }
        Ok(Self {
            convolution: Default::default(),
            heads,
        })
    }

    fn step(
        &mut self,
        config: &Config,
        shape: AttentionShape,
        scope: &Scope<'_, impl Projector>,
        x: &[i32],
        saturation: &mut SaturationCounter,
        site: &mut ProbeSite<'_, '_>,
    ) -> Result<Vec<i32>> {
        let projected = if scope.scorer.projector.supports_shared_projections() {
            let LinearInputs {
                q,
                k,
                v,
                f,
                beta,
                gate,
            } = batch::project_linear(scope, &[x], &mut [saturation])?;
            let [q, k, v, f, beta, gate] =
                [q, k, v, f, beta, gate].map(|mut rows| rows.pop().unwrap());
            LinearInputs {
                q,
                k,
                v,
                f,
                beta,
                gate,
            }
        } else {
            LinearInputs::project(x, |name, x| scope.project(name, x, saturation))?
        };
        let parameters = LinearParameters::new(scope)?;
        let heads = self.read(config, scope, projected, &parameters, saturation)?;
        let AttentionShape::Linear { c: channels, .. } = shape else {
            return Err(Error::Shape("linear cache"));
        };
        site.record("kda.state", |c| {
            self.heads
                .get(c[0] as usize)?
                .cells()
                .get(c[1] as usize * channels + c[2] as usize)
                .copied()
                .map(i128::from)
        });
        scope.project("o_proj.weight", &heads, saturation)
    }

    fn read(
        &mut self,
        config: &Config,
        scope: &Scope<'_, impl Projector>,
        mut input: LinearInputs<Vec<i32>>,
        parameters: &LinearParameters,
        saturation: &mut SaturationCounter,
    ) -> Result<Vec<i32>> {
        input.q = self.convolution[0].step(scope, "q", input.q, saturation)?;
        input.k = self.convolution[1].step(scope, "k", input.k, saturation)?;
        input.v = self.convolution[2].step(scope, "v", input.v, saturation)?;
        self.read_projected(
            &scope.scorer.projector,
            config,
            input,
            parameters,
            saturation,
        )
    }

    fn read_projected(
        &mut self,
        projector: &impl Projector,
        config: &Config,
        input: LinearInputs<Vec<i32>>,
        parameters: &LinearParameters,
        saturation: &mut SaturationCounter,
    ) -> Result<Vec<i32>> {
        let LinearInputs {
            q,
            k,
            v,
            mut f,
            beta,
            gate,
        } = input;
        residual(&mut f, &parameters.bias, saturation)?;
        let b = self.heads.len();
        let channels = q.len() / b;
        let mut heads = buffer(b * channels)?;
        for (b, state) in self.heads.iter_mut().enumerate() {
            let range = b * channels..(b + 1) * channels;
            let normalized = time_host_stage(projector, HostStage::Norms, || {
                kda::normalize_scaled(&q[range.clone()], &k[range.clone()], config.c)
            })?;
            let o = time_host_stage(projector, HostStage::RecurrentState, || {
                let decay = kda::decays(parameters.a_log[b], &f[range.clone()])?;
                check_heap(
                    capacity_bytes::<i64>(state.cells().len()) + capacity_bytes::<i32>(channels),
                )?;
                state.step(
                    &normalized,
                    &v[range.clone()],
                    &decay,
                    sig_a(beta[b])?,
                    saturation,
                )
            })?;
            append_linear_head(
                projector,
                config.c,
                &parameters.gain,
                &o,
                &gate[range],
                saturation,
                &mut heads,
            )?;
        }
        Ok(heads)
    }
}

fn append_linear_head(
    projector: &impl Projector,
    initial_channels: usize,
    gain: &[i32],
    read: &[i32],
    gate: &[i32],
    saturation: &mut SaturationCounter,
    heads: &mut Vec<i32>,
) -> Result<()> {
    let normalized = time_host_stage(projector, HostStage::Norms, || {
        rms_fixed(read, Some(gain), initial_channels, saturation)
    })?;
    time_host_stage(projector, HostStage::Activations, || {
        for (&read, &gate) in normalized.iter().zip(gate) {
            heads.push(saturation.gate(read, i64::from(sig_a(gate)?))?);
        }
        Ok(())
    })
}

struct LinearInputs<T> {
    q: T,
    k: T,
    v: T,
    f: T,
    beta: T,
    gate: T,
}

impl<T: std::ops::Deref> LinearInputs<T> {
    fn project(
        x: &T::Target,
        mut project: impl FnMut(&str, &T::Target) -> Result<T>,
    ) -> Result<Self> {
        let q = project("q_proj.weight", x)?;
        let k = project("k_proj.weight", x)?;
        let v = project("v_proj.weight", x)?;
        let f_a = project("f_a_proj.weight", x)?;
        let f = project("f_b_proj.weight", &f_a)?;
        let beta = project("b_proj.weight", x)?;
        let g_a = project("g_a_proj.weight", x)?;
        let gate = project("g_b_proj.weight", &g_a)?;
        Ok(Self {
            q,
            k,
            v,
            f,
            beta,
            gate,
        })
    }
}

struct LinearParameters {
    bias: Vec<i32>,
    a_log: Vec<i32>,
    gain: Vec<i32>,
}

impl LinearParameters {
    fn new(scope: &Scope<'_, impl Projector>) -> Result<Self> {
        Ok(Self {
            bias: scope.direct("dt_bias")?,
            a_log: scope.direct("A_log")?,
            gain: scope.direct("o_norm.weight")?,
        })
    }
}

#[derive(Default)]
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
struct SparseCache {
    kv: Vec<Vec<i32>>,
    pools: Vec<Vec<i32>>,
    pending_keys: Vec<Vec<i32>>,
    pending_gates: Vec<Vec<i32>>,
    retained_payload: u128,
}

impl SparseCache {
    fn step(
        &mut self,
        config: &Config,
        shape: AttentionShape,
        scope: &Scope<'_, impl Projector>,
        x: &[i32],
        saturation: &mut SaturationCounter,
        site: &mut ProbeSite<'_, '_>,
    ) -> Result<Vec<i32>> {
        let a = scope.project("q_a_proj.weight", x, saturation)?;
        let a = scope.rms("q_a_layernorm.weight", &a, config.q, saturation)?;
        let z = scope.project("kv_a_proj_with_mqa.weight", x, saturation)?;
        let z = scope.rms("kv_a_layernorm.weight", &z, config.k, saturation)?;
        let index = scope.sub("indexer");
        let projected = SparseInputs {
            q: scope.project("q_b_proj.weight", &a, saturation)?,
            kv: scope.project("kv_b_proj.weight", &z, saturation)?,
            query: index.project("wq_b.weight", &a, saturation)?,
            key: index.project("wk.weight", x, saturation)?,
            gate: index.project("index_kpool_compress_gate", x, saturation)?,
            weights: index.project("weights_proj.weight", x, saturation)?,
        };
        let parameters = SparseParameters::new(&index)?;
        let output = self.read(config, shape, projected, &parameters, saturation, site)?;
        scope.project("o_proj.weight", &output, saturation)
    }

    fn read(
        &mut self,
        config: &Config,
        shape: AttentionShape,
        input: SparseInputs<Vec<i32>>,
        parameters: &SparseParameters,
        saturation: &mut SaturationCounter,
        site: &mut ProbeSite<'_, '_>,
    ) -> Result<Vec<i32>> {
        let AttentionShape::Sparse { i, .. } = shape else {
            return Err(Error::Shape("sparse cache"));
        };
        let group = config.i;
        let mut key = buffer(i)?;
        for ((x, gain), bias) in input
            .key
            .chunks_exact(group)
            .zip(parameters.gain.chunks_exact(group))
            .zip(parameters.bias.chunks_exact(group))
        {
            key.extend(layer_norm(x, gain, bias, saturation)?);
        }
        let input = SparseInputs { key, ..input };
        self.read_normalized(config, shape, input, &parameters.ape, saturation, site)
    }

    fn read_normalized(
        &mut self,
        config: &Config,
        shape: AttentionShape,
        input: SparseInputs<Vec<i32>>,
        ape: &[i32],
        saturation: &mut SaturationCounter,
        site: &mut ProbeSite<'_, '_>,
    ) -> Result<Vec<i32>> {
        let AttentionShape::Sparse { a: heads, u, w, .. } = shape else {
            return Err(Error::Shape("sparse cache"));
        };
        let SparseInputs {
            q,
            kv,
            query,
            key,
            gate,
            weights,
        } = input;
        grow_buffer(&mut self.kv, 1)?;
        grow_buffer(&mut self.pending_keys, 1)?;
        grow_buffer(&mut self.pending_gates, 1)?;
        self.retained_payload += capacity_bytes::<i32>(kv.capacity());
        self.kv.push(kv);
        self.pending_keys.push(key);
        self.pending_gates.push(gate);
        if self.pending_keys.len() == POOL_SIZE {
            let pool =
                sparse::compress_pool(&self.pending_keys, &self.pending_gates, ape, saturation)?;
            grow_buffer(&mut self.pools, 1)?;
            self.retained_payload += capacity_bytes::<i32>(pool.capacity());
            self.pools.push(pool);
            self.pending_keys.clear();
            self.pending_gates.clear();
        }
        let weights = sparse::index_weights_scaled(&weights, config.j, saturation)?;
        let scores =
            try_collect_buffer(self.pools.iter().map(|pool| {
                sparse::pool_score_scaled(&query, pool, &weights, config.i, saturation)
            }))?;
        let selected = sparse::select_pools(&scores, self.kv.len())?;
        site.record("pool.score", |c| {
            scores.get(c[0] as usize).copied().map(i128::from)
        });
        site.record("pool.id", |c| {
            selected.pools.get(c[0] as usize).map(|&id| id as i128)
        });
        let mut output = buffer(heads * w)?;
        for (head, q) in q.chunks_exact(u).enumerate() {
            output.extend(sparse::attend_head_scaled(
                q,
                &self.kv,
                &selected.positions,
                head,
                w,
                config.u,
                saturation,
            )?);
        }
        Ok(output)
    }
}

struct SparseInputs<T> {
    q: T,
    kv: T,
    query: T,
    key: T,
    gate: T,
    weights: T,
}

struct SparseParameters {
    gain: Vec<i32>,
    bias: Vec<i32>,
    ape: Vec<i32>,
}

impl SparseParameters {
    fn new(index: &Scope<'_, impl Projector>) -> Result<Self> {
        Ok(Self {
            gain: index.direct("k_norm.weight")?,
            bias: index.direct("k_norm.bias")?,
            ape: index.direct("index_kpool_compress_ape")?,
        })
    }
}

fn network(
    scope: &Scope<'_, impl Projector>,
    x: &[i32],
    saturation: &mut SaturationCounter,
) -> Result<Vec<i32>> {
    let gate = scope.project("gate_proj.weight", x, saturation)?;
    let up = scope.project("up_proj.weight", x, saturation)?;
    let intermediate = routing::swiglu(&gate, &up, saturation)?;
    scope.project("down_proj.weight", &intermediate, saturation)
}

fn feed_forward(
    scope: &Scope<'_, impl Projector>,
    ff: &FeedForward,
    x: &[i32],
    saturation: &mut SaturationCounter,
    site: &mut ProbeSite<'_, '_>,
    observe_routes: impl FnOnce(&[routing::RouterChoice]),
) -> Result<Vec<i32>> {
    match ff {
        FeedForward::Dense { .. } => network(scope, x, saturation),
        FeedForward::Moe { slots, .. } => {
            let logits = scope.project("gate.weight", x, saturation)?;
            let bias = scope.direct("gate.e_score_correction_bias")?;
            let mut choices = routing::route(&logits, &bias, slots)?;
            observe_routes(&choices);
            site.record("router.id", |c| {
                choices
                    .get(c[0] as usize)
                    .map(|choice| i128::from(choice.slot))
            });
            site.record("router.weight", |c| {
                choices
                    .get(c[0] as usize)
                    .map(|choice| i128::from(choice.weight))
            });
            // Reduction order from 01. The exact integer sum is order independent.
            choices.sort_unstable_by_key(|choice| choice.slot);
            let mut outputs = buffer(choices.len())?;
            for choice in &choices {
                outputs.push(network(
                    &scope.sub(&format!("experts.{}", choice.slot)),
                    x,
                    saturation,
                )?);
            }
            let shared = network(&scope.sub("shared_experts"), x, saturation)?;
            routing::combine(&choices, &outputs, &shared, saturation)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};

    use super::*;
    use crate::weights::{ExactProjector, ProjectionOutput, ProjectionWeights};
    use crate::{A, T, V};

    #[test]
    fn choice_batch_preflight() {
        #[derive(Default)]
        struct CountingProjector(Cell<usize>);
        impl Projector for CountingProjector {
            fn read_embedding(&self, weights: ProjectionWeights<'_>) -> Result<ProjectionOutput> {
                self.0.set(self.0.get() + 1);
                GroupProjector.read_embedding(weights)
            }
            fn project(
                &self,
                weights: ProjectionWeights<'_>,
                input: &[i32],
            ) -> Result<ProjectionOutput> {
                self.0.set(self.0.get() + 1);
                GroupProjector.project(weights, input)
            }
        }

        let mut weights = Weights::zero(Config::nacre_tiny()).unwrap();
        for name in ["embed_tokens.weight", "norm.weight", "lm_head.weight"] {
            weights.tensor_mut(name).unwrap()[0] = 1.0;
        }
        let scorer = Scorer::new(&weights, CountingProjector::default()).unwrap();
        let prefix = [0; 64];
        let alternatives: [u32; 32] = std::array::from_fn(|i| i as u32);
        let job = ChoiceJob {
            prefix: &prefix,
            alternatives: &alternatives,
        };
        let mut batch = vec![job; crate::MAX_JOBS];
        assert_eq!(crate::validate_choice_batch(&batch), Ok(()));

        let extra_prefix = [0; 65];
        let extra_alternatives: [u32; 33] = std::array::from_fn(|i| i as u32);
        let last = batch.len() - 1;
        for invalid in [
            ChoiceJob {
                prefix: &extra_prefix,
                ..job
            },
            ChoiceJob {
                alternatives: &extra_alternatives,
                ..job
            },
            ChoiceJob {
                alternatives: &[1, 1],
                ..job
            },
            ChoiceJob {
                alternatives: &[0, V as u32],
                ..job
            },
            ChoiceJob {
                prefix: &[V as u32],
                ..job
            },
            ChoiceJob { prefix: &[], ..job },
        ] {
            batch[last] = invalid;
            assert!(scorer.choices_batch(&batch).is_err());
            assert_eq!(scorer.projector().0.get(), 0);
        }
        batch[last] = job;
        batch.push(job);
        assert!(scorer.choices_batch(&batch).is_err());
        assert_eq!(scorer.projector().0.get(), 0);

        let max_prefix = vec![0; T];
        assert!(
            crate::validate_choice_batch(&[ChoiceJob {
                prefix: &max_prefix[..T - 1],
                ..job
            }])
            .is_ok()
        );
        assert!(
            scorer
                .choices_batch(&[ChoiceJob {
                    prefix: &max_prefix,
                    ..job
                }])
                .is_err()
        );
        assert!(scorer.choices_batch(&[]).is_err());
        assert_eq!(scorer.projector().0.get(), 0);

        // The global maximum is at token 0 for prefix [0]. Omitting it from
        // the alternatives must still produce full P masses for equal logits.
        let batch = [
            ChoiceJob {
                prefix: &[0],
                alternatives: &[2, 0],
            },
            ChoiceJob {
                prefix: &[0],
                alternatives: &[5, 4],
            },
            ChoiceJob {
                prefix: &[1],
                alternatives: &[0, 2],
            },
        ];
        let answers = scorer.choices_batch(&batch).unwrap();
        assert!(scorer.projector().0.get() > 0);
        assert_eq!(answers[0].logits, [0, 262112]);
        assert_eq!(answers[0].masses, [19675873, crate::P as u32]);
        assert_eq!(answers[0].sum, crate::P as u64 + 19675873);
        assert_eq!(answers[1].logits, [0, 0]);
        assert_eq!(answers[1].masses, [crate::P as u32; 2]);
        assert_eq!(answers[1].sum, 2 * crate::P as u64);
        assert_eq!(answers[2].logits, [0, 0]);
        assert_eq!(answers[2].masses, [crate::P as u32; 2]);
    }

    #[test]
    fn prefill_slab_sizing() {
        let row_bytes = V * size_of::<i32>();
        let budget = 2 * row_bytes;
        assert_eq!(prefill_slab_rows(V, 1, budget).unwrap(), 1);
        for requested in [3, 64, T, usize::MAX] {
            assert_eq!(prefill_slab_rows(V, requested, budget).unwrap(), 2);
        }
        // A maximum-length scored suffix would require about 605 GiB of
        // logits in a single batch. Check the calculation without allocating.
        assert_eq!((T as u64 - 1) * row_bytes as u64, 649_613_184_000);
        let rows = prefill_slab_rows(V, T - 1, PREFILL_LOGIT_BYTES).unwrap();
        assert!(rows * row_bytes <= PREFILL_LOGIT_BYTES);
        assert!((rows + 1) * row_bytes > PREFILL_LOGIT_BYTES);
        assert!(prefill_slab_rows(V, 1, row_bytes - 1).is_err());
        assert!(prefill_slab_rows(usize::MAX, 1, usize::MAX).is_err());
        assert!(prefill_slab_rows(V, 0, budget).is_err());
    }

    #[test]
    fn loss_prefill_bounds_live_logit_rows() {
        #[derive(Default)]
        struct CountingProjector {
            peak_rows: Cell<usize>,
            head_batches: RefCell<Vec<usize>>,
        }

        impl Projector for CountingProjector {
            fn project(
                &self,
                weights: ProjectionWeights<'_>,
                input: &[i32],
            ) -> Result<ProjectionOutput> {
                GroupProjector.project(weights, input)
            }

            fn project_batch(
                &self,
                weights: ProjectionWeights<'_>,
                inputs: &[&[i32]],
            ) -> Result<Vec<ProjectionOutput>> {
                assert_eq!(weights.name, "lm_head.weight");
                let outputs = GroupProjector.project_batch(weights, inputs)?;
                // This is the live slab returned to the scorer. Every row
                // is consumed and dropped before the next projection call.
                let rows = outputs.len();
                self.peak_rows.set(self.peak_rows.get().max(rows));
                self.head_batches.borrow_mut().push(rows);
                Ok(outputs)
            }
        }

        let config = Config::nacre_tiny();
        let h = config.h;
        let mut weights = Weights::zero(config).unwrap();
        let embedding = weights.tensor_mut("embed_tokens.weight").unwrap();
        embedding[0] = 1.0;
        embedding[h] = -1.0;
        for name in ["norm.weight", "lm_head.weight"] {
            weights.tensor_mut(name).unwrap()[0] = 16.0;
        }
        // Use the causal history as well as a nonzero, saturating head.
        for name in [
            "layers.0.input_layernorm.weight",
            "layers.0.self_attn.q_proj.weight",
            "layers.0.self_attn.k_proj.weight",
            "layers.0.self_attn.v_proj.weight",
            "layers.0.self_attn.o_norm.weight",
            "layers.0.self_attn.o_proj.weight",
        ] {
            weights.tensor_mut(name).unwrap()[0] = 1.0;
        }
        for name in ["q", "k", "v"] {
            let taps = weights
                .tensor_mut(&format!("layers.0.self_attn.{name}_conv1d.weight"))
                .unwrap();
            taps[2..4].copy_from_slice(&[1.0, 2.0]);
        }
        let items = [
            Sequence {
                ids: vec![1, 0, 0, 1, 0, 1, 0, 2],
                first: 3,
            },
            Sequence {
                ids: vec![0, 1, 0, 1, 0],
                first: 2,
            },
        ];
        let scorer = Scorer::new(&weights, CountingProjector::default()).unwrap();
        let expected = scorer.score_with_diagnostics(&items).unwrap();
        assert!(
            expected
                .iter()
                .all(|item| item.saturations.head.count() > 0)
        );
        let budget = 2 * V * size_of::<i32>();
        for size in [1, 3, 64, usize::MAX] {
            scorer.projector.peak_rows.set(0);
            scorer.projector.head_batches.borrow_mut().clear();
            assert_eq!(
                scorer
                    .score_prefill_with_budget(&items, size, budget, None, None)
                    .unwrap(),
                expected
            );
            assert_eq!(scorer.projector.peak_rows.get(), size.min(2));
            let batches = scorer.projector.head_batches.borrow();
            if size == 1 {
                assert_eq!(*batches, [1; 8]);
            } else {
                assert_eq!(*batches, [2, 2, 1, 2, 1]);
            }
        }
        assert!(matches!(
            scorer.score_prefill_with_budget(&items, 0, budget, None, None),
            Err(Error::InvalidInput("zero prefill batch size"))
        ));
    }

    #[test]
    fn cpu_prefill_matches_independent_serial_caches() {
        let config = Config::nacre_tiny();
        let h = config.h;
        let mut weights = Weights::zero(config).unwrap();
        let names = weights
            .table()
            .iter()
            .map(|spec| spec.name.clone())
            .collect::<Vec<_>>();
        for (tensor, name) in names.iter().enumerate() {
            let values = weights.tensor_mut(name).unwrap();
            let count = if matches!(name.as_str(), "embed_tokens.weight" | "lm_head.weight") {
                16 * h
            } else {
                values.len()
            };
            for (index, value) in values[..count].iter_mut().enumerate() {
                *value = [0.25, -0.5, 0.125, 0.0, -0.25][(index + index / 17 + tensor) % 5];
            }
        }
        let scorer = Scorer::from_weights(&weights).unwrap();
        let items = [
            Sequence {
                ids: (0..20).map(|p| p % 16).collect(),
                first: 5,
            },
            Sequence {
                ids: vec![5, 4],
                first: 1,
            },
            Sequence {
                ids: (0..11).map(|p| (3 * p + 1) % 16).collect(),
                first: 10,
            },
        ];
        let expected = items
            .iter()
            .map(|item| {
                scorer
                    .score_item(item, &mut ProbeRecorder::default())
                    .unwrap()
            })
            .collect::<Vec<_>>();
        for batch in [1, 2, 5, 8, 32] {
            assert_eq!(scorer.score_prefill(&items, batch).unwrap(), expected);
        }

        // Emulate the device hook on the host while exercising real warm
        // scheduling, including unequal run lengths and per-layer state.
        use std::cell::Cell;
        #[derive(Default)]
        struct PrefillProjector {
            positions: Cell<usize>,
            saw_state: Cell<bool>,
            fail: Cell<bool>,
        }
        impl Projector for PrefillProjector {
            fn compact_prefill_limits(&self) -> Option<(usize, usize)> {
                Some((64, 256))
            }

            fn project(
                &self,
                weights: ProjectionWeights<'_>,
                x: &[i32],
            ) -> Result<ProjectionOutput> {
                GroupProjector.project(weights, x)
            }

            fn compact_head_loss(
                &self,
                weights: ProjectionWeights<'_>,
                inputs: &[&[i32]],
                targets: &[u32],
            ) -> Result<Vec<(u64, u64)>> {
                GroupProjector
                    .project_batch(weights, inputs)?
                    .into_iter()
                    .zip(targets)
                    .map(|(row, &target)| {
                        Ok((jobs::token_loss(&row.values, target)?, row.saturations))
                    })
                    .collect()
            }
        }
        struct PrefillLayer<'a> {
            backend: &'a PrefillProjector,
            state: Vec<Vec<HeadState>>,
        }
        impl kda::PrefillBackend for PrefillProjector {
            fn new_layer(
                &self,
                sequences: usize,
                heads: usize,
                width: usize,
            ) -> Result<Box<dyn kda::PrefillLayer + '_>> {
                Ok(Box::new(PrefillLayer {
                    backend: self,
                    state: vec![vec![HeadState::new(width)?; heads]; sequences],
                }))
            }
        }
        impl kda::PrefillLayer for PrefillLayer<'_> {
            fn advance(
                &mut self,
                runs: &[kda::Run],
                steps: &[kda::Step<'_>],
            ) -> Result<Vec<ProjectionOutput>> {
                if self.backend.fail.get() {
                    return Err(Error::Projection("test recurrence failure"));
                }
                let mut out = Vec::new();
                for run in runs {
                    let heads = &mut self.state[run.sequence];
                    for row in run.rows.clone() {
                        let ticks = &steps[row * heads.len()..(row + 1) * heads.len()];
                        let mut counts = SaturationCounter::default();
                        let mut values = Vec::new();
                        for (head, tick) in heads.iter_mut().zip(ticks) {
                            values.extend(head.step(
                                &tick.normalized,
                                tick.value,
                                &tick.decay,
                                tick.beta,
                                &mut counts,
                            )?);
                            self.backend.saw_state.set(
                                self.backend.saw_state.get()
                                    || head.cells().iter().any(|&v| v != 0),
                            );
                        }
                        out.push(ProjectionOutput {
                            values,
                            saturations: counts.count().try_into().unwrap(),
                        });
                    }
                }
                self.backend
                    .positions
                    .set(self.backend.positions.get() + out.len());
                Ok(out)
            }
        }
        let warm =
            Scorer::with_shared_quantized(scorer.weights.clone(), PrefillProjector::default())
                .with_prefill_kda(|projector| projector);
        let linear_layers = scorer
            .config()
            .layers
            .iter()
            .filter(|layer| layer.attention == AttentionKind::Linear && !layer.bypass)
            .count();
        let steps = items.iter().map(|item| item.ids.len() - 1).sum::<usize>();
        for batch in [1, 5, 64] {
            warm.projector().positions.set(0);
            assert_eq!(warm.score_prefill(&items, batch).unwrap(), expected);
            assert_eq!(warm.projector().positions.get(), steps * linear_layers);
            assert!(warm.projector().saw_state.get());
        }
        warm.projector().fail.set(true);
        assert_eq!(
            warm.score_prefill(&items, 5),
            Err(Error::Projection("test recurrence failure"))
        );

        let positions = items
            .iter()
            .map(|item| item.ids.len() as u64 - 1)
            .sum::<u64>();
        let mut routes = None;
        for batch in [1, 8] {
            let (scores, counters) = scorer.score_prefill_profiled(&items, batch).unwrap();
            assert_eq!(scores, expected);
            assert_eq!(counters.fallbacks, FallbackCounts::default());
            assert!(!counters.head.is_zero());
            assert!(!counters.loss.is_zero());
            for (counters, layer) in counters.layers.iter().zip(&scorer.config().layers) {
                let expected_routes =
                    if !layer.bypass && matches!(layer.feed_forward, FeedForward::Moe { .. }) {
                        positions * routing::WINNERS as u64
                    } else {
                        0
                    };
                assert_eq!(counters.routes.values().sum::<u64>(), expected_routes);
                if layer.bypass {
                    assert!(counters.mixing.is_zero());
                    assert!(counters.attention.is_zero());
                    assert!(counters.feed_forward.is_zero());
                }
            }
            let scored_routes = counters
                .layers
                .into_iter()
                .map(|c| c.routes)
                .collect::<Vec<_>>();
            if let Some(expected_routes) = &routes {
                assert_eq!(&scored_routes, expected_routes);
            } else {
                routes = Some(scored_routes);
            }
        }
        assert_eq!(scorer.score_with_diagnostics(&items).unwrap(), expected);
    }

    #[test]
    fn genesis_and_nonzero_tiny_witness() {
        let mut weights = Weights::zero(Config::nacre_tiny()).unwrap();
        let scorer = Scorer::new(&weights, ExactProjector).unwrap();
        let items = [
            Sequence {
                ids: vec![42, 0],
                first: 1,
            },
            Sequence {
                ids: vec![0, 1, 2],
                first: 2,
            },
            Sequence {
                ids: vec![0, 1, 2],
                first: 1,
            },
        ];
        assert_eq!(
            scorer.score(&items).unwrap(),
            [51326602525, 51326602525, 2 * 51326602525]
        );
        assert_eq!(
            scorer.choices(&[1, 2], &[4, 3]).unwrap().masses,
            [crate::P as u32; 2]
        );
        let generated = scorer.generate(&[0, 1], 2, Mode::Seeded([0; 32])).unwrap();
        assert_eq!(generated.ids, [112407, 119568]);
        assert_eq!(generated.reason, crate::Reason::Length);
        drop(scorer);
        for name in ["embed_tokens.weight", "norm.weight", "lm_head.weight"] {
            weights.tensor_mut(name).unwrap()[0] = f32::from_bits(0x3f80_0000);
        }
        let scorer = Scorer::new(&weights, ExactProjector).unwrap();
        let mut session = scorer.session().unwrap();
        let hidden = session.push_hidden(0).unwrap();
        assert_eq!(hidden[0], 262112);
        assert!(hidden[1..].iter().all(|&x| x == 0));
        let logits = session.logits_for(&hidden).unwrap();
        assert_eq!(logits[0], 262112);
        assert!(logits[1..].iter().all(|&x| x == 0));
        assert_eq!(jobs::token_loss(&logits, 0).unwrap(), 34150315928);
    }

    #[test]
    fn score_retains_projection_saturation_by_module() {
        let mut weights = Weights::zero(Config::nacre_tiny()).unwrap();
        weights.tensor_mut("embed_tokens.weight").unwrap()[0] = f32::from_bits(0x3f80_0000);
        for name in ["norm.weight", "lm_head.weight"] {
            weights.tensor_mut(name).unwrap()[0] = f32::from_bits(0x4180_0000);
        }
        let scorer = Scorer::from_weights(&weights).unwrap();
        let items = [Sequence {
            ids: vec![0, 0],
            first: 1,
        }];
        let result = scorer.score_with_diagnostics(&items).unwrap();
        assert_eq!(result[0].loss, 0);
        assert_eq!(result[0].saturations.head.count(), 1);
        assert_eq!(result[0].saturations.mixing.count(), 0);
    }

    #[test]
    fn alternate_backend_failure_retries_without_advancing_cache_or_counters_twice() {
        use std::cell::Cell;

        #[derive(Default)]
        struct IntermittentProjector {
            tokens: Cell<usize>,
            declined: Cell<bool>,
        }
        impl Projector for IntermittentProjector {
            fn read_embedding(&self, weights: ProjectionWeights<'_>) -> Result<ProjectionOutput> {
                self.tokens.set(self.tokens.get() + 1);
                GroupProjector.read_embedding(weights)
            }
            fn project(
                &self,
                weights: ProjectionWeights<'_>,
                input: &[i32],
            ) -> Result<ProjectionOutput> {
                if self.tokens.get() == 2 && weights.name == "layers.1.self_attn.q_proj.weight" {
                    self.declined.set(true);
                    return Err(Error::Projection("unsupported backend operation"));
                }
                GroupProjector.project(weights, input)
            }
        }
        let mut weights = Weights::zero(Config::nacre_tiny()).unwrap();
        weights.tensor_mut("embed_tokens.weight").unwrap()[0] = 1.0;
        weights.tensor_mut("norm.weight").unwrap()[0] = 16.0;
        weights.tensor_mut("lm_head.weight").unwrap()[0] = 16.0;
        let cpu = Scorer::from_weights(&weights).unwrap();
        let alternate = Scorer::new(&weights, IntermittentProjector::default()).unwrap();
        let mut expected = cpu.session().unwrap();
        let mut actual = alternate.session().unwrap();
        for (index, id) in [0, 0, 0].into_iter().enumerate() {
            assert_eq!(actual.push(id).unwrap(), expected.push(id).unwrap());
            assert_eq!(actual.position(), index + 1);
            assert_eq!(actual.diagnostics(), expected.diagnostics());
        }
        assert!(alternate.projector().declined.get());
        assert_eq!(actual.diagnostics().head.count(), 3);

        // Restart the backend's synthetic token counter and run a complete
        // scored job, exercising the same fallback with nonzero diagnostics.
        alternate.projector().tokens.set(0);
        alternate.projector().declined.set(false);
        let items = [Sequence {
            ids: vec![0, 0, 0, 0],
            first: 1,
        }];
        assert_eq!(
            alternate.score_with_diagnostics(&items).unwrap(),
            cpu.score_with_diagnostics(&items).unwrap()
        );
        assert!(alternate.projector().declined.get());

        alternate.projector().tokens.set(0);
        let (scores, counters) = alternate.score_prefill_profiled(&items, 8).unwrap();
        assert_eq!(scores, cpu.score_prefill(&items, 8).unwrap());
        assert_eq!(scores[0].saturations.head.count(), 3);
        assert_eq!(
            counters.fallbacks,
            FallbackCounts {
                projections: 1,
                ..FallbackCounts::default()
            }
        );
    }

    #[test]
    fn compact_prefill_checks_fallback_policy_before_using_cpu() {
        struct FaultingProjector {
            reject: bool,
            fail_head: bool,
        }

        impl Projector for FaultingProjector {
            fn compact_prefill_limits(&self) -> Option<(usize, usize)> {
                Some((64, 256))
            }

            fn project(
                &self,
                weights: ProjectionWeights<'_>,
                input: &[i32],
            ) -> Result<ProjectionOutput> {
                if !self.fail_head {
                    return Err(Error::Projection("test body failure"));
                }
                assert_ne!(weights.name, "lm_head.weight");
                GroupProjector.project(weights, input)
            }

            fn compact_head_loss(
                &self,
                _: ProjectionWeights<'_>,
                _: &[&[i32]],
                _: &[u32],
            ) -> Result<Vec<(u64, u64)>> {
                Err(Error::Projection("test head failure"))
            }

            fn projection_fallback(
                &self,
                weights: ProjectionWeights<'_>,
                error: &Error,
            ) -> Result<()> {
                if self.reject {
                    assert_eq!(weights.name == "lm_head.weight", self.fail_head);
                    return Err(error.clone());
                }
                Ok(())
            }
        }

        let weights = Weights::zero(Config::nacre_tiny()).unwrap();
        let items = [Sequence {
            ids: vec![0, 1, 2],
            first: 1,
        }];
        let cpu = Scorer::from_weights(&weights)
            .unwrap()
            .score_prefill(&items, 1)
            .unwrap();
        for fail_head in [false, true] {
            let strict = Scorer::new(
                &weights,
                FaultingProjector {
                    reject: true,
                    fail_head,
                },
            )
            .unwrap();
            let failure = if fail_head {
                "test head failure"
            } else {
                "test body failure"
            };
            assert_eq!(
                strict.score_prefill(&items, 1),
                Err(Error::Projection(failure))
            );
        }
        let permissive = Scorer::new(
            &weights,
            FaultingProjector {
                reject: false,
                fail_head: true,
            },
        )
        .unwrap();
        assert_eq!(permissive.score_prefill(&items, 1).unwrap(), cpu);
    }

    #[test]
    fn local_allocation_failure_invalidates_cache_but_has_no_chain_failure_code() {
        struct BadProjector;
        impl Projector for BadProjector {
            fn project(
                &self,
                weights: ProjectionWeights<'_>,
                input: &[i32],
            ) -> Result<ProjectionOutput> {
                if weights.name == "layers.1.self_attn.q_proj.weight" {
                    return Err(Error::Allocation("test backend buffer"));
                }
                GroupProjector.project(weights, input)
            }
        }
        let weights = Weights::zero(Config::nacre_tiny()).unwrap();
        let scorer = Scorer::new(&weights, BadProjector).unwrap();
        let mut session = scorer.session().unwrap();
        let (error, fallbacks) = count_fallbacks(|| session.push_hidden(0).unwrap_err());
        assert_eq!(fallbacks, FallbackCounts::default());
        assert_eq!(error, Error::Allocation("test backend buffer"));
        assert!(error.is_local_failure());
        assert_eq!(error.vector_failure(), None);
        assert_eq!(session.position(), 0);
        let error = session.push_hidden(0).unwrap_err();
        assert_eq!(error, Error::Projection("invalidated forward cache"));
        assert!(error.is_local_failure());
        assert_eq!(error.vector_failure(), None);
    }

    #[test]
    fn rejects_weight_even_in_disabled_storage() {
        let mut weights = Weights::zero(Config::nacre_tiny()).unwrap();
        weights
            .allocate_slot(nacre_model::Block::Main(1), 288)
            .unwrap();
        for value in [f32::from_bits(0x4180_0001), f32::NAN, f32::INFINITY] {
            weights
                .tensor_mut("layers.1.mlp.experts.288.up_proj.weight")
                .unwrap()[0] = value;
            let Err(error) = Scorer::from_weights(&weights) else {
                panic!("accepted invalid disabled weight")
            };
            assert_eq!(error.vector_failure(), Some(crate::Failure::InvalidWeight));
        }
    }

    #[test]
    fn causal_tap_order_across_calls() {
        let config = Config::nacre_tiny();
        let mut weights = Weights::zero(config).unwrap();
        weights
            .tensor_mut("layers.0.self_attn.q_proj.weight")
            .unwrap()[0] = f32::from_bits(0x3f80_0000);
        let taps = weights
            .tensor_mut("layers.0.self_attn.q_conv1d.weight")
            .unwrap();
        taps[..4].copy_from_slice(
            &[0x3f80_0000, 0x4000_0000, 0x4080_0000, 0x4100_0000].map(f32::from_bits),
        );
        let scorer = Scorer::from_weights(&weights).unwrap();
        let scope = Scope::new(&scorer, "layers.0.self_attn".into());
        let mut history = ConvHistory::default();
        let mut saturation = SaturationCounter::default();
        let mut input = [0; 16];
        input[0] = A;
        // The four weight codes at scale 8M are 16, 32, 64, 127.
        // At each position, the active taps have activation code 127.
        for code_sum in [127, 191, 223, 239, 239] {
            let z = crate::rn(i128::from(code_sum * 8 * A), 127).unwrap() as i32;
            let projected = scope
                .project("q_proj.weight", &input, &mut saturation)
                .unwrap();
            let result = history
                .step(&scope, "q", projected, &mut saturation)
                .unwrap();
            assert_eq!(
                result[0],
                silu(z, &mut SaturationCounter::default()).unwrap()
            );
            assert!(result[1..].iter().all(|&v| v == 0));
        }
    }

    #[test]
    fn nonzero_prefill_resume_matches_one_chunk() {
        let mut weights = Weights::zero(Config::nacre_tiny()).unwrap();
        for name in [
            "embed_tokens.weight",
            "norm.weight",
            "layers.0.input_layernorm.weight",
            "layers.0.self_attn.q_proj.weight",
            "layers.0.self_attn.k_proj.weight",
            "layers.0.self_attn.v_proj.weight",
            "layers.0.self_attn.o_norm.weight",
            "layers.0.self_attn.o_proj.weight",
            "layers.3.input_layernorm.weight",
            "layers.3.self_attn.indexer.wk.weight",
        ] {
            weights.tensor_mut(name).unwrap()[0] = f32::from_bits(0x3f80_0000);
        }
        weights.tensor_mut("embed_tokens.weight").unwrap()[16] = f32::from_bits(0xbf80_0000);
        for name in ["q", "k", "v"] {
            let taps = weights
                .tensor_mut(&format!("layers.0.self_attn.{name}_conv1d.weight"))
                .unwrap();
            taps[2] = f32::from_bits(0x3f80_0000);
            taps[3] = f32::from_bits(0x4000_0000);
        }
        weights
            .tensor_mut("layers.3.self_attn.indexer.k_norm.weight")
            .unwrap()
            .fill(f32::from_bits(0x3f80_0000));
        let scorer = Scorer::from_weights(&weights).unwrap();
        let tokens = [0, 0, 1, 0, 1];
        let mut whole = scorer.session().unwrap();
        let hidden = whole.prefill_hidden(&tokens).unwrap();
        let mut chunked = scorer.session().unwrap();
        chunked.prefill_hidden(&tokens[..3]).unwrap();
        assert_eq!(hidden, chunked.prefill_hidden(&tokens[3..]).unwrap());
        assert_eq!(whole.position(), chunked.position());
        assert_eq!(whole.diagnostics(), chunked.diagnostics());
        let (LayerState::Linear(a), LayerState::Linear(b)) = (&whole.layers[0], &chunked.layers[0])
        else {
            panic!("expected linear cache");
        };
        assert_eq!(a.heads, b.heads);
        assert!(a.heads[0].cells().iter().any(|&v| v != 0));
        for (a, b) in a.convolution.iter().zip(&b.convolution) {
            assert_eq!(a.previous, b.previous);
        }
        let (LayerState::Sparse(a), LayerState::Sparse(b)) = (&whole.layers[3], &chunked.layers[3])
        else {
            panic!("expected sparse cache");
        };
        assert_eq!(a.kv, b.kv);
        assert_eq!(a.pools, b.pools);
        assert_eq!(a.pools.len(), 1);
        assert!(a.pools[0].iter().any(|&v| v != 0));
        assert_eq!(a.pending_keys, b.pending_keys);
        assert_eq!(a.pending_gates, b.pending_gates);
    }

    #[test]
    fn draft_zero_embedding_only_at_first_pair() {
        let mut weights = Weights::zero(Config::nacre_tiny()).unwrap();
        for name in [
            "embed_tokens.weight",
            "mtp.enorm.weight",
            "mtp.hnorm.weight",
            "mtp.eh_proj.weight",
            "mtp.shared_head.norm.weight",
        ] {
            weights.tensor_mut(name).unwrap()[0] = f32::from_bits(0x3f80_0000);
        }
        let scorer = Scorer::from_weights(&weights).unwrap();
        let mut mtp = scorer.draft_session();
        let hidden = [0; 16];
        assert_eq!(mtp.push_hidden(&hidden, 0).unwrap(), [0; 16]);
        assert!(mtp.push_hidden(&hidden, 0).unwrap()[0] > 0);
    }

    /// A tiny model with every tensor nonzero and large enough to saturate,
    /// so each layer, cache, expert route and saturation count takes part.
    fn seeded_tiny() -> Scorer {
        let mut weights = Weights::zero(Config::nacre_tiny()).unwrap();
        let names: Vec<String> = weights
            .table()
            .iter()
            .map(|spec| spec.name.clone())
            .collect();
        for (tensor, name) in names.iter().enumerate() {
            let values = weights.tensor_mut(name).unwrap();
            for (index, value) in values.iter_mut().enumerate() {
                *value = [2.0, -4.0, 1.0, 0.0, -2.0, 6.0][(index + index / 13 + tensor) % 6];
            }
        }
        Scorer::from_weights(&weights).unwrap()
    }

    fn prompt_ids(len: usize, seed: usize) -> Vec<u32> {
        (0..len)
            .map(|p| ((p * 7919 + seed * 104_729 + p / 3) % 4093) as u32)
            .collect()
    }

    fn assert_same_state<P: Projector>(serial: &Session<'_, P>, batched: &Session<'_, P>) {
        assert_eq!(batched.position, serial.position);
        assert_eq!(batched.poisoned, serial.poisoned);
        assert_eq!(batched.diagnostics, serial.diagnostics);
        assert_eq!(batched.layers, serial.layers);
    }

    /// A session prefilled in slabs holds the serial session's caches,
    /// rounded recurrent states and saturation counts, element for element,
    /// at prompt lengths up to the 8,192-ID safety prefix, and both continue
    /// identically: sampled turns and a second prefill on the grown caches.
    #[test]
    fn batched_session_prefill_matches_serial_caches_and_continuations() {
        let scorer = seeded_tiny();
        for (len, rows) in [
            (2, &[2, 16][..]),
            (7, &[2, 3, 8]),
            (17, &[4, 16]),
            (300, &[8, 16, 32, SESSION_PREFILL_ROWS]),
            (8192, &[16, SESSION_PREFILL_ROWS]),
        ] {
            let prompt = prompt_ids(len, len);
            let mut serial = scorer.session().unwrap();
            let hidden = serial.prefill_hidden(&prompt).unwrap();
            assert_ne!(serial.diagnostics, SaturationCounts::default());
            for &rows in rows {
                let mut batched = scorer.session().unwrap();
                let observed = with_prefill_rows(rows, || batched.prefill_hidden(&prompt)).unwrap();
                assert_eq!(observed, hidden, "{len} IDs, {rows} rows");
                assert_same_state(&serial, &batched);

                let mut serial = scorer.session().unwrap();
                serial.prefill_hidden(&prompt).unwrap();
                with_prefill_rows(rows, || {
                    let mut next = prompt_ids(5, len + 1);
                    for (turn, mode) in [Mode::Seeded([3; 32]), Mode::Greedy]
                        .into_iter()
                        .enumerate()
                    {
                        let expected =
                            with_prefill_rows(1, || serial.generate_turn(&next, 4, mode)).unwrap();
                        let generated = batched.generate_turn(&next, 4, mode).unwrap();
                        assert_eq!(generated, expected, "{len} IDs, {rows} rows, turn {turn}");
                        assert_same_state(&serial, &batched);
                        next = expected.ids.clone();
                        next.extend(prompt_ids(9, turn));
                    }
                });
            }
        }
    }

    /// Generation, verification and choices through the scorer equal the
    /// serial path under any admitted row count, at the safety prefix length.
    #[test]
    fn batched_scorer_jobs_match_the_serial_path() {
        let scorer = seeded_tiny();
        for len in [1, 9, 8192] {
            let prompt = prompt_ids(len, 2 * len);
            let mode = Mode::Seeded([len as u8; 32]);
            let expected = (
                scorer.generate_with_diagnostics(&prompt, 6, mode).unwrap(),
                scorer
                    .choices_with_diagnostics(&prompt, &[3, 1, 4])
                    .unwrap(),
            );
            for rows in [2, SESSION_PREFILL_ROWS] {
                let observed = with_prefill_rows(rows, || {
                    scorer
                        .verify_generation(&prompt, 6, mode, &expected.0.0)
                        .unwrap();
                    (
                        scorer.generate_with_diagnostics(&prompt, 6, mode).unwrap(),
                        scorer
                            .choices_with_diagnostics(&prompt, &[3, 1, 4])
                            .unwrap(),
                    )
                });
                assert_eq!(observed, expected, "{len} IDs, {rows} rows");
            }
        }
    }

    /// The slab steps down by halves until the operation's heap admits its
    /// forward rows, down to the serial path, with the same caches.
    #[test]
    fn batched_session_prefill_steps_down_to_the_admitted_rows() {
        use crate::allowance::{HeapAdmission, HeapAllocation, Phase, Placement};

        #[derive(Default)]
        struct Widest(Cell<usize>);
        impl Projector for Widest {
            fn batches_prefill_layers(&self) -> bool {
                true
            }
            fn project(
                &self,
                weights: ProjectionWeights<'_>,
                input: &[i32],
            ) -> Result<ProjectionOutput> {
                self.0.set(self.0.get().max(1));
                GroupProjector.project(weights, input)
            }
            fn project_batch(
                &self,
                weights: ProjectionWeights<'_>,
                inputs: &[&[i32]],
            ) -> Result<Vec<ProjectionOutput>> {
                self.0.set(self.0.get().max(inputs.len()));
                GroupProjector.project_batch(weights, inputs)
            }
        }
        /// Refuses any single request above its bytes.
        struct Limit(usize);
        impl HeapAdmission for Limit {
            fn reserve(
                &self,
                bytes: usize,
                _: Phase,
                _: Placement,
                allocate: &mut HeapAllocation<'_>,
            ) -> Result<()> {
                if bytes > self.0 {
                    return Err(Error::Allocation("test heap limit"));
                }
                allocate(&|| Ok(()))
            }
            fn reserve_persistent(
                &self,
                bytes: usize,
                phase: Phase,
                placement: Placement,
                allocate: &mut HeapAllocation<'_>,
            ) -> Result<()> {
                self.reserve(bytes, phase, placement, allocate)
            }
        }

        let reference = seeded_tiny();
        let scorer = Scorer::with_shared_quantized(reference.shared_quantized(), Widest::default());
        let row = prefill_memory(scorer.config()).per_forward_row as usize;
        let prompt = prompt_ids(300, 5);
        let mut serial = reference.session().unwrap();
        serial.prefill_hidden(&prompt).unwrap();
        for (limit, widest) in [
            (None, 16),
            (Some(5 * row), 4),
            (Some(2 * row), 2),
            (Some(row), 1),
        ] {
            scorer.projector().0.set(0);
            let mut session = scorer.session().unwrap();
            with_prefill_rows(16, || match limit {
                Some(limit) => {
                    crate::allowance::with_heap_admission(std::sync::Arc::new(Limit(limit)), || {
                        session.prefill_hidden(&prompt)
                    })
                }
                None => session.prefill_hidden(&prompt),
            })
            .unwrap();
            assert_eq!(scorer.projector().0.get(), widest, "{limit:?}");
            assert_eq!(session.layers, serial.layers);
            assert_eq!(session.diagnostics, serial.diagnostics);
            assert_eq!(session.position, serial.position);
        }
    }
}
