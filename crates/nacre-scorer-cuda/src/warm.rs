use std::{
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use nacre_scorer::{Error, QuantizedWeights, Result, weights::HostStage};

use crate::{CudaError, CudaProjector, Finish, KdaTraffic, benchmark::TransferCounts, ffi};

mod worker;
pub(crate) use worker::{DeviceLease, WorkerDevice};

#[derive(Clone, Copy, Debug, Default)]
pub struct StageStats {
    pub device_calls: usize,
    pub failed_device_calls: usize,
    pub fallbacks: usize,
    pub rejected_fallbacks: usize,
    pub upload_bytes: usize,
    pub download_bytes: usize,
    pub uploads: usize,
    pub downloads: usize,
    pub synchronized_time: Duration,
    pub kernel_time: Duration,
    pub host_wait_time: Duration,
    /// Submission completion attempts, including failed waits.
    pub submission_waits: usize,
    pub submission_wait_time: Duration,
    pub body_kernel_launches: usize,
    /// Learned projection launches through the packed activation path.
    pub projection_kernel_launches: usize,
    /// Head projection and reduction launch attempts, including before a failed wait.
    pub head_kernel_launches: usize,
    /// Rows returned from checked compact device summaries.
    pub head_rows: usize,
    pub head_tile_batches: usize,
    pub head_tile_kernel_time: Duration,
    pub sparse_kernel_launches: [usize; crate::SPARSE_KERNEL_NAMES.len()],
    pub body_allocations: usize,
    pub body_allocation_bytes: usize,
    pub body_buffer_reuses: usize,
    pub activation_packs: usize,
    pub fused_activation_packs: usize,
    pub resident_requantizations: usize,
    pub activation_gathers: usize,
    pub activation_pack_time: Duration,
}

/// Capacity available to warm scoring before the model and scratch are allocated.
#[derive(Debug)]
pub struct DeviceCapacity {
    pub free_bytes: usize,
    pub total_bytes: usize,
    pub multiprocessors: usize,
    pub integrated: bool,
}

impl DeviceCapacity {
    /// Integrated devices and the host draw from the same physical memory.
    pub fn available_bytes(&self, host_available: Option<u64>) -> u64 {
        let device = self.free_bytes as u64;
        if self.integrated {
            device.max(host_available.unwrap_or(0))
        } else {
            device
        }
    }
}

/// Maximum resident head batch for a group of live sequences.
pub fn warm_resident_head_rows(batch: usize, sequences: usize) -> usize {
    batch
        .min(crate::HEAD_LAUNCH_TOKENS)
        .saturating_mul(sequences)
        .min(nacre_scorer::forward::SHARED_CONTEXT_IDS)
}

/// Conservative device scratch allowance for one warm worker, including
/// the temporary coexistence of old and new allocations when scratch grows.
pub fn warm_scratch_bound(batch: usize, input_width: usize, output_rows: usize) -> u128 {
    warm_scratch_bound_with_head(batch, 0, input_width, output_rows)
}

pub fn warm_scratch_bound_with_head(
    batch: usize,
    resident_head: usize,
    input_width: usize,
    output_rows: usize,
) -> u128 {
    let body = batch.min(crate::LAUNCH_TOKENS) as u128;
    let head = batch.min(crate::HEAD_LAUNCH_TOKENS) as u128;
    let input_width = input_width as u128;
    // Depthwise has four raw activations per channel. Packed inputs use
    // at most one code word and one scale word per matrix input activation.
    let raw = (4 * head).max(16 * body) * input_width;
    let packed = 8 * head.max(body) * input_width;
    let prepared = 8 * body * input_width;
    let projection = 5 * (head * nacre_scorer::V as u128).max(6 * body * output_rows as u128);
    let chain = body * (13 * input_width + 12);
    let reduction = ffi::head_scratch_bound(head);
    let resident_head = resident_head as u128;
    let fused = 8 * resident_head * input_width + ffi::resident_head_scratch_bound(resident_head);
    (2 * (raw + packed + projection + reduction + chain) + prepared)
        .max(2 * (raw + 30 * body * output_rows as u128 + chain + fused) + prepared)
}

/// Transient body buffers and the hidden slabs waiting for a compact head pass.
/// The recurrence state and the vocabulary projection have separate allowances.
pub fn warm_body_scratch_bound(batch: usize, input_width: usize, output_rows: usize) -> u128 {
    warm_body_scratch_bound_with_head(batch, 0, input_width, output_rows)
}

pub fn warm_body_scratch_bound_with_head(
    batch: usize,
    resident_head: usize,
    input_width: usize,
    output_rows: usize,
) -> u128 {
    let body = batch.min(crate::LAUNCH_TOKENS) as u128;
    let head = batch.min(crate::HEAD_LAUNCH_TOKENS) as u128;
    let width = input_width.max(output_rows) as u128;
    // Cover the recurrent chain's raw and packed taps, gate and projection
    // outputs, and wide normalized steps, plus a shared packed input slab.
    let chain = 208 * body * width;
    // Each pending prediction can retain a full body slab when targets
    // are sparse. A new slab can coexist with a pending head batch.
    let pending_rows = if resident_head > head as usize {
        (head + 2 * body).max(nacre_scorer::forward::SHARED_CONTEXT_IDS as u128)
    } else {
        (head + 1) * body
    };
    let pending = 4 * pending_rows * width;
    // The grouped path keeps packed SwiGLU activations and one down
    // projection row per assignment, plus the route and tile records.
    let winners = nacre_scorer::routing::WINNERS as u128;
    let experts = body * winners * (6 * width + 96);
    chain
        + pending
        + experts
        + ffi::body::BODY_IDLE_SCRATCH_LIMIT as u128
        + ffi::body::BODY_TABLE_BYTES as u128
}

/// Page-locked row selections, target IDs and summaries for a warm head.
pub fn warm_head_pinned_bytes() -> usize {
    (2 * size_of::<u32>() + 3 * size_of::<u64>()) * nacre_scorer::forward::SHARED_CONTEXT_IDS
}

/// Per-worker sparse KV and pool caches, pending rows, and one slab of scores.
pub fn warm_sparse_scratch_bound(
    batch: usize,
    sequences_per_worker: usize,
    sequence_length: usize,
    layers: impl Iterator<Item = (usize, usize, usize, usize)>,
) -> u128 {
    use nacre_scorer::sparse::{POOL_SIZE, SELECTED_POOLS};

    let rows = batch.min(crate::LAUNCH_TOKENS) as u128;
    let sequences = rows.min(sequences_per_worker as u128);
    let length = sequence_length as u128;
    let pools = length / POOL_SIZE as u128;
    let mut cache_words = 0;
    let mut slab_words = 0;
    for (heads, key, value, index) in layers {
        cache_words += sequences * length * heads as u128 * (key as u128 + value as u128);
        cache_words += (sequences * pools).max(1) * index as u128;
        cache_words += sequences * (2 * (POOL_SIZE - 1)) as u128 * index as u128;
        let selection = if pools > SELECTED_POOLS as u128 {
            SELECTED_POOLS as u128
        } else {
            0
        };
        // One three-word descriptor per token and one per contiguous run.
        slab_words = rows * (pools + selection + 6);
    }
    (cache_words + slab_words) * size_of::<i32>() as u128
}

pub use ffi::body::BODY_KERNEL_NAMES;

pub const HOST_STAGES: [(&str, HostStage); 11] = [
    ("activations", HostStage::Activations),
    (
        "activation_quantization_and_packing",
        HostStage::ActivationQuantizationAndPacking,
    ),
    ("conversions", HostStage::Conversions),
    ("convolution_history", HostStage::ConvolutionHistory),
    ("embedding", HostStage::Embedding),
    ("head_log", HostStage::HeadLog),
    ("mixing", HostStage::Mixing),
    ("norms", HostStage::Norms),
    ("recurrent_state", HostStage::RecurrentState),
    ("routing", HostStage::Routing),
    ("sparse_attention", HostStage::SparseAttention),
];

impl StageStats {
    fn add_interval(&mut self, elapsed: Duration, kernel: Duration) {
        let kernel = kernel.min(elapsed);
        self.synchronized_time += elapsed;
        self.kernel_time += kernel;
        self.host_wait_time += elapsed - kernel;
    }
}

impl std::ops::AddAssign for StageStats {
    fn add_assign(&mut self, other: Self) {
        self.device_calls += other.device_calls;
        self.failed_device_calls += other.failed_device_calls;
        self.fallbacks += other.fallbacks;
        self.rejected_fallbacks += other.rejected_fallbacks;
        self.upload_bytes += other.upload_bytes;
        self.download_bytes += other.download_bytes;
        self.uploads += other.uploads;
        self.downloads += other.downloads;
        self.synchronized_time += other.synchronized_time;
        self.kernel_time += other.kernel_time;
        self.host_wait_time += other.host_wait_time;
        self.submission_waits += other.submission_waits;
        self.submission_wait_time += other.submission_wait_time;
        self.body_kernel_launches += other.body_kernel_launches;
        self.projection_kernel_launches += other.projection_kernel_launches;
        self.head_kernel_launches += other.head_kernel_launches;
        self.head_rows += other.head_rows;
        self.head_tile_batches += other.head_tile_batches;
        self.head_tile_kernel_time += other.head_tile_kernel_time;
        for (total, launches) in self
            .sparse_kernel_launches
            .iter_mut()
            .zip(other.sparse_kernel_launches)
        {
            *total += launches;
        }
        self.body_allocations += other.body_allocations;
        self.body_allocation_bytes += other.body_allocation_bytes;
        self.body_buffer_reuses += other.body_buffer_reuses;
        self.activation_packs += other.activation_packs;
        self.fused_activation_packs += other.fused_activation_packs;
        self.resident_requantizations += other.resident_requantizations;
        self.activation_gathers += other.activation_gathers;
        self.activation_pack_time += other.activation_pack_time;
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct WarmStats {
    pub mixing: StageStats,
    /// All attention submissions, including resident sparse attention.
    pub attention: StageStats,
    /// Resident sparse attention submissions included in attention.
    pub sparse_attention: StageStats,
    pub recurrent_state: StageStats,
    pub norms: StageStats,
    pub body_kernel_times: [Duration; BODY_KERNEL_NAMES.len()],
    pub kda_traffic: KdaTraffic,
    pub depthwise: StageStats,
    pub feed_forward: StageStats,
    pub head_loss: StageStats,
    /// Full logits for a projection-only worker.
    pub head_projection: StageStats,
    pub other: StageStats,
    pub host_times: [Duration; HOST_STAGES.len()],
    pub scratch_bytes: usize,
}

impl std::ops::AddAssign for WarmStats {
    fn add_assign(&mut self, other: Self) {
        self.mixing += other.mixing;
        self.attention += other.attention;
        self.sparse_attention += other.sparse_attention;
        self.recurrent_state += other.recurrent_state;
        self.norms += other.norms;
        for (total, time) in self
            .body_kernel_times
            .iter_mut()
            .zip(other.body_kernel_times)
        {
            *total += time;
        }
        self.kda_traffic += other.kda_traffic;
        self.depthwise += other.depthwise;
        self.feed_forward += other.feed_forward;
        self.head_loss += other.head_loss;
        self.head_projection += other.head_projection;
        self.other += other.other;
        for (total, time) in self.host_times.iter_mut().zip(other.host_times) {
            *total += time;
        }
        self.scratch_bytes += other.scratch_bytes;
    }
}

#[derive(Clone, Copy, Debug)]
pub struct WarmPreparation {
    pub transfers: TransferCounts,
    pub shared_device_bytes: usize,
}

/// Temporary comparison for the immutable inputs of each mixing collapse.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum WarmMixing {
    #[default]
    Upload,
    Resident,
}

impl WarmMixing {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Upload => "upload",
            Self::Resident => "resident",
        }
    }
}

impl WarmStats {
    fn stage(&mut self, tensor: &str) -> &mut StageStats {
        if tensor == "lm_head.weight" {
            return &mut self.head_loss;
        }
        match tensor.split('.').nth(2) {
            Some("self_attn") if tensor.ends_with("_conv1d.weight") => &mut self.depthwise,
            Some("self_attn") => &mut self.attention,
            Some("mlp") => &mut self.feed_forward,
            Some(name) if name.starts_with("hc_") => &mut self.mixing,
            _ => &mut self.other,
        }
    }
}

pub(super) struct WarmRun {
    strict: bool,
    compact_prefill: bool,
    pub(super) mixing: Option<Arc<crate::body::MixingParameters>>,
    stats: Mutex<WarmStats>,
    host_times: Option<[AtomicU64; HOST_STAGES.len()]>,
}

impl WarmRun {
    #[cfg(test)]
    fn new(strict: bool, profile_host: bool) -> Self {
        Self::with_mixing(strict, profile_host, None)
    }

    fn with_mixing(
        strict: bool,
        profile_host: bool,
        mixing: Option<Arc<crate::body::MixingParameters>>,
    ) -> Self {
        Self {
            strict,
            compact_prefill: true,
            mixing,
            stats: Mutex::default(),
            host_times: profile_host.then(Default::default),
        }
    }

    pub(super) fn is_strict(&self) -> bool {
        self.strict
    }

    pub(super) fn uses_compact_prefill(&self) -> bool {
        self.compact_prefill
    }

    pub(super) fn profiles_host(&self) -> bool {
        self.host_times.is_some()
    }

    pub(super) fn record_host(&self, stage: HostStage, elapsed: Duration) {
        if let Some(times) = &self.host_times {
            times[stage as usize].fetch_add(elapsed.as_nanos() as u64, Ordering::Relaxed);
        }
    }

    fn stats(&self) -> Result<MutexGuard<'_, WarmStats>> {
        self.stats
            .lock()
            .map_err(|_| Error::Projection("CUDA warm statistics lock"))
    }

    pub(super) fn fallback(&self, tensor: &str, error: &Error) -> Result<()> {
        let mut stats = self.stats()?;
        let stage = self.projection_stage(&mut stats, tensor);
        if self.strict {
            stage.rejected_fallbacks += 1;
            return Err(error.clone());
        }
        stage.fallbacks += 1;
        Ok(())
    }

    fn projection_stage<'a>(&self, stats: &'a mut WarmStats, tensor: &str) -> &'a mut StageStats {
        if !self.compact_prefill && tensor == "lm_head.weight" {
            &mut stats.head_projection
        } else {
            stats.stage(tensor)
        }
    }
}

impl CudaProjector {
    /// Query the device without compiling scorer kernels or uploading weights.
    pub fn device_capacity(ordinal: usize) -> std::result::Result<DeviceCapacity, CudaError> {
        ffi::device_capacity(ordinal)
    }

    /// Prepare a strict projection worker for choice prefixes and growing
    /// sessions. The scorer advances the causal state on the host and CUDA
    /// runs the learned projections, including taps and full vocabulary logits.
    pub fn for_strict_projections(
        snapshot: &QuantizedWeights,
        ordinal: usize,
        profile_host: bool,
    ) -> std::result::Result<(Self, TransferCounts), CudaError> {
        Self::from_snapshot(snapshot, ordinal, true, false, None, None)?
            .configure_strict_projections(profile_host)
    }

    /// Run strict ordinary projections with the specified exact arithmetic.
    pub fn for_strict_projections_with_finish(
        snapshot: &QuantizedWeights,
        ordinal: usize,
        profile_host: bool,
        finish: Finish,
    ) -> std::result::Result<(Self, TransferCounts), CudaError> {
        Self::from_snapshot(snapshot, ordinal, true, false, Some(finish), None)?
            .configure_strict_projections(profile_host)
    }

    /// Prepare a strict projection worker with the caller's shared allowance.
    /// The CUDA stream is private to the worker identified by the placement.
    pub fn for_metered_strict_projections(
        snapshot: &QuantizedWeights,
        meter: &nacre_scorer::allowance::Meter,
        placement: nacre_scorer::allowance::Placement,
        profile_host: bool,
    ) -> std::result::Result<(Self, TransferCounts), CudaError> {
        Self::metered_projections(snapshot, meter, placement, profile_host, None)
    }

    /// Prepare a metered strict worker using an explicitly selected exact finish.
    pub fn for_metered_strict_projections_with_finish(
        snapshot: &QuantizedWeights,
        meter: &nacre_scorer::allowance::Meter,
        placement: nacre_scorer::allowance::Placement,
        profile_host: bool,
        finish: Finish,
    ) -> std::result::Result<(Self, TransferCounts), CudaError> {
        Self::metered_projections(snapshot, meter, placement, profile_host, Some(finish))
    }

    fn metered_projections(
        snapshot: &QuantizedWeights,
        meter: &nacre_scorer::allowance::Meter,
        placement: nacre_scorer::allowance::Placement,
        profile_host: bool,
        finish: Option<Finish>,
    ) -> std::result::Result<(Self, TransferCounts), CudaError> {
        let nacre_scorer::allowance::Placement::Cuda { ordinal, .. } = placement else {
            return Err(Error::InvalidInput("CUDA strict projection placement").into());
        };
        Self::from_snapshot(
            snapshot,
            ordinal as usize,
            true,
            false,
            finish,
            Some((meter, placement)),
        )?
        .configure_strict_projections(profile_host)
    }

    fn configure_strict_projections(
        mut self,
        profile_host: bool,
    ) -> std::result::Result<(Self, TransferCounts), CudaError> {
        let transfers = {
            let mut device = self.lock_device()?;
            device.complete_setup()?;
            device.configure_warm(self.matrices.clone(), profile_host);
            device.take_submission_stats();
            device.transfer_counts()
        };
        let mut run = WarmRun::with_mixing(true, profile_host, None);
        run.compact_prefill = false;
        self.warm = Some(run);
        Ok((self, transfers))
    }

    /// Upload the snapshot and exact head exp table before starting a warm pass.
    pub fn for_warm(
        snapshot: &QuantizedWeights,
        ordinal: usize,
        strict: bool,
    ) -> std::result::Result<(Self, TransferCounts), CudaError> {
        let (mut workers, preparation) =
            Self::for_warm_workers(snapshot, ordinal, 1, strict, false)?;
        Ok((workers.pop().unwrap(), preparation.transfers))
    }

    /// Prepare one immutable upload, with private scratch on each worker stream.
    pub fn for_warm_workers(
        snapshot: &QuantizedWeights,
        ordinal: usize,
        count: usize,
        strict: bool,
        profile_host: bool,
    ) -> std::result::Result<(Vec<Self>, WarmPreparation), CudaError> {
        Self::for_warm_workers_with_mixing(
            snapshot,
            ordinal,
            count,
            strict,
            profile_host,
            WarmMixing::Upload,
        )
    }

    pub fn for_warm_workers_with_mixing(
        snapshot: &QuantizedWeights,
        ordinal: usize,
        count: usize,
        strict: bool,
        profile_host: bool,
        mixing_mode: WarmMixing,
    ) -> std::result::Result<(Vec<Self>, WarmPreparation), CudaError> {
        Self::warm_workers(
            snapshot,
            ordinal,
            count,
            strict,
            profile_host,
            mixing_mode,
            None,
        )
    }

    /// Force the same finish for strict resident body and compact head work.
    pub fn for_warm_with_finish(
        snapshot: &QuantizedWeights,
        ordinal: usize,
        profile_host: bool,
        finish: Finish,
    ) -> std::result::Result<(Self, WarmPreparation), CudaError> {
        let (mut workers, preparation) = Self::warm_workers(
            snapshot,
            ordinal,
            1,
            true,
            profile_host,
            WarmMixing::Upload,
            Some(finish),
        )?;
        Ok((workers.pop().unwrap(), preparation))
    }

    /// Execute a strict whole-workload call on a previously prepared worker.
    /// The caller supplies the current shape, launch and supply key. The
    /// return value is published only after the caller's verification succeeds.
    pub fn run_measured<T>(
        candidates: [Option<&Self>; 3],
        snapshot: &QuantizedWeights,
        decision: &mut nacre_scorer::finish::FinishDecision,
        key: &nacre_scorer::finish::FinishKey,
        eligibility: nacre_scorer::finish::Eligibility,
        run: impl FnOnce(Finish, &Self) -> Result<T>,
    ) -> Result<T> {
        decision.execute_admitted(key, eligibility, |finish, hold| {
            key.check_snapshot(snapshot)?;
            let device = candidates[finish.index()]
                .ok_or(Error::Projection("measured CUDA worker unavailable"))?;
            let nacre_scorer::allowance::Placement::Cuda { stream, .. } = key.device.placement
            else {
                return Err(Error::Projection("measured CUDA placement mismatch"));
            };
            if !device.warm.as_ref().is_some_and(WarmRun::is_strict)
                || device.finish_mode().map_err(|error| error.error)? != Some(finish)
                || device.finish_device(stream).map_err(|error| error.error)? != key.device
            {
                return Err(Error::Projection("measured CUDA worker mismatch"));
            }
            device.resident_projection(snapshot.matrix("lm_head.weight")?)?;
            ffi::budget::admitted(hold, || run(finish, device))
        })
    }

    pub(crate) fn warm_workers(
        snapshot: &QuantizedWeights,
        ordinal: usize,
        count: usize,
        strict: bool,
        profile_host: bool,
        mixing_mode: WarmMixing,
        finish: Option<Finish>,
    ) -> std::result::Result<(Vec<Self>, WarmPreparation), CudaError> {
        if count == 0 {
            return Err(Error::InvalidInput("zero CUDA warm workers").into());
        }
        let mut first = Self::from_snapshot(snapshot, ordinal, true, true, finish, None)?;
        let matrices = &first.matrices;
        let mut projectors = Vec::with_capacity(count);
        let (preparation, first_head, mixing) = {
            let mut device = first.lock_device()?;
            device.prepare_head_table()?;
            if strict {
                device.prepare_body_tables()?;
            }
            let mixing = (strict && mixing_mode == WarmMixing::Resident)
                .then(|| crate::body::prepare_mixing(snapshot, &mut device).map(Arc::new))
                .transpose()?;
            device.synchronize()?;
            device.configure_warm(matrices.clone(), profile_host);
            // Preparation waits and uploads have their own record.
            device.take_submission_stats();
            for _ in 1..count {
                let mut worker = device.fork_stream()?;
                worker.configure_warm(matrices.clone(), profile_host);
                let head_device = strict
                    .then(|| worker.warm_head(matrices.clone(), profile_host))
                    .transpose()?;
                projectors.push(Self {
                    device: WorkerDevice::new(worker),
                    head_device,
                    matrices: matrices.clone(),
                    warm: Some(WarmRun::with_mixing(strict, profile_host, mixing.clone())),
                    metered_binding: None,
                });
            }
            let first_head = strict
                .then(|| device.warm_head(matrices.clone(), profile_host))
                .transpose()?;
            (
                WarmPreparation {
                    transfers: device.transfer_counts(),
                    shared_device_bytes: device.transfer_counts().upload_bytes,
                },
                first_head,
                mixing,
            )
        };
        first.head_device = first_head;
        first.warm = Some(WarmRun::with_mixing(strict, profile_host, mixing));
        projectors.insert(0, first);
        Ok((projectors, preparation))
    }

    pub fn warm_mixing(&self) -> WarmMixing {
        if self.warm.as_ref().is_some_and(|warm| warm.mixing.is_some()) {
            WarmMixing::Resident
        } else {
            WarmMixing::Upload
        }
    }

    /// Clear and return the per-stage counters for the completed pass.
    pub fn take_warm_stats(&self) -> Result<WarmStats> {
        let warm = self
            .warm
            .as_ref()
            .ok_or(Error::Projection("CUDA warm statistics not enabled"))?;
        let mut device = self.lock_device()?;
        let mut stats = std::mem::take(&mut *warm.stats()?);
        stats.attention += stats.sparse_attention;
        stats.scratch_bytes = device.scratch_bytes();
        stats.kda_traffic = device.take_kda_traffic();
        stats.body_kernel_times = device.take_body_kernel_times();
        if let Some(head) = &self.head_device {
            let mut head = head
                .lock()
                .map_err(|_| Error::Projection("CUDA head stream lock"))?;
            stats.scratch_bytes += head.scratch_bytes();
            for (time, head_time) in stats
                .body_kernel_times
                .iter_mut()
                .zip(head.take_body_kernel_times())
            {
                *time += head_time;
            }
        }
        if let Some(times) = &warm.host_times {
            stats.host_times = times
                .each_ref()
                .map(|t| Duration::from_nanos(t.swap(0, Ordering::Relaxed)));
        }
        Ok(stats)
    }

    pub(super) fn run_device<T>(
        &self,
        tensor: &str,
        run: impl FnOnce(&mut ffi::Device) -> std::result::Result<T, CudaError>,
    ) -> std::result::Result<T, CudaError> {
        self.run_stage(
            |stats| {
                if let Some(warm) = &self.warm {
                    warm.projection_stage(stats, tensor)
                } else {
                    stats.stage(tensor)
                }
            },
            run,
        )
    }

    pub(super) fn run_stage<T>(
        &self,
        stage: impl FnOnce(&mut WarmStats) -> &mut StageStats,
        run: impl FnOnce(&mut ffi::Device) -> std::result::Result<T, CudaError>,
    ) -> std::result::Result<T, CudaError> {
        self.run_stage_on(&self.device, stage, run)
    }

    pub(super) fn run_head<T>(
        &self,
        run: impl FnOnce(&mut ffi::Device) -> std::result::Result<T, CudaError>,
    ) -> std::result::Result<T, CudaError> {
        self.run_stage_on(
            self.head_device.as_ref().unwrap_or(&self.device),
            |s| &mut s.head_loss,
            run,
        )
    }

    fn run_stage_on<T>(
        &self,
        worker: &WorkerDevice,
        stage: impl FnOnce(&mut WarmStats) -> &mut StageStats,
        run: impl FnOnce(&mut ffi::Device) -> std::result::Result<T, CudaError>,
    ) -> std::result::Result<T, CudaError> {
        let mut device = worker.lock()?;
        let Some(warm) = &self.warm else {
            return run(&mut device);
        };
        let before = device.transfer_counts();
        let start = Instant::now();
        let result = run(&mut device);
        let elapsed = start.elapsed();
        let conversion = device.take_host_conversion();
        warm.record_host(HostStage::Conversions, conversion);
        let transfers = device.transfer_counts().since(before);
        let mut stats = warm.stats()?;
        stats.depthwise += std::mem::take(&mut device.depthwise_pack_stats);
        let stage = stage(&mut stats);
        let mut packed = device.take_pack_stats();
        let kernel = std::mem::take(&mut packed.kernel_time);
        *stage += packed;
        *stage += device.take_submission_stats();
        stage.device_calls += usize::from(result.is_ok());
        stage.failed_device_calls += usize::from(result.is_err());
        stage.upload_bytes += transfers.upload_bytes;
        stage.download_bytes += transfers.download_bytes;
        stage.uploads += transfers.uploads;
        stage.downloads += transfers.downloads;
        let elapsed = elapsed.saturating_sub(conversion);
        stage.add_interval(elapsed, kernel);
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nacre_model::{Config, Weights};
    use nacre_scorer::{Scorer, Sequence};

    #[test]
    #[ignore = "requires a CUDA device and NVRTC"]
    fn missing_resident_dense_gate_falls_back_in_permissive_mode() {
        const TEST: &str = "missing_resident_dense_gate_falls_back_in_permissive_mode";
        if !crate::tests::cuda_device_or_skip(TEST) {
            return;
        }
        let weights = Weights::zero(Config::nacre_tiny()).unwrap();
        let items = [Sequence {
            ids: vec![0, 0],
            first: 1,
        }];
        let expected = Scorer::from_weights(&weights)
            .unwrap()
            .score_prefill(&items, 2)
            .unwrap();
        for strict in [true, false] {
            let snapshot = QuantizedWeights::new(&weights).unwrap();
            let mut projector =
                CudaProjector::from_snapshot(&snapshot, 0, true, true, None, None).unwrap();
            // Model the omission by upload() without allocating an oversized dense layer.
            let gate = "layers.0.mlp.gate_proj.weight";
            assert!(
                std::sync::Arc::get_mut(&mut projector.matrices)
                    .unwrap()
                    .remove(gate)
                    .is_some()
            );
            {
                let mut device = projector.lock_device().unwrap();
                device.prepare_head_table().unwrap();
                if strict {
                    device.prepare_body_tables().unwrap();
                }
                device.synchronize().unwrap();
            }
            projector.warm = Some(WarmRun::new(strict, false));
            let scorer = Scorer::from_quantized_with_projector(snapshot, projector);
            let result = scorer.score_prefill(&items, 2);
            if strict {
                let error = result.unwrap_err();
                assert!(error.is_local_failure());
                assert_eq!(
                    error,
                    Error::Projection("CUDA weights are outside the resident snapshot")
                );
            } else {
                assert_eq!(result.unwrap(), expected);
                assert_eq!(
                    scorer
                        .projector()
                        .take_warm_stats()
                        .unwrap()
                        .feed_forward
                        .fallbacks,
                    1
                );
            }
        }
        println!("\n{{\"test\":\"{TEST}\",\"passed\":true}}");
    }

    #[test]
    fn strict_device_rejects_projection_and_head_fallback() {
        let error = Error::Projection("test device failure");
        for tensor in ["layers.0.self_attn.q_proj.weight", "lm_head.weight"] {
            let strict = WarmRun::new(true, false);
            assert_eq!(strict.fallback(tensor, &error), Err(error.clone()));
            let mut stats = strict.stats().unwrap();
            assert_eq!(stats.stage(tensor).rejected_fallbacks, 1);
            assert_eq!(stats.stage(tensor).fallbacks, 0);

            let permissive = WarmRun::new(false, false);
            permissive.fallback(tensor, &error).unwrap();
            assert_eq!(permissive.stats().unwrap().stage(tensor).fallbacks, 1);
        }
    }
}
