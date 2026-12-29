//! Integer CUDA projection backend for the immutable Nacre scorer snapshot.
//! The causal forward state remains in nacre-scorer.
//!
//! Build a scorer with [`CudaProjector::scorer`] using a quantized snapshot
//! constructed from weights or an authenticated store manifest. Use
//! [`Scorer::score_prefill`] to batch the vocabulary projection of ready
//! hidden rows. A new model version requires a new resident backend.
//!
//! ## CUDA loader
//!
//! The CUDA 13 driver and NVRTC shared libraries are discovered at backend
//! construction through cudarc 0.19.10's platform library-name candidates
//! and the operating system's dynamic loader. On Linux, ensure the driver
//! and NVRTC toolkit libraries are on the loader's search path (including
//! `LD_LIBRARY_PATH` when needed). On Windows, the driver comes from the
//! system directory and NVRTC and its matching builtins come from the
//! standard NVIDIA CUDA 13 installation under Program Files. `CUDA_PATH`
//! selects the installed version, with v13.0 used when it is unset.
//! No CUDA install is needed to build.
//!
//! Before driver initialization, context creation or PTX compilation, the
//! loader checks the required symbols on cudarc's actual cached library
//! handles, including the transfer, launch, timing and cleanup paths. A
//! missing library or symbol returns a local initialization error. On
//! success the backend compiles the embedded CUDA source with NVRTC for
//! the selected device. cudarc destroys the compiler program after use and
//! releases the device resources as their owners drop. Its static shared
//! library handles and function pointers remain valid until process exit.
//!
//! ## Moving the forward pass to the device
//!
//! Process a tile of positions per independent sequence at each layer.
//! Keep the activations and residual streams on-device across kernels.
//! Batch mHC projections and implement the exact RMS, sigmoid, Sinkhorn
//! row/column divisions and residual updates. KDA can parallelize across
//! sequences and heads, with each recurrent state updated in causal order
//! and every prescribed wide product and truncation preserved. Sparse
//! attention needs causal pooling, ordered top-k with the specified tie
//! breaks and mask, and exact weighted means. Route the selected tokens
//! into expert projection batches using the reference's integer logits,
//! disabled masks, slot order and rounded routing weights. Preserve the
//! exact wide sum when gathering their outputs. Finally compute the full
//! vocabulary masses, denominator, polynomial log and target loss on-device.
//! Compare selected intermediate bits and diagnostics after each port,
//! including after a store patch, before measuring the phase-1 gate.

use std::sync::Arc;
use std::{alloc::Layout, collections::HashSet};

use warm::{DeviceLease, WorkerDevice};

use nacre_scorer::finish::{Finish, FinishDevice};
use nacre_scorer::{
    Error, GroupBlock, GroupProjector, ProjectionOutput, ProjectionWeights, Projector,
    QuantizedWeights, Result, Scorer, V,
    allowance::{Amounts, Hold, Meter, Phase, Placement, ResourceKind::HostBytes},
    jobs::token_loss_from_denominator,
    weights::{
        HostStage, PreparedProjectionInput, ProjectionPath, ProjectionPathOutput, SnapshotBinding,
        time_host_stage,
    },
};

/// A CUDA file from `src/`. This crate's unit tests read it as written.
/// Every other build reads the build.rs copy without the
/// `#if defined(NACRE_TEST_*)` sections, so no test kernel ships.
#[cfg(test)]
macro_rules! shader {
    ($name:literal) => {
        include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/src/", $name))
    };
}
#[cfg(not(test))]
macro_rules! shader {
    ($name:literal) => {
        include_str!(concat!(env!("OUT_DIR"), "/shaders/", $name))
    };
}

#[doc(hidden)]
pub mod benchmark;
mod body;
#[allow(unsafe_code)]
mod ffi;
mod kda;
pub use ffi::body::SPARSE_KERNEL_NAMES;
pub use kda::{KdaTraffic, warm_kda_scratch_bound};
mod packing;
mod warm;
pub use body::warm_mixing_parameter_bytes;
pub use warm::{
    BODY_KERNEL_NAMES, DeviceCapacity, HOST_STAGES, StageStats, WarmMixing, WarmPreparation,
    WarmStats, warm_body_scratch_bound, warm_body_scratch_bound_with_head, warm_head_pinned_bytes,
    warm_resident_head_rows, warm_scratch_bound, warm_scratch_bound_with_head,
    warm_sparse_scratch_bound,
};
#[cfg(test)]
mod tests;

use packing::PackedRows;

/// CUDA C++ compiled by NVRTC once per device backend.
pub const CUDA_SOURCE: &str = concat!(
    shader!("wide.cu"),
    "\n",
    shader!("projection.cu"),
    "\n",
    shader!("kda.cu"),
    "\n",
    shader!("nonlinear.cu"),
    "\n",
    shader!("router.cu"),
    "\n",
    shader!("mixing.cu"),
    "\n",
    shader!("sparse.cu")
);

/// Limit per-launch temporary memory; larger requests are processed in order.
const LAUNCH_TOKENS: usize = 64;
const HEAD_LAUNCH_TOKENS: usize = 256;

/// Compact vocabulary maximum and target from one ready hidden row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeadMax {
    pub max: i32,
    pub target: i32,
    pub clamps: u64,
}

/// Exact target loss and compact full-vocabulary softmax reduction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeadLoss {
    pub peak: HeadMax,
    pub mass_sum: u64,
    pub loss: u64,
}

/// Detailed initialization error, including any NVRTC compilation log.
#[derive(Debug)]
pub struct CudaError {
    error: Error,
    detail: Option<String>,
}

impl CudaError {
    fn diagnostic(stage: &'static str, detail: String) -> Self {
        Self {
            error: Error::Projection(stage),
            detail: Some(detail),
        }
    }
}

impl std::fmt::Display for CudaError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.error.fmt(f)?;
        if let Some(detail) = &self.detail {
            write!(f, ": {detail}")?;
        }
        Ok(())
    }
}

impl std::error::Error for CudaError {}

impl From<Error> for CudaError {
    fn from(error: Error) -> Self {
        Self {
            error,
            detail: None,
        }
    }
}

impl From<CudaError> for Error {
    fn from(error: CudaError) -> Self {
        error.error
    }
}

#[derive(Default)]
struct ResidentMatrices {
    entries: Vec<Resident>,
    _storage: Option<Hold>,
}

impl ResidentMatrices {
    fn index(&self, name: &str) -> Option<usize> {
        self.entries
            .binary_search_by(|entry| entry.name().cmp(name))
            .ok()
    }

    fn get(&self, name: &str) -> Option<&Resident> {
        self.index(name).map(|i| &self.entries[i])
    }

    fn get_mut(&mut self, name: &str) -> Option<&mut Resident> {
        self.index(name).map(|i| &mut self.entries[i])
    }

    #[cfg(test)]
    fn remove(&mut self, name: &str) -> Option<Resident> {
        self.index(name).map(|i| self.entries.remove(i))
    }

    fn sort(&mut self) {
        self.entries.sort_unstable_by(|a, b| a.name().cmp(b.name()));
    }
}

struct Resident {
    blocks: Arc<[GroupBlock]>,
    model_hash: Option<[u8; 32]>,
    first_row: usize,
    rows: usize,
    columns: usize,
    matrix: ffi::Matrix,
    experts: Option<Arc<ffi::body::BoundExperts>>,
}

impl Resident {
    fn name(&self) -> &str {
        &self.blocks[0].key().tensor
    }
}

fn host_collection<T>(capacity: usize) -> Result<u128> {
    nacre_host::alloc::collection_bytes::<T>(capacity)
        .ok_or(Error::Overflow("CUDA resident index backing size"))
}

/// One resident quantized weight snapshot. The shared block allocation
/// identifies the precise tensor version and prevents stale device reads
/// if this projector is used with another snapshot.
pub struct CudaProjector {
    device: WorkerDevice,
    head_device: Option<WorkerDevice>,
    matrices: Arc<ResidentMatrices>,
    warm: Option<warm::WarmRun>,
    metered_binding: Option<(SnapshotBinding, Placement)>,
}

/// One ready CUDA batch with a shared packed input and reusable output
/// storage for two independent projections from the same weight snapshot.
pub struct ResidentBatch<'a> {
    projector: &'a CudaProjector,
    batch: ffi::ReadyBatch,
    columns: usize,
    width: usize,
}

struct RoutedInput<'a> {
    projector: &'a CudaProjector,
    packed: Arc<ffi::PackedInput>,
    rows: usize,
}

impl PreparedProjectionInput for RoutedInput<'_> {
    fn project(
        &self,
        paths: &[ProjectionPath<'_>],
        indices: Option<&[usize]>,
    ) -> Result<Vec<Vec<ProjectionPathOutput>>> {
        let plans = self.projector.activation_paths(paths)?;
        let tokens = indices.map_or(self.rows, <[usize]>::len);
        let indices = indices
            .map(|rows| {
                rows.iter()
                    .map(|&row| {
                        u32::try_from(row).map_err(|_| Error::Shape("CUDA activation selection"))
                    })
                    .collect::<Result<Vec<_>>>()
            })
            .transpose()?;
        let source = ffi::ActivationSource::Packed(self.packed.clone(), indices);
        self.projector
            .run_device(paths[0].first.name, |device| {
                device.project_activations(&plans, source, tokens, false)
            })
            .map_err(|error| error.error)
    }
}

impl ResidentBatch<'_> {
    /// Run both projections and read back their checked outputs together.
    /// The views must match the resident snapshot, output row counts and
    /// input grouping selected at preparation. Results are in pair order.
    pub fn project_pair(
        &mut self,
        weights: [ProjectionWeights<'_>; 2],
    ) -> std::result::Result<[Vec<ProjectionOutput>; 2], CudaError> {
        self.project_pair_impl(weights, None)
    }

    fn project_pair_impl(
        &mut self,
        [first, second]: [ProjectionWeights<'_>; 2],
        timing: Option<&mut ffi::PairTiming>,
    ) -> std::result::Result<[Vec<ProjectionOutput>; 2], CudaError> {
        for weights in [first, second] {
            if weights.columns != self.columns || weights.group_width() != self.width {
                return Err(Error::Projection("incompatible resident CUDA input groups").into());
            }
        }
        let pair = [
            self.projector.resident_projection(first)?,
            self.projector.resident_projection(second)?,
        ];
        let mut device = self.projector.lock_device()?;
        device.project_pair(&mut self.batch, pair, timing)
    }
}

impl CudaProjector {
    /// Upload the snapshot's learned matrices, excluding the embedding
    /// table (direct reads), scalar tensors and depthwise convolutions.
    pub fn new(
        snapshot: &QuantizedWeights,
        ordinal: usize,
    ) -> std::result::Result<Self, CudaError> {
        Self::from_snapshot(snapshot, ordinal, false, false, None, None)
    }

    fn from_snapshot(
        snapshot: &QuantizedWeights,
        ordinal: usize,
        include_depthwise: bool,
        bind_experts: bool,
        finish: Option<Finish>,
        meter: Option<(&Meter, Placement)>,
    ) -> std::result::Result<Self, CudaError> {
        let views = snapshot.tensor_shapes().filter_map(|(name, shape)| {
            if include_depthwise && name.ends_with("_conv1d.weight") {
                Some(snapshot.convolution(name))
            } else if shape.len() == 2
                && name != "embed_tokens.weight"
                && !name.ends_with("index_kpool_compress_ape")
            {
                Some(snapshot.matrix(name))
            } else {
                None
            }
        });
        let mut matrix_bytes = 0u128;
        let mut count = 0;
        for view in views.clone() {
            let view = view?;
            if PackedRows::supports(view) {
                matrix_bytes = matrix_bytes
                    .checked_add(PackedRows::bytes(view))
                    .ok_or(Error::Overflow("CUDA packed snapshot bytes"))?;
                count += 1;
            }
        }
        let mut matrices = ResidentMatrices::default();
        let (owner_bytes, mut view_storage) = if let Some((meter, placement)) = meter {
            let arc = Layout::new::<[usize; 2]>()
                .extend(Layout::new::<ResidentMatrices>())
                .map_err(|_| Error::Overflow("CUDA resident index layout"))?
                .0
                .pad_to_align();
            let owner_bytes = nacre_host::alloc::layout_bytes(arc)
                .ok_or(Error::Overflow("CUDA resident index backing"))?
                + nacre_host::alloc::layout_bytes(Layout::new::<ffi::Device>())
                    .ok_or(Error::Overflow("CUDA worker backing"))?;
            let resident = host_collection::<Resident>(count)? + owner_bytes;
            let demand = Amounts::default().with(HostBytes, resident);
            matrices._storage = Some(meter.reserve(demand, Phase::Setup, placement)?);
            let view_bytes = host_collection::<ProjectionWeights<'_>>(count)?;
            let view_storage = meter.reserve(
                Amounts::default().with(HostBytes, view_bytes),
                Phase::Setup,
                placement,
            )?;
            (owner_bytes, Some(view_storage))
        } else {
            (0, None)
        };
        let mut device = if let Some((meter, placement)) = meter {
            ffi::Device::new_metered(
                ordinal,
                meter,
                placement,
                matrix_bytes,
                count as u128,
                finish,
            )?
        } else {
            ffi::Device::new_with_finish(ordinal, finish)?
        };
        matrices
            .entries
            .try_reserve_exact(count)
            .map_err(|_| Error::Allocation("CUDA resident index"))?;
        if let Some(hold) = &mut matrices._storage {
            hold.record_allocation(Amounts::default().with(
                HostBytes,
                host_collection::<Resident>(matrices.entries.capacity())?,
            ))?;
        }
        let mut ordered = Vec::new();
        ordered
            .try_reserve_exact(count)
            .map_err(|_| Error::Allocation("CUDA snapshot views"))?;
        if let Some(hold) = &mut view_storage {
            hold.record_allocation(Amounts::default().with(
                HostBytes,
                host_collection::<ProjectionWeights<'_>>(ordered.capacity())?,
            ))?;
        }
        for view in views {
            let view = view?;
            if PackedRows::supports(view) {
                ordered.push(view);
            }
        }
        ordered.sort_unstable_by_key(|view| view.name);
        for view in ordered {
            Self::upload(&mut device, &mut matrices, view)?;
        }
        drop(view_storage);
        matrices.sort();
        if bind_experts && body::resident_expert_mode() {
            body::bind_snapshot_experts(snapshot, &mut device, &mut matrices)?;
        }
        let device = WorkerDevice::new(device);
        if let Some(hold) = &mut matrices._storage {
            hold.record_allocation(Amounts::default().with(HostBytes, owner_bytes))?;
        }
        Ok(Self {
            device,
            head_device: None,
            matrices: Arc::new(matrices),
            warm: None,
            metered_binding: meter.map(|(_, placement)| (snapshot.binding(), placement)),
        })
    }

    /// The finish compiled into this projector's normal kernels. Existing
    /// constructors use the backend's established exact kernels.
    pub fn finish_mode(&self) -> std::result::Result<Option<Finish>, CudaError> {
        Ok(self.lock_device()?.finish_mode())
    }

    /// Identify the CUDA worker for local qualification. Use the same stream
    /// ordinal as the worker's EP placement.
    pub fn finish_device(&self, stream: u32) -> std::result::Result<FinishDevice, CudaError> {
        self.lock_device()?.finish_device(stream)
    }

    /// Count guarded results that continued in wide arithmetic across the
    /// shared module's streams. This explicitly synchronizes and reads back
    /// instrumentation on healthy workers.
    pub fn wide_continuations(&self) -> std::result::Result<u64, CudaError> {
        let mut device = self.lock_device()?;
        device.ready()?;
        let head = self
            .head_device
            .as_ref()
            .map(WorkerDevice::lock)
            .transpose()?;
        if let Some(head) = &head {
            head.ready()?;
        }
        device.wide_continuations()
    }

    /// Count guarded head logits that widened again during the mass pass.
    /// This synchronizes the shared module's streams before reading the count.
    pub fn wide_head_recomputations(&self) -> std::result::Result<u64, CudaError> {
        self.lock_device()?.wide_head_recomputations()
    }

    /// Attach directly to the snapshot supplied by from_store, requantize,
    /// or new. The scorer takes ownership of that same immutable snapshot.
    pub fn scorer(
        snapshot: QuantizedWeights,
        ordinal: usize,
    ) -> std::result::Result<Scorer<Self>, CudaError> {
        let projector = Self::new(&snapshot, ordinal)?;
        Ok(Scorer::from_quantized_with_projector(snapshot, projector))
    }

    /// Upload explicit matrix views for standalone projection workloads.
    /// Names must be unique; any contained row subrange can then be projected.
    pub fn from_projections<'a>(
        ordinal: usize,
        weights: impl IntoIterator<Item = ProjectionWeights<'a>>,
    ) -> std::result::Result<Self, CudaError> {
        Self::from_projections_with_finish(ordinal, weights, None)
    }

    fn from_projections_with_finish<'a>(
        ordinal: usize,
        weights: impl IntoIterator<Item = ProjectionWeights<'a>>,
        finish: Option<Finish>,
    ) -> std::result::Result<Self, CudaError> {
        let mut device = match finish {
            None => ffi::Device::new(ordinal)?,
            Some(finish) => ffi::Device::new_with_finish(ordinal, Some(finish))?,
        };
        let mut matrices = ResidentMatrices::default();
        let mut names = HashSet::new();
        for weights in weights {
            if !names.insert(weights.name) {
                return Err(Error::Projection("duplicate CUDA matrix name").into());
            }
            Self::upload(&mut device, &mut matrices, weights)?;
        }
        matrices.sort();
        Ok(Self {
            device: WorkerDevice::new(device),
            head_device: None,
            matrices: Arc::new(matrices),
            warm: None,
            metered_binding: None,
        })
    }

    fn upload(
        device: &mut ffi::Device,
        matrices: &mut ResidentMatrices,
        weights: ProjectionWeights<'_>,
    ) -> std::result::Result<(), CudaError> {
        weights.validate()?;
        if !PackedRows::supports(weights) {
            return Ok(());
        }
        let matrix = device.upload_weights(weights)?;
        matrices.entries.push(Resident {
            blocks: weights.shared_blocks(),
            model_hash: weights.model_hash().copied(),
            first_row: weights.first_row,
            rows: weights.rows,
            columns: weights.columns,
            matrix,
            experts: None,
        });
        Ok(())
    }

    fn resident(&self, weights: ProjectionWeights<'_>) -> Option<&Resident> {
        let resident = self.matrices.get(weights.name)?;
        (resident.model_hash.as_ref() == weights.model_hash()
            && resident.columns == weights.columns
            && weights.first_row >= resident.first_row
            && weights.first_row.checked_add(weights.rows)? <= resident.first_row + resident.rows
            && Arc::ptr_eq(&resident.blocks, &weights.shared_blocks()))
        .then_some(resident)
    }

    /// Whether this validated weight view can use the uploaded device data.
    pub fn is_resident(&self, weights: ProjectionWeights<'_>) -> bool {
        weights.validate().is_ok() && self.resident(weights).is_some()
    }

    /// Project ready hidden rows against the full resident vocabulary head.
    /// Return the maximum, requested target logit and clamp count per input.
    pub fn head_max_batch(
        &self,
        weights: ProjectionWeights<'_>,
        inputs: &[&[i32]],
        targets: &[u32],
    ) -> std::result::Result<Vec<HeadMax>, CudaError> {
        self.head_batch(weights, inputs, targets, false, |result| Ok(result.peak))
    }

    /// Score ready hidden rows against the full resident vocabulary head.
    /// Download only compact reductions and finish the pinned Log on the host.
    pub fn head_loss_batch(
        &self,
        weights: ProjectionWeights<'_>,
        inputs: &[&[i32]],
        targets: &[u32],
    ) -> std::result::Result<Vec<HeadLoss>, CudaError> {
        self.head_batch(weights, inputs, targets, true, |result| {
            let peak = result.peak;
            let mass_sum = result
                .mass_sum
                .ok_or(Error::Projection("missing CUDA head mass"))?;
            let loss = token_loss_from_denominator(peak.max, peak.target, mass_sum)?;
            Ok(HeadLoss {
                peak,
                mass_sum,
                loss,
            })
        })
    }

    fn head_batch<T>(
        &self,
        weights: ProjectionWeights<'_>,
        inputs: &[&[i32]],
        targets: &[u32],
        with_mass: bool,
        finish: impl Fn(ffi::Reduction) -> Result<T>,
    ) -> std::result::Result<Vec<T>, CudaError> {
        if weights.name != "lm_head.weight" || weights.first_row != 0 || weights.rows != V {
            return Err(Error::Shape("full CUDA vocabulary head").into());
        }
        if inputs.len() != targets.len() || targets.iter().any(|&id| id as usize >= V) {
            return Err(Error::InvalidInput("CUDA head target IDs").into());
        }
        let projection = self.resident_projection(weights)?;
        let mut results = Vec::new();
        results
            .try_reserve_exact(inputs.len())
            .map_err(|_| Error::Allocation("CUDA head batch"))?;
        for (inputs, targets) in inputs
            .chunks(HEAD_LAUNCH_TOKENS)
            .zip(targets.chunks(HEAD_LAUNCH_TOKENS))
        {
            let raw = time_host_stage(self, HostStage::Conversions, || {
                ffi::RawInput::rows(inputs, weights.columns, weights.group_width())
            })?;
            let summaries = self.run_head(|device| {
                device.project_head(
                    projection,
                    ffi::HeadInput::Raw(raw),
                    targets,
                    with_mass,
                    None,
                )
            })?;
            time_host_stage(self, HostStage::HeadLog, || {
                for result in summaries {
                    results.push(finish(result)?);
                }
                Ok::<_, Error>(())
            })?;
        }
        Ok(results)
    }

    /// Pack and upload 1–64 ready inputs once for two resident projections
    /// with the same input width and logical group width.
    pub fn prepare_resident_batch(
        &self,
        weights: [ProjectionWeights<'_>; 2],
        inputs: &[&[i32]],
    ) -> std::result::Result<ResidentBatch<'_>, CudaError> {
        if !(1..=LAUNCH_TOKENS).contains(&inputs.len()) {
            return Err(Error::Projection("invalid resident CUDA batch size").into());
        }
        let [first, second] = weights;
        if first.columns != second.columns || first.group_width() != second.group_width() {
            return Err(Error::Projection("incompatible resident CUDA input groups").into());
        }
        for weights in weights {
            self.resident_projection(weights)?;
        }
        let columns = first.columns;
        let width = first.group_width();
        let packed = PackedRows::inputs(inputs, columns, width)?;
        let batch = self
            .lock_device()?
            .prepare_pair(packed, [first.rows, second.rows])?;
        Ok(ResidentBatch {
            projector: self,
            batch,
            columns,
            width,
        })
    }

    fn resident_projection(&self, weights: ProjectionWeights<'_>) -> Result<ffi::Projection<'_>> {
        weights.validate()?;
        let resident = self.resident(weights).ok_or(Error::Projection(
            "CUDA weights are outside the resident snapshot",
        ))?;
        Ok(ffi::Projection {
            matrix: &resident.matrix,
            first: weights.first_row - resident.first_row,
            rows: weights.rows,
        })
    }

    fn lock_device(&self) -> Result<DeviceLease<'_>> {
        self.device.lock()
    }

    fn shared_paths(
        &self,
        paths: &[ProjectionPath<'_>],
        inputs: &[&[i32]],
    ) -> Result<Vec<Vec<ProjectionPathOutput>>> {
        let device_paths = self.activation_paths(paths)?;
        let first = paths[0].first;
        let mut results = Vec::new();
        for _ in paths {
            let mut rows = Vec::new();
            rows.try_reserve_exact(inputs.len())
                .map_err(|_| Error::Allocation("CUDA projection batch"))?;
            results.push(rows);
        }
        for batch in inputs.chunks(LAUNCH_TOKENS) {
            let raw = time_host_stage(self, HostStage::Conversions, || {
                ffi::RawInput::rows(batch, first.columns, first.group_width())
            })
            .map_err(|error| error.error)?;
            let outputs = self
                .run_device(first.name, |device| {
                    device.project_activations(
                        &device_paths,
                        ffi::ActivationSource::Raw(raw),
                        batch.len(),
                        false,
                    )
                })
                .map_err(|error| error.error)?;
            for (results, outputs) in results.iter_mut().zip(outputs) {
                results.extend(outputs);
            }
        }
        Ok(results)
    }

    fn activation_paths<'a>(
        &'a self,
        paths: &[ProjectionPath<'_>],
    ) -> Result<Vec<ffi::ActivationPath<'a>>> {
        let Some(first) = paths.first() else {
            return Err(Error::Shape("empty CUDA projection paths"));
        };
        let columns = first.first.columns;
        paths
            .iter()
            .map(|path| {
                if path.first.columns != columns
                    || path
                        .next
                        .is_some_and(|next| next.columns != path.first.rows)
                {
                    return Err(Error::Shape("CUDA projection path dimensions"));
                }
                Ok(ffi::ActivationPath {
                    first: self.resident_projection(path.first)?,
                    width: path.first.group_width(),
                    next: path
                        .next
                        .map(|next| {
                            self.resident_projection(next)
                                .map(|view| (view, next.group_width()))
                        })
                        .transpose()?,
                })
            })
            .collect()
    }
}

impl Projector for CudaProjector {
    fn scoring_binding(&self) -> Option<(SnapshotBinding, Placement)> {
        self.metered_binding.clone()
    }

    fn complete_attempt(&self) -> Result<()> {
        if self.metered_binding.is_some() {
            self.lock_device()?.complete_projections()?;
        }
        Ok(())
    }

    fn warm_body(&self) -> Option<&dyn nacre_scorer::forward::device::WarmBody> {
        self.warm
            .as_ref()
            .filter(|warm| warm.is_strict() && warm.uses_compact_prefill())
            .map(|_| self as _)
    }

    fn profiles_host_stages(&self) -> bool {
        self.warm.as_ref().is_some_and(warm::WarmRun::profiles_host)
    }

    fn record_host_stage(&self, stage: HostStage, elapsed: std::time::Duration) {
        if let Some(warm) = &self.warm {
            warm.record_host(stage, elapsed);
        }
    }

    fn compact_prefill_limits(&self) -> Option<(usize, usize)> {
        self.warm
            .as_ref()
            .filter(|warm| warm.uses_compact_prefill())
            .map(|_| (LAUNCH_TOKENS, HEAD_LAUNCH_TOKENS))
    }

    fn resident_head_batch_rows(
        &self,
        weights: ProjectionWeights<'_>,
        batch: usize,
        sequences: usize,
    ) -> usize {
        if self.lock_device().is_ok_and(|device| {
            device.supports_resident_head_tiles(weights.group_width(), weights.columns)
        }) {
            warm_resident_head_rows(batch, sequences)
        } else {
            batch
        }
    }

    fn compact_head_loss(
        &self,
        weights: ProjectionWeights<'_>,
        inputs: &[&[i32]],
        targets: &[u32],
    ) -> Result<Vec<(u64, u64)>> {
        let results = self
            .head_loss_batch(weights, inputs, targets)
            .map_err(|error| error.error)?;
        let mut losses = Vec::new();
        losses
            .try_reserve_exact(results.len())
            .map_err(|_| Error::Allocation("CUDA compact losses"))?;
        losses.extend(
            results
                .into_iter()
                .map(|result| (result.loss, result.peak.clamps)),
        );
        Ok(losses)
    }

    fn projection_fallback(&self, weights: ProjectionWeights<'_>, error: &Error) -> Result<()> {
        if let Some(warm) = &self.warm {
            warm.fallback(weights.name, error)?;
        }
        Ok(())
    }

    fn project(&self, weights: ProjectionWeights<'_>, input: &[i32]) -> Result<ProjectionOutput> {
        self.project_batch(weights, &[input])?
            .pop()
            .ok_or(Error::Projection("missing CUDA projection result"))
    }

    fn project_batch(
        &self,
        weights: ProjectionWeights<'_>,
        inputs: &[&[i32]],
    ) -> Result<Vec<ProjectionOutput>> {
        if self.warm.is_some() {
            let mut paths = self.shared_paths(
                &[ProjectionPath {
                    first: weights,
                    next: None,
                }],
                inputs,
            )?;
            return Ok(paths
                .pop()
                .unwrap()
                .into_iter()
                .map(|result| result.output)
                .collect());
        }
        weights.validate()?;
        let Some(resident) = self.resident(weights) else {
            return GroupProjector.project_batch(weights, inputs);
        };
        let mut results = Vec::new();
        results
            .try_reserve_exact(inputs.len())
            .map_err(|_| Error::Allocation("CUDA projection batch"))?;
        for batch in inputs.chunks(LAUNCH_TOKENS) {
            let packed =
                time_host_stage(self, HostStage::ActivationQuantizationAndPacking, || {
                    PackedRows::inputs(batch, weights.columns, weights.group_width())
                })?;
            let outputs = self
                .run_device(weights.name, |device| {
                    device.project(
                        &resident.matrix,
                        weights.first_row - resident.first_row,
                        weights.rows,
                        packed,
                    )
                })
                .map_err(|error| error.error)?;
            results.extend(outputs);
        }
        Ok(results)
    }

    fn supports_shared_projections(&self) -> bool {
        true
    }

    fn project_shared(
        &self,
        paths: &[ProjectionPath<'_>],
        inputs: &[&[i32]],
    ) -> Result<Vec<Vec<ProjectionPathOutput>>> {
        self.shared_paths(paths, inputs)
    }

    fn prepare_projection_input(
        &self,
        weights: ProjectionWeights<'_>,
        inputs: &[&[i32]],
    ) -> Option<Result<Box<dyn PreparedProjectionInput + '_>>> {
        self.warm.as_ref()?;
        if !(1..=LAUNCH_TOKENS).contains(&inputs.len()) {
            return None;
        }
        Some((|| {
            self.resident_projection(weights)?;
            let raw = time_host_stage(self, HostStage::Conversions, || {
                ffi::RawInput::rows(inputs, weights.columns, weights.group_width())
            })
            .map_err(|error| error.error)?;
            let packed = self
                .run_device(weights.name, |device| device.prepare_activations(raw))
                .map_err(|error| error.error)?;
            Ok(Box::new(RoutedInput {
                projector: self,
                packed,
                rows: inputs.len(),
            }) as Box<dyn PreparedProjectionInput>)
        })())
    }

    fn project_depthwise_batch(
        &self,
        weights: ProjectionWeights<'_>,
        inputs: &[Vec<[i32; 4]>],
    ) -> Result<Vec<ProjectionOutput>> {
        if weights.columns != 4 || weights.group_width() != 4 {
            return Err(Error::Shape("CUDA depthwise weights"));
        }
        let projection = match self.resident_projection(weights) {
            Ok(projection) => projection,
            Err(_) if self.warm.is_none() => {
                return GroupProjector.project_depthwise_batch(weights, inputs);
            }
            Err(error) => return Err(error),
        };
        let mut results = Vec::new();
        results
            .try_reserve_exact(inputs.len())
            .map_err(|_| Error::Allocation("CUDA depthwise results"))?;
        for batch in inputs.chunks(LAUNCH_TOKENS) {
            let raw = time_host_stage(self, HostStage::Conversions, || {
                ffi::RawInput::taps(batch, weights.rows)
            })
            .map_err(|error| error.error)?;
            let path = ffi::ActivationPath {
                first: projection,
                width: 4,
                next: None,
            };
            let mut outputs = self
                .run_device(weights.name, |device| {
                    device.project_activations(
                        &[path],
                        ffi::ActivationSource::Raw(raw),
                        batch.len(),
                        true,
                    )
                })
                .map_err(|error| error.error)?;
            results.extend(
                outputs
                    .pop()
                    .unwrap()
                    .into_iter()
                    .map(|result| result.output),
            );
        }
        Ok(results)
    }
}
