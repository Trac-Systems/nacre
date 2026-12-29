//! Opt-in measurement of resident matrices and layer projection replays
//! with the production packer, transfer owner, kernels and checked readback.
//! A failed device operation returns an error; these paths require CUDA.
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};
use std::{ops::Range, sync::Arc};

use nacre_scorer::{Error, ProjectionOutput, ProjectionWeights};

use crate::{CudaError, ffi, packing::PackedRows};

pub const MAX_LAUNCH_TOKENS: usize = 512;
pub const MAX_LAYER_DEVICE_BYTES: usize = 512 * 1024 * 1024;

// Active H2D plus D2H payload per launch. The largest planned fixture (the
// full head at 512 tokens) fits. Device scratch, host staging, returned rows,
// the reference and the resident weights are separate allocations.
const MAX_TRANSFER_BYTES: usize = 512 * 1024 * 1024;

#[derive(Clone, Debug)]
pub struct DeviceInfo {
    #[cfg(windows)]
    pub module_paths: [std::path::PathBuf; 3],
    pub name: String,
    pub compute_capability: (i32, i32),
    pub nvrtc_version: (i32, i32),
    pub driver_api_version: i32,
}

#[derive(Clone, Debug)]
pub struct SetupTiming {
    pub device: DeviceInfo,
    /// Context setup, NVRTC compile, module load/JIT and initial scratch.
    pub initialize: Duration,
    pub weight_pack: Duration,
    /// Device allocation, upload and stream completion for the matrix.
    pub weight_upload: Duration,
    pub weight_bytes: usize,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum KernelPath {
    #[default]
    Dp4a,
    Mma,
    Mma16,
    MmaShared,
    Mma64Scaled,
    Mma64DirectScaled,
    Mma16Packed,
    Mma16PackedWeights,
    Mma16PackedDirect,
}

impl KernelPath {
    pub(crate) fn symbol(self, words: usize) -> &'static str {
        match self {
            Self::Dp4a => "project_dp4a",
            Self::Mma => "project_mma",
            Self::Mma16 => "project_mma16",
            Self::MmaShared => match words {
                4 => "project_mma16_shared",
                8 => "project_mma32_shared",
                _ => "project_mma_shared",
            },
            Self::Mma64Scaled => "project_mma64_scaled",
            Self::Mma64DirectScaled => "project_mma64_direct_scaled",
            Self::Mma16Packed => "project_mma16_packed",
            Self::Mma16PackedWeights => "project_mma16_packed_weights",
            Self::Mma16PackedDirect => "project_mma16_packed_direct",
        }
    }
}

/// Benchmark dispatch override. Baseline uses the original pre-tensor-core kernels
/// and launch geometry on the same resident row-major buffers as production.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum KernelMode {
    #[default]
    Auto,
    /// Use the same projection dispatch as the warm body.
    Warm,
    Baseline,
    /// Force the scalar DP4A CUDA kernel as a control.
    Dp4a,
    /// Use the first tensor-core production dispatch for a matched before/after run.
    G04p,
    /// Matched control using the original multi-warp automatic dispatch.
    G05p,
    /// Force native k16 even for a partly filled single token tile.
    Mma16,
    /// Force the wide direct k32 path, including a partial token tile.
    DirectMma32,
    /// Force the width-specific shared kernel (g16/g32/g64) at a
    /// fixed 1, 2, 4 or 8 warps per CTA.
    SharedMma {
        warps: u32,
    },
    /// Force the four-group g16 tile with deferred exact carries.
    PackedMma16 {
        warps: u32,
    },
    /// The same packed step, with only the weight tile in shared memory.
    PackedMma16Weights {
        warps: u32,
    },
    /// The same packed step on the original direct k16 launch geometry.
    PackedMma16Direct,
}

#[derive(Clone, Debug, Default)]
pub struct KernelResources {
    pub grid_blocks: u32,
    pub threads_per_block: u32,
    pub registers_per_thread: i32,
    pub static_shared_bytes: i32,
    pub dynamic_shared_bytes: u32,
    /// Includes all compiler allocated local storage, including any spills.
    pub local_bytes_per_thread: i32,
    /// Occupancy limit estimated by the CUDA driver for this block size.
    pub max_active_blocks_per_sm: u32,
}

/// Host/device copies submitted through the CUDA driver. Device memset,
/// allocation and kernel memory traffic are outside these counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TransferCounts {
    pub uploads: usize,
    pub upload_bytes: usize,
    pub downloads: usize,
    pub download_bytes: usize,
}

impl TransferCounts {
    pub(crate) fn since(self, before: Self) -> Self {
        Self {
            uploads: self.uploads - before.uploads,
            upload_bytes: self.upload_bytes - before.upload_bytes,
            downloads: self.downloads - before.downloads,
            download_bytes: self.download_bytes - before.download_bytes,
        }
    }
}

/// Check for a CUDA device without loading NVRTC or compiling kernels.
pub fn device_available(ordinal: usize) -> Result<bool> {
    ffi::device_available(ordinal)
}

#[derive(Clone, Debug, Default)]
pub struct LaunchTiming {
    pub quantization: Duration,
    /// Host packing/allocation time excluding activation quantization.
    pub packing: Duration,
    /// Readback initialization, scratch capacity and timing event setup.
    pub setup: Duration,
    /// CUDA-event intervals on the projection stream.
    pub upload: Duration,
    pub kernel: Duration,
    pub download: Duration,
    /// Host call intervals. Pageable transfers can block, so these may
    /// overlap device intervals and must not be added to them.
    pub upload_host: Duration,
    pub launch_host: Duration,
    pub download_host: Duration,
    pub completion_wait: Duration,
    pub conversion: Duration,
    pub upload_bytes: usize,
    pub download_bytes: usize,
    pub transfers: TransferCounts,
    pub kernel_path: KernelPath,
    pub resources: KernelResources,
}

/// One timed kernel in a resident layer replay, in submitted order.
#[derive(Clone, Debug)]
pub struct ResidentLaunch {
    pub projection: usize,
    pub tokens: usize,
    pub path: KernelPath,
    pub resources: KernelResources,
    pub kernel: Duration,
}

#[derive(Clone, Debug, Default)]
pub struct ResidentTiming {
    pub transfers: TransferCounts,
    /// Invalid-sentinel initialization on the device, before kernel timing.
    pub reset_wall: Duration,
    /// Host wall time from the first event record through stream completion.
    pub synchronized_wall: Duration,
    /// CUDA-event interval covering all launches, including gaps.
    pub device_interval: Duration,
    pub launches: Vec<ResidentLaunch>,
    /// Download, completion and checked host conversion after all kernels.
    pub readback_wall: Duration,
    /// Host staging initialization outside the synchronized copies.
    pub readback_setup: Duration,
    /// Host wall time for the D2H copies and their verified waits.
    pub download_wall: Duration,
    /// Range/flag validation and conversion to CPU result rows.
    pub conversion: Duration,
}

type Result<T> = std::result::Result<T, CudaError>;

fn packed_bytes(rows: usize, columns: usize, width: usize) -> Result<usize> {
    // Each group has a u32 scale and ceil(width/4) packed code words.
    rows.checked_mul(columns / width)
        .and_then(|groups| groups.checked_mul(width.div_ceil(4) + 1))
        .and_then(|words| words.checked_mul(size_of::<u32>()))
        .ok_or_else(|| Error::Allocation("CUDA benchmark packed bytes").into())
}

fn launch_bytes(
    rows: usize,
    columns: usize,
    width: usize,
    tokens: usize,
    launch_limit: usize,
) -> Result<(usize, usize)> {
    if !(1..=MAX_LAUNCH_TOKENS).contains(&launch_limit) || !(1..=launch_limit).contains(&tokens) {
        return Err(Error::Projection("invalid CUDA benchmark launch limit").into());
    }
    let upload = packed_bytes(tokens, columns, width)?;
    let download = rows
        .checked_mul(tokens)
        .and_then(|count| count.checked_mul(size_of::<i32>() + size_of::<u8>()))
        .ok_or(Error::Allocation("CUDA benchmark download bytes"))?;
    if upload
        .checked_add(download)
        .is_none_or(|bytes| bytes > MAX_TRANSFER_BYTES)
    {
        return Err(Error::Allocation("CUDA benchmark transfer budget").into());
    }
    Ok((upload, download))
}

/// Benchmark-only owner of one full logical row view, uploaded once.
pub struct ProjectionBenchmark {
    device: ffi::Device,
    matrix: ffi::Matrix,
    rows: usize,
    columns: usize,
    width: usize,
}

impl ProjectionBenchmark {
    pub fn prepare(ordinal: usize, weights: ProjectionWeights<'_>) -> Result<(Self, SetupTiming)> {
        weights.validate()?;
        let width = weights.group_width();
        let weight_bytes = packed_bytes(weights.rows, weights.columns, width)?;
        let started = Instant::now();
        let mut device = ffi::Device::new(ordinal)?;
        device.synchronize()?;
        let initialize = started.elapsed();
        let info = device.benchmark_info()?;
        let started = Instant::now();
        let packed = PackedRows::weights(weights)?;
        let weight_pack = started.elapsed();
        let started = Instant::now();
        let matrix = device.upload(packed, weights.name == "lm_head.weight")?;
        let weight_upload = started.elapsed();
        Ok((
            Self {
                device,
                matrix,
                rows: weights.rows,
                columns: weights.columns,
                width,
            },
            SetupTiming {
                device: info,
                initialize,
                weight_pack,
                weight_upload,
                weight_bytes,
            },
        ))
    }

    /// One synchronized launch with a checked explicit size limit. Unlike
    /// the production Projector, this can issue up to 512 independent rows
    /// at once. All output rows and saturation counts are returned.
    pub fn project_launch(
        &mut self,
        inputs: &[&[i32]],
        launch_limit: usize,
    ) -> Result<(Vec<ProjectionOutput>, LaunchTiming)> {
        self.project_launch_with_mode(inputs, launch_limit, KernelMode::Auto)
    }

    /// Measure one launch using the requested benchmark dispatch.
    pub fn project_launch_with_mode(
        &mut self,
        inputs: &[&[i32]],
        launch_limit: usize,
        mode: KernelMode,
    ) -> Result<(Vec<ProjectionOutput>, LaunchTiming)> {
        let (upload_bytes, download_bytes) = launch_bytes(
            self.rows,
            self.columns,
            self.width,
            inputs.len(),
            launch_limit,
        )?;
        let before = self.device.transfer_counts();
        let mut timing = LaunchTiming {
            upload_bytes,
            download_bytes,
            ..Default::default()
        };
        let started = Instant::now();
        let packed = PackedRows::inputs_with_timing(
            inputs,
            self.columns,
            self.width,
            Some(&mut timing.quantization),
        )?;
        timing.packing = started.elapsed().saturating_sub(timing.quantization);
        let outputs = self.device.project_with_policy(
            &self.matrix,
            0,
            self.rows,
            packed,
            ffi::LaunchPolicy {
                limit: launch_limit,
                mode,
            },
            Some(&mut timing),
        )?;
        timing.transfers = self.device.transfer_counts().since(before);
        Ok((outputs, timing))
    }
}

/// A precomputed projection workload for independent ready rows of a layer.
/// The caller supplies the input to each matrix (including routed subsets).
pub struct LayerProjection<'a> {
    pub weights: ProjectionWeights<'a>,
    pub inputs: &'a [Vec<i32>],
}

// Requests borrow immutable inputs through preparation. Reuse an uploaded
// activation slab when they refer to the same complete slice and packing
// geometry, as for the gate/up matrices of an expert.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct InputKey {
    address: *const Vec<i32>,
    rows: usize,
    columns: usize,
    width: usize,
}

impl LayerProjection<'_> {
    fn input_key(&self) -> InputKey {
        InputKey {
            address: self.inputs.as_ptr(),
            rows: self.inputs.len(),
            columns: self.weights.columns,
            width: self.weights.group_width(),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LayerPayload {
    pub weight_bytes: usize,
    pub input_bytes: usize,
    pub output_bytes: usize,
}

impl LayerPayload {
    pub fn total_bytes(&self) -> usize {
        // The entire payload is checked before constructing a plan.
        self.weight_bytes + self.input_bytes + self.output_bytes
    }
}

#[derive(Clone, Debug)]
pub struct ResidentSetupTiming {
    pub device: DeviceInfo,
    pub payload: LayerPayload,
    pub transfers: TransferCounts,
    pub initialize: Duration,
    pub weight_pack: Duration,
    pub activation_quantization: Duration,
    pub activation_pack: Duration,
    pub upload_and_allocate: Duration,
}

/// Synthetic dispatch probe. No matrix is allocated at the k16 cutoff.
pub const PACKED_K16_GROUP_CUTOFF: u32 = ffi::PACKED16_MAX_GROUPS;

pub fn group_reuse_path(
    rows: u32,
    groups: u32,
    width: u32,
    tokens: u32,
    mode: KernelMode,
) -> Result<KernelPath> {
    if !PackedRows::supports_dimensions(rows as usize, groups as usize, width.div_ceil(4) as usize)
        || !(1..=MAX_LAUNCH_TOKENS).contains(&(tokens as usize))
        || !matches!(width, 16 | 32 | 64)
    {
        return Err(Error::Shape("CUDA group reuse launch dimensions").into());
    }
    let (path, _) = ffi::select_launch(rows, groups, width / 4, tokens, true, width == 64, mode)?;
    Ok(path)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum GroupReuseFault {
    #[default]
    None,
    AfterFirstLaunch,
    CancelAfterFirstLaunch,
    Completion,
}

#[derive(Debug, Default)]
pub struct GroupReuseTiming {
    pub paths: [KernelPath; 2],
    pub resources: [KernelResources; 2],
    pub kernels: [Duration; 2],
    pub attempted_launches: usize,
    pub submitted_launches: usize,
    pub completed_launches: usize,
    pub waits: usize,
    pub failed_waits: usize,
    pub wait_wall: Duration,
    pub before_readback: TransferCounts,
    pub transfers: TransferCounts,
    /// Per-output clamp flags, in projection, token, row order.
    pub flags: Vec<u8>,
    /// Signed sums before the single division. Diagnostic runs only.
    pub sums: Vec<i128>,
}

#[derive(Debug)]
pub struct GroupReuseSetup {
    pub device: DeviceInfo,
    pub payload: LayerPayload,
    pub transfers: TransferCounts,
    pub initialize: Duration,
    pub weight_pack: Duration,
    pub activation_quantization: Duration,
    pub activation_pack: Duration,
    pub trace_compile: Duration,
    pub upload_and_allocate: Duration,
}

/// One resident weight matrix and activation batch, with two disjoint
/// output slices. Every measurement goes through the resident pair launch.
pub struct GroupReuseBenchmark {
    device: ffi::Device,
    matrix: ffi::Matrix,
    batch: ffi::ReadyBatch,
    bands: [Range<usize>; 2],
}

impl GroupReuseBenchmark {
    /// Measure the exact resident operand bytes and padded output bytes
    /// before touching CUDA. Context, compilation and kernel-local storage
    /// are reported independently of these application allocations.
    pub fn plan(
        weights: ProjectionWeights<'_>,
        bands: &[Range<usize>; 2],
        tokens: usize,
        trace: bool,
        budget: usize,
    ) -> Result<LayerPayload> {
        weights.validate()?;
        if bands
            .iter()
            .any(|band| band.is_empty() || band.end > weights.rows)
            || !(1..=MAX_LAUNCH_TOKENS).contains(&tokens)
            || !PackedRows::supports(weights)
        {
            return Err(Error::Shape("CUDA group reuse dimensions").into());
        }
        let (_, words) = ffi::pair_layout(tokens, [bands[0].len(), bands[1].len()], trace)?;
        let width = weights.group_width();
        let payload = LayerPayload {
            input_bytes: packed_bytes(tokens, weights.columns, width)?,
            weight_bytes: packed_bytes(weights.rows, weights.columns, width)?,
            output_bytes: words
                .checked_mul(size_of::<i32>())
                .ok_or(Error::Allocation("CUDA group reuse output bytes"))?,
        };
        if [
            payload.input_bytes,
            payload.weight_bytes,
            payload.output_bytes,
        ]
        .into_iter()
        .try_fold(0_usize, usize::checked_add)
        .is_none_or(|total| total > budget)
        {
            return Err(Error::Allocation("CUDA group reuse device budget").into());
        }
        Ok(payload)
    }

    pub fn prepare(
        ordinal: usize,
        weights: ProjectionWeights<'_>,
        bands: [Range<usize>; 2],
        inputs: &[&[i32]],
        trace: bool,
        budget: usize,
    ) -> Result<(Self, GroupReuseSetup)> {
        let started = Instant::now();
        let payload = Self::plan(weights, &bands, inputs.len(), trace, budget)?;
        let packed_weights = PackedRows::weights(weights)?;
        let weight_pack = started.elapsed();
        let started = Instant::now();
        let mut activation_quantization = Duration::ZERO;
        let packed_input = PackedRows::inputs_with_timing(
            inputs,
            weights.columns,
            weights.group_width(),
            Some(&mut activation_quantization),
        )?;
        let activation_pack = started.elapsed().saturating_sub(activation_quantization);
        let started = Instant::now();
        let mut device = ffi::Device::new(ordinal)?;
        device.synchronize()?;
        let initialize = started.elapsed();
        let info = device.benchmark_info()?;
        let started = Instant::now();
        let matrix = device.upload(packed_weights, weights.name == "lm_head.weight")?;
        let mut trace_compile = Duration::ZERO;
        let batch = device.prepare_measured_pair(
            packed_input,
            [bands[0].len(), bands[1].len()],
            trace,
            &mut trace_compile,
        )?;
        device.synchronize()?;
        let upload_and_allocate = started.elapsed().saturating_sub(trace_compile);
        let transfers = device.transfer_counts();
        Ok((
            Self {
                device,
                matrix,
                batch,
                bands,
            },
            GroupReuseSetup {
                device: info,
                payload,
                transfers,
                initialize,
                weight_pack,
                activation_quantization,
                activation_pack,
                trace_compile,
                upload_and_allocate,
            },
        ))
    }

    pub fn run(
        &mut self,
        mode: KernelMode,
        fault: GroupReuseFault,
        timing: &mut GroupReuseTiming,
    ) -> Result<[Vec<ProjectionOutput>; 2]> {
        let pair = Self::projections(&self.matrix, &self.bands);
        self.device
            .measure_pair(&mut self.batch, pair, mode, fault, timing)
    }

    pub fn run_unprofiled(&mut self, mode: KernelMode) -> Result<[Vec<ProjectionOutput>; 2]> {
        let pair = Self::projections(&self.matrix, &self.bands);
        self.device
            .project_pair_with_mode(&mut self.batch, pair, mode, None, None)
    }

    fn projections<'a>(
        matrix: &'a ffi::Matrix,
        bands: &[Range<usize>; 2],
    ) -> [ffi::Projection<'a>; 2] {
        bands.each_ref().map(|band| ffi::Projection {
            matrix,
            first: band.start,
            rows: band.len(),
        })
    }
}

pub fn group_reuse_local_error(error: &CudaError) -> &Error {
    &error.error
}

fn layer_payload(requests: &[LayerProjection<'_>], budget: usize) -> Result<LayerPayload> {
    if requests.is_empty() || !(1..=MAX_LAYER_DEVICE_BYTES).contains(&budget) {
        return Err(Error::Allocation("CUDA resident layer budget").into());
    }
    let mut payload = LayerPayload::default();
    let mut resident_inputs = HashSet::new();
    resident_inputs
        .try_reserve(requests.len())
        .map_err(|_| Error::Allocation("CUDA resident input plan"))?;
    for request in requests {
        let weights = request.weights;
        weights.validate()?;
        if request
            .inputs
            .iter()
            .any(|row| row.len() != weights.columns)
        {
            return Err(Error::Shape("CUDA resident layer input dimensions").into());
        }
        let width = weights.group_width();
        let (mut input, output) = if request.inputs.is_empty() {
            (0, 0)
        } else {
            launch_bytes(
                weights.rows,
                weights.columns,
                width,
                request.inputs.len(),
                MAX_LAUNCH_TOKENS,
            )?
        };
        if !request.inputs.is_empty() && !resident_inputs.insert(request.input_key()) {
            input = 0;
        }
        let weight = packed_bytes(weights.rows, weights.columns, width)?;
        // Check the remaining budget before each addition, including the
        // input and output buffers retained until the entire layer finishes.
        if [weight, input, output]
            .into_iter()
            .try_fold(payload.total_bytes(), usize::checked_add)
            .is_none_or(|total| total > budget)
        {
            return Err(Error::Allocation("CUDA resident layer budget").into());
        }
        payload.weight_bytes += weight;
        payload.input_bytes += input;
        payload.output_bytes += output;
    }
    if payload.output_bytes == 0 {
        return Err(Error::Projection("no ready CUDA layer rows").into());
    }
    Ok(payload)
}

/// Benchmark-only replay of one layer's projection requests. Weights,
/// packed inputs and full value/flag outputs all fit under a checked
/// device payload cap and stay allocated on one stream. Input packing
/// and uploads occur once; the same tensors test different launch limits.
pub struct ResidentLayerBenchmark {
    device: ffi::Device,
    projections: Vec<ffi::ResidentProjection>,
    failed: bool,
}

impl ResidentLayerBenchmark {
    /// Validate the complete device payload without loading CUDA.
    pub fn plan(requests: &[LayerProjection<'_>], device_budget: usize) -> Result<LayerPayload> {
        layer_payload(requests, device_budget)
    }

    pub fn prepare(
        ordinal: usize,
        requests: &[LayerProjection<'_>],
        device_budget: usize,
    ) -> Result<(Self, ResidentSetupTiming)> {
        let payload = Self::plan(requests, device_budget)?;
        let started = Instant::now();
        let mut device = ffi::Device::new(ordinal)?;
        device.synchronize()?;
        let initialize = started.elapsed();
        let info = device.benchmark_info()?;
        let mut weight_pack = Duration::ZERO;
        let mut activation_quantization = Duration::ZERO;
        let mut activation_pack = Duration::ZERO;
        let mut upload_and_allocate = Duration::ZERO;
        let mut projections = Vec::new();
        projections
            .try_reserve_exact(requests.len())
            .map_err(|_| Error::Allocation("CUDA resident projections"))?;
        let mut resident_inputs = HashMap::new();
        resident_inputs
            .try_reserve(requests.len())
            .map_err(|_| Error::Allocation("CUDA resident inputs"))?;
        for request in requests {
            let started = Instant::now();
            let weights = PackedRows::weights(request.weights)?;
            weight_pack += started.elapsed();
            let key = request.input_key();
            let packed_input = if request.inputs.is_empty() || resident_inputs.contains_key(&key) {
                None
            } else {
                let started = Instant::now();
                let mut quantization = Duration::ZERO;
                let refs: Vec<_> = request.inputs.iter().map(Vec::as_slice).collect();
                let packed = PackedRows::inputs_with_timing(
                    &refs,
                    request.weights.columns,
                    request.weights.group_width(),
                    Some(&mut quantization),
                )?;
                activation_quantization += quantization;
                activation_pack += started.elapsed().saturating_sub(quantization);
                Some(packed)
            };
            let started = Instant::now();
            if let Some(packed) = packed_input {
                resident_inputs.insert(key, Arc::new(device.upload(packed, false)?));
            }
            let input = if request.inputs.is_empty() {
                None
            } else {
                Some(resident_inputs.get(&key).unwrap().clone())
            };
            projections.push(device.prepare_resident(
                weights,
                input,
                request.weights.name == "lm_head.weight",
            )?);
            device.synchronize()?;
            upload_and_allocate += started.elapsed();
        }
        let transfers = device.transfer_counts();
        Ok((
            Self {
                device,
                projections,
                failed: false,
            },
            ResidentSetupTiming {
                device: info,
                payload,
                transfers,
                initialize,
                weight_pack,
                activation_quantization,
                activation_pack,
                upload_and_allocate,
            },
        ))
    }

    /// Run all projections, splitting only at the explicit launch limit.
    /// Read back complete outputs after the last synchronized kernel.
    pub fn run(
        &mut self,
        launch_limit: usize,
        mode: KernelMode,
    ) -> Result<(Vec<Vec<ProjectionOutput>>, ResidentTiming)> {
        if self.failed {
            return Err(Error::Projection("invalidated resident CUDA benchmark").into());
        }
        if !(1..=MAX_LAUNCH_TOKENS).contains(&launch_limit) {
            return Err(Error::Projection("invalid resident CUDA launch limit").into());
        }
        // A failed launch, readback or unwind can leave part of the layer
        // incomplete. Do not publish partial results or recycle the job.
        self.failed = true;
        let before = self.device.transfer_counts();
        let mut timing = self
            .device
            .run_resident(&mut self.projections, launch_limit, mode)?;
        let started = Instant::now();
        let mut outputs = Vec::new();
        outputs
            .try_reserve_exact(self.projections.len())
            .map_err(|_| Error::Allocation("CUDA resident layer results"))?;
        for projection in &self.projections {
            outputs.push(self.device.read_resident(projection, &mut timing)?);
        }
        timing.readback_wall = started.elapsed();
        timing.transfers = self.device.transfer_counts().since(before);
        self.failed = false;
        Ok((outputs, timing))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checked_group_reuse_pair_layout() {
        assert_eq!(ffi::pair_layout(3, [15, 16], false).unwrap(), (93, 117));
        assert_eq!(ffi::pair_layout(3, [15, 16], true).unwrap(), (93, 489));
        for (tokens, rows, trace, message) in [
            (
                1,
                [usize::MAX, 1],
                false,
                "resident CUDA batch output count",
            ),
            (
                usize::MAX,
                [1, 1],
                false,
                "resident CUDA batch output count",
            ),
            (
                1,
                [usize::MAX - 1, 1],
                false,
                "resident CUDA batch output words",
            ),
            (
                1,
                [usize::MAX / 5, 1],
                true,
                "resident CUDA batch output words",
            ),
        ] {
            assert_eq!(
                ffi::pair_layout(tokens, rows, trace).unwrap_err().error,
                Error::Allocation(message),
            );
        }
    }

    #[test]
    fn checked_benchmark_launch_payload() {
        assert_eq!(
            packed_bytes(nacre_scorer::V, 2048, 64).unwrap(),
            337_018_880
        );
        assert_eq!(
            launch_bytes(nacre_scorer::V, 2048, 64, 512, 512).unwrap(),
            (1_114_112, 396_492_800)
        );
        assert_eq!(launch_bytes(2048, 896, 16, 8, 64).unwrap(), (8_960, 81_920));
        for (tokens, limit) in [(0, 64), (65, 64), (1, 0), (1, 513), (1, usize::MAX)] {
            assert!(launch_bytes(2048, 896, 16, tokens, limit).is_err());
        }
        assert!(launch_bytes(usize::MAX, 2048, 64, 512, 512).is_err());
        assert!(launch_bytes(nacre_scorer::T, 2048, 64, 512, 512).is_err());
    }

    #[test]
    fn benchmark_transfer_budget_neighbors() {
        for bytes in [
            MAX_TRANSFER_BYTES - 1,
            MAX_TRANSFER_BYTES,
            MAX_TRANSFER_BYTES + 1,
        ] {
            // A width-one column needs eight upload bytes and each output
            // row needs five download bytes. Choose a small column count
            // to reach each exact combined total without allocating it.
            let columns = (1..=5)
                .find(|columns| (bytes - 8 * columns).is_multiple_of(5))
                .unwrap();
            let rows = (bytes - 8 * columns) / 5;
            let expected = bytes <= MAX_TRANSFER_BYTES;
            let result = launch_bytes(rows, columns, 1, 1, 1);
            println!(
                "CUDA combined transfer {bytes} bytes: accept expected={expected} observed={}",
                result.is_ok()
            );
            if expected {
                assert_eq!(result.unwrap(), (8 * columns, 5 * rows));
            } else {
                assert_eq!(
                    result.unwrap_err().error,
                    Error::Allocation("CUDA benchmark transfer budget")
                );
            }
        }

        for limit in [
            0,
            1,
            2,
            MAX_LAUNCH_TOKENS - 1,
            MAX_LAUNCH_TOKENS,
            MAX_LAUNCH_TOKENS + 1,
        ] {
            let accepted = (1..=MAX_LAUNCH_TOKENS).contains(&limit);
            let observed = launch_bytes(1, 16, 16, 1, limit).is_ok();
            println!(
                "CUDA launch limit {limit} tokens: accept expected={accepted} observed={observed}"
            );
            assert_eq!(observed, accepted);
        }
    }

    #[test]
    fn checked_resident_layer_payload() {
        let weights = nacre_scorer::QuantizedMatrix::new(
            "fixture.down_proj.weight",
            nacre_store::Geometry::linear(&[17, 48]).unwrap(),
            &[0.5; 17 * 48],
        )
        .unwrap();
        let inputs = vec![vec![123; 48]; 129];
        let requests = [
            LayerProjection {
                weights: weights.view(),
                inputs: &inputs,
            },
            LayerProjection {
                weights: weights.view(),
                inputs: &inputs[..65],
            },
        ];
        let expected = LayerPayload {
            weight_bytes: 2 * 17 * 3 * 20,
            input_bytes: (129 + 65) * 3 * 20,
            output_bytes: (129 + 65) * 17 * 5,
        };
        let demand = expected.total_bytes();
        for budget in [demand - 1, demand, demand + 1] {
            let result = layer_payload(&requests, budget);
            println!(
                "CUDA resident demand {demand} bytes, budget {budget} bytes: accept expected={} observed={}",
                budget >= demand,
                result.is_ok()
            );
            if budget >= demand {
                assert_eq!(result.unwrap(), expected);
            } else {
                assert!(result.is_err());
            }
        }
        assert!(layer_payload(&requests, MAX_LAYER_DEVICE_BYTES + 1).is_err());
        assert!(layer_payload(&[], MAX_LAYER_DEVICE_BYTES).is_err());
        let malformed = [LayerProjection {
            weights: weights.view(),
            inputs: &[vec![0; 47]],
        }];
        assert!(layer_payload(&malformed, MAX_LAYER_DEVICE_BYTES).is_err());
        let empty = [LayerProjection {
            weights: weights.view(),
            inputs: &[],
        }];
        assert!(layer_payload(&empty, MAX_LAYER_DEVICE_BYTES).is_err());
        let mixed = [
            LayerProjection {
                weights: weights.view(),
                inputs: &inputs,
            },
            LayerProjection {
                weights: weights.view(),
                inputs: &[],
            },
        ];
        assert_eq!(
            layer_payload(&mixed, MAX_LAYER_DEVICE_BYTES).unwrap(),
            LayerPayload {
                weight_bytes: expected.weight_bytes,
                input_bytes: 129 * 3 * 20,
                output_bytes: 129 * 17 * 5,
            }
        );
        let shared = [
            LayerProjection {
                weights: weights.view(),
                inputs: &inputs,
            },
            LayerProjection {
                weights: weights.view(),
                inputs: &inputs,
            },
        ];
        assert_eq!(
            layer_payload(&shared, MAX_LAYER_DEVICE_BYTES).unwrap(),
            LayerPayload {
                weight_bytes: expected.weight_bytes,
                input_bytes: 129 * 3 * 20,
                output_bytes: 2 * 129 * 17 * 5,
            }
        );
        let too_many = vec![vec![0; 48]; MAX_LAUNCH_TOKENS + 1];
        let oversized = [LayerProjection {
            weights: weights.view(),
            inputs: &too_many,
        }];
        assert!(layer_payload(&oversized, MAX_LAYER_DEVICE_BYTES).is_err());
    }
}
