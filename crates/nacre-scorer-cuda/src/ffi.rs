//! The only module that calls unsafe CUDA APIs. Device buffers are created
//! from validated packed rows, all launches have fixed argument types, and
//! host transfers are owned through verified completion.
use std::sync::Arc;
use std::time::{Duration, Instant};

use cudarc::driver::{
    CudaContext, CudaEvent, CudaFunction, CudaModule, CudaSlice, CudaStream, CudaView, CudaViewMut,
    DevicePtr, DevicePtrMut, DeviceRepr, DriverError, LaunchConfig, PushKernelArg, ValidAsZeroBits,
    sys::CUevent_flags,
};
use cudarc::nvrtc::{CompileOptions, Ptx, compile_ptx_with_opts};
use nacre_scorer::{
    Error, ProjectionOutput, ProjectionWeights,
    allowance::{Amounts, DeviceCall, Hold, Meter, Phase, Placement, ResourceKind::HostBytes},
    finish::{Finish, FinishDevice},
};

use crate::benchmark::{
    DeviceInfo, KernelMode, KernelPath, KernelResources, LaunchTiming, MAX_LAUNCH_TOKENS,
    ResidentLaunch, ResidentTiming, TransferCounts,
};
use crate::{CUDA_SOURCE, CudaError, LAUNCH_TOKENS, ResidentMatrices, packing::PackedRows};

mod activation;
pub(crate) use activation::{
    PackedInput, Path as ActivationPath, RawInput, Source as ActivationSource,
};
mod batch;
pub(crate) mod body;
pub(crate) use batch::{PairTiming, Projection, ReadyBatch, pair_layout};
mod head;
#[cfg(test)]
pub(crate) use head::HeadTiming;
#[cfg(test)]
pub(crate) use head::capture_active as causal_trace_active;
pub(crate) use head::{
    HeadInput, HeadSegment, Reduction, head_scratch_bound, resident_head_scratch_bound,
};
pub(crate) mod budget;
pub(crate) mod kda;
mod loader;
mod pinned;
mod strict;
mod transfer;
use transfer::{Readback, Transfers, Wait};

type Result<T> = std::result::Result<T, CudaError>;

impl From<DriverError> for CudaError {
    fn from(error: DriverError) -> Self {
        Self::driver("CUDA driver", error)
    }
}

impl CudaError {
    fn driver(stage: &'static str, error: DriverError) -> Self {
        // Keep the original CUDA result without calling another driver
        // symbol (DriverError's Display queries cuGetErrorString).
        Self::diagnostic(stage, format!("{:?}", error.0))
    }
}

fn driver<T>(stage: &'static str, result: std::result::Result<T, DriverError>) -> Result<T> {
    result.map_err(|error| CudaError::driver(stage, error))
}

pub(crate) fn device_available(ordinal: usize) -> Result<bool> {
    use cudarc::driver::sys::CUresult::{CUDA_ERROR_NO_DEVICE, CUDA_ERROR_STUB_LIBRARY};

    if !loader::driver_present()? {
        return Ok(false);
    }
    match CudaContext::device_count() {
        Ok(count) => Ok(count > 0 && ordinal < count as usize),
        Err(DriverError(CUDA_ERROR_NO_DEVICE | CUDA_ERROR_STUB_LIBRARY)) => Ok(false),
        Err(error) => Err(CudaError::driver("CUDA device count", error)),
    }
}

pub(crate) fn device_capacity(ordinal: usize) -> Result<crate::DeviceCapacity> {
    loader::initialize(|| {
        let context = CudaContext::new(ordinal)?;
        let (free_bytes, total_bytes) = context.mem_get_info()?;
        let multiprocessors = context.attribute(
            cudarc::driver::sys::CUdevice_attribute_enum::CU_DEVICE_ATTRIBUTE_MULTIPROCESSOR_COUNT,
        )?;
        let integrated = context.attribute(
            cudarc::driver::sys::CUdevice_attribute_enum::CU_DEVICE_ATTRIBUTE_INTEGRATED,
        )? != 0;
        Ok(crate::DeviceCapacity {
            free_bytes,
            total_bytes,
            multiprocessors: multiprocessors as usize,
            integrated,
        })
    })
}

fn validate_compute_capability(capability: (i32, i32)) -> Result<()> {
    if capability < (7, 5) {
        return Err(
            Error::Projection("CUDA 13 NVRTC requires compute capability 7.5 or later").into(),
        );
    }
    Ok(())
}

#[cfg(test)]
fn compile_projection(major: i32, minor: i32) -> Result<Ptx> {
    compile_source(CUDA_SOURCE, major, minor)
}

fn compile_source(source: &str, major: i32, minor: i32) -> Result<Ptx> {
    compile_source_with_finish(source, major, minor, None)
}

fn compile_source_with_finish(
    source: &str,
    major: i32,
    minor: i32,
    finish: Option<Finish>,
) -> Result<Ptx> {
    let mut flags = vec![format!("--gpu-architecture=compute_{major}{minor}")];
    // NVRTC exposes __CUDACC_RTC_INT128__ only when this flag is supported
    // and enabled. Windows NVRTC only accepts the portable representation.
    if cfg!(target_os = "linux") {
        flags.push("--device-int128".into());
    }
    flags.push("--std=c++17".into());
    if let Some(finish) = finish {
        flags.push(
            match finish {
                Finish::Wide => "-DNACRE_FINISH=1",
                Finish::Guarded => "-DNACRE_FINISH=2",
                Finish::SplitCarry => "-DNACRE_FINISH=3",
            }
            .into(),
        );
    }
    #[cfg(test)]
    if tests::force_portable_wide() {
        flags.push("-DNACRE_FORCE_PORTABLE_WIDE=1".into());
    }
    let options = CompileOptions {
        options: flags,
        name: Some("nacre_projection.cu".into()),
        ..Default::default()
    };
    compile_ptx_with_opts(source, options)
        .map_err(|error| CudaError::diagnostic("CUDA NVRTC", error.to_string()))
}

fn device_info(context: &CudaContext) -> Result<DeviceInfo> {
    let mut nvrtc_major = 0;
    let mut nvrtc_minor = 0;
    let mut driver_api_version = 0;
    // SAFETY: the device has loaded the trusted CUDA and NVRTC libraries.
    // These version queries write only to the initialized, distinct i32
    // variables provided for their output arguments.
    unsafe {
        cudarc::nvrtc::sys::nvrtcVersion(&mut nvrtc_major, &mut nvrtc_minor)
            .result()
            .map_err(|error| CudaError::diagnostic("CUDA NVRTC version", error.to_string()))?;
        driver(
            "CUDA driver version",
            cudarc::driver::sys::cuDriverGetVersion(&mut driver_api_version).result(),
        )?;
    }
    Ok(DeviceInfo {
        #[cfg(windows)]
        module_paths: loader::module_paths()?,
        name: context.name()?,
        compute_capability: context.compute_capability()?,
        nvrtc_version: (nvrtc_major, nvrtc_minor),
        driver_api_version,
    })
}

#[cfg(windows)]
fn log_qualification_device(context: &CudaContext) -> Result<()> {
    static REPORTED: std::sync::Mutex<bool> = std::sync::Mutex::new(false);
    if std::env::var_os("NACRE_CUDA_QUALIFY").is_none() {
        return Ok(());
    }
    let mut reported = REPORTED
        .lock()
        .map_err(|_| Error::Projection("CUDA evidence lock poisoned"))?;
    if !*reported {
        let info = device_info(context)?;
        eprintln!(
            "CUDA EVIDENCE process architecture {}",
            std::env::consts::ARCH
        );
        eprintln!("CUDA EVIDENCE device {}", info.name);
        eprintln!(
            "CUDA EVIDENCE compute capability {}.{}",
            info.compute_capability.0, info.compute_capability.1
        );
        eprintln!("CUDA EVIDENCE driver API {}", info.driver_api_version);
        eprintln!(
            "CUDA EVIDENCE NVRTC {}.{}",
            info.nvrtc_version.0, info.nvrtc_version.1
        );
        for (role, path) in ["driver", "nvrtc", "builtins"]
            .into_iter()
            .zip(info.module_paths)
        {
            eprintln!("CUDA EVIDENCE module {role} {}", path.display());
        }
        *reported = true;
    }
    Ok(())
}

fn copy_result(
    stream: &CudaStream,
    stage: &'static str,
    result: std::result::Result<(), DriverError>,
) -> Result<()> {
    driver(stage, result)?;
    // cudarc can store event-recording errors from a copy's SyncOnDrop
    // in the context. Attribute those errors to the copy that caused them.
    driver(stage, stream.context().check_err())
}

impl TransferCounts {
    fn upload<T: DeviceRepr>(
        &mut self,
        stream: &Arc<CudaStream>,
        stage: &'static str,
        src: &[T],
        dst: &mut impl DevicePtrMut<T>,
    ) -> Result<()> {
        let bytes = size_of_val(src);
        budget::call(DeviceCall::Upload(bytes as u128), || {
            let result = stream.memcpy_htod(src, dst);
            if result.is_ok() {
                self.uploads += 1;
                self.upload_bytes += bytes;
            }
            copy_result(stream, stage, result)
        })
    }

    fn download<T: DeviceRepr>(
        &mut self,
        stream: &Arc<CudaStream>,
        stage: &'static str,
        src: &impl DevicePtr<T>,
        dst: &mut [T],
    ) -> Result<()> {
        let bytes = src.num_bytes();
        budget::call(DeviceCall::Download(bytes as u128), || {
            let result = stream.memcpy_dtoh(src, dst);
            if result.is_ok() {
                self.downloads += 1;
                self.download_bytes += bytes;
            }
            copy_result(stream, stage, result)
        })
    }
}

// Checked benchmark launches may reuse outputs from a previous invocation
// on identical inputs. Poison the active values and flags before a timed
// interval so a skipped store cannot return the preceding correct result.
fn invalidate_outputs(
    stream: &Arc<CudaStream>,
    values: &mut CudaSlice<i32>,
    clamped: &mut CudaSlice<u8>,
    count: usize,
) -> Result<()> {
    if count > values.len()
        || count > clamped.len()
        || !Arc::ptr_eq(values.stream(), stream)
        || !Arc::ptr_eq(clamped.stream(), stream)
    {
        return Err(Error::Projection("invalid CUDA benchmark output extent").into());
    }
    driver(
        "CUDA benchmark output context",
        stream.context().bind_to_thread(),
    )?;
    let mut value_view = values.slice_mut(..count);
    let mut flag_view = clamped.slice_mut(..count);
    let result = {
        let (values_ptr, _values_record) = value_view.device_ptr_mut(stream);
        let (flags_ptr, _flags_record) = flag_view.device_ptr_mut(stream);
        // SAFETY: the two distinct device views span exactly count i32s
        // and count u8s, are owned by the caller, on this stream, and
        // retain cudarc's dependency tracking through the record guards.
        // All byte patterns are valid i32/u8 representations. 0x80808080
        // and 0xff are invalid dot-rule outputs/flags, detected by Readback.
        unsafe {
            cudarc::driver::result::memset_d8_async(
                values_ptr,
                0x80,
                count * size_of::<i32>(),
                stream.cu_stream(),
            )
            .and_then(|()| {
                cudarc::driver::result::memset_d8_async(flags_ptr, 0xff, count, stream.cu_stream())
            })
        }
    };
    copy_result(stream, "CUDA benchmark output initialization", result)
}

// Created only on the benchmark path. Timing events remain independent of
// cudarc's existing dependency tracking events.
struct CopyInterval {
    start: CudaEvent,
    end: CudaEvent,
}

impl CopyInterval {
    fn new(stream: &CudaStream) -> Result<Self> {
        let event = || {
            driver(
                "CUDA timing event creation",
                stream
                    .context()
                    .new_event(Some(CUevent_flags::CU_EVENT_DEFAULT)),
            )
        };
        Ok(Self {
            start: event()?,
            end: event()?,
        })
    }
}

fn event_duration(start: &CudaEvent, end: &CudaEvent) -> Result<Duration> {
    driver(
        "CUDA event timing context",
        start.context().bind_to_thread(),
    )?;
    // SAFETY: Callers have completed the stream submission successfully.
    // The two live timing events were recorded on that stream and context.
    let ms = driver("CUDA elapsed event time", unsafe {
        cudarc::driver::result::event::elapsed(start.cu_event(), end.cu_event())
    })?;
    Duration::try_from_secs_f64(f64::from(ms) / 1000.0)
        .map_err(|_| Error::Projection("invalid CUDA elapsed event time").into())
}

struct StreamWait {
    stream: Arc<CudaStream>,
    #[cfg(not(test))]
    fail_pair_wait: bool,
    #[cfg(test)]
    failures: usize,
}

impl StreamWait {
    fn new(stream: Arc<CudaStream>) -> Self {
        Self {
            stream,
            #[cfg(not(test))]
            fail_pair_wait: false,
            #[cfg(test)]
            failures: 0,
        }
    }
}

impl Wait for StreamWait {
    fn wait(&mut self) -> Result<()> {
        #[cfg(not(test))]
        if std::mem::take(&mut self.fail_pair_wait) {
            return Err(Error::Projection("injected CUDA pair completion failure").into());
        }
        #[cfg(test)]
        if self.failures != 0 {
            self.failures -= 1;
            return Err(Error::Projection("injected CUDA synchronization failure").into());
        }
        driver(
            "CUDA worker stream synchronization",
            self.stream.synchronize(),
        )
    }
}

#[derive(Default)]
struct HostStaging {
    packed: Option<PackedRows>,
    raw: Option<RawInput>,
    preparing: Option<PackedInput>,
    upload_matrix: Option<Matrix>,
    activation_source: Option<ActivationSource>,
    readback: Readback,
    finish_counter: Vec<u8>,
    _finish_module: Option<Arc<cudarc::driver::CudaModule>>,
    targets: Vec<u32>,
    // Retain cross-stream reads if submission completion cannot be proved.
    _matrices: Option<Arc<ResidentMatrices>>,
    _head_table: Option<Arc<CudaSlice<u32>>>,
    _head_inputs: Vec<Arc<body::HeadBuffer>>,
    _body_tables: Option<Arc<body::Tables>>,
    kda: Option<kda::Submission>,
    body: body::Staging,
    #[cfg_attr(
        not(test),
        allow(
            dead_code,
            reason = "The expert consumer will activate resident routing"
        )
    )]
    route: Option<body::RouteSubmission>,
    pinned: pinned::Copies,
    #[cfg(test)]
    masses: Vec<i32>,
    // Drop staging and device owners before releasing the allowance.
    strict: Option<strict::Pending>,
    _packed_storage: Option<Hold>,
    _activation_storage: Option<Arc<strict::Allocation>>,
}

#[derive(Clone)]
struct MmaKernels {
    single: CudaFunction,
    group16: CudaFunction,
    shared16: CudaFunction,
    shared32: CudaFunction,
    shared64: CudaFunction,
    scaled64: CudaFunction,
    direct_scaled64: CudaFunction,
    packed16: CudaFunction,
    packed16_weights: CudaFunction,
    packed16_direct: CudaFunction,
}

fn load_projection_kernels(
    module: &Arc<cudarc::driver::CudaModule>,
    mma_supported: bool,
) -> Result<(CudaFunction, Option<MmaKernels>)> {
    let dp4a = module.load_function(KernelPath::Dp4a.symbol(0))?;
    let mma = if mma_supported {
        Some(MmaKernels {
            single: module.load_function(KernelPath::Mma.symbol(0))?,
            group16: module.load_function(KernelPath::Mma16.symbol(4))?,
            shared16: module.load_function(KernelPath::MmaShared.symbol(4))?,
            shared32: module.load_function(KernelPath::MmaShared.symbol(8))?,
            shared64: module.load_function(KernelPath::MmaShared.symbol(16))?,
            scaled64: module.load_function(KernelPath::Mma64Scaled.symbol(16))?,
            direct_scaled64: module.load_function(KernelPath::Mma64DirectScaled.symbol(16))?,
            packed16: module.load_function(KernelPath::Mma16Packed.symbol(4))?,
            packed16_weights: module.load_function(KernelPath::Mma16PackedWeights.symbol(4))?,
            packed16_direct: module.load_function(KernelPath::Mma16PackedDirect.symbol(4))?,
        })
    } else {
        None
    };
    Ok((dp4a, mma))
}

pub(crate) struct Device {
    // Drop the transfer owner (including its teardown wait) before dropping
    // the stream, kernels and scratch allocations.
    transfers: Transfers<HostStaging, StreamWait>,
    counts: TransferCounts,
    shared_matrices: Option<Arc<ResidentMatrices>>,
    host_conversion: Option<Duration>,
    head_source: Option<Arc<CudaStream>>,
    pinned: pinned::Copies,
    stream: Arc<CudaStream>,
    activation_kernels: activation::Kernels,
    activation_buffers: activation::Buffers,
    pack_stats: crate::StageStats,
    pub(crate) depthwise_pack_stats: crate::StageStats,
    finish: Option<Finish>,
    finish_counter: Option<Arc<CudaModule>>,
    dp4a: CudaFunction,
    depthwise: CudaFunction,
    mma: Option<MmaKernels>,
    head_kernels: head::Kernels,
    head_buffers: Option<head::Buffers>,
    kda_kernel: CudaFunction,
    body_kernels: body::Kernels,
    body_tables: Option<Arc<body::Tables>>,
    body_scratch: body::Scratch,
    body_launches: usize,
    sparse_launches: [usize; body::SPARSE_KERNEL_NAMES.len()],
    body_timing_events: Vec<CopyInterval>,
    body_kernel_times: [Duration; body::BODY_KERNEL_NAMES.len()],
    kda_buffers: Option<kda::Buffers>,
    kda_traffic: kda::Traffic,
    // Reused on this stream across all projections and grown as needed
    // for prefill. The worker leases these buffers with the device.
    input_codes: CudaSlice<u32>,
    input_scales: CudaSlice<u32>,
    values: CudaSlice<i32>,
    clamped: CudaSlice<u8>,
    readback: Readback,
    strict: Option<strict::DeviceBudget>,
    #[cfg(test)]
    fault: Option<Fault>,
}

pub(crate) struct Matrix {
    codes: CudaSlice<u32>,
    scales: CudaSlice<u32>,
    rows: usize,
    groups: usize,
    words: usize,
    prefer_shared: bool,
    _device_storage: Option<Arc<strict::Allocation>>,
}

/// Benchmark-only weight, input and output buffers on the same stream.
/// All ready rows are packed/uploaded once before the layer replay.
pub(crate) struct ResidentProjection {
    matrix: Matrix,
    input: Option<ResidentInput>,
}

// An allocated expert can receive no ready rows. Its weights remain
// resident, with no activation, output allocation or kernel for this pass.
struct ResidentInput {
    packed: Arc<Matrix>,
    values: CudaSlice<i32>,
    clamped: CudaSlice<u8>,
}

struct PendingLaunch {
    projection: usize,
    tokens: usize,
    path: KernelPath,
    resources: KernelResources,
    events: (CudaEvent, CudaEvent),
}

struct ResidentTile<'a> {
    projection: Projection<'a>,
    codes: CudaView<'a, u32>,
    scales: CudaView<'a, u32>,
    values: CudaViewMut<'a, i32>,
    clamped: CudaViewMut<'a, u8>,
    tokens: u32,
}

impl ResidentTile<'_> {
    // Both resident callers validate the matrix subrange, packed group
    // layout and exact extents of the input and disjoint output views.
    fn launch(
        mut self,
        stream: &Arc<CudaStream>,
        kernel: &CudaFunction,
        cfg: LaunchConfig,
        timed: bool,
    ) -> Result<Option<(CudaEvent, CudaEvent)>> {
        let matrix = self.projection.matrix;
        let first = self.projection.first as u32;
        let rows = self.projection.rows as u32;
        let groups = matrix.groups as u32;
        let words = matrix.words as u32;
        let mut launch = stream.launch_builder(kernel);
        launch
            .arg(&matrix.codes)
            .arg(&matrix.scales)
            .arg(&self.codes)
            .arg(&self.scales)
            .arg(&mut self.values)
            .arg(&mut self.clamped)
            .arg(&first)
            .arg(&rows)
            .arg(&groups)
            .arg(&words)
            .arg(&self.tokens);
        if timed {
            launch.record_kernel_launch(CUevent_flags::CU_EVENT_DEFAULT);
        }
        // SAFETY: Each argument matches the fixed projection ABI. Matrix
        // and input code views advance by whole groups (16-byte aligned
        // for packed g16). The launch geometry masks partial tiles and
        // the buffers are alive on this stream with cudarc event tracking.
        budget::launch(|| driver("CUDA resident kernel launch", unsafe { launch.launch(cfg) }))
    }
}

pub(crate) struct LaunchPolicy {
    pub(crate) limit: usize,
    pub(crate) mode: KernelMode,
}

// Each g16 group can add 16 * 127² * 2^24 * 2^28 to the sum.
// Bound every partial over the entire row, including a deferred stage
// carry of at most 2^32 - 1 in the signed high word.
pub(crate) const PACKED16_MAX_GROUPS: u32 = 34_084_928;

// The original multi-warp automatic geometry, retained for the packed-k16
// comparison. The first tensor-core production head policy already has
// measured throughput. Smaller matrices need enough independent CTAs,
// especially for sparsely routed batches.
// Retain the direct path for short rows that cannot fill one 128-word
// shared stage. Fixed benchmark modes can still measure those geometries.
fn auto_shared_warps(
    rows: u32,
    groups: u32,
    words: u32,
    batch: u32,
    prefer_shared: bool,
) -> Option<u32> {
    if !prefer_shared && groups * words < 128 {
        return None;
    }
    let token_tiles = batch.div_ceil(8);
    let max_warps = token_tiles.next_power_of_two().min(8);
    [8, 4, 2].into_iter().find(|&warps| {
        warps <= max_warps
            && (prefer_shared || rows.div_ceil(16) * batch.div_ceil(8 * warps) >= 128)
    })
}

pub(crate) fn select_launch(
    rows: u32,
    groups: u32,
    words: u32,
    batch: u32,
    mma_supported: bool,
    prefer_shared: bool,
    mode: KernelMode,
) -> Result<(KernelPath, LaunchConfig)> {
    let packed_width_safe = groups <= PACKED16_MAX_GROUPS;
    // A 64-wide dot has at most four times the magnitude of a 16-wide one.
    let scaled64 = mode == KernelMode::Warm && words == 16 && groups <= PACKED16_MAX_GROUPS / 4;
    if !packed_width_safe
        && matches!(
            mode,
            KernelMode::PackedMma16 { .. }
                | KernelMode::PackedMma16Weights { .. }
                | KernelMode::PackedMma16Direct
        )
    {
        return Err(Error::Projection("CUDA packed k16 row exceeds accumulator bound").into());
    }
    if mode == KernelMode::DirectMma32 && (!mma_supported || !matches!(words, 8 | 16)) {
        return Err(Error::Projection("unsupported CUDA direct k32 MMA launch").into());
    }
    let shared_warps = match mode {
        KernelMode::SharedMma { warps }
        | KernelMode::PackedMma16 { warps }
        | KernelMode::PackedMma16Weights { warps } => {
            if !mma_supported || !matches!(words, 4 | 8 | 16) || !matches!(warps, 1 | 2 | 4 | 8) {
                return Err(Error::Projection("unsupported CUDA shared MMA launch").into());
            }
            if matches!(
                mode,
                KernelMode::PackedMma16 { .. } | KernelMode::PackedMma16Weights { .. }
            ) && words != 4
            {
                return Err(Error::Projection("unsupported CUDA packed k16 MMA group").into());
            }
            Some(warps)
        }
        KernelMode::Auto | KernelMode::Warm | KernelMode::G05p
            if mma_supported && matches!(words, 4 | 8 | 16) && batch > 8 =>
        {
            auto_shared_warps(rows, groups, words, batch, prefer_shared)
        }
        KernelMode::G04p if mma_supported && prefer_shared && words == 16 && batch > 8 => {
            Some(batch.div_ceil(8).next_power_of_two().min(8))
        }
        _ => None,
    };
    if let Some(warps) = shared_warps {
        // Provisional packed dispatch: evaluate the packed tile at the same
        // geometry as the original multi-warp dispatch. Keep that mode and the
        // fixed shared modes as controls.
        let packed = packed_width_safe
            && words == 4
            && matches!(
                mode,
                KernelMode::Auto | KernelMode::Warm | KernelMode::PackedMma16 { .. }
            );
        return Ok((
            if packed {
                KernelPath::Mma16Packed
            } else if matches!(mode, KernelMode::PackedMma16Weights { .. }) {
                KernelPath::Mma16PackedWeights
            } else if scaled64 {
                KernelPath::Mma64Scaled
            } else {
                KernelPath::MmaShared
            },
            LaunchConfig {
                grid_dim: (rows.div_ceil(16) * batch.div_ceil(8 * warps), 1, 1),
                block_dim: (32 * warps, 1, 1),
                // projection.cu: 68 packed code + 17 scale words per token.
                shared_mem_bytes: if packed { 8 * warps * 85 * 4 } else { 0 },
            },
        ));
    }
    let forced_direct = matches!(mode, KernelMode::Mma16 | KernelMode::PackedMma16Direct);
    if forced_direct && (!mma_supported || words != 4) {
        return Err(Error::Projection("unsupported CUDA native k16 MMA launch").into());
    }
    if forced_direct
        || (mma_supported
            && matches!(
                mode,
                KernelMode::Auto | KernelMode::Warm | KernelMode::G04p | KernelMode::G05p
            )
            && words == 4
            && (batch >= 8 || (mode == KernelMode::Auto && !packed_width_safe)))
    {
        let tiles = rows.div_ceil(16) * batch.div_ceil(8);
        // Small routed batches still benefit from many independently
        // scheduled CTAs. Group four neighboring warps only when there
        // are enough tiles to keep at least 128 CTAs available.
        let warps = if tiles >= 512 { 4 } else { 1 };
        return Ok((
            if mode == KernelMode::PackedMma16Direct
                || (mode == KernelMode::Warm && packed_width_safe)
            {
                KernelPath::Mma16PackedDirect
            } else {
                KernelPath::Mma16
            },
            LaunchConfig {
                grid_dim: (tiles.div_ceil(warps), 1, 1),
                block_dim: (32 * warps, 1, 1),
                shared_mem_bytes: 0,
            },
        ));
    }
    if mode == KernelMode::DirectMma32
        || (mode != KernelMode::Dp4a && mma_supported && batch >= 8 && matches!(words, 8 | 16))
    {
        Ok((
            if scaled64 {
                KernelPath::Mma64DirectScaled
            } else {
                KernelPath::Mma
            },
            LaunchConfig {
                grid_dim: (rows.div_ceil(16), batch.div_ceil(8), 1),
                block_dim: (32, 1, 1),
                shared_mem_bytes: 0,
            },
        ))
    } else {
        Ok((
            KernelPath::Dp4a,
            LaunchConfig {
                grid_dim: (rows.div_ceil(128), batch, 1),
                block_dim: (128, 1, 1),
                shared_mem_bytes: 0,
            },
        ))
    }
}

fn kernel_resources(kernel: &CudaFunction, cfg: &LaunchConfig) -> Result<KernelResources> {
    Ok(KernelResources {
        grid_blocks: cfg.grid_dim.0 * cfg.grid_dim.1 * cfg.grid_dim.2,
        threads_per_block: cfg.block_dim.0,
        registers_per_thread: kernel.num_regs()?,
        static_shared_bytes: kernel.shared_size_bytes()?,
        dynamic_shared_bytes: cfg.shared_mem_bytes,
        local_bytes_per_thread: kernel.local_size_bytes()?,
        max_active_blocks_per_sm: kernel.occupancy_max_active_blocks_per_multiprocessor(
            cfg.block_dim.0,
            cfg.shared_mem_bytes as usize,
            None,
        )?,
    })
}

impl Device {
    pub(crate) fn new(ordinal: usize) -> Result<Self> {
        Self::new_with_finish(ordinal, None)
    }

    pub(crate) fn new_with_finish(ordinal: usize, finish: Option<Finish>) -> Result<Self> {
        // Preserve the local initialization error boundary for unexpected
        // cudarc panics. The loader gate checks both libraries and their
        // required exports before any CUDA object or work exists.
        budget::call(DeviceCall::Setup, || {
            Self::load_checked(ordinal, finish, None)
        })
    }

    fn load_checked(
        ordinal: usize,
        finish: Option<Finish>,
        budget: Option<&strict::DeviceBudget>,
    ) -> Result<Self> {
        std::panic::catch_unwind(|| loader::initialize(|| Self::load(ordinal, finish, budget)))
            .map_err(|_| Error::Projection("CUDA library initialization failed"))?
    }

    pub(crate) fn new_metered(
        ordinal: usize,
        meter: &Meter,
        placement: Placement,
        matrix_bytes: u128,
        matrices: u128,
        finish: Option<Finish>,
    ) -> Result<Self> {
        let budget = strict::DeviceBudget::new(meter, placement, ordinal, matrix_bytes, matrices)?;
        let mut device = Self::load_checked(ordinal, finish, Some(&budget))?;
        device.strict = Some(budget);
        Ok(device)
    }

    pub(crate) fn complete_setup(&mut self) -> Result<()> {
        self.complete_projections()?;
        if let Some(budget) = self.strict.as_mut() {
            budget.bind_complete();
            Ok(())
        } else {
            self.synchronize()
        }
    }

    pub(crate) fn complete_projections(&self) -> Result<()> {
        self.transfers.ready()?;
        driver(
            "CUDA projection completion",
            self.stream.context().check_err(),
        )
    }

    fn load(
        ordinal: usize,
        finish: Option<Finish>,
        budget: Option<&strict::DeviceBudget>,
    ) -> Result<Self> {
        let count = CudaContext::device_count()?;
        if count <= 0 || ordinal >= count as usize {
            return Err(CudaError::diagnostic(
                "CUDA device unavailable",
                format!("device {ordinal}, {count} devices"),
            ));
        }
        let context = CudaContext::new(ordinal)?;
        let (major, minor) = context.compute_capability()?;
        #[cfg(windows)]
        log_qualification_device(&context)?;
        validate_compute_capability((major, minor))?;
        let ptx = compile_source_with_finish(CUDA_SOURCE, major, minor, finish)?;
        let module = context.load_module(ptx)?;
        let (dp4a, mma) = load_projection_kernels(&module, major >= 8)?;
        let depthwise = module.load_function("project_depthwise")?;
        let head_kernels = head::Kernels::load(&module, major >= 8)?;
        let kda_kernel = module.load_function("kda_advance")?;
        let activation_kernels = activation::Kernels::load(&module)?;
        let body_kernels = body::Kernels::load(&module, major >= 8)?;
        let stream = context.new_stream()?;
        let init = || {
            Self::with_stream(
                stream.clone(),
                dp4a,
                depthwise,
                mma,
                head_kernels,
                kda_kernel,
                (activation_kernels, body_kernels),
            )
        };
        let mut device = if let Some(budget) = budget {
            let strict = Some(budget.pending_setup());
            let completion = strict::completion(&strict);
            let mut transfers = Transfers::new(StreamWait::new(stream.clone()));
            let mut device = None;
            transfers.submit_with_completion(
                HostStaging {
                    strict,
                    ..Default::default()
                },
                completion,
                |_| {
                    device = Some(init()?);
                    budget.record_initial()
                },
            )?;
            device.unwrap()
        } else {
            init()?
        };
        device.finish = finish;
        device.finish_counter = (finish == Some(Finish::Guarded)).then_some(module);
        Ok(device)
    }

    fn with_stream(
        stream: Arc<CudaStream>,
        dp4a: CudaFunction,
        depthwise: CudaFunction,
        mma: Option<MmaKernels>,
        head_kernels: head::Kernels,
        kda_kernel: CudaFunction,
        (activation_kernels, body_kernels): (activation::Kernels, body::Kernels),
    ) -> Result<Self> {
        let input_codes = stream.alloc_zeros(1)?;
        let input_scales = stream.alloc_zeros(1)?;
        let values = stream.alloc_zeros(1)?;
        let clamped = stream.alloc_zeros(1)?;
        let activation_buffers = activation::Buffers::new(&stream)?;
        Ok(Self {
            transfers: Transfers::new(StreamWait::new(stream.clone())),
            counts: TransferCounts::default(),
            shared_matrices: None,
            host_conversion: None,
            head_source: None,
            pinned: pinned::Copies::default(),
            stream,
            activation_kernels,
            activation_buffers,
            pack_stats: crate::StageStats::default(),
            depthwise_pack_stats: crate::StageStats::default(),
            finish: None,
            finish_counter: None,
            dp4a,
            depthwise,
            mma,
            head_kernels,
            head_buffers: None,
            kda_kernel,
            body_kernels,
            body_tables: None,
            body_scratch: body::Scratch::default(),
            body_launches: 0,
            sparse_launches: Default::default(),
            body_timing_events: Vec::new(),
            body_kernel_times: Default::default(),
            kda_buffers: None,
            kda_traffic: kda::Traffic::default(),
            input_codes,
            input_scales,
            values,
            clamped,
            readback: Readback::default(),
            strict: None,
            #[cfg(test)]
            fault: None,
        })
    }

    pub(crate) fn fork_stream(&self) -> Result<Self> {
        let mut device = Self::with_stream(
            self.stream.context().new_stream()?,
            self.dp4a.clone(),
            self.depthwise.clone(),
            self.mma.clone(),
            self.head_kernels.clone(),
            self.kda_kernel.clone(),
            (self.activation_kernels.clone(), self.body_kernels.clone()),
        )?;
        device.finish = self.finish;
        device.finish_counter.clone_from(&self.finish_counter);
        device.share_head_table(self)?;
        device.body_tables.clone_from(&self.body_tables);
        Ok(device)
    }

    pub(crate) fn warm_head(
        &self,
        matrices: Arc<ResidentMatrices>,
        profile: bool,
    ) -> Result<crate::warm::WorkerDevice> {
        let mut head = self.fork_head_stream()?;
        head.configure_warm(matrices, profile);
        head.pinned = pinned::Copies::allocate(&head.stream, crate::warm_head_pinned_bytes())?;
        Ok(crate::warm::WorkerDevice::new(head))
    }

    fn fork_head_stream(&self) -> Result<Self> {
        let context = self.stream.context();
        context.bind_to_thread()?;
        let (_, priority) = cudarc::driver::result::stream::get_priority_range()?;
        let mut device = Self::with_stream(
            context.new_stream_with_priority(priority)?,
            self.dp4a.clone(),
            self.depthwise.clone(),
            self.mma.clone(),
            self.head_kernels.clone(),
            self.kda_kernel.clone(),
            (self.activation_kernels.clone(), self.body_kernels.clone()),
        )?;
        device.finish = self.finish;
        device.finish_counter.clone_from(&self.finish_counter);
        device.share_head_table(self)?;
        device.head_source = Some(self.stream.clone());
        Ok(device)
    }

    pub(crate) fn configure_warm(&mut self, matrices: Arc<ResidentMatrices>, profile: bool) {
        // SAFETY: The warm family owns this cudarc context wrapper, has
        // completed the matrix and head-table uploads, and shares those
        // buffers read-only. Each submission retains their owners through
        // completion or quarantine. All writable buffers are stream-local.
        // Stream order suffices for dependencies on those buffers.
        unsafe { self.stream.context().disable_event_tracking() };
        self.shared_matrices = Some(matrices);
        self.host_conversion = profile.then_some(Duration::ZERO);
    }

    pub(crate) fn take_host_conversion(&mut self) -> Duration {
        self.host_conversion
            .as_mut()
            .map_or(Duration::ZERO, std::mem::take)
    }

    pub(crate) fn take_pack_stats(&mut self) -> crate::StageStats {
        std::mem::take(&mut self.pack_stats)
    }

    pub(crate) fn take_submission_stats(&mut self) -> crate::StageStats {
        let (submission_waits, submission_wait_time) = self.transfers.take_wait_stats();
        self.body_submission_stats(submission_waits, submission_wait_time)
    }

    pub(crate) fn scratch_bytes(&self) -> usize {
        self.input_codes.num_bytes()
            + self.input_scales.num_bytes()
            + self.values.num_bytes()
            + self.clamped.num_bytes()
            + self.head_scratch_bytes()
            + self.kda_buffers.as_ref().map_or(0, kda::Buffers::bytes)
            + self.activation_buffers.bytes()
            + self.body_scratch.bytes()
    }

    fn matches_resident_context(&self, matrix: &Matrix) -> bool {
        // Only warm projections may read a matrix from another stream.
        // for_warm_workers completes all uploads before forking, and each
        // submission retains the shared owner until its stream has finished.
        let owner = matrix.codes.stream();
        if self.shared_matrices.is_some() {
            Arc::ptr_eq(owner.context(), self.stream.context())
        } else {
            Arc::ptr_eq(owner, &self.stream)
        }
    }

    pub(crate) fn synchronize(&self) -> Result<()> {
        driver("CUDA stream synchronization", self.stream.synchronize())
    }

    pub(crate) fn finish_mode(&self) -> Option<Finish> {
        self.finish
    }

    pub(crate) fn finish_device(&self, stream: u32) -> Result<FinishDevice> {
        use std::hash::{BuildHasher, BuildHasherDefault, DefaultHasher};
        use std::sync::OnceLock;

        static BUILD: OnceLock<u64> = OnceLock::new();
        let hash = BuildHasherDefault::<DefaultHasher>::new();
        let info = self.benchmark_info()?;
        let (major, minor) = info.compute_capability;
        let context = self.stream.context();
        let ordinal = u32::try_from(context.ordinal())
            .map_err(|_| Error::Projection("CUDA finish placement ordinal"))?;
        let identity = context.uuid()?.bytes.map(|byte| byte.to_ne_bytes()[0]);
        Ok(FinishDevice {
            placement: Placement::Cuda { ordinal, stream },
            identity,
            capability: ((major as u64) << 32) | minor as u64,
            driver_and_compiler: hash.hash_one((
                info.driver_api_version,
                info.nvrtc_version,
                cfg!(target_os = "linux"),
            )),
            kernel_build: *BUILD.get_or_init(|| hash.hash_one(CUDA_SOURCE)),
        })
    }

    pub(crate) fn wide_continuations(&mut self) -> Result<u64> {
        self.read_finish_counter("nacre_wide_continuations")
    }

    pub(crate) fn wide_head_recomputations(&mut self) -> Result<u64> {
        self.read_finish_counter("nacre_wide_head_recomputations")
    }

    fn read_finish_counter(&mut self, name: &str) -> Result<u64> {
        self.ready()?;
        let Some(module) = &self.finish_counter else {
            return Ok(0);
        };
        // One counter belongs to the compiled module, which the worker and
        // head streams share. Drain them before copying its cumulative value.
        budget::call(DeviceCall::Wait, || {
            driver(
                "CUDA finish counter context synchronization",
                self.stream.context().synchronize(),
            )
        })?;
        let symbol = module.get_global(name, &self.stream)?;
        if symbol.len() != size_of::<u64>() {
            return Err(Error::Projection("CUDA finish counter size").into());
        }
        let mut staging = HostStaging {
            _finish_module: Some(module.clone()),
            ..Default::default()
        };
        transfer::initialize(
            &mut staging.finish_counter,
            symbol.len(),
            0,
            "CUDA finish counter readback",
        )?;
        let staging = self.transfers.submit(staging, |host| {
            self.counts.download(
                &self.stream,
                "CUDA finish counter",
                &symbol,
                &mut host.finish_counter,
            )
        })?;
        let bytes = staging
            .finish_counter
            .as_slice()
            .try_into()
            .map_err(|_| Error::Projection("CUDA finish counter readback size"))?;
        Ok(u64::from_le_bytes(bytes))
    }

    pub(crate) fn ready(&self) -> Result<()> {
        self.transfers.ready()
    }

    pub(crate) fn transfer_counts(&self) -> TransferCounts {
        self.counts
    }

    pub(crate) fn benchmark_info(&self) -> Result<DeviceInfo> {
        device_info(self.stream.context())
    }

    /// Validate the complete buffer layout at the FFI boundary.
    fn validate(packed: &PackedRows) -> Result<()> {
        let valid = PackedRows::supports_dimensions(packed.rows, packed.groups, packed.words)
            && packed.rows.checked_mul(packed.groups) == Some(packed.scales.len())
            && packed.scales.len().checked_mul(packed.words) == Some(packed.codes.len());
        if !valid {
            return Err(Error::Projection("invalid CUDA packed dimensions").into());
        }
        Ok(())
    }

    pub(crate) fn upload_weights(&mut self, weights: ProjectionWeights<'_>) -> Result<Matrix> {
        let mut storage = if let Some(strict) = &self.strict {
            let (meter, placement) = strict.meter();
            let demand = Amounts::default().with(HostBytes, PackedRows::host_bytes(weights)?);
            Some(meter.reserve(demand, Phase::Setup, placement)?)
        } else {
            None
        };
        let packed = PackedRows::weights(weights)?;
        if let Some(hold) = &mut storage {
            let bytes = strict::host_vector::<u32>(packed.codes.capacity())?
                + strict::host_vector::<u32>(packed.scales.capacity())?;
            hold.record_allocation(Amounts::default().with(HostBytes, bytes))?;
        }
        self.upload_with_storage(packed, weights.name == "lm_head.weight", storage)
    }

    pub(crate) fn upload(&mut self, packed: PackedRows, prefer_shared: bool) -> Result<Matrix> {
        self.upload_with_storage(packed, prefer_shared, None)
    }

    fn upload_with_storage(
        &mut self,
        packed: PackedRows,
        prefer_shared: bool,
        packed_storage: Option<Hold>,
    ) -> Result<Matrix> {
        self.transfers.ready()?;
        Self::validate(&packed)?;
        let stream = &self.stream;
        #[cfg(test)]
        let fault = self.fault.take();
        let budget = self.strict.as_ref();
        let mut strict = budget.map(strict::DeviceBudget::pending_setup);
        strict::Pending::begin(&mut strict)?;
        let completion = strict::completion(&strict);
        let mut staging = self.transfers.submit_with_completion(
            HostStaging {
                strict,
                _packed_storage: packed_storage,
                packed: Some(packed),
                ..Default::default()
            },
            completion,
            |host| {
                let packed = host.packed.as_ref().unwrap();
                // Both transfers write their entire slices before the matrix
                // leaves this guard. Allocation may itself enqueue stream work.
                let (codes, scales) = unsafe {
                    (
                        driver(
                            "CUDA matrix codes allocation",
                            stream.alloc(packed.codes.len()),
                        )?,
                        driver(
                            "CUDA matrix scales allocation",
                            stream.alloc(packed.scales.len()),
                        )?,
                    )
                };
                if let Some(budget) = budget {
                    budget.record_resident((codes.num_bytes() + scales.num_bytes()) as u128)?;
                }
                let matrix = host.upload_matrix.insert(Matrix {
                    codes,
                    scales,
                    rows: packed.rows,
                    groups: packed.groups,
                    words: packed.words,
                    prefer_shared,
                    _device_storage: budget.map(strict::DeviceBudget::resident),
                });
                strict::Pending::call(
                    &mut host.strict,
                    DeviceCall::Upload(std::mem::size_of_val(packed.codes.as_slice()) as u128),
                    || {
                        self.counts.upload(
                            stream,
                            "CUDA matrix codes upload",
                            packed.codes.as_slice(),
                            &mut matrix.codes,
                        )
                    },
                )?;
                #[cfg(test)]
                inject(fault, Fault::MatrixScales)?;
                strict::Pending::call(
                    &mut host.strict,
                    DeviceCall::Upload(std::mem::size_of_val(packed.scales.as_slice()) as u128),
                    || {
                        self.counts.upload(
                            stream,
                            "CUDA matrix scales upload",
                            packed.scales.as_slice(),
                            &mut matrix.scales,
                        )
                    },
                )
            },
        )?;
        Ok(staging.upload_matrix.take().unwrap())
    }

    fn kernel<'a>(
        mma: &'a Option<MmaKernels>,
        dp4a: &'a CudaFunction,
        path: KernelPath,
        words: u32,
    ) -> Result<&'a CudaFunction> {
        match (mma, path) {
            (_, KernelPath::Dp4a) => Ok(dp4a),
            (Some(mma), KernelPath::Mma) => Ok(&mma.single),
            (Some(mma), KernelPath::Mma16) => Ok(&mma.group16),
            (Some(mma), KernelPath::Mma16Packed) => Ok(&mma.packed16),
            (Some(mma), KernelPath::Mma16PackedWeights) => Ok(&mma.packed16_weights),
            (Some(mma), KernelPath::Mma16PackedDirect) => Ok(&mma.packed16_direct),
            (Some(mma), KernelPath::Mma64Scaled) => Ok(&mma.scaled64),
            (Some(mma), KernelPath::Mma64DirectScaled) => Ok(&mma.direct_scaled64),
            (Some(mma), KernelPath::MmaShared) => match words {
                4 => Ok(&mma.shared16),
                8 => Ok(&mma.shared32),
                16 => Ok(&mma.shared64),
                _ => Err(Error::Projection("invalid CUDA shared MMA group").into()),
            },
            (None, _) => Err(Error::Projection("CUDA MMA kernel unavailable").into()),
        }
    }

    pub(crate) fn prepare_resident(
        &mut self,
        weights: PackedRows,
        input: Option<Arc<Matrix>>,
        prefer_shared: bool,
    ) -> Result<ResidentProjection> {
        Self::validate(&weights)?;
        if let Some(input) = &input
            && (input.rows > MAX_LAUNCH_TOKENS
                || weights.groups != input.groups
                || weights.words != input.words
                || !Arc::ptr_eq(input.codes.stream(), &self.stream))
        {
            return Err(Error::Projection("invalid resident CUDA projection dimensions").into());
        }
        let matrix = self.upload(weights, prefer_shared)?;
        let input = if let Some(input) = input {
            let count = matrix
                .rows
                .checked_mul(input.rows)
                .ok_or(Error::Allocation("resident CUDA output count"))?;
            let values = driver(
                "resident CUDA values allocation",
                self.stream.alloc_zeros(count),
            )?;
            let clamped = driver(
                "resident CUDA flags allocation",
                self.stream.alloc_zeros(count),
            )?;
            Some(ResidentInput {
                packed: input,
                values,
                clamped,
            })
        } else {
            None
        };
        Ok(ResidentProjection { matrix, input })
    }

    fn enqueue_resident(
        &self,
        projection: usize,
        work: &mut ResidentProjection,
        limit: usize,
        mode: KernelMode,
        pending: &mut Vec<PendingLaunch>,
    ) -> Result<()> {
        let matrix = &work.matrix;
        let Some(input) = &mut work.input else {
            return Ok(());
        };
        let packed = &input.packed;
        if !Arc::ptr_eq(matrix.codes.stream(), &self.stream)
            || !Arc::ptr_eq(packed.codes.stream(), &self.stream)
            || !Arc::ptr_eq(input.values.stream(), &self.stream)
            || !Arc::ptr_eq(input.clamped.stream(), &self.stream)
        {
            return Err(Error::Projection("resident CUDA projection stream mismatch").into());
        }
        let rows = matrix.rows as u32;
        let words = matrix.words as u32;
        let groups = matrix.groups as u32;
        let words_per_token = packed.groups * packed.words;
        for start in (0..packed.rows).step_by(limit) {
            let end = (start + limit).min(packed.rows);
            let batch = (end - start) as u32;
            let (path, cfg) = select_launch(
                rows,
                groups,
                words,
                batch,
                self.mma.is_some(),
                matrix.prefer_shared,
                mode,
            )?;
            let kernel = Self::kernel(&self.mma, &self.dp4a, path, words)?;
            let resources = kernel_resources(kernel, &cfg)?;
            let tile = ResidentTile {
                projection: Projection {
                    matrix,
                    first: 0,
                    rows: matrix.rows,
                },
                codes: packed
                    .codes
                    .slice(start * words_per_token..end * words_per_token),
                scales: packed
                    .scales
                    .slice(start * packed.groups..end * packed.groups),
                values: input
                    .values
                    .slice_mut(start * matrix.rows..end * matrix.rows),
                clamped: input
                    .clamped
                    .slice_mut(start * matrix.rows..end * matrix.rows),
                tokens: batch,
            };
            let events = tile
                .launch(&self.stream, kernel, cfg, true)?
                .ok_or(Error::Projection("missing resident kernel timing events"))?;
            pending.push(PendingLaunch {
                projection,
                tokens: batch as usize,
                path,
                resources,
                events,
            });
        }
        Ok(())
    }

    pub(crate) fn run_resident(
        &self,
        work: &mut [ResidentProjection],
        limit: usize,
        mode: KernelMode,
    ) -> Result<ResidentTiming> {
        self.transfers.ready()?;
        if !(1..=MAX_LAUNCH_TOKENS).contains(&limit) {
            return Err(Error::Projection("invalid resident CUDA launch limit").into());
        }
        let launch_count = work
            .iter()
            .filter_map(|p| p.input.as_ref())
            .map(|input| input.packed.rows.div_ceil(limit))
            .sum();
        let mut pending = Vec::new();
        pending
            .try_reserve_exact(launch_count)
            .map_err(|_| Error::Allocation("resident CUDA launch timing"))?;
        let interval = CopyInterval::new(&self.stream)?;
        self.synchronize()?;
        let reset_started = Instant::now();
        let reset = work
            .iter_mut()
            .filter_map(|work| work.input.as_mut())
            .try_for_each(|input| {
                let count = input.values.len();
                invalidate_outputs(&self.stream, &mut input.values, &mut input.clamped, count)
            });
        let completed = self.synchronize();
        reset.and(completed)?;
        let reset_wall = reset_started.elapsed();
        let started = Instant::now();
        let submitted = (|| {
            driver(
                "CUDA resident start event",
                interval.start.record(&self.stream),
            )?;
            for (index, projection) in work.iter_mut().enumerate() {
                self.enqueue_resident(index, projection, limit, mode, &mut pending)?;
            }
            driver("CUDA resident end event", interval.end.record(&self.stream))
        })();
        // Even a failed event record can follow an enqueued kernel. There
        // are no host copies outstanding, and the benchmark owns all
        // device buffers until after synchronization or teardown.
        let completed = self.synchronize();
        let synchronized_wall = started.elapsed();
        submitted.and(completed)?;
        let mut launches = Vec::new();
        launches
            .try_reserve_exact(pending.len())
            .map_err(|_| Error::Allocation("resident CUDA launch results"))?;
        for launch in pending {
            launches.push(ResidentLaunch {
                projection: launch.projection,
                tokens: launch.tokens,
                path: launch.path,
                resources: launch.resources,
                kernel: event_duration(&launch.events.0, &launch.events.1)?,
            });
        }
        Ok(ResidentTiming {
            synchronized_wall,
            device_interval: event_duration(&interval.start, &interval.end)?,
            launches,
            reset_wall,
            ..Default::default()
        })
    }

    pub(crate) fn read_resident(
        &mut self,
        work: &ResidentProjection,
        timing: &mut ResidentTiming,
    ) -> Result<Vec<ProjectionOutput>> {
        self.transfers.ready()?;
        let Some(input) = &work.input else {
            return Ok(Vec::new());
        };
        let started = Instant::now();
        let mut readback = std::mem::take(&mut self.readback);
        readback.prepare(input.values.len())?;
        timing.readback_setup += started.elapsed();
        let started = Instant::now();
        let stream = &self.stream;
        let staging = self.transfers.submit(
            HostStaging {
                readback,
                ..Default::default()
            },
            |host| {
                self.counts.download(
                    stream,
                    "CUDA resident values download",
                    &input.values,
                    host.readback.values.as_mut_slice(),
                )?;
                self.counts.download(
                    stream,
                    "CUDA resident flags download",
                    &input.clamped,
                    host.readback.clamped.as_mut_slice(),
                )
            },
        )?;
        timing.download_wall += started.elapsed();
        self.readback = staging.readback;
        let started = Instant::now();
        let output = self.readback.outputs(work.matrix.rows, input.packed.rows)?;
        timing.conversion += started.elapsed();
        Ok(output)
    }

    pub(crate) fn project(
        &mut self,
        matrix: &Matrix,
        first_row: usize,
        rows: usize,
        input: PackedRows,
    ) -> Result<Vec<ProjectionOutput>> {
        self.project_with_policy(
            matrix,
            first_row,
            rows,
            input,
            LaunchPolicy {
                limit: LAUNCH_TOKENS,
                mode: KernelMode::Auto,
            },
            None,
        )
    }

    pub(crate) fn project_with_policy(
        &mut self,
        matrix: &Matrix,
        first_row: usize,
        rows: usize,
        input: PackedRows,
        policy: LaunchPolicy,
        timing: Option<&mut LaunchTiming>,
    ) -> Result<Vec<ProjectionOutput>> {
        self.project_layout(
            Projection {
                matrix,
                first: first_row,
                rows,
            },
            input,
            policy,
            timing,
        )
    }

    fn project_layout(
        &mut self,
        Projection {
            matrix,
            first: first_row,
            rows,
        }: Projection<'_>,
        input: PackedRows,
        policy: LaunchPolicy,
        mut timing: Option<&mut LaunchTiming>,
    ) -> Result<Vec<ProjectionOutput>> {
        let setup_started = timing.as_ref().map(|_| Instant::now());
        self.transfers.ready()?;
        Self::validate(&input)?;
        if !self.matches_resident_context(matrix)
            || !(1..=MAX_LAUNCH_TOKENS).contains(&policy.limit)
            || rows == 0
            || first_row
                .checked_add(rows)
                .is_none_or(|end| end > matrix.rows)
            || input.groups != matrix.groups
            || input.words != matrix.words
        {
            return Err(Error::Projection("invalid CUDA launch dimensions").into());
        }
        let tokens = input.rows;
        if !(1..=policy.limit).contains(&tokens) {
            return Err(Error::Projection("invalid CUDA launch batch size").into());
        }
        let batch = tokens as u32;
        let first = first_row as u32;
        let rows = rows as u32;
        let groups = matrix.groups as u32;
        let words = matrix.words as u32;
        let count = (rows as usize)
            .checked_mul(batch as usize)
            .ok_or(Error::Allocation("CUDA readback count"))?;
        let (path, cfg) = select_launch(
            rows,
            groups,
            words,
            batch,
            self.mma.is_some(),
            matrix.prefer_shared,
            policy.mode,
        )?;
        let started = self.host_conversion.map(|_| Instant::now());
        let prepared = self.readback.prepare(count);
        if let Some((elapsed, started)) = self.host_conversion.as_mut().zip(started) {
            *elapsed += started.elapsed();
        }
        prepared?;
        ensure_capacity(&self.stream, &mut self.input_codes, input.codes.len())?;
        ensure_capacity(&self.stream, &mut self.input_scales, input.scales.len())?;
        ensure_capacity(&self.stream, &mut self.values, count)?;
        ensure_capacity(&self.stream, &mut self.clamped, count)?;
        let kernel = Self::kernel(&self.mma, &self.dp4a, path, words)?;
        let stream = &self.stream;
        let intervals = if let Some(timing) = timing.as_deref_mut() {
            timing.resources = kernel_resources(kernel, &cfg)?;
            let upload = CopyInterval::new(stream)?;
            let download = CopyInterval::new(stream)?;
            invalidate_outputs(stream, &mut self.values, &mut self.clamped, count)?;
            // Scratch growth may enqueue zeroing. Finish that setup before
            // the measured upload starts, including on the warmup launch.
            driver("CUDA timing setup synchronization", stream.synchronize())?;
            timing.setup = setup_started.unwrap().elapsed();
            timing.kernel_path = path;
            Some((upload, download))
        } else {
            None
        };
        let mut kernel_events = None;
        let mut wait_started = None;
        #[cfg(test)]
        let fault = Fault::for_next_projection(&mut self.fault);
        let staging = self.transfers.submit(
            HostStaging {
                packed: Some(input),
                readback: std::mem::take(&mut self.readback),
                _matrices: self.shared_matrices.clone(),
                ..Default::default()
            },
            |host| {
                let packed = host.packed.as_ref().unwrap();
                if let Some((upload, _)) = &intervals {
                    driver("CUDA upload start event", upload.start.record(stream))?;
                }
                let upload_started = timing.as_ref().map(|_| Instant::now());
                self.counts.upload(
                    stream,
                    "CUDA input codes upload",
                    packed.codes.as_slice(),
                    &mut self.input_codes,
                )?;
                #[cfg(test)]
                inject(fault, Fault::InputScales)?;
                self.counts.upload(
                    stream,
                    "CUDA input scales upload",
                    packed.scales.as_slice(),
                    &mut self.input_scales,
                )?;
                if let Some((upload, _)) = &intervals {
                    driver("CUDA upload end event", upload.end.record(stream))?;
                }
                if let Some(timing) = timing.as_deref_mut() {
                    timing.upload_host = upload_started.unwrap().elapsed();
                }

                let launch_started = timing.as_ref().map(|_| Instant::now());
                let mut launch = stream.launch_builder(kernel);
                launch
                    .arg(&matrix.codes)
                    .arg(&matrix.scales)
                    .arg(&self.input_codes)
                    .arg(&self.input_scales)
                    .arg(&mut self.values)
                    .arg(&mut self.clamped)
                    .arg(&first)
                    .arg(&rows)
                    .arg(&groups)
                    .arg(&words)
                    .arg(&batch);
                if timing.is_some() {
                    // cudarc records the start after dependency waits and
                    // the end immediately after the kernel on this stream.
                    launch.record_kernel_launch(CUevent_flags::CU_EVENT_DEFAULT);
                }
                // SAFETY: All embedded kernels have exactly this signature. The
                // checked dimensions fit the u32 scalar arguments and 64-bit index
                // arithmetic; row/token guards cover partial blocks. MMA16 uses
                // whole independent warps and four words per group; the shared
                // MMA uses 1/2/4/8 whole warps, four/eight/sixteen words per
                // group matched to the entry point, and block-wide barriers
                // reached by every lane. The packed g16 entry additionally
                // receives 85 u32 shared words per token in the slab.
                // Its 16-byte code loads use CUDA-aligned allocations,
                // four-word group offsets and 16-byte-aligned shared tiles.
                // The matrix and activation buffers contain their checked layouts.
                // The output buffers contain rows * batch entries, with distinct
                // output indices for all writes. Matrix and scratch device buffers
                // stay live through completion. Scratch is stream-local and
                // resident matrices are immutable after upload. The submission
                // guard retains host staging and shared matrices through verified
                // stream completion or quarantine on an unresolved wait.
                kernel_events = budget::launch(|| {
                    let launched = unsafe { launch.launch(cfg) };
                    #[cfg(test)]
                    let launched = inject_event_record(fault, launched);
                    driver("CUDA kernel launch or event recording", launched)
                })?;
                if let Some(timing) = timing.as_deref_mut() {
                    timing.launch_host = launch_started.unwrap().elapsed();
                }
                #[cfg(test)]
                inject(fault, Fault::AfterLaunch)?;

                if let Some((_, download)) = &intervals {
                    driver("CUDA download start event", download.start.record(stream))?;
                }
                let download_started = timing.as_ref().map(|_| Instant::now());
                self.counts.download(
                    stream,
                    "CUDA values download",
                    &self.values.slice(..count),
                    host.readback.values.as_mut_slice(),
                )?;
                #[cfg(test)]
                inject(fault, Fault::FlagsDownload)?;
                self.counts.download(
                    stream,
                    "CUDA flags download",
                    &self.clamped.slice(..count),
                    host.readback.clamped.as_mut_slice(),
                )?;
                if let Some((_, download)) = &intervals {
                    driver("CUDA download end event", download.end.record(stream))?;
                }
                if let Some(timing) = timing.as_deref_mut() {
                    timing.download_host = download_started.unwrap().elapsed();
                    wait_started = Some(Instant::now());
                }
                #[cfg(test)]
                inject(fault, Fault::Unwind)?;
                #[cfg(test)]
                if fault == Some(Fault::RecordedWait) {
                    // The stream's bind_to_thread() returns this recorded
                    // error before calling the driver to synchronize.
                    stream.context().record_err::<()>(Err(DriverError(
                        cudarc::driver::sys::CUresult::CUDA_ERROR_UNKNOWN,
                    )));
                }
                Ok(())
            },
        )?;
        self.readback = staging.readback;
        if let Some(timing) = timing.as_deref_mut() {
            timing.completion_wait = wait_started.unwrap().elapsed();
            let (upload, download) = intervals.unwrap();
            let (start, end) =
                kernel_events.ok_or(Error::Projection("missing CUDA kernel timing events"))?;
            timing.upload = event_duration(&upload.start, &upload.end)?;
            timing.kernel = event_duration(&start, &end)?;
            timing.download = event_duration(&download.start, &download.end)?;
        }
        #[cfg(test)]
        if fault == Some(Fault::InvalidFlag) {
            self.readback.clamped[0] = 2;
        }
        let conversion_started =
            (timing.is_some() || self.host_conversion.is_some()).then(Instant::now);
        let outputs = self.readback.outputs(rows as usize, batch as usize);
        if let Some(started) = conversion_started {
            let elapsed = started.elapsed();
            if let Some(timing) = timing {
                timing.conversion = elapsed;
            }
            if let Some(total) = &mut self.host_conversion {
                *total += elapsed;
            }
        }
        outputs
    }
}

fn ensure_capacity<T: DeviceRepr + ValidAsZeroBits>(
    stream: &Arc<CudaStream>,
    buffer: &mut CudaSlice<T>,
    len: usize,
) -> Result<()> {
    if buffer.len() < len {
        *buffer = driver("CUDA scratch allocation", stream.alloc_zeros(len))?;
    }
    Ok(())
}

// Test-only faults at the same boundaries as CUDA failures. The preceding
// real operations have been submitted before the injected failure.
#[cfg(test)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Fault {
    MatrixScales,
    InputScales,
    EventRecord,
    AfterLaunch,
    FlagsDownload,
    Unwind,
    RecordedWait,
    InvalidFlag,
    PostLaunchCountdown(usize),
    HeadWaitCountdown(usize),
    KdaReadOverflow,
}

#[cfg(test)]
impl Fault {
    fn for_next_projection(fault: &mut Option<Self>) -> Option<Self> {
        match *fault {
            Some(Self::PostLaunchCountdown(left)) if left > 1 => {
                *fault = Some(Self::PostLaunchCountdown(left - 1));
                None
            }
            Some(Self::PostLaunchCountdown(_)) => {
                *fault = None;
                Some(Self::AfterLaunch)
            }
            _ => fault.take(),
        }
    }
}

#[cfg(test)]
fn inject(fault: Option<Fault>, at: Fault) -> Result<()> {
    if fault != Some(at) {
        return Ok(());
    }
    let stage = match at {
        Fault::MatrixScales => "CUDA matrix scales upload",
        Fault::InputScales => "CUDA input scales upload",
        Fault::AfterLaunch => "CUDA post-launch failure",
        Fault::FlagsDownload => "CUDA flags download",
        Fault::Unwind => panic!("injected CUDA submission unwind"),
        _ => unreachable!(),
    };
    Err(CudaError::diagnostic(stage, "injected failure".into()))
}

#[cfg(test)]
fn inject_event_record<T>(
    fault: Option<Fault>,
    launched: std::result::Result<T, DriverError>,
) -> std::result::Result<T, DriverError> {
    // cudarc can return an event-record error from launch() even when the
    // kernel was successfully enqueued. Simulate that exact return boundary.
    if fault == Some(Fault::EventRecord) && launched.is_ok() {
        return Err(DriverError(
            cudarc::driver::sys::CUresult::CUDA_ERROR_UNKNOWN,
        ));
    }
    launched
}

#[cfg(test)]
mod tests;
