//! The Metal binding and shared-buffer access boundary (spec 03, Backends and
//! node scoring).
//!
//! Shared buffers carry explicit host payloads. Private buffers hold device
//! scratch. Submissions are synchronous at checked result boundaries.

use std::cell::{Cell, RefCell};
use std::marker::PhantomData;
use std::ptr::{self, NonNull};

use objc2::rc::{Retained, autoreleasepool};
use objc2::runtime::ProtocolObject;
use objc2_foundation::NSString;
use objc2_metal::{
    MTLBuffer, MTLCommandBuffer, MTLCommandBufferStatus, MTLCommandEncoder, MTLCommandQueue,
    MTLComputeCommandEncoder, MTLComputePipelineState, MTLCreateSystemDefaultDevice, MTLDevice,
    MTLLibrary, MTLResource, MTLResourceOptions, MTLSize,
};

use nacre_scorer::allowance::{
    Amounts, Attempt, Cause, DeviceCall, Hold, Meter, Outcome, Phase, Placement, Resource,
    ResourceKind,
};
use nacre_scorer::arithmetic::ACTIVATION_MAX;
use nacre_scorer::{Error, GroupBlock, GroupBlockKey, ProjectionOutput, Result};

use super::{Finish, InitializationError, Layout, MSL_SOURCE, TransferCounts};

pub(super) mod head;
#[allow(
    dead_code,
    reason = "initial resident views for the later Metal stages"
)]
mod kda;

pub(super) mod linear;
#[allow(
    dead_code,
    reason = "initial resident views for the later Metal stages"
)]
mod mixing;
#[allow(
    dead_code,
    reason = "initial resident views for the later Metal stages"
)]
mod nonlinear;
mod packing;
#[allow(
    dead_code,
    reason = "initial resident views for the later Metal stages"
)]
mod router;
#[allow(
    dead_code,
    reason = "initial resident views for the later Metal stages"
)]
mod sparse;
pub(super) mod stack;

type Command = ProtocolObject<dyn MTLCommandBuffer>;
type Encoder = ProtocolObject<dyn MTLComputeCommandEncoder>;
type Pipeline = ProtocolObject<dyn MTLComputePipelineState>;
type Library = ProtocolObject<dyn MTLLibrary>;

fn setup_error(account: Option<&(Meter, Placement)>, cause: Cause, message: &'static str) -> Error {
    account.map_or(Error::Projection(message), |(_, placement)| {
        Resource {
            kind: ResourceKind::SetupCalls,
            phase: Phase::Setup,
            placement: *placement,
            cause,
            requested: 1,
            available: 0,
            used: 0,
        }
        .into()
    })
}

fn issue(hold: &mut Option<Hold>, call: DeviceCall) -> Result<Option<Attempt>> {
    hold.as_mut().map(|hold| hold.issue(call)).transpose()
}

fn finish<T>(attempt: Option<Attempt>, result: &Result<T>) {
    if let Some(attempt) = attempt {
        attempt.finish(if result.is_ok() {
            Outcome::Completed
        } else {
            Outcome::Failed
        });
    }
}

fn setup_call<T>(hold: &mut Option<Hold>, call: impl FnOnce() -> Result<T>) -> Result<T> {
    let attempt = issue(hold, DeviceCall::Setup)?;
    let result = call();
    finish(attempt, &result);
    result
}

pub(crate) struct HostStorage<T> {
    pub(crate) data: Vec<T>,
    _memory: Option<Hold>,
}

impl<T> HostStorage<T> {
    pub(crate) fn new(device: &Device, elements: usize, phase: Phase) -> Result<Self> {
        let bytes = elements as u128 * size_of::<T>() as u128;
        if bytes > isize::MAX as u128 {
            return Err(device.resource(
                phase,
                ResourceKind::HostBytes,
                Cause::SizeOverflow,
                bytes,
                isize::MAX as u128,
            ));
        }
        let demand = |bytes| {
            Amounts::default()
                .with(ResourceKind::HostBytes, bytes)
                .with(
                    ResourceKind::ScratchBytes,
                    if phase == Phase::Forward { bytes } else { 0 },
                )
        };
        let mut memory = device.reserve(demand(bytes), phase)?;
        let mut data = Vec::new();
        data.try_reserve_exact(elements).map_err(|_| {
            device.resource(phase, ResourceKind::HostBytes, Cause::Allocation, bytes, 0)
        })?;
        if let Some(memory) = &mut memory {
            memory.record_allocation(demand(data.capacity() as u128 * size_of::<T>() as u128))?;
        }
        Ok(Self {
            data,
            _memory: memory,
        })
    }
}

impl<T> std::ops::Deref for HostStorage<T> {
    type Target = [T];

    fn deref(&self) -> &[T] {
        &self.data
    }
}

impl<T> std::ops::DerefMut for HostStorage<T> {
    fn deref_mut(&mut self) -> &mut [T] {
        &mut self.data
    }
}

impl<T: Copy> HostStorage<T> {
    fn filled(device: &Device, elements: usize, value: T, phase: Phase) -> Result<Self> {
        let mut storage = Self::new(device, elements, phase)?;
        storage.data.resize(elements, value);
        Ok(storage)
    }
}

impl HostStorage<i32> {
    pub(crate) fn direct(
        device: &Device,
        snapshot: &crate::QuantizedWeights,
        name: &str,
    ) -> Result<Self> {
        let mut storage = Self::filled(device, snapshot.direct_len(name)?, 0, Phase::Setup)?;
        snapshot.direct_into(name, &mut storage)?;
        Ok(storage)
    }
}

fn command_demand(work: u128) -> Amounts {
    Amounts::default()
        .with(ResourceKind::Work, work)
        .with(ResourceKind::Submissions, 1)
        .with(ResourceKind::Waits, 1)
}

unsafe extern "C" {
    fn getpagesize() -> std::ffi::c_int;
}

#[derive(Default)]
pub(super) struct Submission {
    pub transfers: TransferCounts,
    pub submissions: usize,
    pub completion_waits: usize,
    device_copies: usize,
    device_copy_bytes: usize,
    #[cfg(test)]
    trace: packing::Trace,
    #[cfg(test)]
    pub gpu_ns: Option<u64>,
    #[cfg(test)]
    linear_gpu_ns: u128,
    #[cfg(test)]
    pub scalar_launches: usize,
    #[cfg(test)]
    pub tile_launches: usize,
    #[cfg(test)]
    pub failed_completions: usize,
    #[cfg(test)]
    head_kernel: Option<&'static str>,
    #[cfg(test)]
    head_kernels: &'static [&'static str],
    #[cfg(test)]
    poison_projection: bool,
}

#[cfg(test)]
impl Submission {
    pub(super) fn with_poisoned_projection() -> Self {
        Self {
            poison_projection: true,
            ..Self::default()
        }
    }
}

#[cfg(test)]
#[derive(Debug)]
pub(super) struct CommandInterval {
    pub(super) start_ns: u64,
    pub(super) end_ns: u64,
    pub(super) completed: bool,
    pub(super) head_kernels: &'static [&'static str],
    pub(super) device_completed: bool,
    pub(super) issued_work: u128,
    pub(super) kernels: Vec<KernelDispatch>,
}

#[cfg(test)]
#[derive(Debug)]
pub(super) struct KernelDispatch {
    pub(super) name: String,
    pub(super) grid: [usize; 3],
    pub(super) useful_and_issued: Option<(u128, u128)>,
}

#[cfg(test)]
thread_local! {
    static COMMAND_INTERVALS: RefCell<Option<Vec<CommandInterval>>> = const { RefCell::new(None) };
    static COMMAND_DISPATCHES: RefCell<Option<Vec<KernelDispatch>>> = const { RefCell::new(None) };
    static TRACE_KERNELS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
pub(super) fn command_intervals<T>(run: impl FnOnce() -> T) -> (T, Vec<CommandInterval>) {
    struct Restore(Option<Vec<CommandInterval>>);
    impl Drop for Restore {
        fn drop(&mut self) {
            COMMAND_INTERVALS.replace(self.0.take());
        }
    }
    let previous = COMMAND_INTERVALS.replace(Some(Vec::new()));
    let _restore = Restore(previous);
    let result = run();
    (
        result,
        COMMAND_INTERVALS
            .take()
            .expect("active Metal command trace"),
    )
}

#[cfg(test)]
pub(super) fn kernel_commands<T>(run: impl FnOnce() -> T) -> (T, Vec<CommandInterval>) {
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            TRACE_KERNELS.set(self.0);
        }
    }
    let _restore = Restore(TRACE_KERNELS.replace(true));
    command_intervals(run)
}

#[cfg(test)]
fn encode_traced<T>(run: impl FnOnce() -> T) -> (T, Vec<KernelDispatch>) {
    struct Restore(Option<Vec<KernelDispatch>>);
    impl Drop for Restore {
        fn drop(&mut self) {
            COMMAND_DISPATCHES.replace(self.0.take());
        }
    }
    let active = TRACE_KERNELS.get();
    let _restore = Restore(COMMAND_DISPATCHES.replace(active.then(Vec::new)));
    let result = run();
    (result, COMMAND_DISPATCHES.take().unwrap_or_default())
}

/// Attribute useful work and recover issued work from the actual dispatch grid.
#[cfg(test)]
fn trace_dispatch_work(kernel: &str, useful: u128, work_per_group: u128) {
    trace_kernel_work(kernel, useful, |[x, y, _]| {
        x as u128 * y as u128 * work_per_group
    });
}

#[cfg(test)]
fn trace_kernel_work(kernel: &str, useful: u128, issued: impl FnOnce([usize; 3]) -> u128) {
    COMMAND_DISPATCHES.with_borrow_mut(|dispatches| {
        if let Some(dispatch) = dispatches.as_mut().and_then(|list| list.last_mut()) {
            dispatch.name = kernel.to_owned();
            dispatch.useful_and_issued = Some((useful, issued(dispatch.grid)));
        }
    });
}

/// A guarded rectangular grid with one logical record per active lane.
#[cfg(test)]
fn trace_lane_work(kernel: &str, width: usize, height: usize, terms: u128) {
    trace_kernel_work(
        kernel,
        width as u128 * height as u128 * terms,
        |[x, y, lanes]| x as u128 * y as u128 * lanes as u128 * terms,
    );
}

impl Submission {
    fn record_launches(&mut self, _tile: bool, _count: usize) {
        #[cfg(test)]
        if _tile {
            self.tile_launches += _count;
        } else {
            self.scalar_launches += _count;
        }
    }

    pub(super) fn commit_and_wait(
        &mut self,
        commit: impl FnOnce(),
        wait: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        commit();
        self.submissions += 1;
        self.completion_waits += 1;
        wait()
    }
}

fn count_upload<T>(source: &[T], counts: &mut TransferCounts) {
    counts.uploads += 1;
    counts.upload_bytes += size_of_val(source);
}

fn readback<'a, T>(values: &'a [T], counts: &mut TransferCounts) -> &'a [T] {
    counts.readbacks += 1;
    counts.readback_bytes += size_of_val(values);
    values
}

fn readback_metered<'a, T>(
    values: &'a [T],
    counts: &mut TransferCounts,
    hold: &mut Option<Hold>,
) -> Result<&'a [T]> {
    let attempt = issue(hold, DeviceCall::Download(size_of_val(values) as u128))?;
    let values = readback(values, counts);
    finish(attempt, &Ok(()));
    Ok(values)
}

#[test]
fn pilot_device_metal_counts_typed_transfer_slices() {
    let codes = [1i8; 9];
    let scales = [1u32; 3];
    let output = [[1i32, 2]; 8];
    let mut counts = TransferCounts::default();
    count_upload(&codes[2..7], &mut counts);
    count_upload(&scales, &mut counts);
    assert_eq!(readback(&output[..6], &mut counts), &output[..6]);
    assert_eq!(
        counts,
        TransferCounts {
            uploads: 2,
            upload_bytes: 17,
            readbacks: 1,
            readback_bytes: 48,
        }
    );
}

#[repr(C)]
struct ProjectionParams {
    first_row: u32,
    rows: u32,
    columns: u32,
    group_shift: u32,
    address: u32,
    matrix_rows: u32,
    output_base: u64,
}

fn projection_address(address: u32, finish: Finish) -> u32 {
    let finish = match finish {
        Finish::Wide => 0,
        Finish::Guarded => 1,
        Finish::SplitCarry => 2,
    };
    address | (finish << 2)
}

const FINISH_COUNTER_INDEX: usize = 15;

#[test]
fn cooperative_finish_counter_plumbing() {
    use super::AddressLayout;

    for (finish, mode) in [
        (Finish::Wide, 0),
        (Finish::Guarded, 1),
        (Finish::SplitCarry, 2),
    ] {
        for layout in [
            AddressLayout::Linear,
            AddressLayout::RowBand,
            AddressLayout::ColumnBand,
        ] {
            let address = projection_address(layout as u32, finish);
            assert_eq!(address & 3, layout as u32);
            assert_eq!(address >> 2, mode);
        }
    }

    // Both ends of the buffer binding must agree even if the kernel's
    // output values pass parity without instrumentation.
    let shader = TilePipeline::SOURCE;
    assert!(shader.contains(&format!(
        "#define FINISH_COUNTER_BUFFER , device atomic_uint *counter [[buffer({FINISH_COUNTER_INDEX})]]"
    )));
    let (_, tile) = shader.split_once("kernel void project_simd_tile(").unwrap();
    let (signature, body) = tile.split_once('{').unwrap();
    let (body, _) = body.split_once('}').unwrap();
    assert!(signature.contains("FINISH_COUNTER_BUFFER"));
    assert!(body.contains("lane FINISH_COUNTER_ARGUMENT"));
    assert!(
        shader
            .contains("record_continuation(sum, counter);\n        outputs[p.output_base + cell]")
    );
}

#[test]
fn router_and_attention_finish_counter_arguments() {
    let shaders = [
        (shader!("router.metal"), "kernel void router_project("),
        (shader!("attention.metal"), "kernel void attention_project("),
    ];
    let arguments = shaders.map(|(source, entry)| {
        let (_, kernel) = source.split_once(entry).unwrap();
        let (signature, body) = kernel.split_once('{').unwrap();
        let (_, projection) = body.split_once("project_row(").unwrap();
        let (args, _) = projection.split_once(");").unwrap();
        (
            signature.contains("FINISH_COUNTER_BUFFER"),
            args.contains("FINISH_COUNTER_ARGUMENT"),
        )
    });
    assert_eq!(arguments, [(true, true); 2], "router and attention");
}

#[repr(C)]
struct TileParams {
    projection: ProjectionParams,
    tokens: u32,
    dot_lanes: u32,
    tile_tokens: u32,
    simd_lanes: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct TileGeometry {
    pub simd_lanes: usize,
    pub dot_lanes: usize,
    pub tokens: usize,
    pub code_bytes: usize,
    pub scale_bytes: usize,
}

impl TileGeometry {
    pub(super) fn admit(
        width: usize,
        lanes: usize,
        thread_limit: usize,
        memory: usize,
    ) -> Result<Self> {
        if !Layout::supports_group_width(width) || !lanes.is_power_of_two() {
            return Err(Error::Projection("Metal cooperative projection geometry"));
        }
        if lanes > thread_limit || u16::try_from(lanes - 1).is_err() {
            return Err(Error::Allocation("Metal cooperative threadgroup lanes"));
        }
        let dot_lanes = width.min((lanes / 2).max(1));
        let tokens = lanes / dot_lanes;
        // Metal requires each dynamic threadgroup allocation to be a
        // multiple of 16 bytes. One extra slot holds the shared weight group.
        let slots = tokens + 1;
        let code_bytes = (slots * width).next_multiple_of(16);
        let scale_bytes = (slots * size_of::<u32>()).next_multiple_of(16);
        if code_bytes + scale_bytes > memory {
            return Err(Error::Allocation("Metal cooperative threadgroup memory"));
        }
        Ok(Self {
            simd_lanes: lanes,
            dot_lanes,
            tokens,
            code_bytes,
            scale_bytes,
        })
    }

    pub(super) fn threadgroups(self, rows: usize, tokens: usize) -> [usize; 2] {
        [rows, tokens.div_ceil(self.tokens)]
    }
}

pub(super) struct TilePipeline {
    pipeline: Retained<Pipeline>,
    lanes: usize,
    thread_limit: usize,
    memory: usize,
}

impl TilePipeline {
    const SOURCE: &str = concat!(
        "#define NACRE_COOPERATIVE_PROJECTION\n",
        shader!("projection.metal")
    );

    fn new(
        device: &ProtocolObject<dyn MTLDevice>,
        account: Option<&(Meter, Placement)>,
        finish: Finish,
        setup: &mut Option<Hold>,
    ) -> Result<Self> {
        Self::compile(
            device,
            Self::SOURCE,
            "project_simd_tile",
            account,
            finish,
            setup,
        )
    }

    fn compile(
        device: &ProtocolObject<dyn MTLDevice>,
        source: &str,
        name: &str,
        account: Option<&(Meter, Placement)>,
        finish: Finish,
        setup: &mut Option<Hold>,
    ) -> Result<Self> {
        let library = setup_call(setup, || {
            compile_finish_library(device, source, account, finish)
        })?;
        let pipeline = setup_call(setup, || compile_pipeline(device, &library, name, account))?;
        let lanes = pipeline.threadExecutionWidth();
        let thread_limit = pipeline
            .maxTotalThreadsPerThreadgroup()
            .min(device.maxThreadsPerThreadgroup().width);
        let memory = device
            .maxThreadgroupMemoryLength()
            .checked_sub(pipeline.staticThreadgroupMemoryLength())
            .ok_or_else(|| {
                setup_error(account, Cause::Device, "Metal threadgroup memory limits")
            })?;
        // Admit scratch per projection so an oversized tile surfaces as
        // a local resource error for that request.
        Ok(Self {
            pipeline,
            lanes,
            thread_limit,
            memory,
        })
    }

    pub(super) fn geometry(&self, width: usize) -> Result<TileGeometry> {
        TileGeometry::admit(width, self.lanes, self.thread_limit, self.memory)
    }

    #[cfg(test)]
    pub(super) fn limits(&self) -> (usize, usize, usize) {
        (self.lanes, self.thread_limit, self.memory)
    }

    #[cfg(test)]
    pub(super) fn trace(device: &Device) -> std::result::Result<Self, InitializationError> {
        autoreleasepool(|_| {
            Self::compile(
                &device.object,
                concat!(
                    "#define NACRE_COOPERATIVE_PROJECTION\n",
                    "#define NACRE_TEST_COOPERATIVE_TRACE\n",
                    shader!("projection.metal")
                ),
                "project_simd_tile_trace",
                None,
                device.finish,
                &mut None,
            )
            .map_err(|error| InitializationError(error.to_string()))
        })
    }
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub(super) struct TileTrace {
    pub sum: [u64; 2],
    pub dot: i32,
    pub peak: u32,
    pub scale: u32,
    pub padding: u32,
}

#[derive(Clone, Copy)]
pub(super) struct Projection<'a> {
    pub matrix: &'a Matrix,
    pub first_row: usize,
    pub rows: usize,
}

impl Projection<'_> {
    fn params(self, output_base: usize) -> ProjectionParams {
        let layout = self.matrix.layout;
        ProjectionParams {
            first_row: self.first_row as u32,
            rows: self.rows as u32,
            columns: layout.columns as u32,
            group_shift: layout.width.trailing_zeros(),
            address: projection_address(layout.address as u32, self.matrix.finish),
            matrix_rows: layout.rows as u32,
            output_base: output_base as u64,
        }
    }
}

pub(super) struct Inputs {
    codes: Buffer<i8>,
    scales: Buffer<u32>,
    tokens: usize,
    columns: usize,
    width: usize,
    queue: Retained<ProtocolObject<dyn MTLCommandQueue>>,
}

pub(super) struct Pair {
    inputs: Inputs,
    output: Buffer<[i32; 2]>,
    rows: [usize; 2],
}

#[cfg(test)]
impl Pair {
    pub(super) fn poison(&mut self, counts: &mut TransferCounts) {
        self.output.poison([i32::MIN; 2], counts);
    }
}

struct Buffer<T> {
    object: Retained<ProtocolObject<dyn MTLBuffer>>,
    len: usize,
    element: PhantomData<T>,
    memory: Option<(RefCell<Hold>, Amounts)>,
}

impl<T: Copy> Buffer<T> {
    #[cfg(test)]
    fn poison(&mut self, value: T, counts: &mut TransferCounts) {
        // SAFETY: callers own a shared, aligned allocation. Any previous
        // command using it has drained before this exclusive host write.
        unsafe {
            let start = self.object.contents().cast::<T>().as_ptr();
            for i in 0..self.len {
                start.add(i).write(value);
            }
        }
        counts.uploads += 1;
        counts.upload_bytes += self.len * size_of::<T>();
    }

    fn new(device: &Device, len: usize) -> Result<Self> {
        Self::with_storage(device, len, true)
    }

    fn with_storage(device: &Device, len: usize, shared: bool) -> Result<Self> {
        Self::allocate(device, len, shared, Phase::Forward)
    }

    fn allocate(device: &Device, len: usize, shared: bool, phase: Phase) -> Result<Self> {
        let bytes = device.buffer_bytes::<T>(len)?;
        let options = if shared {
            MTLResourceOptions::StorageModeShared
        } else {
            MTLResourceOptions::StorageModePrivate
        };
        let memory = if device.account.is_some() {
            let size = device
                .object
                .heapBufferSizeAndAlignWithLength_options(bytes, options);
            // SAFETY: this Darwin libc query takes no arguments and returns
            // the host VM page size without accessing any caller memory.
            let page = unsafe { getpagesize() } as usize;
            let page_bytes = bytes.div_ceil(page).checked_mul(page).ok_or_else(|| {
                device.resource(
                    phase,
                    ResourceKind::DeviceBytes,
                    Cause::SizeOverflow,
                    bytes as u128,
                    0,
                )
            })?;
            let capacity = page_bytes.max(size.size);
            let available = device.working_set_available(phase)?;
            if capacity > available {
                return Err(device.resource(
                    phase,
                    ResourceKind::DeviceBytes,
                    Cause::Limit,
                    capacity as u128,
                    available as u128,
                ));
            }
            device.reserve(device.capacity(capacity, shared, phase), phase)?
        } else {
            None
        };
        let object = device
            .object
            .newBufferWithLength_options(bytes, options)
            .ok_or_else(|| {
                device.resource(
                    phase,
                    ResourceKind::DeviceBytes,
                    Cause::Allocation,
                    bytes as u128,
                    0,
                )
            })?;
        sample_allocation(&device.object);
        if object.length() < bytes
            || (shared && !object.contents().cast::<T>().as_ptr().is_aligned())
        {
            return Err(Error::Projection("invalid Metal buffer allocation"));
        }
        let memory = memory
            .map(|mut hold| {
                let actual = object.allocatedSize();
                if actual < bytes {
                    return Err(device.resource(
                        phase,
                        ResourceKind::DeviceBytes,
                        Cause::Measurement,
                        bytes as u128,
                        actual as u128,
                    ));
                }
                let capacity = device.capacity(actual, shared, phase);
                hold.record_allocation(capacity)?;
                Ok((RefCell::new(hold), capacity))
            })
            .transpose()?;
        Ok(Self {
            object,
            len,
            element: PhantomData,
            memory,
        })
    }

    fn record_reuse(&self) -> Result<()> {
        if let Some((hold, capacity)) = &self.memory {
            hold.borrow_mut().record_reuse(*capacity)?;
        }
        Ok(())
    }

    fn write(&mut self, offset: usize, source: &[T]) -> Result<()> {
        if offset
            .checked_add(source.len())
            .is_none_or(|end| end > self.len)
        {
            return Err(Error::Projection("Metal upload range"));
        }
        // SAFETY: this buffer owns a fresh shared allocation, aligned for T
        // and large enough for the checked range. The source is an ordinary
        // Rust slice, separate from that allocation. No GPU work uses the
        // destination before upload completes. The buffer is shared.
        unsafe {
            ptr::copy_nonoverlapping(
                source.as_ptr(),
                self.object.contents().cast::<T>().as_ptr().add(offset),
                source.len(),
            );
        }
        Ok(())
    }

    fn upload(&mut self, source: &[T], counts: &mut TransferCounts) -> Result<()> {
        self.upload_at(0, source, counts)
    }

    fn upload_at(
        &mut self,
        offset: usize,
        source: &[T],
        counts: &mut TransferCounts,
    ) -> Result<()> {
        self.write(offset, source)?;
        count_upload(source, counts);
        Ok(())
    }

    fn upload_metered(
        &mut self,
        offset: usize,
        source: &[T],
        counts: &mut TransferCounts,
        hold: &mut Option<Hold>,
    ) -> Result<()> {
        let attempt = issue(hold, DeviceCall::Upload(size_of_val(source) as u128))?;
        let result = self.upload_at(offset, source, counts);
        finish(attempt, &result);
        result
    }

    /// The caller must guarantee a shared buffer with every element written
    /// and no pending GPU writers for the lifetime of the returned slice.
    unsafe fn shared_values(&self) -> &[T] {
        // SAFETY: the caller establishes initialization and synchronization.
        // Construction validated the allocation length and shared alignment.
        unsafe { std::slice::from_raw_parts(self.object.contents().cast::<T>().as_ptr(), self.len) }
    }

    /// The caller establishes the same conditions as for `shared_values`.
    #[cfg(test)]
    unsafe fn read(&self, counts: &mut TransferCounts) -> &[T] {
        // SAFETY: the caller guarantees that this shared data is ready.
        readback(unsafe { self.shared_values() }, counts)
    }

    /// The caller establishes the same conditions as for `shared_values`.
    unsafe fn read_metered(
        &self,
        counts: &mut TransferCounts,
        hold: &mut Option<Hold>,
    ) -> Result<&[T]> {
        // SAFETY: the caller guarantees that this shared data is ready.
        readback_metered(unsafe { self.shared_values() }, counts, hold)
    }

    fn copy_from(
        &mut self,
        source: &Self,
        offset: usize,
        count: usize,
        counts: &mut TransferCounts,
    ) -> Result<()> {
        if offset
            .checked_add(count)
            .is_none_or(|end| end > self.len || end > source.len)
        {
            return Err(Error::Projection("Metal retained block range"));
        }
        // SAFETY: both checked ranges are in distinct aligned allocations.
        // The source is a fully initialized immutable upload; any concurrent
        // device access to it is read-only. The destination is fresh and has
        // not been submitted to the GPU.
        unsafe {
            ptr::copy_nonoverlapping(
                source.object.contents().cast::<T>().as_ptr().add(offset),
                self.object.contents().cast::<T>().as_ptr().add(offset),
                count,
            );
        }
        counts.readbacks += 1;
        counts.readback_bytes += count * size_of::<T>();
        counts.uploads += 1;
        counts.upload_bytes += count * size_of::<T>();
        Ok(())
    }
}

pub(super) struct Matrix {
    codes: Buffer<i8>,
    scales: Buffer<u32>,
    layout: Layout,
    finish: Finish,
    device: Retained<ProtocolObject<dyn MTLDevice>>,
}

impl Matrix {
    pub(super) fn record_reuse(&self) -> Result<()> {
        self.codes.record_reuse()?;
        self.scales.record_reuse()
    }
}

impl Inputs {
    fn record_reuse(&self) -> Result<()> {
        self.codes.record_reuse()?;
        self.scales.record_reuse()
    }
}

#[cfg(test)]
const LINEAR_CAPACITY: [ResourceKind; 3] = [
    ResourceKind::HostBytes,
    ResourceKind::DeviceBytes,
    ResourceKind::ScratchBytes,
];

#[cfg(test)]
#[derive(Clone, Copy)]
struct DemandSample {
    held: Amounts,
    attempted: Amounts,
    peak: Amounts,
}

pub(super) struct Device {
    object: Retained<ProtocolObject<dyn MTLDevice>>,
    queue: Retained<ProtocolObject<dyn MTLCommandQueue>>,
    pipeline: Retained<Pipeline>,
    pub(super) tile: Option<TilePipeline>,
    pub(super) finish: Finish,
    finish_counter: Option<Buffer<u32>>,
    head: head::Kernels,
    account: Option<(Meter, Placement)>,
    packer: Option<packing::Kernel>,
    #[cfg(test)]
    pub fail_next: std::cell::Cell<bool>,
    #[cfg(test)]
    pub fail_next_completion: std::cell::Cell<bool>,
    #[cfg(test)]
    linear_peak: std::cell::Cell<Option<Amounts>>,
    #[cfg(test)]
    finish_demand: std::cell::Cell<Option<DemandSample>>,
    max_buffer_bytes: usize,
    threads: usize,
}

#[cfg(test)]
pub(super) fn has_device() -> bool {
    autoreleasepool(|_| MTLCreateSystemDefaultDevice().is_some())
}

pub(super) fn allocated_bytes() -> Option<u64> {
    autoreleasepool(|_| u64::try_from(MTLCreateSystemDefaultDevice()?.currentAllocatedSize()).ok())
}

fn measured_working_set(device: &ProtocolObject<dyn MTLDevice>) -> Option<usize> {
    let recommended = usize::try_from(device.recommendedMaxWorkingSetSize()).ok()?;
    (recommended != 0).then(|| recommended.saturating_sub(device.currentAllocatedSize()))
}

thread_local! {
    static ALLOCATION_PEAK: Cell<Option<(u64, usize)>> = const { Cell::new(None) };
}

fn sample_allocation(device: &ProtocolObject<dyn MTLDevice>) {
    if let Some((id, peak)) = ALLOCATION_PEAK.get()
        && id == device.registryID()
    {
        ALLOCATION_PEAK.set(Some((id, peak.max(device.currentAllocatedSize()))));
    }
}

fn allocation_samples<T>(
    device: &ProtocolObject<dyn MTLDevice>,
    run: impl FnOnce() -> T,
) -> (T, [usize; 3]) {
    struct Clear;
    impl Drop for Clear {
        fn drop(&mut self) {
            ALLOCATION_PEAK.set(None);
        }
    }

    let start = device.currentAllocatedSize();
    assert!(ALLOCATION_PEAK.get().is_none());
    ALLOCATION_PEAK.set(Some((device.registryID(), start)));
    let _clear = Clear;
    let result = run();
    let end = device.currentAllocatedSize();
    let (_, peak) = ALLOCATION_PEAK.get().expect("sampling Metal allocations");
    (result, [start, peak.max(end), end])
}

impl Device {
    // Device lookup, projection/head library, scalar pipeline, cooperative
    // library and pipeline, packing library and pipeline, and command queue.
    const SETUP_CALLS: u128 = 8 + head::Kernels::PIPELINES;

    pub(super) fn new() -> std::result::Result<Self, InitializationError> {
        Self::with_cooperative_projection(false)
    }

    pub(super) fn with_cooperative_projection(
        cooperative: bool,
    ) -> std::result::Result<Self, InitializationError> {
        Self::initialize(None, cooperative, Finish::Wide)
            .map_err(|error| InitializationError(error.to_string()))
    }

    pub(super) fn system_placement(queue: u32) -> Result<Placement> {
        autoreleasepool(|_| {
            let object = MTLCreateSystemDefaultDevice()
                .ok_or(Error::Projection("no Metal device available"))?;
            Ok(Placement::Metal {
                registry_id: object.registryID(),
                queue,
            })
        })
    }

    pub(super) fn system_capacity() -> Result<usize> {
        autoreleasepool(|_| {
            let object = MTLCreateSystemDefaultDevice()
                .ok_or(Error::Projection("no Metal device available"))?;
            measured_working_set(&object).ok_or(Error::Allocation("Metal working-set capacity"))
        })
    }

    pub(super) fn system_allocation_samples<T>(run: impl FnOnce() -> T) -> Result<(T, [usize; 3])> {
        let object = autoreleasepool(|_| MTLCreateSystemDefaultDevice())
            .ok_or(Error::Projection("no Metal device available"))?;
        Ok(allocation_samples(&object, run))
    }

    pub(super) fn new_metered(meter: Meter, placement: Placement) -> Result<Self> {
        Self::initialize(Some((meter, placement)), true, Finish::Wide)
    }

    pub(super) fn with_finish(
        meter: Meter,
        placement: Placement,
        finish: Finish,
        setup: &mut TransferCounts,
    ) -> Result<Self> {
        let mut device = Self::initialize(Some((meter, placement)), true, finish)?;
        if finish == Finish::Guarded {
            let mut counter = Buffer::allocate(&device, 2, true, Phase::Setup)?;
            device.upload_weight_block(&mut counter, 0, &[0, 0], setup)?;
            device.finish_counter = Some(counter);
        }
        Ok(device)
    }

    fn initialize(
        account: Option<(Meter, Placement)>,
        cooperative: bool,
        finish: Finish,
    ) -> Result<Self> {
        autoreleasepool(|_| {
            let mut setup = account
                .as_ref()
                .map(|(meter, placement)| {
                    meter.reserve(
                        Amounts::default().with(ResourceKind::SetupCalls, Self::SETUP_CALLS),
                        Phase::Setup,
                        *placement,
                    )
                })
                .transpose()?;
            let object = setup_call(&mut setup, || {
                MTLCreateSystemDefaultDevice().ok_or_else(|| {
                    setup_error(account.as_ref(), Cause::Device, "no Metal device available")
                })
            })?;
            Self::compile(object, account, cooperative, finish, &mut setup)
        })
    }

    fn compile(
        object: Retained<ProtocolObject<dyn MTLDevice>>,
        account: Option<(Meter, Placement)>,
        cooperative: bool,
        finish: Finish,
        setup: &mut Option<Hold>,
    ) -> Result<Self> {
        if let Some((_, placement)) = &account
            && !matches!(placement, Placement::Metal { registry_id, .. } if *registry_id == object.registryID())
        {
            return Err(setup_error(
                account.as_ref(),
                Cause::StaleBinding,
                "Metal placement mismatch",
            ));
        }
        let account_ref = account.as_ref();
        let library = setup_call(setup, || {
            compile_finish_library(&object, MSL_SOURCE, account_ref, finish)
        })?;
        let pipeline = setup_call(setup, || {
            compile_pipeline(&object, &library, "project_groups", account_ref)
        })?;
        let tile = cooperative
            .then(|| TilePipeline::new(&object, account_ref, finish, setup))
            .transpose()?;
        let head = head::Kernels::new(&object, &library, account_ref, setup)?;
        let packer = account
            .as_ref()
            .map(|account| packing::Kernel::new(&object, account, setup))
            .transpose()?;
        let queue = setup_call(setup, || {
            object.newCommandQueue().ok_or_else(|| {
                setup_error(
                    account_ref,
                    Cause::Device,
                    "Metal command queue unavailable",
                )
            })
        })?;
        sample_allocation(&object);
        let max_buffer_bytes = object.maxBufferLength();
        let threads =
            (4 * pipeline.threadExecutionWidth()).min(pipeline.maxTotalThreadsPerThreadgroup());
        if threads == 0 {
            return Err(setup_error(
                account.as_ref(),
                Cause::Device,
                "Metal threadgroup size is zero",
            ));
        }
        Ok(Self {
            object,
            queue,
            pipeline,
            tile,
            finish,
            finish_counter: None,
            head,
            account,
            packer,
            #[cfg(test)]
            fail_next: std::cell::Cell::new(false),
            #[cfg(test)]
            fail_next_completion: std::cell::Cell::new(false),
            #[cfg(test)]
            linear_peak: std::cell::Cell::new(None),
            #[cfg(test)]
            finish_demand: std::cell::Cell::new(None),
            max_buffer_bytes,
            threads,
        })
    }

    pub(super) fn placement(&self) -> Option<Placement> {
        self.account.as_ref().map(|(_, placement)| *placement)
    }

    pub(super) fn meter(&self) -> Option<&Meter> {
        self.account.as_ref().map(|(meter, _)| meter)
    }

    #[cfg(test)]
    pub(super) fn measure_finish_demand<T>(&self, run: impl FnOnce() -> T) -> (T, Amounts) {
        let usage = self.meter().expect("metered Metal finish").usage();
        let sample = DemandSample {
            held: usage.held,
            attempted: usage.attempted,
            peak: Amounts::default(),
        };
        assert!(self.finish_demand.replace(Some(sample)).is_none());
        let result = run();
        (result, self.finish_demand.take().unwrap().peak)
    }

    pub(super) fn finish_device(&self) -> Result<super::FinishDevice> {
        use objc2::runtime::AnyObject;
        use objc2_metal::MTLGPUFamily;
        use std::hash::{BuildHasher, BuildHasherDefault, DefaultHasher};
        use std::sync::OnceLock;

        static BUILD: OnceLock<u64> = OnceLock::new();
        let hash = BuildHasherDefault::<DefaultHasher>::new();
        let placement = self.placement().ok_or(Error::Projection(
            "Metal finish measurements require a metered placement",
        ))?;
        let mut identity = [0; 16];
        identity[..8].copy_from_slice(&self.object.registryID().to_le_bytes());
        let os = autoreleasepool(|_| {
            // SAFETY: Foundation provides both class/instance methods on
            // supported macOS versions. Both return autoreleased objects.
            let process: Retained<AnyObject> =
                unsafe { objc2::msg_send![objc2::class!(NSProcessInfo), processInfo] };
            let version: Retained<NSString> =
                unsafe { objc2::msg_send![&*process, operatingSystemVersionString] };
            version.to_string()
        });
        let capability = hash.hash_one((
            self.object.supportsFamily(MTLGPUFamily::Metal3),
            self.object.supportsFamily(MTLGPUFamily::Apple9),
            self.object.maxThreadsPerThreadgroup().width,
            self.object.maxThreadgroupMemoryLength(),
            self.max_buffer_bytes,
        ));
        Ok(super::FinishDevice {
            placement,
            identity,
            capability,
            driver_and_compiler: hash.hash_one(os),
            kernel_build: *BUILD.get_or_init(|| {
                hash.hash_one((
                    MSL_SOURCE,
                    shader!("experts.metal"),
                    shader!("router.metal"),
                    shader!("packing.metal"),
                ))
            }),
        })
    }

    fn bind_finish_counter(&self, encoder: &Encoder) {
        if let Some(counter) = &self.finish_counter {
            // SAFETY: the instrumented projection shaders reserve
            // buffer 15 for this initialized pair of
            // atomics. The device retains the buffer through all commands.
            unsafe {
                encoder.setBuffer_offset_atIndex(Some(&counter.object), 0, FINISH_COUNTER_INDEX)
            };
        }
    }

    pub(super) fn wide_continuations(&self, counts: &mut TransferCounts) -> Result<u64> {
        let Some(counter) = &self.finish_counter else {
            return Ok(0);
        };
        let mut stats = Submission::default();
        // SAFETY: all commands which write the shared counter are drained
        // by their submission boundary. A Device stays on its owning thread.
        let words = unsafe { self.download_shared(counter, &mut stats)? };
        counts.readbacks += stats.transfers.readbacks;
        counts.readback_bytes += stats.transfers.readback_bytes;
        Ok(u64::from(words[0]) | (u64::from(words[1]) << 32))
    }

    #[cfg(test)]
    pub(super) fn has_unified_memory(&self) -> bool {
        self.object.hasUnifiedMemory()
    }

    #[cfg(test)]
    pub(super) fn allocation_samples<T>(&self, run: impl FnOnce() -> T) -> (T, [usize; 3]) {
        allocation_samples(&self.object, run)
    }

    #[cfg(test)]
    pub(super) fn check_host_extent_overflow(&self) -> Result<()> {
        assert!(
            matches!(HostStorage::<u64>::new(self, usize::MAX, Phase::Forward),
            Err(Error::Resource(r)) if r.kind == ResourceKind::HostBytes && r.cause == Cause::SizeOverflow)
        );
        Ok(())
    }

    /// The caller verifies the buffer is shared, initialized and drained.
    unsafe fn download_shared<'a, T: Copy>(
        &self,
        buffer: &'a Buffer<T>,
        stats: &mut Submission,
    ) -> Result<&'a [T]> {
        let mut hold = self.reserve(
            Amounts::default()
                .with(ResourceKind::DownloadCalls, 1)
                .with(
                    ResourceKind::DownloadBytes,
                    self.buffer_bytes::<T>(buffer.len)? as u128,
                ),
            Phase::Forward,
        )?;
        // SAFETY: initialization, shared storage and synchronization are the
        // caller's obligations. The reservation covers this exact read.
        unsafe { buffer.read_metered(&mut stats.transfers, &mut hold) }
    }

    pub(super) fn reserve(&self, demand: Amounts, phase: Phase) -> Result<Option<Hold>> {
        let hold = self
            .account
            .as_ref()
            .map(|(meter, placement)| meter.reserve(demand, phase, *placement))
            .transpose()?;
        #[cfg(test)]
        if let Some(peak) = self.linear_peak.get() {
            let held = self.account.as_ref().unwrap().0.usage().held;
            self.linear_peak.set(Some(
                LINEAR_CAPACITY.into_iter().fold(peak, |capacity, kind| {
                    capacity.with(kind, capacity.get(kind).max(held.get(kind)))
                }),
            ));
        }
        #[cfg(test)]
        if let Some(mut sample) = self.finish_demand.get() {
            let usage = self.meter().unwrap().usage();
            for kind in ResourceKind::ALL {
                let demand = (usage.held.get(kind) + usage.attempted.get(kind))
                    .saturating_sub(sample.held.get(kind) + sample.attempted.get(kind));
                sample.peak = sample.peak.with(kind, sample.peak.get(kind).max(demand));
            }
            self.finish_demand.set(Some(sample));
        }
        Ok(hold)
    }

    fn resource(
        &self,
        phase: Phase,
        kind: ResourceKind,
        cause: Cause,
        requested: u128,
        available: u128,
    ) -> Error {
        self.placement().map_or_else(
            || match cause {
                Cause::Allocation => Error::Allocation("Metal buffer"),
                Cause::Device => Error::Projection("Metal projection command failed"),
                _ => Error::Projection("Metal buffer size limit"),
            },
            |placement| {
                Resource {
                    kind,
                    phase,
                    placement,
                    cause,
                    requested,
                    available,
                    used: 0,
                }
                .into()
            },
        )
    }

    fn working_set_available(&self, phase: Phase) -> Result<usize> {
        measured_working_set(&self.object).ok_or_else(|| {
            self.resource(phase, ResourceKind::DeviceBytes, Cause::Measurement, 0, 0)
        })
    }

    fn capacity(&self, bytes: usize, shared: bool, phase: Phase) -> Amounts {
        Amounts::default()
            .with(ResourceKind::DeviceBytes, bytes as u128)
            .with(
                ResourceKind::HostBytes,
                if shared || self.object.hasUnifiedMemory() {
                    bytes as u128
                } else {
                    0
                },
            )
            .with(
                ResourceKind::ScratchBytes,
                if phase == Phase::Forward {
                    bytes as u128
                } else {
                    0
                },
            )
    }

    fn buffer_bytes<T>(&self, len: usize) -> Result<usize> {
        let limit = self.max_buffer_bytes.min(isize::MAX as usize) as u128;
        let bytes = len as u128 * size_of::<T>() as u128;
        if bytes == 0 || bytes > limit {
            let cause = if bytes > usize::MAX as u128 {
                Cause::SizeOverflow
            } else {
                Cause::Limit
            };
            return Err(self.resource(
                Phase::Forward,
                ResourceKind::DeviceBytes,
                cause,
                bytes,
                limit,
            ));
        }
        Ok(bytes as usize)
    }

    #[cfg(test)]
    pub(super) fn upload(
        &self,
        blocks: &[GroupBlock],
        previous: Option<(&[GroupBlockKey], &Matrix)>,
    ) -> Result<Matrix> {
        self.upload_measured(blocks, previous, &mut TransferCounts::default())
    }

    pub(super) fn upload_measured(
        &self,
        blocks: &[GroupBlock],
        previous: Option<(&[GroupBlockKey], &Matrix)>,
        counts: &mut TransferCounts,
    ) -> Result<Matrix> {
        // Layout validation also establishes that the complete physical block
        // list exactly covers both buffers, with no fractional groups.
        let layout = Layout::from_blocks(blocks).ok_or(Error::Projection("Metal upload layout"))?;
        autoreleasepool(|_| {
            let mut codes = Buffer::allocate(self, layout.elements(), true, Phase::Setup)?;
            let mut scales =
                Buffer::allocate(self, layout.elements() / layout.width, true, Phase::Setup)?;
            let mut offset = 0;
            for (j, block) in blocks.iter().enumerate() {
                let scale_offset = offset / layout.width;
                if let Some((old_keys, old)) = previous
                    && old.layout == layout
                    && old_keys.get(j) == Some(block.key())
                {
                    self.copy_weight_block(
                        &mut codes,
                        &old.codes,
                        offset,
                        block.codes().len(),
                        counts,
                    )?;
                    self.copy_weight_block(
                        &mut scales,
                        &old.scales,
                        scale_offset,
                        block.scales().len(),
                        counts,
                    )?;
                } else {
                    self.upload_weight_block(&mut codes, offset, block.codes(), counts)?;
                    self.upload_weight_block(&mut scales, scale_offset, block.scales(), counts)?;
                }
                offset += block.codes().len();
            }
            Ok(Matrix {
                codes,
                scales,
                layout,
                finish: self.finish,
                device: self.object.clone(),
            })
        })
    }

    fn upload_weight_block<T: Copy>(
        &self,
        buffer: &mut Buffer<T>,
        offset: usize,
        source: &[T],
        counts: &mut TransferCounts,
    ) -> Result<()> {
        let mut hold = self.reserve(
            Amounts::default()
                .with(ResourceKind::UploadCalls, 1)
                .with(ResourceKind::UploadBytes, size_of_val(source) as u128),
            Phase::Setup,
        )?;
        buffer.upload_metered(offset, source, counts, &mut hold)
    }

    fn copy_weight_block<T: Copy>(
        &self,
        destination: &mut Buffer<T>,
        source: &Buffer<T>,
        offset: usize,
        len: usize,
        counts: &mut TransferCounts,
    ) -> Result<()> {
        let bytes = len as u128 * size_of::<T>() as u128;
        // This is a CPU copy between shared allocations, with no Metal blit.
        let mut hold = self.reserve(
            Amounts::default()
                .with(ResourceKind::UploadCalls, 1)
                .with(ResourceKind::UploadBytes, bytes)
                .with(ResourceKind::DownloadCalls, 1)
                .with(ResourceKind::DownloadBytes, bytes),
            Phase::Setup,
        )?;
        let upload = issue(&mut hold, DeviceCall::Upload(bytes))?;
        let download = issue(&mut hold, DeviceCall::Download(bytes))?;
        let result = destination.copy_from(source, offset, len, counts);
        finish(upload, &result);
        finish(download, &result);
        result
    }

    pub(super) fn check_dispatch(
        &self,
        matrix: &Matrix,
        first_row: usize,
        rows: usize,
        columns: usize,
        width: usize,
        tokens: usize,
    ) -> Result<()> {
        self.check_dimensions(matrix, first_row, rows, columns, width, tokens)?;
        let size = |per_token: usize| {
            per_token
                .checked_mul(tokens)
                .ok_or(Error::Projection("Metal batch size"))
        };
        self.buffer_bytes::<i8>(size(columns)?)?;
        self.buffer_bytes::<u32>(size(columns / width)?)?;
        self.buffer_bytes::<[i32; 2]>(size(rows)?)?;
        Ok(())
    }

    fn check_dimensions(
        &self,
        matrix: &Matrix,
        first_row: usize,
        rows: usize,
        columns: usize,
        width: usize,
        tokens: usize,
    ) -> Result<()> {
        let layout = matrix.layout;
        if !ptr::eq(&*self.object, &*matrix.device)
            || columns != layout.columns
            || width != layout.width
            || rows == 0
            || first_row
                .checked_add(rows)
                .is_none_or(|end| end > layout.rows)
            || tokens == 0
            || tokens > u32::MAX as usize
        {
            return Err(Error::Projection("Metal dispatch dimensions"));
        }
        Ok(())
    }

    pub(super) fn upload_inputs(
        &self,
        columns: usize,
        width: usize,
        tokens: usize,
        codes: &[i8],
        scales: &[u32],
        counts: &mut TransferCounts,
    ) -> Result<Inputs> {
        if width == 0
            || !columns.is_multiple_of(width)
            || columns.checked_mul(tokens) != Some(codes.len())
            || scales.len() != codes.len() / width
        {
            return Err(Error::Projection("Metal activation buffer dimensions"));
        }
        autoreleasepool(|_| {
            let mut input = Buffer::new(self, codes.len())?;
            let mut input_scales = Buffer::new(self, scales.len())?;
            input.upload(codes, counts)?;
            input_scales.upload(scales, counts)?;
            Ok(Inputs {
                codes: input,
                scales: input_scales,
                tokens,
                columns,
                width,
                queue: self.queue.clone(),
            })
        })
    }

    pub(super) fn check_pair_extent(&self, tokens: usize, rows: [usize; 2]) -> Result<usize> {
        let cells = rows[0]
            .checked_add(rows[1])
            .and_then(|total| total.checked_mul(tokens))
            .ok_or_else(|| {
                self.resource(
                    Phase::Forward,
                    ResourceKind::ScratchBytes,
                    Cause::SizeOverflow,
                    (rows[0] as u128 + rows[1] as u128).saturating_mul(tokens as u128),
                    usize::MAX as u128,
                )
            })?;
        self.buffer_bytes::<[i32; 2]>(cells)?;
        Ok(cells)
    }

    pub(super) fn prepare_pair(&self, inputs: Inputs, rows: [usize; 2]) -> Result<Pair> {
        self.check_input_queue(&inputs.queue)?;
        let cells = self.check_pair_extent(inputs.tokens, rows)?;
        let output = Buffer::new(self, cells)?;
        Ok(Pair {
            inputs,
            output,
            rows,
        })
    }

    fn check_projection(&self, view: Projection<'_>, inputs: &Inputs) -> Result<()> {
        inputs.view(
            self,
            0..inputs.tokens,
            view.matrix.layout.columns,
            view.matrix.layout.width,
        )?;
        self.check_dispatch(
            view.matrix,
            view.first_row,
            view.rows,
            inputs.columns,
            inputs.width,
            inputs.tokens,
        )
    }

    fn check_input_queue(&self, queue: &ProtocolObject<dyn MTLCommandQueue>) -> Result<()> {
        if !ptr::eq(&*self.queue, queue) {
            return Err(self.resource(
                Phase::Bind,
                ResourceKind::DeviceBytes,
                Cause::StaleBinding,
                0,
                0,
            ));
        }
        Ok(())
    }

    /// Run `beside` on this thread after the projection is committed and
    /// before its completion wait. It does not run if the call stops first.
    pub(super) fn project_beside(
        &self,
        view: Projection<'_>,
        inputs: &Inputs,
        stats: &mut Submission,
        beside: &mut dyn FnMut(),
    ) -> Result<Vec<ProjectionOutput>> {
        self.project_with_beside(view, inputs, stats, beside, |data| {
            projection_outputs(data, view.rows)
        })
    }

    #[cfg(test)]
    pub(super) fn project_with<T>(
        &self,
        view: Projection<'_>,
        inputs: &Inputs,
        stats: &mut Submission,
        consume: impl FnOnce(&[[i32; 2]]) -> Result<T>,
    ) -> Result<T> {
        self.project_with_beside(view, inputs, stats, &mut || {}, consume)
    }

    fn project_with_beside<T>(
        &self,
        view: Projection<'_>,
        inputs: &Inputs,
        stats: &mut Submission,
        beside: &mut dyn FnMut(),
        consume: impl FnOnce(&[[i32; 2]]) -> Result<T>,
    ) -> Result<T> {
        self.check_projection(view, inputs)?;
        let tile = self
            .tile
            .as_ref()
            .map(|pipeline| {
                pipeline
                    .geometry(inputs.width)
                    .map(|geometry| (pipeline, geometry))
            })
            .transpose()?;
        let geometry = tile.map(|(_, geometry)| geometry);
        autoreleasepool(|_| {
            #[allow(unused_mut)]
            let mut output = Buffer::new(self, view.rows * inputs.tokens)?;
            #[cfg(test)]
            if stats.poison_projection {
                self.poison(&mut output, [i32::MIN, -1], stats)?;
            }
            let work = self.projection_work(view, inputs, geometry);
            let mut hold = self.result_budget(work, &output)?;
            inputs.record_reuse()?;
            self.submit_metered_beside(
                stats,
                &mut hold,
                work,
                |command, stats| {
                    let encoder = encoder(command, self.projection_pipeline(tile))?;
                    self.encode_projection(&encoder, view, inputs, &output, 0, geometry);
                    stats.record_launches(tile.is_some(), 1);
                    encoder.endEncoding();
                    Ok(())
                },
                beside,
            )?;
            #[cfg(test)]
            {
                stats.trace.projection_launches += 1;
                stats.trace.consumer_work += work;
            }
            // SAFETY: successful completion wrote every cell of this shared
            // output and this call owns the only submission using it.
            let data = unsafe { output.read_metered(&mut stats.transfers, &mut hold)? };
            consume(data)
        })
    }

    fn project_cells_resident(
        &self,
        view: Projection<'_>,
        inputs: &Inputs,
        stats: &mut Submission,
    ) -> Result<Buffer<[i32; 2]>> {
        self.check_projection(view, inputs)?;
        let tile = self
            .tile
            .as_ref()
            .map(|pipeline| {
                pipeline
                    .geometry(inputs.width)
                    .map(|geometry| (pipeline, geometry))
            })
            .transpose()?;
        let geometry = tile.map(|(_, geometry)| geometry);
        let work = self.projection_work(view, inputs, geometry);
        let scratch = geometry.map_or(0, |g| g.code_bytes + g.scale_bytes);
        let mut hold = self.reserve(
            command_demand(work).with(ResourceKind::ScratchBytes, scratch as u128),
            Phase::Forward,
        )?;
        let output = Buffer::with_storage(self, view.rows * inputs.tokens, false)?;
        inputs.record_reuse()?;
        view.matrix.record_reuse()?;
        self.submit_metered(stats, &mut hold, work, |command, _| {
            let encoder = encoder(command, self.projection_pipeline(tile))?;
            self.encode_projection(&encoder, view, inputs, &output, 0, geometry);
            encoder.endEncoding();
            Ok(())
        })?;
        stats.record_launches(tile.is_some(), 1);
        Ok(output)
    }

    pub(super) fn project_pair(
        &self,
        pair: &mut Pair,
        views: [Projection<'_>; 2],
        stats: &mut Submission,
    ) -> Result<[Vec<ProjectionOutput>; 2]> {
        self.project_pair_with(pair, views, self.tile.as_ref(), stats)
    }

    pub(super) fn project_pair_with(
        &self,
        pair: &mut Pair,
        views: [Projection<'_>; 2],
        pipeline: Option<&TilePipeline>,
        stats: &mut Submission,
    ) -> Result<[Vec<ProjectionOutput>; 2]> {
        let [first, second] = views;
        if [first.rows, second.rows] != pair.rows {
            return Err(Error::Projection("Metal pair row counts"));
        }
        let inputs = &pair.inputs;
        self.check_projection(first, inputs)?;
        self.check_projection(second, inputs)?;
        let tile = pipeline
            .map(|pipeline| {
                pipeline
                    .geometry(inputs.width)
                    .map(|geometry| (pipeline, geometry))
            })
            .transpose()?;
        let geometry = tile.map(|(_, geometry)| geometry);
        let split = first.rows * inputs.tokens;
        autoreleasepool(|_| {
            let work = self.projection_work(first, inputs, geometry)
                + self.projection_work(second, inputs, geometry);
            let mut hold = self.result_budget(work, &pair.output)?;
            inputs.record_reuse()?;
            pair.output.record_reuse()?;
            self.submit_metered(stats, &mut hold, work, |command, stats| {
                let encoder = encoder(command, self.projection_pipeline(tile))?;
                self.encode_projection(&encoder, first, inputs, &pair.output, 0, geometry);
                self.encode_projection(&encoder, second, inputs, &pair.output, split, geometry);
                stats.record_launches(tile.is_some(), 2);
                encoder.endEncoding();
                Ok(())
            })?;
            #[cfg(test)]
            {
                stats.trace.projection_launches += 2;
                stats.trace.consumer_work += work;
            }
            // SAFETY: both disjoint output ranges were completely written by
            // a finished submission. Exclusive access to the pair prevents
            // any other submission from writing this output during decoding.
            let data = unsafe { pair.output.read_metered(&mut stats.transfers, &mut hold)? };
            let (left, right) = data.split_at(split);
            Ok([
                projection_outputs(left, first.rows)?,
                projection_outputs(right, second.rows)?,
            ])
        })
    }

    fn projection_work(
        &self,
        view: Projection<'_>,
        inputs: &Inputs,
        geometry: Option<TileGeometry>,
    ) -> u128 {
        // Charge dot-term capacity at the issued geometry, including the tail.
        let cells = if let Some(tile) = geometry {
            let [rows, token_tiles] = tile.threadgroups(view.rows, inputs.tokens);
            rows as u128 * token_tiles as u128 * tile.tokens as u128
        } else {
            view.rows.div_ceil(self.threads) as u128 * self.threads as u128 * inputs.tokens as u128
        };
        cells * inputs.columns as u128
    }

    fn result_budget<T>(&self, work: u128, output: &Buffer<T>) -> Result<Option<Hold>> {
        self.reserve(
            command_demand(work)
                .with(ResourceKind::DownloadCalls, 1)
                .with(
                    ResourceKind::DownloadBytes,
                    output.len as u128 * size_of::<T>() as u128,
                ),
            Phase::Forward,
        )
    }

    #[cfg(test)]
    pub(super) fn trace_tile(
        &self,
        pipeline: &TilePipeline,
        view: Projection<'_>,
        inputs: &Inputs,
        setup: &mut TransferCounts,
        stats: &mut Submission,
        verify: impl FnOnce(&[[i32; 2]], &[TileTrace]),
    ) -> Result<()> {
        self.check_projection(view, inputs)?;
        let tile = pipeline.geometry(inputs.width)?;
        let cells = view.rows * inputs.tokens;
        let groups = inputs.columns / inputs.width;
        let entries = cells
            .checked_mul(groups)
            .ok_or(Error::Allocation("Metal cooperative trace size"))?;
        let trace_bytes = self.buffer_bytes::<TileTrace>(entries)?;
        let scratch_bytes = trace_bytes
            .checked_add(self.buffer_bytes::<[i32; 2]>(cells)?)
            .ok_or(Error::Allocation("Metal cooperative trace size"))?;
        if scratch_bytes > self.width_scratch_available() {
            return Err(Error::Allocation("Metal cooperative trace memory"));
        }
        autoreleasepool(|_| {
            let mut output = Buffer::new(self, cells)?;
            let mut trace = Buffer::new(self, entries)?;
            output.poison([i32::MIN; 2], setup);
            trace.poison(
                TileTrace {
                    sum: [u64::MAX; 2],
                    dot: i32::MIN,
                    peak: u32::MAX,
                    scale: u32::MAX,
                    padding: u32::MAX,
                },
                setup,
            );
            self.submit_metered(stats, &mut None, 0, |command, stats| {
                let encoder = encoder(command, &pipeline.pipeline)?;
                // SAFETY: the trace allocation has one entry for every
                // checked (token, row, group) and lives through completion.
                unsafe { encoder.setBuffer_offset_atIndex(Some(&trace.object), 0, 6) };
                self.encode_projection(&encoder, view, inputs, &output, 0, Some(tile));
                stats.record_launches(true, 1);
                encoder.endEncoding();
                Ok(())
            })?;
            // SAFETY: both shared buffers have been initialized and the
            // writing command completed before either is read.
            unsafe {
                verify(
                    output.read(&mut stats.transfers),
                    trace.read(&mut stats.transfers),
                );
            }
            Ok(())
        })
    }

    fn projection_pipeline<'a>(
        &'a self,
        tile: Option<(&'a TilePipeline, TileGeometry)>,
    ) -> &'a Pipeline {
        tile.map_or(&self.pipeline, |(tile, _)| &tile.pipeline)
    }

    fn encode_projection(
        &self,
        encoder: &Encoder,
        view: Projection<'_>,
        inputs: &Inputs,
        output: &Buffer<[i32; 2]>,
        offset: usize,
        tile: Option<TileGeometry>,
    ) {
        // SAFETY: projection checks establish matrix and input dimensions.
        // The output allocation covers the indicated range, and all objects
        // live through command completion.
        unsafe {
            bind(
                encoder,
                &[
                    &view.matrix.codes.object,
                    &view.matrix.scales.object,
                    &inputs.codes.object,
                    &inputs.scales.object,
                    &output.object,
                ],
            );
            if let Some(tile) = tile {
                constant(
                    encoder,
                    5,
                    &TileParams {
                        projection: view.params(offset),
                        tokens: inputs.tokens as u32,
                        dot_lanes: tile.dot_lanes as u32,
                        tile_tokens: tile.tokens as u32,
                        simd_lanes: tile.simd_lanes as u32,
                    },
                );
                encoder.setThreadgroupMemoryLength_atIndex(tile.code_bytes, 0);
                encoder.setThreadgroupMemoryLength_atIndex(tile.scale_bytes, 1);
            } else {
                constant(encoder, 5, &view.params(offset));
            }
        }
        self.bind_finish_counter(encoder);
        if let Some(tile) = tile {
            let [rows, token_tiles] = tile.threadgroups(view.rows, inputs.tokens);
            dispatch(encoder, rows, token_tiles, tile.simd_lanes);
        } else {
            dispatch(
                encoder,
                view.rows.div_ceil(self.threads),
                inputs.tokens,
                self.threads,
            );
        }
        #[cfg(test)]
        trace_dispatch_work(
            if tile.is_some() {
                "project_simd_tile"
            } else {
                "project_groups"
            },
            view.rows as u128 * inputs.tokens as u128 * inputs.columns as u128,
            tile.map_or(self.threads, |tile| tile.tokens) as u128 * inputs.columns as u128,
        );
    }

    #[cfg(test)]
    fn submit(
        &self,
        stats: &mut Submission,
        encode: impl FnOnce(&Command) -> Result<()>,
    ) -> Result<()> {
        self.submit_metered(stats, &mut None, 0, |command, _| encode(command))
    }

    fn submit_metered(
        &self,
        stats: &mut Submission,
        hold: &mut Option<Hold>,
        work: u128,
        encode: impl FnOnce(&Command, &mut Submission) -> Result<()>,
    ) -> Result<()> {
        self.submit_metered_beside(stats, hold, work, encode, &mut || {})
    }

    /// Submit one metered command and run `beside` on this thread between
    /// its commit and its completion wait.
    fn submit_metered_beside(
        &self,
        stats: &mut Submission,
        hold: &mut Option<Hold>,
        work: u128,
        encode: impl FnOnce(&Command, &mut Submission) -> Result<()>,
        beside: &mut dyn FnMut(),
    ) -> Result<()> {
        let command = self.queue.commandBuffer().ok_or_else(|| {
            if self.account.is_some() {
                self.resource(
                    Phase::Forward,
                    ResourceKind::Submissions,
                    Cause::Device,
                    1,
                    0,
                )
            } else {
                Error::Projection("Metal command buffer unavailable")
            }
        })?;
        #[cfg(test)]
        let kernels = {
            let (encoded, kernels) = encode_traced(|| encode(&command, stats));
            encoded?;
            kernels
        };
        #[cfg(not(test))]
        encode(&command, stats)?;
        #[cfg(test)]
        if self.fail_next.replace(false) {
            return Err(if self.account.is_none() {
                Error::Projection("injected Metal submission failure")
            } else {
                self.resource(
                    Phase::Forward,
                    ResourceKind::Submissions,
                    Cause::Device,
                    1,
                    0,
                )
            });
        }
        let submitted = issue(hold, DeviceCall::Submit)?;
        // Work and submit belong to one command. A cancellation between
        // debits prevents the command from reaching Metal.
        #[cfg(test)]
        let issued_work = work;
        let work = match issue(hold, DeviceCall::Work(work)) {
            Ok(work) => work,
            Err(error) => {
                finish(submitted, &Err::<(), _>(error.clone()));
                return Err(error);
            }
        };
        let completed = stats.commit_and_wait(
            || {
                command.commit();
                sample_allocation(&self.object);
                finish(submitted, &Ok(()));
                beside();
            },
            || {
                // Drain even if accounting unexpectedly refuses the wait.
                let waited = issue(hold, DeviceCall::Wait);
                command.waitUntilCompleted();
                sample_allocation(&self.object);
                let healthy = command.status() == MTLCommandBufferStatus::Completed;
                #[cfg(test)]
                let injected = healthy && self.fail_next_completion.replace(false);
                #[cfg(not(test))]
                let injected = false;
                let result = match (healthy, injected) {
                    (true, false) => Ok(()),
                    (_, true) if self.account.is_none() => {
                        Err(Error::Projection("injected Metal completion failure"))
                    }
                    _ => Err(self.resource(
                        Phase::Completion,
                        ResourceKind::Waits,
                        Cause::Device,
                        1,
                        0,
                    )),
                };
                finish(waited?, &result);
                result
            },
        );
        finish(work, &completed);
        #[cfg(test)]
        if completed.is_err() {
            stats.failed_completions += 1;
        }
        #[cfg(test)]
        {
            // SAFETY: the command was drained above. These selectors return
            // CFTimeInterval (double) on every supported macOS version.
            let start: f64 = unsafe { objc2::msg_send![&*command, GPUStartTime] };
            let end: f64 = unsafe { objc2::msg_send![&*command, GPUEndTime] };
            stats.gpu_ns = (start > 0.0 && end >= start).then_some(((end - start) * 1e9) as u64);
            stats.linear_gpu_ns += u128::from(stats.gpu_ns.unwrap_or_default());
            let head_kernels = std::mem::take(&mut stats.head_kernels);
            COMMAND_INTERVALS.with_borrow_mut(|intervals| {
                if let Some(intervals) = intervals {
                    intervals.push(CommandInterval {
                        start_ns: (start * 1e9) as u64,
                        end_ns: (end * 1e9) as u64,
                        completed: completed.is_ok(),
                        head_kernels,
                        device_completed: command.status() == MTLCommandBufferStatus::Completed,
                        issued_work,
                        kernels,
                    });
                }
            });
        }
        completed
    }
}

fn pipeline(
    device: &ProtocolObject<dyn MTLDevice>,
    library: &Library,
    name: &str,
) -> std::result::Result<Retained<Pipeline>, InitializationError> {
    let function = library
        .newFunctionWithName(&NSString::from_str(name))
        .ok_or_else(|| InitializationError(format!("Metal kernel missing: {name}")))?;
    device
        .newComputePipelineStateWithFunction_error(&function)
        .map_err(|error| InitializationError(format!("Metal pipeline {name}: {error:?}")))
}

fn compile_library(
    device: &ProtocolObject<dyn MTLDevice>,
    source: &str,
    account: Option<&(Meter, Placement)>,
) -> Result<Retained<Library>> {
    device
        .newLibraryWithSource_options_error(&NSString::from_str(source), None)
        .map_err(|error| {
            eprintln!("Metal library compilation: {error:?}");
            setup_error(account, Cause::Device, "Metal library compilation failed")
        })
}

fn compile_finish_library(
    device: &ProtocolObject<dyn MTLDevice>,
    source: &str,
    account: Option<&(Meter, Placement)>,
    finish: Finish,
) -> Result<Retained<Library>> {
    if finish != Finish::Guarded {
        return compile_library(device, source, account);
    }
    const PREFIX: &str = "#define NACRE_COUNT_FINISH 1\n";
    let len = PREFIX
        .len()
        .checked_add(source.len())
        .ok_or(Error::Allocation("Metal finish shader source"))?;
    let bytes = Amounts::default().with(ResourceKind::HostBytes, len as u128);
    let mut hold = account
        .map(|(meter, placement)| meter.reserve(bytes, Phase::Setup, *placement))
        .transpose()?;
    let mut combined = String::new();
    combined
        .try_reserve_exact(len)
        .map_err(|_| Error::Allocation("Metal finish shader source"))?;
    if let Some(hold) = &mut hold {
        hold.record_allocation(
            Amounts::default().with(ResourceKind::HostBytes, combined.capacity() as u128),
        )?;
    }
    combined.push_str(PREFIX);
    combined.push_str(source);
    compile_library(device, &combined, account)
}

fn compile_pipeline(
    device: &ProtocolObject<dyn MTLDevice>,
    library: &Library,
    name: &str,
    account: Option<&(Meter, Placement)>,
) -> Result<Retained<Pipeline>> {
    pipeline(device, library, name).map_err(|error| {
        eprintln!("{error}");
        setup_error(
            account,
            Cause::Device,
            "Metal pipeline initialization failed",
        )
    })
}

fn encoder(command: &Command, pipeline: &Pipeline) -> Result<Retained<Encoder>> {
    let encoder = command
        .computeCommandEncoder()
        .ok_or(Error::Projection("Metal compute encoder unavailable"))?;
    encoder.setComputePipelineState(pipeline);
    #[cfg(test)]
    if COMMAND_DISPATCHES.with_borrow(Option::is_some) {
        encoder.setLabel(pipeline.label().as_deref());
    }
    Ok(encoder)
}

// The caller matches buffer indices, element types, and lengths to the kernel.
unsafe fn bind(encoder: &Encoder, buffers: &[&ProtocolObject<dyn MTLBuffer>]) {
    for (index, buffer) in buffers.iter().enumerate() {
        // SAFETY: the caller establishes the buffer contract for this kernel.
        unsafe { encoder.setBuffer_offset_atIndex(Some(buffer), 0, index) };
    }
}

// The caller matches T's layout and index to the kernel's constant argument.
unsafe fn constant<T>(encoder: &Encoder, index: usize, value: &T) {
    // SAFETY: Metal copies the supplied bytes while this reference is valid.
    unsafe { encoder.setBytes_length_atIndex(NonNull::from(value).cast(), size_of::<T>(), index) };
}

fn dispatch(encoder: &Encoder, x: usize, y: usize, lanes: usize) {
    encoder.dispatchThreadgroups_threadsPerThreadgroup(
        MTLSize {
            width: x,
            height: y,
            depth: 1,
        },
        MTLSize {
            width: lanes,
            height: 1,
            depth: 1,
        },
    );
    #[cfg(test)]
    COMMAND_DISPATCHES.with_borrow_mut(|dispatches| {
        if let Some(dispatches) = dispatches {
            dispatches.push(KernelDispatch {
                name: encoder
                    .label()
                    .map_or_else(String::new, |label| label.to_string()),
                grid: [x, y, lanes],
                useful_and_issued: None,
            });
        }
    });
}

fn projection_outputs(data: &[[i32; 2]], rows: usize) -> Result<Vec<ProjectionOutput>> {
    let mut results = Vec::new();
    results
        .try_reserve_exact(data.len() / rows)
        .map_err(|_| Error::Allocation("Metal batch results"))?;
    for token in data.chunks_exact(rows) {
        let mut values = Vec::new();
        values
            .try_reserve_exact(rows)
            .map_err(|_| Error::Allocation("Metal result values"))?;
        let mut saturations = 0;
        for &[value, clamped] in token {
            if value.unsigned_abs() > ACTIVATION_MAX as u32
                || !(0..=1).contains(&clamped)
                || (clamped == 1 && value.unsigned_abs() != ACTIVATION_MAX as u32)
            {
                return Err(Error::Projection("invalid Metal output"));
            }
            values.push(value);
            saturations += clamped as u64;
        }
        results.push(ProjectionOutput {
            values,
            saturations,
        });
    }
    Ok(results)
}

#[cfg(test)]
pub(super) mod widths {
    use std::time::{Duration, Instant};

    use super::*;

    pub(crate) const STAGE_GROUPS: usize = 16;
    pub(crate) const SCRATCH_LIMIT: Error = Error::Allocation("Metal resident width scratch");
    const EMPTY_TRACE: [u64; 2] = [0, 1 << 62];
    const EMPTY_OUTPUT: [i32; 2] = [i32::MIN; 2];

    #[derive(Debug, PartialEq, Eq)]
    pub(crate) struct Scratch {
        pub(crate) bytes: usize,
        dots: usize,
        trace: usize,
        cells: usize,
    }

    impl Scratch {
        pub(crate) fn admit(cells: usize, groups: usize, available: usize) -> Result<Self> {
            let checked = || {
                let dots = cells.checked_mul(groups)?;
                let trace = cells.checked_mul(groups.div_ceil(STAGE_GROUPS).checked_add(1)?)?;
                let bytes = dots
                    .checked_mul(size_of::<i32>())?
                    .checked_add(trace.checked_mul(size_of::<[u64; 2]>())?)?
                    .checked_add(cells.checked_mul(size_of::<[i32; 2]>())?)?;
                (bytes <= available).then_some(Self {
                    bytes,
                    dots,
                    trace,
                    cells,
                })
            };
            checked().ok_or(SCRATCH_LIMIT)
        }
    }

    #[repr(C)]
    struct Params {
        projection: ProjectionParams,
        tokens: u32,
        padding: u32,
    }

    pub(crate) struct Kernels {
        dots: Retained<Pipeline>,
        finishes: [(Retained<Pipeline>, Retained<Pipeline>); 3],
        pub(crate) lanes: [usize; 3],
        pub(crate) threads: usize,
    }

    impl Kernels {
        pub(crate) fn new(device: &Device) -> std::result::Result<Self, InitializationError> {
            autoreleasepool(|_| {
                let source = NSString::from_str(concat!(
                    "#define NACRE_TEST_RESIDENT_WIDTHS 1\n",
                    shader!("projection.metal"),
                ));
                let library = device
                    .object
                    .newLibraryWithSource_options_error(&source, None)
                    .map_err(|error| {
                        InitializationError(format!("Metal width library compilation: {error:?}"))
                    })?;
                let dots = pipeline(&device.object, &library, "resident_width_dots")?;
                let load = |name| -> std::result::Result<_, InitializationError> {
                    Ok((
                        pipeline(&device.object, &library, name)?,
                        pipeline(&device.object, &library, &format!("{name}_trace"))?,
                    ))
                };
                let finishes = [
                    load("resident_width_wide")?,
                    load("resident_width_guarded")?,
                    load("resident_width_split")?,
                ];
                let lanes = finishes
                    .each_ref()
                    .map(|(timed, _)| timed.threadExecutionWidth());
                let mut threads = device.threads.min(dots.maxTotalThreadsPerThreadgroup());
                for (timed, traced) in &finishes {
                    threads = threads
                        .min(timed.maxTotalThreadsPerThreadgroup())
                        .min(traced.maxTotalThreadsPerThreadgroup());
                }
                if threads == 0 || lanes.contains(&0) {
                    return Err(InitializationError(
                        "Metal width threadgroup size is zero".into(),
                    ));
                }
                Ok(Self {
                    dots,
                    finishes,
                    lanes,
                    threads,
                })
            })
        }
    }

    impl Device {
        pub(crate) fn width_device_info(&self) -> String {
            autoreleasepool(|_| {
                format!(
                    "name={:?} architecture={:?} registry_id={:#x} unified_memory={} max_buffer_bytes={} working_set_bytes={}",
                    self.object.name().to_string(),
                    self.object.architecture().name().to_string(),
                    self.object.registryID(),
                    self.object.hasUnifiedMemory(),
                    self.max_buffer_bytes,
                    self.object.recommendedMaxWorkingSetSize(),
                )
            })
        }

        pub(crate) fn width_scratch_available(&self) -> usize {
            usize::try_from(self.object.recommendedMaxWorkingSetSize())
                .unwrap_or(usize::MAX)
                .saturating_sub(self.object.currentAllocatedSize())
        }

        pub(crate) fn check_width_buffer_limits(&self) {
            let limit = self.max_buffer_bytes.min(isize::MAX as usize);
            for count in [1, limit - 1, limit] {
                assert_eq!(self.buffer_bytes::<i8>(count), Ok(count));
            }
            for count in [0, limit + 1, usize::MAX] {
                assert_eq!(
                    self.buffer_bytes::<i8>(count),
                    Err(Error::Projection("Metal buffer size limit"))
                );
            }
            assert_eq!(
                self.buffer_bytes::<i32>(usize::MAX),
                Err(Error::Projection("Metal buffer size limit"))
            );
        }

        // The fixtures use exact packed payloads, including low bits that
        // cannot all be represented by binary32 model weights.
        pub(crate) fn upload_width_matrix(
            &self,
            layout: Layout,
            codes: &[i8],
            scales: &[u32],
            counts: &mut TransferCounts,
        ) -> Result<Matrix> {
            assert_eq!(codes.len(), layout.elements());
            assert_eq!(scales.len(), layout.elements() / layout.width);
            self.buffer_bytes::<i8>(codes.len())?;
            self.buffer_bytes::<u32>(scales.len())?;
            let mut buffer = Buffer::new(self, scales.len())?;
            let mut weight_codes = Buffer::new(self, codes.len())?;
            buffer.upload(scales, counts)?;
            weight_codes.upload(codes, counts)?;
            Ok(Matrix {
                codes: weight_codes,
                scales: buffer,
                layout,
                finish: self.finish,
                device: self.object.clone(),
            })
        }
    }

    pub(crate) struct Resident<'a> {
        device: &'a Device,
        kernels: &'a Kernels,
        view: Projection<'a>,
        inputs: &'a Inputs,
        params: Params,
        dots: Buffer<i32>,
        output: Buffer<[i32; 2]>,
        trace: Buffer<[u64; 2]>,
    }

    pub(crate) struct Timing {
        pub(crate) sync: Duration,
        pub(crate) verified: Duration,
    }

    impl<'a> Resident<'a> {
        pub(crate) fn new(
            device: &'a Device,
            kernels: &'a Kernels,
            view: Projection<'a>,
            inputs: &'a Inputs,
            available: usize,
        ) -> Result<Self> {
            device.check_projection(view, inputs)?;
            let cells = view.rows.checked_mul(inputs.tokens).ok_or(SCRATCH_LIMIT)?;
            let scratch = Scratch::admit(cells, inputs.columns / inputs.width, available)?;
            device.buffer_bytes::<i32>(scratch.dots)?;
            device.buffer_bytes::<[i32; 2]>(scratch.cells)?;
            device.buffer_bytes::<[u64; 2]>(scratch.trace)?;
            Ok(Self {
                device,
                kernels,
                view,
                inputs,
                params: Params {
                    projection: view.params(0),
                    tokens: inputs.tokens as u32,
                    padding: 0,
                },
                dots: Buffer::new(device, scratch.dots)?,
                output: Buffer::new(device, scratch.cells)?,
                trace: Buffer::new(device, scratch.trace)?,
            })
        }

        pub(crate) fn prepare_dots(
            &mut self,
            stats: &mut Submission,
            verify: impl FnOnce(&[i32]),
        ) -> Result<Timing> {
            self.dots.poison(i32::MIN, &mut stats.transfers);
            let started = Instant::now();
            autoreleasepool(|_| {
                self.device.submit(stats, |command| {
                    let encoder = encoder(command, &self.kernels.dots)?;
                    // SAFETY: Resident::new checked the dimensions and scratch
                    // lengths. All objects live through synchronous completion.
                    unsafe {
                        bind(
                            &encoder,
                            &[
                                &self.view.matrix.codes.object,
                                &self.inputs.codes.object,
                                &self.dots.object,
                            ],
                        );
                        constant(&encoder, 3, &self.params);
                    }
                    self.dispatch(&encoder);
                    encoder.endEncoding();
                    Ok(())
                })
            })?;
            let sync = started.elapsed();
            // SAFETY: the initialized shared buffer has no pending writers.
            verify(unsafe { self.dots.read(&mut stats.transfers) });
            Ok(Timing {
                sync,
                verified: started.elapsed(),
            })
        }

        pub(crate) fn upload_dots(
            &mut self,
            dots: &[i32],
            counts: &mut TransferCounts,
        ) -> Result<()> {
            assert_eq!(dots.len(), self.dots.len);
            self.dots.upload(dots, counts)
        }

        pub(crate) fn run(
            &mut self,
            variant: usize,
            traced: bool,
            reset: &mut TransferCounts,
            stats: &mut Submission,
            verify: impl FnOnce(&[[i32; 2]], Option<&[[u64; 2]]>),
        ) -> Result<Timing> {
            self.output.poison(EMPTY_OUTPUT, reset);
            if traced {
                self.trace.poison(EMPTY_TRACE, reset);
            }
            let (timed, trace) = &self.kernels.finishes[variant];
            let started = Instant::now();
            autoreleasepool(|_| {
                self.device.submit(stats, |command| {
                    let encoder = encoder(command, if traced { trace } else { timed })?;
                    // SAFETY: dimensions and allocations were checked in new.
                    // The kernels only read resident inputs and the matched trace
                    // pipeline writes only when a trace buffer is bound.
                    unsafe {
                        bind(
                            &encoder,
                            &[
                                &self.dots.object,
                                &self.inputs.scales.object,
                                &self.view.matrix.scales.object,
                                &self.output.object,
                            ],
                        );
                        constant(&encoder, 4, &self.params);
                        if traced {
                            encoder.setBuffer_offset_atIndex(Some(&self.trace.object), 0, 5);
                        }
                    }
                    self.dispatch(&encoder);
                    encoder.endEncoding();
                    Ok(())
                })
            })?;
            let sync = started.elapsed();
            assert_eq!(stats.transfers, TransferCounts::default());
            // SAFETY: both shared scratch buffers were initialized before the
            // launch and the command has completed with no pending writers.
            let output = unsafe { self.output.read(&mut stats.transfers) };
            let trace = traced.then(|| unsafe { self.trace.read(&mut stats.transfers) });
            verify(output, trace);
            Ok(Timing {
                sync,
                verified: started.elapsed(),
            })
        }

        fn dispatch(&self, encoder: &Encoder) {
            let threads = self.kernels.threads;
            dispatch(
                encoder,
                self.view.rows.div_ceil(threads),
                self.inputs.tokens,
                threads,
            );
        }
    }
}
