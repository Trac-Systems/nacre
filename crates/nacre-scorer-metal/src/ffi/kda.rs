use std::ops::Range;

use super::{
    Device,
    nonlinear::{self, KdaRole},
    packing::{RawRows, RawView},
};
use nacre_scorer::{Error, Result};

use super::{
    Amounts, Buffer, Cause, Phase, Pipeline, ResourceKind, Retained, Submission, autoreleasepool,
    bind, command_demand, compile_library, compile_pipeline, constant, dispatch, encoder,
    setup_call,
};
use nacre_scorer::{arithmetic::ACTIVATION_MAX, kda::Step};

/// Consecutive KDA rows, each laid out as heads by per-head channels.
pub(super) struct KdaRows<'a> {
    pub(super) values: RawView<'a>,
    pub(super) channels: usize,
}

impl<'a> KdaRows<'a> {
    pub(super) fn new(
        device: &Device,
        raw: &'a RawRows,
        tokens: Range<usize>,
        heads: usize,
        channels: usize,
    ) -> Result<Self> {
        let columns = heads
            .checked_mul(channels)
            .ok_or(Error::Shape("Metal KDA row extent"))?;
        Ok(Self {
            values: raw.view(device, tokens, columns)?,
            channels,
        })
    }
}

const COLUMN: &str = "advance_kda_column";
const TRACE: &str = "trace_kda_column";
const SHADER: &str = concat!(shader!("projection.metal"), shader!("kda.metal"));
#[cfg(test)]
const TRACE_SHADER: &str = concat!(
    "#define NACRE_TEST_KDA_COLUMN\n",
    shader!("projection.metal"),
    shader!("kda.metal")
);
/// The trace kernels are test-only; outside tests a trace request finds no
/// such pipeline.
#[cfg(not(test))]
const TRACE_SHADER: &str = SHADER;

/// Opt-in pipeline owned by the worker that created it.
pub(super) struct ColumnKernel<'a> {
    device: &'a Device,
    pipeline: Retained<Pipeline>,
    trace: bool,
    label: Retained<super::NSString>,
}

impl<'a> ColumnKernel<'a> {
    pub(super) fn new(device: &'a Device) -> Result<Self> {
        Self::compile(device, false)
    }

    fn compile(device: &'a Device, trace: bool) -> Result<Self> {
        autoreleasepool(|_| {
            let mut hold = device.reserve(
                Amounts::default().with(ResourceKind::SetupCalls, 2),
                Phase::Setup,
            )?;
            let (source, name) = if trace {
                (TRACE_SHADER, TRACE)
            } else {
                (SHADER, COLUMN)
            };
            let account = device.account.as_ref();
            let library = setup_call(&mut hold, || {
                compile_library(&device.object, source, account)
            })?;
            let pipeline = setup_call(&mut hold, || {
                compile_pipeline(&device.object, &library, name, account)
            })?;
            Ok(Self {
                device,
                pipeline,
                trace,
                label: super::NSString::from_str(name),
            })
        })
    }

    pub(super) fn prepare(&self, width: usize) -> Result<ColumnBuffers<'_>> {
        let geometry = Geometry::new(width)?;
        let device = self.device;
        device.buffer_bytes::<i64>(width)?;
        if self.trace {
            device.buffer_bytes::<[i64; 4]>(width + 1)?;
        }
        Ok(ColumnBuffers {
            kernel: self,
            geometry,
            old: Buffer::new(device, width)?,
            decay: Buffer::new(device, width)?,
            key: Buffer::new(device, width)?,
            query: Buffer::new(device, width)?,
            next: Buffer::new(device, width)?,
            status: Buffer::new(device, 1)?,
            trace: self
                .trace
                .then(|| Buffer::new(device, width + 1))
                .transpose()?,
        })
    }
}

#[derive(Clone, Copy)]
struct Geometry(u32);

impl Geometry {
    fn new(width: usize) -> Result<Self> {
        if width != 8 && (width < 64 || !width.is_multiple_of(64)) {
            return Err(Error::Shape("Metal KDA column width"));
        }
        // Same protocol axis range as HeadState.
        Ok(Self(
            u32::try_from(width).map_err(|_| Error::Shape("Metal KDA column width"))?,
        ))
    }

    fn state_bytes(self) -> u128 {
        u128::from(self.0) * size_of::<i64>() as u128
    }

    fn upload_demand(self) -> Amounts {
        Amounts::default()
            .with(ResourceKind::UploadCalls, 4)
            .with(ResourceKind::UploadBytes, 4 * self.state_bytes())
    }

    fn run_demand(self, traced: bool) -> (u128, Amounts) {
        // One decay, memory, update and read term per row, plus rounding
        // memory and delta and finishing the read. A single thread issues
        // exactly the useful shape, with no padded rows or columns.
        let work = 4 * u128::from(self.0) + 3;
        let trace_bytes = if traced {
            (u128::from(self.0) + 1) * size_of::<[i64; 4]>() as u128
        } else {
            0
        };
        let demand = command_demand(work)
            .with(ResourceKind::DownloadCalls, 2 + u128::from(traced))
            .with(
                ResourceKind::DownloadBytes,
                self.state_bytes() + size_of::<[i32; 2]>() as u128 + trace_bytes,
            );
        (work, demand)
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Params {
    width: u32,
    value: i32,
    beta: u32,
    fail_last_cell: u32,
}

pub(super) struct ColumnBuffers<'a> {
    kernel: &'a ColumnKernel<'a>,
    geometry: Geometry,
    old: Buffer<i64>,
    decay: Buffer<i64>,
    key: Buffer<i64>,
    query: Buffer<i64>,
    next: Buffer<i64>,
    status: Buffer<[i32; 2]>,
    trace: Option<Buffer<[i64; 4]>>,
}

impl<'device> ColumnBuffers<'device> {
    /// Slice of old S in key-row order and the full validated head inputs.
    pub(super) fn upload(
        &mut self,
        old: &[i64],
        step: &Step<'_>,
        column: usize,
        stats: &mut Submission,
    ) -> Result<LoadedColumn<'_, 'device>> {
        let width = self.geometry.0;
        if old.len() != width as usize || column >= width as usize {
            return Err(Error::Shape("Metal KDA column inputs"));
        }
        step.validate(width as usize)?;
        let mut hold = self
            .kernel
            .device
            .reserve(self.geometry.upload_demand(), Phase::Forward)?;
        for (buffer, source) in [
            (&mut self.old, old),
            (&mut self.decay, step.decay.as_slice()),
            (&mut self.key, step.normalized.key.as_slice()),
            (&mut self.query, step.normalized.query.as_slice()),
        ] {
            buffer.upload_metered(0, source, &mut stats.transfers, &mut hold)?;
        }
        Ok(LoadedColumn {
            buffers: self,
            params: Params {
                width,
                value: step.value[column],
                beta: step.beta,
                fail_last_cell: 0,
            },
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ColumnRead {
    pub(super) value: i32,
    pub(super) clamped: bool,
}

fn decode([value, status]: [i32; 2]) -> Result<ColumnRead> {
    let failure = match status {
        0 | 1
            if value.unsigned_abs() <= ACTIVATION_MAX as u32
                && (status == 0 || value.unsigned_abs() == ACTIVATION_MAX as u32) =>
        {
            return Ok(ColumnRead {
                value,
                clamped: status == 1,
            });
        }
        -1 => "Metal KDA decay overflow",
        -2 => "Metal KDA memory overflow",
        -3 => "Metal KDA delta overflow",
        -4 => "Metal KDA state overflow",
        -5 => "injected Metal KDA last cell failure",
        _ => "invalid Metal KDA column output",
    };
    Err(Error::Projection(failure))
}

pub(super) struct LoadedColumn<'a, 'device> {
    buffers: &'a mut ColumnBuffers<'device>,
    params: Params,
}

impl LoadedColumn<'_, '_> {
    /// The caller's next state remains intact on every failure, including
    /// a failed wait after the kernel has already written its scratch.
    pub(super) fn advance(&self, next: &mut [i64], stats: &mut Submission) -> Result<ColumnRead> {
        self.run(next, None, stats)
    }

    fn run(
        &self,
        next: &mut [i64],
        trace: Option<&mut [[i64; 4]]>,
        stats: &mut Submission,
    ) -> Result<ColumnRead> {
        let b = &self.buffers;
        if next.len() != b.next.len
            || trace.as_ref().map(|x| x.len()) != b.trace.as_ref().map(|x| x.len)
        {
            return Err(Error::Shape("Metal KDA column results"));
        }
        let device = b.kernel.device;
        let (work, demand) = b.geometry.run_demand(trace.is_some());
        let mut hold = device.reserve(demand, Phase::Forward)?;
        for plane in [&b.old, &b.decay, &b.key, &b.query, &b.next] {
            plane.record_reuse()?;
        }
        b.status.record_reuse()?;
        if let Some(trace) = &b.trace {
            trace.record_reuse()?;
        }
        autoreleasepool(|_| {
            device.submit_metered(stats, &mut hold, work, |command, _stats| {
                use objc2_metal::{MTLCommandEncoder, MTLComputeCommandEncoder};
                let enc = encoder(command, &b.kernel.pipeline)?;
                enc.setLabel(Some(&b.kernel.label));
                // SAFETY: prepare allocates six disjoint shared buffers of
                // the Metal argument types and exact lengths. upload checks
                // the four input slices and initializes every input cell.
                // The optional trace has width + 1 long4 records. Params
                // matches KdaColumn and Metal copies it during encoding.
                unsafe {
                    bind(
                        &enc,
                        &[
                            &b.old.object,
                            &b.decay.object,
                            &b.key.object,
                            &b.query.object,
                            &b.next.object,
                            &b.status.object,
                        ],
                    );
                    constant(&enc, 6, &self.params);
                    if let Some(trace) = &b.trace {
                        enc.setBuffer_offset_atIndex(Some(&trace.object), 0, 7);
                    }
                }
                dispatch(&enc, 1, 1, 1);
                enc.endEncoding();
                Ok(())
            })?;
            // SAFETY: a successful wait drains the sole writer and the
            // kernel writes status on every path. Success status guarantees
            // that it initialized the complete next state and optional trace.
            let read =
                decode(unsafe { b.status.read_metered(&mut stats.transfers, &mut hold)? }[0])?;
            let state = unsafe { b.next.read_metered(&mut stats.transfers, &mut hold)? };
            let trace_values = b
                .trace
                .as_ref()
                .map(|trace| {
                    // SAFETY: the successful synchronized trace dispatch initialized each row.
                    unsafe { trace.read_metered(&mut stats.transfers, &mut hold) }
                })
                .transpose()?;
            if let Some((meter, placement)) = &device.account {
                meter.cancellation().check(Phase::Forward, *placement)?;
            }
            if let (Some(dst), Some(src)) = (trace, trace_values) {
                dst.copy_from_slice(src);
            }
            next.copy_from_slice(state);
            Ok(read)
        })
    }
}

const SEQUENCE: &str = "advance_kda_sequence";
const RESIDENT_SEQUENCE: &str = "advance_resident_kda_sequence";
const SEQUENCE_TRACE: &str = "trace_kda_sequence";

/// Opt-in ordered recurrence. All state belongs to this worker and its queue.
pub(super) struct SequenceKernel<'a> {
    device: &'a Device,
    pipeline: Retained<Pipeline>,
    label: Retained<super::NSString>,
    lanes: usize,
    lane_limit: usize,
    local_limit: usize,
    traced: bool,
    resident: bool,
}

/// One committed position and two disjoint state banks for one sequence/layer.
/// Each bank is head-major, then key row by value column, as in HeadState.
pub(super) struct SequenceState<'a> {
    device: &'a Device,
    key: (usize, usize),
    position: usize,
    width: u32,
    heads: u32,
    accepted: Buffer<i64>,
    pending: Buffer<i64>,
}

impl SequenceState<'_> {
    #[cfg(test)]
    pub(super) fn poison_pending(&mut self, copies: &mut super::TransferCounts) {
        self.pending.poison(i64::MIN, copies);
    }

    pub(super) fn position(&self) -> usize {
        self.position
    }

    pub(super) fn sequence(&self) -> usize {
        self.key.0
    }

    /// Download the accepted boundary for an explicit handoff or CPU replay.
    pub(super) fn checkpoint(&self, out: &mut [i64], stats: &mut Submission) -> Result<usize> {
        if out.len() != self.accepted.len {
            return Err(Error::Shape("Metal KDA checkpoint dimensions"));
        }
        let demand = Amounts::default()
            .with(ResourceKind::DownloadCalls, 1)
            .with(ResourceKind::DownloadBytes, size_of_val(out) as u128);
        let mut hold = self.device.reserve(demand, Phase::Forward)?;
        // SAFETY: this bank was initialized by upload or a checked command.
        // All submissions are synchronous and advance needs exclusive access.
        let accepted = unsafe {
            self.accepted
                .read_metered(&mut stats.transfers, &mut hold)?
        };
        out.copy_from_slice(accepted);
        Ok(self.position)
    }
}

/// A contiguous run in absolute time. Steps and reads are position-major,
/// then head-major. The optional test trace adds a full matrix per step/head.
pub(super) struct SequenceRun<'a, 'device> {
    pub(super) state: &'a mut SequenceState<'device>,
    pub(super) start: usize,
    pub(super) steps: &'a [Step<'a>],
    pub(super) reads: &'a mut [ColumnRead],
    pub(super) history: Option<&'a mut [i64]>,
}

/// Resident inputs are still in their producing kernels' checked layouts.
pub(super) struct ResidentSequenceRun<'state, 'input, 'device> {
    pub(super) state: &'state mut SequenceState<'device>,
    pub(super) taps: &'input TapOutput<'device>,
    pub(super) key: &'input nonlinear::Output,
    pub(super) query: &'input nonlinear::Output,
    pub(super) forget: &'input nonlinear::Output,
}

pub(super) struct PendingSequence<'a, 'device> {
    state: &'a mut SequenceState<'device>,
    end: usize,
    pub(super) reads: Buffer<[i32; 2]>,
    status: Buffer<i32>,
}

pub(super) struct ReadySequence<'a, 'device> {
    state: &'a mut SequenceState<'device>,
    end: usize,
}

impl<'a, 'device> PendingSequence<'a, 'device> {
    pub(super) fn check(self, stats: &mut Submission) -> Result<ReadySequence<'a, 'device>> {
        let device = self.state.device;
        // SAFETY: every lane wrote its terminal status before the shared
        // buffer returned from the synchronous recurrence submission.
        let statuses = unsafe { device.download_shared(&self.status, stats)? };
        if statuses.iter().any(|&status| status != 0) {
            return Err(device.resource(
                Phase::Completion,
                ResourceKind::Work,
                Cause::Device,
                1,
                0,
            ));
        }
        Ok(ReadySequence {
            state: self.state,
            end: self.end,
        })
    }
}

impl ReadySequence<'_, '_> {
    pub(super) fn publish(self) {
        std::mem::swap(&mut self.state.accepted, &mut self.state.pending);
        self.state.position = self.end;
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct SequenceTraffic {
    pub(super) launches: usize,
    pub(super) useful_columns: u128,
    pub(super) issued_lanes: u128,
    pub(super) state_loads: u128,
    pub(super) state_stores: u128,
    pub(super) spill_loads: u128,
    pub(super) spill_stores: u128,
    #[cfg(test)]
    allocation_ns: u128,
    #[cfg(test)]
    packing_ns: u128,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SequenceParams {
    width: u32,
    steps: u32,
    heads: u32,
    lanes: u32,
    local_state: u32,
    fail_last_cell: u32,
    value_start: u64,
}

struct SequenceLayout {
    params: SequenceParams,
    groups: usize,
    local_bytes: usize,
    inputs: usize,
    reads: usize,
    status: usize,
    history: usize,
    end: usize,
}

impl SequenceLayout {
    fn new(run: &SequenceRun<'_, '_>, kernel: &SequenceKernel<'_>) -> Result<Self> {
        let state = &run.state;
        let width = state.width as usize;
        let heads = state.heads as usize;
        let steps = run.steps.len() / heads;
        if steps == 0 || !run.steps.len().is_multiple_of(heads) {
            return Err(Error::Shape("Metal KDA sequence steps"));
        }
        if !std::ptr::eq(state.device, kernel.device) || run.start != state.position {
            return Err(Error::Shape("Metal KDA sequence boundary"));
        }
        let overflow = |kind| {
            kernel.device.resource(
                Phase::Forward,
                kind,
                Cause::SizeOverflow,
                u128::MAX,
                usize::MAX as u128,
            )
        };
        let end = run
            .start
            .checked_add(steps)
            .ok_or_else(|| overflow(ResourceKind::Work))?;
        let buffer_overflow = || overflow(ResourceKind::DeviceBytes);
        let (inputs, reads, history) =
            Self::counts(width, run.steps.len(), kernel.traced).ok_or_else(buffer_overflow)?;
        if run.reads.len() != reads
            || run.history.as_ref().map(|trace| trace.len()) != kernel.traced.then_some(history)
        {
            return Err(Error::Shape("Metal KDA sequence results"));
        }
        let status = width * heads; // Fits because the state banks were sized first.
        kernel.device.buffer_bytes::<i32>(inputs)?;
        kernel.device.buffer_bytes::<[i32; 2]>(reads)?;
        kernel.device.buffer_bytes::<i32>(status)?;
        if kernel.traced {
            kernel.device.buffer_bytes::<i64>(history)?;
        }
        let account = kernel.device.account.as_ref();
        for step in run.steps {
            if let Some((meter, placement)) = account {
                meter.cancellation().check(Phase::Forward, *placement)?;
            }
            step.validate(width)?;
        }
        let (lanes, local_bytes, local_state) = kernel.tile(width)?;
        Ok(Self {
            params: SequenceParams {
                width: state.width,
                heads: state.heads,
                steps: u32::try_from(steps).map_err(|_| overflow(ResourceKind::Work))?,
                lanes: lanes as u32,
                local_state: u32::from(local_state),
                fail_last_cell: 0,
                value_start: 0,
            },
            groups: width.div_ceil(lanes),
            local_bytes,
            inputs,
            reads,
            status,
            history,
            end,
        })
    }

    fn counts(width: usize, steps_heads: usize, traced: bool) -> Option<(usize, usize, usize)> {
        let inputs = width
            .checked_mul(4)?
            .checked_add(1)?
            .checked_mul(steps_heads)?;
        let reads = width.checked_mul(steps_heads)?;
        let history = if traced { reads.checked_mul(width)? } else { 0 };
        Some((inputs, reads, history))
    }

    fn work(&self) -> u128 {
        self.reads as u128 * (4 * u128::from(self.params.width) + 3)
    }

    fn record_traffic(&self, traffic: &mut SequenceTraffic) {
        let cells = self.status as u128 * u128::from(self.params.width);
        traffic.launches += 1;
        traffic.useful_columns += self.status as u128;
        traffic.issued_lanes +=
            self.groups as u128 * u128::from(self.params.lanes) * u128::from(self.params.heads);
        traffic.state_loads += cells;
        traffic.state_stores += cells;
        if self.params.local_state == 0 {
            let steps = u128::from(self.params.steps);
            // Every step writes and rereads the decayed matrix. Intermediate
            // updated states are stored and reloaded before the next step.
            let spill = cells * (2 * steps - 1);
            traffic.spill_loads += spill;
            traffic.spill_stores += spill;
        }
    }
}

const TAP_ENTRY: &str = "advance_kda_taps";
const TAP_TRACE_ENTRY: &str = "trace_kda_taps";
const TAP_SOURCE: &str = concat!(
    shader!("projection.metal"),
    shader!("nonlinear.metal"),
    shader!("taps.metal")
);

#[repr(C)]
#[derive(Clone, Copy)]
struct TapWeight {
    codes: [i8; 4],
    scale: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TapTrace {
    peak: i32,
    codes: [i32; 4],
    dot: i32,
    rounded: i32,
    clamped: u32,
}

pub(super) struct TapKernel<'device> {
    device: &'device Device,
    pipeline: Retained<Pipeline>,
    label: Retained<super::NSString>,
    coefficients: Buffer<u64>,
    lanes: usize,
    traced: bool,
    #[cfg(test)]
    audit: bool,
}

impl<'device> TapKernel<'device> {
    pub(super) fn new(device: &'device Device, copies: &mut super::TransferCounts) -> Result<Self> {
        Self::compile(device, false, copies)
    }

    fn compile(
        device: &'device Device,
        traced: bool,
        copies: &mut super::TransferCounts,
    ) -> Result<Self> {
        use nacre_scorer::nonlinear::{EXP_C, LN2};
        use objc2_metal::{MTLComputePipelineState, MTLDevice};
        autoreleasepool(|_| {
            let mut hold = device.reserve(
                Amounts::default().with(ResourceKind::SetupCalls, 2),
                Phase::Setup,
            )?;
            let entry = if traced { TAP_TRACE_ENTRY } else { TAP_ENTRY };
            let account = device.account.as_ref();
            let library = setup_call(&mut hold, || {
                compile_library(&device.object, TAP_SOURCE, account)
            })?;
            let pipeline = setup_call(&mut hold, || {
                compile_pipeline(&device.object, &library, entry, account)
            })?;
            let lanes = pipeline
                .threadExecutionWidth()
                .min(pipeline.maxTotalThreadsPerThreadgroup())
                .min(device.object.maxThreadsPerThreadgroup().width);
            if lanes == 0 {
                return Err(device.resource(
                    Phase::Setup,
                    ResourceKind::Work,
                    Cause::Measurement,
                    1,
                    0,
                ));
            }
            // Use M-S's polynomial for the full activation domain. No
            // activation table or intermediate host input is needed.
            let constants: [u64; 14] =
                std::array::from_fn(|i| if i == 0 { LN2 } else { EXP_C[i - 1] });
            let mut coefficients = Buffer::allocate(device, constants.len(), true, Phase::Setup)?;
            device.upload_weight_block(&mut coefficients, 0, &constants, copies)?;
            Ok(Self {
                device,
                pipeline,
                label: super::NSString::from_str(entry),
                coefficients,
                lanes,
                traced,
                #[cfg(test)]
                audit: traced,
            })
        })
    }

    fn shared_outputs(&self) -> bool {
        #[cfg(test)]
        {
            self.audit
        }
        #[cfg(not(test))]
        {
            false
        }
    }

    /// Bind the three weight views as one immutable layer snapshot.
    pub(super) fn layer(
        &self,
        id: usize,
        branches: [crate::ProjectionWeights<'_>; 3],
        copies: &mut super::TransferCounts,
    ) -> Result<TapLayer<'_, 'device>> {
        let width = branches[0].rows;
        let model = branches[0].model_hash();
        if width == 0
            || width > u32::MAX as usize
            || branches.iter().any(|w| {
                w.rows != width || w.columns != 4 || w.group_width() != 4 || w.model_hash() != model
            })
        {
            return Err(Error::Shape("Metal QKV tap weights"));
        }
        let count = width * branches.len();
        let device = self.device;
        let bytes = device.buffer_bytes::<TapWeight>(count)? as u128;
        let storage = device
            .reserve(
                Amounts::default().with(ResourceKind::HostBytes, bytes),
                Phase::Setup,
            )?
            .map(std::sync::Mutex::new);
        let alloc = storage
            .as_ref()
            .map(|hold| nacre_scorer::allowance::HostAllocations::new(hold, false))
            .unwrap_or_default();
        let (mut packed, _packing) = alloc.vector(count)?;
        for w in branches {
            for row in 0..width {
                if let Some((meter, placement)) = &device.account {
                    meter.cancellation().check(Phase::Setup, *placement)?;
                }
                let mut segments = w.row_segments(row)?;
                let segment = segments
                    .next()
                    .ok_or(Error::Shape("Metal tap weight group"))?;
                let (Ok(codes), &[scale]) = (segment.codes.try_into(), segment.scales) else {
                    return Err(Error::Shape("Metal tap weight group"));
                };
                if segments.next().is_some() {
                    return Err(Error::Shape("Metal tap weight segments"));
                }
                packed.push(TapWeight { codes, scale });
            }
        }
        let mut weights = Buffer::allocate(device, count, true, Phase::Setup)?;
        device.upload_weight_block(&mut weights, 0, &packed, copies)?;
        Ok(TapLayer {
            kernel: self,
            id,
            width,
            weights,
        })
    }
}

/// A checked resident Q, K, or V row range. Device identity follows the
/// range so foreign queues cannot hand an input to the tap encoder.
pub(super) struct TapRows<'a> {
    device: &'a Device,
    width: usize,
    values: RawView<'a>,
}

impl<'a> TapRows<'a> {
    pub(super) fn view(self, device: &Device) -> Result<RawView<'a>> {
        device.check_input_queue(&self.device.queue)?;
        Ok(self.values)
    }

    pub(super) fn new(
        device: &'a Device,
        raw: &'a RawRows,
        range: Range<usize>,
        width: usize,
    ) -> Result<Self> {
        Ok(Self {
            device,
            width,
            values: raw.view(device, range, width)?,
        })
    }
}

pub(super) struct TapLayer<'kernel, 'device> {
    kernel: &'kernel TapKernel<'device>,
    id: usize,
    width: usize,
    weights: Buffer<TapWeight>,
}

pub(super) struct TapHistory<'layer> {
    weights: &'layer Buffer<TapWeight>,
    sequence: usize,
    position: usize,
    accepted: Buffer<i32>,
    pending: Buffer<i32>,
}

pub(super) struct TapRun<'a, 'layer> {
    pub(super) history: &'a mut TapHistory<'layer>,
    pub(super) start: usize,
    pub(super) inputs: [TapRows<'a>; 3],
}

pub(super) struct PendingTap<'state, 'layer> {
    history: &'state mut TapHistory<'layer>,
    end: usize,
}

impl PendingTap<'_, '_> {
    pub(super) fn publish(self) {
        std::mem::swap(&mut self.history.accepted, &mut self.history.pending);
        self.history.position = self.end;
    }
}

pub(super) struct TapOutput<'device> {
    pub(super) key: (usize, usize),
    pub(super) start: usize,
    device: &'device Device,
    width: usize,
    steps: usize,
    values: Buffer<i32>,
    clamps: Buffer<u32>,
    trace: Option<Buffer<TapTrace>>,
    fault: Option<Buffer<u32>>,
}

#[cfg(test)]
impl TapHistory<'_> {
    pub(super) fn poison_pending(&mut self, copies: &mut super::TransferCounts) {
        self.pending.poison(i32::MIN, copies);
    }
}

impl TapOutput<'_> {
    #[cfg(test)]
    pub(super) fn values(&self) -> &Buffer<i32> {
        &self.values
    }

    pub(super) fn branch(&self, branch: usize) -> Result<TapRows<'_>> {
        if branch >= 3 {
            return Err(Error::Shape("Metal tap branch index"));
        }
        let count = self.width * self.steps;
        let start = branch * count;
        Ok(TapRows {
            device: self.device,
            width: self.width,
            values: RawView {
                buffer: &self.values,
                elements: start..start + count,
            },
        })
    }

    /// Branch-major, then absolute position within the run, then channel.
    pub(super) fn clamps(&self) -> &Buffer<u32> {
        &self.clamps
    }
}

#[cfg(test)]
impl TapOutput<'_> {
    fn poison(&mut self, copies: &mut super::TransferCounts) {
        self.values.poison(i32::MIN, copies);
        self.clamps.poison(u32::MAX, copies);
        if let Some(fault) = &mut self.fault {
            fault.poison(u32::MAX, copies);
        }
        if let Some(trace) = &mut self.trace {
            trace.poison(
                TapTrace {
                    peak: i32::MIN,
                    codes: [i32::MIN; 4],
                    dot: i32::MIN,
                    rounded: i32::MIN,
                    clamped: u32::MAX,
                },
                copies,
            );
        }
    }
}

#[repr(C)]
struct TapParams {
    start: [u64; 3],
    width: u64,
    steps: u64,
    pitch: u64,
    lanes: u32,
    reset: u32,
}

struct TapLayout {
    params: TapParams,
    cells: usize,
    height: usize,
    end: usize,
}

impl TapLayout {
    fn new(
        device: &Device,
        width: usize,
        steps: usize,
        lanes: usize,
        start: usize,
    ) -> Result<Self> {
        let overflow = |kind| {
            device.resource(
                Phase::Forward,
                kind,
                Cause::SizeOverflow,
                u128::MAX,
                usize::MAX as u128,
            )
        };
        if width == 0 || width > u32::MAX as usize || steps == 0 || lanes == 0 {
            return Err(Error::Shape("Metal tap launch shape"));
        }
        let channels = width * 3;
        let cells = channels
            .checked_mul(steps)
            .ok_or_else(|| overflow(ResourceKind::DeviceBytes))?;
        let end = start
            .checked_add(steps)
            .ok_or_else(|| overflow(ResourceKind::Work))?;
        if end > nacre_scorer::T {
            return Err(Error::Shape("Metal tap positions exceed scorer context"));
        }
        device.buffer_bytes::<i32>(cells)?;
        let groups = channels.div_ceil(lanes);
        // Group coordinates are uint. The second grid dimension extends the
        // channel range without wrapping the coordinates of a tail group.
        let pitch = groups.min(u32::MAX as usize);
        Ok(Self {
            params: TapParams {
                start: [0; 3],
                width: width as u64,
                steps: steps as u64,
                pitch: pitch as u64,
                lanes: lanes as u32,
                reset: u32::from(start == 0),
            },
            cells,
            height: groups.div_ceil(pitch),
            end,
        })
    }

    fn issued_cells(&self) -> u128 {
        u128::from(self.params.pitch)
            * self.height as u128
            * u128::from(self.params.lanes)
            * u128::from(self.params.steps)
    }

    fn work(&self) -> u128 {
        // Four packing terms, four dot terms and the M-S bound of 13
        // gate units per issued lane and sample, including grid padding.
        self.issued_cells() * (4 + 4 + 13)
    }
}

#[derive(Debug, Default)]
pub(super) struct TapTraffic {
    pub(super) launches: usize,
    pub(super) useful_terms: u128,
    pub(super) issued_terms: u128,
    pub(super) metered_work: u128,
    pub(super) history_loads: u128,
    pub(super) history_stores: u128,
}

impl<'device> TapLayer<'_, 'device> {
    pub(super) fn history(&self, sequence: usize) -> Result<TapHistory<'_>> {
        let device = self.kernel.device;
        let count = self.weights.len * 3;
        // The first slab never reads the old bank. It supplies the three
        // causal zeroes in registers and writes a completely initialized bank.
        Ok(TapHistory {
            weights: &self.weights,
            sequence,
            position: 0,
            accepted: Buffer::allocate(device, count, true, Phase::Setup)?,
            pending: Buffer::allocate(device, count, true, Phase::Setup)?,
        })
    }

    /// Read the committed projected inputs for an explicitly selected CPU
    /// replay. Unstarted histories are implicit zeroes and require no copy.
    pub(super) fn checkpoint(
        &self,
        history: &TapHistory<'_>,
        out: &mut [i32],
        stats: &mut Submission,
    ) -> Result<usize> {
        if !std::ptr::eq(history.weights, &self.weights) || out.len() != history.accepted.len {
            return Err(Error::Shape("Metal tap checkpoint"));
        }
        if history.position == 0 {
            out.fill(0);
        } else {
            let demand = Amounts::default()
                .with(ResourceKind::DownloadCalls, 1)
                .with(ResourceKind::DownloadBytes, size_of_val(out) as u128);
            let mut hold = self.kernel.device.reserve(demand, Phase::Forward)?;
            // SAFETY: the accepted bank is shared, initialized on commit and
            // has no outstanding writers. This borrow excludes slab advance.
            let accepted = unsafe {
                history
                    .accepted
                    .read_metered(&mut stats.transfers, &mut hold)?
            };
            out.copy_from_slice(accepted);
        }
        Ok(history.position)
    }

    /// Keep all histories provisional through the downstream transaction.
    /// The continuation must publish its own state and results only on Ok.
    /// Once it succeeds the bank swaps below are infallible.
    #[cfg(test)]
    pub(super) fn advance<T>(
        &self,
        runs: &mut [TapRun<'_, '_>],
        stats: &mut Submission,
        consume: impl FnOnce(&[TapOutput<'device>], &mut Submission) -> Result<T>,
    ) -> Result<(T, TapTraffic)> {
        self.advance_inner(runs, stats, false, consume)
    }

    #[cfg(test)]
    fn advance_inner<T>(
        &self,
        runs: &mut [TapRun<'_, '_>],
        stats: &mut Submission,
        late_fault: bool,
        consume: impl FnOnce(&[TapOutput<'device>], &mut Submission) -> Result<T>,
    ) -> Result<(T, TapTraffic)> {
        self.advance_with(runs, stats, late_fault, |runs, layouts, outputs, stats| {
            let completed = consume(outputs, stats)?;
            for (run, layout) in runs.iter_mut().zip(layouts) {
                PendingTap {
                    history: run.history,
                    end: layout.end,
                }
                .publish();
            }
            Ok(completed)
        })
    }

    pub(super) fn stage<'state, 'layer, T>(
        &self,
        history: &'state mut TapHistory<'layer>,
        start: usize,
        inputs: [TapRows<'_>; 3],
        stats: &mut Submission,
        consume: impl FnOnce(&TapOutput<'device>, &mut Submission) -> Result<T>,
    ) -> Result<(T, PendingTap<'state, 'layer>)> {
        let ((result, end), _) = self.advance_with(
            &mut [TapRun {
                history,
                start,
                inputs,
            }],
            stats,
            false,
            |_, layouts, outputs, stats| Ok((consume(&outputs[0], stats)?, layouts[0].end)),
        )?;
        Ok((result, PendingTap { history, end }))
    }

    fn advance_with<T>(
        &self,
        runs: &mut [TapRun<'_, '_>],
        stats: &mut Submission,
        late_fault: bool,
        conclude: impl FnOnce(
            &mut [TapRun<'_, '_>],
            &[TapLayout],
            &[TapOutput<'device>],
            &mut Submission,
        ) -> Result<T>,
    ) -> Result<(T, TapTraffic)> {
        use ResourceKind::*;
        let device = self.kernel.device;
        if runs.is_empty() || (late_fault && !self.kernel.traced) {
            return Err(Error::Shape("Metal tap slab"));
        }
        let metadata = runs.len() as u128
            * (size_of::<TapLayout>() + size_of::<TapOutput<'_>>() + size_of::<usize>()) as u128;
        let storage = device
            .reserve(
                Amounts::default()
                    .with(HostBytes, metadata)
                    .with(ScratchBytes, metadata),
                Phase::Forward,
            )?
            .map(std::sync::Mutex::new);
        let alloc = storage
            .as_ref()
            .map(|hold| nacre_scorer::allowance::HostAllocations::new(hold, true))
            .unwrap_or_default();
        let (mut layouts, _layouts) = alloc.vector(runs.len())?;
        let (mut outputs, _outputs) = alloc.vector(runs.len())?;
        let (mut sequences, _sequences) = alloc.vector(runs.len())?;
        let mut traffic = TapTraffic::default();
        for run in runs.iter() {
            if let Some((meter, placement)) = &device.account {
                meter.cancellation().check(Phase::Forward, *placement)?;
            }
            let cells = run.inputs[0].values.elements.len();
            if !std::ptr::eq(run.history.weights, &self.weights)
                || run.start != run.history.position
                || cells == 0
                || !cells.is_multiple_of(self.width)
                || run.inputs.iter().any(|input| {
                    let range = &input.values.elements;
                    !std::ptr::eq(input.device, device)
                        || input.width != self.width
                        || range.len() != cells
                        || range.end > input.values.buffer.len
                })
            {
                return Err(Error::Shape("Metal tap boundary or resident input"));
            }
            sequences.push(run.history.sequence);
            let mut layout = TapLayout::new(
                device,
                self.width,
                cells / self.width,
                self.kernel.lanes,
                run.start,
            )?;
            layout.params.start = run
                .inputs
                .each_ref()
                .map(|input| input.values.elements.start as u64);
            traffic.metered_work =
                traffic
                    .metered_work
                    .checked_add(layout.work())
                    .ok_or_else(|| {
                        device.resource(
                            Phase::Forward,
                            Work,
                            Cause::SizeOverflow,
                            u128::MAX,
                            u128::MAX,
                        )
                    })?;
            traffic.issued_terms += layout.issued_cells() * 4;
            traffic.useful_terms += layout.cells as u128 * 4;
            traffic.history_loads += if run.start == 0 {
                0
            } else {
                run.history.accepted.len as u128
            };
            traffic.history_stores += run.history.pending.len as u128;
            layouts.push(layout);
        }
        sequences.sort_unstable();
        if sequences.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(Error::Shape("duplicate Metal tap sequence"));
        }
        let work = traffic.metered_work;
        let faults = u128::from(late_fault);
        let mut hold = device.reserve(
            command_demand(work)
                .with(DownloadCalls, faults)
                .with(DownloadBytes, faults * 4),
            Phase::Forward,
        )?;
        let traced = self.kernel.traced;
        let shared = self.kernel.shared_outputs();
        self.weights.record_reuse()?;
        self.kernel.coefficients.record_reuse()?;
        #[cfg(test)]
        let mut instrumentation = super::TransferCounts::default();
        for (run, layout) in runs.iter_mut().zip(&layouts) {
            for input in &run.inputs {
                input.values.buffer.record_reuse()?;
            }
            if run.start != 0 {
                run.history.accepted.record_reuse()?;
            }
            run.history.pending.record_reuse()?;
            let out = TapOutput {
                key: (run.history.sequence, self.id),
                start: run.start,
                device,
                width: self.width,
                steps: layout.params.steps as usize,
                values: Buffer::with_storage(device, layout.cells, shared)?,
                clamps: Buffer::with_storage(device, layout.cells, shared)?,
                trace: traced
                    .then(|| Buffer::new(device, layout.cells))
                    .transpose()?,
                fault: traced.then(|| Buffer::new(device, 1)).transpose()?,
            };
            #[cfg(test)]
            let out = {
                let mut out = out;
                if shared {
                    out.poison(&mut instrumentation);
                    run.history.pending.poison(i32::MIN, &mut instrumentation);
                }
                out
            };
            outputs.push(out);
        }
        #[cfg(test)]
        if shared {
            eprintln!("{} poison transfers={instrumentation:?}", self.kernel.label);
        }
        autoreleasepool(|_| {
            device.submit_metered(stats, &mut hold, work, |command, _| {
                use objc2_metal::{MTLCommandEncoder, MTLComputeCommandEncoder};
                let enc = encoder(command, &self.kernel.pipeline)?;
                enc.setLabel(Some(&self.kernel.label));
                for ((run, layout), out) in runs.iter().zip(&layouts).zip(&outputs) {
                    // SAFETY: layouts check every source range and queue, and
                    // bound every output and both banks. Each lane exclusively
                    // owns one channel's outputs and pending history until drain.
                    unsafe {
                        bind(
                            &enc,
                            &[
                                &run.inputs[0].values.buffer.object,
                                &run.inputs[1].values.buffer.object,
                                &run.inputs[2].values.buffer.object,
                                &self.weights.object,
                                &run.history.accepted.object,
                                &run.history.pending.object,
                                &self.kernel.coefficients.object,
                                &out.values.object,
                                &out.clamps.object,
                            ],
                        );
                        constant(&enc, 9, &layout.params);
                        if let (Some(trace), Some(fault)) = (&out.trace, &out.fault) {
                            enc.setBuffer_offset_atIndex(Some(&trace.object), 0, 10);
                            enc.setBuffer_offset_atIndex(Some(&fault.object), 0, 11);
                        }
                    }
                    dispatch(
                        &enc,
                        layout.params.pitch as usize,
                        layout.height,
                        self.kernel.lanes,
                    );
                    #[cfg(test)]
                    super::trace_dispatch_work(
                        if traced {
                            "trace_kda_taps"
                        } else {
                            "advance_kda_taps"
                        },
                        layout.cells as u128 * (4 + 4 + 13),
                        self.kernel.lanes as u128 * u128::from(layout.params.steps) * (4 + 4 + 13),
                    );
                    traffic.launches += 1;
                }
                enc.endEncoding();
                Ok(())
            })
        })?;
        if late_fault {
            let fault = outputs
                .last()
                .and_then(|out| out.fault.as_ref())
                .expect("validated trace dispatch");
            // SAFETY: the trace shader wrote its terminal marker in this
            // shared buffer, and the command has drained.
            let status = unsafe { fault.read_metered(&mut stats.transfers, &mut hold)? }[0];
            return Err(if status == 1 {
                device.resource(Phase::Completion, Work, Cause::Device, 1, 0)
            } else {
                Error::Projection("Metal late tap marker did not complete")
            });
        }
        if let Some((meter, placement)) = &device.account {
            meter.cancellation().check(Phase::Completion, *placement)?;
        }
        let completed = conclude(runs, &layouts, &outputs, stats)?;
        Ok((completed, traffic))
    }
}

struct SequenceBuffers {
    inputs: Buffer<i32>,
    reads: Buffer<[i32; 2]>,
    status: Buffer<i32>,
    trace: Option<Buffer<i64>>,
}

type SequenceReadback<'a> = (&'a [[i32; 2]], Option<&'a [i64]>);

impl<'device> SequenceKernel<'device> {
    pub(super) fn new(device: &'device Device) -> Result<Self> {
        Self::compile(device, false)
    }

    fn compile(device: &'device Device, traced: bool) -> Result<Self> {
        Self::compile_entry(device, traced, false)
    }

    pub(super) fn resident(device: &'device Device) -> Result<Self> {
        Self::compile_entry(device, false, true)
    }

    fn compile_entry(device: &'device Device, traced: bool, resident: bool) -> Result<Self> {
        use objc2_metal::{MTLComputePipelineState, MTLDevice};
        autoreleasepool(|_| {
            let mut hold = device.reserve(
                Amounts::default().with(ResourceKind::SetupCalls, 2),
                Phase::Setup,
            )?;
            let (source, name) = if traced {
                (TRACE_SHADER, SEQUENCE_TRACE)
            } else if resident {
                (SHADER, RESIDENT_SEQUENCE)
            } else {
                (SHADER, SEQUENCE)
            };
            let account = device.account.as_ref();
            let library = setup_call(&mut hold, || {
                compile_library(&device.object, source, account)
            })?;
            let pipeline = setup_call(&mut hold, || {
                compile_pipeline(&device.object, &library, name, account)
            })?;
            let lane_limit = pipeline
                .maxTotalThreadsPerThreadgroup()
                .min(device.object.maxThreadsPerThreadgroup().width);
            let lanes = pipeline.threadExecutionWidth().min(lane_limit);
            let local_limit = device
                .object
                .maxThreadgroupMemoryLength()
                .saturating_sub(pipeline.staticThreadgroupMemoryLength());
            if lanes == 0 || local_limit < 16 {
                return Err(device.resource(
                    Phase::Setup,
                    ResourceKind::ScratchBytes,
                    Cause::Measurement,
                    16,
                    local_limit as u128,
                ));
            }
            Ok(Self {
                device,
                pipeline,
                label: super::NSString::from_str(name),
                lanes,
                lane_limit,
                local_limit,
                traced,
                resident,
            })
        })
    }

    fn tile(&self, width: usize) -> Result<(usize, usize, bool)> {
        if self.lanes == 0 || self.lanes > self.lane_limit {
            return Err(self.device.resource(
                Phase::Forward,
                ResourceKind::Work,
                Cause::Limit,
                self.lanes as u128,
                self.lane_limit as u128,
            ));
        }
        let lanes = self.lanes.min(width);
        let bytes = width as u128 * lanes as u128 * size_of::<i64>() as u128;
        // Metal dynamic threadgroup allocations are aligned to 16 bytes.
        let bytes = bytes.next_multiple_of(16);
        let local = bytes <= self.local_limit as u128;
        Ok((lanes, if local { bytes as usize } else { 16 }, local))
    }

    pub(super) fn state(
        &self,
        key: (usize, usize),
        position: usize,
        width: usize,
        heads: usize,
        cells: &[i64],
        stats: &mut Submission,
    ) -> Result<SequenceState<'device>> {
        let Geometry(width_u32) = Geometry::new(width)?;
        let heads_u32 = u32::try_from(heads).map_err(|_| Error::Shape("Metal KDA head count"))?;
        let count = width
            .checked_mul(width)
            .and_then(|n| n.checked_mul(heads))
            .ok_or_else(|| {
                self.device.resource(
                    Phase::Forward,
                    ResourceKind::DeviceBytes,
                    Cause::SizeOverflow,
                    (width as u128).pow(2) * heads as u128 * 8,
                    usize::MAX as u128,
                )
            })?;
        if count == 0 || cells.len() != count {
            return Err(Error::Shape("Metal KDA initial state"));
        }
        let bytes = self.device.buffer_bytes::<i64>(count)?;
        let mut hold = self.device.reserve(
            Amounts::default()
                .with(ResourceKind::UploadCalls, 1)
                .with(ResourceKind::UploadBytes, bytes as u128),
            Phase::Setup,
        )?;
        let mut accepted = Buffer::allocate(self.device, count, true, Phase::Setup)?;
        let pending = Buffer::allocate(self.device, count, true, Phase::Setup)?;
        accepted.upload_metered(0, cells, &mut stats.transfers, &mut hold)?;
        Ok(SequenceState {
            device: self.device,
            key,
            position,
            width: width_u32,
            heads: heads_u32,
            accepted,
            pending,
        })
    }

    pub(super) fn advance_resident<'a>(
        &self,
        run: ResidentSequenceRun<'a, '_, 'device>,
        stats: &mut Submission,
    ) -> Result<PendingSequence<'a, 'device>> {
        let ResidentSequenceRun {
            state,
            taps,
            key,
            query,
            forget,
        } = run;
        let device = self.device;
        if !self.resident
            || !std::ptr::eq(state.device, device)
            || !std::ptr::eq(taps.device, device)
            || taps.key != state.key
            || taps.start != state.position
        {
            return Err(Error::Shape("Metal resident KDA sequence boundary"));
        }
        let width = state.width as usize;
        let heads = state.heads as usize;
        if heads.checked_mul(width) != Some(taps.width) {
            return Err(Error::Shape("Metal resident KDA head layout"));
        }
        let end = state
            .position
            .checked_add(taps.steps)
            .ok_or(Error::Overflow("Metal resident KDA position"))?;
        let cells = taps.width * taps.steps; // Checked by the tap layout.
        let step_heads = cells / width;
        let (key, _) = key.kda_buffers(device, KdaRole::Key, cells, step_heads)?;
        let (query, _) = query.kda_buffers(device, KdaRole::Query, cells, step_heads)?;
        let (decay, gates) = forget.kda_buffers(device, KdaRole::Forget, cells, step_heads)?;
        let value = taps.branch(2)?.view(device)?;
        let (lanes, local_bytes, local) = self.tile(width)?;
        let params = SequenceParams {
            width: state.width,
            steps: u32::try_from(taps.steps)
                .map_err(|_| Error::Shape("Metal KDA sequence steps"))?,
            heads: state.heads,
            lanes: lanes as u32,
            local_state: u32::from(local),
            fail_last_cell: 0,
            value_start: value.elements.start as u64,
        };
        let groups = width.div_ceil(lanes);
        let work = (groups as u128 * lanes as u128 * step_heads as u128) * (4 * width as u128 + 3);
        let mut hold = device.reserve(
            command_demand(work).with(ResourceKind::ScratchBytes, local_bytes as u128),
            Phase::Forward,
        )?;
        for input in [key, query, decay, value.buffer] {
            input.record_reuse()?;
        }
        gates.record_reuse()?;
        state.accepted.record_reuse()?;
        state.pending.record_reuse()?;
        let reads = Buffer::with_storage(device, cells, false)?;
        let status = Buffer::new(device, heads * width)?;
        autoreleasepool(|_| {
            device.submit_metered(stats, &mut hold, work, |command, _| {
                use objc2_metal::{MTLCommandEncoder, MTLComputeCommandEncoder};
                let enc = encoder(command, &self.pipeline)?;
                enc.setLabel(Some(&self.label));
                // SAFETY: typed producers checked the flattened heads and tap
                // range. Every column writes disjoint state and result cells.
                // Even failing lanes initialize all reads before returning.
                unsafe {
                    bind(
                        &enc,
                        &[
                            &state.accepted.object,
                            &state.pending.object,
                            &decay.object,
                            &reads.object,
                            &status.object,
                        ],
                    );
                    constant(&enc, 5, &params);
                    for (index, buffer) in [
                        &key.object,
                        &query.object,
                        &value.buffer.object,
                        &gates.object,
                    ]
                    .into_iter()
                    .enumerate()
                    {
                        enc.setBuffer_offset_atIndex(Some(buffer), 0, index + 6);
                    }
                    enc.setThreadgroupMemoryLength_atIndex(local_bytes, 0);
                }
                dispatch(&enc, groups, heads, lanes);
                #[cfg(test)]
                super::trace_dispatch_work(
                    "advance_resident_kda_sequence",
                    cells as u128 * (4 * width as u128 + 3),
                    lanes as u128 * taps.steps as u128 * (4 * width as u128 + 3),
                );
                enc.endEncoding();
                Ok(())
            })
        })?;
        stats.record_launches(true, 1);
        Ok(PendingSequence {
            state,
            end,
            reads,
            status,
        })
    }

    /// Advance the whole request or publish nothing. Scratch writes are
    /// isolated even if the driver fails after executing some of the tiles.
    pub(super) fn advance(
        &self,
        runs: &mut [SequenceRun<'_, 'device>],
        stats: &mut Submission,
    ) -> Result<SequenceTraffic> {
        self.advance_inner(runs, stats, false)
    }

    fn advance_inner(
        &self,
        runs: &mut [SequenceRun<'_, 'device>],
        stats: &mut Submission,
        fail_last: bool,
    ) -> Result<SequenceTraffic> {
        use ResourceKind::*;
        if runs.is_empty() {
            return Err(Error::Shape("Metal KDA empty sequence slab"));
        }
        // Caller-owned slices hold the inputs and published outputs. Charge
        // only the metadata and device allocations made by this encoder.
        let metadata = runs.len() as u128
            * (size_of::<(usize, usize)>()
                + size_of::<SequenceLayout>()
                + size_of::<SequenceBuffers>()
                + size_of::<SequenceReadback<'_>>()) as u128;
        if metadata > isize::MAX as u128 {
            return Err(self.device.resource(
                Phase::Forward,
                HostBytes,
                Cause::SizeOverflow,
                metadata,
                isize::MAX as u128,
            ));
        }
        let capacity = Amounts::default()
            .with(HostBytes, metadata)
            .with(ScratchBytes, metadata);
        let storage = self
            .device
            .reserve(capacity, Phase::Forward)?
            .map(std::sync::Mutex::new);
        let allocations = storage
            .as_ref()
            .map(|hold| nacre_scorer::allowance::HostAllocations::new(hold, true))
            .unwrap_or_default();
        let (mut keys, _keys) = allocations.vector(runs.len())?;
        let (mut layouts, _layouts) = allocations.vector(runs.len())?;
        let (mut buffers, _buffers) = allocations.vector(runs.len())?;
        let (mut ready, _ready) = allocations.vector(runs.len())?;
        for run in runs.iter() {
            keys.push(run.state.key);
            layouts.push(SequenceLayout::new(run, self)?);
        }
        keys.sort_unstable();
        if keys.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(Error::Shape("overlapping Metal KDA sequence runs"));
        }
        layouts
            .last_mut()
            .expect("nonempty slab")
            .params
            .fail_last_cell = u32::from(fail_last);
        let work = layouts
            .iter()
            .try_fold(0u128, |work, layout| work.checked_add(layout.work()))
            .ok_or_else(|| {
                self.device
                    .resource(Phase::Forward, Work, Cause::SizeOverflow, u128::MAX, 0)
            })?;
        let uploads: u128 = layouts.iter().map(|l| l.inputs as u128 * 4).sum();
        let downloads: u128 = layouts
            .iter()
            .map(|l| l.status as u128 * 4 + (l.reads as u128 + l.history as u128) * 8)
            .sum();
        let demand = command_demand(work)
            .with(UploadCalls, runs.len() as u128)
            .with(UploadBytes, uploads)
            .with(
                DownloadCalls,
                runs.len() as u128 * (2 + u128::from(self.traced)),
            )
            .with(DownloadBytes, downloads);
        let mut hold = self.device.reserve(demand, Phase::Forward)?;
        #[cfg(test)]
        let alloc_start = std::time::Instant::now();
        for layout in &layouts {
            buffers.push(SequenceBuffers {
                inputs: Buffer::new(self.device, layout.inputs)?,
                reads: Buffer::new(self.device, layout.reads)?,
                status: Buffer::new(self.device, layout.status)?,
                trace: self
                    .traced
                    .then(|| Buffer::new(self.device, layout.history))
                    .transpose()?,
            });
        }
        #[cfg(test)]
        let allocation_ns = alloc_start.elapsed().as_nanos();
        #[cfg(test)]
        let pack_start = std::time::Instant::now();
        for (run, b) in runs.iter_mut().zip(&mut buffers) {
            run.state.accepted.record_reuse()?;
            run.state.pending.record_reuse()?;
            b.upload(self.device, run.steps, stats, &mut hold)?;
            #[cfg(test)]
            if fail_last || self.device.fail_next_completion.get() {
                // Separate instrumentation writes from scored-path transfers.
                let mut poison = super::super::TransferCounts::default();
                run.state.pending.poison(i64::MIN, &mut poison);
                b.status.poison(i32::MIN, &mut poison);
                b.reads.poison([i32::MIN; 2], &mut poison);
                if let Some(trace) = &mut b.trace {
                    trace.poison(i64::MIN, &mut poison);
                }
                eprintln!("{SEQUENCE} fault instrumentation transfers={poison:?}");
            }
        }
        #[cfg(test)]
        let packing_ns = pack_start.elapsed().as_nanos();
        autoreleasepool(|_| {
            let before = stats.submissions;
            let result = self
                .device
                .submit_metered(stats, &mut hold, work, |command, _stats| {
                    self.encode(command, runs, &layouts, &buffers)
                });
            if stats.submissions != before {
                stats.record_launches(true, layouts.len());
            }
            result?;
            for b in &buffers {
                // SAFETY: the command completed and all lanes, including
                // faulting lanes, wrote a terminal status for their column.
                let statuses = unsafe { b.status.read_metered(&mut stats.transfers, &mut hold)? };
                for &status in statuses {
                    if status != 0 {
                        decode([0, status])?;
                    }
                }
            }
            for b in &buffers {
                // SAFETY: all statuses succeeded. Every output and trace
                // cell has been written and the sole device writer drained.
                let raw = unsafe { b.reads.read_metered(&mut stats.transfers, &mut hold)? };
                for &read in raw {
                    decode(read)?;
                }
                let trace = b
                    .trace
                    .as_ref()
                    .map(|trace| unsafe { trace.read_metered(&mut stats.transfers, &mut hold) })
                    .transpose()?;
                ready.push((raw, trace));
            }
            if let Some((meter, placement)) = &self.device.account {
                meter.cancellation().check(Phase::Forward, *placement)?;
            }
            Ok::<(), Error>(())
        })?;
        let mut traffic = SequenceTraffic {
            #[cfg(test)]
            allocation_ns,
            #[cfg(test)]
            packing_ns,
            ..SequenceTraffic::default()
        };
        for ((run, layout), (raw, trace)) in runs.iter_mut().zip(layouts).zip(ready) {
            for (dst, &[value, clamped]) in run.reads.iter_mut().zip(raw) {
                *dst = ColumnRead {
                    value,
                    clamped: clamped != 0,
                };
            }
            if let (Some(dst), Some(trace)) = (&mut run.history, trace) {
                dst.copy_from_slice(trace);
            }
            std::mem::swap(&mut run.state.accepted, &mut run.state.pending);
            run.state.position = layout.end;
            layout.record_traffic(&mut traffic);
        }
        Ok(traffic)
    }

    fn encode(
        &self,
        command: &super::Command,
        runs: &[SequenceRun<'_, '_>],
        layouts: &[SequenceLayout],
        buffers: &[SequenceBuffers],
    ) -> Result<()> {
        use objc2_metal::{MTLCommandEncoder, MTLComputeCommandEncoder};
        let enc = encoder(command, &self.pipeline)?;
        enc.setLabel(Some(&self.label));
        for ((run, layout), b) in runs.iter().zip(layouts).zip(buffers) {
            // SAFETY: the validated layout sizes all bindings exactly. Each
            // head/column writes only its own cells and the banks are disjoint.
            // The threadgroup allocation covers all local lanes, or the shader
            // uses the pending device bank as scratch. Metal copies Params.
            unsafe {
                bind(
                    &enc,
                    &[
                        &run.state.accepted.object,
                        &run.state.pending.object,
                        &b.inputs.object,
                        &b.reads.object,
                        &b.status.object,
                    ],
                );
                constant(&enc, 5, &layout.params);
                if let Some(trace) = &b.trace {
                    enc.setBuffer_offset_atIndex(Some(&trace.object), 0, 6);
                }
                enc.setThreadgroupMemoryLength_atIndex(layout.local_bytes, 0);
            }
            dispatch(
                &enc,
                layout.groups,
                layout.params.heads as usize,
                layout.params.lanes as usize,
            );
        }
        enc.endEncoding();
        Ok(())
    }
}

impl SequenceBuffers {
    fn upload(
        &mut self,
        device: &Device,
        steps: &[Step<'_>],
        stats: &mut Submission,
        hold: &mut Option<super::Hold>,
    ) -> Result<()> {
        use objc2_metal::MTLBuffer;
        use std::mem::MaybeUninit;
        let bytes = self.inputs.len * size_of::<i32>();
        let attempt = super::issue(hold, super::DeviceCall::Upload(bytes as u128))?;
        // SAFETY: inputs is a fresh, exclusive shared allocation of this
        // exact length. Step validation checked the layout and i32 ranges.
        let words = unsafe {
            std::slice::from_raw_parts_mut(
                self.inputs
                    .object
                    .contents()
                    .cast::<MaybeUninit<i32>>()
                    .as_ptr(),
                self.inputs.len,
            )
        };
        let stride = words.len() / steps.len();
        for (row, step) in words.chunks_exact_mut(stride).zip(steps) {
            if let Some((meter, placement)) = &device.account {
                let result = meter.cancellation().check(Phase::Forward, *placement);
                if result.is_err() {
                    super::finish(attempt, &result);
                    return result;
                }
            }
            let source = step
                .decay
                .iter()
                .chain(&step.normalized.key)
                .chain(&step.normalized.query)
                .map(|&x| x as i32)
                .chain(step.value.iter().copied())
                .chain([step.beta as i32]);
            for (dst, value) in row.iter_mut().zip(source) {
                dst.write(value);
            }
        }
        stats.transfers.uploads += 1;
        stats.transfers.upload_bytes += bytes;
        super::finish(attempt, &Ok::<_, Error>(()));
        Ok(())
    }
}

#[cfg(test)]
use checks::{cpu_checks, device_checks};

#[cfg(test)]
mod checks {
    use super::*;
    use crate::TransferCounts;
    use nacre_scorer::{
        A, Error, P, SaturationCounter,
        allowance::{Cancellation, DeviceCall, Meter, Outcome, Placement},
        kda::{HeadState, Normalized, decays, normalize},
        weights::{FallbackCounts, count_fallbacks},
    };
    use std::{fmt::Debug, time::Instant};

    const POISON: i64 = 0x1357_2468_1357_2468;

    #[derive(Debug, PartialEq, Eq)]
    struct Expected {
        state: Vec<i64>,
        read: ColumnRead,
        trace: Vec<[i64; 4]>,
    }

    struct Case {
        old: Vec<i64>,
        key: Vec<i64>,
        query: Vec<i64>,
        decay: Vec<i64>,
        value: i32,
        beta: u32,
        column: usize,
    }

    impl Case {
        fn new(width: usize) -> Self {
            Self {
                old: vec![0; width],
                key: vec![0; width],
                query: vec![0; width],
                decay: vec![P; width],
                value: 0,
                beta: 0,
                column: width - 1,
            }
        }

        fn step<'a>(&self, values: &'a mut [i32]) -> Step<'a> {
            values[self.column] = self.value;
            Step {
                normalized: Normalized {
                    key: self.key.clone(),
                    query: self.query.clone(),
                },
                value: values,
                decay: self.decay.clone(),
                beta: self.beta,
            }
        }

        fn serial(&self) -> Result<(Vec<i64>, ColumnRead)> {
            let width = self.old.len();
            let mut cells = vec![0; width * width];
            for (row, &old) in self.old.iter().enumerate() {
                cells[row * width + self.column] = old;
            }
            let mut head = HeadState::from_cells(width, cells)?;
            let mut values = vec![0; width];
            let step = self.step(&mut values);
            let mut saturation = SaturationCounter::default();
            let read = head.step(
                &step.normalized,
                step.value,
                &step.decay,
                step.beta,
                &mut saturation,
            )?;
            for (col, &value) in read.iter().enumerate() {
                if col != self.column {
                    assert_eq!(value, 0, "CPU read order col={col}");
                    assert!(head.cells().chunks_exact(width).all(|row| row[col] == 0));
                }
            }
            let state = head
                .cells()
                .chunks_exact(width)
                .map(|row| row[self.column])
                .collect();
            Ok((
                state,
                ColumnRead {
                    value: read[self.column],
                    clamped: saturation.count() == 1,
                },
            ))
        }
    }

    fn nearest(n: i128, d: i128) -> i128 {
        let q = n.abs() / d;
        let r = n.abs() % d;
        n.signum() * (q + i128::from(2 * r > d || (2 * r == d && q % 2 == 1)))
    }

    fn narrow(x: i128, field: &'static str) -> Result<i64> {
        i64::try_from(x).map_err(|_| Error::Overflow(field))
    }

    fn reference(input: &Case) -> Result<Expected> {
        let p = i128::from(P);
        let d = input
            .old
            .iter()
            .zip(&input.decay)
            .map(|(&s, &g)| narrow(nearest(i128::from(s) * i128::from(g), p), "decay"))
            .collect::<Result<Vec<_>>>()?;
        let memory = narrow(
            nearest(
                d.iter()
                    .zip(&input.key)
                    .map(|(&d, &k)| i128::from(d) * i128::from(k))
                    .sum(),
                p,
            ),
            "memory",
        )?;
        let delta = narrow(
            nearest(
                (16384 * i128::from(input.value) - i128::from(memory)) * i128::from(input.beta),
                p,
            ),
            "delta",
        )?;
        let mut state = Vec::new();
        let mut trace = Vec::new();
        for (&d, &k) in d.iter().zip(&input.key) {
            let update = nearest(i128::from(k) * i128::from(delta), p);
            trace.push([d, update as i64, (update >> 64) as i64, 0]);
            state.push(narrow(i128::from(d) + update, "state")?);
        }
        trace.push([memory, delta, 0, 0]);
        let read = nearest(
            state
                .iter()
                .zip(&input.query)
                .map(|(&s, &q)| i128::from(s) * i128::from(q))
                .sum(),
            p * 16384,
        );
        let activation = read.clamp(-i128::from(ACTIVATION_MAX), i128::from(ACTIVATION_MAX));
        Ok(Expected {
            state,
            trace,
            read: ColumnRead {
                value: activation as i32,
                clamped: read != activation,
            },
        })
    }

    fn fixtures() -> Result<Vec<(String, Case)>> {
        let mut tests = Vec::new();
        let basis = [A, 0, 0, 0, 0, 0, 0, 0];
        for (index, (old, cell, read)) in [(0, 536862720, 11585), (536862720, 558897580, 12060)]
            .into_iter()
            .enumerate()
        {
            let mut case = Case::new(8);
            case.old[0] = old;
            case.column = 0;
            let Normalized { key, query } = normalize(&basis, &basis)?;
            case.key = key;
            case.query = query;
            case.decay = decays(0, &[0; 8])?;
            case.value = A;
            case.beta = (P / 2) as u32;
            let expected = reference(&case)?;
            assert_eq!(expected.state[0], cell);
            assert_eq!(expected.read.value, read);
            tests.push((format!("standalone step {}", index + 1), case));
        }
        let mut ties = Case::new(8);
        ties.old = vec![1, -1, 3, -3, 5, -5, 7, -7];
        ties.decay.fill(P / 2);
        let expected = reference(&ties)?;
        assert_eq!(expected.state, [0, 0, 2, -2, 2, -2, 4, -4]);
        tests.push(("decay ties".into(), ties));
        for sign in [1i64, -1] {
            for n in [1, 3] {
                let mut case = Case::new(8);
                case.old[0] = sign * n;
                case.key[0] = P / 2;
                case.key[1] = -P / 2;
                case.beta = (P / 2) as u32;
                case.value = sign as i32;
                let expected = reference(&case)?;
                assert_eq!(expected.trace[8][0], sign * if n == 1 { 0 } else { 2 });
                assert_eq!(
                    expected.trace[8][1],
                    sign * (8192 - if n == 1 { 0 } else { 1 })
                );
                tests.push((format!("memory and update ties {sign} {n}"), case));

                let mut case = Case::new(8);
                case.key[0] = P;
                case.old[0] = sign * n;
                case.beta = (P / 2) as u32;
                let expected = reference(&case)?;
                assert_eq!(expected.trace[8][1], -sign * if n == 1 { 0 } else { 2 });
                tests.push((format!("delta ties {sign} {n}"), case));
            }
            for (center, expected_at_tie) in [
                (0i64, 0i64),
                (1, 2),
                (i64::from(ACTIVATION_MAX), i64::from(ACTIVATION_MAX)),
            ] {
                for offset in [-1, 0, 1] {
                    let mut case = Case::new(8);
                    case.old[7] = sign * (center * 16384 + 8192 + offset);
                    case.query[7] = P;
                    let expected = reference(&case)?;
                    if offset == 0 {
                        assert_eq!(i64::from(expected.read.value), sign * expected_at_tie);
                    }
                    assert_eq!(
                        expected.read.clamped,
                        center == i64::from(ACTIVATION_MAX) && offset > 0
                    );
                    tests.push((format!("read boundary {sign} {center} {offset}"), case));
                }
            }
        }
        let mut wide = Case::new(8);
        wide.old[0] = i64::MIN + 16384;
        wide.old[1] = i64::MAX;
        wide.key[0] = -P;
        wide.query[0] = P;
        wide.query[1] = -P;
        wide.beta = P as u32;
        wide.value = -1;
        let expected = reference(&wide)?;
        assert_eq!(expected.trace[8][1], i64::MIN);
        assert_eq!(&expected.trace[0][1..3], &[i64::MIN, 0]); // +2^63 as limbs
        assert_eq!(expected.state[..2], [16384, i64::MAX]);
        tests.push(("signed i64 endpoints and wide update".into(), wide));
        let mut residual = Case::new(8);
        residual.key[0] = P;
        residual.old[0] = i64::MIN;
        residual.value = ACTIVATION_MAX;
        residual.beta = (P / 2) as u32;
        residual.query[0] = P;
        tests.push(("positive residual beyond i64".into(), residual));
        let mut zero = Case::new(8);
        zero.old.fill(i64::MAX);
        zero.key[0] = P;
        zero.query[0] = P;
        zero.decay.fill(0);
        zero.value = ACTIVATION_MAX;
        tests.push(("zero decay and beta".into(), zero));
        for width in [64, 128, 192, 1088] {
            let mut case = Case::new(width);
            for i in 0..width {
                case.old[i] = [i64::MIN, i64::MAX, 1 << 60, -(1 << 59), i as i64 * 87][i % 5];
                case.query[i] = if i % 2 == 0 { P - 1 } else { -P };
                case.decay[i] = [P, 0, P / 2, P - 1, 1][i % 5];
            }
            case.key[0] = P / 8;
            case.key[width - 1] = -P / 8;
            case.beta = P as u32;
            case.value = -ACTIVATION_MAX;
            tests.push((format!("mixed width {width}"), case));
        }
        Ok(tests)
    }

    fn invalid_cases() -> [(Case, &'static str); 3] {
        let mut memory = Case::new(8);
        memory.old.fill(i64::MAX);
        memory.key[..4].fill(P / 2);
        let mut delta = Case::new(8);
        delta.old[0] = i64::MIN;
        delta.key[0] = P;
        delta.beta = P as u32;
        let mut state = Case::new(8);
        state.old[0] = i64::MIN;
        state.old[1] = -P;
        state.old[7] = i64::MAX;
        state.key[0] = P / 2;
        state.key[1] = P / 2;
        state.key[7] = P / 2;
        state.beta = P as u32;
        [(memory, "memory"), (delta, "delta"), (state, "state")]
    }

    pub(super) fn cpu_checks() -> Result<()> {
        let fixtures = fixtures()?;
        for (name, case) in &fixtures {
            let expected = reference(case)?;
            let (state, read) = case.serial()?;
            assert_same(&state, &expected.state, name, "HeadState state");
            assert_eq!(read, expected.read, "{name} HeadState read and clamp");
        }
        for (case, field) in invalid_cases() {
            assert_eq!(reference(&case), Err(Error::Overflow(field)));
            assert!(matches!(case.serial(), Err(Error::Overflow(_))));
        }
        for width in [0, 7, 9, 63, 65, 127, 129, u32::MAX as usize + 1, usize::MAX] {
            assert!(matches!(Geometry::new(width), Err(Error::Shape(_))));
        }
        for width in [8, 64, 128, u32::MAX as usize - 63] {
            let geometry = Geometry::new(width)?;
            assert_eq!(geometry.state_bytes(), width as u128 * 8);
            assert_eq!(
                geometry.upload_demand().get(ResourceKind::UploadBytes),
                width as u128 * 32
            );
            let (work, demand) = geometry.run_demand(true);
            assert_eq!(work, width as u128 * 4 + 3);
            assert_eq!(
                demand.get(ResourceKind::DownloadBytes),
                width as u128 * 40 + 40
            );
        }
        for status in [
            [i32::MIN, i32::MIN],
            [0, 1],
            [1, 2],
            [ACTIVATION_MAX + 1, 0],
            [0, -4],
        ] {
            let error = decode(status).unwrap_err();
            assert!(error.is_local_failure());
            assert_eq!(error.vector_failure(), None);
        }
        println!(
            "CPU independent i128 and HeadState column controls, zero real device work, {} successful fixtures and 3 overflows",
            fixtures.len()
        );
        checked_snapshots(None)
    }

    fn assert_same<T: Debug + PartialEq>(actual: &[T], expected: &[T], name: &str, what: &str) {
        assert_eq!(actual.len(), expected.len(), "{name} {what} length");
        for (row, (actual, expected)) in actual.iter().zip(expected).enumerate() {
            assert_eq!(actual, expected, "{name} {what}[{row}]");
        }
    }

    fn limits() -> Amounts {
        use ResourceKind::*;
        [
            HostBytes,
            DeviceBytes,
            ScratchBytes,
            Work,
            SetupCalls,
            UploadCalls,
            UploadBytes,
            DownloadCalls,
            DownloadBytes,
            Submissions,
            Waits,
        ]
        .into_iter()
        .fold(Amounts::default(), |limits, kind| {
            limits.with(kind, u128::MAX)
        })
    }

    fn poison(buffers: &mut ColumnBuffers<'_>) -> TransferCounts {
        let mut counts = TransferCounts::default();
        buffers.next.poison(POISON, &mut counts);
        buffers.status.poison([i32::MIN; 2], &mut counts);
        if let Some(trace) = &mut buffers.trace {
            trace.poison([POISON; 4], &mut counts);
        }
        counts
    }

    fn run_checked(
        name: &str,
        loaded: &LoadedColumn<'_, '_>,
        expected: &Expected,
        meter: &Meter,
    ) -> Result<(u128, u64)> {
        use ResourceKind::*;
        let is_traced = loaded.buffers.trace.is_some();
        let mut state = vec![POISON; expected.state.len()];
        let mut trace = is_traced.then(|| vec![[POISON; 4]; expected.trace.len()]);
        let mut stats = Submission::default();
        let before = meter.usage();
        let start = Instant::now();
        let (read, fallbacks) = count_fallbacks(|| match &mut trace {
            Some(out) => loaded.run(&mut state, Some(out), &mut stats),
            None => loaded.advance(&mut state, &mut stats),
        });
        assert_eq!(read?, expected.read, "{name} read and clamp");
        assert_same(&state, &expected.state, name, "persisted S");
        if let Some(trace) = trace {
            let len = expected.state.len();
            assert_eq!(trace[len][0], expected.trace[len][0], "{name} memory");
            assert_eq!(trace[len][1], expected.trace[len][1], "{name} delta");
            assert_same(
                &trace[..len],
                &expected.trace[..len],
                name,
                "D and wide update",
            );
        }
        let wall = start.elapsed().as_nanos();
        assert_eq!(fallbacks, FallbackCounts::default());
        assert_eq!(
            (
                stats.submissions,
                stats.completion_waits,
                stats.failed_completions
            ),
            (1, 1, 0)
        );
        let gpu = stats.gpu_ns.filter(|&x| x > 0).expect("KDA GPU interval");
        let work = (4 * state.len() + 3) as u128;
        let state_bytes = size_of_val(state.as_slice());
        let audit_bytes = if is_traced {
            size_of_val(expected.trace.as_slice())
        } else {
            0
        };
        assert_eq!(
            stats.transfers,
            TransferCounts {
                readbacks: 2 + usize::from(is_traced),
                readback_bytes: state_bytes + 8 + audit_bytes,
                ..TransferCounts::default()
            }
        );
        let after = meter.usage();
        assert_eq!(after.failed, before.failed);
        assert_eq!(after.uncertain, before.uncertain);
        for (kind, units) in [
            (Work, work),
            (Submissions, 1),
            (Waits, 1),
            (DownloadCalls, stats.transfers.readbacks as u128),
            (DownloadBytes, stats.transfers.readback_bytes as u128),
        ] {
            assert_eq!(
                after.completed.get(kind) - before.completed.get(kind),
                units,
                "{name} {kind:?}"
            );
            assert_eq!(
                after.attempted.get(kind) - before.attempted.get(kind),
                units,
                "{name} {kind:?}"
            );
        }
        let entry = if is_traced { TRACE } else { COLUMN };
        let digest = state
            .iter()
            .chain(
                [
                    i64::from(expected.read.value),
                    i64::from(expected.read.clamped),
                ]
                .iter(),
            )
            .fold(0xcbf2_9ce4_8422_2325u64, |sum, &x| {
                (sum ^ x as u64).wrapping_mul(0x100_0000_01b3)
            });
        println!(
            "{name} kernel={entry} finish=wide columns=1 width={} launches=1 submissions=1 waits=1 useful_work={work} issued_work={work} state_read_bytes={state_bytes} state_write_bytes={state_bytes} decay_scratch_each_direction_bytes={state_bytes} audit_readback_bytes={audit_bytes} transfers={:?} fallbacks={fallbacks:?} gpu_ns={gpu} verified_wall_ns={wall} digest={digest:016x}",
            state.len(),
            stats.transfers
        );
        Ok((wall, gpu))
    }

    fn load<'a, 'device>(
        name: &str,
        buffers: &'a mut ColumnBuffers<'device>,
        case: &Case,
        meter: &Meter,
    ) -> Result<LoadedColumn<'a, 'device>> {
        use ResourceKind::*;
        let poison_counts = poison(buffers);
        let mut values = vec![0; case.old.len()];
        let step = case.step(&mut values);
        let start = Instant::now();
        let mut stats = Submission::default();
        let before = meter.usage();
        let loaded = buffers.upload(&case.old, &step, case.column, &mut stats)?;
        assert_eq!(
            stats.transfers,
            TransferCounts {
                uploads: 4,
                upload_bytes: case.old.len() * 32,
                ..TransferCounts::default()
            }
        );
        let after = meter.usage();
        assert_eq!(
            after.completed.get(UploadCalls) - before.completed.get(UploadCalls),
            4
        );
        assert_eq!(
            after.completed.get(UploadBytes) - before.completed.get(UploadBytes),
            stats.transfers.upload_bytes as u128
        );
        assert_eq!((stats.submissions, stats.completion_waits), (0, 0));
        println!(
            "{name} validated_upload_wall={:?} transfers={:?} instrumentation_poison={poison_counts:?}",
            start.elapsed(),
            stats.transfers
        );
        Ok(loaded)
    }

    fn run_faults(
        kernel: &ColumnKernel<'_>,
        trace: &ColumnKernel<'_>,
        case: &Case,
        meter: &Meter,
        placement: Placement,
    ) -> Result<()> {
        use ResourceKind::*;
        let device = kernel.device;
        let expected = reference(case)?;
        let mut buffers = trace.prepare(case.old.len())?;
        let mut loaded = load("late failure", &mut buffers, case, meter)?;
        let width = case.old.len();
        let mut next = vec![POISON; width];
        let mut audit = vec![[POISON; 4]; width + 1];
        let mut stats = Submission::default();
        loaded.params.fail_last_cell = 1;
        let before = meter.usage();
        assert_eq!(
            loaded.run(&mut next, Some(&mut audit), &mut stats),
            Err(Error::Projection("injected Metal KDA last cell failure"))
        );
        assert_eq!(next, vec![POISON; width]);
        assert_eq!(audit, vec![[POISON; 4]; width + 1]);
        assert_eq!(stats.transfers.readback_bytes, 8);
        assert_eq!((stats.submissions, stats.completion_waits), (1, 1));
        assert!(stats.gpu_ns.is_some_and(|ns| ns > 0));
        let after = meter.usage();
        assert_eq!(
            after.attempted.get(Work) - before.attempted.get(Work),
            (4 * width + 3) as u128
        );
        let bytes = (width * size_of::<i64>()) as u128;
        let mut instrumentation = TransferCounts::default();
        let mut hold = device.reserve(
            Amounts::default()
                .with(DownloadCalls, 1)
                .with(DownloadBytes, bytes),
            Phase::Forward,
        )?;
        // SAFETY: the trace shader reported the last-cell fault after
        // initializing all scratch with D and updating every earlier cell.
        // Its successful wait drained the command before this audit.
        let scratch = unsafe {
            loaded
                .buffers
                .next
                .read_metered(&mut instrumentation, &mut hold)?
        };
        assert_same(
            &scratch[..width - 1],
            &expected.state[..width - 1],
            "late fault",
            "completed scratch updates",
        );
        assert_eq!(scratch[width - 1], expected.trace[width - 1][0]);
        println!(
            "late cell fault row={} GPU wait completed, status readback only, no state or clamp committed, scratch audit {instrumentation:?}",
            width - 1
        );
        drop(buffers);

        let mut buffers = kernel.prepare(width)?;
        let loaded = load("failed completion", &mut buffers, case, meter)?;
        let mut stats = Submission::default();
        let before = meter.usage();
        device.fail_next_completion.set(true);
        let error = loaded.advance(&mut next, &mut stats).unwrap_err();
        assert!(
            matches!(error, Error::Resource(r) if r.kind == Waits && r.phase == Phase::Completion && r.cause == Cause::Device && r.placement == placement)
        );
        assert_eq!(next, vec![POISON; width]);
        assert_eq!(
            (
                stats.submissions,
                stats.completion_waits,
                stats.failed_completions
            ),
            (1, 1, 1)
        );
        assert_eq!(stats.transfers, TransferCounts::default());
        let after = meter.usage();
        assert_eq!(after.failed.get(Waits) - before.failed.get(Waits), 1);
        assert_eq!(
            after.failed.get(Work) - before.failed.get(Work),
            (4 * width + 3) as u128
        );
        assert_eq!(after.uncertain, Amounts::default());
        println!(
            "injected wait failure drained command, no readback or state commit, retained attempted work"
        );
        drop(buffers);

        // Explicit permissive replay from the unchanged column. HeadState
        // does width squared cells, including the zero columns in this fixture.
        let cpu_work = (width as u128 * width as u128) * 4 + width as u128 * 3;
        let mut replay = meter.reserve(
            Amounts::default().with(Work, cpu_work),
            Phase::Replay,
            Placement::Cpu,
        )?;
        let attempt = replay.issue(DeviceCall::Work(cpu_work))?;
        let cpu = case.serial();
        attempt.finish(if cpu.is_ok() {
            Outcome::Completed
        } else {
            Outcome::Failed
        });
        assert_eq!(cpu?, (expected.state.clone(), expected.read));
        assert_eq!(
            meter.usage().attempted.get(Submissions),
            after.attempted.get(Submissions)
        );
        println!(
            "explicit CPU replay of failed wait, cpu_selections=1 work={cpu_work} device_submissions=0"
        );
        let mut buffers = trace.prepare(width)?;
        let loaded = load("fresh strict retry", &mut buffers, case, meter)?;
        run_checked("fresh strict retry", &loaded, &expected, meter)?;
        Ok(())
    }

    #[derive(Debug, PartialEq, Eq)]
    struct ScoredStep {
        position: usize,
        target: u32,
        loss: Option<u64>,
        clamps: [u64; 3],
    }

    fn host_loss(
        matrix: &nacre_scorer::QuantizedMatrix,
        read: &[i32],
        pos: usize,
        target: u32,
        clamped: bool,
    ) -> Result<ScoredStep> {
        use nacre_scorer::{
            GroupProjector, Projector, V, jobs::token_loss, nonlinear::rms, quantize_activations,
        };
        let weights = matrix.view();
        let mut saturation = SaturationCounter::default();
        let hidden = rms(read, None, &mut saturation)?;
        let mut input = vec![0; weights.columns];
        input[..hidden.len()].copy_from_slice(&hidden);
        let group_width = weights.group_width();
        let (codes, scales) = quantize_activations(&input, group_width)?;
        let projected = GroupProjector.project(weights, &input)?;
        let mut logits = vec![0; V];
        let mut projected_clamps = 0;
        for (row, logit) in logits[..weights.rows].iter_mut().enumerate() {
            let mut terms = weights
                .row_segments(row)?
                .flat_map(|segment| segment.codes.chunks_exact(group_width).zip(segment.scales));
            let mut sum = 0i128;
            for (activation, peak) in codes.chunks_exact(group_width).zip(scales.iter().copied()) {
                let (weight, scale) = terms.next().expect("ordered head group");
                let dot: i128 = weight
                    .iter()
                    .zip(activation)
                    .map(|(&w, &a)| i128::from(w) * i128::from(a))
                    .sum();
                sum += dot * i128::from(peak) * i128::from(*scale);
            }
            assert!(terms.next().is_none());
            let rounded = nearest(sum, 270_599_716_864);
            *logit = rounded.clamp(-i128::from(ACTIVATION_MAX), i128::from(ACTIVATION_MAX)) as i32;
            projected_clamps += u64::from(rounded != i128::from(*logit));
        }
        assert_same(
            &logits[..weights.rows],
            &projected.values,
            "host continuation",
            "logits",
        );
        assert_eq!(projected_clamps, projected.saturations);
        Ok(ScoredStep {
            position: pos + 1,
            target,
            // Position zero is unscored context, but its recurrence is live.
            loss: (pos != 0)
                .then(|| token_loss(&logits, target))
                .transpose()?,
            clamps: [
                u64::from(clamped),
                u64::try_from(saturation.count()).expect("bounded continuation clamp count"),
                projected_clamps,
            ],
        })
    }

    fn ordered_steps(
        matrix: &nacre_scorer::QuantizedMatrix,
        width: usize,
        order: &[usize],
        device: Option<OrderedDevice<'_>>,
    ) -> Result<[Vec<ScoredStep>; 2]> {
        let device = match device {
            Some(OrderedDevice::Sequence(kernel, meter)) => {
                return sequence_checks::snapshots(matrix, width, kernel, meter);
            }
            Some(OrderedDevice::Column(kernel, meter)) => Some((kernel, meter)),
            None => None,
        };
        let mut states = [vec![0; width], vec![0; width]];
        let mut outputs = [Vec::new(), Vec::new()];
        let mut buffers = device
            .map(|(kernel, _)| kernel.prepare(width))
            .transpose()?;
        for &sequence in order {
            let pos = outputs[sequence].len();
            let mut case = Case::new(width);
            case.old.copy_from_slice(&states[sequence]);
            case.column = sequence;
            case.key[0] = P - 16384;
            case.query[0] = P / 3;
            case.query[width - 1] = -P / 8;
            case.key[width - 1] = P / 256;
            case.decay.fill(P / 2);
            case.beta = (P / 2) as u32;
            case.value = [A, -A, A / 2][pos] * (sequence as i32 + 1);
            let expected = reference(&case)?;
            let (mut next, read) = case.serial()?;
            assert_eq!(next, expected.state);
            assert_eq!(read, expected.read);
            let read = if let (Some(buffers), Some((_, meter))) = (&mut buffers, device) {
                let label = format!("sequence {sequence} position {}", pos + 1);
                let loaded = load(&label, buffers, &case, meter)?;
                next.fill(POISON);
                let mut stats = Submission::default();
                let result = loaded.advance(&mut next, &mut stats)?;
                assert_eq!(
                    (
                        stats.submissions,
                        stats.completion_waits,
                        stats.failed_completions
                    ),
                    (1, 1, 0)
                );
                assert!(stats.gpu_ns.is_some_and(|ns| ns > 0));
                assert_same(&next, &expected.state, &label, "resumed state");
                assert_eq!(result, expected.read, "{label} read");
                println!(
                    "{label} continued from prior returned S, gpu_ns={:?} transfers={:?}",
                    stats.gpu_ns, stats.transfers
                );
                result
            } else {
                read
            };
            states[sequence] = next;
            let mut reads = vec![0; width];
            reads[sequence] = read.value;
            outputs[sequence].push(host_loss(matrix, &reads, pos, 0, read.clamped)?);
        }
        Ok(outputs)
    }

    #[derive(Clone, Copy)]
    enum OrderedDevice<'a> {
        Column(&'a ColumnKernel<'a>, &'a Meter),
        Sequence(&'a SequenceKernel<'a>, &'a Meter),
    }

    fn checked_snapshots(device: Option<OrderedDevice<'_>>) -> Result<()> {
        use nacre_model::{Config, GrowthAxis, Profile};
        use nacre_scorer::QuantizedMatrix;
        use nacre_store::{
            Block, Geometry as Layout, Manifest, Patch, Point, Release, Store, StructuralChange,
            zero_hash,
        };
        struct FixtureDir(std::path::PathBuf);
        impl Drop for FixtureDir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let path = std::env::temp_dir().join(format!(
            "nacre-mp-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&path).unwrap();
        let dir = FixtureDir(path);
        let store = Store::open(&dir.0).unwrap();
        const HEAD: &str = "lm_head.weight";
        for (config, stride) in [(Config::nacre_tiny(), 16), (Config::nacre(), 256)] {
            let profile = config.profile;
            let build = |cfg, edited| {
                let manifest = Manifest::build(cfg, |spec, geometry, chunk| {
                    let n = geometry.chunk_elements(chunk)?;
                    if spec.name != HEAD || chunk != 0 {
                        return zero_hash(n);
                    }
                    let mut data = vec![0u8; n * 4];
                    for row in 0..4 {
                        for col in 0..stride {
                            let polarity = if edited && row == 0 && col < stride.min(64) {
                                -1.0
                            } else {
                                1.0
                            };
                            let value = polarity * ((row * 11 + col * 3) % 17 + 1) as f32 / 8.0;
                            data.as_chunks_mut::<4>().0[row * stride + col] = value.to_le_bytes();
                        }
                    }
                    store.put_field(&data)
                })
                .unwrap();
                store.put_manifest(&manifest).unwrap();
                manifest
            };
            let original = build(config.clone(), false);
            let edited = build(config.clone(), true);
            let mut models = vec![
                (&original, config.c),
                (&edited, config.c),
                (&original, config.c),
                (&original, config.c),
            ];
            let grown = (profile == Profile::Nacre).then(|| {
                let grown = nacre_store::transition(
                    &config,
                    StructuralChange::Grow(GrowthAxis::KdaChannels, Some(Block::Main(0)), 128),
                )
                .unwrap();
                build(grown, false)
            });
            if let Some(grown) = &grown {
                assert_ne!(original.model_hash(), grown.model_hash());
                assert_eq!(
                    original.tensor(HEAD).unwrap().chunks()[0],
                    grown.tensor(HEAD).unwrap().chunks()[0]
                );
                models.push((grown, 128));
            }
            let patch = |before: &Manifest, after: &Manifest| {
                let endpoint = |m: &Manifest, height: u8| {
                    Release::new(
                        4,
                        0,
                        [height; 32],
                        Point {
                            height: u64::from(height),
                            model: m.model_hash(),
                        },
                    )
                    .unwrap()
                };
                let (a, b) = (endpoint(before, 0), endpoint(after, 1));
                let patch = Patch::build(a, b, before, after.clone()).unwrap();
                let verified = patch
                    .verify(before, |source, target| {
                        assert_eq!((*source, *target), (a, b));
                        Ok(())
                    })
                    .unwrap();
                assert_eq!(
                    store
                        .apply(&verified, |_, _| panic!("all fixture fields are resident"))
                        .unwrap(),
                    after.model_hash()
                );
            };
            patch(&original, &edited);
            patch(&edited, &original);
            if let Some(grown) = &grown {
                patch(&original, grown);
            }
            let mut losses = Vec::new();
            for (index, (manifest, width)) in models.into_iter().enumerate() {
                let cold = Instant::now();
                let opened = Store::open(&dir.0).unwrap();
                let manifest = opened.read_manifest(manifest.model_hash()).unwrap();
                let head = manifest.tensor(HEAD).unwrap();
                let bytes = opened
                    .read_field(head.chunks()[0], head.geometry().chunk_elements(0).unwrap())
                    .unwrap();
                let cold_wall = cold.elapsed();
                let pack = Instant::now();
                let weights: Vec<f32> = bytes.as_chunks::<4>().0[..4 * stride]
                    .iter()
                    .map(|&word| f32::from_le_bytes(word))
                    .collect();
                let matrix = QuantizedMatrix::with_profile(
                    profile,
                    HEAD,
                    Layout::linear(&[4, stride]).unwrap(),
                    &weights,
                )?;
                let pack_wall = pack.elapsed();
                let expected = ordered_steps(&matrix, width, &[0, 0, 0, 1, 1], None)?;
                let start = Instant::now();
                let actual = ordered_steps(&matrix, width, &[1, 0, 0, 1, 0], device)?;
                assert_eq!(actual, expected);
                let totals = actual
                    .each_ref()
                    .map(|sequence| sequence.iter().filter_map(|row| row.loss).sum::<u64>());
                println!(
                    "authenticated {profile:?} model={:?} version={index} width={width} ordered_totals={totals:?} cold_read={cold_wall:?} pack={pack_wall:?} elapsed={:?} host stages=RMS,quantized head,masses,loss",
                    manifest.model_hash(),
                    start.elapsed()
                );
                if index == 0 && device.is_some() {
                    let mut samples = [[0u128; 2]; 3];
                    for (trial, pair) in samples.iter_mut().enumerate() {
                        for i in [trial % 2, (trial + 1) % 2] {
                            let started = Instant::now();
                            let result =
                                ordered_steps(&matrix, width, &[1, 0, 0, 1, 0], [None, device][i])?;
                            assert_eq!(result, expected);
                            pair[i] = started.elapsed().as_nanos();
                        }
                    }
                    let metal = match device {
                        Some(OrderedDevice::Sequence(kernel, _)) if kernel.traced => {
                            "Metal sequence trace with host continuation"
                        }
                        Some(OrderedDevice::Sequence(_, _)) => {
                            "Metal sequence with host continuation"
                        }
                        _ => "Metal column with host continuation",
                    };
                    for (i, backend) in ["CPU", metal].into_iter().enumerate() {
                        let raw = samples.map(|pair| pair[i]);
                        let mut sorted = raw;
                        sorted.sort_unstable();
                        println!(
                            "{profile:?} ordered continuation {backend} verified_wall_ns={raw:?} median={} worst={}",
                            sorted[1], sorted[2]
                        );
                    }
                }
                losses.push(totals);
            }
            assert_ne!(losses[0], losses[1], "edited head group affects the loss");
            assert_eq!(losses[0], losses[2], "rollback");
            assert_eq!(losses[0], losses[3], "cold reopen");
        }
        Ok(())
    }

    fn admission_trial(kernel: &ColumnKernel<'_>, case: &Case) -> Result<(Vec<i64>, ColumnRead)> {
        let mut buffers = kernel.prepare(case.old.len())?;
        let mut values = vec![0; case.old.len()];
        let step = case.step(&mut values);
        let mut stats = Submission::default();
        let loaded = buffers.upload(&case.old, &step, case.column, &mut stats)?;
        let mut next = vec![POISON; case.old.len()];
        let read = loaded.advance(&mut next, &mut stats)?;
        Ok((next, read))
    }

    fn admission(case: &Case, placement: Placement) -> Result<()> {
        use ResourceKind::*;
        let cancel = Cancellation::default();
        let meter = Meter::new(limits(), cancel.clone());
        let device = Device::new_metered(meter.clone(), placement)?;
        let setup_before = meter.usage();
        let kernel = ColumnKernel::new(&device)?;
        let before = meter.usage();
        let expected = reference(case)?;
        let first = admission_trial(&kernel, case)?;
        assert_eq!(first, (expected.state, expected.read));
        let usage = meter.usage();
        for kind in [
            HostBytes,
            DeviceBytes,
            ScratchBytes,
            Work,
            Submissions,
            Waits,
            UploadCalls,
            UploadBytes,
            DownloadCalls,
            DownloadBytes,
            SetupCalls,
        ] {
            let demand = match kind {
                HostBytes | DeviceBytes | ScratchBytes => usage.peak_held.get(kind),
                SetupCalls => before.completed.get(kind) - setup_before.completed.get(kind),
                _ => usage.completed.get(kind) - before.completed.get(kind),
            };
            assert!(demand > 0);
            for allowance in [0, demand - 1, demand, demand + 1] {
                let credit = meter.remaining(kind) - allowance;
                let block = meter.reserve(
                    Amounts::default().with(kind, credit),
                    Phase::Forward,
                    placement,
                )?;
                let previous = meter.usage();
                let result = if kind == SetupCalls {
                    ColumnKernel::new(&device).and_then(|kernel| admission_trial(&kernel, case))
                } else {
                    admission_trial(&kernel, case)
                };
                let current = meter.usage();
                if allowance < demand {
                    assert!(
                        matches!(result, Err(Error::Resource(r)) if r.kind == kind && r.cause == Cause::Limit && r.placement == placement),
                        "{kind:?} allowance={allowance}, demand={demand}: {result:?}"
                    );
                    assert_eq!(
                        current.attempted.get(Submissions),
                        previous.attempted.get(Submissions)
                    );
                    assert!(
                        current.attempted.get(kind) - previous.attempted.get(kind) <= allowance
                    );
                } else {
                    assert_eq!(result?, first, "{kind:?} allowance={allowance}");
                }
                assert_eq!(current.live, Amounts::default());
                assert_eq!(current.held, previous.held);
                drop(block);
                assert_eq!(meter.usage().held, Amounts::default());
            }
            println!("admission {kind:?} observed_demand={demand} checked zero and D-1/D/D+1");
        }
        // Two small cumulative requests consume the full credit. A third
        // cannot submit until a fresh caller allowance is available.
        let work = (4 * case.old.len() + 3) as u128;
        let credit = meter.remaining(Work) - 2 * work;
        let block = meter.reserve(
            Amounts::default().with(Work, credit),
            Phase::Forward,
            placement,
        )?;
        let mut buffers = kernel.prepare(case.old.len())?;
        let mut values = vec![0; case.old.len()];
        let step = case.step(&mut values);
        let loaded = buffers.upload(&case.old, &step, case.column, &mut Submission::default())?;
        let mut next = vec![POISON; case.old.len()];
        for _ in 0..2 {
            assert_eq!(
                loaded.advance(&mut next, &mut Submission::default())?,
                first.1
            );
            assert_eq!(next, first.0);
        }
        assert!(
            matches!(loaded.advance(&mut next, &mut Submission::default()), Err(Error::Resource(r)) if r.kind == Work && r.cause == Cause::Limit)
        );
        drop(block);
        // A live reservation is visible to a second contender on this meter.
        let available = meter.remaining(Work);
        let hold = meter.reserve(
            Amounts::default().with(Work, available),
            Phase::Forward,
            placement,
        )?;
        std::thread::scope(|scope| {
            scope.spawn(|| assert!(matches!(meter.reserve(Amounts::default().with(Work, 1), Phase::Forward, placement), Err(Error::Resource(r)) if r.kind == Work && r.available == 0))).join().unwrap();
        });
        drop(hold);
        let mut larger = Case::new(192);
        larger.old.fill(3 * P);
        larger.query[191] = P / 2;
        let big = reference(&larger)?;
        let block = meter.reserve(
            Amounts::default().with(Work, meter.remaining(Work) - work),
            Phase::Forward,
            placement,
        )?;
        assert!(
            matches!(admission_trial(&kernel, &larger), Err(Error::Resource(r)) if r.kind == Work && r.cause == Cause::Limit)
        );
        drop(block);
        assert_eq!(admission_trial(&kernel, &larger)?, (big.state, big.read));

        let before = meter.usage();
        cancel.cancel();
        let mut stats = Submission::default();
        assert!(
            matches!(loaded.advance(&mut next, &mut stats), Err(Error::Resource(r)) if r.cause == Cause::Cancelled)
        );
        assert_eq!(next, first.0);
        assert_eq!(meter.usage(), before);
        assert_eq!((stats.submissions, stats.completion_waits), (0, 0));
        drop(buffers);
        assert_eq!(meter.usage().live, Amounts::default());
        Ok(())
    }

    pub(super) fn device_checks() -> Result<()> {
        use ResourceKind::*;
        let fixtures = fixtures()?;
        let placement = Device::system_placement(0).expect("M-P requires a usable Metal device");
        let meter = Meter::new(limits(), Cancellation::default());
        let start = Instant::now();
        let device = Device::new_metered(meter.clone(), placement)?;
        let default_setup = start.elapsed();
        let start = Instant::now();
        let kernel = ColumnKernel::new(&device)?;
        let trace = ColumnKernel::compile(&device, true)?;
        println!(
            "M-P {} {placement:?} default_setup={default_setup:?} column_compile={:?}",
            device.width_device_info(),
            start.elapsed()
        );
        assert_eq!(
            meter.usage().completed.get(SetupCalls),
            Device::SETUP_CALLS + 4
        );
        assert!(
            matches!(device.buffer_bytes::<i64>(usize::MAX), Err(Error::Resource(r)) if r.cause == Cause::SizeOverflow)
        );
        for (name, case) in &fixtures {
            let expected = reference(case)?;
            let width = expected.state.len();
            let start = Instant::now();
            let mut plain_buffers = kernel.prepare(width)?;
            let mut traced_buffers = trace.prepare(width)?;
            println!(
                "{name} two column buffer allocations wall={:?}",
                start.elapsed()
            );
            let plain = load(name, &mut plain_buffers, case, &meter)?;
            let traced = load(name, &mut traced_buffers, case, &meter)?;
            for variant in [&plain, &traced] {
                run_checked(
                    &format!("{name} parity before timing"),
                    variant,
                    &expected,
                    &meter,
                )?;
            }
            if ["standalone step 2", "mixed width 64", "mixed width 1088"].contains(&name.as_str())
            {
                let variants = [&plain, &traced];
                let mut times = [[(0u128, 0u64); 2]; 3];
                for (trial, pair) in times.iter_mut().enumerate() {
                    for i in [trial % 2, (trial + 1) % 2] {
                        pair[i] = run_checked(
                            &format!("{name} trial {trial}"),
                            variants[i],
                            &expected,
                            &meter,
                        )?;
                    }
                }
                for (i, entry) in [COLUMN, TRACE].into_iter().enumerate() {
                    let samples = times.map(|pair| pair[i]);
                    let mut wall = samples.map(|s| s.0);
                    let mut gpu = samples.map(|s| s.1);
                    wall.sort_unstable();
                    gpu.sort_unstable();
                    println!(
                        "{name} {entry} samples={samples:?} wall_ns_median={} wall_ns_worst={} gpu_ns_median={} gpu_ns_worst={}",
                        wall[1], wall[2], gpu[1], gpu[2]
                    );
                }
            }
        }
        for ((case, field), message) in invalid_cases().into_iter().zip([
            "Metal KDA memory overflow",
            "Metal KDA delta overflow",
            "Metal KDA state overflow",
        ]) {
            let mut buffers = kernel.prepare(case.old.len())?;
            let loaded = load(field, &mut buffers, &case, &meter)?;
            let mut next = vec![POISON; case.old.len()];
            let mut stats = Submission::default();
            assert_eq!(
                loaded.advance(&mut next, &mut stats),
                Err(Error::Projection(message))
            );
            assert_eq!(next, vec![POISON; case.old.len()]);
            assert_eq!((stats.submissions, stats.completion_waits), (1, 1));
            assert_eq!(stats.transfers.readback_bytes, 8);
        }
        run_faults(&kernel, &trace, &fixtures[1].1, &meter, placement)?;
        admission(&fixtures[1].1, placement)?;
        checked_snapshots(Some(OrderedDevice::Column(&kernel, &meter)))?;
        let live = meter.usage();
        assert_eq!(live.live, Amounts::default());
        assert_eq!(live.held, Amounts::default());
        assert_eq!(live.uncertain, Amounts::default());
        assert_eq!(live.failed.get(Waits), 1);
        println!("M-P final metered counters {live:?}");
        Ok(())
    }
    pub(super) mod sequence_checks {
        use super::*;
        use nacre_scorer::QuantizedMatrix;

        const UNWRITTEN: ColumnRead = ColumnRead {
            value: i32::MIN,
            clamped: true,
        };

        struct Example<'a> {
            key: (usize, usize),
            width: usize,
            heads: usize,
            steps: Vec<Step<'a>>,
            seed: Vec<i64>,
            reads: Vec<ColumnRead>,
            history: Vec<i64>,
        }

        fn values(key: (usize, usize), width: usize, heads: usize, length: usize) -> Vec<i32> {
            (0..length * heads * width)
                .map(|i| A * ((i * 3 + i / width + key.0 + key.1) as i32 % 13 - 6))
                .collect()
        }

        fn example(
            key: (usize, usize),
            width: usize,
            heads: usize,
            values: &[i32],
        ) -> Result<Example<'_>> {
            let steps = values
                .chunks_exact(width)
                .enumerate()
                .map(|(i, value)| {
                    let mut key = vec![0; width];
                    let mut query = vec![0; width];
                    key[i % width] = P / 2;
                    key[(i + 1) % width] = -P / 8;
                    query[i % width] = P - 1;
                    query[(i + 2) % width] = -P / 3;
                    Step {
                        value,
                        normalized: Normalized { key, query },
                        beta: [0, P, P / 2, P - 1, 1][i % 5] as u32,
                        decay: (0..width)
                            .map(|row| [P, P / 2, P - 1, 0][(row + i) % 4])
                            .collect(),
                    }
                })
                .collect::<Vec<_>>();
            let seed = (0..width * width * heads)
                .map(|i| {
                    let sign = if (i + key.0 + key.1).is_multiple_of(2) {
                        1
                    } else {
                        -1
                    };
                    sign * if i % 11 < 2 {
                        (1 << 60) + i as i64
                    } else {
                        i as i64 * P / 8 + 1
                    }
                })
                .collect::<Vec<_>>();
            let (reads, history) = serial(width, heads, &seed, &steps)?;
            assert!(reads.iter().any(|r| r.clamped));
            assert!(reads.iter().any(|r| !r.clamped && r.value != 0));
            Ok(Example {
                key,
                width,
                heads,
                steps,
                seed,
                reads,
                history,
            })
        }

        /// Independent CPU sessions and a separate i128 calculation of each
        /// pre-clamp read, in the same increasing key-row order as 03.
        fn serial(
            width: usize,
            heads: usize,
            seed: &[i64],
            steps: &[Step<'_>],
        ) -> Result<(Vec<ColumnRead>, Vec<i64>)> {
            let mut states = seed
                .chunks_exact(width * width)
                .map(|s| HeadState::from_cells(width, s.to_vec()))
                .collect::<Result<Vec<_>>>()?;
            assert_eq!(states.len(), heads);
            let mut reads = Vec::new();
            let mut history = Vec::new();
            for (i, step) in steps.iter().enumerate() {
                let state = &mut states[i % heads];
                let mut saturation = SaturationCounter::default();
                let row = state.step(
                    &step.normalized,
                    step.value,
                    &step.decay,
                    step.beta,
                    &mut saturation,
                )?;
                history.extend_from_slice(state.cells());
                let mut clamps = 0;
                for (col, value) in row.into_iter().enumerate() {
                    let sum = step
                        .normalized
                        .query
                        .iter()
                        .zip(state.cells().chunks_exact(width))
                        .map(|(&q, cells)| i128::from(q) * i128::from(cells[col]))
                        .sum();
                    let rounded = nearest(sum, i128::from(P) * 16384);
                    let expected =
                        rounded.clamp(-i128::from(ACTIVATION_MAX), i128::from(ACTIVATION_MAX));
                    assert_eq!(
                        i128::from(value),
                        expected,
                        "CPU head step={i} column={col}"
                    );
                    let clamped = rounded != expected;
                    clamps += u64::from(clamped);
                    reads.push(ColumnRead { value, clamped });
                }
                assert_eq!(saturation.count(), u128::from(clamps));
            }
            Ok((reads, history))
        }

        impl Example<'_> {
            fn len(&self) -> usize {
                self.steps.len() / self.heads
            }

            fn state<'a>(&self, kernel: &SequenceKernel<'a>) -> Result<SequenceState<'a>> {
                let start = Instant::now();
                let mut stats = Submission::default();
                let state =
                    kernel.state(self.key, 0, self.width, self.heads, &self.seed, &mut stats)?;
                assert_eq!(stats.transfers.uploads, 1);
                assert_eq!(
                    stats.transfers.upload_bytes,
                    size_of_val(self.seed.as_slice())
                );
                println!(
                    "state setup {:?} k={} heads={} wall={:?} transfers={:?}",
                    self.key,
                    self.width,
                    self.heads,
                    start.elapsed(),
                    stats.transfers
                );
                Ok(state)
            }

            fn accepted(&self, position: usize) -> &[i64] {
                let cells = self.width * self.width * self.heads;
                if position == 0 {
                    &self.seed
                } else {
                    &self.history[(position - 1) * cells..position * cells]
                }
            }
        }

        struct Trial<'a, 'device> {
            example: &'a Example<'a>,
            state: &'a mut SequenceState<'device>,
            positions: Range<usize>,
            reads: Vec<ColumnRead>,
            history: Option<Vec<i64>>,
        }

        impl<'a, 'device> Trial<'a, 'device> {
            fn new(
                example: &'a Example<'a>,
                state: &'a mut SequenceState<'device>,
                positions: Range<usize>,
                traced: bool,
            ) -> Self {
                let reads = positions.len() * example.heads * example.width;
                Self {
                    example,
                    state,
                    positions,
                    reads: vec![UNWRITTEN; reads],
                    history: traced.then(|| vec![POISON; reads * example.width]),
                }
            }

            fn run(&mut self) -> SequenceRun<'_, 'device> {
                let heads = self.example.heads;
                SequenceRun {
                    state: self.state,
                    start: self.positions.start,
                    steps: &self.example.steps
                        [self.positions.start * heads..self.positions.end * heads],
                    reads: &mut self.reads,
                    history: self.history.as_deref_mut(),
                }
            }

            fn compare(&self) -> u64 {
                let example = self.example;
                let label = format!(
                    "sequence/layer {:?}, positions {:?}, k={}",
                    example.key, self.positions, example.width
                );
                assert_eq!(self.state.position, self.positions.end, "{label}");
                let width = example.heads * example.width;
                let first = self.positions.start * width;
                let end = self.positions.end * width;
                assert_same(
                    &self.reads,
                    &example.reads[first..end],
                    &label,
                    "ordered reads",
                );
                if let Some(history) = &self.history {
                    assert_same(
                        history,
                        &example.history[first * example.width..end * example.width],
                        &label,
                        "history cells",
                    );
                }
                self.reads.iter().map(|row| u64::from(row.clamped)).sum()
            }

            fn still_at_boundary(&self) -> Result<()> {
                assert_eq!(self.state.position, self.positions.start);
                assert!(self.reads.iter().all(|&read| read == UNWRITTEN));
                assert!(self.history.iter().flatten().all(|&x| x == POISON));
                audit_state(self.state, self.example.accepted(self.positions.start))
            }
        }

        fn audit_state(state: &SequenceState<'_>, expected: &[i64]) -> Result<()> {
            let mut stats = Submission::default();
            let mut actual = vec![POISON; expected.len()];
            assert_eq!(state.checkpoint(&mut actual, &mut stats)?, state.position);
            assert_same(
                &actual,
                expected,
                &format!("{:?} at {}", state.key, state.position),
                "committed state",
            );
            assert_eq!(stats.transfers.readback_bytes, size_of_val(expected));
            Ok(())
        }

        fn checked<'device>(
            kernel: &SequenceKernel<'device>,
            trials: &mut [Trial<'_, 'device>],
            meter: &Meter,
        ) -> Result<(u128, u64)> {
            checked_with_output(kernel, trials, meter, true)
        }

        fn checked_with_output<'device>(
            kernel: &SequenceKernel<'device>,
            trials: &mut [Trial<'_, 'device>],
            meter: &Meter,
            report: bool,
        ) -> Result<(u128, u64)> {
            use ResourceKind::*;
            let before = meter.usage();
            let mut stats = Submission::default();
            let start = Instant::now();
            let (result, fallbacks) = count_fallbacks(|| {
                let mut runs = trials.iter_mut().map(Trial::run).collect::<Vec<_>>();
                kernel.advance(&mut runs, &mut stats)
            });
            let mut traffic = result?;
            let allocation_ns = std::mem::take(&mut traffic.allocation_ns);
            let packing_ns = std::mem::take(&mut traffic.packing_ns);
            let mut expected = SequenceTraffic::default();
            let mut work = 0;
            let mut uploads = 0;
            let mut downloads = 0;
            let mut clamped = 0;
            for trial in trials.iter() {
                let (k, heads, length) = (
                    trial.example.width,
                    trial.example.heads,
                    trial.positions.len(),
                );
                let (lanes, _, local) = kernel.tile(k)?;
                let useful = k as u128 * heads as u128;
                let cells = useful * k as u128;
                expected.launches += 1;
                expected.useful_columns += useful;
                expected.issued_lanes += (k.div_ceil(lanes) * lanes) as u128 * heads as u128;
                expected.state_loads += cells;
                expected.state_stores += cells;
                if !local {
                    expected.spill_stores += cells * (2 * length as u128 - 1);
                    expected.spill_loads += cells * (2 * length as u128 - 1);
                }
                work += (4 * k as u128 + 3) * useful * length as u128;
                uploads += length * heads * (4 * k + 1) * 4;
                downloads += heads * k * 4 + length * heads * k * 8;
                downloads += trial
                    .history
                    .as_ref()
                    .map_or(0, |h| size_of_val(h.as_slice()));
                clamped += trial.compare();
            }
            assert_eq!(traffic, expected);
            assert_eq!(fallbacks, FallbackCounts::default());
            assert_eq!(
                (
                    stats.submissions,
                    stats.completion_waits,
                    stats.failed_completions,
                    stats.tile_launches
                ),
                (1, 1, 0, trials.len())
            );
            assert_eq!(
                stats.transfers,
                TransferCounts {
                    uploads: trials.len(),
                    upload_bytes: uploads,
                    readbacks: trials.len() * (2 + usize::from(kernel.traced)),
                    readback_bytes: downloads
                }
            );
            let after = meter.usage();
            assert_eq!(after.failed, before.failed);
            assert_eq!(after.uncertain, before.uncertain);
            for (kind, units) in [
                (Work, work),
                (Submissions, 1),
                (Waits, 1),
                (UploadCalls, trials.len() as u128),
                (UploadBytes, uploads as u128),
                (DownloadCalls, stats.transfers.readbacks as u128),
                (DownloadBytes, downloads as u128),
            ] {
                assert_eq!(
                    after.completed.get(kind) - before.completed.get(kind),
                    units,
                    "{kind:?}"
                );
                assert_eq!(
                    after.attempted.get(kind) - before.attempted.get(kind),
                    units,
                    "{kind:?}"
                );
            }
            let gpu = stats
                .gpu_ns
                .filter(|&x| x > 0)
                .expect("KDA sequence GPU interval");
            for trial in trials.iter() {
                audit_state(trial.state, trial.example.accepted(trial.positions.end))?;
            }
            let wall = start.elapsed().as_nanos();
            if report {
                for trial in trials.iter() {
                    let k = trial.example.width;
                    let (lanes, scratch, local) = kernel.tile(k)?;
                    println!(
                        "shape {:?} k={k} heads={} steps={} lanes={lanes} groups_x={} local={local} threadgroup_bytes={scratch} checkpoint_readback_bytes={}",
                        trial.example.key,
                        trial.example.heads,
                        trial.positions.len(),
                        k.div_ceil(lanes),
                        size_of_val(trial.example.seed.as_slice())
                    );
                }
                let digest = trials.iter().flat_map(|t| &t.reads).fold(
                    0xcbf2_9ce4_8422_2325u64,
                    |sum, read| {
                        (sum ^ ((read.value as u64) << 1) ^ u64::from(read.clamped))
                            .wrapping_mul(0x100_0000_01b3)
                    },
                );
                println!(
                    "kernel={} finish=wide placement={:?} {traffic:?} work={work} clamps={clamped} transfers={:?} instrumentation_history_bytes={} submissions=1 waits=1 fallbacks={fallbacks:?} gpu_ns={gpu} allocation_ns={allocation_ns} packing_ns={packing_ns} verified_wall_ns={wall} digest={digest:016x}",
                    if kernel.traced {
                        SEQUENCE_TRACE
                    } else {
                        SEQUENCE
                    },
                    kernel.device.placement(),
                    stats.transfers,
                    trials
                        .iter()
                        .filter_map(|t| t.history.as_ref())
                        .map(|h| size_of_val(h.as_slice()))
                        .sum::<usize>()
                );
            }
            Ok((wall, gpu))
        }

        fn scheduled(kernel: &SequenceKernel<'_>, meter: &Meter) -> Result<()> {
            let a = values((4, 1), 8, 2, 249);
            let b = values((4, 2), 8, 1, 250);
            let c = values((7, 1), 64, 2, 251);
            let a = example((4, 1), 8, 2, &a)?;
            let b = example((4, 2), 8, 1, &b)?;
            let c = example((7, 1), 64, 2, &c)?;
            let (mut sa, mut sb, mut sc) = (a.state(kernel)?, b.state(kernel)?, c.state(kernel)?);
            checked(
                kernel,
                &mut [Trial::new(&a, &mut sa, 0..a.len(), true)],
                meter,
            )?;
            checked(
                kernel,
                &mut [Trial::new(&b, &mut sb, 0..b.len(), true)],
                meter,
            )?;
            checked(
                kernel,
                &mut [Trial::new(&c, &mut sc, 0..c.len(), true)],
                meter,
            )?;
            let (mut sa, mut sb, mut sc) = (a.state(kernel)?, b.state(kernel)?, c.state(kernel)?);
            // Change the row order between slabs, with two layers of the
            // same sequence and no obligation to advance them in lockstep.
            checked(
                kernel,
                &mut [
                    Trial::new(&c, &mut sc, 0..1, true),
                    Trial::new(&a, &mut sa, 0..2, true),
                ],
                meter,
            )?;
            checked(
                kernel,
                &mut [
                    Trial::new(&b, &mut sb, 0..b.len() - 1, true),
                    Trial::new(&c, &mut sc, 1..c.len() - 1, true),
                    Trial::new(&a, &mut sa, 2..a.len(), true),
                ],
                meter,
            )?;
            checked(
                kernel,
                &mut [
                    Trial::new(&c, &mut sc, c.len() - 1..c.len(), true),
                    Trial::new(&b, &mut sb, b.len() - 1..b.len(), true),
                ],
                meter,
            )?;
            Ok(())
        }

        fn faults(kernel: &SequenceKernel<'_>, meter: &Meter, placement: Placement) -> Result<()> {
            use ResourceKind::*;
            let a = values((0, 0), 8, 2, 4);
            let b = values((1, 0), 64, 2, 5);
            let a = example((0, 0), 8, 2, &a)?;
            let b = example((1, 0), 64, 2, &b)?;
            let (mut sa, mut sb) = (a.state(kernel)?, b.state(kernel)?);
            checked(
                kernel,
                &mut [
                    Trial::new(&a, &mut sa, 0..2, true),
                    Trial::new(&b, &mut sb, 0..1, true),
                ],
                meter,
            )?;
            for past in [0, 3] {
                let mut stats = Submission::default();
                let mut reversed = Trial::new(&a, &mut sa, past..past + 1, true);
                let before = meter.usage();
                assert_eq!(
                    kernel.advance(&mut [reversed.run()], &mut stats),
                    Err(Error::Shape("Metal KDA sequence boundary"))
                );
                assert_eq!(meter.usage().attempted, before.attempted);
                assert_eq!(sa.position, 2);
            }
            let mut duplicate = a.state(kernel)?;
            let mut first = a.state(kernel)?;
            let mut overlap = [
                Trial::new(&a, &mut first, 0..1, true),
                Trial::new(&a, &mut duplicate, 0..2, true),
            ];
            let mut runs = overlap.iter_mut().map(Trial::run).collect::<Vec<_>>();
            assert_eq!(
                kernel.advance(&mut runs, &mut Submission::default()),
                Err(Error::Shape("overlapping Metal KDA sequence runs"))
            );
            drop(runs);
            for trial in &overlap {
                trial.still_at_boundary()?;
            }
            for completion in [false, true] {
                let mut attempts = [
                    Trial::new(&a, &mut sa, 2..a.len(), true),
                    Trial::new(&b, &mut sb, 1..b.len(), true),
                ];
                let mut stats = Submission::default();
                kernel.device.fail_next_completion.set(completion);
                let before = meter.usage();
                let mut runs = attempts.iter_mut().map(Trial::run).collect::<Vec<_>>();
                let error = kernel
                    .advance_inner(&mut runs, &mut stats, !completion)
                    .unwrap_err();
                drop(runs);
                let after = meter.usage();
                let work = (4 * 8 + 3) * 8 * 2 * 2 + (4 * 64 + 3) * 64 * 2 * 4;
                assert_eq!(after.attempted.get(Work) - before.attempted.get(Work), work);
                assert_eq!(
                    (
                        stats.submissions,
                        stats.completion_waits,
                        stats.tile_launches
                    ),
                    (1, 1, 2)
                );
                assert_eq!(stats.failed_completions, usize::from(completion));
                assert_eq!(
                    after.failed.get(Waits) - before.failed.get(Waits),
                    u128::from(completion)
                );
                if completion {
                    assert!(
                        matches!(error, Error::Resource(r) if r.kind == Waits && r.phase == Phase::Completion && r.cause == Cause::Device && r.placement == placement)
                    );
                    assert_eq!(stats.transfers.readbacks, 0);
                    assert_eq!(after.failed.get(Work) - before.failed.get(Work), work);
                } else {
                    assert_eq!(
                        error,
                        Error::Projection("injected Metal KDA last cell failure")
                    );
                    assert_eq!(after.completed.get(Work) - before.completed.get(Work), work);
                    assert_eq!(stats.transfers.readbacks, 2); // statuses only
                }
                for trial in &attempts {
                    trial.still_at_boundary()?;
                }
                assert_eq!((after.live, after.held), (before.live, before.held));
                println!(
                    "resumed fault completion={completion} error={error:?} attempted_work={work} transfers={:?} no states or reads published",
                    stats.transfers
                );
            }
            // Explicit permissive replay with remaining shared credit. It is
            // independent of the subsequent strict device retry.
            let work = (4 * 8 + 3) * 8 * 2 * 2 + (4 * 64 + 3) * 64 * 2 * 4;
            let mut credit = meter.reserve(
                Amounts::default().with(Work, work),
                Phase::Replay,
                Placement::Cpu,
            )?;
            let attempt = credit.issue(DeviceCall::Work(work))?;
            for (example, state) in [(&a, &sa), (&b, &sb)] {
                let mut seed = vec![POISON; example.seed.len()];
                let mut checkpoint = Submission::default();
                let start = state.checkpoint(&mut seed, &mut checkpoint)?;
                println!(
                    "CPU replay source {:?} position={start} transfers={:?}",
                    state.key, checkpoint.transfers
                );
                let (reads, cells) = serial(
                    example.width,
                    example.heads,
                    &seed,
                    &example.steps[start * example.heads..],
                )?;
                let first = start * example.heads * example.width;
                assert_same(
                    &reads,
                    &example.reads[first..],
                    "explicit CPU replay",
                    "reads",
                );
                assert_same(
                    &cells,
                    &example.history[first * example.width..],
                    "explicit CPU replay",
                    "states",
                );
            }
            attempt.finish(Outcome::Completed);
            println!("explicit CPU replay work={work} sequences=2 real_device_work=0");
            checked(
                kernel,
                &mut [
                    Trial::new(&a, &mut sa, 2..a.len(), true),
                    Trial::new(&b, &mut sb, 1..b.len(), true),
                ],
                meter,
            )?;
            Ok(())
        }

        fn admission(placement: Placement) -> Result<()> {
            use ResourceKind::*;
            let cancel = Cancellation::default();
            let meter = Meter::new(limits(), cancel.clone());
            let device = Device::new_metered(meter.clone(), placement)?;
            let setup = meter.usage();
            let kernel = SequenceKernel::compile(&device, true)?;
            assert_eq!(
                meter.usage().completed.get(SetupCalls) - setup.completed.get(SetupCalls),
                2
            );
            let value = values((2, 0), 8, 2, 3);
            let example = example((2, 0), 8, 2, &value)?;
            let mut state = example.state(&kernel)?;
            let initial = meter.usage();
            checked(
                &kernel,
                &mut [Trial::new(&example, &mut state, 0..1, true)],
                &meter,
            )?;
            // checked performs a separately metered accepted-bank audit.
            let measured = meter.usage();
            for kind in [
                HostBytes,
                DeviceBytes,
                ScratchBytes,
                Work,
                Submissions,
                Waits,
                UploadCalls,
                UploadBytes,
                DownloadCalls,
                DownloadBytes,
                SetupCalls,
            ] {
                let demand = match kind {
                    HostBytes | DeviceBytes | ScratchBytes => {
                        measured.peak_held.get(kind) - initial.held.get(kind)
                    }
                    DownloadCalls => measured.completed.get(kind) - initial.completed.get(kind) - 1,
                    DownloadBytes => {
                        measured.completed.get(kind)
                            - initial.completed.get(kind)
                            - size_of_val(example.seed.as_slice()) as u128
                    }
                    SetupCalls => initial.completed.get(kind) - setup.completed.get(kind),
                    _ => measured.completed.get(kind) - initial.completed.get(kind),
                };
                assert!(demand > 0);
                for allowance in [0, demand - 1, demand, demand + 1] {
                    let mut state = example.state(&kernel)?;
                    let block = meter.reserve(
                        Amounts::default().with(kind, meter.remaining(kind) - allowance),
                        Phase::Forward,
                        placement,
                    )?;
                    let prior = meter.usage();
                    let mut stats = Submission::default();
                    let mut trial = Trial::new(&example, &mut state, 0..1, true);
                    let result = if kind == SetupCalls {
                        SequenceKernel::compile(&device, true)
                            .and_then(|alternate| alternate.advance(&mut [trial.run()], &mut stats))
                    } else {
                        kernel.advance(&mut [trial.run()], &mut stats)
                    };
                    let after = meter.usage();
                    assert_eq!((after.live, after.held), (prior.live, prior.held));
                    assert!(after.attempted.get(kind) - prior.attempted.get(kind) <= allowance);
                    drop(block);
                    if allowance < demand {
                        assert!(
                            matches!(result, Err(Error::Resource(r)) if r.kind == kind && r.cause == Cause::Limit && r.placement == placement),
                            "{kind:?} allowance={allowance}, demand={demand}: {result:?}"
                        );
                        assert_eq!(stats.submissions, 0);
                        trial.still_at_boundary()?;
                    } else {
                        result?;
                        trial.compare();
                        audit_state(trial.state, example.accepted(1))?;
                    }
                }
                println!(
                    "sequence admission {kind:?} observed_demand={demand} checked zero and D-1/D/D+1"
                );
            }
            let work = (4 * 8 + 3) * 8 * 2;
            let block = meter.reserve(
                Amounts::default().with(Work, meter.remaining(Work) - 2 * work),
                Phase::Forward,
                placement,
            )?;
            let mut state = example.state(&kernel)?;
            for position in 0..2 {
                checked(
                    &kernel,
                    &mut [Trial::new(
                        &example,
                        &mut state,
                        position..position + 1,
                        true,
                    )],
                    &meter,
                )?;
            }
            let mut blocked = Trial::new(&example, &mut state, 2..3, true);
            assert!(
                matches!(kernel.advance(&mut [blocked.run()], &mut Submission::default()), Err(Error::Resource(r)) if r.kind == Work && r.cause == Cause::Limit)
            );
            drop(block);
            blocked.still_at_boundary()?;
            let block = meter.reserve(
                Amounts::default().with(Work, meter.remaining(Work)),
                Phase::Forward,
                placement,
            )?;
            std::thread::scope(|scope| {
                scope.spawn(|| assert!(matches!(meter.reserve(Amounts::default().with(Work, 1), Phase::Forward, placement), Err(Error::Resource(r)) if r.kind == Work && r.available == 0))).join().unwrap();
            });
            drop(block);
            let block = meter.reserve(
                Amounts::default().with(Work, meter.remaining(Work) - work),
                Phase::Forward,
                placement,
            )?;
            let mut state = example.state(&kernel)?;
            let mut larger = Trial::new(&example, &mut state, 0..3, true);
            assert!(
                matches!(kernel.advance(&mut [larger.run()], &mut Submission::default()), Err(Error::Resource(r)) if r.kind == Work && r.cause == Cause::Limit)
            );
            drop(block);
            larger.still_at_boundary()?;
            checked(&kernel, &mut [larger], &meter)?;
            state.position = usize::MAX;
            let mut reads = vec![UNWRITTEN; 16];
            let mut trace = vec![POISON; 128];
            let mut run = SequenceRun {
                state: &mut state,
                start: usize::MAX,
                steps: &example.steps[..2],
                reads: &mut reads,
                history: Some(&mut trace),
            };
            assert!(
                matches!(kernel.advance(std::slice::from_mut(&mut run), &mut Submission::default()), Err(Error::Resource(r)) if r.kind == Work && r.cause == Cause::SizeOverflow)
            );
            let before = meter.usage();
            run.start = 3;
            run.state.position = 3;
            cancel.cancel();
            let mut stats = Submission::default();
            assert!(
                matches!(kernel.advance(&mut [run], &mut stats), Err(Error::Resource(r)) if r.cause == Cause::Cancelled)
            );
            assert_eq!(meter.usage(), before);
            assert_eq!(state.position, 3);
            assert!(reads.iter().all(|&read| read == UNWRITTEN));
            assert!(trace.iter().all(|&x| x == POISON));
            assert_eq!(stats.submissions, 0);
            Ok(())
        }

        pub(in crate::ffi::kda) fn cpu() -> Result<()> {
            assert_eq!(SequenceLayout::counts(8, 3, true), Some((99, 24, 192)));
            assert_eq!(SequenceLayout::counts(8, 3, false), Some((99, 24, 0)));
            assert_eq!(SequenceLayout::counts(usize::MAX, 1, false), None);
            assert_eq!(SequenceLayout::counts(8, usize::MAX, true), None);
            let width = (u32::MAX as usize / 64) * 64;
            assert_eq!(SequenceLayout::counts(width, 2, true), None);
            assert!(SequenceLayout::counts(width, 2, false).is_some());
            for (i, length) in [249, 250, 251].into_iter().enumerate() {
                let value = values((i, 1), 8, 2, length);
                let example = example((i, 1), 8, 2, &value)?;
                for split in [1, length / 2, length - 1] {
                    let (reads, states) =
                        serial(8, 2, example.accepted(split), &example.steps[split * 2..])?;
                    assert_same(
                        &reads,
                        &example.reads[split * 16..],
                        "CPU resumed sequence",
                        "reads",
                    );
                    assert_same(
                        &states,
                        &example.history[split * 128..],
                        "CPU resumed sequence",
                        "states",
                    );
                }
            }
            println!(
                "CPU-only independent HeadState histories at 249/250/251 steps match splits and i128 ordered reads, real_device_work=0"
            );
            Ok(())
        }

        fn timing(
            kernel: &mut SequenceKernel<'_>,
            trace: &SequenceKernel<'_>,
            meter: &Meter,
        ) -> Result<()> {
            let value = values((0, 0), 128, 2, 5);
            let example = example((0, 0), 128, 2, &value)?;
            let lane_width = kernel.lanes;
            let local_limit = kernel.local_limit;
            for lanes in [lane_width - 1, lane_width, lane_width + 1] {
                let mut state = example.state(kernel)?;
                kernel.lanes = lanes;
                if lanes > kernel.lane_limit {
                    assert!(
                        matches!(kernel.tile(example.width), Err(Error::Resource(r)) if r.kind == ResourceKind::Work && r.cause == Cause::Limit)
                    );
                } else if lanes > 0 {
                    checked(
                        kernel,
                        &mut [Trial::new(&example, &mut state, 0..2, false)],
                        meter,
                    )?;
                    checked(
                        kernel,
                        &mut [Trial::new(&example, &mut state, 2..5, false)],
                        meter,
                    )?;
                }
            }
            kernel.lanes = lane_width;
            for forced in [local_limit, 16] {
                kernel.local_limit = forced;
                let mut state = example.state(kernel)?;
                checked(
                    kernel,
                    &mut [Trial::new(&example, &mut state, 0..example.len(), false)],
                    meter,
                )?;
            }
            let mut state = example.state(trace)?;
            checked(
                trace,
                &mut [Trial::new(&example, &mut state, 0..example.len(), true)],
                meter,
            )?;
            let grown = 192;
            let value = values((1, 0), grown, 3, 5);
            let grown_fixture = self::example((1, 0), grown, 3, &value)?;
            let mut state = grown_fixture.state(trace)?;
            checked(
                trace,
                &mut [Trial::new(&grown_fixture, &mut state, 0..2, true)],
                meter,
            )?;
            checked(
                kernel,
                &mut [Trial::new(&grown_fixture, &mut state, 2..3, false)],
                meter,
            )?;
            checked(
                trace,
                &mut [Trial::new(&grown_fixture, &mut state, 3..5, true)],
                meter,
            )?;
            let local_bytes = (example.width * kernel.lanes.min(example.width) * size_of::<i64>())
                .next_multiple_of(16);
            for allowance in [local_bytes - 1, local_bytes, local_bytes + 1] {
                let mut state = example.state(kernel)?;
                kernel.local_limit = allowance.min(local_limit);
                assert_eq!(
                    kernel.tile(example.width)?.2,
                    allowance.min(local_limit) >= local_bytes
                );
                checked(
                    kernel,
                    &mut [Trial::new(&example, &mut state, 0..example.len(), false)],
                    meter,
                )?;
            }
            kernel.local_limit = local_limit;
            for series in 0..2 {
                let mut trials = [[(0u128, 0u64); 3]; 3];
                for (repeat, samples) in trials.iter_mut().enumerate() {
                    for i in [repeat, (repeat + 1) % 3, (repeat + 2) % 3] {
                        kernel.local_limit = if i == 1 { 16 } else { local_limit };
                        let variant = if i == 2 { trace } else { &*kernel };
                        let mut state = example.state(variant)?;
                        samples[i] = checked(
                            variant,
                            &mut [Trial::new(&example, &mut state, 0..example.len(), i == 2)],
                            meter,
                        )?;
                    }
                }
                for (i, name) in ["measured threadgroup limit", "forced spill", "state trace"]
                    .into_iter()
                    .enumerate()
                {
                    let raw = trials.map(|r| r[i]);
                    let mut wall = raw.map(|r| r.0);
                    let mut gpu = raw.map(|r| r.1);
                    wall.sort_unstable();
                    gpu.sort_unstable();
                    println!(
                        "series={series} {name} raw_wall_gpu_ns={raw:?} wall_median={} wall_worst={} gpu_median={} gpu_worst={}",
                        wall[1], wall[2], gpu[1], gpu[2]
                    );
                }
            }
            kernel.local_limit = local_limit;
            Ok(())
        }

        pub(in crate::ffi::kda) fn device() -> Result<()> {
            let placement =
                Device::system_placement(0).expect("M-Q requires a usable Metal device");
            let meter = Meter::new(limits(), Cancellation::default());
            let start = Instant::now();
            let device = Device::new_metered(meter.clone(), placement)?;
            let setup = start.elapsed();
            let start = Instant::now();
            let mut kernel = SequenceKernel::new(&device)?;
            let trace = SequenceKernel::compile(&device, true)?;
            println!(
                "M-Q {} {placement:?} setup={setup:?} compile={:?} execution_width={} lane_limit={} local_limit={}",
                device.width_device_info(),
                start.elapsed(),
                kernel.lanes,
                kernel.lane_limit,
                kernel.local_limit
            );
            scheduled(&trace, &meter)?;
            faults(&trace, &meter, placement)?;
            admission(placement)?;
            timing(&mut kernel, &trace, &meter)?;
            checked_snapshots(Some(OrderedDevice::Sequence(&kernel, &meter)))?;
            checked_snapshots(Some(OrderedDevice::Sequence(&trace, &meter)))?;
            let final_usage = meter.usage();
            assert_eq!(final_usage.live, Amounts::default());
            assert_eq!(final_usage.held, Amounts::default());
            assert_eq!(final_usage.uncertain, Amounts::default());
            println!("M-Q usage {final_usage:?}");
            Ok(())
        }

        pub(super) fn snapshots(
            matrix: &QuantizedMatrix,
            width: usize,
            kernel: &SequenceKernel<'_>,
            meter: &Meter,
        ) -> Result<[Vec<ScoredStep>; 2]> {
            let values = [vec![A, -A, A / 2], vec![2 * A, -2 * A]];
            let mut parameters = [Vec::new(), Vec::new()];
            for (i, steps) in parameters.iter_mut().enumerate() {
                for &value in &values[i] {
                    let mut row = vec![0; width];
                    row[i] = value;
                    steps.push(row);
                }
            }
            let make = |i: usize| -> Result<Example<'_>> {
                let steps = parameters[i]
                    .iter()
                    .map(|row| {
                        let mut key = vec![0; width];
                        let mut query = vec![0; width];
                        key[0] = P - 16384;
                        query[0] = P / 3;
                        key[width - 1] = P / 256;
                        query[width - 1] = -P / 8;
                        Step {
                            value: row,
                            normalized: Normalized { key, query },
                            decay: vec![P / 2; width],
                            beta: (P / 2) as u32,
                        }
                    })
                    .collect::<Vec<_>>();
                let seed = vec![0; width * width];
                let (reads, history) = serial(width, 1, &seed, &steps)?;
                Ok(Example {
                    key: (i, 0),
                    width,
                    heads: 1,
                    steps,
                    seed,
                    reads,
                    history,
                })
            };
            let (a, b) = (make(0)?, make(1)?);
            let mut setup = Submission::default();
            let mut sa = kernel.state(a.key, 0, width, 1, &a.seed, &mut setup)?;
            let mut sb = kernel.state(b.key, 0, width, 1, &b.seed, &mut setup)?;
            assert_eq!(setup.transfers.uploads, 2);
            assert_eq!(
                setup.transfers.upload_bytes,
                2 * size_of_val(a.seed.as_slice())
            );
            let mut outputs = [Vec::new(), Vec::new()];
            let mut context = [
                Trial::new(&b, &mut sb, 0..1, kernel.traced),
                Trial::new(&a, &mut sa, 0..1, kernel.traced),
            ];
            checked_with_output(kernel, &mut context, meter, false)?;
            score(matrix, &context, &mut outputs)?;
            let mut batch = [
                Trial::new(&a, &mut sa, 1..3, kernel.traced),
                Trial::new(&b, &mut sb, 1..2, kernel.traced),
            ];
            checked_with_output(kernel, &mut batch, meter, false)?;
            score(matrix, &batch, &mut outputs)?;
            Ok(outputs)
        }

        fn score(
            matrix: &QuantizedMatrix,
            batch: &[Trial<'_, '_>],
            outputs: &mut [Vec<ScoredStep>; 2],
        ) -> Result<()> {
            for trial in batch {
                for (pos, row) in trial
                    .positions
                    .clone()
                    .zip(trial.reads.chunks_exact(trial.example.width))
                {
                    let input = row.iter().map(|r| r.value).collect::<Vec<_>>();
                    let result = host_loss(matrix, &input, pos, 0, row.iter().any(|r| r.clamped))?;
                    outputs[trial.example.key.0].push(result);
                }
            }
            Ok(())
        }
    }
}

#[test]
fn cpu_kda_state_column_reference() -> Result<()> {
    cpu_checks()
}

#[test]
fn pilot_metal_state_column() -> Result<()> {
    cpu_checks()?;
    device_checks()
}

#[test]
fn cpu_kda_state_sequence_reference() -> Result<()> {
    checks::sequence_checks::cpu()
}

#[test]
fn pilot_metal_state_sequence() -> Result<()> {
    checks::sequence_checks::cpu()?;
    checks::sequence_checks::device()
}

#[cfg(test)]
mod tap_checks {
    use super::*;
    use crate::TransferCounts;
    use nacre_model::{Config, GrowthAxis, Profile};
    use nacre_scorer::{
        A, QuantizedMatrix, SaturationCounter,
        allowance::{Cancellation, DeviceCall, Meter},
        kda::{HeadState, decays, normalize_scaled},
        nonlinear::{sig_a, silu},
        rn, sat, token_loss,
        weights::{FallbackCounts, count_fallbacks},
    };
    use nacre_store::{
        Block, Geometry, Manifest, Patch, Point, Release, Store, StructuralChange, zero_hash,
    };
    use objc2_metal::MTLDevice;
    use std::time::Instant;

    const NAMES: [&str; 3] = [
        "layers.0.self_attn.q_conv1d.weight",
        "layers.0.self_attn.k_conv1d.weight",
        "layers.0.self_attn.v_conv1d.weight",
    ];
    const HEAD: &str = "lm_head.weight";
    const LENGTHS: [usize; 2] = [11, 7];

    struct Fixture {
        weights: [QuantizedMatrix; 3],
        head: QuantizedMatrix,
        width: usize,
        initial: usize,
    }

    struct Expected {
        projected: [Vec<i32>; 3],
        detail: [Vec<TapTrace>; 3],
        silu: [Vec<i32>; 3],
        reads: Vec<i32>,
        states: Vec<i64>,
        counts: Vec<[u128; 3]>,
        ticks: Vec<Option<u64>>,
    }

    fn same<T: PartialEq + std::fmt::Debug>(label: &str, actual: &[T], expected: &[T]) {
        assert_eq!(actual.len(), expected.len(), "{label} length");
        for (i, (actual, expected)) in actual.iter().zip(expected).enumerate() {
            assert_eq!(actual, expected, "{label}[{i}]");
        }
    }

    fn reference_tap(taps: [i32; 4], w: TapWeight) -> Result<(TapTrace, i32)> {
        let peak = taps.iter().map(|x| x.abs()).max().unwrap();
        let mut codes = [0; 4];
        if peak != 0 {
            for (dst, x) in codes.iter_mut().zip(taps) {
                *dst = rn(i128::from(x) * 127, peak as u128)? as i32;
            }
        }
        let dot = codes
            .iter()
            .zip(w.codes)
            .map(|(&a, b)| a * i32::from(b))
            .sum();
        let raw = rn(
            i128::from(dot) * i128::from(peak) * i128::from(w.scale),
            270_599_716_864,
        )?;
        let rounded = sat(raw);
        let mut counts = SaturationCounter::default();
        let value = silu(rounded, &mut counts)?;
        assert_eq!(counts.count(), 0);
        Ok((
            TapTrace {
                peak,
                codes,
                dot,
                rounded,
                clamped: u32::from(raw != i128::from(rounded)),
            },
            value,
        ))
    }

    fn projected(branch: usize, sequence: usize, position: usize, column: usize) -> i32 {
        match column {
            0 | 1 => ACTIVATION_MAX,
            2 => [254, 1, -1, 127, -127, -254, 0][(position + sequence) % 7],
            3 => 0,
            5 => [1, 3, -1, -3][position % 4],
            7 => [
                ACTIVATION_MAX / 2 - 1,
                ACTIVATION_MAX / 2,
                ACTIVATION_MAX / 2 + 1,
            ][position % 3],
            _ => {
                ((113 * position + 71 * column + 127 * sequence + 79 * branch) % 31) as i32
                    * (A / 4)
                    - 15 * (A / 4)
            }
        }
    }

    fn steps<'a>(f: &Fixture, v: [&'a [i32]; 3], start: usize) -> Result<Vec<Step<'a>>> {
        let [q, k, v] = v.map(|row| row.chunks_exact(f.width));
        q.zip(k)
            .zip(v)
            .enumerate()
            .map(|(i, ((q, k), value))| {
                let time = start + i;
                let f_gate = (0..f.width)
                    .map(|j| {
                        if (time + j).is_multiple_of(3) {
                            -A
                        } else {
                            A / 2
                        }
                    })
                    .collect::<Vec<_>>();
                Ok(Step {
                    normalized: normalize_scaled(q, k, f.initial)?,
                    value,
                    decay: decays(A / 4, &f_gate)?,
                    beta: sig_a(if time.is_multiple_of(2) { A } else { -A })?,
                })
            })
            .collect()
    }

    // An authenticated vocabulary slice supplies four nonzero logit rows.
    // Remaining rows are zero in the manifest. Use an independent i128
    // projection and the exact 03 loss on the complete vocabulary.
    fn ordered_loss(f: &Fixture, read: &[i32], position: usize) -> Result<(Option<u64>, u128)> {
        if position < 2 {
            return Ok((None, 0));
        }
        let head = f.head.view();
        let mut input = vec![0; head.columns];
        input[..read.len()].copy_from_slice(read);
        let width = head.group_width();
        let mut encoded = Vec::new();
        for group in input.chunks_exact(width) {
            let peak = group.iter().map(|&x| x.abs()).max().unwrap();
            let codes = group
                .iter()
                .map(|&x| {
                    if peak == 0 {
                        Ok(0)
                    } else {
                        rn(i128::from(x) * 127, peak as u128)
                    }
                })
                .collect::<Result<Vec<_>>>()?;
            encoded.push((codes, i128::from(peak)));
        }
        let mut clamps = SaturationCounter::default();
        let mut logits = vec![0; nacre_scorer::V];
        for (row, logit) in logits.iter_mut().take(head.rows).enumerate() {
            let mut input = encoded.iter();
            let mut sum = 0i128;
            for segment in head.row_segments(row)? {
                for (weights, &scale) in segment.codes.chunks_exact(width).zip(segment.scales) {
                    let (codes, peak) = input.next().unwrap();
                    let dot = weights
                        .iter()
                        .zip(codes)
                        .map(|(&w, a)| i128::from(w) * a)
                        .sum::<i128>();
                    sum += dot * peak * i128::from(scale);
                }
            }
            assert!(input.next().is_none());
            *logit = clamps.sat(rn(sum, 270_599_716_864)?)?;
        }
        Ok((
            Some(token_loss(&logits, (position % head.rows) as u32)?),
            clamps.count(),
        ))
    }

    fn oracle(f: &Fixture, sequence: usize, length: usize) -> Result<Expected> {
        let width = f.width;
        let projected: [Vec<i32>; 3] = std::array::from_fn(|branch| {
            (0..length)
                .flat_map(|t| (0..width).map(move |col| projected(branch, sequence, t, col)))
                .collect()
        });
        let mut detail = std::array::from_fn(|_| Vec::new());
        let mut activated = std::array::from_fn(|_| Vec::new());
        let mut counts = vec![[0u128; 3]; length];
        for branch in 0..3 {
            let w = f.weights[branch].view();
            for (t, counts) in counts.iter_mut().enumerate() {
                for col in 0..width {
                    let segment = w.row_segments(col)?.next().unwrap();
                    let taps = std::array::from_fn(|j| {
                        (t + j)
                            .checked_sub(3)
                            .map_or(0, |row| projected[branch][row * width + col])
                    });
                    let (trace, value) = reference_tap(
                        taps,
                        TapWeight {
                            codes: segment.codes.try_into().unwrap(),
                            scale: segment.scales[0],
                        },
                    )?;
                    counts[0] += u128::from(trace.clamped);
                    detail[branch].push(trace);
                    activated[branch].push(value);
                }
            }
        }
        let mut state = HeadState::new(width)?;
        let mut reads = Vec::new();
        let mut states = Vec::new();
        let mut ticks = Vec::new();
        for (t, (step, counts)) in steps(f, activated.each_ref().map(Vec::as_slice), 0)?
            .into_iter()
            .zip(&mut counts)
            .enumerate()
        {
            let mut counter = SaturationCounter::default();
            let read = state.step(
                &step.normalized,
                step.value,
                &step.decay,
                step.beta,
                &mut counter,
            )?;
            let (loss, head_clamps) = ordered_loss(f, &read, t)?;
            counts[1] = counter.count();
            counts[2] = head_clamps;
            reads.extend(read);
            states.extend_from_slice(state.cells());
            ticks.push(loss);
        }
        Ok(Expected {
            projected,
            detail,
            silu: activated,
            reads,
            states,
            counts,
            ticks,
        })
    }

    impl Expected {
        fn boundary(&self, width: usize, end: usize) -> Vec<i32> {
            (0..3)
                .flat_map(|branch| {
                    (0..width).flat_map(move |col| {
                        (0..3).map(move |offset| {
                            (end + offset)
                                .checked_sub(3)
                                .map_or(0, |row| self.projected[branch][row * width + col])
                        })
                    })
                })
                .collect()
        }
    }

    fn snapshots(
        mut check: impl FnMut(&Fixture, &[Expected; 2], bool) -> Result<()>,
    ) -> Result<()> {
        struct Directory(std::path::PathBuf);
        impl Drop for Directory {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        use std::sync::atomic::{AtomicUsize, Ordering};
        static NEXT_FIXTURE: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "nacre-mr-{}-{}-{}",
            std::process::id(),
            NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
        ));
        std::fs::create_dir(&path).unwrap();
        let root = Directory(path);
        let store = Store::open(&root.0).unwrap();
        for cfg in [Config::nacre_tiny(), Config::nacre()] {
            let stride = if cfg.profile == Profile::Nacre {
                256
            } else {
                cfg.h
            };
            let build = |config: Config, edited| {
                let manifest = Manifest::build(config, |spec, geometry, chunk| {
                    let n = geometry.chunk_elements(chunk)?;
                    if chunk != 0 || (spec.name != HEAD && !NAMES.contains(&spec.name.as_str())) {
                        return zero_hash(n);
                    }
                    let mut data = vec![0u8; n * 4];
                    if spec.name == HEAD {
                        for i in 0..4 * stride {
                            let weight = ((i * 13 + i / stride * 3) % 29) as f32 / 8.0 - 1.5;
                            data.as_chunks_mut::<4>().0[i] = weight.to_le_bytes();
                        }
                    } else {
                        // Populate only the baseline-width slice. Growth reuses
                        // this field, and exercises the zero-filled new channels.
                        for (i, word) in data
                            .as_chunks_mut::<4>()
                            .0
                            .iter_mut()
                            .take(cfg.c * 4)
                            .enumerate()
                        {
                            let weights: [f32; 4] = match i / 4 {
                                0 => [16.0; 4],
                                1 => [-16.0; 4],
                                3 => [0.0; 4],
                                5 => [0.0, 0.0, 0.0, 0.5],
                                7 => [0.0, 0.0, 0.0, 2.0],
                                4 if edited && spec.name == NAMES[2] => [-0.75, 0.5, -0.125, -1.0],
                                _ => [0.75, -0.5, 0.125, 1.0],
                            };
                            *word = weights[i % 4].to_le_bytes();
                        }
                    }
                    store.put_field(&data)
                })
                .unwrap();
                store.put_manifest(&manifest).unwrap();
                manifest
            };
            let base = build(cfg.clone(), false);
            let edited = build(cfg.clone(), true);
            let patch = |before: &Manifest, after: &Manifest| {
                let release = |m: &Manifest, h| {
                    Release::new(
                        4,
                        0,
                        [h; 32],
                        Point {
                            height: u64::from(h),
                            model: m.model_hash(),
                        },
                    )
                    .unwrap()
                };
                let (a, b) = (release(before, 0), release(after, 1));
                let patch = Patch::build(a, b, before, after.clone()).unwrap();
                let verified = patch
                    .verify(before, |source, target| {
                        assert_eq!((*source, *target), (a, b));
                        Ok(())
                    })
                    .unwrap();
                assert_eq!(
                    store
                        .apply(&verified, |_, _| panic!("tap fixture payload missing"))
                        .unwrap(),
                    after.model_hash(),
                );
            };
            patch(&base, &edited);
            patch(&edited, &base);
            let grown = (cfg.profile == Profile::Nacre).then(|| {
                let config = nacre_store::transition(
                    &cfg,
                    StructuralChange::Grow(
                        GrowthAxis::KdaChannels,
                        Some(Block::Main(0)),
                        cfg.c * 2,
                    ),
                )
                .unwrap();
                let grown = build(config, false);
                patch(&base, &grown);
                assert_eq!(
                    base.tensor(HEAD).unwrap().chunks()[0],
                    grown.tensor(HEAD).unwrap().chunks()[0],
                );
                grown
            });
            let mut totals: Vec<[u64; 2]> = Vec::new();
            for (version, manifest) in [&base, &edited, &base, &base]
                .into_iter()
                .chain(grown.iter())
                .enumerate()
            {
                let width = if version == 4 { cfg.c * 2 } else { cfg.c };
                let cold = Instant::now();
                let opened = Store::open(&root.0).unwrap();
                let manifest = opened.read_manifest(manifest.model_hash()).unwrap();
                let slice = |name, count| {
                    let tensor = manifest.tensor(name).unwrap();
                    let field = opened
                        .read_field(
                            tensor.chunks()[0],
                            tensor.geometry().chunk_elements(0).unwrap(),
                        )
                        .unwrap();
                    field.as_chunks::<4>().0[..count]
                        .iter()
                        .map(|&word| f32::from_le_bytes(word))
                        .collect::<Vec<_>>()
                };
                let [q, k, v] = NAMES.map(|name| slice(name, width * 4));
                let logits = slice(HEAD, 4 * stride);
                let read_ns = cold.elapsed().as_nanos();
                let pack = Instant::now();
                let pack_tap = |name, values: &[f32]| {
                    QuantizedMatrix::with_profile(
                        cfg.profile,
                        name,
                        Geometry::linear(&[width, 4]).unwrap(),
                        values,
                    )
                };
                let f = Fixture {
                    width,
                    initial: cfg.c,
                    weights: [
                        pack_tap(NAMES[0], &q)?,
                        pack_tap(NAMES[1], &k)?,
                        pack_tap(NAMES[2], &v)?,
                    ],
                    head: QuantizedMatrix::with_profile(
                        cfg.profile,
                        HEAD,
                        Geometry::linear(&[4, stride]).unwrap(),
                        &logits,
                    )?,
                };
                let pack_ns = pack.elapsed().as_nanos();
                let expected = [oracle(&f, 0, LENGTHS[0])?, oracle(&f, 1, LENGTHS[1])?];
                assert!(expected[0].counts.iter().any(|count| count[0] != 0));
                totals.push(expected.each_ref().map(|e| e.ticks.iter().flatten().sum()));
                println!(
                    "tap snapshot {:?} version={version} width={width} model={:?} cold_read_ns={read_ns} packing_ns={pack_ns} ordered_totals={:?}",
                    cfg.profile,
                    manifest.model_hash(),
                    totals.last().unwrap()
                );
                check(&f, &expected, version == 0)?;
            }
            assert_ne!(
                totals[0], totals[1],
                "the changed V tap group changes the ordered losses"
            );
            assert_eq!(totals[0], totals[2], "rollback");
            assert_eq!(totals[0], totals[3], "cold reopen");
        }
        Ok(())
    }

    pub(super) fn cpu() -> Result<()> {
        let weight = TapWeight {
            codes: [127, -127, 0, 0],
            scale: 1 << 24,
        };
        let (trace, _) = reference_tap([254, 1, -1, 127], weight)?;
        assert_eq!(trace.codes, [127, 0, 0, 64]);
        let (trace, _) = reference_tap([-254, 3, -3, -127], weight)?;
        assert_eq!(trace.codes, [-127, 2, -2, -64]);
        let last = TapWeight {
            codes: [0, 0, 0, 127],
            scale: 1 << 23,
        };
        for (x, rounded) in [(1, 0), (3, 2), (-1, 0), (-3, -2)] {
            assert_eq!(reference_tap([0, 0, 0, x], last)?.0.rounded, rounded);
        }
        let placement = nacre_scorer::allowance::Placement::Cpu;
        let cancel = Cancellation::default();
        let meter = Meter::new(limits(), cancel.clone());
        snapshots(|f, expected, controls| {
            if controls {
                let position = 3;
                let cells = f.width * f.width;
                replay(
                    f,
                    &expected[0],
                    position..5,
                    &expected[0].boundary(f.width, position),
                    expected[0].states[(position - 1) * cells..position * cells].to_vec(),
                    &meter,
                    placement,
                )?;
            }
            Ok(())
        })?;
        cancel.cancel();
        assert!(matches!(
            meter.reserve(Amounts::default().with(ResourceKind::Work, 1), Phase::Forward, placement),
            Err(Error::Resource(r)) if r.cause == Cause::Cancelled
        ));
        println!("tap CPU reference device_work=0");
        Ok(())
    }

    fn limits() -> Amounts {
        use ResourceKind::*;
        [
            HostBytes,
            DeviceBytes,
            ScratchBytes,
            Work,
            SetupCalls,
            UploadCalls,
            UploadBytes,
            DownloadCalls,
            DownloadBytes,
            Submissions,
            Waits,
        ]
        .into_iter()
        .fold(Amounts::default(), |limits, kind| {
            limits.with(kind, u128::MAX)
        })
    }

    fn upload(
        device: &Device,
        expected: &Expected,
        width: usize,
        copies: &mut TransferCounts,
    ) -> Result<[Buffer<i32>; 3]> {
        // Padding exercises a nonzero offset in each view. These copies
        // provision the fixture and are outside the tap command.
        let mut branch = |branch: usize| -> Result<Buffer<i32>> {
            let input = &expected.projected[branch];
            let mut raw = Buffer::new(device, width + input.len())?;
            device.upload_weight_block(&mut raw, 0, &vec![ACTIVATION_MAX; width], copies)?;
            device.upload_weight_block(&mut raw, width, input, copies)?;
            Ok(raw)
        };
        Ok([branch(0)?, branch(1)?, branch(2)?])
    }

    fn download<'a, T: Copy>(
        device: &Device,
        buffer: &'a Buffer<T>,
        copies: &mut TransferCounts,
    ) -> Result<&'a [T]> {
        let mut hold = device.reserve(
            Amounts::default()
                .with(ResourceKind::DownloadCalls, 1)
                .with(
                    ResourceKind::DownloadBytes,
                    buffer.len as u128 * size_of::<T>() as u128,
                ),
            Phase::Forward,
        )?;
        // SAFETY: every caller supplies a shared audit allocation initialized
        // by a checked, drained command, and holds an immutable borrow.
        unsafe { buffer.read_metered(copies, &mut hold) }
    }

    struct Session<'a, 'device> {
        total: u64,
        resident: [Buffer<i32>; 3],
        tap: TapHistory<'a>,
        recurrence: SequenceState<'device>,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Trial {
        Healthy,
        LateTap,
        TapWait,
        LateRecurrence,
    }

    #[derive(Debug)]
    struct Verified {
        reads: Vec<ColumnRead>,
        state: Vec<i64>,
        clamps: Vec<u128>,
        start: usize,
        end: usize,
        sequence: usize,
    }

    fn verify_stage(
        out: &TapOutput<'_>,
        expected: &Expected,
        copies: &mut TransferCounts,
    ) -> Result<(Vec<i32>, Vec<u128>)> {
        let device = out.device;
        let width = out.width;
        let length = width * out.steps;
        let start = out.start * width;
        let end = start + length;
        let values = download(device, &out.values, copies)?;
        let clamps = download(device, out.clamps(), copies)?;
        let trace = out
            .trace
            .as_ref()
            .map(|trace| download(device, trace, copies))
            .transpose()?;
        let mut counts = vec![0; out.steps];
        for branch in 0..3 {
            let rows = out.branch(branch)?;
            let label = format!(
                "seq={} layer={} start={} branch={branch}",
                out.key.0, out.key.1, out.start
            );
            same(
                &format!("{label} SiLU"),
                &values[rows.values.elements.clone()],
                &expected.silu[branch][start..end],
            );
            if let Some(trace) = trace {
                same(
                    &format!("{label} peak/codes/dot/rounded/clamp"),
                    &trace[rows.values.elements.clone()],
                    &expected.detail[branch][start..end],
                );
            }
            for (index, (&flag, reference)) in clamps[rows.values.elements]
                .iter()
                .zip(&expected.detail[branch][start..end])
                .enumerate()
            {
                assert_eq!(flag, reference.clamped, "{label} clamp[{index}]");
                counts[index / width] += u128::from(flag);
            }
        }
        Ok((values.to_vec(), counts))
    }

    fn replay(
        f: &Fixture,
        expected: &Expected,
        positions: Range<usize>,
        accepted: &[i32],
        checkpoint: Vec<i64>,
        meter: &Meter,
        placement: nacre_scorer::allowance::Placement,
    ) -> Result<()> {
        // An explicitly selected CPU continuation owns its own provisional
        // state and budgets the convolution and recurrence before replay.
        let width = f.width;
        let demand = positions.len() as u128 * width as u128 * (4 * width + 15) as u128;
        let mut replay = meter.reserve(
            Amounts::default().with(ResourceKind::Work, demand),
            Phase::Replay,
            placement,
        )?;
        let work = replay.issue(DeviceCall::Work(demand))?;
        let mut state = HeadState::from_cells(width, checkpoint)?;
        let mut history = accepted.to_vec();
        let mut activated = std::array::from_fn::<_, 3, _>(|_| Vec::new());
        let mut clamps = vec![0u128; positions.len()];
        for (i, p) in positions.clone().enumerate() {
            for (branch, values) in activated.iter_mut().enumerate() {
                let w = f.weights[branch].view();
                for col in 0..width {
                    let old = &mut history[(branch * width + col) * 3..][..3];
                    let input = expected.projected[branch][p * width + col];
                    let weights = w.row_segments(col)?.next().unwrap();
                    let (trace, value) = reference_tap(
                        [old[0], old[1], old[2], input],
                        TapWeight {
                            codes: weights.codes.try_into().unwrap(),
                            scale: weights.scales[0],
                        },
                    )?;
                    let index = p * width + col;
                    assert_eq!(trace, expected.detail[branch][index]);
                    assert_eq!(value, expected.silu[branch][index]);
                    old.rotate_left(1);
                    old[2] = input;
                    values.push(value);
                    clamps[i] += u128::from(trace.clamped);
                }
            }
        }
        let steps = steps(f, activated.each_ref().map(Vec::as_slice), positions.start)?;
        for ((p, step), tap_clamps) in positions.clone().zip(steps).zip(clamps) {
            meter.cancellation().check(Phase::Replay, placement)?;
            let mut count = SaturationCounter::default();
            let read = state.step(
                &step.normalized,
                step.value,
                &step.decay,
                step.beta,
                &mut count,
            )?;
            same(
                "CPU replay reads",
                &read,
                &expected.reads[p * width..(p + 1) * width],
            );
            let (ticks, head_clamps) = ordered_loss(f, &read, p)?;
            assert_eq!(ticks, expected.ticks[p]);
            assert_eq!([tap_clamps, count.count(), head_clamps], expected.counts[p]);
        }
        same(
            "CPU replay history",
            &history,
            &expected.boundary(width, positions.end),
        );
        let cells = width * width;
        same(
            "CPU replay next state",
            state.cells(),
            &expected.states[(positions.end - 1) * cells..positions.end * cells],
        );
        work.finish(nacre_scorer::allowance::Outcome::Completed);
        Ok(())
    }

    fn slab<'device>(
        layer: &TapLayer<'_, 'device>,
        q: &SequenceKernel<'device>,
        f: &Fixture,
        sessions: &mut [Session<'_, 'device>; 2],
        expected: &[Expected; 2],
        end: [usize; 2],
        trial: Trial,
    ) -> Result<[u128; 2]> {
        use ResourceKind::*;
        let width = f.width;
        let device = layer.kernel.device;
        let (meter, placement) = device.account.as_ref().unwrap();
        let starts = sessions.each_ref().map(|s| s.tap.position);
        let mut instrumentation = TransferCounts::default();
        let mut q_stats = Submission::default();
        let before = meter.usage();
        let mut taps = Vec::new();
        let mut recurrence = Vec::new();
        for (s, session) in sessions.iter_mut().enumerate() {
            if end[s] == starts[s] {
                continue;
            }
            let start = starts[s];
            let elements = (start + 1) * width..(end[s] + 1) * width;
            taps.push(TapRun {
                history: &mut session.tap,
                start,
                inputs: session.resident.each_ref().map(|buffer| TapRows {
                    device,
                    width,
                    values: RawView {
                        buffer,
                        elements: elements.clone(),
                    },
                }),
            });
            recurrence.push(&mut session.recurrence);
        }
        taps.reverse();
        recurrence.reverse();
        if trial == Trial::TapWait {
            device.fail_next_completion.set(true);
        }
        let mut stats = Submission::default();
        let begin = Instant::now();
        let (executed, fallbacks) = count_fallbacks(|| {
            layer.advance_inner(
                &mut taps,
                &mut stats,
                trial == Trial::LateTap,
                |outputs, _| {
                    assert!(matches!(trial, Trial::Healthy | Trial::LateRecurrence));
                    let (values, clamps): (Vec<_>, Vec<_>) = outputs
                        .iter()
                        .map(|out| verify_stage(out, &expected[out.key.0], &mut instrumentation))
                        .collect::<Result<Vec<_>>>()?
                        .into_iter()
                        .unzip();
                    let ready = outputs
                        .iter()
                        .zip(&values)
                        .map(|(out, values)| {
                            let stride = out.width * out.steps;
                            let (q, rest) = values.split_at(stride);
                            let (k, v) = rest.split_at(stride);
                            steps(f, [q, k, v], out.start)
                        })
                        .collect::<Result<Vec<_>>>()?;
                    let mut verified = outputs
                        .iter()
                        .zip(clamps)
                        .map(|(out, clamps)| Verified {
                            reads: vec![
                                ColumnRead {
                                    value: i32::MIN,
                                    clamped: false
                                };
                                out.steps * width
                            ],
                            state: vec![i64::MIN; out.steps * width * width],
                            clamps,
                            start: out.start,
                            end: out.start + out.steps,
                            sequence: out.key.0,
                        })
                        .collect::<Vec<_>>();
                    let mut runs = recurrence
                        .into_iter()
                        .zip(&ready)
                        .zip(&mut verified)
                        .map(|((state, steps), pending)| {
                            assert_eq!(state.key, (pending.sequence, layer.id));
                            SequenceRun {
                                state,
                                start: pending.start,
                                steps,
                                reads: &mut pending.reads,
                                history: Some(&mut pending.state),
                            }
                        })
                        .collect::<Vec<_>>();
                    let result =
                        q.advance_inner(&mut runs, &mut q_stats, trial == Trial::LateRecurrence);
                    if trial == Trial::LateRecurrence {
                        assert!(result.as_ref().is_err_and(Error::is_local_failure));
                        for pending in &verified {
                            assert!(pending.reads.iter().all(|read| read.value == i32::MIN));
                            assert!(pending.state.iter().all(|&value| value == i64::MIN));
                        }
                    }
                    result?;
                    Ok(verified)
                },
            )
        });
        assert_eq!(fallbacks, FallbackCounts::default());
        let after = meter.usage();
        assert_eq!(after.held, before.held, "{trial:?} slab reservations");
        assert_eq!(after.uncertain, before.uncertain, "{trial:?} slab attempts");
        if trial != Trial::Healthy {
            let error = executed.unwrap_err();
            assert!(error.is_local_failure(), "{trial:?} {error}");
            assert_eq!((stats.submissions, stats.completion_waits), (1, 1));
            assert_eq!(
                stats.failed_completions,
                usize::from(trial == Trial::TapWait)
            );
            assert!(after.attempted.get(Work) > before.attempted.get(Work));
            assert_eq!(
                after.attempted.get(Submissions) - before.attempted.get(Submissions),
                1 + u128::from(trial == Trial::LateRecurrence)
            );
            for (s, session) in sessions.iter().enumerate() {
                let position = starts[s];
                assert_eq!(session.tap.position, position);
                assert_eq!(
                    session.total,
                    expected[s].ticks[..position].iter().flatten().sum::<u64>()
                );
                let mut checkpoint = vec![0; width * width];
                assert_eq!(
                    session
                        .recurrence
                        .checkpoint(&mut checkpoint, &mut Submission::default())?,
                    position
                );
                let boundary = expected[s].boundary(width, position);
                let mut accepted = vec![i32::MIN; boundary.len()];
                let mut read_history = Submission::default();
                assert_eq!(
                    layer.checkpoint(&session.tap, &mut accepted, &mut read_history)?,
                    position,
                );
                same("accepted tap history after failure", &accepted, &boundary);
                if position == 0 {
                    assert!(checkpoint.iter().all(|&cell| cell == 0));
                } else {
                    same(
                        "accepted state after failure",
                        &checkpoint,
                        &expected[s].states
                            [(position - 1) * width * width..position * width * width],
                    );
                }
                if end[s] > position {
                    replay(
                        f,
                        &expected[s],
                        position..end[s],
                        &accepted,
                        checkpoint,
                        meter,
                        *placement,
                    )?;
                }
            }
            let after_replay = meter.usage();
            assert_eq!(
                after_replay.held, before.held,
                "{trial:?} replay reservations"
            );
            assert_eq!(
                after_replay.uncertain, before.uncertain,
                "{trial:?} replay attempts"
            );
            println!(
                "tap fault={trial:?} error={error:?} submissions={} waits={} failed_waits={} transfers={:?} instrumentation={instrumentation:?} explicit_cpu_replay=true",
                stats.submissions,
                stats.completion_waits,
                stats.failed_completions,
                stats.transfers
            );
            return Ok([0; 2]);
        }

        let (verified, traffic) = executed?;
        assert_eq!(
            (
                stats.submissions,
                stats.completion_waits,
                stats.failed_completions
            ),
            (1, 1, 0)
        );
        assert_eq!(
            (
                q_stats.submissions,
                q_stats.completion_waits,
                q_stats.failed_completions
            ),
            (1, 1, 0)
        );
        assert_eq!(stats.transfers, TransferCounts::default());
        let useful = starts
            .iter()
            .zip(end)
            .map(|(&start, end)| (end - start) as u128)
            .sum::<u128>();
        assert_eq!(traffic.launches, verified.len());
        assert_eq!(traffic.useful_terms, useful * width as u128 * 12);
        assert!(traffic.issued_terms >= traffic.useful_terms && traffic.useful_terms > 0);
        assert_eq!(
            traffic.history_stores,
            verified.len() as u128 * 9 * width as u128
        );
        assert_eq!(
            traffic.history_loads,
            verified.iter().filter(|v| v.start > 0).count() as u128 * 9 * width as u128
        );
        let mut digest = 0u64;
        for pending in verified {
            let s = pending.sequence;
            let cp = &expected[s];
            let session = &mut sessions[s];
            let cells = width * width;
            same(
                "next state timeline",
                &pending.state,
                &cp.states[pending.start * cells..pending.end * cells],
            );
            assert_eq!(session.tap.position, pending.end);
            assert_eq!(session.recurrence.position, pending.end);
            same(
                "accepted tap history",
                download(device, &session.tap.accepted, &mut instrumentation)?,
                &cp.boundary(width, pending.end),
            );
            for (i, row) in pending.reads.chunks_exact(width).enumerate() {
                let p = pending.start + i;
                let read = row.iter().map(|r| r.value).collect::<Vec<_>>();
                same(
                    &format!("sequence {s} position {p} next-state read"),
                    &read,
                    &cp.reads[p * width..(p + 1) * width],
                );
                let (loss, head_clamps) = ordered_loss(f, &read, p)?;
                assert_eq!(
                    [
                        pending.clamps[i],
                        row.iter().filter(|r| r.clamped).count() as u128,
                        head_clamps
                    ],
                    cp.counts[p],
                    "sequence {s} position {p} per-module clamps"
                );
                assert_eq!(
                    loss, cp.ticks[p],
                    "sequence {s} position {p} target mask/ticks"
                );
                let ticks = loss.unwrap_or(0);
                session.total = session
                    .total
                    .checked_add(ticks)
                    .expect("fixture tick total");
                digest = digest.rotate_left(7) ^ ticks ^ (s as u64) ^ (p as u64);
            }
            assert_eq!(
                session.total,
                cp.ticks[..pending.end].iter().flatten().sum::<u64>(),
                "sequence {s} ordered loss total"
            );
        }
        let ns = stats
            .gpu_ns
            .filter(|&x| x > 0)
            .expect("positive tap GPU interval");
        let wall = begin.elapsed().as_nanos();
        println!(
            "tap kernel={} finish=wide placement={placement:?} width={width} lanes={} {traffic:?} gpu_ns={ns} verified_wall_ns={} digest={digest:016x} tap_transfers={:?} instrumentation={instrumentation:?} recurrence_transfers={:?} fallbacks={:?} host=normalization,decay,beta,vocabulary_projection,loss",
            layer.kernel.label,
            layer.kernel.lanes,
            wall,
            stats.transfers,
            q_stats.transfers,
            fallbacks
        );
        Ok([u128::from(ns), wall])
    }

    fn session<'a, 'device>(
        layer: &'a TapLayer<'_, 'device>,
        q: &SequenceKernel<'device>,
        sequence: usize,
        expected: &Expected,
    ) -> Result<Session<'a, 'device>> {
        let mut copies = TransferCounts::default();
        let resident = upload(layer.kernel.device, expected, layer.width, &mut copies)?;
        let mut state = Submission::default();
        let recurrence = q.state(
            (sequence, layer.id),
            0,
            layer.width,
            1,
            &vec![0; layer.width * layer.width],
            &mut state,
        )?;
        let tap = layer.history(sequence)?;
        println!(
            "tap fixture setup sequence={sequence} projected_uploads={copies:?} state_uploads={:?}",
            state.transfers
        );
        Ok(Session {
            total: 0,
            resident,
            tap,
            recurrence,
        })
    }

    fn admission(layer: &TapLayer<'_, '_>, f: &Fixture, expected: &Expected) -> Result<()> {
        use ResourceKind::*;
        let device = layer.kernel.device;
        let (meter, placement) = device.account.as_ref().unwrap();
        let width = f.width;
        let mut copies = TransferCounts::default();
        let resident = upload(device, expected, width, &mut copies)?;
        let kinds = [
            HostBytes,
            DeviceBytes,
            ScratchBytes,
            Work,
            Submissions,
            Waits,
        ];
        let attempt = |allowance: Option<(ResourceKind, u128)>, end: usize| {
            let mut history = layer.history(0)?;
            let blocked = allowance
                .map(|(kind, allowed)| {
                    let excluded = meter.remaining(kind) - allowed;
                    meter.reserve(
                        Amounts::default().with(kind, excluded),
                        Phase::Forward,
                        *placement,
                    )
                })
                .transpose()?;
            let before = meter.usage();
            let mut run = TapRun {
                history: &mut history,
                start: 0,
                inputs: resident.each_ref().map(|buffer| TapRows {
                    device,
                    width,
                    values: RawView {
                        buffer,
                        elements: width..(end + 1) * width,
                    },
                }),
            };
            let mut stats = Submission::default();
            let result = layer.advance(std::slice::from_mut(&mut run), &mut stats, |out, _| {
                let usage = meter.usage();
                let measured = kinds.map(|kind| match kind {
                    HostBytes | DeviceBytes | ScratchBytes => {
                        usage.held.get(kind) - before.held.get(kind)
                    }
                    _ => usage.attempted.get(kind) - before.attempted.get(kind),
                });
                let (values, _) = verify_stage(&out[0], expected, &mut TransferCounts::default())?;
                Ok((measured, values))
            });
            assert_eq!(
                meter.usage().held,
                before.held,
                "tap admission releases temporary credits"
            );
            assert_eq!(stats.submissions, usize::from(result.is_ok()));
            assert_eq!(history.position, if result.is_ok() { end } else { 0 });
            drop(blocked);
            result.map(|(value, _)| value)
        };
        let (demand, expected_values) = attempt(None, 1)?;
        for (kind, demand) in kinds.into_iter().zip(demand) {
            assert!(demand > 0);
            for available in [0, demand - 1] {
                assert!(
                    matches!(
                        attempt(Some((kind, available)), 1),
                        Err(Error::Resource(r)) if r.kind == kind && r.cause == Cause::Limit
                    ),
                    "{kind:?} must refuse at {available} for demand {demand}"
                );
            }
            for available in [demand, demand + 1] {
                let (_, values) = attempt(Some((kind, available)), 1)?;
                assert_eq!(
                    values, expected_values,
                    "{kind:?} exact output at {available}"
                );
            }
        }
        let (larger, _) = attempt(None, 2)?;
        assert_eq!(larger[3], 2 * demand[3]);
        assert!(matches!(
            attempt(Some((Work, demand[3])), 2),
            Err(Error::Resource(r)) if r.kind == Work && r.cause == Cause::Limit
        ));
        attempt(Some((Work, larger[3])), 2)?;
        {
            let remaining = meter.remaining(Work);
            let held = meter.reserve(
                Amounts::default().with(Work, remaining),
                Phase::Forward,
                *placement,
            )?;
            std::thread::scope(|scope| {
                scope.spawn(|| assert!(matches!(
                    meter.reserve(Amounts::default().with(Work, 1), Phase::Forward, *placement),
                    Err(Error::Resource(r)) if r.kind == Work && r.available == 0
                ))).join().unwrap();
            });
            drop(held);
        }
        attempt(Some((Work, demand[3])), 1)?;
        assert!(matches!(
            TapLayout::new(device, width, 0, layer.kernel.lanes, 0),
            Err(Error::Shape(_))
        ));
        assert!(matches!(
            TapLayout::new(device, width, usize::MAX, layer.kernel.lanes, 0),
            Err(Error::Resource(r)) if r.kind == DeviceBytes && r.cause == Cause::SizeOverflow
        ));
        assert!(matches!(
            TapLayout::new(device, width, 1, layer.kernel.lanes, usize::MAX),
            Err(Error::Resource(r)) if r.kind == Work && r.cause == Cause::SizeOverflow
        ));
        let lanes = layer.kernel.lanes;
        for channels in [lanes - 1, lanes, lanes + 1] {
            if channels > 0 {
                // Three branches give exactly three x groups at width=lanes.
                let layout = TapLayout::new(device, channels, 1, lanes, 0)?;
                assert_eq!(layout.params.pitch as usize, (3 * channels).div_ceil(lanes));
                assert_eq!(layout.cells, 3 * channels);
            }
        }
        println!(
            "tap admission placement={placement:?} kernel={} exact demand {kinds:?}={demand:?}",
            layer.kernel.label
        );
        Ok(())
    }

    fn check_tap_meter<K>(
        meter: &Meter,
        kernels: K,
        run: impl FnOnce(&K) -> Result<()>,
    ) -> Result<()> {
        let result = run(&kernels);
        // The tap kernels own their setup buffers through the last trial.
        drop(kernels);
        let usage = meter.usage();
        assert_eq!(usage.held, Amounts::default());
        assert_eq!(usage.uncertain, Amounts::default());
        result
    }

    pub(super) fn device() -> Result<()> {
        let placement = Device::system_placement(0)
            .expect("M-R requires a usable Metal device (MTLCreateSystemDefaultDevice)");
        let meter = Meter::new(limits(), Cancellation::default());
        let setup = Instant::now();
        let device = Device::new_metered(meter.clone(), placement)?;
        let mut copies = TransferCounts::default();
        let mut baseline = TapKernel::new(&device, &mut copies)?;
        baseline.audit = true;
        let traced = TapKernel::compile(&device, true, &mut copies)?;
        let q = SequenceKernel::compile(&device, true)?;
        println!(
            "tap setup device={} placement={placement:?} profile={} setup_ns={} recommended_working_set={} allocated={} max_buffer={} {copies:?}",
            device.object.name(),
            if cfg!(debug_assertions) {
                "debug"
            } else {
                "release"
            },
            setup.elapsed().as_nanos(),
            device.object.recommendedMaxWorkingSetSize(),
            device.object.currentAllocatedSize(),
            device.object.maxBufferLength(),
        );
        check_tap_meter(&meter, (baseline, traced, q), device_trials)
    }

    fn device_trials(
        (baseline, traced, q): &(TapKernel<'_>, TapKernel<'_>, SequenceKernel<'_>),
    ) -> Result<()> {
        snapshots(|f, expected, controls| {
            let mut samples = [[[0u128; 2]; 2]; 3];
            for (round, sample) in samples
                .iter_mut()
                .take(if controls { 3 } else { 1 })
                .enumerate()
            {
                for flavor in [round % 2, (round + 1) % 2] {
                    let kernel = [baseline, traced][flavor];
                    let prepare = Instant::now();
                    let mut upload = TransferCounts::default();
                    let layer = kernel.layer(
                        0,
                        f.weights.each_ref().map(QuantizedMatrix::view),
                        &mut upload,
                    )?;
                    let mut sessions = [
                        session(&layer, q, 0, &expected[0])?,
                        session(&layer, q, 1, &expected[1])?,
                    ];
                    println!(
                        "tap layer preparation_ns={} weight_upload={upload:?}",
                        prepare.elapsed().as_nanos()
                    );
                    if controls && round == 0 {
                        admission(&layer, f, &expected[0])?;
                    }
                    slab(
                        &layer,
                        q,
                        f,
                        &mut sessions,
                        expected,
                        [1, 2],
                        Trial::Healthy,
                    )?;
                    let gpu = slab(
                        &layer,
                        q,
                        f,
                        &mut sessions,
                        expected,
                        [3, 5],
                        Trial::Healthy,
                    )?;
                    sample[flavor] = gpu;
                    if controls && kernel.traced && round == 0 {
                        for fault in [Trial::LateTap, Trial::TapWait, Trial::LateRecurrence] {
                            slab(&layer, q, f, &mut sessions, expected, [5, 6], fault)?;
                        }
                    }
                    slab(
                        &layer,
                        q,
                        f,
                        &mut sessions,
                        expected,
                        [5, 6],
                        Trial::Healthy,
                    )?;
                    slab(
                        &layer,
                        q,
                        f,
                        &mut sessions,
                        expected,
                        LENGTHS,
                        Trial::Healthy,
                    )?;
                    if controls && round == 0 {
                        // Reset one sequence and score it alone in a separate
                        // layer with its own immutable history identity.
                        let streamed = kernel.layer(
                            1,
                            f.weights.each_ref().map(QuantizedMatrix::view),
                            &mut upload,
                        )?;
                        let mut reset = [
                            session(&streamed, q, 0, &expected[0])?,
                            session(&streamed, q, 1, &expected[1])?,
                        ];
                        slab(
                            &streamed,
                            q,
                            f,
                            &mut reset,
                            expected,
                            [LENGTHS[0], 0],
                            Trial::Healthy,
                        )?;
                    }
                }
            }
            if controls {
                for (flavor, entry) in [TAP_ENTRY, TAP_TRACE_ENTRY].into_iter().enumerate() {
                    let [gpu, wall] = [0, 1].map(|metric| samples.map(|row| row[flavor][metric]));
                    let median_worst = |mut values: [u128; 3]| {
                        values.sort_unstable();
                        [values[1], values[2]]
                    };
                    println!(
                        "tap timings kernel={entry} gpu_ns={gpu:?} gpu_median_worst={:?} verified_wall_ns={wall:?} wall_median_worst={:?}",
                        median_worst(gpu),
                        median_worst(wall)
                    );
                }
            }
            Ok(())
        })
    }

    pub(super) fn cpu_meter_cleanup() -> Result<()> {
        use ResourceKind::*;
        use nacre_scorer::allowance::{Outcome, Placement};

        let placement = Placement::Cpu;
        // Account for both live shared coefficient buffers.
        let bytes = Amounts::default()
            .with(HostBytes, 16_384)
            .with(DeviceBytes, 16_384);
        for trial in [
            Trial::Healthy,
            Trial::LateTap,
            Trial::TapWait,
            Trial::LateRecurrence,
        ] {
            let meter = Meter::new(limits(), Cancellation::default());
            let coefficient = || {
                let mut hold = meter.reserve(bytes, Phase::Setup, placement)?;
                hold.record_allocation(bytes)?;
                Ok::<_, Error>(hold)
            };
            let kernels = [coefficient()?, coefficient()?];
            let commands = 1 + u128::from(trial == Trial::LateRecurrence);
            let error = Error::Projection("injected tap trial failure");
            let result = check_tap_meter(&meter, kernels, |_| {
                let before = meter.usage();
                assert_eq!(before.held.get(HostBytes), 32_768);
                assert_eq!(before.held.get(DeviceBytes), 32_768);
                for index in 0..commands {
                    let readback = u128::from(trial == Trial::LateTap || index == 1);
                    let mut hold = meter.reserve(
                        command_demand(1)
                            .with(DownloadCalls, readback)
                            .with(DownloadBytes, 4 * readback),
                        Phase::Forward,
                        placement,
                    )?;
                    let outcome = if trial == Trial::TapWait {
                        Outcome::Failed
                    } else {
                        Outcome::Completed
                    };
                    hold.issue(DeviceCall::Submit)?.finish(Outcome::Completed);
                    let work = hold.issue(DeviceCall::Work(1))?;
                    hold.issue(DeviceCall::Wait)?.finish(outcome);
                    work.finish(outcome);
                    if trial == Trial::LateTap {
                        hold.issue(DeviceCall::Download(4))?
                            .finish(Outcome::Completed);
                    }
                }
                if trial != Trial::Healthy {
                    meter
                        .reserve(Amounts::default().with(Work, 1), Phase::Replay, placement)?
                        .issue(DeviceCall::Work(1))?
                        .finish(Outcome::Completed);
                }
                let after = meter.usage();
                assert_eq!(after.held, before.held, "{trial:?}");
                assert_eq!(after.uncertain, before.uncertain, "{trial:?}");
                match trial {
                    Trial::Healthy => Ok(()),
                    _ => Err(error.clone()),
                }
            });
            let usage = meter.usage();
            assert_eq!(usage.attempted.get(Submissions), commands, "{trial:?}");
            assert_eq!(usage.attempted.get(Waits), commands, "{trial:?}");
            assert_eq!(
                usage.attempted.get(Work),
                commands + u128::from(trial != Trial::Healthy),
                "{trial:?}"
            );
            assert_eq!(
                usage.failed.get(Waits),
                u128::from(trial == Trial::TapWait),
                "{trial:?}"
            );
            assert_eq!(
                result,
                if trial == Trial::Healthy {
                    Ok(())
                } else {
                    Err(error)
                },
                "{trial:?}"
            );
        }
        Ok(())
    }
}

#[cfg(test)]
#[test]
fn cpu_kda_tap_meter_cleanup() -> Result<()> {
    tap_checks::cpu_meter_cleanup()
}

#[cfg(test)]
#[test]
fn cpu_kda_tap_history_reference() -> Result<()> {
    tap_checks::cpu()
}

#[cfg(test)]
#[test]
fn pilot_metal_tap_history() -> Result<()> {
    tap_checks::cpu()?;
    tap_checks::device()
}
