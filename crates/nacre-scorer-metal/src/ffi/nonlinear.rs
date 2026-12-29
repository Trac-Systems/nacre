//! Opt-in resident nonlinear stages. The stack owns publication and replay.

use std::ops::Range;

use nacre_scorer::{
    A, P,
    nonlinear::{EXP_C, LN2, exp, inverse_root},
};

use super::{
    packing::{RawRows, RawView},
    *,
};

const GRID_LAST: usize = 4 * A as usize;
// Four residual streams can span four protocol-sized axes.
const MAX_AXIS: usize = u32::MAX as usize;
const MAX_ROW: usize = 4 * MAX_AXIS;
const REDUCTION_WORDS: usize = size_of::<[u64; 2]>();

/// Consecutive signed activation rows for nonlinear or normalization kernels.
pub(super) struct NonlinearRows<'a>(
    pub(super) RawView<'a>,
    Retained<ProtocolObject<dyn MTLCommandQueue>>,
);

impl<'a> NonlinearRows<'a> {
    pub(super) fn from_activation(
        device: &Device,
        rows: &super::mixing::ActivationRows<'a>,
    ) -> Result<Self> {
        let view = rows.view(device)?;
        let result = Self(
            RawView {
                buffer: view.buffer,
                elements: view.elements.clone(),
            },
            device.queue.clone(),
        );
        result.check(device)?;
        Ok(result)
    }

    pub(super) fn from_taps(device: &Device, taps: super::kda::TapRows<'a>) -> Result<Self> {
        let result = Self(taps.view(device)?, device.queue.clone());
        result.check(device)?;
        Ok(result)
    }

    pub(super) fn new(
        device: &Device,
        raw: &'a RawRows,
        rows: Range<usize>,
        columns: usize,
    ) -> Result<Self> {
        Ok(Self(raw.view(device, rows, columns)?, device.queue.clone()))
    }

    fn check(&self, device: &Device) -> Result<()> {
        device.check_input_queue(&self.1)?;
        if self.0.elements.start >= self.0.elements.end || self.0.elements.end > self.0.buffer.len {
            return Err(Error::Shape("Metal nonlinear input range"));
        }
        Ok(())
    }

    fn len(&self) -> usize {
        self.0.elements.len()
    }
}

/// A_log is narrower than a general decoded activation. Validate once
/// before upload so the shader can use the positive exponential domain.
pub(super) struct Rates(NonlinearRowsOwned);

impl Rates {
    pub(super) fn upload(
        device: &Device,
        values: &[i32],
        copies: &mut TransferCounts,
    ) -> Result<Self> {
        if values.is_empty() || values.len() > MAX_AXIS {
            return Err(Error::Shape("Metal A_log shape"));
        }
        if values.iter().any(|v| v.unsigned_abs() > (16 * A) as u32) {
            return Err(Error::InvalidWeight("A_log"));
        }
        let mut buffer = Buffer::allocate(device, values.len(), true, Phase::Setup)?;
        device.upload_weight_block(&mut buffer, 0, values, copies)?;
        Ok(Self(NonlinearRowsOwned {
            buffer,
            queue: device.queue.clone(),
        }))
    }
}

struct NonlinearRowsOwned {
    buffer: Buffer<i32>,
    queue: Retained<ProtocolObject<dyn MTLCommandQueue>>,
}

impl NonlinearRowsOwned {
    fn view(&self) -> NonlinearRows<'_> {
        NonlinearRows(
            RawView {
                buffer: &self.buffer,
                elements: 0..self.buffer.len,
            },
            self.queue.clone(),
        )
    }
}

pub(super) enum KdaRole {
    Key,
    Query,
    Forget,
}

pub(super) enum Stage<'a> {
    Rms {
        divisor: usize,
        gain: Option<NonlinearRows<'a>>,
    },
    StreamPrefix {
        divisor: usize,
        per_stream: usize,
    },
    Centered {
        gain: NonlinearRows<'a>,
        bias: NonlinearRows<'a>,
    },
    Unit,
    Query {
        initial_channels: usize,
    },
    Sigmoid,
    Silu,
    Gated {
        gate: NonlinearRows<'a>,
    },
    SwiGlu {
        up: NonlinearRows<'a>,
    },
    Forget {
        beta: NonlinearRows<'a>,
        bias: NonlinearRows<'a>,
        rates: &'a Rates,
    },
}

#[repr(u32)]
#[derive(Clone, Copy, PartialEq, Eq)]
enum Operation {
    Rms,
    WeightedRms,
    StreamPrefix,
    Centered,
    Unit,
    Query,
    Sigmoid,
    Silu,
    Gated,
    SwiGlu,
    Forget,
}

impl Operation {
    fn normalization(self) -> bool {
        (self as u32) <= Self::Query as u32
    }

    fn activation_output(self) -> bool {
        !matches!(
            self,
            Self::Unit | Self::Query | Self::Sigmoid | Self::Forget
        )
    }
}

#[repr(C)]
struct Params {
    start: [u64; 4],
    rows: u64,
    width: u64,
    columns: u64,
    divisor: u64,
    period: u64,
    grid_pitch: u64,
    operation: Operation,
    lanes: u32,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub(super) struct Summary {
    pub(super) clamps: u64,
    pub(super) mean: i64,
    pub(super) squares: [u64; 2],
    pub(super) root: u64,
    pub(super) rate: i64,
    pub(super) beta: i64,
}

pub(super) struct Output {
    values: NonlinearRowsOwned,
    summaries: Buffer<Summary>,
    operation: Operation,
}

impl Output {
    pub(super) fn kda_buffers(
        &self,
        device: &Device,
        role: KdaRole,
        cells: usize,
        heads: usize,
    ) -> Result<(&Buffer<i32>, &Buffer<Summary>)> {
        let expected = match role {
            KdaRole::Key => Operation::Unit,
            KdaRole::Query => Operation::Query,
            KdaRole::Forget => Operation::Forget,
        };
        let (values, summaries) = self.buffers(device)?;
        if self.operation != expected || values.len != cells || summaries.len != heads {
            return Err(Error::Shape("Metal KDA nonlinear result layout"));
        }
        Ok((values, summaries))
    }

    /// Only Q16.16 results can feed a later activation stage.
    pub(super) fn activations(&self) -> Result<NonlinearRows<'_>> {
        if !self.operation.activation_output() {
            return Err(Error::Domain("Metal nonlinear result scale"));
        }
        Ok(self.values.view())
    }

    /// The caller can bind Q30 results and per-head counts, rate and beta
    /// directly in the next resident encoder on this device.
    pub(super) fn buffers(&self, device: &Device) -> Result<(&Buffer<i32>, &Buffer<Summary>)> {
        device.check_input_queue(&self.values.queue)?;
        Ok((&self.values.buffer, &self.summaries))
    }
}

struct Kernel {
    pipeline: Retained<Pipeline>,
    lanes: u32,
}

impl Kernel {
    fn compile(
        device: &Device,
        library: &Library,
        name: &str,
        setup: &mut Option<Hold>,
    ) -> Result<Self> {
        setup_call(setup, || {
            let pipeline =
                compile_pipeline(&device.object, library, name, device.account.as_ref())?;
            let scratch_lanes = device
                .object
                .maxThreadgroupMemoryLength()
                .saturating_sub(pipeline.staticThreadgroupMemoryLength())
                / REDUCTION_WORDS;
            let limit = pipeline
                .threadExecutionWidth()
                .min(pipeline.maxTotalThreadsPerThreadgroup())
                .min(scratch_lanes);
            let shift = limit.checked_ilog2().ok_or_else(|| {
                setup_error(
                    device.account.as_ref(),
                    Cause::Device,
                    "Metal nonlinear lanes unavailable",
                )
            })?;
            Ok(Self {
                pipeline,
                lanes: 1 << shift,
            })
        })
    }
}

/// Explicit setup. Callers opt in after binding their device and allowance.
pub(super) struct Kernels {
    norm: Kernel,
    gate: Kernel,
    #[cfg(test)]
    probe: Kernel,
    coefficients: Buffer<u64>,
    grid: Buffer<u32>,
    queue: Retained<ProtocolObject<dyn MTLCommandQueue>>,
}

impl Kernels {
    pub(super) fn new(device: &Device, copies: &mut TransferCounts) -> Result<Self> {
        autoreleasepool(|_| {
            #[cfg(test)]
            const SOURCE: &str = concat!(
                "#define NACRE_METAL_NONLINEAR_PROBE\n",
                shader!("nonlinear.metal")
            );
            #[cfg(not(test))]
            const SOURCE: &str = shader!("nonlinear.metal");
            let mut setup = device.reserve(
                Amounts::default().with(ResourceKind::SetupCalls, 3 + u128::from(cfg!(test))),
                Phase::Setup,
            )?;
            let library = setup_call(&mut setup, || {
                compile_library(&device.object, SOURCE, device.account.as_ref())
            })?;
            let norm = Kernel::compile(device, &library, "nonlinear_norm", &mut setup)?;
            let gate = Kernel::compile(device, &library, "nonlinear_gate", &mut setup)?;
            #[cfg(test)]
            let probe = Kernel::compile(device, &library, "nonlinear_probe", &mut setup)?;
            let constants: [u64; 14] =
                std::array::from_fn(|i| if i == 0 { LN2 } else { EXP_C[i - 1] });
            let mut coefficients = Buffer::allocate(device, constants.len(), true, Phase::Setup)?;
            device.upload_weight_block(&mut coefficients, 0, &constants, copies)?;
            let bytes = ((GRID_LAST + 1) * size_of::<u32>()) as u128;
            let mut staging = device.reserve(
                Amounts::default().with(ResourceKind::HostBytes, bytes),
                Phase::Setup,
            )?;
            let mut values = Vec::new();
            values
                .try_reserve_exact(GRID_LAST + 1)
                .map_err(|_| Error::Allocation("Metal nonlinear activation grid"))?;
            if let Some(hold) = &mut staging {
                hold.record_allocation(Amounts::default().with(
                    ResourceKind::HostBytes,
                    values.capacity() as u128 * size_of::<u32>() as u128,
                ))?;
            }
            for magnitude in 0..=GRID_LAST {
                if let Some((meter, placement)) = &device.account {
                    meter.cancellation().check(Phase::Setup, *placement)?;
                }
                values.push(exp(-(magnitude as i64) * (P / i64::from(A)))? as u32);
            }
            let mut grid = Buffer::allocate(device, values.len(), true, Phase::Setup)?;
            device.upload_weight_block(&mut grid, 0, &values, copies)?;
            Ok(Self {
                norm,
                gate,
                #[cfg(test)]
                probe,
                coefficients,
                grid,
                queue: device.queue.clone(),
            })
        })
    }

    pub(super) fn run(
        &self,
        device: &Device,
        source: &NonlinearRows<'_>,
        width: usize,
        stage: Stage<'_>,
        stats: &mut Submission,
    ) -> Result<Output> {
        self.execute(
            device,
            source,
            width,
            stage,
            stats,
            #[cfg(test)]
            None,
        )
    }

    fn execute(
        &self,
        device: &Device,
        source: &NonlinearRows<'_>,
        width: usize,
        stage: Stage<'_>,
        stats: &mut Submission,
        #[cfg(test)] audit: Option<&mut Audit>,
    ) -> Result<Output> {
        device.check_input_queue(&self.queue)?;
        let (mut params, inputs) = checked_stage(device, source, width, stage)?;
        let kernel = if params.operation.normalization() {
            &self.norm
        } else {
            &self.gate
        };
        let geometry = Geometry::new(device, &mut params, kernel.lanes)?;
        let work = geometry.issued;
        let mut hold = device.reserve(
            command_demand(work).with(ResourceKind::ScratchBytes, geometry.scratch as u128),
            Phase::Forward,
        )?;
        for input in inputs.iter().flatten() {
            input.record_reuse()?;
        }
        let inputs = inputs.map(|input| input.unwrap_or(source.0.buffer));
        if !params.operation.normalization() {
            self.coefficients.record_reuse()?;
            self.grid.record_reuse()?;
        }
        #[cfg(test)]
        let shared = audit.is_some();
        #[cfg(not(test))]
        let shared = false;
        autoreleasepool(|_| {
            #[cfg(test)]
            let allocation_start = std::time::Instant::now();
            let values = Buffer::with_storage(device, geometry.cells, shared)?;
            let summaries = Buffer::with_storage(device, params.rows as usize, shared)?;
            #[cfg(test)]
            let (values, summaries) = {
                let (mut values, mut summaries) = (values, summaries);
                if let Some(audit) = audit {
                    audit.allocation = allocation_start.elapsed();
                    let reset = std::time::Instant::now();
                    poison(device, &mut values, i32::MIN, &mut audit.copies)?;
                    poison(
                        device,
                        &mut summaries,
                        Summary {
                            clamps: u64::MAX,
                            mean: i64::MIN,
                            squares: [u64::MAX; 2],
                            root: u64::MAX,
                            rate: i64::MIN,
                            beta: i64::MIN,
                        },
                        &mut audit.copies,
                    )?;
                    audit.poison = reset.elapsed();
                    audit.issued = work;
                    audit.useful = geometry.useful;
                    audit.groups = geometry.grid;
                    audit.lanes = kernel.lanes;
                    audit.scratch = geometry.scratch;
                    audit.entry = if params.operation.normalization() {
                        "nonlinear_norm"
                    } else {
                        "nonlinear_gate"
                    };
                }
                (values, summaries)
            };
            device.submit_metered(stats, &mut hold, work, |command, _| {
                let encoder = encoder(command, &kernel.pipeline)?;
                // SAFETY: checked_stage validates resident range sizes and queue
                // identity for every used input. Geometry checks both output
                // extents and supplies one scratch pair per measured lane.
                // All buffers live until the synchronous command drains.
                unsafe {
                    bind(
                        &encoder,
                        &[
                            &inputs[0].object,
                            &inputs[1].object,
                            &inputs[2].object,
                            &inputs[3].object,
                            &self.coefficients.object,
                            &self.grid.object,
                            &values.object,
                            &summaries.object,
                        ],
                    );
                    constant(&encoder, 8, &params);
                    encoder.setThreadgroupMemoryLength_atIndex(geometry.scratch, 0);
                }
                dispatch(
                    &encoder,
                    geometry.grid[0],
                    geometry.grid[1],
                    kernel.lanes as usize,
                );
                #[cfg(test)]
                trace_dispatch_work(
                    if params.operation.normalization() {
                        "nonlinear_norm"
                    } else {
                        "nonlinear_gate"
                    },
                    geometry.useful,
                    geometry.issued / (geometry.grid[0] as u128 * geometry.grid[1] as u128),
                );
                encoder.endEncoding();
                Ok(())
            })?;
            if let Some((meter, placement)) = &device.account {
                meter.cancellation().check(Phase::Completion, *placement)?;
            }
            Ok(Output {
                values: NonlinearRowsOwned {
                    buffer: values,
                    queue: device.queue.clone(),
                },
                summaries,
                operation: params.operation,
            })
        })
    }
}

fn checked_stage<'a>(
    device: &Device,
    source: &NonlinearRows<'a>,
    width: usize,
    stage: Stage<'a>,
) -> Result<(Params, [Option<&'a Buffer<i32>>; 4])> {
    source.check(device)?;
    if width == 0 || width > MAX_ROW || !source.len().is_multiple_of(width) || source.len() == 0 {
        return Err(Error::Shape("Metal nonlinear row width"));
    }
    let rows = source.len() / width;
    let mut params = Params {
        start: [source.0.elements.start as u64; 4],
        rows: rows as u64,
        width: width as u64,
        columns: width as u64,
        divisor: width as u64,
        period: 1,
        grid_pitch: 0,
        operation: Operation::Rms,
        lanes: 0,
    };
    let mut inputs = [Some(source.0.buffer), None, None, None];
    let mut bind_input = |slot: usize, input: NonlinearRows<'a>, len: usize| {
        input.check(device)?;
        if len == 0 || input.len() != len {
            return Err(Error::Shape("Metal nonlinear parameter extent"));
        }
        params.start[slot] = input.0.elements.start as u64;
        inputs[slot] = Some(input.0.buffer);
        Ok(())
    };
    params.operation = match stage {
        Stage::Rms { divisor, gain } => {
            params.divisor = checked_divisor(divisor)?;
            if let Some(gain) = gain {
                let prefix = gain.len();
                if prefix > width {
                    return Err(Error::Shape("Metal RMS gain exceeds row"));
                }
                bind_input(1, gain, prefix)?;
                params.columns = prefix as u64;
                Operation::WeightedRms
            } else {
                Operation::Rms
            }
        }
        Stage::StreamPrefix {
            divisor,
            per_stream,
        } => {
            if !width.is_multiple_of(4) || per_stream == 0 || per_stream > width / 4 {
                return Err(Error::Shape("Metal RMS stream prefix"));
            }
            params.divisor = checked_divisor(divisor)?;
            params.columns = (4 * per_stream) as u64;
            Operation::StreamPrefix
        }
        Stage::Centered { gain, bias } => {
            if !matches!(width, 8 | 64)
                || !gain.len().is_multiple_of(width)
                || !source.len().is_multiple_of(gain.len().max(1))
            {
                return Err(Error::Shape("Metal centered index groups"));
            }
            let len = gain.len();
            params.period = (len / width) as u64;
            bind_input(1, gain, len)?;
            bind_input(2, bias, len)?;
            Operation::Centered
        }
        Stage::Unit => Operation::Unit,
        Stage::Query { initial_channels } => {
            check_kda_width(width)?;
            params.divisor = inverse_root(initial_channels)? as u64;
            Operation::Query
        }
        Stage::Sigmoid => Operation::Sigmoid,
        Stage::Silu => Operation::Silu,
        Stage::Gated { gate } => {
            bind_input(1, gate, source.len())?;
            Operation::Gated
        }
        Stage::SwiGlu { up } => {
            bind_input(1, up, source.len())?;
            Operation::SwiGlu
        }
        Stage::Forget { beta, bias, rates } => {
            check_kda_width(width)?;
            let heads = rates.0.buffer.len;
            if !rows.is_multiple_of(heads) {
                return Err(Error::Shape("Metal forgetting gate head layout"));
            }
            params.period = heads as u64;
            bind_input(1, beta, rows)?;
            bind_input(2, bias, heads * width)?;
            bind_input(3, rates.0.view(), heads)?;
            Operation::Forget
        }
    };
    Ok((params, inputs))
}

fn checked_divisor(divisor: usize) -> Result<u64> {
    if divisor == 0 {
        return Err(Error::Domain("zero RMS divisor"));
    }
    Ok(divisor as u64)
}

fn check_kda_width(width: usize) -> Result<()> {
    if width == 8 || ((64..=MAX_AXIS).contains(&width) && width.is_multiple_of(64)) {
        return Ok(());
    }
    Err(Error::Shape("Metal KDA head dimension"))
}

struct Geometry {
    grid: [usize; 2],
    cells: usize,
    scratch: usize,
    issued: u128,
    #[cfg(test)]
    useful: u128,
}

impl Geometry {
    fn new(device: &Device, params: &mut Params, lanes: u32) -> Result<Self> {
        let cells = Self::cells(params).ok_or_else(|| {
            device.resource(
                Phase::Forward,
                ResourceKind::DeviceBytes,
                Cause::SizeOverflow,
                (u128::from(params.rows) * u128::from(params.columns))
                    .saturating_mul(size_of::<i32>() as u128),
                0,
            )
        })?;
        device.buffer_bytes::<i32>(cells)?;
        device.buffer_bytes::<Summary>(params.rows as usize)?;
        Ok(Self::measure(params, cells, lanes))
    }

    fn cells(params: &Params) -> Option<usize> {
        usize::try_from(u128::from(params.rows) * u128::from(params.columns)).ok()
    }

    fn measure(params: &mut Params, cells: usize, lanes: u32) -> Self {
        // The shader receives uint grid coordinates. A second dimension
        // covers larger batches without capping their row count.
        let rows = params.rows as usize;
        let pitch = rows.min(u32::MAX as usize);
        let grid = [pitch, rows.div_ceil(pitch)];
        params.grid_pitch = pitch as u64;
        params.lanes = lanes;
        let padded = |n: u64| u128::from(n.div_ceil(u64::from(lanes))) * u128::from(lanes);
        let width = params.width;
        let columns = if params.operation == Operation::StreamPrefix {
            width
        } else {
            params.columns
        };
        let reductions = match params.operation {
            Operation::Centered => 3,
            op if op.normalization() => 2,
            _ => 1,
        };
        let scans = if params.operation == Operation::Centered {
            2
        } else {
            u128::from(params.operation.normalization())
        };
        // One work unit per lane slot per pass, including the tail.
        // Gates can take two 12-step Horner evaluations per cell.
        let gate_cost = match params.operation {
            Operation::Forget => 25,
            op if !op.normalization() => 13,
            _ => 1,
        };
        let issued = padded(width) * scans + padded(columns) * gate_cost
            + (u128::from(lanes) - 1) * reductions
            // A wide divide and root are bounded by 128 + 64 steps.
            + if params.operation.normalization() { 192 } else if params.operation == Operation::Forget { 26 } else { 0 };
        Self {
            grid,
            cells,
            scratch: lanes as usize * REDUCTION_WORDS,
            issued: issued * grid[0] as u128 * grid[1] as u128,
            #[cfg(test)]
            useful: (u128::from(width) * scans + u128::from(columns)) * params.rows as u128,
        }
    }
}

#[cfg(test)]
#[derive(Default, Debug)]
struct Audit {
    copies: TransferCounts,
    entry: &'static str,
    issued: u128,
    useful: u128,
    groups: [usize; 2],
    lanes: u32,
    scratch: usize,
    allocation: std::time::Duration,
    poison: std::time::Duration,
}

#[cfg(test)]
fn poison<T: Copy>(
    device: &Device,
    buffer: &mut Buffer<T>,
    value: T,
    copies: &mut TransferCounts,
) -> Result<()> {
    // The test initializes a shared allocation before encoding any writers.
    let bytes = buffer.len as u128 * size_of::<T>() as u128;
    let mut hold = device.reserve(
        Amounts::default()
            .with(ResourceKind::UploadCalls, 1)
            .with(ResourceKind::UploadBytes, bytes),
        Phase::Forward,
    )?;
    let attempt = issue(&mut hold, DeviceCall::Upload(bytes))?;
    buffer.poison(value, copies);
    finish(attempt, &Ok(()));
    Ok(())
}

#[cfg(test)]
use nacre_scorer::{
    SaturationCounter, ceilroot, kda,
    nonlinear::{layer_norm, rms_fixed, sig, sig_a, silu, unit},
    rn,
};

#[cfg(test)]
fn limits() -> Amounts {
    use ResourceKind::*;
    [
        HostBytes,
        DeviceBytes,
        ScratchBytes,
        Work,
        UploadCalls,
        UploadBytes,
        DownloadCalls,
        DownloadBytes,
        SetupCalls,
        Submissions,
        Waits,
    ]
    .into_iter()
    .fold(Amounts::default(), |limits, kind| {
        limits.with(kind, u128::MAX)
    })
}

#[cfg(test)]
fn upload_test_rows(
    device: &Device,
    values: &[i32],
    copies: &mut TransferCounts,
) -> Result<NonlinearRowsOwned> {
    assert!(
        values
            .iter()
            .all(|v| v.unsigned_abs() <= ACTIVATION_MAX as u32)
    );
    let mut buffer = Buffer::new(device, values.len())?;
    let mut hold = device.reserve(
        Amounts::default()
            .with(ResourceKind::UploadCalls, 1)
            .with(ResourceKind::UploadBytes, size_of_val(values) as u128),
        Phase::Forward,
    )?;
    buffer.upload_metered(0, values, copies, &mut hold)?;
    Ok(NonlinearRowsOwned {
        buffer,
        queue: device.queue.clone(),
    })
}

#[cfg(test)]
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
    // SAFETY: this test only passes audit allocations written by a completed
    // synchronous dispatch. The returned borrow prevents mutation.
    unsafe { buffer.read_metered(copies, &mut hold) }
}

#[cfg(test)]
fn same<T: PartialEq + std::fmt::Debug>(label: &str, actual: &[T], expected: &[T]) {
    assert_eq!(actual.len(), expected.len(), "{label} length");
    if let Some((index, (got, want))) = actual
        .iter()
        .zip(expected)
        .enumerate()
        .find(|(_, (a, b))| a != b)
    {
        panic!("{label}[{index}] expected {want:?}, got {got:?}");
    }
}

#[cfg(test)]
fn meter(device: &Device) -> &Meter {
    &device.account.as_ref().expect("metered nonlinear device").0
}

#[cfg(test)]
fn verified(
    device: &Device,
    kernels: &Kernels,
    source: &NonlinearRows<'_>,
    width: usize,
    stage: Stage<'_>,
    expected: (&[i32], &[Summary]),
    label: &str,
) -> Result<Vec<i32>> {
    let before = meter(device).usage();
    let mut stats = Submission::default();
    let mut audit = Audit::default();
    let start = std::time::Instant::now();
    let output = kernels.execute(device, source, width, stage, &mut stats, Some(&mut audit))?;
    let (values, summaries) = output.buffers(device)?;
    let result = download(device, values, &mut audit.copies)?;
    same(label, result, expected.0);
    same(
        &format!("{label} summary"),
        download(device, summaries, &mut audit.copies)?,
        expected.1,
    );
    let elapsed = start.elapsed();
    let usage = meter(device).usage();
    let entry = if output.operation.normalization() {
        "nonlinear_norm"
    } else {
        "nonlinear_gate"
    };
    assert_eq!(audit.entry, entry);
    assert_eq!(stats.submissions, 1);
    assert_eq!(stats.completion_waits, 1);
    assert_eq!(stats.failed_completions, 0);
    assert_eq!(stats.transfers, TransferCounts::default());
    let bytes = size_of_val(result) + size_of_val(expected.1);
    assert_eq!(
        audit.copies,
        TransferCounts {
            uploads: 2,
            upload_bytes: bytes,
            readbacks: 2,
            readback_bytes: bytes,
        }
    );
    let gpu_ns = stats
        .gpu_ns
        .filter(|n| *n > 0)
        .expect("nonlinear device interval");
    assert!(audit.issued >= audit.useful && audit.useful > 0);
    for (kind, demand) in [
        (ResourceKind::Work, audit.issued),
        (ResourceKind::Submissions, 1),
        (ResourceKind::Waits, 1),
        (ResourceKind::UploadCalls, 2),
        (ResourceKind::DownloadCalls, 2),
        (ResourceKind::UploadBytes, bytes as u128),
        (ResourceKind::DownloadBytes, bytes as u128),
    ] {
        assert_eq!(
            usage.attempted.get(kind) - before.attempted.get(kind),
            demand,
            "{kind:?}"
        );
        assert_eq!(
            usage.completed.get(kind) - before.completed.get(kind),
            demand,
            "{kind:?}"
        );
        assert_eq!(usage.failed.get(kind), before.failed.get(kind), "{kind:?}");
    }
    let digest = result.iter().fold(0xcbf2_9ce4_8422_2325u64, |hash, &v| {
        (hash ^ u64::from(v as u32)).wrapping_mul(0x100_0000_01b3)
    });
    println!(
        "{label} {entry} width={width} shape={:?} queue={:?} gpu_ns={gpu_ns} wall={elapsed:?} digest={digest:016x} {audit:?}",
        audit.groups,
        device.placement()
    );
    Ok(result.to_vec())
}

#[cfg(test)]
fn limbs(n: u128) -> [u64; 2] {
    [n as u64, (n >> 64) as u64]
}

#[cfg(test)]
fn square_summary(row: &[i32], mean: i64, divisor: usize, epsilon: u128, clamps: u128) -> Summary {
    let squares = row
        .iter()
        .map(|&v| (i128::from(v) - i128::from(mean)).pow(2))
        .sum::<i128>();
    Summary {
        clamps: clamps as u64,
        mean,
        squares: limbs(squares as u128),
        root: ceilroot(rn(squares, divisor as u128).unwrap() as u128 + epsilon) as u64,
        ..Summary::default()
    }
}

#[cfg(test)]
fn rows_fixture(width: usize) -> Vec<i32> {
    let mixed = [
        ACTIVATION_MAX,
        -ACTIVATION_MAX,
        A,
        -A,
        1,
        -3,
        0,
        A / 2,
        -A / 2,
    ];
    let mut values = vec![0; width];
    values.extend((0..width).map(|j| mixed[j % mixed.len()]));
    values.extend((0..width).map(|j| {
        if j % 3 == 0 {
            -ACTIVATION_MAX
        } else {
            ACTIVATION_MAX
        }
    }));
    values
}

#[cfg(test)]
fn rms_cases(device: &Device, kernels: &Kernels) -> Result<()> {
    for width in [
        8,
        63,
        64,
        65,
        191,
        192,
        193,
        511,
        512,
        513,
        2047,
        2048,
        2049,
        65_537,
        kernels.norm.lanes as usize - 1,
        kernels.norm.lanes as usize,
        kernels.norm.lanes as usize + 1,
    ]
    .into_iter()
    .filter(|&width| width != 0)
    {
        let values = rows_fixture(width);
        let divisor = if width == 8 { width } else { 512 };
        let gain: Vec<_> = (0..width.div_ceil(2))
            .map(|j| [ACTIVATION_MAX, -ACTIVATION_MAX, A, 0][j % 4])
            .collect();
        let mut copies = TransferCounts::default();
        let source = upload_test_rows(device, &values, &mut copies)?;
        let resident_gain = upload_test_rows(device, &gain, &mut copies)?;
        let mut expected = Vec::new();
        let mut summaries = Vec::new();
        for row in values.chunks_exact(width) {
            let mut clamps = SaturationCounter::default();
            expected.extend(rms_fixed(row, Some(&gain), divisor, &mut clamps)?);
            summaries.push(square_summary(row, 0, divisor, 42950, clamps.count()));
        }
        let source = source.view();
        verified(
            device,
            kernels,
            &source,
            width,
            Stage::Rms {
                divisor,
                gain: Some(resident_gain.view()),
            },
            (&expected, &summaries),
            "fixed RMS with prefix gains",
        )?;

        if width.is_multiple_of(4) {
            let prefix = (width / 4).div_ceil(2);
            let mut expected = Vec::new();
            for (row, summary) in values.chunks_exact(width).zip(&mut summaries) {
                let mut clamps = SaturationCounter::default();
                let normalized = rms_fixed(row, None, divisor, &mut clamps)?;
                for stream in normalized.chunks_exact(width / 4) {
                    expected.extend_from_slice(&stream[..prefix]);
                }
                summary.clamps = clamps.count() as u64;
            }
            verified(
                device,
                kernels,
                &source,
                width,
                Stage::StreamPrefix {
                    divisor,
                    per_stream: prefix,
                },
                (&expected, &summaries),
                "four-stream RMS prefix",
            )?;
        }
        assert_eq!(
            copies.upload_bytes,
            (values.len() + gain.len()) * size_of::<i32>()
        );
    }
    Ok(())
}

#[cfg(test)]
fn index_cases(device: &Device, kernels: &Kernels) -> Result<()> {
    for width in [8, 64] {
        let mut values = rows_fixture(width);
        // Keep two distinct parameter groups and a nonzero centered mean.
        values.extend((0..width).map(|j| [0, 0, 0, 2, 1][j % 5]));
        let gain: Vec<_> = (0..2 * width)
            .map(|j| [A, -ACTIVATION_MAX, 0, ACTIVATION_MAX][j % 4])
            .collect();
        let bias: Vec<_> = (0..2 * width)
            .map(|j| [ACTIVATION_MAX, -ACTIVATION_MAX, -1, 1][(j + j / width) % 4])
            .collect();
        let mut expected = Vec::new();
        let mut summaries = Vec::new();
        for (i, row) in values.chunks_exact(width).enumerate() {
            let mut clamps = SaturationCounter::default();
            let start = i % 2 * width;
            let mean = rn(row.iter().map(|&v| i128::from(v)).sum(), width as u128)? as i64;
            expected.extend(layer_norm(
                row,
                &gain[start..start + width],
                &bias[start..start + width],
                &mut clamps,
            )?);
            summaries.push(square_summary(row, mean, width, 4295, clamps.count()));
        }
        let mut copies = TransferCounts::default();
        let source = upload_test_rows(device, &values, &mut copies)?;
        let gain = upload_test_rows(device, &gain, &mut copies)?;
        let bias = upload_test_rows(device, &bias, &mut copies)?;
        verified(
            device,
            kernels,
            &source.view(),
            width,
            Stage::Centered {
                gain: gain.view(),
                bias: bias.view(),
            },
            (&expected, &summaries),
            "biased index groups",
        )?;
    }
    Ok(())
}

#[cfg(test)]
fn kda_cases(device: &Device, kernels: &Kernels) -> Result<()> {
    for (width, initial) in [(8, 8), (64, 64), (128, 64), (192, 64), (256, 64)] {
        let values = rows_fixture(width);
        let mut copies = TransferCounts::default();
        let source = upload_test_rows(device, &values, &mut copies)?;
        let raw_rates = [-16 * A, 16 * A, 1];
        let raw_beta = [-4 * A - 1, 4 * A, 1];
        let rate = Rates::upload(device, &raw_rates, &mut copies)?;
        let beta = upload_test_rows(device, &raw_beta, &mut copies)?;
        let raw_bias: Vec<_> = (0..values.len())
            .map(|i| [1, -1, ACTIVATION_MAX, -ACTIVATION_MAX, 0][i % 5])
            .collect();
        let bias = upload_test_rows(device, &raw_bias, &mut copies)?;
        let mut key = Vec::new();
        let mut query = Vec::new();
        let mut norms = Vec::new();
        let mut decay = Vec::new();
        let mut gates = Vec::new();
        for (h, (row, biases)) in values
            .chunks_exact(width)
            .zip(raw_bias.chunks_exact(width))
            .enumerate()
        {
            let normalized = kda::normalize_scaled(row, row, initial)?;
            assert_eq!(normalized.key, unit(row)?);
            key.extend(normalized.key.into_iter().map(|x| x as i32));
            query.extend(normalized.query.into_iter().map(|x| x as i32));
            norms.push(square_summary(row, 0, 1, 4295, 0));
            let mut clamps = SaturationCounter::default();
            let biased = row
                .iter()
                .zip(biases)
                .map(|(&x, &b)| clamps.sat(i128::from(x) + i128::from(b)))
                .collect::<Result<Vec<_>>>()?;
            decay.extend(
                kda::decays(raw_rates[h], &biased)?
                    .into_iter()
                    .map(|x| x as i32),
            );
            gates.push(Summary {
                clamps: clamps.count() as u64,
                rate: exp(i64::from(raw_rates[h]) * 16384)?,
                beta: i64::from(sig_a(raw_beta[h])?),
                ..Summary::default()
            });
        }
        verified(
            device,
            kernels,
            &source.view(),
            width,
            Stage::Unit,
            (&key, &norms),
            "unit truncation",
        )?;
        verified(
            device,
            kernels,
            &source.view(),
            width,
            Stage::Query {
                initial_channels: initial,
            },
            (&query, &norms),
            "initial query scaling",
        )?;
        verified(
            device,
            kernels,
            &source.view(),
            width,
            Stage::Forget {
                beta: beta.view(),
                bias: bias.view(),
                rates: &rate,
            },
            (&decay, &gates),
            "KDA rate beta decay",
        )?;
    }
    Ok(())
}

#[cfg(test)]
fn activation_cases(device: &Device, kernels: &Kernels) -> Result<()> {
    let mut points = vec![
        0,
        1,
        A / 2,
        4 * A - 1,
        4 * A,
        4 * A + 1,
        10 * A - 1,
        10 * A,
        10 * A + 1,
        21 * A - 1,
        21 * A,
        21 * A + 1,
        32 * A - 1,
        32 * A,
        32 * A + 1,
        ACTIVATION_MAX,
    ];
    points.extend_from_within(1..);
    let half = points.len() / 2 + 1;
    for x in &mut points[half..] {
        *x = -*x;
    }
    let mut copies = TransferCounts::default();
    let raw = upload_test_rows(device, &points, &mut copies)?;
    let up: Vec<_> = points.iter().rev().copied().collect();
    let resident_up = upload_test_rows(device, &up, &mut copies)?;
    let sigmoids: Vec<_> = points
        .iter()
        .map(|&x| Ok(sig_a(x)? as i32))
        .collect::<Result<_>>()?;
    let mut clamps = SaturationCounter::default();
    let silus: Vec<_> = points
        .iter()
        .map(|&x| silu(x, &mut clamps))
        .collect::<Result<_>>()?;
    assert_eq!(clamps.count(), 0);
    verified(
        device,
        kernels,
        &raw.view(),
        points.len(),
        Stage::Sigmoid,
        (&sigmoids, &[Summary::default()]),
        "activation grid sigmoid",
    )?;
    verified(
        device,
        kernels,
        &raw.view(),
        points.len(),
        Stage::Silu,
        (&silus, &[Summary::default()]),
        "tap SiLU",
    )?;
    let swiglu: Vec<_> = points
        .iter()
        .zip(&up)
        .map(|(&x, &up)| {
            let gate = silu(x.min(10 * A), &mut clamps)?;
            clamps.mul(gate, up.clamp(-10 * A, 10 * A))
        })
        .collect::<Result<_>>()?;
    verified(
        device,
        kernels,
        &raw.view(),
        points.len(),
        Stage::SwiGlu {
            up: resident_up.view(),
        },
        (
            &swiglu,
            &[Summary {
                clamps: clamps.count() as u64,
                ..Summary::default()
            }],
        ),
        "clipped SwiGLU",
    )?;
    Ok(())
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
struct Probe {
    wide: [u64; 2],
    divisor: u64,
    exp: i64,
    sig: i64,
    activation: i64,
}

#[cfg(test)]
fn probe_cases(device: &Device, kernels: &Kernels) -> Result<()> {
    // Find the actual final 1 → 0 mass transition, independently of the
    // polynomial's early-return boundary and the activation grid.
    let (mut live, mut zero) = (20 * P, 23 * P);
    while zero - live > 1 {
        let mid = (live + zero) / 2;
        if exp(-mid)? == 0 {
            zero = mid;
        } else {
            live = mid;
        }
    }
    let points = [
        i64::MIN,
        -32 * P - 1,
        -32 * P,
        -32 * P + 1,
        -zero - 1,
        -zero,
        -live,
        -4 * P - 1,
        -4 * P,
        -4 * P + 1,
        -5 * P / 2,
        -P,
        -16385,
        -16384,
        -16383,
        -1,
        0,
        1,
        16383,
        16384,
        16385,
        16 * P - 1,
        16 * P,
        16 * P + 1,
        i64::MAX,
    ];
    let mut probes = Vec::new();
    let mut expected = Vec::new();
    for root in [
        0u64,
        1,
        2,
        255,
        256,
        65535,
        65536,
        1 << 32,
        1 << 41,
        u64::MAX,
    ] {
        let square = u128::from(root).pow(2);
        for wide in [square.saturating_sub(1), square, square + 1, u128::MAX] {
            for divisor in [1, 2, 512, u64::MAX] {
                for (i, &x) in points.iter().enumerate() {
                    let a = [
                        0,
                        1,
                        4 * A - 1,
                        4 * A,
                        4 * A + 1,
                        -4 * A - 1,
                        ACTIVATION_MAX,
                    ][i % 7];
                    probes.push(Probe {
                        wide: limbs(wide),
                        divisor,
                        exp: x,
                        sig: x,
                        activation: i64::from(a),
                    });
                    let root = limbs(ceilroot(wide));
                    let e = exp(x);
                    expected.push(Probe {
                        wide: root,
                        divisor: root[1] | (u64::from(e.is_err()) << 1),
                        exp: e.unwrap_or_default(),
                        sig: i64::from(sig(x)?),
                        activation: i64::from(sig_a(a)?),
                    });
                    let mean = nacre_scorer::arithmetic::SignedMagnitude::new(false, wide)
                        .rn(u128::from(divisor))?
                        .magnitude();
                    expected.push(Probe {
                        wide: limbs(mean),
                        ..Probe::default()
                    });
                }
            }
        }
    }
    let mut stats = Submission::default();
    let mut input = Buffer::new(device, probes.len())?;
    device.upload_weight_block(&mut input, 0, &probes, &mut stats.transfers)?;
    let mut output = Buffer::new(device, expected.len())?;
    let start = std::time::Instant::now();
    let mut audit = TransferCounts::default();
    poison(
        device,
        &mut output,
        Probe {
            wide: [u64::MAX; 2],
            divisor: u64::MAX,
            exp: i64::MIN,
            sig: i64::MIN,
            activation: i64::MIN,
        },
        &mut audit,
    )?;
    let kernel = &kernels.probe;
    let blocks = probes.len().div_ceil(kernel.lanes as usize);
    let work = blocks as u128 * u128::from(kernel.lanes) * (128 + 64 + 3 * 13);
    let mut hold = device.reserve(command_demand(work), Phase::Forward)?;
    device.submit_metered(&mut stats, &mut hold, work, |command, _| {
        let encoder = encoder(command, &kernel.pipeline)?;
        // SAFETY: probe inputs are in the checked domains and each live
        // thread writes two distinct entries. The buffers outlive completion.
        unsafe {
            encoder.setBuffer_offset_atIndex(Some(&input.object), 0, 0);
            encoder.setBuffer_offset_atIndex(Some(&kernels.coefficients.object), 0, 4);
            encoder.setBuffer_offset_atIndex(Some(&kernels.grid.object), 0, 5);
            encoder.setBuffer_offset_atIndex(Some(&output.object), 0, 6);
            constant(&encoder, 8, &(probes.len() as u64));
        }
        dispatch(&encoder, blocks, 1, kernel.lanes as usize);
        encoder.endEncoding();
        Ok(())
    })?;
    same(
        "wide mean, ceilroot, exp and sigmoid probes",
        download(device, &output, &mut audit)?,
        &expected,
    );
    assert_eq!(
        (
            stats.submissions,
            stats.completion_waits,
            stats.failed_completions
        ),
        (1, 1, 0)
    );
    let gpu = stats
        .gpu_ns
        .filter(|&ns| ns > 0)
        .expect("nonlinear probe device interval");
    println!(
        "nonlinear_probe rows={} work={work} gpu_ns={gpu} wall={:?} input={:?} audit={audit:?}",
        probes.len(),
        start.elapsed(),
        stats.transfers
    );
    Ok(())
}

#[cfg(test)]
fn rms_gate_reference(
    values: &[i32],
    width: usize,
    divisor: usize,
) -> Result<(Vec<i32>, Vec<Summary>)> {
    let mut output = Vec::new();
    let mut summaries = Vec::new();
    for row in values.chunks_exact(width) {
        let mut count = SaturationCounter::default();
        for (x, &gate) in rms_fixed(row, None, divisor, &mut count)?
            .into_iter()
            .zip(row)
        {
            output.push(count.gate(x, i64::from(sig_a(gate)?))?);
        }
        summaries.push(Summary {
            clamps: count.count() as u64,
            ..Summary::default()
        });
    }
    Ok((output, summaries))
}

#[cfg(test)]
fn rms_gate_pair(
    device: &Device,
    kernels: &Kernels,
    raw: &NonlinearRows<'_>,
    width: usize,
    stats: &mut Submission,
    audit: &mut Audit,
    between: impl FnOnce(),
) -> Result<Output> {
    let normalized = kernels.run(
        device,
        raw,
        width,
        Stage::Rms {
            divisor: width,
            gain: None,
        },
        stats,
    )?;
    between();
    kernels.execute(
        device,
        &normalized.activations()?,
        width,
        Stage::Gated {
            gate: NonlinearRows(
                RawView {
                    buffer: raw.0.buffer,
                    elements: raw.0.elements.clone(),
                },
                raw.1.clone(),
            ),
        },
        stats,
        Some(audit),
    )
}

#[cfg(test)]
fn failure_cases(device: &Device, kernels: &Kernels) -> Result<()> {
    use ResourceKind::*;
    let width = 64;
    let source = rows_fixture(width);
    let expected = rms_gate_reference(&source, width, width)?;
    let raw = upload_test_rows(device, &source, &mut TransferCounts::default())?;
    for completion in [false, true] {
        let mut committed = None;
        let mut stats = Submission::default();
        let mut audit = Audit::default();
        let before = meter(device).usage();
        let result = rms_gate_pair(
            device,
            kernels,
            &raw.view(),
            width,
            &mut stats,
            &mut audit,
            || {
                if completion {
                    device.fail_next_completion.set(true);
                } else {
                    device.fail_next.set(true);
                }
            },
        )
        .map(|output| committed = Some(output));
        let after = meter(device).usage();
        let failed_kind = if completion { Waits } else { Submissions };
        assert!(matches!(result, Err(Error::Resource(resource))
            if resource.kind == failed_kind && resource.cause == Cause::Device
                && Some(resource.placement) == device.placement()));
        assert!(committed.is_none());
        assert_eq!(after.live, before.live);
        assert_eq!(after.held, before.held);
        assert_eq!(after.quarantined, before.quarantined);
        let commands = 1 + usize::from(completion);
        assert_eq!(
            (
                stats.submissions,
                stats.completion_waits,
                stats.failed_completions
            ),
            (commands, commands, usize::from(completion))
        );
        for kind in [Submissions, Waits] {
            assert_eq!(
                after.attempted.get(kind) - before.attempted.get(kind),
                commands as u128
            );
        }
        assert_eq!(
            after.failed.get(Waits) - before.failed.get(Waits),
            u128::from(completion)
        );
        assert_eq!(
            after.failed.get(Work) - before.failed.get(Work),
            if completion { audit.issued } else { 0 }
        );
        assert!(after.completed.get(Work) > before.completed.get(Work));
        assert_eq!(audit.copies.readbacks, 0);
        println!(
            "fault={failed_kind:?} {result:?} issued={:?} completed={:?} failed={:?} audit={audit:?}",
            after.attempted, after.completed, after.failed
        );

        let mut stats = Submission::default();
        let mut audit = Audit::default();
        let start = std::time::Instant::now();
        let output = rms_gate_pair(
            device,
            kernels,
            &raw.view(),
            width,
            &mut stats,
            &mut audit,
            || (),
        )?;
        let (values, summaries) = output.buffers(device)?;
        same(
            "clean retry values",
            download(device, values, &mut audit.copies)?,
            &expected.0,
        );
        same(
            "clean retry counts",
            download(device, summaries, &mut audit.copies)?,
            &expected.1,
        );
        assert_eq!(
            (
                stats.submissions,
                stats.completion_waits,
                stats.failed_completions
            ),
            (2, 2, 0)
        );
        assert!(stats.gpu_ns.is_some_and(|ns| ns > 0));
        println!(
            "clean retry checks wall={:?} second_gpu_ns={:?} {audit:?}",
            start.elapsed(),
            stats.gpu_ns
        );

        // A caller can explicitly replay the whole stage from the immutable
        // host boundary, subject to the same remaining work allowance.
        let before = meter(device).usage();
        let work = (width * expected.1.len() * 3) as u128;
        let mut replay = meter(device).reserve(
            Amounts::default().with(Work, work),
            Phase::Replay,
            Placement::Cpu,
        )?;
        let attempt = replay.issue(DeviceCall::Work(work))?;
        let host = rms_gate_reference(&source, width, width)?;
        attempt.finish(Outcome::Completed);
        same("CPU replay values", &host.0, &expected.0);
        same("CPU replay counters", &host.1, &expected.1);
        let after = meter(device).usage();
        assert_eq!(after.completed.get(Work) - before.completed.get(Work), work);
        assert_eq!(
            after.completed.get(Submissions),
            before.completed.get(Submissions)
        );
        assert_eq!(after.completed.get(Waits), before.completed.get(Waits));
        println!("CPU replay stage_replays=1 device_submissions=0 work={work}");
    }
    Ok(())
}

#[cfg(test)]
fn measured_case(
    device: &Device,
    kernels: &Kernels,
    values: &[i32],
) -> Result<(Vec<i32>, Vec<Summary>)> {
    let raw = upload_test_rows(device, values, &mut TransferCounts::default())?;
    let output = rms_gate_pair(
        device,
        kernels,
        &raw.view(),
        values.len(),
        &mut Submission::default(),
        &mut Audit::default(),
        || (),
    )?;
    let (result, summaries) = output.buffers(device)?;
    let mut copies = TransferCounts::default();
    Ok((
        download(device, result, &mut copies)?.to_vec(),
        download(device, summaries, &mut copies)?.to_vec(),
    ))
}

#[cfg(test)]
fn admission_cases(device: &mut Device, kernels: &Kernels, placement: Placement) -> Result<()> {
    use ResourceKind::*;
    use nacre_scorer::allowance::Cancellation;
    let original = meter(device).clone();
    let initial = Meter::new(limits(), Cancellation::default());
    device.account = Some((initial.clone(), placement));
    let values = &rows_fixture(65)[65..130];
    let expected = rms_gate_reference(values, 65, 65)?;
    assert_eq!(measured_case(device, kernels, values)?, expected);
    let demand = initial.usage();
    assert_eq!(demand.live, Amounts::default());
    assert_eq!(demand.held, Amounts::default());
    for kind in [
        HostBytes,
        DeviceBytes,
        ScratchBytes,
        Work,
        UploadCalls,
        UploadBytes,
        DownloadCalls,
        DownloadBytes,
        Submissions,
        Waits,
    ] {
        let d = if matches!(kind, HostBytes | DeviceBytes | ScratchBytes) {
            demand.peak_held.get(kind)
        } else {
            demand.attempted.get(kind)
        };
        assert!(d > 0, "{kind:?}");
        for limit in [0, d - 1, d, d + 1] {
            let metered = Meter::new(limits().with(kind, limit), Cancellation::default());
            device.account = Some((metered.clone(), placement));
            let result = measured_case(device, kernels, values);
            if limit < d {
                assert!(
                    matches!(result, Err(Error::Resource(r))
                    if r.kind == kind && r.cause == Cause::Limit && r.placement == placement),
                    "{kind:?} limit {limit}, demand {d}: {result:?}"
                );
            } else {
                assert_eq!(result?, expected, "{kind:?} limit {limit}");
            }
            let usage = metered.usage();
            assert!(usage.attempted.get(kind) <= limit);
            assert!(usage.peak_held.get(kind) <= limit);
            assert_eq!(usage.live, Amounts::default());
            assert_eq!(usage.held, Amounts::default());
            assert_eq!(usage.quarantined, Amounts::default());
        }
        println!("admission {kind:?}: 0, {}, {d}, {}", d - 1, d + 1);
    }
    let kind = Work;
    let d = demand.attempted.get(kind);
    let metered = Meter::new(limits().with(kind, 2 * d), Cancellation::default());
    device.account = Some((metered.clone(), placement));
    for _ in 0..2 {
        assert_eq!(measured_case(device, kernels, values)?, expected);
    }
    assert!(
        matches!(measured_case(device, kernels, values), Err(Error::Resource(r)) if r.kind == kind)
    );
    assert_eq!(metered.usage().attempted.get(kind), 2 * d);

    let larger = rows_fixture(257);
    let larger = &larger[257..514];
    let metered = Meter::new(limits(), Cancellation::default());
    device.account = Some((metered.clone(), placement));
    let large_expected = measured_case(device, kernels, larger)?;
    let large_demand = metered.usage().attempted.get(Work);
    assert!(large_demand > d);
    for credit in [d, large_demand] {
        let metered = Meter::new(limits().with(Work, credit), Cancellation::default());
        device.account = Some((metered.clone(), placement));
        let result = measured_case(device, kernels, larger);
        if credit == d {
            assert!(
                matches!(result, Err(Error::Resource(r)) if r.kind == Work && r.cause == Cause::Limit)
            );
        } else {
            assert_eq!(result?, large_expected);
        }
        assert!(metered.usage().attempted.get(Work) <= credit);
    }

    let cancelled = Cancellation::default();
    let metered = Meter::new(limits(), cancelled.clone());
    device.account = Some((metered.clone(), placement));
    let raw = upload_test_rows(device, values, &mut TransferCounts::default())?;
    let before = metered.usage();
    cancelled.cancel();
    let result = kernels.run(
        device,
        &raw.view(),
        values.len(),
        Stage::Silu,
        &mut Submission::default(),
    );
    assert!(matches!(result, Err(Error::Resource(r)) if r.cause == Cause::Cancelled));
    assert_eq!(metered.usage().attempted, before.attempted);

    // Check both neighbors of measured maxBufferLength without allocating
    // an impractically large buffer.
    let max_cells = device.max_buffer_bytes.min(isize::MAX as usize) / size_of::<i32>();
    assert!(device.buffer_bytes::<i32>(max_cells - 1).is_ok());
    assert!(device.buffer_bytes::<i32>(max_cells).is_ok());
    assert!(
        matches!(device.buffer_bytes::<i32>(max_cells + 1), Err(Error::Resource(r))
        if r.kind == DeviceBytes && r.cause == Cause::Limit)
    );
    assert!(
        matches!(device.buffer_bytes::<i32>(usize::MAX), Err(Error::Resource(r))
        if r.kind == DeviceBytes && r.cause == Cause::SizeOverflow)
    );
    device.account = Some((original, placement));
    Ok(())
}

#[cfg(test)]
#[test]
fn nonlinear_cpu_admission_and_reference() -> Result<()> {
    use nacre_scorer::allowance::Cancellation;
    let make = |rows, width| Params {
        start: [0; 4],
        rows,
        width,
        columns: width,
        divisor: 512,
        period: 1,
        grid_pitch: 0,
        operation: Operation::Rms,
        lanes: 0,
    };
    for delta in [-1, 0, 1] {
        let rows = u64::from(u32::MAX).checked_add_signed(delta).unwrap();
        let mut p = make(rows, 1);
        let g = Geometry::measure(&mut p, rows as usize, 32);
        assert_eq!(g.grid[1], 1 + usize::from(delta == 1));
        assert!(g.grid[0] as u128 * g.grid[1] as u128 >= u128::from(rows));
    }
    let exact = make(1, MAX_ROW as u64);
    assert_eq!(Geometry::cells(&exact), Some(MAX_ROW));
    let overflow = make(u64::MAX, MAX_ROW as u64);
    assert!(Geometry::cells(&overflow).is_none());
    assert!(checked_divisor(0).is_err());
    let mut p = make(3, 65);
    let g = Geometry::measure(&mut p, 195, 32);
    let budget = command_demand(g.issued).with(ResourceKind::ScratchBytes, g.scratch as u128);
    let placement = Placement::Metal {
        registry_id: 0,
        queue: 0,
    };
    let account = Meter::new(budget, Cancellation::default());
    let hold = account.reserve(budget, Phase::Forward, placement)?;
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                assert!(matches!(account.reserve(budget, Phase::Forward, placement),
                Err(Error::Resource(r)) if r.cause == Cause::Limit));
            })
            .join()
            .unwrap();
    });
    drop(hold);
    assert!(account.reserve(budget, Phase::Forward, placement).is_ok());
    assert_eq!(account.usage().attempted, Amounts::default());

    let wide = rows_fixture(65_537);
    let extremes = &wide[2 * 65_537..];
    let summary = square_summary(extremes, 0, 512, 42950, 0);
    assert_eq!(summary.squares, [1u64 << 48, 1]);
    let (values, counts) = rms_gate_reference(&rows_fixture(8), 8, 8)?;
    assert_eq!(&values[..8], &[0; 8]);
    assert!(values.iter().any(|&v| v != 0));
    assert_eq!(counts.len(), 3);
    println!("Metal nonlinear: CPU reference and admission control device_dispatches=0");
    Ok(())
}

#[cfg(test)]
#[test]
fn pilot_metal_norms_gates() -> Result<()> {
    use nacre_scorer::allowance::Cancellation;
    nonlinear_cpu_admission_and_reference()?;
    let placement = Device::system_placement(0)
        .expect("M-S requires a usable Metal device (MTLCreateSystemDefaultDevice)");
    let account = Meter::new(limits(), Cancellation::default());
    let mut device = Device::new_metered(account.clone(), placement)?;
    let before = account.usage();
    let start = std::time::Instant::now();
    let mut copies = TransferCounts::default();
    let kernels = Kernels::new(&device, &mut copies)?;
    let setup = account.usage();
    let bytes = 14 * size_of::<u64>() + (GRID_LAST + 1) * size_of::<u32>();
    assert_eq!(
        copies,
        TransferCounts {
            uploads: 2,
            upload_bytes: bytes,
            ..Default::default()
        }
    );
    for (kind, demand) in [
        (ResourceKind::SetupCalls, 4),
        (ResourceKind::UploadCalls, 2),
        (ResourceKind::UploadBytes, bytes as u128),
    ] {
        assert_eq!(
            setup.attempted.get(kind) - before.attempted.get(kind),
            demand
        );
        assert_eq!(
            setup.completed.get(kind) - before.completed.get(kind),
            demand
        );
    }
    println!(
        "M-S setup registry_queue={placement:?} device={} profile={} grid_entries={} wall={:?} {copies:?}",
        device.object.name(),
        if cfg!(debug_assertions) {
            "debug"
        } else {
            "release"
        },
        GRID_LAST + 1,
        start.elapsed()
    );
    setup_admission(
        &mut device,
        placement,
        setup.attempted.get(ResourceKind::SetupCalls)
            - before.attempted.get(ResourceKind::SetupCalls),
    )?;
    probe_cases(&device, &kernels)?;
    rms_cases(&device, &kernels)?;
    index_cases(&device, &kernels)?;
    kda_cases(&device, &kernels)?;
    activation_cases(&device, &kernels)?;
    continuation_fixtures(|fixture| ordered_continuation(&device, &kernels, fixture))?;
    failure_cases(&device, &kernels)?;
    admission_cases(&mut device, &kernels, placement)?;
    Ok(())
}

#[cfg(test)]
fn projection_i128(weights: crate::ProjectionWeights<'_>, row: &[i32]) -> Result<ProjectionOutput> {
    let width = weights.group_width();
    let mut peaks = Vec::new();
    let mut codes = Vec::new();
    for group in row.chunks_exact(width) {
        let peak = group.iter().map(|x| x.unsigned_abs()).max().unwrap();
        peaks.push(peak);
        for &x in group {
            codes.push(if peak == 0 {
                0
            } else {
                rn(127 * i128::from(x), u128::from(peak))? as i8
            });
        }
    }
    let mut values = Vec::new();
    let mut saturation = SaturationCounter::default();
    for id in 0..weights.rows {
        let mut groups = codes.chunks_exact(width).zip(&peaks);
        let mut sum = 0i128;
        for segment in weights.row_segments(id)? {
            for (w, &scale) in segment.codes.chunks_exact(width).zip(segment.scales) {
                let (a, &peak) = groups.next().expect("logical activation group");
                let dot = w
                    .iter()
                    .zip(a)
                    .map(|(&w, &a)| i128::from(w) * i128::from(a))
                    .sum::<i128>();
                sum += dot * i128::from(peak) * i128::from(scale);
            }
        }
        assert!(groups.next().is_none());
        values.push(saturation.sat(rn(sum, 270_599_716_864)?)?);
    }
    Ok(ProjectionOutput {
        values,
        saturations: saturation.count() as u64,
    })
}

#[cfg(test)]
fn ordered_loss(
    weights: crate::ProjectionWeights<'_>,
    row: &[i32],
    target: usize,
) -> Result<(ProjectionOutput, u64)> {
    let projected = projection_i128(weights, row)?;
    let mut logits = vec![0; nacre_scorer::V];
    logits[..projected.values.len()].copy_from_slice(&projected.values);
    Ok((projected, nacre_scorer::token_loss(&logits, target as u32)?))
}

#[cfg(test)]
fn gated_rows(
    input: &[i32],
    width: usize,
    gain: &[i32],
    divisor: usize,
) -> Result<(Vec<i32>, Vec<Summary>)> {
    let mut values = Vec::new();
    let mut counts = Vec::new();
    for row in input.chunks_exact(width) {
        let mut count = SaturationCounter::default();
        for (x, &gate) in rms_fixed(row, Some(gain), divisor, &mut count)?
            .into_iter()
            .zip(row)
        {
            values.push(count.gate(x, i64::from(sig_a(gate)?))?);
        }
        counts.push(Summary {
            clamps: count.count() as u64,
            ..Summary::default()
        });
    }
    Ok((values, counts))
}

#[cfg(test)]
struct LossFixture<'a> {
    weights: crate::ProjectionWeights<'a>,
    input: &'a [i32],
    gain: &'a [i32],
    divisor: usize,
    label: &'a str,
}

#[cfg(test)]
fn ordered_continuation(
    device: &Device,
    kernels: &Kernels,
    fixture: LossFixture<'_>,
) -> Result<[u64; 2]> {
    let LossFixture {
        weights,
        input,
        gain,
        divisor,
        label,
    } = fixture;
    let width = weights.columns;
    assert_eq!(input.len(), 5 * width);
    assert_eq!(gain.len(), width);
    // Flat positions are (sequence 0, absolute 0..3), then (sequence 1,
    // absolute 0..2). Position zero in each sequence is context only.
    let targets = [None, Some(0), Some(nacre_scorer::V - 1), None, Some(1)];
    let serial = input
        .chunks_exact(width)
        .zip(targets)
        .map(|(row, target)| {
            let (values, summary) = gated_rows(row, width, gain, divisor)?;
            let score = target
                .map(|target| ordered_loss(weights, &values, target))
                .transpose()?;
            Ok((values, summary[0], score))
        })
        .collect::<Result<Vec<_>>>()?;
    let resident_gain = upload_test_rows(device, gain, &mut TransferCounts::default())?;
    let mut samples = Vec::new();
    let mut final_totals = [0; 2];
    let mut sequences = [0..3, 3..5];
    let orders: [&[&[usize]]; 3] = [
        &[&[0], &[1], &[2], &[3], &[4]],
        &[&[3, 0, 4], &[1, 2]],
        &[&[0, 3], &[1, 4], &[2]],
    ];
    // Rotate alone, reordered and split ragged schedules across repeats.
    for phase in 0..3 {
        for slot in 0..3 {
            let mode = (phase + slot) % orders.len();
            let start = std::time::Instant::now();
            let mut observed = vec![None; targets.len()];
            let mut times = Vec::new();
            for batch in orders[mode] {
                // Leave a leading row unread to exercise nonzero buffer offsets.
                let mut packed = vec![0; width];
                for &i in *batch {
                    packed.extend_from_slice(&input[i * width..(i + 1) * width]);
                }
                let mut copies = TransferCounts::default();
                let raw = upload_test_rows(device, &packed, &mut copies)?;
                let rows = NonlinearRows(
                    RawView {
                        buffer: &raw.buffer,
                        elements: width..packed.len(),
                    },
                    raw.queue.clone(),
                );
                let mut stats = Submission::default();
                let normalized = kernels.run(
                    device,
                    &rows,
                    width,
                    Stage::Rms {
                        divisor,
                        gain: Some(resident_gain.view()),
                    },
                    &mut stats,
                )?;
                times.push(
                    stats
                        .gpu_ns
                        .filter(|&t| t > 0)
                        .expect("resident RMS GPU interval"),
                );
                let mut audit = Audit::default();
                let result = kernels.execute(
                    device,
                    &normalized.activations()?,
                    width,
                    Stage::Gated { gate: rows },
                    &mut stats,
                    Some(&mut audit),
                )?;
                times.push(
                    stats
                        .gpu_ns
                        .filter(|&t| t > 0)
                        .expect("resident gate GPU interval"),
                );
                let (values, summaries) = result.buffers(device)?;
                let (values, summaries) = (
                    download(device, values, &mut audit.copies)?,
                    download(device, summaries, &mut audit.copies)?,
                );
                assert_eq!(
                    (
                        stats.submissions,
                        stats.completion_waits,
                        stats.failed_completions
                    ),
                    (2, 2, 0)
                );
                assert_eq!(stats.transfers, TransferCounts::default());
                assert_eq!(copies.upload_bytes, size_of_val(packed.as_slice()));
                for ((&i, row), count) in
                    batch.iter().zip(values.chunks_exact(width)).zip(summaries)
                {
                    same(label, row, &serial[i].0);
                    assert_eq!(*count, serial[i].1, "{label} row {i} gating clamps");
                    let loss = targets[i]
                        .map(|target| ordered_loss(weights, row, target))
                        .transpose()?;
                    assert_eq!(loss, serial[i].2, "{label} row {i} host continuation");
                    assert!(observed[i].replace(loss.map(|(_, ticks)| ticks)).is_none());
                }
            }
            assert_eq!(
                observed
                    .iter()
                    .map(|x| x.unwrap().is_some())
                    .collect::<Vec<_>>(),
                targets.map(|target| target.is_some())
            );
            for (total, range) in final_totals.iter_mut().zip(&mut sequences) {
                *total = observed[range.clone()]
                    .iter()
                    .filter_map(|x| x.unwrap())
                    .sum();
                assert_eq!(
                    *total,
                    serial[range.clone()]
                        .iter()
                        .filter_map(|x| x.2.as_ref().map(|(_, ticks)| *ticks))
                        .sum::<u64>()
                );
            }
            let wall = start.elapsed();
            samples.push(wall);
            println!(
                "{label} schedule={mode} norm_gate_gpu_ns={times:?} wall_with_host_projection_loss={wall:?} ordered_ticks={observed:?} totals={final_totals:?}"
            );
        }
    }
    samples.sort_unstable();
    println!(
        "{label} verified wall median={:?} worst={:?}",
        samples[samples.len() / 2],
        samples.last().unwrap()
    );
    Ok(final_totals)
}

#[cfg(test)]
fn continuation_fixtures(mut check: impl FnMut(LossFixture<'_>) -> Result<[u64; 2]>) -> Result<()> {
    use crate::{Projector, QuantizedWeights};
    use nacre_model::{Config, Weights};
    use nacre_scorer::QuantizedMatrix;
    use nacre_store::{
        Block, Geometry as WeightGeometry, Manifest, Patch, Point, Release, Store, StructuralChange,
    };

    struct FixtureDirectory(std::path::PathBuf);
    impl Drop for FixtureDirectory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = FixtureDirectory(
        std::env::temp_dir().join(format!("nacre-ms-{}-{nonce}", std::process::id())),
    );
    std::fs::create_dir(&dir.0).unwrap();
    let store = Store::open(&dir.0).unwrap();
    let preparation = std::time::Instant::now();
    let cfg = Config::nacre_tiny();
    let head = "lm_head.weight";
    let gate = "layers.0.mlp.gate_proj.weight";
    let make = |config: Config, changed: bool| {
        let mut weights = Weights::zero(config).unwrap();
        weights.tensor_mut("embed_tokens.weight").unwrap()[..cfg.h].fill(1.0);
        weights.tensor_mut("norm.weight").unwrap().fill(1.0);
        weights.tensor_mut(head).unwrap()[0] = if changed { 2.0 } else { 1.0 };
        weights.tensor_mut(head).unwrap()[cfg.h + 1] = -0.5;
        weights.tensor_mut(gate).unwrap()[0] = 0.5;
        store.ingest(&weights).unwrap()
    };
    let patch = |before: &Manifest, after: &Manifest, quantized: &QuantizedWeights| {
        let release = |manifest: &Manifest, height| {
            Release::new(
                3,
                0,
                [height as u8; 32],
                Point {
                    height,
                    model: manifest.model_hash(),
                },
            )
            .unwrap()
        };
        let releases = [release(before, 0), release(after, 1)];
        let patch = Patch::build(releases[0], releases[1], before, after.clone()).unwrap();
        let checked = patch
            .verify(before, |left, right| {
                assert_eq!([*left, *right], releases);
                Ok(())
            })
            .unwrap();
        assert_eq!(
            store
                .apply(&checked, |_, _| panic!("resident fixture field missing"))
                .unwrap(),
            after.model_hash()
        );
        quantized.requantize(&store, &checked).unwrap()
    };
    let baseline = make(cfg.clone(), false);
    let changed = make(cfg.clone(), true);
    let original = QuantizedWeights::from_store(&store, &baseline)?;
    let edited = patch(&baseline, &changed, &original);
    let restored = patch(&changed, &baseline, &edited);
    let cold_store = Store::open(&dir.0).unwrap();
    let reopened = QuantizedWeights::from_store(
        &cold_store,
        &cold_store.read_manifest(baseline.model_hash()).unwrap(),
    )?;
    let grow = |width| {
        nacre_store::transition_batch(&cfg, &[StructuralChange::Widen(Block::Main(0), width)])
            .unwrap()
    };
    let boundary = nacre_scorer::weights::CHUNK_ELEMENTS / cfg.h;
    let narrow_manifest = make(grow(boundary), true);
    let wide_manifest = make(grow(boundary + 16), true);
    let narrow = QuantizedWeights::from_store(&store, &narrow_manifest)?;
    let wide = patch(&narrow_manifest, &wide_manifest, &narrow);
    let (a, b) = (&narrow.blocks(gate)?[0], &wide.blocks(gate)?[0]);
    println!(
        "tiny snapshot ingest, verified patch, cold reopen and quantization wall={:?}",
        preparation.elapsed()
    );
    assert_eq!(a.key().digest, b.key().digest);
    assert_ne!(a.key(), b.key());
    assert_ne!(a.codes().as_ptr(), b.codes().as_ptr());
    let input = fixture_inputs(cfg.h);
    let gain = vec![A; cfg.h];
    let mut totals = Vec::new();
    for (model, label) in [
        (&original, "tiny original"),
        (&edited, "tiny edited"),
        (&restored, "tiny rollback"),
        (&reopened, "tiny cold reopen"),
        (&narrow, "tiny before growth"),
        (&wide, "tiny grown"),
    ] {
        let mut weights = model.matrix(head)?;
        weights.rows = 2;
        let first = &input[..cfg.h];
        assert_eq!(
            projection_i128(weights, first)?,
            nacre_scorer::GroupProjector.project(weights, first)?
        );
        totals.push(check(LossFixture {
            weights,
            input: &input,
            gain: &gain,
            divisor: cfg.h,
            label,
        })?);
    }
    assert_ne!(totals[0], totals[1]);
    assert_eq!(totals[0], totals[2]);
    assert_eq!(totals[0], totals[3]);
    assert_eq!(totals[4], totals[5]);

    let width = 512;
    let geometry = WeightGeometry::tiled_columns(1, width).unwrap();
    let values: Vec<_> = (0..256 * width)
        .map(|j| if j % 3 == 0 { 0.25 } else { -0.125 })
        .collect();
    let preparation = std::time::Instant::now();
    let mut launch_values = vec![0.0; values.len()];
    for tile in 0..2 {
        let bytes = geometry.gather(tile, &values).unwrap();
        let digest = store.put_field(&bytes).unwrap();
        let restored = cold_store
            .read_field(digest, geometry.chunk_elements(tile).unwrap())
            .unwrap();
        assert_eq!(restored, bytes);
        geometry
            .scatter(tile, &restored, &mut launch_values)
            .unwrap();
    }
    let launch = QuantizedMatrix::new(head, geometry, &launch_values)?;
    println!(
        "launch slice canonical store reads and quantization wall={:?}",
        preparation.elapsed()
    );
    let mut weights = launch.view();
    weights.rows = 3;
    let input = fixture_inputs(width);
    let gain = vec![A; width];
    check(LossFixture {
        weights,
        input: &input,
        gain: &gain,
        divisor: width,
        label: "launch tiled head slice",
    })?;
    Ok(())
}

#[cfg(test)]
fn fixture_inputs(width: usize) -> Vec<i32> {
    (0..5 * width)
        .map(|j| {
            if j.is_multiple_of(width) {
                A
            } else {
                ((j % 29) as i32 - 14) * (A / 16)
            }
        })
        .collect()
}

#[cfg(test)]
#[test]
fn nonlinear_cpu_continuation_fixtures() -> Result<()> {
    continuation_fixtures(|fixture| {
        let width = fixture.weights.columns;
        let mut totals = [0; 2];
        for (i, target, total) in [(1, 0, 0), (2, nacre_scorer::V - 1, 0), (4, 1, 1)] {
            let input = &fixture.input[i * width..(i + 1) * width];
            let (values, _) = gated_rows(input, width, fixture.gain, fixture.divisor)?;
            totals[total] += ordered_loss(fixture.weights, &values, target)?.1;
        }
        println!("{} CPU ticks={totals:?} device_dispatches=0", fixture.label);
        Ok(totals)
    })
}

#[cfg(test)]
fn setup_admission(device: &mut Device, placement: Placement, demand: u128) -> Result<()> {
    use nacre_scorer::allowance::Cancellation;
    let original = meter(device).clone();
    let kind = ResourceKind::SetupCalls;
    for limit in [0, demand - 1, demand, demand + 1] {
        let account = Meter::new(limits().with(kind, limit), Cancellation::default());
        device.account = Some((account.clone(), placement));
        let mut copies = TransferCounts::default();
        let result = Kernels::new(device, &mut copies);
        if limit < demand {
            assert!(matches!(result, Err(Error::Resource(r))
                if r.phase == Phase::Setup && r.kind == kind && r.cause == Cause::Limit));
            assert_eq!(copies, TransferCounts::default());
            assert_eq!(account.usage().attempted.get(kind), 0);
        } else {
            let alternate = result?;
            assert_eq!(account.usage().completed.get(kind), demand);
            assert_eq!(copies.uploads, 2);
            assert_eq!(alternate.grid.len, GRID_LAST + 1);
            drop(alternate);
        }
        assert_eq!(account.usage().held, Amounts::default());
        assert_eq!(account.usage().live, Amounts::default());
    }
    device.account = Some((original, placement));
    println!(
        "setup admission {kind:?}: 0, {}, {demand}, {}",
        demand - 1,
        demand + 1
    );
    Ok(())
}
