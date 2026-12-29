//! Opt-in resident mHC. The caller publishes an entire scoring slab after
//! both transformations and the intervening module have completed.

use std::ops::Range;

use nacre_scorer::{
    mixing::{MIX_ROWS, STREAMS},
    nonlinear::{EXP_C, LN2},
};

use super::{
    packing::{RawRows, RawView},
    *,
};

const RESCALES: usize = 39;
const TRACE_CELLS: usize = (RESCALES + 1) * STREAMS * STREAMS;
const REDUCTION_WORD: usize = size_of::<[u64; 2]>();
const SOURCE: &str = concat!(
    shader!("nonlinear.metal"),
    "\n",
    shader!("packing.metal"),
    "\n",
    shader!("mixing.metal"),
);
const ENTRIES: [&str; 5] = [
    "mix_normalize",
    "pack_activations",
    "mix_coefficients",
    "mix_collapse",
    "mix_finish",
];

/// Old residual streams, laid out consecutively within each token.
pub(super) struct MixingRows<'a> {
    pub(super) values: RawView<'a>,
    pub(super) stream_width: usize,
    streams: usize,
    queue: Retained<ProtocolObject<dyn MTLCommandQueue>>,
}

impl<'a> MixingRows<'a> {
    pub(super) fn new(
        device: &Device,
        raw: &'a RawRows,
        tokens: Range<usize>,
        streams: usize,
        width: usize,
    ) -> Result<Self> {
        // Preserve the generic view used by the packing audit. The mixer
        // separately checks the four-stream layout before encoding.
        let columns = streams
            .checked_mul(width)
            .ok_or(Error::Shape("Metal stream row extent"))?;
        if columns == 0 {
            return Err(Error::Shape("empty Metal stream row"));
        }
        Ok(Self {
            values: raw.view(device, tokens, columns)?,
            stream_width: width,
            streams,
            queue: device.queue.clone(),
        })
    }

    fn extent(&self, device: &Device) -> Result<Extent> {
        device.check_input_queue(&self.queue)?;
        let columns = self
            .stream_width
            .checked_mul(STREAMS)
            .ok_or(Error::Shape("Metal stream row extent"))?;
        if self.streams != STREAMS
            || columns == 0
            || self.values.elements.is_empty()
            || self.values.elements.end > self.values.buffer.len
            || !self.values.elements.len().is_multiple_of(columns)
        {
            return Err(Error::Shape("Metal four-stream layout"));
        }
        Extent::new(
            self.values.elements.len() / columns,
            self.stream_width,
            device.placement(),
        )
    }
}

/// A checked, immutable module result or the full-width pre-mixture.
pub(super) struct ActivationRows<'a> {
    values: RawView<'a>,
    width: usize,
    queue: Retained<ProtocolObject<dyn MTLCommandQueue>>,
}

impl<'a> ActivationRows<'a> {
    pub(super) fn new(
        device: &Device,
        raw: &'a RawRows,
        tokens: Range<usize>,
        width: usize,
    ) -> Result<Self> {
        Ok(Self {
            values: raw.view(device, tokens, width)?,
            width,
            queue: device.queue.clone(),
        })
    }

    pub(super) fn width(&self) -> usize {
        self.width
    }

    pub(super) fn view(&self, device: &Device) -> Result<&RawView<'a>> {
        device.check_input_queue(&self.queue)?;
        Ok(&self.values)
    }
}

fn overflow(placement: Option<Placement>, cells: u128) -> Error {
    Resource {
        kind: ResourceKind::DeviceBytes,
        phase: Phase::Forward,
        placement: placement.unwrap_or(Placement::Cpu),
        cause: Cause::SizeOverflow,
        requested: cells.saturating_mul((STREAMS * size_of::<i32>()) as u128),
        available: usize::MAX as u128,
        used: 0,
    }
    .into()
}

#[derive(Clone, Copy)]
struct Extent {
    tokens: usize,
    width: usize,
    hidden_cells: usize,
    stream_cells: usize,
}

impl Extent {
    fn new(tokens: usize, width: usize, placement: Option<Placement>) -> Result<Self> {
        if tokens == 0 || width == 0 {
            return Err(Error::Shape("empty Metal stream batch"));
        }
        // Check the product before narrowing grid coordinates. Four
        // protocol-sized streams can exceed the Metal address space.
        let cells = tokens as u128 * width as u128;
        let capacity = usize::try_from(cells)
            .ok()
            .and_then(|n| n.checked_mul(STREAMS))
            .ok_or_else(|| overflow(placement, cells))?;
        if width > u32::MAX as usize || tokens > u32::MAX as usize {
            return Err(Error::Shape("Metal stream axes exceed grid coordinates"));
        }
        Ok(Self {
            tokens,
            width,
            hidden_cells: cells as usize,
            stream_cells: capacity,
        })
    }

    fn params(self, old: &MixingRows<'_>) -> Params {
        Params {
            start: old.values.elements.start as u64,
            width: self.width as u64,
            tokens: self.tokens as u64,
            ..Params::default()
        }
    }
}

#[repr(C)]
#[derive(Default)]
struct Params {
    start: u64,
    width: u64,
    prefix: u64,
    divisor: u64,
    tokens: u64,
    module_start: u64,
    module_width: u64,
    lanes: u32,
    trace: u32,
    interrupt: u32,
    bypass: u32,
}

#[repr(C)]
struct PackParams {
    columns: u32,
    width: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Coefficients {
    values: [i64; MIX_ROWS],
    pub(super) clamps: u64,
    pub(super) projection_clamps: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Rms {
    squares: [u64; 2],
    root: u64,
    pub(super) clamps: u64,
}

struct Kernel {
    pipeline: Retained<Pipeline>,
    lanes: usize,
    reduction: bool,
}

impl Kernel {
    fn new(device: &Device, library: &Library, index: usize) -> Result<Self> {
        let pipeline = compile_pipeline(
            &device.object,
            library,
            ENTRIES[index],
            device.account.as_ref(),
        )?;
        let reduction = matches!(index, 0 | 3 | 4);
        let mut limit = pipeline
            .threadExecutionWidth()
            .min(pipeline.maxTotalThreadsPerThreadgroup())
            .min(device.object.maxThreadsPerThreadgroup().width);
        if reduction {
            let memory = device
                .object
                .maxThreadgroupMemoryLength()
                .saturating_sub(pipeline.staticThreadgroupMemoryLength());
            limit = limit.min(memory / REDUCTION_WORD);
        }
        let shift = limit.checked_ilog2().ok_or_else(|| {
            setup_error(
                device.account.as_ref(),
                Cause::Device,
                "Metal mixing lanes unavailable",
            )
        })?;
        Ok(Self {
            pipeline,
            lanes: 1 << shift,
            reduction,
        })
    }

    fn scratch(&self) -> usize {
        if self.reduction {
            self.lanes * REDUCTION_WORD
        } else {
            0
        }
    }

    fn padded(&self, cells: usize) -> u128 {
        cells.div_ceil(self.lanes) as u128 * self.lanes as u128
    }

    fn encode<T>(
        &self,
        command: &Command,
        buffers: &[&ProtocolObject<dyn MTLBuffer>],
        params: &T,
        groups: [usize; 2],
    ) -> Result<()> {
        let encoder = encoder(command, &self.pipeline)?;
        // SAFETY: the callers size and order the buffers for this pipeline,
        // select the matching repr(C) constants, and keep the allocations
        // alive through the synchronous command. Each reduction has one
        // scratch entry per lane and a power-of-two lane count.
        unsafe {
            bind(&encoder, buffers);
            constant(&encoder, buffers.len(), params);
            if self.reduction {
                encoder.setThreadgroupMemoryLength_atIndex(self.scratch(), 0);
            }
        }
        dispatch(&encoder, groups[0], groups[1], self.lanes);
        encoder.endEncoding();
        Ok(())
    }
}

/// Separate setup keeps the stage off the released scoring path.
pub(super) struct Kernels {
    normalize: Kernel,
    pack: Kernel,
    coefficients: Kernel,
    collapse: Kernel,
    finish: Kernel,
    exp: Buffer<u64>,
    queue: Retained<ProtocolObject<dyn MTLCommandQueue>>,
}

pub(super) struct Parameters {
    values: Buffer<i32>,
    queue: Retained<ProtocolObject<dyn MTLCommandQueue>>,
}

impl Parameters {
    pub(super) fn upload(
        device: &Device,
        scale: &[i32; 3],
        base: &[i32; MIX_ROWS],
        copies: &mut TransferCounts,
    ) -> Result<Self> {
        if scale
            .iter()
            .chain(base)
            .any(|x| x.unsigned_abs() > ACTIVATION_MAX as u32)
        {
            return Err(Error::InvalidWeight("Metal mHC scale or base"));
        }
        let values: [i32; 3 + MIX_ROWS] =
            std::array::from_fn(|i| if i < 3 { scale[i] } else { base[i - 3] });
        let mut buffer = Buffer::allocate(device, values.len(), true, Phase::Setup)?;
        device.upload_weight_block(&mut buffer, 0, &values, copies)?;
        Ok(Self {
            values: buffer,
            queue: device.queue.clone(),
        })
    }
}

/// Audit allocations are shared only in tests. The production call uses
/// private storage throughout and binds inert buffers to unused trace slots.
#[derive(Default)]
struct Options {
    shared: bool,
    trace: bool,
    interrupt: bool,
}

struct TraceBuffers {
    normalized: Buffer<i32>,
    gathered: Buffer<i32>,
    packed: Inputs,
    projected: Buffer<[i32; 2]>,
    logits: Buffer<i32>,
    history: Buffer<i64>,
}

pub(super) struct Pending<'a> {
    old: &'a MixingRows<'a>,
    extent: Extent,
    prefix: usize,
    pub(super) coefficients: Buffer<Coefficients>,
    hidden: Buffer<i32>,
    pub(super) rms: Buffer<Rms>,
    pub(super) collapse_clamps: Buffer<u64>,
    audit: Option<TraceBuffers>,
}

impl Pending<'_> {
    pub(super) fn hidden(&self) -> ActivationRows<'_> {
        ActivationRows {
            values: RawView {
                buffer: &self.hidden,
                elements: 0..self.hidden.len,
            },
            width: self.extent.width,
            queue: self.old.queue.clone(),
        }
    }
}

pub(super) struct Finished<'a> {
    old: &'a MixingRows<'a>,
    next: Option<Buffer<i32>>,
    mean: Buffer<i32>,
    pub(super) clamps: Buffer<u64>,
}

impl Finished<'_> {
    pub(super) fn into_rows(self, device: &Device) -> Result<(RawRows, RawRows, Buffer<u64>)> {
        let shape = self.old.extent(device)?;
        let next = self.next.ok_or(Error::Shape("Metal mHC update missing"))?;
        Ok((
            RawRows::from_buffer(device, next, shape.tokens, STREAMS * shape.width)?,
            RawRows::from_buffer(device, self.mean, shape.tokens, shape.width)?,
            self.clamps,
        ))
    }

    pub(super) fn streams(&self) -> MixingRows<'_> {
        let values = self.next.as_ref().map_or_else(
            || RawView {
                buffer: self.old.values.buffer,
                elements: self.old.values.elements.clone(),
            },
            |buffer| RawView {
                buffer,
                elements: 0..buffer.len,
            },
        );
        MixingRows {
            values,
            stream_width: self.old.stream_width,
            streams: STREAMS,
            queue: self.old.queue.clone(),
        }
    }

    pub(super) fn mean(&self) -> ActivationRows<'_> {
        ActivationRows {
            values: RawView {
                buffer: &self.mean,
                elements: 0..self.mean.len,
            },
            width: self.old.stream_width,
            queue: self.old.queue.clone(),
        }
    }
}

#[derive(Default)]
pub(super) struct Execution {
    pub(super) submission: Submission,
    #[cfg(test)]
    instrumentation: TransferCounts,
    #[cfg(test)]
    interrupted_rescale: Option<(i64, i64)>,
    #[cfg(test)]
    allocation_wall: std::time::Duration,
    #[cfg(test)]
    poison_wall: std::time::Duration,
    // Encodes count once the encoder ends. The meter separately records
    // attempts and completion of the command that contained them.
    encodes: usize,
    tracked_boundaries: usize,
    constant_bytes: usize,
    issued: u128,
}

impl Execution {
    #[cfg(test)]
    pub(super) fn dependency_counts(&self) -> (usize, usize) {
        (self.encodes, self.tracked_boundaries)
    }

    fn command(&mut self, encodes: usize, constant_bytes: usize, work: u128) {
        self.encodes += encodes;
        self.tracked_boundaries += encodes - 1;
        self.constant_bytes += constant_bytes;
        self.issued += work;
    }
}

pub(super) struct Transform<'a> {
    pub(super) projection: Projection<'a>,
    pub(super) parameters: &'a Parameters,
    pub(super) prefix: usize,
    pub(super) initial_width: usize,
}

impl Kernels {
    pub(super) fn new(device: &Device, copies: &mut TransferCounts) -> Result<Self> {
        autoreleasepool(|_| {
            let mut setup = device.reserve(
                Amounts::default().with(ResourceKind::SetupCalls, (1 + ENTRIES.len()) as u128),
                Phase::Setup,
            )?;
            let library = setup_call(&mut setup, || {
                compile_library(&device.object, SOURCE, device.account.as_ref())
            })?;
            let mut kernel =
                |index| setup_call(&mut setup, || Kernel::new(device, &library, index));
            let (normalize, pack, coefficients, collapse, finish) =
                (kernel(0)?, kernel(1)?, kernel(2)?, kernel(3)?, kernel(4)?);
            let constants: [u64; 14] =
                std::array::from_fn(|i| if i == 0 { LN2 } else { EXP_C[i - 1] });
            let mut exp = Buffer::allocate(device, constants.len(), true, Phase::Setup)?;
            device.upload_weight_block(&mut exp, 0, &constants, copies)?;
            Ok(Self {
                normalize,
                pack,
                coefficients,
                collapse,
                finish,
                exp,
                queue: device.queue.clone(),
            })
        })
    }

    pub(super) fn begin<'a>(
        &self,
        device: &Device,
        old: &'a MixingRows<'a>,
        transform: &Transform<'_>,
        stats: &mut Execution,
    ) -> Result<Pending<'a>> {
        self.begin_with(device, old, transform, stats, &Options::default())
    }

    fn begin_with<'a>(
        &self,
        device: &Device,
        old: &'a MixingRows<'a>,
        transform: &Transform<'_>,
        stats: &mut Execution,
        options: &Options,
    ) -> Result<Pending<'a>> {
        device.check_input_queue(&self.queue)?;
        device.check_input_queue(&transform.parameters.queue)?;
        let shape = old.extent(device)?;
        let mut params = shape.params(old);
        let prefix = transform.prefix;
        let view = transform.projection;
        let columns = STREAMS * prefix.min(shape.width);
        let group = view.matrix.layout.width;
        if prefix == 0
            || prefix > shape.width
            || transform.initial_width == 0
            || transform.initial_width > shape.width
            || view.rows != MIX_ROWS
        {
            return Err(Error::Shape("Metal mHC transform"));
        }
        device.check_dispatch(
            view.matrix,
            view.first_row,
            view.rows,
            columns,
            group,
            shape.tokens,
        )?;
        let divisor = STREAMS * transform.initial_width;
        params.prefix = prefix as u64;
        params.divisor = divisor as u64;
        params.trace = u32::from(options.trace);
        params.interrupt = u32::from(options.interrupt);
        let pack_groups = (columns / group).div_ceil(self.pack.lanes);
        let coeff_groups = shape.tokens.div_ceil(self.coefficients.lanes);
        let tile = device
            .tile
            .as_ref()
            .map(|pipeline| {
                pipeline
                    .geometry(group)
                    .map(|geometry| (pipeline, geometry))
            })
            .transpose()?;
        let geometry = tile.map(|(_, geometry)| geometry);
        let gathered_cells = columns * shape.tokens;
        let projected_cells = MIX_ROWS * shape.tokens;
        let projection_scratch = geometry.map_or(0, |tile| tile.code_bytes + tile.scale_bytes);
        let scratch = self
            .normalize
            .scratch()
            .max(self.collapse.scratch())
            .max(projection_scratch);
        // Charge padded lane slots and all reduction steps. The fixed
        // coefficient budget includes 24 bounded Exp evaluations, scaling,
        // pre/post, four softmax lines, and the 39 rescale passes.
        let coefficients_work =
            self.coefficients.padded(shape.tokens) * coefficient_work(options.interrupt);
        let trace_work = if options.trace {
            (STREAMS * shape.width + MIX_ROWS + TRACE_CELLS) as u128 * shape.tokens as u128
        } else {
            0
        };
        let work = (self.normalize.padded(STREAMS * shape.width) * 2
            + 2 * (self.normalize.lanes - 1) as u128
            + 192
            + self.pack.padded(columns / group) * group as u128 * 2
            + self.collapse.padded(shape.width) * STREAMS as u128
            + (self.collapse.lanes - 1) as u128)
            * shape.tokens as u128
            + coefficients_work
            + trace_work
            + projection_work(device, shape, geometry, columns);
        let mut hold = device.reserve(
            command_demand(work).with(ResourceKind::ScratchBytes, scratch as u128),
            Phase::Forward,
        )?;
        old.values.buffer.record_reuse()?;
        view.matrix.record_reuse()?;
        transform.parameters.values.record_reuse()?;
        self.exp.record_reuse()?;

        autoreleasepool(|_| {
            let gathered = scratch_buffer(device, gathered_cells, options, i32::MIN, stats)?;
            let packed = Inputs {
                codes: scratch_buffer(device, gathered_cells, options, i8::MIN, stats)?,
                scales: scratch_buffer(device, gathered_cells / group, options, u32::MAX, stats)?,
                tokens: shape.tokens,
                columns,
                width: group,
                queue: device.queue.clone(),
            };
            let projected = scratch_buffer(device, projected_cells, options, [i32::MIN; 2], stats)?;
            let coefficients = scratch_buffer(
                device,
                shape.tokens,
                options,
                Coefficients {
                    values: [i64::MIN; MIX_ROWS],
                    clamps: u64::MAX,
                    projection_clamps: u64::MAX,
                },
                stats,
            )?;
            let hidden = scratch_buffer(device, shape.hidden_cells, options, i32::MIN, stats)?;
            let rms = scratch_buffer(
                device,
                shape.tokens,
                options,
                Rms {
                    squares: [u64::MAX; 2],
                    root: u64::MAX,
                    clamps: u64::MAX,
                },
                stats,
            )?;
            let collapse_clamps = scratch_buffer(device, shape.tokens, options, u64::MAX, stats)?;
            let diagnostic = options
                .trace
                .then(|| -> Result<_> {
                    Ok((
                        scratch_buffer(device, shape.stream_cells, options, i32::MIN, stats)?,
                        scratch_buffer(device, projected_cells, options, i32::MIN, stats)?,
                        scratch_buffer(
                            device,
                            shape.tokens * TRACE_CELLS,
                            options,
                            i64::MIN,
                            stats,
                        )?,
                    ))
                })
                .transpose()?;
            let (normalized, logits, history) = diagnostic.as_ref().map_or(
                (&self.exp.object, &self.exp.object, &self.exp.object),
                |(normalized, logits, history)| {
                    (&normalized.object, &logits.object, &history.object)
                },
            );

            let before = stats.submission.submissions;
            #[cfg(test)]
            if options.interrupt {
                device.fail_next_completion.set(true);
            }
            let result =
                device.submit_metered(&mut stats.submission, &mut hold, work, |command, submit| {
                    // Tracked buffers and distinct encoders order the writes
                    // before their consumers, including projection -> mixing.
                    params.lanes = self.normalize.lanes as u32;
                    self.normalize.encode(
                        command,
                        &[
                            &old.values.buffer.object,
                            &gathered.object,
                            &rms.object,
                            normalized,
                        ],
                        &params,
                        [shape.tokens, 1],
                    )?;
                    #[cfg(test)]
                    {
                        let columns = (STREAMS * shape.width) as u128;
                        let fixed = 2 * (self.normalize.lanes - 1) as u128
                            + 192
                            + if options.trace { columns } else { 0 };
                        trace_dispatch_work(
                            "mix_normalize",
                            (2 * columns + fixed) * shape.tokens as u128,
                            2 * self.normalize.padded(STREAMS * shape.width) + fixed,
                        );
                    }
                    self.pack.encode(
                        command,
                        &[
                            &gathered.object,
                            &packed.codes.object,
                            &packed.scales.object,
                        ],
                        &PackParams {
                            columns: columns as u32,
                            width: group as u32,
                        },
                        [pack_groups, shape.tokens],
                    )?;
                    #[cfg(test)]
                    trace_lane_work(
                        "pack_activations",
                        columns / group,
                        shape.tokens,
                        2 * group as u128,
                    );

                    let encoder = encoder(command, device.projection_pipeline(tile))?;
                    device.encode_projection(&encoder, view, &packed, &projected, 0, geometry);
                    submit.record_launches(tile.is_some(), 1);
                    encoder.endEncoding();

                    self.coefficients.encode(
                        command,
                        &[
                            &projected.object,
                            &transform.parameters.values.object,
                            &self.exp.object,
                            &coefficients.object,
                            logits,
                            history,
                        ],
                        &params,
                        [coeff_groups, 1],
                    )?;
                    #[cfg(test)]
                    {
                        let cost = coefficient_work(options.interrupt);
                        let diagnostics = if options.trace {
                            (MIX_ROWS + TRACE_CELLS) as u128 * shape.tokens as u128
                        } else {
                            0
                        };
                        trace_kernel_work(
                            "mix_coefficients",
                            shape.tokens as u128 * cost + diagnostics,
                            |[x, _, lanes]| x as u128 * lanes as u128 * cost + diagnostics,
                        );
                    }
                    params.lanes = self.collapse.lanes as u32;
                    self.collapse.encode(
                        command,
                        &[
                            &old.values.buffer.object,
                            &coefficients.object,
                            &hidden.object,
                            &collapse_clamps.object,
                        ],
                        &params,
                        [shape.tokens, 1],
                    )?;
                    #[cfg(test)]
                    trace_dispatch_work(
                        "mix_collapse",
                        ((shape.width * STREAMS) as u128 + (self.collapse.lanes - 1) as u128)
                            * shape.tokens as u128,
                        self.collapse.padded(shape.width) * STREAMS as u128
                            + (self.collapse.lanes - 1) as u128,
                    );
                    Ok(())
                });
            #[cfg(test)]
            if options.interrupt {
                device.fail_next_completion.set(false);
            }
            if stats.submission.submissions != before {
                stats.command(
                    5,
                    3 * size_of::<Params>()
                        + size_of::<PackParams>()
                        + if tile.is_some() {
                            size_of::<TileParams>()
                        } else {
                            size_of::<ProjectionParams>()
                        },
                    work,
                );
            }
            #[cfg(test)]
            if options.interrupt
                && stats.submission.submissions != before
                && let Some((_, _, history)) = &diagnostic
            {
                let values = audit_read(device, history, &mut stats.instrumentation)?;
                let last = (RESCALES - 1) * STREAMS * STREAMS;
                stats.interrupted_rescale = Some((values[last], values[last + STREAMS * STREAMS]));
            }
            result?;
            if options.interrupt {
                return Err(device.resource(
                    Phase::Completion,
                    ResourceKind::Waits,
                    Cause::Device,
                    1,
                    0,
                ));
            }
            check_completion(device)?;
            Ok(Pending {
                old,
                extent: shape,
                prefix,
                coefficients,
                hidden,
                rms,
                collapse_clamps,
                audit: diagnostic.map(|(normalized, logits, history)| TraceBuffers {
                    normalized,
                    gathered,
                    packed,
                    projected,
                    logits,
                    history,
                }),
            })
        })
    }

    pub(super) fn finish<'a>(
        &self,
        device: &Device,
        pending: &Pending<'a>,
        module: Option<&ActivationRows<'_>>,
        stats: &mut Execution,
    ) -> Result<Finished<'a>> {
        self.finish_with(
            device,
            pending.old,
            Some(pending),
            module,
            stats,
            &Options::default(),
        )
    }

    pub(super) fn bypass<'a>(
        &self,
        device: &Device,
        old: &'a MixingRows<'a>,
        stats: &mut Execution,
    ) -> Result<Finished<'a>> {
        self.finish_with(device, old, None, None, stats, &Options::default())
    }

    fn finish_with<'a>(
        &self,
        device: &Device,
        old: &'a MixingRows<'a>,
        pending: Option<&Pending<'a>>,
        module: Option<&ActivationRows<'_>>,
        stats: &mut Execution,
        options: &Options,
    ) -> Result<Finished<'a>> {
        device.check_input_queue(&self.queue)?;
        let (shape, mut params) = if let Some(pending) = pending {
            device.check_input_queue(&pending.old.queue)?;
            (pending.extent, pending.extent.params(pending.old))
        } else {
            let shape = old.extent(device)?;
            (shape, shape.params(old))
        };
        params.bypass = u32::from(pending.is_none());
        params.lanes = self.finish.lanes as u32;
        let module_buffer = if let Some(module) = module {
            let view = module.view(device)?;
            if pending.is_none_or(|pending| module.width > pending.prefix)
                || module.width == 0
                || view.elements.len() != shape.tokens * module.width
            {
                return Err(Error::Shape("Metal mHC module output"));
            }
            params.module_width = module.width as u64;
            params.module_start = view.elements.start as u64;
            view.buffer.record_reuse()?;
            view.buffer
        } else {
            // Zero-width module output is the all-zero extension.
            old.values.buffer
        };

        let work = finish_work(shape, &self.finish, pending.is_some());
        let mut hold = device.reserve(
            command_demand(work).with(ResourceKind::ScratchBytes, self.finish.scratch() as u128),
            Phase::Forward,
        )?;
        old.values.buffer.record_reuse()?;
        if let Some(pending) = pending {
            pending.coefficients.record_reuse()?;
        }

        autoreleasepool(|_| {
            let next = pending
                .map(|_| scratch_buffer(device, shape.stream_cells, options, i32::MIN, stats))
                .transpose()?;
            let mean = scratch_buffer(device, shape.hidden_cells, options, i32::MIN, stats)?;
            let clamps = scratch_buffer(device, shape.tokens, options, u64::MAX, stats)?;
            let before = stats.submission.submissions;
            let result =
                device.submit_metered(&mut stats.submission, &mut hold, work, |command, _| {
                    self.finish.encode(
                        command,
                        &[
                            &old.values.buffer.object,
                            &module_buffer.object,
                            pending.map_or(&self.exp.object, |p| &p.coefficients.object),
                            next.as_ref().map_or(&mean.object, |out| &out.object),
                            &mean.object,
                            &clamps.object,
                        ],
                        &params,
                        [shape.tokens, 1],
                    )?;
                    #[cfg(test)]
                    {
                        let terms = if pending.is_some() {
                            STREAMS * (STREAMS + 2)
                        } else {
                            STREAMS
                        } as u128;
                        let reduction = (self.finish.lanes - 1) as u128;
                        trace_dispatch_work(
                            "mix_finish",
                            (shape.width as u128 * terms + reduction) * shape.tokens as u128,
                            self.finish.padded(shape.width) * terms + reduction,
                        );
                    }
                    Ok(())
                });
            if stats.submission.submissions != before {
                stats.command(1, size_of::<Params>(), work);
            }
            result?;
            check_completion(device)?;
            Ok(Finished {
                old,
                next,
                mean,
                clamps,
            })
        })
    }
}

fn coefficient_work(interrupted: bool) -> u128 {
    let passes = RESCALES - usize::from(interrupted);
    (MIX_ROWS * 14 + STREAMS * 5 + STREAMS * STREAMS * 14 + passes * STREAMS * STREAMS * 2) as u128
}

fn projection_work(
    device: &Device,
    shape: Extent,
    geometry: Option<TileGeometry>,
    columns: usize,
) -> u128 {
    let cells = if let Some(tile) = geometry {
        let [rows, token_tiles] = tile.threadgroups(MIX_ROWS, shape.tokens);
        rows as u128 * token_tiles as u128 * tile.tokens as u128
    } else {
        MIX_ROWS.div_ceil(device.threads) as u128 * device.threads as u128 * shape.tokens as u128
    };
    cells * columns as u128
}

fn finish_work(shape: Extent, kernel: &Kernel, update: bool) -> u128 {
    let terms = if update {
        STREAMS * (STREAMS + 2)
    } else {
        STREAMS
    };
    (kernel.padded(shape.width) * terms as u128 + (kernel.lanes - 1) as u128) * shape.tokens as u128
}

fn check_completion(device: &Device) -> Result<()> {
    if let Some((meter, placement)) = &device.account {
        meter.cancellation().check(Phase::Completion, *placement)?;
    }
    Ok(())
}

fn scratch_buffer<T: Copy>(
    device: &Device,
    len: usize,
    options: &Options,
    _sentinel: T,
    _stats: &mut Execution,
) -> Result<Buffer<T>> {
    #[cfg(test)]
    let start = std::time::Instant::now();
    let buffer = Buffer::with_storage(device, len, options.shared)?;
    #[cfg(test)]
    {
        _stats.allocation_wall += start.elapsed();
    }
    #[cfg(test)]
    if options.shared {
        let reset = std::time::Instant::now();
        let mut buffer = buffer;
        let bytes = len as u128 * size_of::<T>() as u128;
        let mut hold = device.reserve(
            Amounts::default()
                .with(ResourceKind::UploadCalls, 1)
                .with(ResourceKind::UploadBytes, bytes),
            Phase::Forward,
        )?;
        let attempt = issue(&mut hold, DeviceCall::Upload(bytes))?;
        buffer.poison(_sentinel, &mut _stats.instrumentation);
        finish(attempt, &Ok(()));
        _stats.poison_wall += reset.elapsed();
        return Ok(buffer);
    }
    Ok(buffer)
}

#[cfg(test)]
fn audit_read<'a, T: Copy>(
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
        Phase::Completion,
    )?;
    // SAFETY: this function takes only initialized shared buffers whose
    // last writer was a host upload or a synchronous, drained command.
    unsafe { buffer.read_metered(copies, &mut hold) }
}

#[cfg(test)]
#[test]
fn pilot_metal_stream_mix() -> Result<()> {
    tests::run()
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use nacre_scorer::{
        A, GroupProjector, P, ProjectionWeights, Projector, QuantizedMatrix, SaturationCounter, V,
        allowance::{Cancellation, Usage},
        mixing::{self, Mix},
        nonlinear::rms_fixed,
        token_loss,
        weights::quantize_activations,
    };

    use super::*;

    const Q: i128 = P as i128;
    const EPS: i128 = 1074;
    const MAX: i128 = ACTIVATION_MAX as i128;
    const NAMES: [&str; 2] = ["layers.0.hc_attn_fn", "layers.0.hc_ffn_fn"];
    const SCALE: [[i32; 3]; 2] = [[256 * A, 3 * A, A], [-7 * A, -4 * A, 2 * A]];
    const POSITIONS: [(usize, usize, Option<u32>); 5] = [
        (0, 0, None),
        (0, 1, Some(0)),
        (0, 2, Some((V - 1) as u32)),
        (1, 0, None),
        (1, 1, Some(1)),
    ];
    const SCHEDULES: [&[&[usize]]; 3] = [
        &[&[0], &[1], &[2], &[3], &[4]],
        &[&[3, 0, 4], &[2, 1]],
        &[&[0, 3], &[1, 4], &[2]],
    ];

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
        .fold(Amounts::default(), |a, item| a.with(item, u128::MAX))
    }

    fn rounded(n: i128, d: i128) -> i128 {
        let q = n.div_euclid(d);
        let twice = 2 * n.rem_euclid(d);
        q + i128::from(twice > d || (twice == d && q % 2 != 0))
    }

    fn clipped(x: i128) -> (i32, u64) {
        (
            x.clamp(-MAX, MAX) as i32,
            u64::from(!(-MAX..=MAX).contains(&x)),
        )
    }

    fn mass(x: i128) -> i128 {
        if x < -32 * Q {
            return 0;
        }
        let ln2 = i128::from(LN2);
        let shift = (1024 * x).div_euclid(ln2);
        let fraction = (1024 * x).rem_euclid(ln2);
        let polynomial = EXP_C.iter().rev().fold(0, |acc, &coef| {
            i128::from(coef) + rounded(acc * fraction, 1 << 40)
        });
        rounded(polynomial, 1 << (10 - shift)).min(Q)
    }

    fn sigmoid(logit: i32) -> i128 {
        let e = mass(-i128::from(logit.unsigned_abs()) * 16384);
        let mag = rounded(Q * Q, Q + e);
        if logit < 0 { Q - mag } else { mag }
    }

    fn project(
        w: ProjectionWeights<'_>,
        codes: &[i8],
        maxima: &[u32],
    ) -> Result<[[i32; 2]; MIX_ROWS]> {
        let mut result = [[0; 2]; MIX_ROWS];
        let width = w.group_width();
        for (row, value) in result.iter_mut().enumerate() {
            let mut columns = codes.chunks_exact(width).zip(maxima);
            let mut acc = 0i128;
            for segment in w.row_segments(row)? {
                for (weights, &scale) in segment.codes.chunks_exact(width).zip(segment.scales) {
                    let (input, &peak) = columns.next().expect("logical projection group");
                    let dot = weights
                        .iter()
                        .zip(input)
                        .map(|(&w, &x)| i128::from(w) * i128::from(x))
                        .sum::<i128>();
                    acc += dot * i128::from(scale) * i128::from(peak);
                }
            }
            assert!(columns.next().is_none());
            let (x, flag) = clipped(rounded(acc, 270_599_716_864));
            *value = [x, flag as i32];
        }
        Ok(result)
    }

    fn normalize(old: &[i32], initial: usize) -> (Vec<i32>, Rms) {
        let squares = old.iter().map(|&x| i128::from(x).pow(2)).sum::<i128>() as u128;
        let adjusted = rounded(squares as i128, (STREAMS * initial) as i128) as u128 + 42950;
        let floor = adjusted.isqrt();
        let root = floor + u128::from(floor * floor != adjusted);
        let mut clamps = 0;
        let normalized = old
            .iter()
            .map(|&value| {
                let (x, flag) = clipped(rounded(i128::from(value) * i128::from(A), root as i128));
                clamps += flag;
                x
            })
            .collect();
        (
            normalized,
            Rms {
                squares: [squares as u64, (squares >> 64) as u64],
                root: root as u64,
                clamps,
            },
        )
    }

    fn coefficient_reference(logits: &[i32; MIX_ROWS]) -> (Mix, [[i64; 16]; RESCALES + 1]) {
        let pre = std::array::from_fn(|i| (sigmoid(logits[i]) + EPS) as i64);
        let post = std::array::from_fn(|i| (2 * sigmoid(logits[i + STREAMS])) as i64);
        let mut history = [[0; 16]; RESCALES + 1];
        for (i, row) in logits[2 * STREAMS..]
            .as_chunks::<STREAMS>()
            .0
            .iter()
            .enumerate()
        {
            let max = *row.iter().max().unwrap();
            let masses: [i128; STREAMS] =
                std::array::from_fn(|j| mass(i128::from(row[j] - max) * 16384));
            let total = masses.iter().sum::<i128>();
            for j in 0..STREAMS {
                history[0][i * STREAMS + j] = (rounded(masses[j] * Q, total) + EPS) as i64;
            }
        }
        for step in 1..=RESCALES {
            let prior = history[step - 1];
            let column = step % 2 != 0;
            history[step] = std::array::from_fn(|index| {
                let total: i128 = (0..STREAMS)
                    .map(|k| {
                        let source = if column {
                            k * STREAMS + index % STREAMS
                        } else {
                            index / STREAMS * STREAMS + k
                        };
                        i128::from(prior[source])
                    })
                    .sum();
                rounded(i128::from(prior[index]) * Q, total + EPS) as i64
            });
        }
        let matrix =
            std::array::from_fn(|i| std::array::from_fn(|j| history[RESCALES][i * STREAMS + j]));
        (Mix { pre, post, matrix }, history)
    }

    #[derive(Debug, PartialEq, Eq)]
    struct StageReference {
        rms: Rms,
        normalized: Vec<i32>,
        gathered: Vec<i32>,
        codes: Vec<i8>,
        maxima: Vec<u32>,
        projection: [[i32; 2]; MIX_ROWS],
        logits: [i32; MIX_ROWS],
        history: [[i64; 16]; RESCALES + 1],
        coefficients: Coefficients,
        hidden: Vec<i32>,
        collapse_clamps: u64,
        next: Vec<i32>,
        update_clamps: u64,
        mean: Vec<i32>,
    }

    fn mean(old: &[i32]) -> Vec<i32> {
        let width = old.len() / STREAMS;
        (0..width)
            .map(|j| {
                let sum = old
                    .iter()
                    .skip(j)
                    .step_by(width)
                    .map(|&x| i128::from(x))
                    .sum::<i128>();
                rounded(sum, STREAMS as i128) as i32
            })
            .collect()
    }

    fn reference(
        w: ProjectionWeights<'_>,
        old: &[i32],
        module: &[i32],
        initial: usize,
        scale: &[i32; 3],
        base: &[i32; MIX_ROWS],
    ) -> Result<StageReference> {
        let width = old.len() / STREAMS;
        let prefix = w.columns / STREAMS;
        let (normalized, rms) = normalize(old, initial);
        let gathered = normalized
            .chunks_exact(width)
            .flat_map(|x| &x[..prefix])
            .copied()
            .collect::<Vec<_>>();
        let mut cpu_rms_count = SaturationCounter::default();
        assert_eq!(
            rms_fixed(old, None, STREAMS * initial, &mut cpu_rms_count)?,
            normalized
        );
        assert_eq!(cpu_rms_count.count(), u128::from(rms.clamps));

        let mut codes = Vec::new();
        let mut maxima = Vec::new();
        for group in gathered.chunks_exact(w.group_width()) {
            let peak = group.iter().map(|v| v.unsigned_abs()).max().unwrap();
            maxima.push(peak);
            codes.extend(
                group
                    .iter()
                    .map(|&value| rounded(i128::from(value) * 127, i128::from(peak.max(1))) as i8),
            );
        }
        assert_eq!(
            quantize_activations(&gathered, w.group_width())?,
            (codes.clone(), maxima.clone())
        );
        let projection = project(w, &codes, &maxima)?;
        let cpu_proj = GroupProjector.project(w, &gathered)?;
        let projected = projection.map(|p| p[0]);
        let projection_clamps = projection.iter().map(|p| p[1] as u64).sum::<u64>();
        assert_eq!(cpu_proj.values, projected);
        assert_eq!(cpu_proj.saturations, projection_clamps);

        let mut clamps = 0;
        let logits = std::array::from_fn(|j| {
            let (value, flag) = clipped(
                rounded(
                    i128::from(projected[j]) * i128::from(scale[(j / STREAMS).min(2)]),
                    i128::from(A),
                ) + i128::from(base[j]),
            );
            clamps += flag;
            value
        });
        let (mix, history) = coefficient_reference(&logits);
        let mut cpu_clamps = SaturationCounter::default();
        assert_eq!(mixing::mix(&projected, scale, base, &mut cpu_clamps)?, mix);
        assert_eq!(cpu_clamps.count(), u128::from(clamps));
        let values = std::array::from_fn(|j| match j {
            0..STREAMS => mix.pre[j],
            STREAMS..8 => mix.post[j - STREAMS],
            _ => history[RESCALES][j - 2 * STREAMS],
        });

        let mut collapse_clamps = 0;
        let hidden = (0..width)
            .map(|j| {
                let numerator = (0..STREAMS)
                    .map(|i| i128::from(mix.pre[i]) * i128::from(old[i * width + j]))
                    .sum();
                let (v, flag) = clipped(rounded(numerator, Q));
                collapse_clamps += flag;
                v
            })
            .collect::<Vec<_>>();
        let mut cpu_collapse = SaturationCounter::default();
        assert_eq!(mix.collapse(old, &mut cpu_collapse)?, hidden);
        assert_eq!(cpu_collapse.count(), u128::from(collapse_clamps));

        let mut update_clamps = 0;
        let next = (0..old.len())
            .map(|index| {
                let (dest, j) = (index / width, index % width);
                let residual = (0..STREAMS)
                    .map(|src| i128::from(mix.matrix[src][dest]) * i128::from(old[src * width + j]))
                    .sum::<i128>();
                let y = module.get(j).copied().unwrap_or(0);
                let (v, flag) = clipped(rounded(
                    residual + i128::from(y) * i128::from(mix.post[dest]),
                    Q,
                ));
                update_clamps += flag;
                v
            })
            .collect::<Vec<_>>();
        let mut cpu_update = SaturationCounter::default();
        assert_eq!(mix.update(old, module, &mut cpu_update)?, next);
        assert_eq!(cpu_update.count(), u128::from(update_clamps));
        let average = mean(&next);
        assert_eq!(mixing::head_mean(&next)?, average);
        Ok(StageReference {
            rms,
            normalized,
            gathered,
            codes,
            maxima,
            projection,
            logits,
            history,
            coefficients: Coefficients {
                values,
                clamps,
                projection_clamps,
            },
            hidden,
            collapse_clamps,
            next,
            update_clamps,
            mean: average,
        })
    }

    struct Fixture {
        weights: [QuantizedMatrix; 2],
        width: usize,
        initial: usize,
        base: [[i32; MIX_ROWS]; 2],
    }

    impl Fixture {
        fn old(&self, token: usize) -> Vec<i32> {
            (0..STREAMS * self.width)
                .map(|i| {
                    let stream = i / self.width;
                    match i % self.width {
                        0 if token != 4 => ACTIVATION_MAX - stream as i32,
                        1 => [-3, 0, 3, 6][stream],
                        _ if token != 4 => {
                            (((i * 13 + stream * 41 + token * 11) % 79) as i32 - 40) * (A / 4)
                        }
                        _ => 0,
                    }
                })
                .collect()
        }

        fn module(&self, token: usize, stage: usize) -> Vec<i32> {
            let h = self.weights[stage].view().columns / STREAMS;
            (0..h)
                .map(|i| match (i + token + stage) % 7 {
                    0 => ACTIVATION_MAX,
                    1 => -ACTIVATION_MAX,
                    _ => (i % 19) as i32 * (A / 3) - A,
                })
                .collect()
        }

        fn serial(&self) -> Result<Vec<[StageReference; 2]>> {
            (0..POSITIONS.len())
                .map(|i| {
                    let first = reference(
                        self.weights[0].view(),
                        &self.old(i),
                        &self.module(i, 0),
                        self.initial,
                        &SCALE[0],
                        &self.base[0],
                    )?;
                    let second = reference(
                        self.weights[1].view(),
                        &first.next,
                        &self.module(i, 1),
                        self.initial,
                        &SCALE[1],
                        &self.base[1],
                    )?;
                    Ok([first, second])
                })
                .collect()
        }
    }

    fn loss(row: &[i32], target: Option<u32>, divisor: usize) -> Result<Option<u64>> {
        target
            .map(|target| {
                // Host continuation from the returned head mean through a
                // learned RMS and a fixed, sparse set of vocabulary logits.
                let gain = vec![A; row.len()];
                let values =
                    rms_fixed(row, Some(&gain), divisor, &mut SaturationCounter::default())?;
                let mut logits = vec![0; V];
                logits[0] = values[0];
                logits[1] = values[1];
                logits[V - 1] = values[values.len() - 1];
                token_loss(&logits, target)
            })
            .transpose()
    }

    fn snapshots(
        mut check: impl FnMut(&str, &Fixture, &[[StageReference; 2]]) -> Result<()>,
    ) -> Result<()> {
        use nacre_model::{Block, Config, FeedForward, GrowthAxis};
        use nacre_store::{Geometry, Manifest, Patch, Point, Release, Store, StructuralChange};

        struct Root(std::path::PathBuf);
        impl Drop for Root {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let root = Root(std::env::temp_dir().join(format!(
            "p70mt-fixture-{}-{}", std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos(),
        )));
        std::fs::create_dir(&root.0).unwrap();
        let creation = Instant::now();
        for (profile, config) in [("tiny", Config::nacre_tiny()), ("launch", Config::nacre())] {
            let build = |store: &Store, cfg: Config, edit: bool| {
                let manifest = Manifest::build(cfg, |spec, geometry, chunk| {
                    let Some(site) = NAMES.iter().position(|&s| s == spec.name) else {
                        return nacre_store::zero_hash(geometry.chunk_elements(chunk)?);
                    };
                    let cols = spec.shape[1];
                    let mut values = vec![0.0; MIX_ROWS * cols];
                    for (i, row) in values.chunks_exact_mut(cols).enumerate() {
                        row[0] = (i as f32 - 13.0) / 8.0;
                        row[(site + 1) * cols / STREAMS] = (6.0 - i as f32) / 8.0;
                        row[cols - 1] = (i as f32 + 1.0) / 64.0;
                    }
                    if edit && site == 0 {
                        values[2 * STREAMS * cols] = 4.0;
                    }
                    store.put_field(&geometry.gather(chunk, &values)?)
                })
                .unwrap();
                store.put_manifest(&manifest).unwrap();
                manifest
            };
            let apply = |store: &Store, before: &Manifest, after: &Manifest, height: u64| {
                let release = |manifest: &Manifest, at| {
                    Release::new(
                        3,
                        0,
                        [at as u8; 32],
                        Point {
                            height: at,
                            model: manifest.model_hash(),
                        },
                    )
                    .unwrap()
                };
                let pair = [release(before, height), release(after, height + 1)];
                let patch = Patch::build(pair[0], pair[1], before, after.clone()).unwrap();
                let checked = patch
                    .verify(before, |left, right| {
                        assert_eq!([*left, *right], pair);
                        Ok(())
                    })
                    .unwrap();
                assert_eq!(
                    store
                        .apply(&checked, |_, _| panic!("fixture fields are resident"))
                        .unwrap(),
                    after.model_hash()
                );
            };
            let store = Store::open(&root.0).unwrap();
            let original = build(&store, config.clone(), false);
            let edited = build(&store, config.clone(), true);
            let change = if profile == "tiny" {
                let width = match &config.layers[0].feed_forward {
                    FeedForward::Dense { width } | FeedForward::Moe { width, .. } => *width,
                };
                StructuralChange::Widen(Block::Main(0), width + 16)
            } else {
                StructuralChange::Grow(GrowthAxis::Residual, None, config.h + 256)
            };
            let grown_cfg = nacre_store::transition(&config, change).unwrap();
            let grown = build(&store, grown_cfg, false);

            let mut read = |store: &Store, manifest: &Manifest, label: &str| -> Result<_> {
                let start = Instant::now();
                let checked = store.read_manifest(manifest.model_hash()).unwrap();
                let read = |name| {
                    let field = checked.tensor(name).unwrap();
                    let geometry = field.geometry();
                    let mut pixels = vec![0.0; geometry.elements() as usize];
                    for (i, &id) in field.chunks().iter().enumerate() {
                        let bytes = store
                            .read_field(id, geometry.chunk_elements(i).unwrap())
                            .unwrap();
                        geometry.scatter(i, &bytes, &mut pixels).unwrap();
                    }
                    // Use the canonical geometry, including launch column
                    // bands, and the same row segments as the real projector.
                    (geometry.clone(), pixels)
                };
                let [(geom0, raw0), (geom1, raw1)]: [(Geometry, Vec<f32>); 2] = NAMES.map(read);
                let cold = start.elapsed();
                let packing = Instant::now();
                let fixture = Fixture {
                    weights: [
                        QuantizedMatrix::with_profile(config.profile, NAMES[0], geom0, &raw0)?,
                        QuantizedMatrix::with_profile(config.profile, NAMES[1], geom1, &raw1)?,
                    ],
                    width: checked.config().h + usize::from(profile == "tiny") * 3,
                    initial: checked.config().initial_h(),
                    base: [
                        std::array::from_fn(|i| [-4, -4, 0, 8, 24, 24, -12, 4][i % 8] * A),
                        std::array::from_fn(|i| if i >= 8 { -(i as i32 % 3) * A } else { A }),
                    ],
                };
                println!(
                    "{label} cold_read={cold:?} weight_pack={:?}",
                    packing.elapsed()
                );
                let serial = fixture.serial()?;
                check(label, &fixture, &serial)?;
                Ok((fixture, serial))
            };
            println!(
                "{profile} inert manifest preparation wall={:?}",
                creation.elapsed()
            );
            let (model, baseline) = read(&store, &original, &format!("{profile} original"))?;
            apply(&store, &original, &edited, 0);
            let (patched, changed) = read(&store, &edited, &format!("{profile} patch"))?;
            assert_ne!(
                baseline[0][0].projection[2 * STREAMS],
                changed[0][0].projection[2 * STREAMS]
            );
            let first = model.weights[0].view();
            let second = patched.weights[0].view();
            fn groups(w: ProjectionWeights<'_>) -> Vec<(&[i8], &u32)> {
                let group = w.group_width();
                (0..MIX_ROWS)
                    .flat_map(|row| {
                        w.row_segments(row)
                            .unwrap()
                            .flat_map(|s| s.codes.chunks_exact(group).zip(s.scales))
                    })
                    .collect::<Vec<_>>()
            }
            let a = groups(first);
            let b = groups(second);
            let modified = 2 * STREAMS * (first.columns / first.group_width());
            assert_ne!(a[modified], b[modified]);
            assert_eq!(a[..modified], b[..modified]);
            assert_eq!(a[modified + 1..], b[modified + 1..]);
            apply(&store, &edited, &original, 1);
            assert_eq!(
                read(&store, &original, &format!("{profile} rollback"))?.1,
                baseline
            );
            drop(store);
            let store = Store::open(&root.0).unwrap();
            assert_eq!(
                read(&store, &original, &format!("{profile} cold"))?.1,
                baseline
            );
            apply(&store, &original, &grown, 2);
            for name in NAMES {
                assert_eq!(
                    original.tensor(name).unwrap().chunks(),
                    grown.tensor(name).unwrap().chunks()
                );
            }
            let (_, after_growth) =
                read(&store, &grown, &format!("{profile} growth/reused fields"))?;
            if profile == "tiny" {
                assert_eq!(after_growth, baseline);
            }
        }
        Ok(())
    }

    fn assert_same<T: std::fmt::Debug + PartialEq>(name: &str, actual: &[T], expected: &[T]) {
        assert_eq!(actual.len(), expected.len(), "{name} extent");
        if let Some(i) = actual.iter().zip(expected).position(|(a, e)| a != e) {
            panic!(
                "{name} element {i}: expected {:?}, observed {:?}",
                expected[i], actual[i]
            );
        }
    }

    fn upload(device: &Device, values: &[i32], copies: &mut TransferCounts) -> Result<Buffer<i32>> {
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
        Ok(buffer)
    }

    fn upload_batch(
        device: &Device,
        fixture: &Fixture,
        batch: &[usize],
        copies: &mut TransferCounts,
    ) -> Result<[Buffer<i32>; 3]> {
        // Nonzero buffer offsets must preserve the caller's row order.
        let mut old = fixture.old(1);
        let mut first = fixture.module(1, 0);
        let mut second = fixture.module(1, 1);
        for &i in batch {
            old.extend(fixture.old(i));
            first.extend(fixture.module(i, 0));
            second.extend(fixture.module(i, 1));
        }
        Ok([
            upload(device, &old, copies)?,
            upload(device, &first, copies)?,
            upload(device, &second, copies)?,
        ])
    }

    fn old_view<'a>(device: &Device, buffer: &'a Buffer<i32>, width: usize) -> MixingRows<'a> {
        MixingRows {
            values: RawView {
                buffer,
                elements: STREAMS * width..buffer.len,
            },
            stream_width: width,
            streams: STREAMS,
            queue: device.queue.clone(),
        }
    }

    fn module_view<'a>(
        device: &Device,
        buffer: &'a Buffer<i32>,
        width: usize,
    ) -> ActivationRows<'a> {
        ActivationRows {
            values: RawView {
                buffer,
                elements: width..buffer.len,
            },
            width,
            queue: device.queue.clone(),
        }
    }

    struct Resident {
        matrices: [Matrix; 2],
        parameters: [Parameters; 2],
        prefix: [usize; 2],
        initial_width: usize,
    }

    impl Resident {
        fn new(device: &Device, fixture: &Fixture, copies: &mut TransferCounts) -> Result<Self> {
            let [first, second] = fixture.weights.each_ref().map(QuantizedMatrix::view);
            Ok(Self {
                matrices: [
                    device.upload_measured(first.blocks(), None, copies)?,
                    device.upload_measured(second.blocks(), None, copies)?,
                ],
                parameters: [
                    Parameters::upload(device, &SCALE[0], &fixture.base[0], copies)?,
                    Parameters::upload(device, &SCALE[1], &fixture.base[1], copies)?,
                ],
                prefix: [first.columns / STREAMS, second.columns / STREAMS],
                initial_width: fixture.initial,
            })
        }

        fn transform(&self, n: usize) -> Transform<'_> {
            Transform {
                projection: Projection {
                    matrix: &self.matrices[n],
                    first_row: 0,
                    rows: MIX_ROWS,
                },
                parameters: &self.parameters[n],
                prefix: self.prefix[n],
                initial_width: self.initial_width,
            }
        }
    }

    fn verify_begin(
        device: &Device,
        pending: &Pending<'_>,
        rows: &[&StageReference],
        stats: &mut Execution,
    ) -> Result<()> {
        let copy = &mut stats.instrumentation;
        let width = pending.extent.width;
        let rms = audit_read(device, &pending.rms, copy)?;
        let coefficients = audit_read(device, &pending.coefficients, copy)?;
        let hidden = audit_read(device, &pending.hidden, copy)?;
        let counts = audit_read(device, &pending.collapse_clamps, copy)?;
        for (i, expected) in rows.iter().enumerate() {
            assert_eq!(rms[i], expected.rms, "batch row {i} RMS");
            assert_eq!(
                coefficients[i], expected.coefficients,
                "batch row {i} pre/post/final matrix"
            );
            assert_eq!(
                counts[i], expected.collapse_clamps,
                "batch row {i} collapse clamps"
            );
            assert_same(
                "hidden pre-mixture",
                &hidden[i * width..(i + 1) * width],
                &expected.hidden,
            );
        }
        if let Some(trace) = &pending.audit {
            let normalized = audit_read(device, &trace.normalized, copy)?;
            let gathered = audit_read(device, &trace.gathered, copy)?;
            let codes = audit_read(device, &trace.packed.codes, copy)?;
            let scales = audit_read(device, &trace.packed.scales, copy)?;
            let projected = audit_read(device, &trace.projected, copy)?;
            let logits = audit_read(device, &trace.logits, copy)?;
            let history = audit_read(device, &trace.history, copy)?;
            for (i, expected) in rows.iter().enumerate() {
                let range = |n| i * n..(i + 1) * n;
                assert_same(
                    "flattened normalized",
                    &normalized[range(STREAMS * width)],
                    &expected.normalized,
                );
                assert_same(
                    "gathered h channels",
                    &gathered[range(STREAMS * pending.prefix)],
                    &expected.gathered,
                );
                assert_same(
                    "packed codes",
                    &codes[range(expected.codes.len())],
                    &expected.codes,
                );
                assert_same(
                    "packed peaks",
                    &scales[range(expected.maxima.len())],
                    &expected.maxima,
                );
                assert_same(
                    "logical dot projection/clamp",
                    &projected[range(MIX_ROWS)],
                    &expected.projection,
                );
                assert_same("scaled logits", &logits[range(MIX_ROWS)], &expected.logits);
                for (step, matrix) in history[range(TRACE_CELLS)]
                    .as_chunks::<16>()
                    .0
                    .iter()
                    .enumerate()
                {
                    assert_same(
                        &format!("batch row {i} mHC matrix after pass {step}"),
                        matrix,
                        &expected.history[step],
                    );
                }
            }
        }
        Ok(())
    }

    fn verify_finish<'a>(
        device: &Device,
        output: &'a Finished<'_>,
        rows: &[&StageReference],
        stats: &mut Execution,
    ) -> Result<&'a [i32]> {
        let copy = &mut stats.instrumentation;
        let streams = audit_read(device, output.next.as_ref().unwrap(), copy)?;
        let means = audit_read(device, &output.mean, copy)?;
        let counts = audit_read(device, &output.clamps, copy)?;
        let width = output.old.stream_width;
        for (i, expected) in rows.iter().enumerate() {
            let cells = STREAMS * width;
            assert_same(
                "updated streams",
                &streams[i * cells..(i + 1) * cells],
                &expected.next,
            );
            assert_same(
                "head mean",
                &means[i * width..(i + 1) * width],
                &expected.mean,
            );
            assert_eq!(
                counts[i], expected.update_clamps,
                "batch row {i} update clamps"
            );
        }
        Ok(means)
    }

    fn meter(device: &Device) -> &Meter {
        &device.account.as_ref().expect("metered mixer").0
    }

    fn interval(stats: &Execution) -> u64 {
        stats
            .submission
            .gpu_ns
            .filter(|&n| n > 0)
            .expect("nonzero GPU command interval")
    }

    fn receipt(device: &Device, before: Usage, stats: &Execution, transforms: usize) {
        let after = meter(device).usage();
        let calls = &stats.submission;
        let instrument = &stats.instrumentation;
        assert_eq!(calls.transfers, TransferCounts::default());
        assert_eq!(calls.submissions, transforms * 2);
        assert_eq!(calls.completion_waits, calls.submissions);
        assert_eq!(calls.failed_completions, 0);
        assert_eq!(
            calls.tile_launches,
            if device.tile.is_some() { transforms } else { 0 }
        );
        assert_eq!(
            calls.scalar_launches,
            if device.tile.is_some() { 0 } else { transforms }
        );
        assert_eq!(stats.encodes, transforms * 6);
        assert_eq!(stats.tracked_boundaries, transforms * 4);
        for (kind, demand) in [
            (ResourceKind::Work, stats.issued),
            (ResourceKind::Submissions, calls.submissions as u128),
            (ResourceKind::Waits, calls.completion_waits as u128),
            (ResourceKind::UploadCalls, instrument.uploads as u128),
            (ResourceKind::UploadBytes, instrument.upload_bytes as u128),
            (ResourceKind::DownloadCalls, instrument.readbacks as u128),
            (
                ResourceKind::DownloadBytes,
                instrument.readback_bytes as u128,
            ),
        ] {
            assert_eq!(
                after.attempted.get(kind) - before.attempted.get(kind),
                demand,
                "{kind:?} attempted"
            );
            assert_eq!(
                after.completed.get(kind) - before.completed.get(kind),
                demand,
                "{kind:?} completed"
            );
            assert_eq!(
                after.failed.get(kind),
                before.failed.get(kind),
                "{kind:?} failures"
            );
        }
        assert!(stats.issued > 0);
    }

    fn verify_snapshot(
        device: &Device,
        kernels: &Kernels,
        label: &str,
        fixture: &Fixture,
        serial: &[[StageReference; 2]],
    ) -> Result<()> {
        let before = Instant::now();
        let mut setup = TransferCounts::default();
        let resident = Resident::new(device, fixture, &mut setup)?;
        println!("{label} weight bind wall={:?} {setup:?}", before.elapsed());
        let expected = serial
            .iter()
            .zip(POSITIONS)
            .map(|(row, (_, _, target))| loss(&row[1].mean, target, fixture.initial))
            .collect::<Result<Vec<_>>>()?;
        let mut samples = [Vec::new(), Vec::new()];
        for pass in 0..=SCHEDULES.len() {
            // Pass zero warms both kernel variants. Rotate trace order and
            // schedule in subsequent trials on the same fixture.
            let schedule = (pass.saturating_sub(1)) % SCHEDULES.len();
            for slot in 0..2 {
                let traced = (pass + slot) % 2 == 0;
                let options = Options {
                    shared: true,
                    trace: traced,
                    interrupt: false,
                };
                let input_start = Instant::now();
                let mut input_traffic = TransferCounts::default();
                let inputs = SCHEDULES[schedule]
                    .iter()
                    .map(|batch| upload_batch(device, fixture, batch, &mut input_traffic))
                    .collect::<Result<Vec<_>>>()?;
                let input_wall = input_start.elapsed();
                let start = Instant::now();
                let mut observed = [None; POSITIONS.len()];
                let mut gpu = Vec::new();
                let mut host_verify = std::time::Duration::ZERO;
                for (batch, [old, y0, y1]) in SCHEDULES[schedule].iter().zip(&inputs) {
                    let before = meter(device).usage();
                    let mut stats = Execution::default();
                    let old = old_view(device, old, fixture.width);
                    let pending = kernels.begin_with(
                        device,
                        &old,
                        &resident.transform(0),
                        &mut stats,
                        &options,
                    )?;
                    gpu.push(interval(&stats));
                    let verify = Instant::now();
                    let rows =
                        |stage: usize| batch.iter().map(|&i| &serial[i][stage]).collect::<Vec<_>>();
                    verify_begin(device, &pending, &rows(0), &mut stats)?;
                    host_verify += verify.elapsed();
                    let y = module_view(device, y0, resident.prefix[0]);
                    let first = kernels.finish_with(
                        device,
                        &old,
                        Some(&pending),
                        Some(&y),
                        &mut stats,
                        &options,
                    )?;
                    gpu.push(interval(&stats));
                    let verify = Instant::now();
                    verify_finish(device, &first, &rows(0), &mut stats)?;
                    host_verify += verify.elapsed();
                    let updated = first.streams();
                    let pending = kernels.begin_with(
                        device,
                        &updated,
                        &resident.transform(1),
                        &mut stats,
                        &options,
                    )?;
                    gpu.push(interval(&stats));
                    let verify = Instant::now();
                    verify_begin(device, &pending, &rows(1), &mut stats)?;
                    host_verify += verify.elapsed();
                    let y = module_view(device, y1, resident.prefix[1]);
                    let second = kernels.finish_with(
                        device,
                        &updated,
                        Some(&pending),
                        Some(&y),
                        &mut stats,
                        &options,
                    )?;
                    gpu.push(interval(&stats));
                    let verify = Instant::now();
                    let means = verify_finish(device, &second, &rows(1), &mut stats)?;
                    for (&i, mean) in batch.iter().zip(means.chunks_exact(fixture.width)) {
                        let (seq, pos, target) = POSITIONS[i];
                        let actual = loss(mean, target, fixture.initial)?;
                        assert_eq!(
                            actual, expected[i],
                            "{label} sequence {seq}, position {pos}"
                        );
                        assert!(observed[i].replace(actual).is_none());
                    }
                    host_verify += verify.elapsed();
                    receipt(device, before, &stats, 2);
                    let useful = batch.len() * fixture.width * STREAMS;
                    println!(
                        "{label} positions={batch:?} H={} h={:?} trace={traced} stream_cells={useful} issued_work={} dispatches={} encoder_dependencies={} constants_B={} instrumentation={:?} production_transfers={:?} submits={} waits={} failed_waits={} allocation_wall={:?} poison_wall={:?} cpu_fallbacks=[0,0,0,0] routing=none",
                        fixture.width,
                        resident.prefix,
                        stats.issued,
                        stats.encodes,
                        stats.tracked_boundaries,
                        stats.constant_bytes,
                        stats.instrumentation,
                        stats.submission.transfers,
                        stats.submission.submissions,
                        stats.submission.completion_waits,
                        stats.submission.failed_completions,
                        stats.allocation_wall,
                        stats.poison_wall,
                    );
                }
                let actual = observed.map(Option::unwrap);
                assert_eq!(actual.as_slice(), expected);
                let mut total = [0; 2];
                for ((seq, _, target), ticks) in POSITIONS.into_iter().zip(actual) {
                    assert_eq!(target.is_some(), ticks.is_some());
                    total[seq] += ticks.unwrap_or(0);
                }
                let digest = actual.iter().fold(0xcbf2_9ce4_8422_2325u64, |hash, v| {
                    (hash ^ v.unwrap_or(u64::MAX)).wrapping_mul(0x100_0000_01b3)
                });
                let wall = start.elapsed();
                if pass != 0 {
                    samples[usize::from(traced)].push(wall);
                }
                println!(
                    "{label} warmup={} schedule={schedule} trace={traced} gpu_ns={gpu:?} input_wall={input_wall:?} input_traffic={input_traffic:?} wall_with_verification={wall:?} host_verification_and_loss={host_verify:?} digest={digest:016x} ticks={actual:?} totals={total:?}",
                    pass == 0
                );
            }
        }
        for (traced, times) in samples.iter_mut().enumerate() {
            times.sort_unstable();
            println!(
                "{label} trace={traced} median={:?} worst={:?}",
                times[times.len() / 2],
                times.last().unwrap()
            );
        }
        Ok(())
    }

    fn check_failure(
        device: &mut Device,
        kernels: &Kernels,
        fixture: &Fixture,
        serial: &[[StageReference; 2]],
    ) -> Result<()> {
        let mut copies = TransferCounts::default();
        let resident = Resident::new(device, fixture, &mut copies)?;
        let [old, y, _] = upload_batch(device, fixture, &[0], &mut copies)?;
        let old = old_view(device, &old, fixture.width);
        let y = module_view(device, &y, resident.prefix[0]);
        let traced = Options {
            shared: true,
            trace: true,
            interrupt: true,
        };
        let row = &serial[0][0];
        let before = meter(device).usage();
        let mut failed = Execution::default();
        assert!(matches!(
            kernels.begin_with(device, &old, &resident.transform(0), &mut failed, &traced),
            Err(Error::Resource(Resource {
                kind: ResourceKind::Waits,
                phase: Phase::Completion,
                cause: Cause::Device,
                ..
            }))
        ));
        assert_eq!(
            failed.interrupted_rescale,
            Some((row.history[RESCALES - 1][0], i64::MIN))
        );
        assert_eq!(failed.submission.submissions, 1);
        assert_eq!(failed.submission.completion_waits, 1);
        assert_eq!(failed.submission.failed_completions, 1);
        let after = meter(device).usage();
        assert_eq!(after.live, before.live);
        assert_eq!(after.held, before.held);
        assert_eq!(
            after.failed.get(ResourceKind::Work) - before.failed.get(ResourceKind::Work),
            failed.issued
        );
        assert_eq!(
            after.attempted.get(ResourceKind::Work) - before.attempted.get(ResourceKind::Work),
            failed.issued
        );
        assert_eq!(
            after.completed.get(ResourceKind::Work),
            before.completed.get(ResourceKind::Work)
        );
        assert_eq!(
            after.failed.get(ResourceKind::Waits) - before.failed.get(ResourceKind::Waits),
            1
        );
        let bytes = audit_read(device, old.values.buffer, &mut copies)?;
        assert_same(
            "old streams after interrupted rescale",
            &bytes[old.values.elements.clone()],
            &fixture.old(0),
        );

        let mut retry = Execution::default();
        let pending = kernels.begin(device, &old, &resident.transform(0), &mut retry)?;
        assert_eq!(pending.hidden().view(device)?.elements.len(), fixture.width);
        device.fail_next_completion.set(true);
        assert!(matches!(
            kernels.finish(device, &pending, Some(&y), &mut retry),
            Err(Error::Resource(Resource {
                kind: ResourceKind::Waits,
                phase: Phase::Completion,
                cause: Cause::Device,
                ..
            }))
        ));
        assert_eq!(retry.submission.failed_completions, 1);
        assert_same(
            "old streams after failed update completion",
            &bytes[old.values.elements.clone()],
            &fixture.old(0),
        );
        let shared = Options {
            shared: true,
            ..Options::default()
        };
        let output =
            kernels.finish_with(device, &old, Some(&pending), Some(&y), &mut retry, &shared)?;
        verify_finish(device, &output, &[row], &mut retry)?;

        // Explicit caller replay, charged apart from the failed attempt.
        // The scorer EP control separately exercises the full-column replay.
        let cpu = meter(device);
        let budget = (7 * fixture.width * STREAMS + MIX_ROWS * fixture.weights[0].view().columns)
            as u128
            + coefficient_work(false);
        let before_replay = cpu.usage().completed.get(ResourceKind::Work);
        let mut hold = cpu.reserve(
            Amounts::default().with(ResourceKind::Work, budget),
            Phase::Forward,
            Placement::Cpu,
        )?;
        let work = hold.issue(DeviceCall::Work(budget))?;
        let replay = reference(
            fixture.weights[0].view(),
            &bytes[old.values.elements.clone()],
            &fixture.module(0, 0),
            fixture.initial,
            &SCALE[0],
            &fixture.base[0],
        )?;
        work.finish(Outcome::Completed);
        assert_eq!(&replay, row);
        assert_eq!(
            cpu.usage().completed.get(ResourceKind::Work) - before_replay,
            budget
        );
        println!(
            "interrupted rescale last retained={:?} failed_work={} explicit CPU replay completed_work={budget} device_dispatches=0",
            failed.interrupted_rescale, failed.issued
        );

        let bypass = kernels.finish_with(device, &old, None, None, &mut retry, &shared)?;
        assert!(bypass.next.is_none());
        assert!(ptr::eq(bypass.streams().values.buffer, old.values.buffer));
        assert_eq!(bypass.streams().values.elements, old.values.elements);
        let means = audit_read(device, bypass.mean().view(device)?.buffer, &mut copies)?;
        assert_same("bypass head mean", means, &mean(&fixture.old(0)));
        assert_eq!(audit_read(device, &bypass.clamps, &mut copies)?, &[0]);

        check_admission(device, kernels, &old, &y, &resident, row)?;
        Ok(())
    }

    fn check_admission(
        device: &mut Device,
        kernels: &Kernels,
        old: &MixingRows<'_>,
        y: &ActivationRows<'_>,
        resident: &Resident,
        row: &StageReference,
    ) -> Result<()> {
        use ResourceKind::*;
        let saved = device.account.clone();
        let placement = device.placement().unwrap();
        let shared = Options {
            shared: true,
            trace: true,
            interrupt: false,
        };
        let run = |device: &Device| -> Result<()> {
            let mut stats = Execution::default();
            let pending =
                kernels.begin_with(device, old, &resident.transform(0), &mut stats, &shared)?;
            verify_begin(device, &pending, &[row], &mut stats)?;
            let finished =
                kernels.finish_with(device, old, Some(&pending), Some(y), &mut stats, &shared)?;
            verify_finish(device, &finished, &[row], &mut stats)?;
            Ok(())
        };
        let result = (|| {
            let measured = Meter::new(limits(), Cancellation::default());
            device.account = Some((measured.clone(), placement));
            run(device)?;
            let usage = measured.usage();
            for kind in [
                HostBytes,
                DeviceBytes,
                ScratchBytes,
                Work,
                Submissions,
                Waits,
                UploadBytes,
                UploadCalls,
                DownloadBytes,
                DownloadCalls,
            ] {
                let d = if matches!(kind, HostBytes | DeviceBytes | ScratchBytes) {
                    usage.peak_held.get(kind)
                } else {
                    usage.completed.get(kind)
                };
                assert!(d > 0);
                for available in [0, d - 1, d, d + 1] {
                    let account =
                        Meter::new(limits().with(kind, available), Cancellation::default());
                    device.account = Some((account.clone(), placement));
                    let result = run(device);
                    if available < d {
                        assert!(
                            matches!(result, Err(Error::Resource(Resource { kind: actual, cause: Cause::Limit, .. })) if actual == kind),
                            "{kind:?} demand={d} available={available}: {result:?}"
                        );
                    } else {
                        result?;
                    }
                    let usage = account.usage();
                    assert!(
                        usage.attempted.get(kind) <= available
                            && usage.peak_held.get(kind) <= available
                    );
                    assert_eq!(usage.live, Amounts::default());
                    assert_eq!(usage.held, Amounts::default());
                }
                println!(
                    "mix admission {placement:?} kind={kind:?} demand={d} checked=0,D-1,D,D+1"
                );
            }
            let work = usage.completed.get(Work);
            for available in [2 * work - 1, 2 * work] {
                let account = Meter::new(limits().with(Work, available), Cancellation::default());
                device.account = Some((account.clone(), placement));
                run(device)?;
                let second = run(device);
                if available < 2 * work {
                    assert!(matches!(
                        second,
                        Err(Error::Resource(Resource {
                            kind: Work,
                            cause: Cause::Limit,
                            ..
                        }))
                    ));
                } else {
                    second?;
                }
                assert!(account.usage().attempted.get(Work) <= available);
                assert_eq!(account.usage().held, Amounts::default());
            }
            let cancel = Cancellation::default();
            let cancelled = Meter::new(limits(), cancel.clone());
            device.account = Some((cancelled.clone(), placement));
            cancel.cancel();
            assert!(matches!(
                run(device),
                Err(Error::Resource(Resource {
                    cause: Cause::Cancelled,
                    ..
                }))
            ));
            assert_eq!(cancelled.usage(), Usage::default());
            Ok(())
        })();
        device.account = saved;
        result
    }

    fn geometry_control() -> Result<()> {
        let placement = Placement::Simulated { worker: 0 };
        assert_eq!(size_of::<Params>(), 72);
        assert_eq!(size_of::<Coefficients>(), 208);
        assert_eq!(size_of::<Rms>(), 32);
        assert_eq!(TRACE_CELLS, 640);
        for (n, want) in [(2, 0), (6, 2), (10, 2), (-2, 0), (-6, -2), (-10, -2)] {
            assert_eq!(rounded(n, 4), want);
        }
        assert!(matches!(Extent::new(0, 1, None), Err(Error::Shape(_))));
        assert!(matches!(
            Extent::new(usize::MAX, usize::MAX, Some(placement)),
            Err(Error::Resource(Resource {
                cause: Cause::SizeOverflow,
                ..
            }))
        ));
        let boundary = u32::MAX as usize;
        assert_eq!(
            Extent::new(2, boundary, Some(placement))?.stream_cells,
            8 * boundary
        );
        assert!(matches!(
            Extent::new(2, boundary + 1, Some(placement)),
            Err(Error::Shape(_))
        ));
        let single = Amounts::default().with(ResourceKind::ScratchBytes, 33);
        let meter = Meter::new(
            limits().with(ResourceKind::ScratchBytes, 66),
            Cancellation::default(),
        );
        // Hold one live reservation while another worker acquires the
        // remaining space. A third request cannot overbook the same meter.
        let first = meter.reserve(single, Phase::Forward, placement)?;
        std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    let _second = meter.reserve(single, Phase::Forward, placement).unwrap();
                    assert!(matches!(
                        meter.reserve(single, Phase::Forward, placement),
                        Err(Error::Resource(Resource {
                            kind: ResourceKind::ScratchBytes,
                            available: 0,
                            ..
                        }))
                    ));
                })
                .join()
                .unwrap();
        });
        drop(first);
        let _reuse = meter.reserve(
            Amounts::default().with(ResourceKind::ScratchBytes, 66),
            Phase::Forward,
            placement,
        )?;
        assert_eq!(meter.usage().peak_held.get(ResourceKind::ScratchBytes), 66);
        println!("M-T CPU geometry and concurrent reservation control, real_device_dispatches=0");
        Ok(())
    }

    fn device_geometry(device: &Device, kernels: &Kernels) -> Result<()> {
        use nacre_store::Geometry;
        use std::collections::BTreeSet;

        let tile = device
            .tile
            .as_ref()
            .expect("metered Metal cooperative pipeline");
        let tile_rows = tile.geometry(64)?.tokens;
        let prefix = 16usize;
        let lane_boundary = |lanes: usize| (prefix + 1).next_multiple_of(lanes);
        let triple = |at: usize| [at.saturating_sub(1).max(1), at, at + 1];
        let mut cases = BTreeSet::new();
        for rows in triple(tile_rows)
            .into_iter()
            .chain(triple(kernels.coefficients.lanes))
        {
            cases.insert((rows, prefix, prefix));
        }
        for boundary in [
            lane_boundary((kernels.normalize.lanes / STREAMS).max(1)),
            lane_boundary(kernels.collapse.lanes),
            lane_boundary(kernels.finish.lanes),
        ] {
            for width in triple(boundary) {
                cases.insert((2, width, prefix));
            }
        }
        for groups in triple(kernels.pack.lanes) {
            let prefix = groups * 64 / STREAMS;
            cases.insert((2, prefix + 1, prefix));
        }

        let options = Options {
            shared: true,
            trace: true,
            ..Options::default()
        };
        for (tokens, width, prefix) in cases {
            let columns = STREAMS * prefix;
            let geometry = Geometry::linear(&[MIX_ROWS, columns]).unwrap();
            let values = (0..MIX_ROWS * columns)
                .map(|j| ((j * 17 % 67) as f32 - 33.0) / 32.0)
                .collect::<Vec<_>>();
            let fixture = Fixture {
                weights: [
                    QuantizedMatrix::new(NAMES[0], geometry.clone(), &values)?,
                    QuantizedMatrix::new(NAMES[1], geometry, &values)?,
                ],
                width,
                initial: 16,
                base: [[0; MIX_ROWS]; 2],
            };
            let ids = (0..tokens).collect::<Vec<_>>();
            let expected = ids
                .iter()
                .map(|&i| {
                    reference(
                        fixture.weights[0].view(),
                        &fixture.old(i),
                        &fixture.module(i, 0),
                        fixture.initial,
                        &SCALE[0],
                        &fixture.base[0],
                    )
                })
                .collect::<Result<Vec<_>>>()?;
            let expected = expected.iter().collect::<Vec<_>>();
            let mut input_traffic = TransferCounts::default();
            let resident = Resident::new(device, &fixture, &mut input_traffic)?;
            let [old, y, _] = upload_batch(device, &fixture, &ids, &mut input_traffic)?;
            let old = old_view(device, &old, width);
            let y = module_view(device, &y, prefix);
            let before = meter(device).usage();
            let mut stats = Execution::default();
            let pending =
                kernels.begin_with(device, &old, &resident.transform(0), &mut stats, &options)?;
            let begin_ns = interval(&stats);
            verify_begin(device, &pending, &expected, &mut stats)?;
            let output = kernels.finish_with(
                device,
                &old,
                Some(&pending),
                Some(&y),
                &mut stats,
                &options,
            )?;
            let finish_ns = interval(&stats);
            verify_finish(device, &output, &expected, &mut stats)?;
            receipt(device, before, &stats, 1);
            println!(
                "device geometry tokens={tokens} H={width} h={prefix} gpu_ns=[{begin_ns},{finish_ns}]"
            );
        }
        Ok(())
    }

    #[test]
    fn mixing_cpu_fixtures() -> Result<()> {
        geometry_control()?;
        let mut exercised = [false; 3];
        snapshots(|label, fixture, rows| {
            let ticks = rows
                .iter()
                .zip(POSITIONS)
                .map(|(row, (_, _, target))| loss(&row[1].mean, target, fixture.initial))
                .collect::<Result<Vec<_>>>()?;
            for row in rows.iter().flatten() {
                exercised[0] |= row.coefficients.clamps != 0;
                exercised[1] |= row.collapse_clamps != 0;
                exercised[2] |= row.update_clamps != 0;
            }
            println!("{label} CPU ticks={ticks:?} real_device_dispatches=0");
            Ok(())
        })?;
        assert_eq!(
            exercised, [true; 3],
            "scale/base, collapse and update clamps exercised"
        );
        Ok(())
    }

    pub(super) fn run() -> Result<()> {
        geometry_control()?;
        let placement = Device::system_placement(0)
            .expect("M-T requires a usable Metal device (MTLCreateSystemDefaultDevice)");
        let mut device =
            Device::new_metered(Meter::new(limits(), Cancellation::default()), placement)?;
        let mut copies = TransferCounts::default();
        let start = Instant::now();
        let kernels = Kernels::new(&device, &mut copies)?;
        let projection = if device.tile.is_some() {
            "project_simd_tile"
        } else {
            "project_groups"
        };
        println!(
            "M-T device={} worker={placement:?} profile={} kernels={ENTRIES:?} projection={projection} setup_wall={:?} setup_traffic={copies:?} lanes={:?}",
            device.object.name(),
            if cfg!(debug_assertions) {
                "debug"
            } else {
                "release"
            },
            start.elapsed(),
            [
                kernels.normalize.lanes,
                kernels.pack.lanes,
                kernels.coefficients.lanes,
                kernels.collapse.lanes,
                kernels.finish.lanes
            ]
        );
        let mut failures_checked = false;
        snapshots(|label, fixture, serial| {
            verify_snapshot(&device, &kernels, label, fixture, serial)?;
            if !failures_checked {
                check_failure(&mut device, &kernels, fixture, serial)?;
                failures_checked = true;
            }
            Ok(())
        })?;
        assert!(failures_checked);
        device_geometry(&device, &kernels)?;
        Ok(())
    }
}
