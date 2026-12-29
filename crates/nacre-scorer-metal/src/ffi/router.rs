use std::ops::Range;

use super::{packing::PackedView, *};
use nacre_scorer::{
    A, P, ProjectionWeights, forward::device::RoutedSlot, nonlinear::sig, routing::WINNERS,
};

/// One packed hidden row per token with the router's logical grouping.
pub(super) struct RouterRows<'a>(pub(super) PackedView<'a>);

impl<'a> RouterRows<'a> {
    pub(super) fn new(
        device: &Device,
        inputs: &'a Inputs,
        tokens: Range<usize>,
        hidden: usize,
        group: usize,
    ) -> Result<Self> {
        inputs.view(device, tokens, hidden, group).map(Self)
    }
}

const ENTRIES: [&str; 5] = [
    "router_project",
    "router_select",
    "router_count",
    "router_scan",
    "router_scatter",
];
const SIGMOIDS: usize = 23 * A as usize;

#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct Params {
    rows: u32,
    slots: u32,
    assignments: u32,
    audit: u32,
}

impl Params {
    fn new(rows: usize, slots: usize, audit: bool, placement: Placement) -> Result<Self> {
        if rows == 0 || slots < WINNERS {
            return Err(Error::Shape("Metal route dimensions"));
        }
        let assignments = rows as u128 * WINNERS as u128;
        let overflow = |requested| {
            Error::from(Resource {
                kind: ResourceKind::ScratchBytes,
                phase: Phase::Forward,
                placement,
                cause: Cause::SizeOverflow,
                requested,
                available: u32::MAX as u128,
                used: 0,
            })
        };
        Ok(Self {
            rows: u32::try_from(rows).map_err(|_| overflow(rows as u128))?,
            slots: u32::try_from(slots).map_err(|_| overflow(slots as u128))?,
            assignments: u32::try_from(assignments).map_err(|_| overflow(assignments))?,
            audit: u32::from(audit),
        })
    }

    fn cells(self) -> usize {
        self.rows as usize * self.slots as usize
    }

    fn counts(self) -> usize {
        2 * self.slots as usize + 1
    }

    fn trace(self) -> usize {
        if self.audit == 1 { self.cells() } else { 1 }
    }

    fn work(self, columns: usize, lanes: [usize; 5]) -> [u128; 5] {
        let issued =
            |extent: u32, lanes: usize| extent.div_ceil(lanes as u32) as u128 * lanes as u128;
        let slots = u128::from(self.slots);
        let rows = u128::from(self.rows);
        let winners = WINNERS as u128;
        [
            issued(self.slots, lanes[0]) * rows * columns as u128,
            issued(self.rows, lanes[1]) * (slots * (1 + 2 * winners) + 2 * winners),
            issued(self.slots, lanes[2]) * u128::from(self.assignments),
            slots,
            issued(self.assignments, lanes[4]),
        ]
    }

    fn demand(self, work: [u128; 5]) -> Amounts {
        Amounts::default()
            .with(ResourceKind::Work, work.into_iter().sum())
            .with(ResourceKind::Submissions, 2)
            .with(ResourceKind::Waits, 2)
            .with(ResourceKind::UploadBytes, u128::from(self.slots) * 8)
            .with(ResourceKind::UploadCalls, 1)
    }
}

/// Buffer fields follow RouteAssignment in the shader. Slot is the ordinal
/// in the immutable ascending slot map. Order and inverse index these records.
type Assignment = [u32; 5];

pub(super) struct Plan<'a> {
    params: Params,
    first_token: u32,
    queue: Retained<ProtocolObject<dyn MTLCommandQueue>>,
    packed: PackedView<'a>,
    grouping: [usize; 2],
    slots: &'a [RoutedSlot<'a>],
    assignments: Buffer<Assignment>,
    counts_and_offsets: Buffer<u32>,
    order: Buffer<u32>,
    saturations: Buffer<u32>,
}

impl Plan<'_> {
    pub(super) fn saturations(&self) -> &Buffer<u32> {
        &self.saturations
    }

    pub(super) fn assignments(&self) -> &Buffer<Assignment> {
        &self.assignments
    }
}

struct Scratch {
    logits: Buffer<[i32; 2]>,
    trace: Buffer<[i64; 2]>,
}

#[derive(Default)]
pub(super) struct Execution {
    pub(super) stats: Submission,
    #[cfg(test)]
    capture_plan: bool,
    #[cfg(test)]
    instrumentation: TransferCounts,
    #[cfg(test)]
    submitted: [usize; ENTRIES.len()],
    #[cfg(test)]
    completed: [usize; ENTRIES.len()],
    #[cfg(test)]
    intervals: [u64; 2],
    #[cfg(test)]
    allocation_ns: u128,
    #[cfg(test)]
    fault: Fault,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Fault {
    #[default]
    None,
    #[cfg(test)]
    BeforeScatter,
    #[cfg(test)]
    ScatterCompletion,
    #[cfg(test)]
    CancelBeforeScatter,
}

pub(super) struct Router<'a> {
    device: &'a Device,
    pipelines: [Retained<Pipeline>; ENTRIES.len()],
    lanes: [usize; ENTRIES.len()],
    sigmoids: Buffer<u32>,
    #[cfg(test)]
    compile_ns: u128,
    #[cfg(test)]
    table_ns: u128,
}

impl<'a> Router<'a> {
    pub(super) fn new(device: &'a Device, setup_stats: &mut TransferCounts) -> Result<Self> {
        let account = device
            .account
            .as_ref()
            .ok_or(Error::Projection("Metal routing requires a scoring meter"))?;
        let bytes = device.buffer_bytes::<u32>(SIGMOIDS)? as u128;
        let mut setup = device.reserve(
            Amounts::default()
                .with(ResourceKind::SetupCalls, 1 + ENTRIES.len() as u128)
                .with(ResourceKind::HostBytes, bytes)
                .with(ResourceKind::UploadCalls, 1)
                .with(ResourceKind::UploadBytes, bytes),
            Phase::Setup,
        )?;
        #[cfg(test)]
        let compile_start = std::time::Instant::now();
        let library = setup_call(&mut setup, || {
            compile_finish_library(
                &device.object,
                concat!(shader!("projection.metal"), shader!("router.metal")),
                Some(account),
                device.finish,
            )
        })?;
        let mut compile = |name| {
            setup_call(&mut setup, || {
                compile_pipeline(&device.object, &library, name, Some(account))
            })
        };
        let [project, select, count, scan, scatter] = ENTRIES;
        let pipelines = [
            compile(project)?,
            compile(select)?,
            compile(count)?,
            compile(scan)?,
            compile(scatter)?,
        ];
        let mut lanes = [1; ENTRIES.len()];
        for (index, pipeline) in pipelines.iter().enumerate() {
            if index != 3 {
                let width = pipeline
                    .threadExecutionWidth()
                    .min(pipeline.maxTotalThreadsPerThreadgroup());
                let shift = width.checked_ilog2().ok_or_else(|| {
                    setup_error(
                        Some(account),
                        Cause::Device,
                        "Metal route threadgroup size is zero",
                    )
                })?;
                // Round the grid with a power of two to keep every lane
                // representable by the shader's uint coordinates.
                lanes[index] = 1 << shift;
            }
        }
        #[cfg(test)]
        let compile_ns = compile_start.elapsed().as_nanos();
        #[cfg(test)]
        let table_start = std::time::Instant::now();
        let mut sigmoids = Buffer::allocate(device, SIGMOIDS, true, Phase::Setup)?;
        let mut entries = staging::<u32>(device, SIGMOIDS, Phase::Setup)?;
        if let Some(hold) = &mut setup {
            hold.record_allocation(Amounts::default().with(
                ResourceKind::HostBytes,
                entries.capacity() as u128 * size_of::<u32>() as u128,
            ))?;
        }
        for tick in 0..SIGMOIDS {
            entries.push(sig(tick as i64 * (P / i64::from(A)))?);
        }
        sigmoids.upload_metered(0, &entries, setup_stats, &mut setup)?;
        Ok(Self {
            device,
            pipelines,
            lanes,
            sigmoids,
            #[cfg(test)]
            compile_ns,
            #[cfg(test)]
            table_ns: table_start.elapsed().as_nanos(),
        })
    }

    pub(super) fn run<'b>(
        &self,
        inputs: &'b Inputs,
        tokens: Range<usize>,
        projection: Projection<'_>,
        correction: &[i32],
        slots: &'b [RoutedSlot<'b>],
        execution: &mut Execution,
    ) -> Result<Plan<'b>> {
        autoreleasepool(|_| {
            self.build(
                inputs, tokens, projection, correction, slots, execution, false,
            )
            .map(|(plan, _)| plan)
        })
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "checked model, device view, and audit boundary"
    )]
    fn build<'b>(
        &self,
        inputs: &'b Inputs,
        tokens: Range<usize>,
        projection: Projection<'_>,
        correction: &[i32],
        slots: &'b [RoutedSlot<'b>],
        execution: &mut Execution,
        audit: bool,
    ) -> Result<(Plan<'b>, Scratch)> {
        let device = self.device;
        let layout = projection.matrix.layout;
        let packed =
            RouterRows::new(device, inputs, tokens.clone(), layout.columns, layout.width)?.0;
        let params = Params::new(
            tokens.len(),
            slots.len(),
            audit,
            device.placement().expect("metered router"),
        )?;
        if u32::try_from(tokens.end - 1).is_err() {
            return Err(device.resource(
                Phase::Forward,
                ResourceKind::ScratchBytes,
                Cause::SizeOverflow,
                (tokens.end - 1) as u128,
                u128::from(u32::MAX),
            ));
        }
        if projection.rows != slots.len()
            || correction.len() != slots.len()
            || slots
                .windows(2)
                .any(|pair| pair[0].slot.id >= pair[1].slot.id)
            || slots.iter().filter(|slot| slot.slot.enabled).count() < WINNERS
        {
            return Err(Error::Shape("Metal route slot metadata"));
        }
        if correction
            .iter()
            .any(|bias| bias.unsigned_abs() > ACTIVATION_MAX as u32)
        {
            return Err(Error::Domain("Metal route correction bias"));
        }
        device.check_dimensions(
            projection.matrix,
            projection.first_row,
            projection.rows,
            layout.columns,
            layout.width,
            tokens.len(),
        )?;

        // Preflight each extent before reserving traffic or allocating.
        device.buffer_bytes::<[i32; 2]>(params.cells())?;
        device.buffer_bytes::<[i64; 2]>(params.trace())?;
        device.buffer_bytes::<Assignment>(params.assignments as usize)?;
        device.buffer_bytes::<u32>(params.counts())?;
        device.buffer_bytes::<u32>(params.assignments as usize)?;
        device.buffer_bytes::<u32>(tokens.len())?;
        let metadata_bytes = device.buffer_bytes::<[i32; 2]>(slots.len())?;
        let work = params.work(layout.columns, self.lanes);
        let mut hold = device.reserve(params.demand(work), Phase::Forward)?;
        #[cfg(test)]
        let allocation_start = std::time::Instant::now();
        let mut metadata = Buffer::new(device, slots.len())?;

        projection.matrix.record_reuse()?;
        packed.codes.record_reuse()?;
        packed.scales.record_reuse()?;
        self.sigmoids.record_reuse()?;

        #[cfg(test)]
        let shared_plan = audit || execution.capture_plan;
        #[cfg(not(test))]
        let shared_plan = false;
        let plan = Plan {
            params,
            first_token: tokens.start as u32,
            queue: device.queue.clone(),
            packed,
            grouping: [layout.columns, layout.width],
            slots,
            assignments: Buffer::with_storage(device, params.assignments as usize, shared_plan)?,
            counts_and_offsets: Buffer::with_storage(device, params.counts(), shared_plan)?,
            order: Buffer::with_storage(device, params.assignments as usize, shared_plan)?,
            saturations: Buffer::with_storage(device, tokens.len(), shared_plan)?,
        };
        let scratch = Scratch {
            logits: Buffer::with_storage(device, params.cells(), audit)?,
            trace: Buffer::with_storage(device, params.trace(), audit)?,
        };
        #[cfg(test)]
        let (plan, scratch) = {
            execution.allocation_ns = allocation_start.elapsed().as_nanos();
            let (mut plan, mut scratch) = (plan, scratch);
            if audit {
                self.poison(&mut plan, &mut scratch, execution)?;
            }
            (plan, scratch)
        };
        {
            let staging_bytes =
                Amounts::default().with(ResourceKind::HostBytes, metadata_bytes as u128);
            let mut staging_hold = device.reserve(staging_bytes, Phase::Forward)?;
            let mut host = staging::<[i32; 2]>(device, slots.len(), Phase::Forward)?;
            if let Some(hold) = &mut staging_hold {
                hold.record_allocation(Amounts::default().with(
                    ResourceKind::HostBytes,
                    host.capacity() as u128 * size_of::<[i32; 2]>() as u128,
                ))?;
            }
            host.extend(
                correction
                    .iter()
                    .zip(slots)
                    .map(|(&bias, slot)| [bias, i32::from(slot.slot.enabled)]),
            );
            metadata.upload_metered(0, &host, &mut execution.stats.transfers, &mut hold)?;
        }

        let projection_params = projection.params(0);
        let [
            projection_work,
            selection_work,
            count_work,
            scan_work,
            scatter_work,
        ] = work;
        self.submit(
            execution,
            &mut hold,
            0..4,
            projection_work + selection_work + count_work + scan_work,
            |command| {
                // SAFETY: checked device ownership, dimensions, and allocations
                // match the shader ABIs. The first token and grid stay inside the
                // packed view. Encoders run in order on one Metal command buffer.
                unsafe {
                    self.encode(
                        command,
                        0,
                        &[
                            &projection.matrix.codes.object,
                            &projection.matrix.scales.object,
                            &plan.packed.codes.object,
                            &plan.packed.scales.object,
                            &scratch.logits.object,
                        ],
                        params.slots as usize,
                        tokens.len(),
                        |e| {
                            constant(e, 5, &projection_params);
                            constant(e, 6, &plan.first_token);
                            device.bind_finish_counter(e);
                        },
                    )?;
                    #[cfg(test)]
                    trace_lane_work(
                        ENTRIES[0],
                        slots.len(),
                        tokens.len(),
                        layout.columns as u128,
                    );
                    self.encode(
                        command,
                        1,
                        &[
                            &scratch.logits.object,
                            &metadata.object,
                            &self.sigmoids.object,
                            &plan.assignments.object,
                            &plan.saturations.object,
                            &scratch.trace.object,
                        ],
                        tokens.len(),
                        1,
                        |e| constant(e, 6, &params),
                    )?;
                    #[cfg(test)]
                    trace_lane_work(
                        ENTRIES[1],
                        tokens.len(),
                        1,
                        (slots.len() as u128 * (1 + 2 * WINNERS as u128)) + 2 * WINNERS as u128,
                    );
                    self.encode(
                        command,
                        2,
                        &[&plan.assignments.object, &plan.counts_and_offsets.object],
                        slots.len(),
                        1,
                        |e| constant(e, 2, &params),
                    )?;
                    #[cfg(test)]
                    trace_lane_work(ENTRIES[2], slots.len(), 1, u128::from(params.assignments));
                    self.encode(command, 3, &[&plan.counts_and_offsets.object], 1, 1, |e| {
                        constant(e, 1, &params)
                    })?;
                    #[cfg(test)]
                    trace_dispatch_work(ENTRIES[3], slots.len() as u128, slots.len() as u128);
                }
                Ok(())
            },
        )?;

        #[cfg(test)]
        match execution.fault {
            Fault::BeforeScatter => {
                let error = device.resource(
                    Phase::Forward,
                    ResourceKind::Submissions,
                    Cause::Device,
                    1,
                    0,
                );
                finish(
                    issue(&mut hold, DeviceCall::Submit)?,
                    &Err::<(), _>(error.clone()),
                );
                return Err(error);
            }
            Fault::ScatterCompletion => device.fail_next_completion.set(true),
            Fault::CancelBeforeScatter => {
                device.account.as_ref().unwrap().0.cancellation().cancel()
            }
            Fault::None => {}
        }
        let scatter = self.submit(execution, &mut hold, 4..5, scatter_work, |command| {
            // SAFETY: the previous command completed and generated unique,
            // bounded destinations from one count per slot. Storage stays
            // private to this operation until this command drains.
            unsafe {
                self.encode(
                    command,
                    4,
                    &[
                        &plan.assignments.object,
                        &plan.counts_and_offsets.object,
                        &plan.order.object,
                    ],
                    params.assignments as usize,
                    1,
                    |e| constant(e, 3, &params),
                )?;
            }
            #[cfg(test)]
            trace_lane_work(ENTRIES[4], params.assignments as usize, 1, 1);
            Ok(())
        });
        #[cfg(test)]
        if execution.fault == Fault::ScatterCompletion {
            device.fail_next_completion.set(false);
        }
        scatter?;
        Ok((plan, scratch))
    }

    fn submit(
        &self,
        execution: &mut Execution,
        hold: &mut Option<Hold>,
        entries: Range<usize>,
        work: u128,
        encode: impl FnOnce(&Command) -> Result<()>,
    ) -> Result<()> {
        let (meter, placement) = self.device.account.as_ref().expect("metered router");
        meter.cancellation().check(Phase::Forward, *placement)?;
        #[cfg(test)]
        let before = execution.stats.submissions;
        let result = self
            .device
            .submit_metered(&mut execution.stats, hold, work, |command, _| {
                encode(command)
            });
        #[cfg(test)]
        if execution.stats.submissions > before {
            let interval = usize::from(entries.start != 0);
            for entry in entries.clone() {
                execution.submitted[entry] += 1;
                execution.completed[entry] += usize::from(result.is_ok());
            }
            if result.is_ok() {
                execution.intervals[interval] = execution.stats.gpu_ns.unwrap_or_default();
            }
        }
        #[cfg(not(test))]
        let _ = entries;
        result
    }

    /// The caller checks the shader argument layout, grid and lifetimes.
    unsafe fn encode(
        &self,
        command: &Command,
        entry: usize,
        buffers: &[&ProtocolObject<dyn MTLBuffer>],
        x: usize,
        y: usize,
        bind_params: impl FnOnce(&Encoder),
    ) -> Result<()> {
        let encoder = encoder(command, &self.pipelines[entry])?;
        // SAFETY: the caller checked lengths and types for this pipeline.
        unsafe { bind(&encoder, buffers) };
        bind_params(&encoder);
        let lanes = self.lanes[entry];
        dispatch(&encoder, x.div_ceil(lanes), y, lanes);
        encoder.endEncoding();
        Ok(())
    }
}

const EXPERT_ENTRIES: [&str; 3] = ["expert_gather", "expert_gate", "expert_up"];
const EXPERT_SOURCE: &str = concat!(
    shader!("projection.metal"),
    shader!("router.metal"),
    shader!("experts.metal")
);

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct ExpertView {
    code_base: u64,
    first_row: u32,
    matrix_rows: u32,
    address: u32,
    padding: u32,
}

/// Physical weights and per-slot views in the shader's addressing order.
struct ExpertAtlas<const N: usize> {
    descriptors: Buffer<[ExpertView; N]>,
    codes: Buffer<i8>,
    scales: Buffer<u32>,
}

/// Slot ordinals are bound to the exact slice used by the router,
/// including disabled holes.
pub(super) struct ExpertWeights<'a> {
    slots: &'a [RoutedSlot<'a>],
    queue: Retained<ProtocolObject<dyn MTLCommandQueue>>,
    grouping: [usize; 2],
    rows: u32,
    atlas: ExpertAtlas<2>,
}

fn expert_extent(value: u128, phase: Phase, placement: Placement) -> Result<usize> {
    // Rust slices and pointer offsets are bounded by isize::MAX bytes.
    usize::try_from(value)
        .ok()
        .filter(|&value| value <= isize::MAX as usize)
        .ok_or_else(|| {
            Resource {
                kind: if phase == Phase::Setup {
                    ResourceKind::DeviceBytes
                } else {
                    ResourceKind::ScratchBytes
                },
                phase,
                placement,
                cause: Cause::SizeOverflow,
                requested: value,
                available: isize::MAX as u128,
                used: 0,
            }
            .into()
        })
}

impl<'a> ExpertWeights<'a> {
    pub(super) fn prepare(
        device: &Device,
        slots: &'a [RoutedSlot<'a>],
        grouping: [usize; 2],
        stats: &mut TransferCounts,
    ) -> Result<Self> {
        let (atlas, rows) = ExpertAtlas::prepare(device, slots.len(), grouping, stats, |index| {
            Ok(enabled_expert(&slots[index])?.map(|[gate, up, _]| [gate, up]))
        })?;
        Ok(Self {
            slots,
            queue: device.queue.clone(),
            grouping,
            rows,
            atlas,
        })
    }
}

fn enabled_expert<'a>(slot: &RoutedSlot<'a>) -> Result<Option<[ProjectionWeights<'a>; 3]>> {
    if slot.slot.enabled {
        Ok(Some(
            slot.projections
                .ok_or(Error::Shape("Metal expert missing projections"))?,
        ))
    } else {
        Ok(None)
    }
}

impl<const N: usize> ExpertAtlas<N> {
    fn prepare<'a>(
        device: &Device,
        slots: usize,
        grouping: [usize; 2],
        stats: &mut TransferCounts,
        projections: impl Fn(usize) -> Result<Option<[ProjectionWeights<'a>; N]>>,
    ) -> Result<(Self, u32)> {
        let placement = device.placement().ok_or(Error::Projection(
            "Metal expert weights require a scoring meter",
        ))?;
        let [columns, width] = grouping;
        if !Layout::supports_group_width(width) || columns == 0 || !columns.is_multiple_of(width) {
            return Err(Error::Shape("Metal expert grouping"));
        }
        let bytes = device.buffer_bytes::<[ExpertView; N]>(slots)? as u128;
        let mut staging_hold = device.reserve(
            Amounts::default().with(ResourceKind::HostBytes, bytes),
            Phase::Setup,
        )?;
        let mut views = staging::<[ExpertView; N]>(device, slots, Phase::Setup)?;
        if let Some(hold) = &mut staging_hold {
            hold.record_allocation(Amounts::default().with(
                ResourceKind::HostBytes,
                views.capacity() as u128 * size_of::<[ExpertView; N]>() as u128,
            ))?;
        }
        let mut elements = 0u128;
        let mut upload_calls = 1u128;
        let mut rows = None;
        for index in 0..slots {
            let mut slot = [ExpertView::default(); N];
            if let Some(projections) = projections(index)? {
                for (projection, view) in projections.into_iter().zip(&mut slot) {
                    projection.validate()?;
                    let layout = Layout::from_blocks(projection.blocks())
                        .ok_or(Error::Shape("Metal expert weight layout"))?;
                    if grouping != [layout.columns, layout.width] {
                        return Err(Error::Shape("Metal expert weight grouping"));
                    }
                    if projection.rows != *rows.get_or_insert(projection.rows) {
                        return Err(Error::Shape("Metal expert output width"));
                    }
                    *view = ExpertView {
                        code_base: expert_extent(elements, Phase::Setup, placement)? as u64,
                        first_row: projection.first_row as u32,
                        matrix_rows: layout.rows as u32,
                        address: super::projection_address(layout.address as u32, device.finish),
                        padding: 0,
                    };
                    elements += layout.elements() as u128;
                    upload_calls += 2 * projection.blocks().len() as u128;
                }
            }
            views.push(slot);
        }
        let rows = rows.ok_or(Error::Shape("Metal expert empty atlas"))? as u32;
        let elements = expert_extent(elements, Phase::Setup, placement)?;
        let code_bytes = device.buffer_bytes::<i8>(elements)?;
        let scale_bytes = device.buffer_bytes::<u32>(elements / width)?;
        let mut uploads = device.reserve(
            Amounts::default()
                .with(ResourceKind::UploadCalls, upload_calls)
                .with(
                    ResourceKind::UploadBytes,
                    bytes + code_bytes as u128 + scale_bytes as u128,
                ),
            Phase::Setup,
        )?;
        let mut descriptors = Buffer::allocate(device, views.len(), true, Phase::Setup)?;
        let mut codes = Buffer::allocate(device, elements, true, Phase::Setup)?;
        let mut scales = Buffer::allocate(device, elements / width, true, Phase::Setup)?;
        descriptors.upload_metered(0, &views, stats, &mut uploads)?;
        for (index, slot) in views.iter().enumerate() {
            if let Some(projections) = projections(index)? {
                for (projection, view) in projections.into_iter().zip(slot) {
                    let mut offset = view.code_base as usize;
                    for block in projection.blocks() {
                        codes.upload_metered(offset, block.codes(), stats, &mut uploads)?;
                        scales.upload_metered(
                            offset / width,
                            block.scales(),
                            stats,
                            &mut uploads,
                        )?;
                        offset += block.codes().len();
                    }
                }
            }
        }
        Ok((
            Self {
                descriptors,
                codes,
                scales,
            },
            rows,
        ))
    }

    fn record_reuse(&self) -> Result<()> {
        self.descriptors.record_reuse()?;
        self.codes.record_reuse()?;
        self.scales.record_reuse()
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) enum ExpertTiles {
    Single,
    Grouped,
}

impl ExpertTiles {
    const fn rows(self) -> u32 {
        // Four independent accumulators per lane in experts.metal.
        match self {
            Self::Single => 1,
            Self::Grouped => 4,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct ExpertParams {
    assignments: u32,
    rows: u32,
    columns: u32,
    group_shift: u32,
    first_token: u32,
    tile_rows: u32,
    trace: u32,
    slots: u32,
}

impl ExpertParams {
    fn tiles(self) -> usize {
        self.assignments.div_ceil(self.tile_rows) as usize
    }

    fn groups(self) -> usize {
        (self.columns >> self.group_shift) as usize
    }

    fn work(self, lanes: [usize; 3]) -> [u128; 3] {
        let assignments = u128::from(self.assignments);
        let width = 1u128 << self.group_shift;
        let padded = |x: usize, lanes| (x.div_ceil(lanes) as u128) * lanes as u128;
        let project =
            |lanes| padded(self.rows as usize, lanes) * assignments * u128::from(self.columns);
        [
            padded(self.groups(), lanes[0]) * assignments * (width + 1),
            project(lanes[1]),
            project(lanes[2]),
        ]
    }
}

/// A pair is published only after both commands have drained and completed.
/// Rows are arranged by original flattened route assignment, with one flag
/// per projection output. The buffers remain device resident.
pub(super) struct ExpertPair {
    gate: Buffer<[i32; 2]>,
    up: Buffer<[i32; 2]>,
}

struct Gathered {
    codes: Buffer<i8>,
    scales: Buffer<u32>,
}

#[derive(Default)]
pub(super) struct ExpertExecution {
    pub(super) stats: Submission,
    #[cfg(test)]
    capture: bool,
    #[cfg(test)]
    trace: bool,
    #[cfg(test)]
    instrumentation: TransferCounts,
    #[cfg(test)]
    submitted: [usize; 3],
    #[cfg(test)]
    completed: [usize; 3],
    #[cfg(test)]
    intervals: [u64; 2],
    #[cfg(test)]
    allocation_ns: u128,
    #[cfg(test)]
    poison_ns: u128,
    #[cfg(test)]
    submit_ns: [u128; 2],
    #[cfg(test)]
    fault: ExpertFault,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum ExpertFault {
    #[default]
    None,
    #[cfg(test)]
    BeforeUp,
    #[cfg(test)]
    UpCompletion,
    #[cfg(test)]
    CancelBeforeUp,
}

struct ExpertAudit {
    gathered: Gathered,
    trace: [Buffer<[u32; 4]>; 2],
}

pub(super) struct Experts<'a> {
    device: &'a Device,
    pipelines: [Retained<Pipeline>; 3],
    lanes: [usize; 3],
    labels: [Retained<NSString>; 3],
}

impl<'a> Experts<'a> {
    pub(super) fn new(device: &'a Device) -> Result<Self> {
        if device.account.is_none() {
            return Err(Error::Projection("Metal experts require a scoring meter"));
        }
        let mut hold = device.reserve(
            Amounts::default().with(ResourceKind::SetupCalls, 1 + EXPERT_ENTRIES.len() as u128),
            Phase::Setup,
        )?;
        let library = setup_call(&mut hold, || {
            compile_finish_library(
                &device.object,
                EXPERT_SOURCE,
                device.account.as_ref(),
                device.finish,
            )
        })?;
        Self::from_library(device, &library, &mut hold)
    }

    fn from_library(
        device: &'a Device,
        library: &Library,
        hold: &mut Option<Hold>,
    ) -> Result<Self> {
        let (pipelines, lanes) = expert_pipelines(device, library, EXPERT_ENTRIES, hold)?;
        Ok(Self {
            device,
            pipelines,
            lanes,
            labels: EXPERT_ENTRIES.map(NSString::from_str),
        })
    }

    pub(super) fn run(
        &self,
        plan: &Plan<'_>,
        weights: &ExpertWeights<'_>,
        tiles: ExpertTiles,
        execution: &mut ExpertExecution,
    ) -> Result<ExpertPair> {
        autoreleasepool(|_| {
            self.project(plan, weights, tiles, execution)
                .map(|(pair, _)| pair)
        })
    }

    fn project(
        &self,
        plan: &Plan<'_>,
        weights: &ExpertWeights<'_>,
        tiles: ExpertTiles,
        execution: &mut ExpertExecution,
    ) -> Result<(ExpertPair, ExpertAudit)> {
        let device = self.device;
        let (meter, placement) = device.account.as_ref().expect("metered experts");
        meter.cancellation().check(Phase::Forward, *placement)?;
        device.check_input_queue(&plan.queue)?;
        device.check_input_queue(&weights.queue)?;
        if !ptr::eq(plan.slots, weights.slots) || plan.grouping != weights.grouping {
            return Err(device.resource(
                Phase::Bind,
                ResourceKind::DeviceBytes,
                Cause::StaleBinding,
                0,
                0,
            ));
        }
        #[cfg(test)]
        let (capture, trace) = (execution.capture, execution.trace);
        #[cfg(not(test))]
        let (capture, trace) = (false, false);
        let [columns, width] = weights.grouping;
        let params = ExpertParams {
            assignments: plan.params.assignments,
            rows: weights.rows,
            columns: columns as u32,
            group_shift: width.trailing_zeros(),
            first_token: plan.first_token,
            tile_rows: tiles.rows(),
            trace: u32::from(trace),
            slots: plan.params.slots,
        };
        let count = u128::from(params.assignments);
        let codes = expert_extent(count * columns as u128, Phase::Forward, *placement)?;
        let scales = codes / width;
        let cells = expert_extent(count * u128::from(params.rows), Phase::Forward, *placement)?;
        let trace_len = if trace {
            expert_extent(
                params.tiles() as u128 * u128::from(params.rows),
                Phase::Forward,
                *placement,
            )?
        } else {
            1
        };
        device.buffer_bytes::<i8>(codes)?;
        device.buffer_bytes::<u32>(scales)?;
        device.buffer_bytes::<[i32; 2]>(cells)?;
        device.buffer_bytes::<[u32; 4]>(trace_len)?;
        let work = params.work(self.lanes);
        let mut hold = device.reserve(
            command_demand(work.iter().sum())
                .with(ResourceKind::Submissions, 2)
                .with(ResourceKind::Waits, 2),
            Phase::Forward,
        )?;
        #[cfg(test)]
        let allocation_start = std::time::Instant::now();
        let pair = ExpertPair {
            gate: Buffer::with_storage(device, cells, capture)?,
            up: Buffer::with_storage(device, cells, capture)?,
        };
        let audit = ExpertAudit {
            gathered: Gathered {
                codes: Buffer::with_storage(device, codes, trace)?,
                scales: Buffer::with_storage(device, scales, trace)?,
            },
            trace: [
                Buffer::with_storage(device, trace_len, trace)?,
                Buffer::with_storage(device, trace_len, trace)?,
            ],
        };
        #[cfg(test)]
        let (pair, audit) = {
            execution.allocation_ns = allocation_start.elapsed().as_nanos();
            let (mut pair, mut audit) = (pair, audit);
            let poison_start = std::time::Instant::now();
            let counts = &mut execution.instrumentation;
            if capture {
                poison_buffer(device, &mut pair.gate, [i32::MIN; 2], counts)?;
                poison_buffer(device, &mut pair.up, [i32::MIN; 2], counts)?;
            }
            if trace {
                poison_buffer(device, &mut audit.gathered.codes, i8::MIN, counts)?;
                poison_buffer(device, &mut audit.gathered.scales, u32::MAX, counts)?;
                for pass in &mut audit.trace {
                    poison_buffer(device, pass, [u32::MAX; 4], counts)?;
                }
            }
            execution.poison_ns = poison_start.elapsed().as_nanos();
            (pair, audit)
        };

        plan.order.record_reuse()?;
        plan.assignments.record_reuse()?;
        plan.counts_and_offsets.record_reuse()?;
        plan.packed.codes.record_reuse()?;
        plan.packed.scales.record_reuse()?;
        weights.atlas.record_reuse()?;
        let encode = |command: &Command, entry: usize| {
            let encoder = encoder(command, &self.pipelines[entry])?;
            encoder.setLabel(Some(&self.labels[entry]));
            Ok::<_, Error>(encoder)
        };
        let encode_branch = |command: &Command, branch: usize, output: &Buffer<[i32; 2]>| {
            let entry = branch + 1;
            let encoder = encode(command, entry)?;
            // SAFETY: the two shaders use the same binding ABI. The checked
            // atlas belongs to the plan's immutable slots. Every route and
            // packed range was initialized by a completed command.
            unsafe {
                bind(
                    &encoder,
                    &[
                        &plan.assignments.object,
                        &plan.counts_and_offsets.object,
                        &plan.order.object,
                        &weights.atlas.descriptors.object,
                        &weights.atlas.codes.object,
                        &weights.atlas.scales.object,
                        &audit.gathered.codes.object,
                        &audit.gathered.scales.object,
                        &output.object,
                        &audit.trace[branch].object,
                    ],
                );
                constant(&encoder, 10, &params);
            }
            device.bind_finish_counter(&encoder);
            let lanes = self.lanes[entry];
            dispatch(
                &encoder,
                (params.rows as usize).div_ceil(lanes),
                params.tiles(),
                lanes,
            );
            #[cfg(test)]
            {
                // Tile work is charged for its actual assignments, including
                // the row lanes in a partial output tile.
                let per_row = u128::from(params.assignments) * u128::from(params.columns);
                trace_kernel_work(
                    EXPERT_ENTRIES[entry],
                    u128::from(params.rows) * per_row,
                    |[x, _, lanes]| x as u128 * lanes as u128 * per_row,
                );
            }
            encoder.endEncoding();
            Ok(())
        };
        self.submit(execution, &mut hold, 0..2, work[0] + work[1], |command| {
            let encoder = encode(command, 0)?;
            // SAFETY: the stable order spans every checked assignment.
            // Source rows come from the plan's validated packed slice.
            // The allocations cover every real group and assignment.
            unsafe {
                bind(
                    &encoder,
                    &[
                        &plan.order.object,
                        &plan.packed.codes.object,
                        &plan.packed.scales.object,
                        &audit.gathered.codes.object,
                        &audit.gathered.scales.object,
                    ],
                );
                constant(&encoder, 5, &params);
            }
            let lanes = self.lanes[0];
            dispatch(
                &encoder,
                params.groups().div_ceil(lanes),
                params.assignments as usize,
                lanes,
            );
            #[cfg(test)]
            trace_lane_work(
                EXPERT_ENTRIES[0],
                params.groups(),
                params.assignments as usize,
                (1u128 << params.group_shift) + 1,
            );
            encoder.endEncoding();
            encode_branch(command, 0, &pair.gate)
        })?;

        #[cfg(test)]
        match execution.fault {
            ExpertFault::BeforeUp => {
                let error = device.resource(
                    Phase::Forward,
                    ResourceKind::Submissions,
                    Cause::Device,
                    1,
                    0,
                );
                finish(
                    issue(&mut hold, DeviceCall::Submit)?,
                    &Err::<(), _>(error.clone()),
                );
                return Err(error);
            }
            ExpertFault::UpCompletion => device.fail_next_completion.set(true),
            ExpertFault::CancelBeforeUp => meter.cancellation().cancel(),
            ExpertFault::None => {}
        }
        let up = self.submit(execution, &mut hold, 2..3, work[2], |command| {
            encode_branch(command, 1, &pair.up)
        });
        #[cfg(test)]
        if execution.fault == ExpertFault::UpCompletion {
            device.fail_next_completion.set(false);
        }
        up?;
        meter.cancellation().check(Phase::Forward, *placement)?;
        Ok((pair, audit))
    }

    fn submit(
        &self,
        execution: &mut ExpertExecution,
        hold: &mut Option<Hold>,
        entries: Range<usize>,
        work: u128,
        encode: impl FnOnce(&Command) -> Result<()>,
    ) -> Result<()> {
        let (meter, placement) = self.device.account.as_ref().expect("metered experts");
        meter.cancellation().check(Phase::Forward, *placement)?;
        #[cfg(test)]
        let start = std::time::Instant::now();
        #[cfg(test)]
        let before = execution.stats.submissions;
        let result = self
            .device
            .submit_metered(&mut execution.stats, hold, work, |command, _| {
                encode(command)
            });
        #[cfg(test)]
        if execution.stats.submissions > before {
            let interval = usize::from(entries.start != 0);
            execution.submit_ns[interval] = start.elapsed().as_nanos();
            for entry in entries {
                execution.submitted[entry] += 1;
                execution.completed[entry] += usize::from(result.is_ok());
            }
            if result.is_ok() {
                execution.intervals[interval] = execution.stats.gpu_ns.unwrap_or_default();
            }
        }
        #[cfg(not(test))]
        let _ = entries;
        result
    }
}

const DOWN_GROUP: usize = 16;

pub(super) struct BlockWeights<'a> {
    queue: Retained<ProtocolObject<dyn MTLCommandQueue>>,
    grouping: [usize; 2],
    width: usize,
    base: ExpertAtlas<2>,
    routed: Option<ExpertWeights<'a>>,
    down: ExpertAtlas<1>,
}

impl<'a> BlockWeights<'a> {
    pub(super) fn grouping(&self) -> (usize, usize) {
        (self.grouping[0], self.grouping[1])
    }

    pub(super) fn prepare(
        device: &Device,
        base: [ProjectionWeights<'_>; 3],
        slots: Option<&'a [RoutedSlot<'a>]>,
        transfers: &mut TransferCounts,
    ) -> Result<Self> {
        let [gate, up, down] = base;
        let grouping = [gate.columns, gate.group_width()];
        let width = gate.rows;
        let [columns, _] = grouping;
        let validate = |[g, u, d]: [ProjectionWeights<'_>; 3]| {
            for projection in [g, u, d] {
                projection.validate()?;
                if projection.model_hash() != gate.model_hash() {
                    return Err(device.resource(
                        Phase::Bind,
                        ResourceKind::DeviceBytes,
                        Cause::StaleBinding,
                        0,
                        0,
                    ));
                }
            }
            if [g.columns, g.group_width()] != grouping
                || [u.columns, u.group_width()] != grouping
                || g.rows != width
                || u.rows != width
                || d.columns != width
                || d.group_width() != DOWN_GROUP
                || d.rows != columns
            {
                return Err(Error::Shape("Metal feed-forward dimensions"));
            }
            Ok(())
        };
        validate(base)?;
        let slot_count = slots.map_or(0, <[_]>::len);
        if let Some(slots) = slots {
            for slot in slots {
                if let Some(projections) = enabled_expert(slot)? {
                    validate(projections)?;
                }
            }
        }
        let (base, _) =
            ExpertAtlas::prepare(device, 1, grouping, transfers, |_| Ok(Some([gate, up])))?;
        let (down, _) = ExpertAtlas::prepare(
            device,
            1 + slot_count,
            [width, DOWN_GROUP],
            transfers,
            |index| {
                if index == 0 {
                    Ok(Some([down]))
                } else {
                    Ok(enabled_expert(&slots.expect("routed atlas")[index - 1])?.map(|p| [p[2]]))
                }
            },
        )?;
        let routed = slots
            .map(|slots| ExpertWeights::prepare(device, slots, grouping, transfers))
            .transpose()?;
        Ok(Self {
            queue: device.queue.clone(),
            grouping,
            width,
            base,
            routed,
            down,
        })
    }
}

pub(super) enum BlockInput<'a> {
    Dense(&'a Inputs, Range<usize>),
    Routed(&'a Plan<'a>),
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct BlockShape {
    tokens: u32,
    columns: u32,
    width: u32,
    routed: u32,
}

impl BlockShape {
    fn new(weights: &BlockWeights<'_>, tokens: usize, placement: Placement) -> Result<Self> {
        if tokens == 0 {
            return Err(Error::Shape("Metal feed-forward empty input"));
        }
        let routed = weights.routed.is_some();
        let limit = if routed {
            u32::MAX / WINNERS as u32
        } else {
            u32::MAX
        };
        if tokens > limit as usize {
            return Err(Resource {
                kind: ResourceKind::ScratchBytes,
                phase: Phase::Forward,
                placement,
                cause: Cause::SizeOverflow,
                requested: tokens as u128,
                available: u128::from(limit),
                used: 0,
            }
            .into());
        }
        // Weight validation bounds both axes well within u32.
        Ok(Self {
            tokens: tokens as u32,
            columns: weights.grouping[0] as u32,
            width: weights.width as u32,
            routed: u32::from(routed),
        })
    }

    fn cells(self, columns: u32, routed: bool, placement: Placement) -> Result<usize> {
        expert_extent(
            u128::from(columns)
                * u128::from(self.tokens)
                * if routed { WINNERS as u128 } else { 1 },
            Phase::Forward,
            placement,
        )
    }

    fn groups(self) -> usize {
        self.width as usize / DOWN_GROUP
    }
}

struct BlockRows {
    hidden: Buffer<[i32; 2]>,
    packed: Gathered,
    down: Buffer<[i32; 2]>,
}

impl BlockRows {
    fn allocate(device: &Device, hidden: usize, outputs: usize, capture: bool) -> Result<Self> {
        Ok(Self {
            hidden: Buffer::with_storage(device, hidden, capture)?,
            packed: Gathered {
                codes: Buffer::with_storage(device, hidden, capture)?,
                scales: Buffer::with_storage(device, hidden / DOWN_GROUP, capture)?,
            },
            down: Buffer::with_storage(device, outputs, capture)?,
        })
    }

    fn record_reuse(&self) -> Result<()> {
        self.hidden.record_reuse()?;
        self.packed.codes.record_reuse()?;
        self.packed.scales.record_reuse()?;
        self.down.record_reuse()
    }
}

pub(super) struct BlockScratch {
    shape: BlockShape,
    queue: Retained<ProtocolObject<dyn MTLCommandQueue>>,
    base_pair: ExpertPair,
    base: BlockRows,
    routed: Option<BlockRows>,
    gathered: Option<Buffer<[i32; 2]>>,
    counts: Buffer<[[u64; 4]; 3]>,
}

/// The mutable scratch borrow prevents reuse while published output is live.
pub(super) struct BlockOutput<'a> {
    scratch: &'a BlockScratch,
    #[cfg(test)]
    routed_pair: Option<ExpertPair>,
}

impl BlockOutput<'_> {
    pub(super) fn activations(
        &self,
        device: &Device,
        transfer: &super::packing::RowTransfers,
        stats: &mut Submission,
    ) -> Result<super::packing::CheckedRows> {
        device.check_input_queue(&self.scratch.queue)?;
        transfer.unpack(
            device,
            self.rows(),
            self.scratch.shape.tokens as usize,
            self.scratch.shape.columns as usize,
            stats,
        )
    }

    pub(super) fn rows(&self) -> &Buffer<[i32; 2]> {
        self.scratch
            .gathered
            .as_ref()
            .unwrap_or(&self.scratch.base.down)
    }

    pub(super) fn counts(&self) -> &Buffer<[[u64; 4]; 3]> {
        &self.scratch.counts
    }
}

#[repr(C)]
struct BlockProjection {
    columns: u32,
    rows: u32,
    group_shift: u32,
    first_token: u32,
    view: u32,
    routed: u32,
}

const BLOCK_ENTRIES: [&str; 5] = [
    "expert_block_project",
    "expert_swiglu_g16",
    "expert_block_down",
    "expert_block_gather",
    "expert_block_counts",
];

// Dispatch order, including repeated uses of the same shader on distinct
// base or routed rows. Labels match the attribution reported by the gate.
#[derive(Clone, Copy)]
enum BlockPass {
    BaseGate,
    BaseUp,
    BasePack,
    BaseDown,
    RoutedPack,
    RoutedDown,
    Gather,
    Counts,
}

impl BlockPass {
    const ALL: [Self; 8] = [
        Self::BaseGate,
        Self::BaseUp,
        Self::BasePack,
        Self::BaseDown,
        Self::RoutedPack,
        Self::RoutedDown,
        Self::Gather,
        Self::Counts,
    ];

    fn kernel(self) -> usize {
        match self {
            Self::BaseGate | Self::BaseUp => 0,
            Self::BasePack | Self::RoutedPack => 1,
            Self::BaseDown | Self::RoutedDown => 2,
            Self::Gather => 3,
            Self::Counts => 4,
        }
    }

    fn label(self) -> &'static str {
        [
            "expert_block_project/base_gate",
            "expert_block_project/base_up",
            "expert_swiglu_g16/base",
            "expert_block_down/base",
            "expert_swiglu_g16/routed",
            "expert_block_down/routed",
            "expert_block_gather",
            "expert_block_counts",
        ][self as usize]
    }
}

#[derive(Default)]
pub(super) struct BlockExecution {
    pub(super) pair: ExpertExecution,
    pub(super) stats: Submission,
    #[cfg(test)]
    submitted: [usize; 8],
    #[cfg(test)]
    completed: [usize; 8],
    #[cfg(test)]
    intervals: [u64; 2],
    #[cfg(test)]
    fault: BlockFault,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum BlockFault {
    #[default]
    None,
    #[cfg(test)]
    GatherSubmit,
    #[cfg(test)]
    GatherCompletion,
    #[cfg(test)]
    CancelBeforeGather,
}

pub(super) struct ExpertBlock<'a> {
    router: &'a Router<'a>,
    experts: Experts<'a>,
    pipelines: [Retained<Pipeline>; BLOCK_ENTRIES.len()],
    lanes: [usize; BLOCK_ENTRIES.len()],
    labels: [Retained<NSString>; 8],
}

fn expert_pipelines<const N: usize>(
    device: &Device,
    library: &Library,
    entries: [&str; N],
    hold: &mut Option<Hold>,
) -> Result<([Retained<Pipeline>; N], [usize; N])> {
    let account = device.account.as_ref().expect("metered experts");
    let mut lanes = [0; N];
    let mut pipelines = [const { None }; N];
    for ((entry, lanes), destination) in entries.into_iter().zip(&mut lanes).zip(&mut pipelines) {
        let pipeline = setup_call(hold, || {
            compile_pipeline(&device.object, library, entry, Some(account))
        })?;
        let width = pipeline
            .threadExecutionWidth()
            .min(pipeline.maxTotalThreadsPerThreadgroup());
        let shift = width.checked_ilog2().ok_or_else(|| {
            setup_error(
                Some(account),
                Cause::Device,
                "Metal expert threadgroup size is zero",
            )
        })?;
        *lanes = 1 << shift;
        *destination = Some(pipeline);
    }
    let pipelines = pipelines.map(|pipeline| pipeline.expect("each expert pipeline compiled"));
    Ok((pipelines, lanes))
}

impl<'a> ExpertBlock<'a> {
    pub(super) fn new(router: &'a Router<'a>) -> Result<Self> {
        let device = router.device;
        let mut hold = device.reserve(
            Amounts::default().with(
                ResourceKind::SetupCalls,
                1 + (EXPERT_ENTRIES.len() + BLOCK_ENTRIES.len()) as u128,
            ),
            Phase::Setup,
        )?;
        let library = setup_call(&mut hold, || {
            compile_finish_library(
                &device.object,
                EXPERT_SOURCE,
                device.account.as_ref(),
                device.finish,
            )
        })?;
        let experts = Experts::from_library(device, &library, &mut hold)?;
        let (pipelines, lanes) = expert_pipelines(device, &library, BLOCK_ENTRIES, &mut hold)?;
        Ok(Self {
            router,
            experts,
            pipelines,
            lanes,
            labels: BlockPass::ALL.map(|pass| NSString::from_str(pass.label())),
        })
    }

    pub(super) fn scratch(
        &self,
        weights: &BlockWeights<'_>,
        tokens: usize,
        capture: bool,
    ) -> Result<BlockScratch> {
        let device = self.router.device;
        device.check_input_queue(&weights.queue)?;
        let placement = device.placement().expect("metered block");
        let shape = BlockShape::new(weights, tokens, placement)?;
        let hidden = shape.cells(shape.width, false, placement)?;
        let outputs = shape.cells(shape.columns, false, placement)?;
        let routed = if shape.routed != 0 {
            Some(BlockRows::allocate(
                device,
                shape.cells(shape.width, true, placement)?,
                shape.cells(shape.columns, true, placement)?,
                capture,
            )?)
        } else {
            None
        };
        let gathered = routed
            .as_ref()
            .map(|_| Buffer::with_storage(device, outputs, capture))
            .transpose()?;
        Ok(BlockScratch {
            shape,
            queue: device.queue.clone(),
            base_pair: ExpertPair {
                gate: Buffer::with_storage(device, hidden, capture)?,
                up: Buffer::with_storage(device, hidden, capture)?,
            },
            base: BlockRows::allocate(device, hidden, outputs, capture)?,
            routed,
            gathered,
            counts: Buffer::with_storage(device, tokens, capture)?,
        })
    }

    pub(super) fn run<'b>(
        &self,
        input: BlockInput<'_>,
        weights: &BlockWeights<'_>,
        scratch: &'b mut BlockScratch,
        tiles: ExpertTiles,
        execution: &mut BlockExecution,
    ) -> Result<BlockOutput<'b>> {
        autoreleasepool(|_| self.execute(input, weights, scratch, tiles, execution))
    }

    fn execute<'b>(
        &self,
        input: BlockInput<'_>,
        weights: &BlockWeights<'_>,
        scratch: &'b mut BlockScratch,
        tiles: ExpertTiles,
        execution: &mut BlockExecution,
    ) -> Result<BlockOutput<'b>> {
        let device = self.router.device;
        let (meter, placement) = device.account.as_ref().expect("metered block");
        meter.cancellation().check(Phase::Forward, *placement)?;
        device.check_input_queue(&weights.queue)?;
        device.check_input_queue(&scratch.queue)?;
        let [columns, width] = weights.grouping;
        let (packed, tokens, first_token, plan) = match input {
            BlockInput::Dense(inputs, tokens) if weights.routed.is_none() => {
                let packed = inputs.view(device, tokens.clone(), columns, width)?;
                let first = u32::try_from(tokens.start)
                    .map_err(|_| Error::Shape("Metal feed-forward row origin"))?;
                if tokens.end - 1 > u32::MAX as usize {
                    return Err(Error::Shape("Metal feed-forward row extent"));
                }
                (packed, tokens.len(), first, None)
            }
            BlockInput::Routed(plan) if weights.routed.is_some() => {
                device.check_input_queue(&plan.queue)?;
                let expert_weights = weights.routed.as_ref().expect("checked route mode");
                if !ptr::eq(plan.slots, expert_weights.slots) || plan.grouping != weights.grouping {
                    return Err(device.resource(
                        Phase::Bind,
                        ResourceKind::DeviceBytes,
                        Cause::StaleBinding,
                        0,
                        0,
                    ));
                }
                let packed = PackedView {
                    codes: plan.packed.codes,
                    scales: plan.packed.scales,
                    code_elements: plan.packed.code_elements.clone(),
                    scale_elements: plan.packed.scale_elements.clone(),
                };
                (
                    packed,
                    plan.params.rows as usize,
                    plan.first_token,
                    Some(plan),
                )
            }
            _ => return Err(Error::Shape("Metal feed-forward input mode")),
        };
        let shape = BlockShape::new(weights, tokens, *placement)?;
        if shape != scratch.shape {
            return Err(Error::Shape("Metal feed-forward scratch shape"));
        }
        let output = scratch.gathered.as_ref().unwrap_or(&scratch.base.down);
        let work = self.work(shape);
        let mut hold = device.reserve(
            command_demand(work.iter().sum())
                .with(ResourceKind::Submissions, 2)
                .with(ResourceKind::Waits, 2),
            Phase::Forward,
        )?;
        let pair = plan
            .zip(weights.routed.as_ref())
            .map(|(plan, weights)| self.experts.run(plan, weights, tiles, &mut execution.pair))
            .transpose()?;
        weights.base.record_reuse()?;
        weights.down.record_reuse()?;
        self.router.sigmoids.record_reuse()?;
        packed.codes.record_reuse()?;
        packed.scales.record_reuse()?;
        scratch.base_pair.gate.record_reuse()?;
        scratch.base_pair.up.record_reuse()?;
        scratch.base.record_reuse()?;
        scratch.counts.record_reuse()?;
        if let Some(rows) = &scratch.routed {
            rows.record_reuse()?;
        }
        if let Some(gathered) = &scratch.gathered {
            gathered.record_reuse()?;
        }

        let first = if plan.is_some() {
            &BlockPass::ALL[..6]
        } else {
            &BlockPass::ALL[..4]
        };
        let last = if plan.is_some() {
            &BlockPass::ALL[6..]
        } else {
            &BlockPass::ALL[7..]
        };
        let direct = |command: &Command, pass, view, destination| {
            self.project(
                command,
                pass,
                &weights.base,
                &packed.codes.object,
                &packed.scales.object,
                &weights.down.codes.object,
                destination,
                BlockProjection {
                    columns: shape.columns,
                    rows: shape.width,
                    group_shift: width.trailing_zeros(),
                    first_token,
                    view,
                    routed: 0,
                },
                tokens,
            )
        };
        self.submit(execution, &mut hold, 0, first, &work, |command| {
            direct(command, BlockPass::BaseGate, 0, &scratch.base_pair.gate)?;
            direct(command, BlockPass::BaseUp, 1, &scratch.base_pair.up)?;
            self.pack(
                command,
                BlockPass::BasePack,
                &scratch.base_pair,
                &scratch.base,
                shape.groups(),
                tokens,
            )?;
            self.down(command, &weights.down, None, &scratch.base, shape)?;
            if let Some(((plan, pair), rows)) = plan.zip(pair.as_ref()).zip(scratch.routed.as_ref())
            {
                let assignments = plan.params.assignments as usize;
                self.pack(
                    command,
                    BlockPass::RoutedPack,
                    pair,
                    rows,
                    shape.groups(),
                    assignments,
                )?;
                self.down(command, &weights.down, Some(plan), rows, shape)?;
            }
            Ok(())
        })?;

        #[cfg(test)]
        match execution.fault {
            BlockFault::GatherSubmit => {
                let error = device.resource(
                    Phase::Forward,
                    ResourceKind::Submissions,
                    Cause::Device,
                    1,
                    0,
                );
                finish(
                    issue(&mut hold, DeviceCall::Submit)?,
                    &Err::<(), _>(error.clone()),
                );
                return Err(error);
            }
            BlockFault::GatherCompletion => device.fail_next_completion.set(true),
            BlockFault::CancelBeforeGather => meter.cancellation().cancel(),
            BlockFault::None => {}
        }
        let result = self.submit(execution, &mut hold, 1, last, &work, |command| {
            if let Some((plan, rows)) = plan.zip(scratch.routed.as_ref()) {
                let encoder = self.encoder(command, BlockPass::Gather)?;
                // SAFETY: all down rows have completed, and each plan row
                // has eight checked assignments. The destination is distinct.
                unsafe {
                    bind(
                        &encoder,
                        &[
                            &plan.assignments.object,
                            &scratch.base.down.object,
                            &rows.down.object,
                            &output.object,
                        ],
                    );
                    constant(&encoder, 4, &shape.columns);
                }
                self.dispatch(&encoder, BlockPass::Gather, columns, tokens);
                #[cfg(test)]
                trace_lane_work(
                    BlockPass::Gather.label(),
                    columns,
                    tokens,
                    (WINNERS * (WINNERS + 1) / 2) as u128,
                );
            }
            let encoder = self.encoder(command, BlockPass::Counts)?;
            let routed_pair = pair.as_ref().unwrap_or(&scratch.base_pair);
            let routed_rows = scratch.routed.as_ref().unwrap_or(&scratch.base);
            // SAFETY: counts cover every original token. The branch flag
            // prevents reading routed rows in the dense case.
            unsafe {
                bind(
                    &encoder,
                    &[
                        &scratch.base_pair.gate.object,
                        &scratch.base_pair.up.object,
                        &scratch.base.hidden.object,
                        &scratch.base.down.object,
                        &routed_pair.gate.object,
                        &routed_pair.up.object,
                        &routed_rows.hidden.object,
                        &routed_rows.down.object,
                        &output.object,
                        &scratch.counts.object,
                    ],
                );
                constant(
                    &encoder,
                    10,
                    &[shape.tokens, shape.width, shape.columns, shape.routed],
                );
            }
            self.dispatch(&encoder, BlockPass::Counts, tokens, 1);
            #[cfg(test)]
            {
                let routed = u128::from(shape.routed);
                let terms = (1 + routed * WINNERS as u128)
                    * (3 * u128::from(shape.width) + columns as u128)
                    + routed * columns as u128;
                trace_lane_work(BlockPass::Counts.label(), tokens, 1, terms);
            }
            Ok(())
        });
        #[cfg(test)]
        if execution.fault == BlockFault::GatherCompletion {
            device.fail_next_completion.set(false);
        }
        result?;
        meter.cancellation().check(Phase::Forward, *placement)?;
        Ok(BlockOutput {
            scratch,
            #[cfg(test)]
            routed_pair: pair,
        })
    }

    fn work(&self, shape: BlockShape) -> [u128; 8] {
        let padded = |pass: BlockPass, width: usize| {
            let lanes = self.lanes[pass.kernel()];
            width.div_ceil(lanes) as u128 * lanes as u128
        };
        let (tokens, columns, width) = (
            shape.tokens as u128,
            shape.columns as usize,
            shape.width as usize,
        );
        let routed = u128::from(shape.routed);
        let assignments = routed * tokens * WINNERS as u128;
        [
            padded(BlockPass::BaseGate, width) * tokens * columns as u128,
            padded(BlockPass::BaseUp, width) * tokens * columns as u128,
            padded(BlockPass::BasePack, shape.groups()) * tokens * (2 * DOWN_GROUP + 1) as u128,
            padded(BlockPass::BaseDown, columns) * tokens * width as u128,
            padded(BlockPass::RoutedPack, shape.groups())
                * assignments
                * (2 * DOWN_GROUP + 1) as u128,
            padded(BlockPass::RoutedDown, columns) * assignments * width as u128,
            // A sort comparison budget and one weighted term per winner.
            padded(BlockPass::Gather, columns)
                * tokens
                * routed
                * (WINNERS * (WINNERS + 1) / 2) as u128,
            padded(BlockPass::Counts, tokens as usize)
                * ((1 + routed * WINNERS as u128) * (3 * width + columns) as u128
                    + routed * columns as u128),
        ]
    }

    #[allow(clippy::too_many_arguments, reason = "typed Metal projection bindings")]
    fn project<const N: usize>(
        &self,
        command: &Command,
        pass: BlockPass,
        atlas: &ExpertAtlas<N>,
        codes: &ProtocolObject<dyn MTLBuffer>,
        scales: &ProtocolObject<dyn MTLBuffer>,
        routes: &ProtocolObject<dyn MTLBuffer>,
        output: &Buffer<[i32; 2]>,
        params: BlockProjection,
        rows: usize,
    ) -> Result<()> {
        let encoder = self.encoder(command, pass)?;
        // SAFETY: atlas preparation validates the projection layouts. Input
        // groups and output cells cover the bound row range. The route
        // pointer is only used for routed down, with checked slot ordinals.
        unsafe {
            bind(
                &encoder,
                &[
                    &atlas.descriptors.object,
                    &atlas.codes.object,
                    &atlas.scales.object,
                    codes,
                    scales,
                    routes,
                    &output.object,
                ],
            );
            constant(&encoder, 7, &params);
        }
        self.router.device.bind_finish_counter(&encoder);
        self.dispatch(&encoder, pass, params.rows as usize, rows);
        #[cfg(test)]
        trace_lane_work(
            pass.label(),
            params.rows as usize,
            rows,
            u128::from(params.columns),
        );
        Ok(())
    }

    fn down(
        &self,
        command: &Command,
        weights: &ExpertAtlas<1>,
        plan: Option<&Plan<'_>>,
        rows: &BlockRows,
        shape: BlockShape,
    ) -> Result<()> {
        let pass = if plan.is_some() {
            BlockPass::RoutedDown
        } else {
            BlockPass::BaseDown
        };
        self.project(
            command,
            pass,
            weights,
            &rows.packed.codes.object,
            &rows.packed.scales.object,
            plan.map_or(&weights.codes.object, |plan| &plan.assignments.object),
            &rows.down,
            BlockProjection {
                columns: shape.width,
                rows: shape.columns,
                group_shift: DOWN_GROUP.trailing_zeros(),
                first_token: 0,
                view: 0,
                routed: u32::from(plan.is_some()),
            },
            plan.map_or(shape.tokens, |plan| plan.params.assignments) as usize,
        )
    }

    fn pack(
        &self,
        command: &Command,
        pass: BlockPass,
        pair: &ExpertPair,
        output: &BlockRows,
        groups: usize,
        rows: usize,
    ) -> Result<()> {
        let encoder = self.encoder(command, pass)?;
        // SAFETY: each shader lane writes its own complete g16 block. The
        // pair, hidden, codes and maxima allocations cover all input rows.
        unsafe {
            bind(
                &encoder,
                &[
                    &pair.gate.object,
                    &pair.up.object,
                    &self.router.sigmoids.object,
                    &output.hidden.object,
                    &output.packed.codes.object,
                    &output.packed.scales.object,
                ],
            );
            constant(&encoder, 6, &(groups as u32));
        }
        self.dispatch(&encoder, pass, groups, rows);
        #[cfg(test)]
        trace_lane_work(pass.label(), groups, rows, (2 * DOWN_GROUP + 1) as u128);
        Ok(())
    }

    fn encoder(&self, command: &Command, pass: BlockPass) -> Result<Retained<Encoder>> {
        let encoder = encoder(command, &self.pipelines[pass.kernel()])?;
        encoder.setLabel(Some(&self.labels[pass as usize]));
        Ok(encoder)
    }

    fn dispatch(&self, encoder: &Encoder, pass: BlockPass, width: usize, height: usize) {
        let lanes = self.lanes[pass.kernel()];
        dispatch(encoder, width.div_ceil(lanes), height, lanes);
        encoder.endEncoding();
    }

    fn submit(
        &self,
        execution: &mut BlockExecution,
        hold: &mut Option<Hold>,
        interval: usize,
        passes: &[BlockPass],
        work: &[u128; 8],
        encode: impl FnOnce(&Command) -> Result<()>,
    ) -> Result<()> {
        let device = self.router.device;
        let (meter, placement) = device.account.as_ref().expect("metered block");
        meter.cancellation().check(Phase::Forward, *placement)?;
        #[cfg(test)]
        let before = execution.stats.submissions;
        let issued = passes.iter().map(|&pass| work[pass as usize]).sum();
        let result = device.submit_metered(&mut execution.stats, hold, issued, |command, _| {
            encode(command)
        });
        #[cfg(test)]
        if execution.stats.submissions > before {
            for &pass in passes {
                execution.submitted[pass as usize] += 1;
                execution.completed[pass as usize] += usize::from(result.is_ok());
            }
            if result.is_ok() {
                execution.intervals[interval] = execution.stats.gpu_ns.unwrap_or_default();
            }
        }
        #[cfg(not(test))]
        let _ = interval;
        result
    }
}

#[cfg(test)]
fn poison_buffer<T: Copy>(
    device: &Device,
    buffer: &mut Buffer<T>,
    value: T,
    counts: &mut TransferCounts,
) -> Result<()> {
    let bytes = buffer.len as u128 * size_of::<T>() as u128;
    let mut hold = device.reserve(
        Amounts::default()
            .with(ResourceKind::UploadBytes, bytes)
            .with(ResourceKind::UploadCalls, 1),
        Phase::Forward,
    )?;
    let attempt = issue(&mut hold, DeviceCall::Upload(bytes))?;
    buffer.poison(value, counts);
    finish(attempt, &Ok(()));
    Ok(())
}

fn staging<T>(device: &Device, len: usize, phase: Phase) -> Result<Vec<T>> {
    let mut values = Vec::new();
    values.try_reserve_exact(len).map_err(|_| {
        device.resource(
            phase,
            ResourceKind::HostBytes,
            Cause::Allocation,
            len as u128 * size_of::<T>() as u128,
            0,
        )
    })?;
    Ok(values)
}

#[cfg(test)]
use nacre_model::ExpertSlot;
#[cfg(test)]
use nacre_scorer::{
    allowance::Cancellation,
    routing::{self, RouterChoice},
};
#[cfg(test)]
use nacre_store::{Manifest, Store, VerifiedPatch};

#[cfg(test)]
impl Router<'_> {
    fn poison(
        &self,
        plan: &mut Plan<'_>,
        scratch: &mut Scratch,
        execution: &mut Execution,
    ) -> Result<()> {
        self.poison_buffer(&mut plan.assignments, [u32::MAX; 5], execution)?;
        self.poison_buffer(&mut plan.counts_and_offsets, u32::MAX, execution)?;
        self.poison_buffer(&mut plan.order, u32::MAX, execution)?;
        self.poison_buffer(&mut plan.saturations, u32::MAX, execution)?;
        self.poison_buffer(&mut scratch.logits, [i32::MIN; 2], execution)?;
        self.poison_buffer(&mut scratch.trace, [i64::MIN; 2], execution)
    }

    fn poison_buffer<T: Copy>(
        &self,
        buffer: &mut Buffer<T>,
        value: T,
        execution: &mut Execution,
    ) -> Result<()> {
        poison_buffer(self.device, buffer, value, &mut execution.instrumentation)
    }

    // SAFETY: the caller passes a shared audit buffer returned after
    // both commands completed. All elements must have been initialized.
    unsafe fn inspect<'b, T: Copy>(
        &self,
        buffer: &'b Buffer<T>,
        execution: &mut Execution,
    ) -> Result<&'b [T]> {
        // SAFETY: the caller establishes initialization and synchronization.
        unsafe { inspect_shared(self.device, buffer, &mut execution.instrumentation) }
    }
}

#[cfg(test)]
fn limits() -> Amounts {
    use ResourceKind::*;
    [
        HostBytes,
        DeviceBytes,
        ScratchBytes,
        Work,
        Submissions,
        Waits,
        SetupCalls,
        UploadCalls,
        UploadBytes,
        DownloadCalls,
        DownloadBytes,
    ]
    .into_iter()
    .fold(Amounts::default(), |limit, kind| {
        limit.with(kind, u128::MAX)
    })
}

#[cfg(test)]
#[test]
fn guarded_router_counts_wide_continuations() -> Result<()> {
    use nacre_scorer::allowance::Cancellation;

    let placement = Device::system_placement(0)?;
    let meter = Meter::new(limits(), Cancellation::default());
    let mut copies = TransferCounts::default();
    let device = Device::with_finish(meter, placement, Finish::Guarded, &mut copies)?;
    let router = Router::new(&device, &mut copies)?;
    let layout = Layout {
        rows: WINNERS,
        columns: 64,
        width: 64,
        address: super::super::AddressLayout::Linear,
    };
    let mut codes = [0; WINNERS * 64];
    codes[..64].fill(127);
    let mut scales = [0; WINNERS];
    scales[0] = 1 << 28;
    let matrix = device.upload_width_matrix(layout, &codes, &scales, &mut copies)?;
    let inputs = device.upload_inputs(64, 64, 1, &[127; 64], &[1 << 24], &mut copies)?;
    let slots = std::array::from_fn::<_, WINNERS, _>(|id| RoutedSlot {
        slot: ExpertSlot {
            id: id as u32,
            enabled: true,
        },
        projections: None,
    });
    let before = device.wide_continuations(&mut copies)?;
    router.run(
        &inputs,
        0..1,
        Projection {
            matrix: &matrix,
            first_row: 0,
            rows: WINNERS,
        },
        &[0; WINNERS],
        &slots,
        &mut Execution::default(),
    )?;
    assert_eq!(device.wide_continuations(&mut copies)? - before, 1);
    Ok(())
}

#[cfg(test)]
#[test]
fn route_admission_and_geometry() -> Result<()> {
    use ResourceKind::*;
    let place = Placement::Simulated { worker: 0 };
    let params = Params::new(33, 33, true, place)?;
    let work = params.work(512, [32, 32, 32, 1, 32]);
    assert_eq!(
        work,
        [64 * 33 * 512, 64 * (33 * 17 + 16), 64 * 264, 33, 288]
    );
    assert_eq!(params.cells(), 1089);
    assert_eq!(params.counts(), 67);
    assert_eq!(params.trace(), params.cells());
    assert_eq!(Params::new(33, 33, false, place)?.trace(), 1);
    assert!(matches!(
        Params::new(0, 33, false, place),
        Err(Error::Shape(_))
    ));
    assert!(matches!(
        Params::new(usize::MAX, 33, false, place),
        Err(Error::Resource(Resource {
            cause: Cause::SizeOverflow,
            ..
        }))
    ));
    let limit = u32::MAX as usize / WINNERS;
    for rows in [limit - 1, limit] {
        assert_eq!(
            Params::new(rows, 33, false, place)?.assignments as usize,
            rows * WINNERS
        );
    }
    assert!(matches!(
        Params::new(limit + 1, 33, false, place),
        Err(Error::Resource(Resource {
            cause: Cause::SizeOverflow,
            ..
        }))
    ));
    for slots in [31, 32, 33, 63, 64, 65] {
        let p = Params::new(33, slots, false, place)?;
        let issued = p.work(512, [32, 32, 32, 1, 32]);
        assert_eq!(
            issued[0] / (33 * 512),
            if slots <= 32 {
                32
            } else if slots <= 64 {
                64
            } else {
                96
            }
        );
    }
    let demand = params.demand(work);
    for (kind, expected) in [
        (Work, work.iter().sum()),
        (Submissions, 2),
        (Waits, 2),
        (UploadBytes, 264),
        (UploadCalls, 1),
    ] {
        assert_eq!(demand.get(kind), expected);
        for amount in [0, expected - 1, expected, expected + 1] {
            let meter = Meter::new(limits().with(kind, amount), Cancellation::default());
            let reserved = meter.reserve(demand, Phase::Forward, place);
            if amount < expected {
                assert!(
                    matches!(reserved, Err(Error::Resource(Resource { kind: denied, requested, available, cause: Cause::Limit, .. }))
                    if denied == kind && requested == expected && available == amount)
                );
            } else {
                let held = reserved?;
                assert_eq!(
                    meter.reserve(demand, Phase::Forward, place).is_ok(),
                    amount >= 2 * expected,
                );
                drop(held);
                let mut held = meter.reserve(demand, Phase::Forward, place)?;
                for call in [
                    DeviceCall::Work(work.iter().sum()),
                    DeviceCall::Submit,
                    DeviceCall::Wait,
                    DeviceCall::Submit,
                    DeviceCall::Wait,
                    DeviceCall::Upload(264),
                ] {
                    held.issue(call)?.finish(Outcome::Completed);
                }
                drop(held);
                assert_eq!(meter.usage().completed.get(kind), expected);
                assert_eq!(
                    meter.reserve(demand, Phase::Forward, place).is_ok(),
                    amount >= 2 * expected,
                );
            }
        }
        let larger = Params::new(65, 65, false, place)?;
        let bigger = larger.demand(larger.work(512, [32, 32, 32, 1, 32]));
        let meter = Meter::new(
            limits().with(kind, bigger.get(kind)),
            Cancellation::default(),
        );
        let _hold = meter.reserve(bigger, Phase::Forward, place)?;
    }
    println!("CPU route extent and admission control, real_device_work=0");
    Ok(())
}

#[cfg(test)]
#[derive(Debug, PartialEq, Eq)]
struct Reference {
    logits: Vec<[i32; 2]>,
    sigmoid_and_correction: Vec<[i64; 2]>,
    assignments: Vec<Assignment>,
    counts_and_offsets: Vec<u32>,
    order: Vec<u32>,
    saturations: Vec<u32>,
}

#[cfg(test)]
fn projection_oracle(weights: ProjectionWeights<'_>, input: &[i32]) -> Result<Vec<[i32; 2]>> {
    let width = weights.group_width();
    let mut groups = Vec::new();
    for raw in input.chunks_exact(width) {
        let max = raw.iter().map(|x| x.unsigned_abs()).max().unwrap();
        let codes = raw
            .iter()
            .map(|&x| {
                if max == 0 {
                    Ok(0)
                } else {
                    nacre_scorer::rn(127 * i128::from(x), u128::from(max))
                }
            })
            .collect::<Result<Vec<_>>>()?;
        groups.push((codes, max));
    }
    (0..weights.rows)
        .map(|row| {
            let mut sum = 0i128;
            let mut logical = 0;
            for segment in weights.row_segments(row)? {
                for (codes, &scale) in segment.codes.chunks_exact(width).zip(segment.scales) {
                    let (input, max) = &groups[logical];
                    let dot: i128 = input
                        .iter()
                        .zip(codes)
                        .map(|(&a, &q)| a * i128::from(q))
                        .sum();
                    sum += dot * i128::from(*max) * i128::from(scale);
                    logical += 1;
                }
            }
            assert_eq!(logical, groups.len());
            let rounded = nacre_scorer::rn(sum, 270_599_716_864)?;
            let bound = i128::from(ACTIVATION_MAX);
            let clipped = rounded.clamp(-bound, bound);
            Ok([clipped as i32, i32::from(clipped != rounded)])
        })
        .collect()
}

#[cfg(test)]
impl Reference {
    fn new(
        projections: impl IntoIterator<Item = Vec<[i32; 2]>>,
        slots: &[ExpertSlot],
        correction: &[i32],
    ) -> Result<Self> {
        let mut output = Self {
            logits: Vec::new(),
            sigmoid_and_correction: Vec::new(),
            assignments: Vec::new(),
            counts_and_offsets: vec![0; 2 * slots.len() + 1],
            order: Vec::new(),
            saturations: Vec::new(),
        };
        let mut buckets = vec![Vec::<u32>::new(); slots.len()];
        for logits in projections {
            let values: Vec<_> = logits.iter().map(|logit| logit[0]).collect();
            for (&logit, &bias) in values.iter().zip(correction) {
                // Use the direct spec polynomial rather than the table used on Metal.
                let score = i64::from(sig(i64::from(logit) * (P / i64::from(A)))?);
                output
                    .sigmoid_and_correction
                    .push([score, score + 16384 * i64::from(bias)]);
            }
            output
                .saturations
                .push(logits.iter().map(|logit| logit[1] as u32).sum());
            output.logits.extend(logits);
            for choice in routing::route(&values, correction, slots)? {
                let bucket = &mut buckets[choice.row];
                bucket.push(output.assignments.len() as u32);
                output.assignments.push([
                    choice.row as u32,
                    choice.score,
                    choice.weight as u32,
                    (bucket.len() - 1) as u32,
                    0,
                ]);
            }
        }
        for (slot, bucket) in buckets.into_iter().enumerate() {
            output.counts_and_offsets[slot] = bucket.len() as u32;
            output.counts_and_offsets[slots.len() + slot] = output.order.len() as u32;
            for index in bucket {
                output.assignments[index as usize][4] = output.order.len() as u32;
                output.order.push(index);
            }
        }
        output.counts_and_offsets[2 * slots.len()] = output.order.len() as u32;
        Ok(output)
    }

    fn oracle(
        weights: ProjectionWeights<'_>,
        inputs: &[Vec<i32>],
        slots: &[ExpertSlot],
        bias: &[i32],
    ) -> Result<Self> {
        Self::new(
            inputs
                .iter()
                .map(|input| projection_oracle(weights, input))
                .collect::<Result<Vec<_>>>()?,
            slots,
            bias,
        )
    }

    fn digest(&self) -> u64 {
        self.assignments
            .iter()
            .flatten()
            .chain(&self.order)
            .chain(&self.counts_and_offsets)
            .chain(&self.saturations)
            .fold(0u64, |digest, &word| {
                digest.rotate_left(9) ^ u64::from(word)
            })
    }
}

#[cfg(test)]
fn compare<T: std::fmt::Debug + PartialEq>(name: &str, actual: &[T], expected: &[T]) {
    assert_eq!(actual.len(), expected.len(), "{name} length");
    for (index, (got, want)) in actual.iter().zip(expected).enumerate() {
        assert_eq!(got, want, "{name}[{index}]");
    }
}

/// Run the host continuation with the returned weights and the inverse map.
/// Expert values are deterministic per source and slot. The continuation
/// performs one exact weighted reduction and a full-vocabulary loss.
#[cfg(test)]
fn continuation(
    assignments: &[Assignment],
    order: &[u32],
    slots: &[ExpertSlot],
    original_rows: &[usize],
) -> Result<Vec<(usize, Option<u64>, u128)>> {
    use nacre_scorer::{SaturationCounter, V, jobs::token_loss};
    let mut result = Vec::new();
    let mut logits = vec![0; V];
    let (groups, remainder) = assignments.as_chunks::<WINNERS>();
    assert!(remainder.is_empty());
    for (row, group) in groups.iter().enumerate() {
        let original = original_rows[row];
        let mut choices = Vec::new();
        let mut outputs = Vec::new();
        for assignment in group {
            let other = order[assignment[4] as usize] as usize;
            let source = original_rows[other / WINNERS];
            let slot = assignments[other][0] as usize;
            choices.push(RouterChoice {
                row: assignment[0] as usize,
                slot: slots[assignment[0] as usize].id,
                score: assignment[1],
                weight: i64::from(assignment[2]),
            });
            outputs.push(vec![A * (1 + (slot % 17) as i32), (source % 71) as i32 * A]);
        }
        let mut saturation = SaturationCounter::default();
        let mixed = routing::combine(&choices, &outputs, &[0; 2], &mut saturation)?;
        let ticks = if (original % 5).is_multiple_of(3) {
            None
        } else {
            logits[..2].copy_from_slice(&mixed);
            Some(token_loss(&logits, (original % 2) as u32)?)
        };
        result.push((original, ticks, saturation.count()));
    }
    Ok(result)
}

#[cfg(test)]
fn check_fixture_patch<T>(
    store: &Store,
    from: &Manifest,
    to: &Manifest,
    height: u64,
    examine: impl FnOnce(&VerifiedPatch<'_>) -> Result<T>,
) -> Result<T> {
    use nacre_store::{Patch, Point, Release};
    let releases = [from, to].map(|manifest| {
        let at = height + u64::from(manifest.model_hash() == to.model_hash());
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
    });
    let patch = Patch::build(releases[0], releases[1], from, to.clone()).unwrap();
    let checked = patch
        .verify(from, |before, after| {
            assert_eq!([*before, *after], releases);
            Ok(())
        })
        .unwrap();
    assert_eq!(
        store
            .apply(&checked, |_, _| panic!("fixture fields are resident"))
            .unwrap(),
        to.model_hash()
    );
    examine(&checked)
}

#[cfg(test)]
struct RouterFixtureRoot(std::path::PathBuf);

#[cfg(test)]
impl RouterFixtureRoot {
    fn new(prefix: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "{prefix}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
        ));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
}

#[cfg(test)]
impl Drop for RouterFixtureRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(test)]
fn checked_snapshots(
    mut examine: impl FnMut(
        &str,
        ProjectionWeights<'_>,
        &[ExpertSlot],
        &[i32],
        &[Vec<i32>],
    ) -> Result<Reference>,
) -> Result<()> {
    use nacre_model::{Block, Config, FeedForward, Weights};
    use nacre_scorer::{QuantizedMatrix, QuantizedWeights, weights::quantize_vector};
    use nacre_store::{Geometry, Manifest, Store, StructuralChange};

    let root = RouterFixtureRoot::new("n70mm");
    let store = Store::open(&root.0).unwrap();
    let mut tiny = Weights::zero(Config::nacre_tiny()).unwrap();
    let layer = tiny
        .config()
        .layers
        .iter()
        .position(|layer| matches!(&layer.feed_forward, FeedForward::Moe { .. }))
        .unwrap();
    let name = format!("layers.{layer}.mlp.gate.weight");
    let bias_name = format!("layers.{layer}.mlp.gate.e_score_correction_bias");
    let columns = tiny.config().layers[layer].h;
    for (row, group) in tiny
        .tensor_mut(&name)
        .unwrap()
        .chunks_mut(columns)
        .enumerate()
    {
        group[0] = 2.0;
        group[1] = (row as f32 - 6.0) / 8.0;
    }
    tiny.tensor_mut(&bias_name).unwrap()[11] = 0.125;
    let inputs: Vec<_> = (-2..3)
        .map(|row| {
            let mut input = vec![0; columns];
            input[..2].copy_from_slice(&[row * A, A / 2]);
            input
        })
        .collect();
    let mut compare_snapshot = |label: &str, snapshot: &QuantizedWeights| {
        let FeedForward::Moe { slots, .. } = &snapshot.config().layers[layer].feed_forward else {
            panic!("expected routed layer");
        };
        examine(
            label,
            snapshot.matrix(&name)?,
            slots,
            &snapshot.direct(&bias_name)?,
            &inputs,
        )
    };
    let genesis = store.ingest(&tiny).unwrap();
    let original = QuantizedWeights::from_store(&store, &genesis)?;
    let before = compare_snapshot("tiny-original", &original)?;

    tiny.tensor_mut(&name).unwrap()[0] = -2.0;
    let edited = store.ingest(&tiny).unwrap();
    let changed = check_fixture_patch(&store, &genesis, &edited, 0, |checked| {
        original.requantize(&store, checked)
    })?;
    let after = compare_snapshot("tiny-patch", &changed)?;
    assert_ne!(before.logits[0], after.logits[0]);
    let rows = original.matrix(&name)?.rows;
    for (old, new) in before
        .logits
        .chunks_exact(rows)
        .zip(after.logits.chunks_exact(rows))
    {
        assert_eq!(old[1..], new[1..]);
    }

    let rolled = check_fixture_patch(&store, &edited, &genesis, 1, |checked| {
        changed.requantize(&store, checked)
    })?;
    assert_eq!(compare_snapshot("tiny-rollback", &rolled)?, before);
    drop(store);
    let store = Store::open(&root.0).unwrap();
    let cold_manifest = store.read_manifest(genesis.model_hash()).unwrap();
    let cold = QuantizedWeights::from_store(&store, &cold_manifest)?;
    assert_eq!(compare_snapshot("tiny-cold", &cold)?, before);

    let mut grown = store.materialize(&cold_manifest).unwrap();
    grown.allocate_slot(Block::Main(layer), 4096).unwrap();
    let grown = store.ingest(&grown).unwrap();
    let grown = check_fixture_patch(&store, &cold_manifest, &grown, 2, |checked| {
        cold.requantize(&store, checked)
    })?;
    let after_growth = compare_snapshot("tiny-growth", &grown)?;
    let old = cold.matrix(&name)?;
    let new = grown.matrix(&name)?;
    assert_eq!(new.rows, old.rows + 1);
    for (old_logits, new_logits) in before
        .logits
        .chunks_exact(old.rows)
        .zip(after_growth.logits.chunks_exact(new.rows))
    {
        assert_eq!(old_logits, &new_logits[..old.rows]);
        assert_eq!(new_logits[old.rows], [0, 0]);
    }
    for row in 0..old.rows {
        let old_segments = old.row_segments(row)?;
        let new_segments = new.row_segments(row)?;
        for (old, new) in old_segments.zip(new_segments) {
            assert_eq!((old.codes, old.scales), (new.codes, new.scales));
        }
    }
    let config = Config::nacre();
    let layer = config
        .layers
        .iter()
        .position(|layer| matches!(&layer.feed_forward, FeedForward::Moe { .. }))
        .unwrap();
    let name = format!("layers.{layer}.mlp.gate.weight");
    let bias_name = format!("layers.{layer}.mlp.gate.e_score_correction_bias");
    let columns = config.layers[layer].h;
    let build = |cfg, edited: bool| {
        let manifest = Manifest::build(cfg, |spec, geometry, chunk| {
            let count = geometry.chunk_elements(chunk)?;
            if chunk != 0 || (spec.name != name && spec.name != bias_name) {
                return nacre_store::zero_hash(count);
            }
            let mut field = vec![0u8; count * 4];
            let words = field.as_chunks_mut::<4>().0;
            if spec.name == name {
                for (row, weights) in words.chunks_exact_mut(columns).take(config.e).enumerate() {
                    weights[0] = if edited && row == 0 {
                        (-2.0f32).to_le_bytes()
                    } else {
                        2.0f32.to_le_bytes()
                    };
                    weights[1] = ((row as f32 - 16.0) / 16.0).to_le_bytes();
                    weights[64] = ((row as f32 - 7.0) / 16.0).to_le_bytes();
                }
            } else {
                words[11] = 0.125f32.to_le_bytes();
            }
            store.put_field(&field)
        })
        .unwrap();
        store.put_manifest(&manifest).unwrap();
        manifest
    };
    let launch = build(config.clone(), false);
    let launch_edit = build(config.clone(), true);
    let launch_growth = build(
        nacre_store::transition(
            &config,
            StructuralChange::Allocate(Block::Main(layer), 65_537),
        )
        .unwrap(),
        false,
    );
    let inputs: Vec<_> = (-2..3)
        .map(|row| {
            let mut input = vec![0; columns];
            input[..2].copy_from_slice(&[row * A, A / 2]);
            input[64] = -A / 4;
            input
        })
        .collect();
    let extract = |store: &Store, manifest: &Manifest, name: &str| {
        let field = manifest.tensor(name).unwrap();
        assert_eq!(field.chunks().len(), 1);
        store
            .read_field(
                field.chunks()[0],
                field.geometry().chunk_elements(0).unwrap(),
            )
            .unwrap()
    };
    let mut launch_slice = |label: &str, store: &Store, manifest: &Manifest| {
        let start = std::time::Instant::now();
        let manifest = store.read_manifest(manifest.model_hash()).unwrap();
        let FeedForward::Moe { slots, .. } = &manifest.config().layers[layer].feed_forward else {
            panic!("expected launch MoE");
        };
        let fields = extract(store, &manifest, &name);
        let bias = extract(store, &manifest, &bias_name);
        let cold = start.elapsed();
        let pack = std::time::Instant::now();
        let weights: Vec<_> = fields
            .as_chunks::<4>()
            .0
            .iter()
            .map(|&word| f32::from_le_bytes(word))
            .collect();
        let bias: Vec<_> = bias
            .as_chunks::<4>()
            .0
            .iter()
            .map(|&word| u32::from_le_bytes(word))
            .collect();
        let bias = quantize_vector(&bias)?
            .into_iter()
            .map(|group| group.read())
            .collect::<Result<Vec<_>>>()?;
        let matrix = QuantizedMatrix::with_profile(
            config.profile,
            &name,
            Geometry::linear(&[slots.len(), columns]).unwrap(),
            &weights,
        )?;
        println!(
            "{label} authenticated_model={:?} cold_read={cold:?} weight_pack={:?}",
            manifest.model_hash(),
            pack.elapsed()
        );
        examine(label, matrix.view(), slots, &bias, &inputs)
    };
    let original = launch_slice("launch-original", &store, &launch)?;
    check_fixture_patch(&store, &launch, &launch_edit, 0, |_| Ok(()))?;
    let edited = launch_slice("launch-patch", &store, &launch_edit)?;
    assert_ne!(original.logits[0], edited.logits[0]);
    for (old, new) in original
        .logits
        .chunks_exact(config.e)
        .zip(edited.logits.chunks_exact(config.e))
    {
        assert_eq!(old[1..], new[1..]);
    }
    check_fixture_patch(&store, &launch_edit, &launch, 1, |_| Ok(()))?;
    assert_eq!(launch_slice("launch-rollback", &store, &launch)?, original);
    let previous_bytes = extract(&store, &launch, &name);
    drop(store);
    let store = Store::open(&root.0).unwrap();
    assert_eq!(launch_slice("launch-cold", &store, &launch)?, original);
    check_fixture_patch(&store, &launch, &launch_growth, 2, |_| Ok(()))?;
    let grown = launch_slice("launch-growth", &store, &launch_growth)?;
    let grown_bytes = extract(&store, &launch_growth, &name);
    assert_eq!(&grown_bytes[..previous_bytes.len()], &*previous_bytes);
    assert_eq!(grown.assignments, original.assignments);
    assert_eq!(grown.order, original.order);
    Ok(())
}

#[cfg(test)]
#[test]
fn route_snapshot_cpu_control() -> Result<()> {
    use nacre_scorer::{GroupProjector, Projector};
    checked_snapshots(|_, weights, slots, bias, rows| {
        let oracle = Reference::oracle(weights, rows, slots, bias)?;
        for (input, expected) in rows.iter().zip(oracle.logits.chunks_exact(weights.rows)) {
            let actual = GroupProjector.project(weights, input)?;
            compare(
                "CPU projection",
                &actual.values,
                &expected.iter().map(|logit| logit[0]).collect::<Vec<_>>(),
            );
            assert_eq!(
                actual.saturations,
                expected.iter().map(|logit| logit[1] as u64).sum::<u64>()
            );
        }
        Ok(oracle)
    })?;
    println!("CPU authenticated snapshot control, real_device_work=0");
    Ok(())
}

#[cfg(test)]
fn verify_plan(
    router: &Router<'_>,
    plan: &Plan<'_>,
    scratch: Option<&Scratch>,
    oracle: &Reference,
    execution: &mut Execution,
    case: &Case<'_>,
    continuation_reference: &[(usize, Option<u64>, u128)],
) -> Result<u64> {
    let slots = case.slots;
    let original = case.original;
    router.device.check_input_queue(&plan.queue)?;
    let shared = objc2_metal::MTLStorageMode::Shared;
    assert_eq!(plan.assignments.object.storageMode(), shared);
    if let Some(scratch) = scratch {
        assert_eq!(scratch.trace.object.storageMode(), shared);
    }
    let mut expected_bytes = 0;
    if let Some(scratch) = scratch {
        // SAFETY: audited build returns both shared buffers after completion.
        let (logits, trace) = unsafe {
            (
                router.inspect(&scratch.logits, execution)?,
                router.inspect(&scratch.trace, execution)?,
            )
        };
        compare("projected logit and clamp", logits, &oracle.logits);
        compare(
            "sigmoid and corrected rank",
            trace,
            &oracle.sigmoid_and_correction,
        );
        expected_bytes += size_of_val(logits) + size_of_val(trace);
    }
    // SAFETY: capture and audit paths allocate shared plan buffers. The
    // synchronized build returned only after all four outputs were written.
    let (assignments, counts, order, saturations) = unsafe {
        (
            router.inspect(&plan.assignments, execution)?,
            router.inspect(&plan.counts_and_offsets, execution)?,
            router.inspect(&plan.order, execution)?,
            router.inspect(&plan.saturations, execution)?,
        )
    };
    compare(
        "counts and scan offsets",
        counts,
        &oracle.counts_and_offsets,
    );
    compare("stable bucket rows", order, &oracle.order);
    compare(
        "winner ordinal, uncorrected score, weight, rank and inverse",
        assignments,
        &oracle.assignments,
    );
    compare(
        "per-row projection saturation",
        saturations,
        &oracle.saturations,
    );
    for (slot, &count) in slots.iter().zip(counts) {
        if !slot.enabled {
            assert_eq!(count, 0, "disabled slot {}", slot.id);
        }
    }
    assert_eq!(counts[2 * slots.len()] as usize, WINNERS * original.len());
    let start = std::time::Instant::now();
    let continued = continuation(assignments, order, slots, original)?;
    compare(
        "host continuation position, mask, loss and saturation",
        &continued,
        continuation_reference,
    );
    let sequence_totals = |rows: &[(usize, Option<u64>, u128)]| {
        let mut totals = std::collections::BTreeMap::new();
        for &(position, loss, _) in rows {
            *totals.entry(position / 5).or_insert(0) += loss.unwrap_or_default();
        }
        totals
    };
    let totals = sequence_totals(&continued);
    assert_eq!(totals, sequence_totals(continuation_reference));
    let total = totals.values().sum();
    println!(
        "host continuation verified_ns={} ordered_sequence_totals={totals:?}",
        start.elapsed().as_nanos()
    );
    expected_bytes += size_of_val(assignments)
        + size_of_val(counts)
        + size_of_val(order)
        + size_of_val(saturations);
    assert_eq!(execution.instrumentation.readback_bytes, expected_bytes);
    assert_eq!(
        execution.instrumentation.readbacks,
        if scratch.is_some() { 6 } else { 4 }
    );
    assert_eq!(
        execution.instrumentation.uploads,
        if scratch.is_some() { 6 } else { 0 }
    );
    assert_eq!(
        execution.instrumentation.upload_bytes,
        if scratch.is_some() { expected_bytes } else { 0 }
    );
    Ok(total)
}

#[cfg(test)]
struct Case<'a> {
    label: &'a str,
    weights: ProjectionWeights<'a>,
    slots: &'a [ExpertSlot],
    correction: &'a [i32],
    inputs: &'a [Vec<i32>],
    tokens: Range<usize>,
    original: &'a [usize],
}

#[cfg(test)]
impl Case<'_> {
    // Independent capacity measurement on the same placement. The audit
    // captures the plan in shared buffers and leaves logits and trace private.
    fn measured_buffers(&self, device: &Device, p: Params) -> (u128, u128) {
        // SAFETY: Darwin's getpagesize has no pointer arguments.
        let page = unsafe { getpagesize() } as usize;
        let metadata = self.slots.len() * size_of::<[i32; 2]>();
        let mut device_bytes = 0;
        let mut host_bytes = metadata as u128;
        for (len, shared) in [
            (metadata, true),
            (p.assignments as usize * size_of::<Assignment>(), true),
            (p.counts() * size_of::<u32>(), true),
            (p.assignments as usize * size_of::<u32>(), true),
            (p.rows as usize * size_of::<u32>(), true),
            (p.cells() * size_of::<[i32; 2]>(), false),
            (p.trace() * size_of::<[i64; 2]>(), false),
        ] {
            let options = if shared {
                MTLResourceOptions::StorageModeShared
            } else {
                MTLResourceOptions::StorageModePrivate
            };
            let measured = device
                .object
                .heapBufferSizeAndAlignWithLength_options(len, options);
            let held = measured.size.max(len.div_ceil(page) * page) as u128;
            device_bytes += held;
            if shared || device.object.hasUnifiedMemory() {
                host_bytes += held;
            }
        }
        (device_bytes, host_bytes)
    }

    fn check(&self, router: &Router<'_>, repeat: bool) -> Result<Reference> {
        use ResourceKind::*;
        let device = router.device;
        let (meter, placement) = device.account.as_ref().unwrap();
        let inputs = &self.inputs[self.tokens.clone()];
        let oracle = Reference::oracle(self.weights, inputs, self.slots, self.correction)?;
        let reference_loss = continuation(
            &oracle.assignments,
            &oracle.order,
            self.slots,
            self.original,
        )?;

        let start = std::time::Instant::now();
        let mut upload = TransferCounts::default();
        let matrix = device.upload_measured(self.weights.blocks(), None, &mut upload)?;
        let raw: Vec<_> = self.inputs.iter().map(Vec::as_slice).collect();
        let mut packing = Submission::default();
        let packed = device.pack_inputs(
            &raw,
            self.weights.columns,
            self.weights.group_width(),
            &mut packing,
        )?;
        assert_eq!(packing.submissions, 1);
        assert_eq!(packing.completion_waits, 1);
        println!(
            "{} columns={} tokens={:?} setup_wall={:?} model_transfer={upload:?} pack_transfer={:?} pack_gpu_ns={:?}",
            self.label,
            self.weights.columns,
            self.tokens,
            start.elapsed(),
            packing.transfers,
            packing.gpu_ns
        );

        let slots: Vec<_> = self
            .slots
            .iter()
            .map(|&slot| RoutedSlot {
                slot,
                projections: None,
            })
            .collect();
        let projection = || Projection {
            matrix: &matrix,
            first_row: self.weights.first_row,
            rows: slots.len(),
        };
        let build = |execution: &mut Execution, audit| {
            nacre_scorer::allowance::strict_attempt(
                meter.cancellation(),
                Phase::Forward,
                *placement,
                || {
                    autoreleasepool(|_| {
                        router.build(
                            &packed,
                            self.tokens.clone(),
                            projection(),
                            self.correction,
                            &slots,
                            execution,
                            audit,
                        )
                    })
                },
            )
        };

        // This is the resident path a later expert consumer will use.
        let mut warm = Execution::default();
        let plan = router.run(
            &packed,
            self.tokens.clone(),
            projection(),
            self.correction,
            &slots,
            &mut warm,
        )?;
        assert_eq!(warm.completed, [1; ENTRIES.len()]);
        assert_eq!(warm.stats.transfers.readbacks, 0);
        assert_eq!(warm.instrumentation, TransferCounts::default());
        drop(plan);

        if repeat {
            for fault in [Fault::BeforeScatter, Fault::ScatterCompletion] {
                let mut execution = Execution {
                    fault,
                    ..Default::default()
                };
                let before = meter.usage();
                let result = build(&mut execution, true);
                let error = result.err().expect("failed route exposed a plan");
                let completion = fault == Fault::ScatterCompletion;
                assert!(
                    matches!(error, Error::Resource(Resource { cause: Cause::Device, kind, phase, .. })
                    if (kind, phase) == if completion { (Waits, Phase::Completion) } else { (Submissions, Phase::Forward) })
                );
                assert_eq!(execution.stats.submissions, 1 + usize::from(completion));
                assert_eq!(
                    execution.stats.completion_waits,
                    execution.stats.submissions
                );
                assert_eq!(execution.submitted, [1, 1, 1, 1, usize::from(completion)]);
                assert_eq!(execution.completed, [1, 1, 1, 1, 0]);
                assert_eq!(execution.stats.failed_completions, usize::from(completion));
                assert!(execution.intervals[0] > 0);
                assert_eq!(execution.stats.transfers.readbacks, 0);
                assert_eq!(execution.instrumentation.readbacks, 0);
                let after = meter.usage();
                assert_eq!(after.live, before.live);
                assert_eq!(
                    after.attempted.get(Submissions) - before.attempted.get(Submissions),
                    2
                );
                for (kind, delta) in [
                    (Submissions, u128::from(!completion)),
                    (Waits, u128::from(completion)),
                ] {
                    assert_eq!(after.failed.get(kind) - before.failed.get(kind), delta);
                }
                let params = Params::new(inputs.len(), slots.len(), true, *placement)?;
                let work = params.work(self.weights.columns, router.lanes);
                let attempted_work = work[..if completion { 5 } else { 4 }].iter().sum::<u128>();
                assert_eq!(
                    after.attempted.get(Work) - before.attempted.get(Work),
                    attempted_work
                );
                println!(
                    "{} fault={fault:?} error={error:?} completed={:?} attempted_work={attempted_work} completed_gpu_ns={:?}",
                    self.label, execution.completed, execution.intervals
                );

                let replay_work: u128 = params.work(self.weights.columns, [1; 5]).iter().sum();
                let mut replay = meter.reserve(
                    Amounts::default().with(Work, replay_work),
                    Phase::Replay,
                    Placement::Cpu,
                )?;
                let attempted = replay.issue(DeviceCall::Work(replay_work))?;
                let rebuilt = Reference::oracle(self.weights, inputs, self.slots, self.correction);
                attempted.finish(if rebuilt.is_ok() {
                    Outcome::Completed
                } else {
                    Outcome::Failed
                });
                assert_eq!(rebuilt?, oracle);
                println!(
                    "{} permissive CPU boundary replay reason={error:?} work={replay_work} real_device_work=0",
                    self.label
                );
            }
        }

        if repeat {
            let params = Params::new(inputs.len(), slots.len(), false, *placement)?;
            let commands = params.demand(params.work(self.weights.columns, router.lanes));
            let (device_bytes, host_bytes) = self.measured_buffers(device, params);
            for (resource, demand) in [
                (DeviceBytes, device_bytes),
                (ScratchBytes, device_bytes),
                (HostBytes, host_bytes),
                (Work, commands.get(Work)),
                (Submissions, commands.get(Submissions)),
                (Waits, commands.get(Waits)),
                (UploadCalls, commands.get(UploadCalls)),
                (UploadBytes, commands.get(UploadBytes)),
            ] {
                for available in [demand - 1, demand, demand + 1] {
                    let before = meter.usage();
                    let other = meter.reserve(
                        Amounts::default().with(resource, meter.remaining(resource) - available),
                        Phase::Forward,
                        *placement,
                    )?;
                    let mut execution = Execution {
                        capture_plan: true,
                        ..Default::default()
                    };
                    let result = build(&mut execution, false);
                    if available < demand {
                        assert!(matches!(result, Err(Error::Resource(Resource {
                            kind, cause: Cause::Limit, ..
                        })) if kind == resource));
                        assert_eq!(execution.stats.submissions, 0);
                        assert_eq!(execution.stats.transfers, TransferCounts::default());
                        assert_eq!(meter.usage().attempted, before.attempted);
                    } else {
                        let (plan, _) = result?;
                        assert_eq!(execution.completed, [1; ENTRIES.len()]);
                        verify_plan(
                            router,
                            &plan,
                            None,
                            &oracle,
                            &mut execution,
                            self,
                            &reference_loss,
                        )?;
                    }
                    drop(other);
                    assert_eq!(meter.usage().live, before.live);
                    assert_eq!(meter.usage().held, before.held);
                    println!(
                        "{} resource={resource:?} measured={demand} available={available} admitted={}",
                        self.label,
                        available >= demand
                    );
                }
            }
        }

        let mut samples = [Vec::new(), Vec::new(), Vec::new()];
        for trial in 0..if repeat { 3 } else { 1 } {
            for offset in 0..samples.len() {
                let mode = (trial + offset) % samples.len();
                if mode == 2 {
                    let start = std::time::Instant::now();
                    let cpu = Reference::oracle(self.weights, inputs, self.slots, self.correction)?;
                    assert_eq!(cpu, oracle);
                    let continued =
                        continuation(&cpu.assignments, &cpu.order, self.slots, self.original)?;
                    assert_eq!(continued, reference_loss);
                    let verified_ns = start.elapsed().as_nanos();
                    samples[mode].push(verified_ns);
                    println!(
                        "{} CPU oracle trial={trial} verified_ns={verified_ns} real_device_work=0",
                        self.label
                    );
                    continue;
                }
                let audit = mode == 1;
                let mut execution = Execution {
                    capture_plan: true,
                    ..Default::default()
                };
                let before = meter.usage();
                let start = std::time::Instant::now();
                let (result, fallback) =
                    nacre_scorer::weights::count_fallbacks(|| build(&mut execution, audit));
                let (plan, scratch) = result?;
                let route_wall = start.elapsed();
                assert_eq!(fallback, Default::default());
                assert_eq!(plan.first_token as usize, self.tokens.start);
                let issued = plan.params.work(self.weights.columns, router.lanes);
                let useful = plan.params.work(self.weights.columns, [1; ENTRIES.len()]);
                let issued_work = issued.into_iter().sum::<u128>();
                assert_eq!(execution.submitted, [1; ENTRIES.len()]);
                assert_eq!(execution.completed, execution.submitted);
                assert!(execution.intervals.iter().all(|&interval| interval > 0));
                assert_eq!(execution.stats.failed_completions, 0);
                assert_eq!(execution.stats.submissions, 2);
                assert_eq!(execution.stats.completion_waits, 2);
                assert_eq!(
                    execution.stats.transfers,
                    TransferCounts {
                        uploads: 1,
                        upload_bytes: slots.len() * 8,
                        ..Default::default()
                    }
                );
                let after = meter.usage();
                for (kind, expected) in [(Work, issued_work), (Submissions, 2), (Waits, 2)] {
                    assert_eq!(
                        after.completed.get(kind) - before.completed.get(kind),
                        expected
                    );
                    assert_eq!(
                        after.attempted.get(kind) - before.attempted.get(kind),
                        expected
                    );
                    assert_eq!(after.failed.get(kind) - before.failed.get(kind), 0);
                }
                assert_eq!(
                    after.completed.get(UploadCalls) - before.completed.get(UploadCalls),
                    (1 + execution.instrumentation.uploads) as u128
                );
                assert_eq!(
                    after.completed.get(UploadBytes) - before.completed.get(UploadBytes),
                    (slots.len() * 8 + execution.instrumentation.upload_bytes) as u128
                );
                assert_eq!(
                    after.attempted.get(DownloadCalls),
                    before.attempted.get(DownloadCalls)
                );
                let total = verify_plan(
                    router,
                    &plan,
                    audit.then_some(&scratch),
                    &oracle,
                    &mut execution,
                    self,
                    &reference_loss,
                )?;
                let after = meter.usage();
                assert_eq!(
                    after.completed.get(DownloadCalls) - before.completed.get(DownloadCalls),
                    execution.instrumentation.readbacks as u128
                );
                assert_eq!(
                    after.completed.get(DownloadBytes) - before.completed.get(DownloadBytes),
                    execution.instrumentation.readback_bytes as u128
                );
                let verified_ns = start.elapsed().as_nanos();
                samples[mode].push(verified_ns);
                println!(
                    "{} audit={audit} trial={trial} digest={:016x} loss_total={total} gpu_ns={:?} route_ns={} allocation_ns={} verified_ns={verified_ns} useful={useful:?} issued={issued:?} transfer={:?} instrumentation={:?} launches={:?} fallback={fallback:?}",
                    self.label,
                    oracle.digest(),
                    execution.intervals,
                    route_wall.as_nanos(),
                    execution.allocation_ns,
                    execution.stats.transfers,
                    execution.instrumentation,
                    execution.completed
                );
            }
        }
        for (variant, sample) in ["Metal", "Metal audit", "CPU oracle"]
            .into_iter()
            .zip(&mut samples)
        {
            sample.sort_unstable();
            println!(
                "{} {variant} verified_ns median={} worst={}",
                self.label,
                sample[sample.len() / 2],
                sample.last().unwrap()
            );
        }
        Ok(oracle)
    }
}

#[cfg(test)]
#[test]
fn pilot_metal_routes() -> Result<()> {
    use nacre_scorer::QuantizedMatrix;
    use nacre_store::Geometry;

    let placement =
        Device::system_placement(0).expect("the Metal route pilot requires a usable Metal device");
    autoreleasepool(|_| {
        let start = std::time::Instant::now();
        let meter = Meter::new(limits(), Cancellation::default());
        let device = Device::new_metered(meter.clone(), placement)?;
        let mut uploads = TransferCounts::default();
        let router = Router::new(&device, &mut uploads)?;
        assert_eq!(
            uploads,
            TransferCounts {
                uploads: 1,
                upload_bytes: SIGMOIDS * 4,
                readbacks: 0,
                readback_bytes: 0
            }
        );
        println!(
            "device={:?} placement={placement:?} max_buffer={} recommended_working_set={} current_allocated={} unified={} entries={ENTRIES:?} lanes={:?} compile_ns={} table_ns={} device_and_router_setup_wall={:?} table_transfer={uploads:?}",
            device.object.name(),
            device.max_buffer_bytes,
            device.object.recommendedMaxWorkingSetSize(),
            device.object.currentAllocatedSize(),
            device.object.hasUnifiedMemory(),
            router.lanes,
            router.compile_ns,
            router.table_ns,
            start.elapsed()
        );

        checked_snapshots(|label, weights, slots, correction, inputs| {
            let original: Vec<_> = (0..inputs.len()).collect();
            Case {
                label,
                weights,
                slots,
                correction,
                inputs,
                original: &original,
                tokens: 0..inputs.len(),
            }
            .check(&router, false)
        })?;

        let columns = 512;
        let mut boundaries = std::collections::BTreeSet::new();
        for width in [router.lanes[0], router.lanes[2], 128] {
            for slots in [width.saturating_sub(1), width, width + 1] {
                if slots >= WINNERS + 2 {
                    boundaries.insert(slots);
                }
            }
        }
        let rows = router.lanes[1]
            .max(router.lanes[4].div_ceil(WINNERS))
            .max(2);
        let mut inputs: Vec<_> = (0..rows + 3)
            .map(|row| {
                let mut input = vec![0; columns];
                input[0] = match row % 5 {
                    0 => -ACTIVATION_MAX,
                    1 => ACTIVATION_MAX,
                    2 => 0,
                    3 => A,
                    _ => -A / 2,
                };
                if row % 5 >= 3 {
                    input[64] = if row.is_multiple_of(2) { -A } else { A };
                }
                input
            })
            .collect();

        for width in boundaries {
            let slots: Vec<_> = (0..width)
                .map(|row| ExpertSlot {
                    id: if row == width - 1 {
                        u32::MAX
                    } else {
                        row as u32 * 67 + 11
                    },
                    enabled: row < WINNERS - 1 || row >= width - 2 || row % 5 != 2,
                })
                .collect();
            let correction: Vec<_> = (0..width)
                .map(|row| {
                    if row < WINNERS - 1 {
                        A
                    } else if row >= width - 2 {
                        0
                    } else {
                        -A
                    }
                })
                .collect();
            let mut weights = vec![0.0; width * columns];
            for (row, group) in weights.chunks_mut(columns).enumerate() {
                group[0] = 16.0;
                group[64] = (row as i32 % 17 - 8) as f32 * 0.125;
            }
            let weights = QuantizedMatrix::new(
                "fixture.mlp.gate.weight",
                Geometry::linear(&[width, columns]).unwrap(),
                &weights,
            )?;
            let label = format!("launch-width-{width}");
            let original: Vec<_> = (0..rows + 1).collect();
            let case = Case {
                label: &label,
                weights: weights.view(),
                slots: &slots,
                correction: &correction,
                inputs: &inputs,
                tokens: 0..rows + 1,
                original: &original,
            };
            let output = case.check(&router, false)?;
            assert_eq!(output.saturations[0], width as u32);
            assert!(
                output.assignments[..WINNERS]
                    .iter()
                    .all(|route| route[1..3] == [0, 0])
            );
            assert_eq!(output.assignments[WINNERS - 1][0], (width - 2) as u32);
            assert!(output.counts_and_offsets[..width].contains(&0));
        }

        // A separate shape varies the selected slots and checks alone,
        // reordered and resumed slices with nonzero packed row offsets.
        let width = router.lanes[0].max(WINNERS) + 1;
        let slots: Vec<_> = (0..width)
            .map(|row| ExpertSlot {
                id: row as u32 * 7151 + 3,
                enabled: row % 9 != 5,
            })
            .collect();
        let correction = vec![0; width];
        let weights: Vec<f32> = (0..columns * width)
            .map(|cell| ((cell * 7 + cell / columns * 11) as i32 % 63 - 31) as f32 / 4.0)
            .collect();
        let weights = QuantizedMatrix::new(
            "fixture.mlp.gate.weight",
            Geometry::linear(&[width, columns]).unwrap(),
            &weights,
        )?;
        inputs.reverse();
        let original: Vec<_> = (0..inputs.len()).rev().collect();
        let check_slice = |label: &str, tokens: Range<usize>, repeat| {
            Case {
                label,
                weights: weights.view(),
                slots: &slots,
                correction: &correction,
                inputs: &inputs,
                original: &original[tokens.clone()],
                tokens,
            }
            .check(&router, repeat)
        };
        check_slice("alone", 1..2, false)?;
        for width in [router.lanes[1], router.lanes[4].div_ceil(WINNERS)] {
            for length in [width.saturating_sub(1), width, width + 1] {
                if length != 0 {
                    check_slice("dispatch-boundary", 1..1 + length, false)?;
                }
            }
        }
        check_slice("ragged-prefix", 0..rows - 1, false)?;
        check_slice("split-resume", rows - 1..rows + 1, false)?;
        check_slice("reordered-and-faults", 1..rows + 1, true)?;

        let cases = slots
            .iter()
            .map(|&slot| RoutedSlot {
                slot,
                projections: None,
            })
            .collect::<Vec<_>>();
        let mut setup = TransferCounts::default();
        let matrix = device.upload_measured(weights.view().blocks(), None, &mut setup)?;
        let packed = device.pack_inputs(
            &[inputs[0].as_slice()],
            columns,
            weights.view().group_width(),
            &mut Submission::default(),
        )?;
        let mut execution = Execution {
            fault: Fault::CancelBeforeScatter,
            ..Default::default()
        };
        let build = |execution: &mut Execution| {
            router.run(
                &packed,
                0..1,
                Projection {
                    matrix: &matrix,
                    first_row: 0,
                    rows: slots.len(),
                },
                &correction,
                &cases,
                execution,
            )
        };
        let before = meter.usage();
        assert!(matches!(
            build(&mut execution),
            Err(Error::Resource(Resource {
                cause: Cause::Cancelled,
                ..
            }))
        ));
        assert_eq!(execution.completed, [1, 1, 1, 1, 0]);
        assert_eq!(execution.stats.completion_waits, 1);
        assert!(matches!(
            build(&mut Execution::default()),
            Err(Error::Resource(Resource {
                cause: Cause::Cancelled,
                ..
            }))
        ));
        assert_eq!(meter.usage().live, before.live);
        Ok(())
    })
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Position {
    sequence: usize,
    absolute: u32,
    scored: bool,
}

#[cfg(test)]
struct PairCase<'a> {
    label: &'a str,
    router: ProjectionWeights<'a>,
    slots: &'a [RoutedSlot<'a>],
    bias: &'a [i32],
    inputs: &'a [Vec<i32>],
    tokens: Range<usize>,
    positions: &'a [Position],
}

#[cfg(test)]
#[derive(Debug, PartialEq, Eq)]
struct PairReference {
    route: Reference,
    projections: [Vec<[i32; 2]>; 2],
}

#[cfg(test)]
#[derive(Debug, PartialEq, Eq)]
struct ContinuedRow {
    position: Position,
    loss: Option<u64>,
    clamps: [u128; 4],
}

#[cfg(test)]
impl PairReference {
    fn continue_from(
        assignments: &[Assignment],
        order: &[u32],
        projections: [&[[i32; 2]]; 2],
        slots: &[RoutedSlot<'_>],
        positions: &[Position],
    ) -> Result<Vec<ContinuedRow>> {
        use nacre_scorer::{SaturationCounter, V, jobs::token_loss};

        let rows = projections[0].len() / assignments.len();
        let mut logits = vec![0; V];
        let (groups, remainder) = assignments.as_chunks::<WINNERS>();
        assert!(remainder.is_empty());
        assert_eq!(groups.len(), positions.len());
        groups
            .iter()
            .zip(positions)
            .enumerate()
            .map(|(row, (group, &position))| {
                let mut choices = Vec::new();
                let mut outputs = Vec::new();
                let mut clamps = [0; 4];
                let mut activation_clamps = SaturationCounter::default();
                for (rank, route) in group.iter().enumerate() {
                    let source = order[route[4] as usize] as usize;
                    assert_eq!(source, row * WINNERS + rank, "inverse assignment index");
                    let slot = route[0] as usize;
                    choices.push(RouterChoice {
                        row: slot,
                        slot: slots[slot].slot.id,
                        score: route[1],
                        weight: i64::from(route[2]),
                    });
                    let project =
                        |branch: usize| &projections[branch][source * rows..(source + 1) * rows];
                    let values = [project(0), project(1)]
                        .map(|values| values.iter().map(|value| value[0]).collect::<Vec<_>>());
                    for (branch, count) in clamps[..2].iter_mut().enumerate() {
                        *count += project(branch)
                            .iter()
                            .map(|value| value[1] as u128)
                            .sum::<u128>();
                    }
                    let activated =
                        routing::swiglu(&values[0], &values[1], &mut activation_clamps)?;
                    // Fixed host down/head fixtures take the first two channels.
                    // SwiGLU consumes the actual gate/up results, including zeros.
                    outputs.push(activated[..2].to_vec());
                }
                let mut combine_clamps = SaturationCounter::default();
                let mixed = routing::combine(&choices, &outputs, &[0; 2], &mut combine_clamps)?;
                clamps[2] = activation_clamps.count();
                clamps[3] = combine_clamps.count();
                let loss = if position.scored {
                    logits[..2].copy_from_slice(&mixed);
                    Some(token_loss(&logits, position.absolute % 2)?)
                } else {
                    None
                };
                Ok(ContinuedRow {
                    position,
                    loss,
                    clamps,
                })
            })
            .collect()
    }
}

#[cfg(test)]
impl PairCase<'_> {
    fn reference(&self) -> Result<PairReference> {
        let inputs = &self.inputs[self.tokens.clone()];
        let slots: Vec<_> = self.slots.iter().map(|slot| slot.slot).collect();
        let route = Reference::oracle(self.router, inputs, &slots, self.bias)?;
        let mut projections = [Vec::new(), Vec::new()];
        for (index, assignment) in route.assignments.iter().enumerate() {
            let [gate, up, _] = self.slots[assignment[0] as usize].projections.unwrap();
            let input = &inputs[index / WINNERS];
            for (output, weights) in projections.iter_mut().zip([gate, up]) {
                output.extend(projection_oracle(weights, input)?);
            }
        }
        Ok(PairReference { route, projections })
    }

    fn verify_cpu(&self, reference: &PairReference) -> Result<()> {
        use nacre_scorer::{GroupProjector, Projector};
        let inputs = &self.inputs[self.tokens.clone()];
        let mut offset = 0;
        for (index, route) in reference.route.assignments.iter().enumerate() {
            let [gate, up, _] = self.slots[route[0] as usize].projections.unwrap();
            for (branch, weights) in [gate, up].into_iter().enumerate() {
                let actual = GroupProjector.project(weights, &inputs[index / WINNERS])?;
                let expected = &reference.projections[branch][offset..offset + weights.rows];
                compare(
                    "CPU expert values",
                    &actual.values,
                    &expected.iter().map(|v| v[0]).collect::<Vec<_>>(),
                );
                assert_eq!(
                    actual.saturations,
                    expected.iter().map(|v| v[1] as u64).sum::<u64>()
                );
            }
            offset += gate.rows;
        }
        Ok(())
    }

    fn verify_trace(
        &self,
        expected: &PairReference,
        tiles: ExpertTiles,
        gathered: (&[i8], &[u32]),
        trace: [&[[u32; 4]]; 2],
    ) -> Result<()> {
        let order = &expected.route.order;
        let width = self.router.group_width();
        let columns = self.router.columns;
        let groups = columns / width;
        let mut codes = Vec::new();
        let mut scales = Vec::new();
        let mut seen = vec![false; order.len()];
        for &ordered in order {
            let ordered = ordered as usize;
            assert!(
                !std::mem::replace(&mut seen[ordered], true),
                "duplicate assignment {ordered}"
            );
            let input = &self.inputs[self.tokens.start + ordered / WINNERS];
            for group in input.chunks_exact(width) {
                let peak = group.iter().map(|v| v.unsigned_abs()).max().unwrap();
                scales.push(peak);
                for &value in group {
                    let code = if peak == 0 {
                        0
                    } else {
                        nacre_scorer::rn(127 * i128::from(value), u128::from(peak))? as i8
                    };
                    codes.push(code);
                }
            }
        }
        assert!(seen.into_iter().all(|present| present));
        compare("gathered codes", gathered.0, &codes);
        compare("gathered scales", gathered.1, &scales);

        let rows = expected.projections[0].len() / order.len();
        for (branch, actual) in trace.into_iter().enumerate() {
            let mut reference = Vec::new();
            for tile in order.chunks(tiles.rows() as usize) {
                let slots: Vec<_> = tile
                    .iter()
                    .map(|&index| expected.route.assignments[index as usize][0] as usize)
                    .collect();
                for row in 0..rows {
                    let mut passes = 0;
                    let mut nonzero = 0;
                    for segment in slots.chunk_by(|a, b| a == b) {
                        passes += 1;
                        let weights = self.slots[segment[0]].projections.unwrap()[branch];
                        for weight_segment in weights.row_segments(row)? {
                            nonzero +=
                                weight_segment.scales.iter().filter(|&&s| s != 0).count() as u32;
                        }
                    }
                    reference.push([tile.len() as u32, passes, passes * groups as u32, nonzero]);
                }
            }
            compare(
                "active tile row count, descriptor, scale and code passes",
                actual,
                &reference,
            );
            let sum = |field: usize| {
                actual
                    .iter()
                    .map(|item| u64::from(item[field]))
                    .sum::<u64>()
            };
            assert_eq!(sum(0), order.len() as u64 * rows as u64);
            if tiles.rows() == 1 {
                assert_eq!(sum(1), sum(0));
            }
            println!(
                "{} entry={} mode={tiles:?} active_output_rows={} descriptor_passes={} scale_group_passes={} nonzero_code_group_passes={}",
                self.label,
                EXPERT_ENTRIES[branch + 1],
                sum(0),
                sum(1),
                sum(2),
                sum(3)
            );
        }
        Ok(())
    }
}

#[cfg(test)]
/// The caller must pass an initialized shared buffer whose writer has drained.
unsafe fn inspect_shared<'a, T: Copy>(
    device: &Device,
    buffer: &'a Buffer<T>,
    instrumentation: &mut TransferCounts,
) -> Result<&'a [T]> {
    assert_eq!(
        buffer.object.storageMode(),
        objc2_metal::MTLStorageMode::Shared
    );
    let mut hold = device.reserve(
        Amounts::default()
            .with(
                ResourceKind::DownloadBytes,
                buffer.len as u128 * size_of::<T>() as u128,
            )
            .with(ResourceKind::DownloadCalls, 1),
        Phase::Forward,
    )?;
    // SAFETY: the caller establishes initialization and synchronization,
    // and the storage mode above permits host reads.
    unsafe { buffer.read_metered(instrumentation, &mut hold) }
}

#[cfg(test)]
fn measured_expert_buffer<T>(device: &Device, buffer: &Buffer<T>) -> u128 {
    // SAFETY: Darwin's getpagesize has no pointer arguments.
    let page = unsafe { getpagesize() } as usize;
    let bytes = buffer.len * size_of::<T>();
    let options = if buffer.object.storageMode() == objc2_metal::MTLStorageMode::Shared {
        MTLResourceOptions::StorageModeShared
    } else {
        MTLResourceOptions::StorageModePrivate
    };
    let heap = device
        .object
        .heapBufferSizeAndAlignWithLength_options(bytes, options);
    let held = heap.size.max(bytes.div_ceil(page) * page);
    assert!((bytes..=held).contains(&buffer.object.allocatedSize()));
    held as u128
}

#[cfg(test)]
#[derive(Clone, Copy, PartialEq, Eq)]
enum ExpertTrial {
    Exact,
    Timed,
    Cancel,
}

#[cfg(test)]
impl PairCase<'_> {
    fn check(
        &self,
        router: &Router<'_>,
        experts: &Experts<'_>,
        trial: ExpertTrial,
    ) -> Result<PairReference> {
        use ResourceKind::*;
        use nacre_scorer::allowance::strict_attempt;
        use nacre_scorer::weights::{FallbackCounts, count_fallbacks};

        let device = router.device;
        let (meter, placement) = device.account.as_ref().unwrap();
        let expected = self.reference()?;
        self.verify_cpu(&expected)?;
        let expected_continuation = PairReference::continue_from(
            &expected.route.assignments,
            &expected.route.order,
            expected.projections.each_ref().map(Vec::as_slice),
            self.slots,
            self.positions,
        )?;
        let grouping = [self.router.columns, self.router.group_width()];
        let setup = std::time::Instant::now();
        let mut atlas_copies = TransferCounts::default();
        let weights = ExpertWeights::prepare(device, self.slots, grouping, &mut atlas_copies)?;
        let block_count: usize = self
            .slots
            .iter()
            .filter(|slot| slot.slot.enabled)
            .map(|slot| {
                let [gate, up, _] = slot.projections.unwrap();
                gate.blocks().len() + up.blocks().len()
            })
            .sum();
        assert_eq!(atlas_copies.uploads, 1 + 2 * block_count);
        assert_eq!(atlas_copies.readbacks, 0);
        assert_eq!(
            atlas_copies.upload_bytes,
            weights.atlas.codes.len
                + weights.atlas.scales.len * size_of::<u32>()
                + self.slots.len() * size_of::<[ExpertView; 2]>()
        );
        let atlas_ns = setup.elapsed().as_nanos();
        let mut copies = TransferCounts::default();
        let matrix = device.upload_measured(self.router.blocks(), None, &mut copies)?;
        let pack = std::time::Instant::now();
        let raw: Vec<_> = self.inputs.iter().map(Vec::as_slice).collect();
        let mut packing = Submission::default();
        let packed = device.pack_inputs(&raw, grouping[0], grouping[1], &mut packing)?;
        assert_eq!(packing.submissions, 1);
        assert_eq!(packing.completion_waits, 1);
        assert!(packing.gpu_ns.is_some_and(|ns| ns > 0));
        assert_eq!(packing.transfers.readbacks, 0);
        println!(
            "{} placement={placement:?} atlas_ns={atlas_ns} atlas_copies={atlas_copies:?} router_weights={copies:?} packing_count=1 pack_wall_ns={} pack_gpu_ns={:?} packing_copies={:?}",
            self.label,
            pack.elapsed().as_nanos(),
            packing.gpu_ns,
            packing.transfers
        );
        let projection = Projection {
            matrix: &matrix,
            first_row: self.router.first_row,
            rows: self.router.rows,
        };
        let build = |route: &mut Execution| {
            router.run(
                &packed,
                self.tokens.clone(),
                projection,
                self.bias,
                self.slots,
                route,
            )
        };
        let mut private_route = Execution::default();
        let private_plan = build(&mut private_route)?;
        let mut warm = ExpertExecution::default();
        experts.run(&private_plan, &weights, ExpertTiles::Grouped, &mut warm)?;
        assert_eq!(private_route.completed, [1; ENTRIES.len()]);
        assert_eq!(warm.completed, [1; 3]);
        assert_eq!(warm.stats.transfers, TransferCounts::default());
        assert_eq!(warm.instrumentation, TransferCounts::default());
        assert_eq!(private_route.stats.transfers.readbacks, 0);
        assert_eq!(private_route.instrumentation, TransferCounts::default());
        assert!(warm.intervals.iter().all(|&interval| interval > 0));

        drop(private_plan);
        let mut route = Execution::default();
        let (plan, scratch) = autoreleasepool(|_| {
            router.build(
                &packed,
                self.tokens.clone(),
                projection,
                self.bias,
                self.slots,
                &mut route,
                true,
            )
        })?;
        drop(scratch);
        assert_eq!(route.completed, [1; ENTRIES.len()]);
        assert_eq!(route.instrumentation.readbacks, 0);
        assert_eq!(route.instrumentation.uploads, 6);
        let base_params = ExpertParams {
            assignments: plan.params.assignments,
            rows: weights.rows,
            columns: grouping[0] as u32,
            group_shift: grouping[1].trailing_zeros(),
            first_token: plan.first_token,
            tile_rows: ExpertTiles::Grouped.rows(),
            trace: 0,
            slots: plan.params.slots,
        };
        let project = |tiles, execution: &mut ExpertExecution| {
            strict_attempt(meter.cancellation(), Phase::Forward, *placement, || {
                autoreleasepool(|_| experts.project(&plan, &weights, tiles, execution))
            })
        };
        let verify = |pair: &ExpertPair, audit: &ExpertAudit, tiles, run: &mut ExpertExecution| {
            // SAFETY: both shared branches were poisoned before encoding,
            // and the pair is available only after both commands completed.
            let (gate, up) = unsafe {
                (
                    inspect_shared(device, &pair.gate, &mut run.instrumentation)?,
                    inspect_shared(device, &pair.up, &mut run.instrumentation)?,
                )
            };
            compare(
                "gate value and clamp, source order",
                gate,
                &expected.projections[0],
            );
            compare(
                "up value and clamp, source order",
                up,
                &expected.projections[1],
            );
            let transfer_bytes = size_of_val(gate) + size_of_val(up);
            let mut route_copies = TransferCounts::default();
            // SAFETY: the audit router poisoned every shared plan buffer
            // and returned only after the stable scatter completed.
            let (assignments, order, lengths, clamps) = unsafe {
                (
                    inspect_shared(device, &plan.assignments, &mut route_copies)?,
                    inspect_shared(device, &plan.order, &mut route_copies)?,
                    inspect_shared(device, &plan.counts_and_offsets, &mut route_copies)?,
                    inspect_shared(device, &plan.saturations, &mut route_copies)?,
                )
            };
            compare(
                "resident stable bucket lengths and offsets",
                lengths,
                &expected.route.counts_and_offsets,
            );
            compare(
                "resident assignment and inverse indices",
                assignments,
                &expected.route.assignments,
            );
            compare("resident bucket order", order, &expected.route.order);
            compare(
                "resident router clamps",
                clamps,
                &expected.route.saturations,
            );
            assert_eq!(route_copies.readbacks, 4);
            assert_eq!(
                route_copies.readback_bytes,
                size_of_val(assignments)
                    + size_of_val(order)
                    + size_of_val(lengths)
                    + size_of_val(clamps)
            );
            let host = std::time::Instant::now();
            let continuation = PairReference::continue_from(
                assignments,
                order,
                [gate, up],
                self.slots,
                self.positions,
            )?;
            compare(
                "ordered positions, mask, loss and clamp totals",
                &continuation,
                &expected_continuation,
            );
            let totals = |rows: &[ContinuedRow]| {
                let mut totals = std::collections::BTreeMap::new();
                for row in rows {
                    *totals.entry(row.position.sequence).or_insert(0u128) +=
                        u128::from(row.loss.unwrap_or(0));
                }
                totals
            };
            let ordered_totals = totals(&continuation);
            assert_eq!(ordered_totals, totals(&expected_continuation));
            let host_ns = host.elapsed().as_nanos();
            let digest = gate
                .iter()
                .chain(up)
                .flatten()
                .fold(expected.route.digest(), |hash, &v| {
                    hash.rotate_left(9).wrapping_add(u64::from(v as u32))
                });
            assert_eq!(run.stats.transfers, TransferCounts::default());
            assert_eq!((run.stats.submissions, run.stats.completion_waits), (2, 2));
            assert_eq!(run.stats.failed_completions, 0);
            assert_eq!(run.submitted, [1; 3]);
            assert_eq!(run.completed, [1; 3]);
            assert!(run.intervals.iter().all(|&interval| interval > 0));
            let mut total_bytes = transfer_bytes;
            if run.trace {
                // SAFETY: trace mode poisons these four shared buffers
                // and all potentially writing commands have completed.
                let (codes, scales, gate_trace, up_trace) = unsafe {
                    (
                        inspect_shared(device, &audit.gathered.codes, &mut run.instrumentation)?,
                        inspect_shared(device, &audit.gathered.scales, &mut run.instrumentation)?,
                        inspect_shared(device, &audit.trace[0], &mut run.instrumentation)?,
                        inspect_shared(device, &audit.trace[1], &mut run.instrumentation)?,
                    )
                };
                total_bytes += size_of_val(codes)
                    + size_of_val(scales)
                    + size_of_val(gate_trace)
                    + size_of_val(up_trace);
                self.verify_trace(&expected, tiles, (codes, scales), [gate_trace, up_trace])?;
                println!(
                    "{} buckets={:?} zero_weight_assignments={}",
                    self.label,
                    &lengths[..self.slots.len()],
                    assignments.iter().filter(|a| a[2] == 0).count()
                );
            }
            assert_eq!(run.instrumentation.readback_bytes, total_bytes);
            assert_eq!(run.instrumentation.readbacks, if run.trace { 6 } else { 2 });
            assert_eq!(run.instrumentation.uploads, run.instrumentation.readbacks);
            assert_eq!(run.instrumentation.upload_bytes, total_bytes);
            println!(
                "{} mode={tiles:?} trace={} shape={}x{}x{} launches={:?} gpu_ns={:?} allocation_ns={} poison_ns={} submit_wait_wall_ns={:?} useful_dot_work={} digest={digest:016x} instrumentation={:?} route_instrumentation={route_copies:?} output_readback_bytes={transfer_bytes} host_continuation_ns={host_ns} sequence_totals={ordered_totals:?}",
                self.label,
                run.trace,
                plan.params.assignments,
                weights.rows,
                grouping[0],
                run.completed,
                run.intervals,
                run.allocation_ns,
                run.poison_ns,
                run.submit_ns,
                u128::from(plan.params.assignments)
                    * u128::from(weights.rows)
                    * grouping[0] as u128
                    * 2,
                run.instrumentation
            );
            Ok::<_, Error>(route_copies)
        };

        // Refuse an independent slot slice before either branch can launch.
        if trial == ExpertTrial::Timed {
            let duplicate: Vec<_> = self
                .slots
                .iter()
                .map(|slot| RoutedSlot {
                    slot: slot.slot,
                    projections: slot.projections,
                })
                .collect();
            let invalid = router.run(
                &packed,
                self.tokens.clone(),
                projection,
                self.bias,
                &duplicate,
                &mut Execution::default(),
            )?;
            let mut run = ExpertExecution::default();
            assert!(matches!(
                experts.run(&invalid, &weights, ExpertTiles::Grouped, &mut run),
                Err(Error::Resource(Resource {
                    cause: Cause::StaleBinding,
                    ..
                }))
            ));
            assert_eq!(run.stats.submissions, 0);
        }
        let work = base_params.work(experts.lanes);
        let faults: &[_] = match trial {
            ExpertTrial::Exact => &[],
            ExpertTrial::Timed => &[ExpertFault::BeforeUp, ExpertFault::UpCompletion],
            ExpertTrial::Cancel => &[ExpertFault::CancelBeforeUp],
        };
        for &fault in faults {
            let mut run = ExpertExecution {
                capture: true,
                trace: true,
                fault,
                ..Default::default()
            };
            let before = meter.usage();
            let error = project(ExpertTiles::Grouped, &mut run)
                .err()
                .expect("failed pair was published");
            let completion = fault == ExpertFault::UpCompletion;
            let cancellation = fault == ExpertFault::CancelBeforeUp;
            assert!(
                matches!(error, Error::Resource(Resource { cause, phase, .. })
                if (cause, phase) == if cancellation { (Cause::Cancelled, Phase::Forward) }
                    else if completion { (Cause::Device, Phase::Completion) }
                    else { (Cause::Device, Phase::Forward) })
            );
            assert_eq!(run.completed, [1, 1, 0]);
            assert_eq!(run.submitted, [1, 1, usize::from(completion)]);
            assert_eq!(run.stats.submissions, 1 + usize::from(completion));
            assert_eq!(run.stats.completion_waits, run.stats.submissions);
            assert_eq!(run.stats.failed_completions, usize::from(completion));
            assert_eq!(run.instrumentation.readbacks, 0);
            assert_eq!(run.instrumentation.uploads, 6);
            assert!(run.intervals[0] > 0);
            let after = meter.usage();
            assert_eq!(after.live, before.live);
            assert_eq!(after.held, before.held);
            assert_eq!(
                after.attempted.get(Work) - before.attempted.get(Work),
                work[0] + work[1] + u128::from(completion) * work[2]
            );
            assert_eq!(
                after.completed.get(Work) - before.completed.get(Work),
                work[0] + work[1]
            );
            assert_eq!(
                after.failed.get(Work) - before.failed.get(Work),
                u128::from(completion) * work[2]
            );
            assert_eq!(
                after.failed.get(Waits) - before.failed.get(Waits),
                u128::from(completion)
            );
            assert_eq!(
                after.failed.get(Submissions) - before.failed.get(Submissions),
                u128::from(fault == ExpertFault::BeforeUp)
            );
            println!(
                "{} fault={fault:?} error={error:?} completed={:?} intervals={:?}",
                self.label, run.completed, run.intervals
            );
            if cancellation {
                let mut stopped = ExpertExecution::default();
                assert!(matches!(
                    project(ExpertTiles::Grouped, &mut stopped),
                    Err(Error::Resource(Resource {
                        cause: Cause::Cancelled,
                        ..
                    }))
                ));
                assert_eq!(stopped.submitted, [0; 3]);
                return Ok(expected);
            }

            // Explicit permissive replay of this isolated boundary. Recompute
            // from the original rows and immutable weights under CPU allowance.
            let replay_work = u128::from(base_params.assignments)
                * u128::from(weights.rows)
                * grouping[0] as u128
                * 2
                + plan.params.work(grouping[0], [1; 5]).iter().sum::<u128>();
            let mut hold = meter.reserve(
                Amounts::default().with(Work, replay_work),
                Phase::Replay,
                Placement::Cpu,
            )?;
            let attempt = hold.issue(DeviceCall::Work(replay_work))?;
            let replay = self.reference();
            attempt.finish(if replay.is_ok() {
                Outcome::Completed
            } else {
                Outcome::Failed
            });
            assert_eq!(replay?, expected);
            println!(
                "{} permissive CPU boundary replay reason={error:?} work={replay_work} real_device_work=0",
                self.label
            );
            let mut retry = ExpertExecution {
                capture: true,
                ..Default::default()
            };
            let (pair, audit) = project(ExpertTiles::Grouped, &mut retry)?;
            verify(&pair, &audit, ExpertTiles::Grouped, &mut retry)?;
        }

        if trial == ExpertTrial::Timed {
            let tiles = ExpertTiles::Grouped;
            let mut probe = ExpertExecution {
                capture: true,
                ..Default::default()
            };
            let (pair, audit) = project(tiles, &mut probe)?;
            let device_bytes = measured_expert_buffer(device, &pair.gate)
                + measured_expert_buffer(device, &pair.up)
                + measured_expert_buffer(device, &audit.gathered.codes)
                + measured_expert_buffer(device, &audit.gathered.scales)
                + audit
                    .trace
                    .iter()
                    .map(|b| measured_expert_buffer(device, b))
                    .sum::<u128>();
            let host_bytes = if device.object.hasUnifiedMemory() {
                device_bytes
            } else {
                measured_expert_buffer(device, &pair.gate)
                    + measured_expert_buffer(device, &pair.up)
            };
            verify(&pair, &audit, tiles, &mut probe)?;
            for (resource, demand) in [
                (DownloadCalls, 1),
                (
                    DownloadBytes,
                    pair.gate.len as u128 * size_of::<[i32; 2]>() as u128,
                ),
            ] {
                for available in [demand - 1, demand, demand + 1] {
                    let before = meter.usage();
                    let other = meter.reserve(
                        Amounts::default().with(resource, meter.remaining(resource) - available),
                        Phase::Forward,
                        *placement,
                    )?;
                    let mut transfers = TransferCounts::default();
                    // SAFETY: the initialized gate buffer is shared and the
                    // checked pair completion drained all writes.
                    let read = unsafe { inspect_shared(device, &pair.gate, &mut transfers) };
                    if available < demand {
                        assert!(matches!(read, Err(Error::Resource(Resource {
                            kind, cause: Cause::Limit, ..
                        })) if kind == resource));
                        assert_eq!(meter.usage().attempted, before.attempted);
                        assert_eq!(transfers, TransferCounts::default());
                    } else {
                        compare("readback admission gate", read?, &expected.projections[0]);
                        assert_eq!(transfers.readbacks, 1);
                        assert_eq!(
                            meter.usage().completed.get(resource) - before.completed.get(resource),
                            demand
                        );
                    }
                    drop(other);
                    assert_eq!(meter.usage().held, before.held);
                    println!(
                        "{} instrumentation_resource={resource:?} measured={demand} available={available} admitted={}",
                        self.label,
                        available >= demand
                    );
                }
            }
            drop((pair, audit));
            for (resource, demand) in [
                (DeviceBytes, device_bytes),
                (ScratchBytes, device_bytes),
                (HostBytes, host_bytes),
                (Work, work.iter().sum()),
                (Submissions, 2),
                (Waits, 2),
                (UploadCalls, probe.instrumentation.uploads as u128),
                (UploadBytes, probe.instrumentation.upload_bytes as u128),
            ] {
                for available in [0, demand - 1, demand, demand + 1] {
                    let before = meter.usage();
                    let other = meter.reserve(
                        Amounts::default().with(resource, meter.remaining(resource) - available),
                        Phase::Forward,
                        *placement,
                    )?;
                    let mut run = ExpertExecution {
                        capture: true,
                        ..Default::default()
                    };
                    let result = project(tiles, &mut run);
                    if available < demand {
                        assert!(matches!(result, Err(Error::Resource(Resource {
                            kind, cause: Cause::Limit, ..
                        })) if kind == resource));
                        assert_eq!(run.stats.submissions, 0);
                        assert_eq!(
                            meter.usage().attempted.get(Work),
                            before.attempted.get(Work)
                        );
                        assert!(
                            meter.usage().attempted.get(resource) - before.attempted.get(resource)
                                <= available
                        );
                    } else {
                        let (pair, audit) = result?;
                        verify(&pair, &audit, tiles, &mut run)?;
                    }
                    drop(other);
                    assert_eq!(meter.usage().live, before.live);
                    assert_eq!(meter.usage().held, before.held);
                    println!(
                        "{} resource={resource:?} measured={demand} available={available} admitted={}",
                        self.label,
                        available >= demand
                    );
                }
            }

            // The uploaded atlas is measured separately from Forward scratch.
            for (resource, demand) in [
                (UploadCalls, atlas_copies.uploads as u128),
                (UploadBytes, atlas_copies.upload_bytes as u128),
            ] {
                for available in [demand - 1, demand, demand + 1] {
                    let before = meter.usage();
                    let other = meter.reserve(
                        Amounts::default().with(resource, meter.remaining(resource) - available),
                        Phase::Setup,
                        *placement,
                    )?;
                    let mut transfers = TransferCounts::default();
                    let result =
                        ExpertWeights::prepare(device, self.slots, grouping, &mut transfers);
                    drop(other);
                    if available < demand {
                        let Err(Error::Resource(refusal)) = result else {
                            panic!(
                                "expected a setup resource refusal for {resource:?}: {:?}",
                                result.err()
                            );
                        };
                        assert_eq!(
                            refusal,
                            Resource {
                                kind: resource,
                                phase: Phase::Setup,
                                placement: *placement,
                                cause: Cause::Limit,
                                requested: demand,
                                available,
                                used: before.attempted.get(resource),
                            }
                        );
                        assert_eq!(transfers, TransferCounts::default());
                        assert_eq!(meter.usage().attempted, before.attempted);
                        println!("{} setup_refusal={refusal:?}", self.label);
                    } else {
                        let rebuilt = result?;
                        assert_eq!(transfers, atlas_copies);
                        let after = meter.usage();
                        for (kind, copied) in [
                            (UploadCalls, transfers.uploads as u128),
                            (UploadBytes, transfers.upload_bytes as u128),
                        ] {
                            assert_eq!(
                                after.attempted.get(kind) - before.attempted.get(kind),
                                copied
                            );
                            assert_eq!(
                                after.completed.get(kind) - before.completed.get(kind),
                                copied
                            );
                        }
                        let mut run = ExpertExecution {
                            capture: true,
                            ..Default::default()
                        };
                        let (pair, audit) =
                            autoreleasepool(|_| experts.project(&plan, &rebuilt, tiles, &mut run))?;
                        verify(&pair, &audit, tiles, &mut run)?;
                    }
                    assert_eq!(meter.usage().live, before.live);
                    assert_eq!(meter.usage().held, before.held);
                    println!(
                        "{} setup_resource={resource:?} measured={demand} available={available} admitted={}",
                        self.label,
                        available >= demand
                    );
                }
            }
        }

        let mut samples = [Vec::new(), Vec::new()];
        for repeat in 0..if trial == ExpertTrial::Timed { 4 } else { 1 } {
            for offset in 0..samples.len() {
                let index = (repeat + offset) % samples.len();
                let tiles = [ExpertTiles::Single, ExpertTiles::Grouped][index];
                let mut run = ExpertExecution {
                    capture: true,
                    trace: repeat == 0,
                    ..Default::default()
                };
                let params = ExpertParams {
                    tile_rows: tiles.rows(),
                    ..base_params
                };
                let work: u128 = params.work(experts.lanes).into_iter().sum();
                let before = meter.usage();
                let start = std::time::Instant::now();
                let (result, fallbacks) = count_fallbacks(|| project(tiles, &mut run));
                let (pair, audit) = result?;
                assert_eq!(fallbacks, FallbackCounts::default());
                let synchronized = start.elapsed().as_nanos();
                let route_reads = verify(&pair, &audit, tiles, &mut run)?;
                let verified = start.elapsed().as_nanos();
                let after = meter.usage();
                assert_eq!(after.completed.get(Work) - before.completed.get(Work), work);
                for (kind, expected) in [
                    (Submissions, 2),
                    (Waits, 2),
                    (UploadCalls, run.instrumentation.uploads as u128),
                    (UploadBytes, run.instrumentation.upload_bytes as u128),
                    (
                        DownloadCalls,
                        (run.instrumentation.readbacks + route_reads.readbacks) as u128,
                    ),
                    (
                        DownloadBytes,
                        (run.instrumentation.readback_bytes + route_reads.readback_bytes) as u128,
                    ),
                ] {
                    assert_eq!(
                        after.attempted.get(kind) - before.attempted.get(kind),
                        expected
                    );
                    assert_eq!(
                        after.completed.get(kind) - before.completed.get(kind),
                        expected
                    );
                    assert_eq!(after.failed.get(kind), before.failed.get(kind));
                }
                if !run.trace {
                    samples[index].push((
                        run.intervals.iter().sum::<u64>(),
                        synchronized,
                        verified,
                    ));
                }
                println!(
                    "{} entries={EXPERT_ENTRIES:?} variant={tiles:?} trial={repeat} synchronized_ns={synchronized} verified_ns={verified} issued_work={work} fallback={fallbacks:?}",
                    self.label
                );
            }
        }
        if trial == ExpertTrial::Timed {
            for (mode, raw) in [ExpertTiles::Single, ExpertTiles::Grouped]
                .into_iter()
                .zip(samples)
            {
                let mut gpu: Vec<_> = raw.iter().map(|r| r.0).collect();
                let mut wall: Vec<_> = raw.iter().map(|r| r.2).collect();
                gpu.sort_unstable();
                wall.sort_unstable();
                println!(
                    "{} variant={mode:?} raw_gpu_sync_verified_ns={raw:?} gpu_median={} gpu_worst={} verified_median={} verified_worst={}",
                    self.label,
                    gpu[gpu.len() / 2],
                    gpu.last().unwrap(),
                    wall[wall.len() / 2],
                    wall.last().unwrap(),
                );
            }
        }
        Ok(expected)
    }
}

#[cfg(test)]
fn expert_snapshot_cases(
    mut check: impl FnMut(&PairCase<'_>, [ProjectionWeights<'_>; 3]) -> Result<PairReference>,
) -> Result<()> {
    use nacre_model::{Block, Config, FeedForward, Profile};
    use nacre_scorer::{QuantizedMatrix, weights::quantize_vector};
    use nacre_store::{Geometry, StructuralChange};

    let root = RouterFixtureRoot::new("n70mn");
    for config in [Config::nacre_tiny(), Config::nacre()] {
        let directory = root.0.join(if config.profile == Profile::NacreTiny {
            "tiny"
        } else {
            "launch"
        });
        std::fs::create_dir(&directory).unwrap();
        let store = Store::open(&directory).unwrap();
        let layer = config
            .layers
            .iter()
            .position(|layer| matches!(&layer.feed_forward, FeedForward::Moe { .. }))
            .unwrap();
        let prefix = format!("layers.{layer}.mlp");
        let router = format!("{prefix}.gate.weight");
        let bias_name = format!("{prefix}.gate.e_score_correction_bias");
        let expert_name = |id, branch: &str| format!("{prefix}.experts.{id}.{branch}_proj.weight");
        let hot_gate = expert_name(0, "gate");
        let hot_up = expert_name(0, "up");
        let other_gate = expert_name(1, "gate");
        let other_up = expert_name(1, "up");
        let hot_down = expert_name(0, "down");
        let shared_names = ["gate", "up", "down"]
            .map(|branch| format!("{prefix}.shared_experts.{branch}_proj.weight"));
        let columns = config.layers[layer].h;
        let FeedForward::Moe { width, .. } = config.layers[layer].feed_forward else {
            unreachable!()
        };
        let build = |store: &Store, cfg, edited: bool| {
            let manifest = Manifest::build(cfg, |spec, geometry, chunk| {
                let count = geometry.chunk_elements(chunk)?;
                if chunk != 0
                    || ![
                        &router,
                        &bias_name,
                        &hot_gate,
                        &hot_up,
                        &other_gate,
                        &other_up,
                        &hot_down,
                        &shared_names[0],
                        &shared_names[1],
                        &shared_names[2],
                    ]
                    .contains(&&spec.name)
                {
                    return nacre_store::zero_hash(count);
                }
                let mut field = vec![0u8; count * 4];
                let words = field.as_chunks_mut::<4>().0;
                if spec.name == bias_name {
                    words[0] = 4.0f32.to_le_bytes();
                } else {
                    let down = spec.name.ends_with("down_proj.weight");
                    let stride = if down { width } else { columns };
                    for (row, group) in words.chunks_exact_mut(stride).enumerate() {
                        group[0] = if spec.name == hot_gate && row == 0 && edited {
                            -1.25
                        } else {
                            1.25f32
                        }
                        .to_le_bytes();
                        group[1] = ((row % 13) as f32 * 0.125 - 0.5).to_le_bytes();
                        if stride > 64 {
                            group[64] = (if spec.name == hot_up || spec.name == other_up {
                                -0.75f32
                            } else {
                                0.625
                            })
                            .to_le_bytes();
                        }
                    }
                }
                store.put_field(&field)
            })
            .unwrap();
            store.put_manifest(&manifest).unwrap();
            manifest
        };
        let original = build(&store, config.clone(), false);
        let edited = build(&store, config.clone(), true);
        let grown_cfg = nacre_store::transition(
            &config,
            StructuralChange::Allocate(Block::Main(layer), 65_537),
        )
        .unwrap();
        let grown = build(&store, grown_cfg, false);
        for name in [&hot_up, &other_gate, &other_up] {
            assert_eq!(
                original.tensor(name).unwrap().chunks(),
                edited.tensor(name).unwrap().chunks()
            );
            assert_eq!(
                original.tensor(name).unwrap().chunks(),
                grown.tensor(name).unwrap().chunks()
            );
        }
        let read = |store: &Store, manifest: &Manifest, name: &str| {
            let field = manifest.tensor(name).unwrap();
            store
                .read_field(
                    field.chunks()[0],
                    field.geometry().chunk_elements(0).unwrap(),
                )
                .unwrap()
        };
        let mut examine = |label: &str, store: &Store, manifest: &Manifest| {
            let start = std::time::Instant::now();
            let manifest = store.read_manifest(manifest.model_hash()).unwrap();
            let FeedForward::Moe { slots, width, .. } =
                &manifest.config().layers[layer].feed_forward
            else {
                panic!("expected routed fixture layer");
            };
            let fixture_rows = (*width).min(32);
            let bias = read(store, &manifest, &bias_name);
            let route_field = read(store, &manifest, &router);
            let fields: Vec<_> = slots
                .iter()
                .map(|slot| {
                    ["gate", "up", "down"].map(|branch| {
                        let name = expert_name(slot.id, branch);
                        let field = read(store, &manifest, &name);
                        (name, field)
                    })
                })
                .collect();
            let shared = shared_names
                .each_ref()
                .map(|name| read(store, &manifest, name));
            let cold = start.elapsed();
            let start = std::time::Instant::now();
            let matrix = |name: &str, rows, source_columns, used_columns, field: &[u8]| {
                let mut values = vec![0.0; rows * used_columns];
                for (destination, source) in values
                    .chunks_exact_mut(used_columns)
                    .zip(field.as_chunks::<4>().0.chunks_exact(source_columns))
                {
                    for (value, word) in destination.iter_mut().zip(source) {
                        *value = f32::from_le_bytes(*word);
                    }
                }
                QuantizedMatrix::with_profile(
                    config.profile,
                    name,
                    Geometry::linear(&[rows, used_columns]).unwrap(),
                    &values,
                )
            };
            let router = matrix(&router, slots.len(), columns, columns, &route_field)?;
            let bias: Vec<_> = bias
                .as_chunks::<4>()
                .0
                .iter()
                .map(|word| u32::from_le_bytes(*word))
                .collect();
            let correction = quantize_vector(&bias)?
                .iter()
                .map(|group| group.read())
                .collect::<Result<Vec<_>>>()?;
            let triplet = |[(gate, g), (up, u), (down, d)]: [(&String, &[u8]); 3]| {
                Ok([
                    matrix(gate, fixture_rows, columns, columns, g)?,
                    matrix(up, fixture_rows, columns, columns, u)?,
                    matrix(down, columns, *width, fixture_rows, d)?,
                ])
            };
            let weights = fields
                .iter()
                .map(|field| {
                    triplet(
                        field
                            .each_ref()
                            .map(|(name, bytes)| (name, bytes.as_slice())),
                    )
                })
                .collect::<Result<Vec<_>>>()?;
            let base = triplet(std::array::from_fn(|i| {
                (&shared_names[i], shared[i].as_slice())
            }))?;
            let mappings: Vec<_> = slots
                .iter()
                .zip(&weights)
                .map(|(&slot, weights)| RoutedSlot {
                    slot,
                    projections: slot
                        .enabled
                        .then(|| weights.each_ref().map(QuantizedMatrix::view)),
                })
                .collect();
            let inputs: Vec<_> = (1..=5)
                .map(|i| {
                    let mut input = vec![0; columns];
                    input[..2].copy_from_slice(&[i * A / 4, A / 2]);
                    if columns > 64 {
                        input[64] = -A / 4;
                    }
                    input
                })
                .collect();
            let positions = expert_positions(inputs.len());
            println!(
                "expert_{:?}_{label} authenticated_model={:?} cold_read={cold:?} weight_pack={:?}",
                config.profile,
                manifest.model_hash(),
                start.elapsed()
            );
            check(
                &PairCase {
                    label,
                    router: router.view(),
                    slots: &mappings,
                    bias: &correction,
                    inputs: &inputs,
                    tokens: 0..inputs.len(),
                    positions: &positions,
                },
                base.each_ref().map(QuantizedMatrix::view),
            )
        };
        let before = examine("original", &store, &original)?;
        check_fixture_patch(&store, &original, &edited, 0, |_| Ok(()))?;
        let after = examine("one-expert-group-patch", &store, &edited)?;
        assert_eq!(before.route, after.route);
        assert_ne!(before.projections[0][0], after.projections[0][0]);
        assert_eq!(before.projections[1], after.projections[1]);
        let rows_per_expert = before.projections[0].len() / before.route.assignments.len();
        for (index, route) in before.route.assignments.iter().enumerate() {
            let offset = index * rows_per_expert;
            if route[0] != 0 {
                assert_eq!(before.projections[0][offset], after.projections[0][offset]);
            }
            compare(
                "unchanged expert rows",
                &after.projections[0][offset + 1..offset + rows_per_expert],
                &before.projections[0][offset + 1..offset + rows_per_expert],
            );
        }
        println!(
            "expert_{:?}_first_gate_patch {:?} -> {:?}",
            config.profile, before.projections[0][0], after.projections[0][0]
        );
        check_fixture_patch(&store, &edited, &original, 1, |_| Ok(()))?;
        assert_eq!(examine("rollback", &store, &original)?, before);
        drop(store);
        let store = Store::open(&directory).unwrap();
        assert_eq!(examine("cold-reopen", &store, &original)?, before);
        check_fixture_patch(&store, &original, &grown, 2, |_| Ok(()))?;
        let expanded = examine("slot-growth-reused-fields", &store, &grown)?;
        assert_eq!(expanded.route.assignments, before.route.assignments);
        assert_eq!(expanded.route.order, before.route.order);
        assert_eq!(expanded.projections, before.projections);
        assert_eq!(
            read(&store, &grown, &hot_gate),
            read(&store, &original, &hot_gate)
        );
    }
    Ok(())
}

#[cfg(test)]
fn expert_positions(len: usize) -> Vec<Position> {
    (0..len)
        .map(|row| Position {
            sequence: row % 3,
            absolute: 2 + (row / 3) as u32,
            scored: row != 0 && row % 4 != 2,
        })
        .collect()
}

#[cfg(test)]
fn synthetic_expert_case(
    geometry: nacre_store::Geometry,
    rows: Range<usize>,
    ragged: bool,
    mut check: impl FnMut(&PairCase<'_>) -> Result<PairReference>,
) -> Result<()> {
    use nacre_scorer::QuantizedMatrix;
    use nacre_store::Geometry;

    let [height, columns] = <[usize; 2]>::try_from(geometry.shape()).unwrap();
    let mut hot = vec![0.0; height * columns];
    let mut cold = hot.clone();
    for (row, (a, b)) in hot
        .chunks_exact_mut(columns)
        .zip(cold.chunks_exact_mut(columns))
        .enumerate()
    {
        a[0] = if row % 2 == 0 { 16.0 } else { -16.0 };
        b[0] = -a[0];
        for g in (64..columns).step_by(64) {
            a[g] = (row % 7) as f32 * 0.125;
            b[g + 1] = -(row as f32 % 5.0) * 0.125;
        }
    }
    let gate = QuantizedMatrix::new("fixture.gate_proj.weight", geometry.clone(), &hot)?;
    let up = QuantizedMatrix::new(
        "fixture.up_proj.weight",
        Geometry::linear(&[height, columns]).unwrap(),
        &cold,
    )?;
    let mut gate = gate.view();
    let mut up = up.view();
    for view in [&mut gate, &mut up] {
        view.first_row = rows.start;
        view.rows = rows.len();
    }
    let slots: Vec<_> = (0..13)
        .map(|slot| RoutedSlot {
            slot: ExpertSlot {
                id: slot * 101 + 7,
                enabled: slot != 3 && slot != 9,
            },
            projections: (slot != 3 && slot != 9).then_some(if slot % 2 == 0 {
                [gate, up, gate]
            } else {
                [up, gate, up]
            }),
        })
        .collect();
    let mut router_weights = vec![0.0; columns * slots.len()];
    let bias = vec![0; slots.len()];
    for (slot, weights) in router_weights.chunks_exact_mut(columns).enumerate() {
        weights[0] = if slot == 0 { 16.0 } else { -16.0 };
        if columns > 64 && ragged {
            weights[64] = (slot as f32 - 6.0) * 0.25;
        }
    }
    let router = QuantizedMatrix::new(
        "fixture.router.weight",
        Geometry::linear(&[slots.len(), columns]).unwrap(),
        &router_weights,
    )?;
    let inputs: Vec<_> = (0..6)
        .map(|row| {
            let mut input = vec![0; columns];
            input[0] = if ragged && row % 2 != 0 {
                -ACTIVATION_MAX
            } else {
                ACTIVATION_MAX
            };
            for g in (64..columns).step_by(64) {
                input[g] = if ragged { (row - 2) * A } else { 0 };
                input[g + 1] = if ragged { (-row + 1) * A / 2 } else { 0 };
            }
            input
        })
        .collect();
    let positions = expert_positions(inputs.len());
    let case = |label, tokens: Range<usize>| PairCase {
        label,
        router: router.view(),
        slots: &slots,
        bias: &bias,
        positions: &positions[tokens.clone()],
        inputs: &inputs,
        tokens,
    };
    if ragged {
        let combined = check(&case("skew-ragged", 1..6))?;
        let split = [
            check(&case("first-slab", 1..3))?,
            check(&case("resume-slab", 3..6))?,
        ];
        for (branch, expected) in combined.projections.iter().enumerate() {
            let resumed: Vec<_> = split
                .iter()
                .flat_map(|part| part.projections[branch].iter().copied())
                .collect();
            compare("resumed gate/up projections", &resumed, expected);
        }
        let alone = check(&case("alone", 3..4))?;
        for (branch, expected) in alone.projections.iter().enumerate() {
            compare(
                "alone gate/up projections",
                expected,
                &combined.projections[branch][2 * expected.len()..3 * expected.len()],
            );
        }
        let reverse_inputs: Vec<_> = inputs[1..6].iter().rev().cloned().collect();
        let reverse_positions: Vec<_> = positions[1..6].iter().rev().copied().collect();
        let reverse = check(&PairCase {
            label: "reordered",
            inputs: &reverse_inputs,
            tokens: 0..5,
            positions: &reverse_positions,
            ..case("unused", 1..6)
        })?;
        for (branch, expected) in combined.projections.iter().enumerate() {
            let restored: Vec<_> = reverse.projections[branch]
                .chunks_exact(WINNERS * rows.len())
                .rev()
                .flatten()
                .copied()
                .collect();
            compare("reordered gate/up projections", &restored, expected);
        }
    } else {
        for tokens in 3..=5 {
            let result = check(&case("one-hot-and-empty-buckets", 1..tokens + 1))?;
            assert_eq!(result.route.counts_and_offsets[0], tokens as u32);
            assert!(result.route.counts_and_offsets[..slots.len()].contains(&0));
            assert_eq!(
                result
                    .route
                    .assignments
                    .iter()
                    .filter(|a| a[2] == 0)
                    .count(),
                tokens * (WINNERS - 1)
            );
            assert!(
                result
                    .projections
                    .iter()
                    .any(|branch| branch.iter().any(|pair| pair[1] > 0))
            );
        }
    }
    Ok(())
}

#[cfg(test)]
fn cpu_expert_reference(case: &PairCase<'_>) -> Result<PairReference> {
    let reference = case.reference()?;
    case.verify_cpu(&reference)?;
    PairReference::continue_from(
        &reference.route.assignments,
        &reference.route.order,
        reference.projections.each_ref().map(Vec::as_slice),
        case.slots,
        case.positions,
    )?;
    Ok(reference)
}

#[test]
fn expert_pair_cpu_reference_and_extents() -> Result<()> {
    use nacre_store::Geometry;

    assert_eq!(size_of::<ExpertView>(), 24);
    assert_eq!(size_of::<ExpertParams>(), 32);
    let place = Placement::Simulated { worker: 0 };
    assert_eq!(
        expert_extent(isize::MAX as u128, Phase::Forward, place)?,
        isize::MAX as usize
    );
    assert!(matches!(
        expert_extent(isize::MAX as u128 + 1, Phase::Forward, place),
        Err(Error::Resource(Resource {
            cause: Cause::SizeOverflow,
            ..
        }))
    ));
    for rows in [31, 32, 33] {
        let params = ExpertParams {
            assignments: 40,
            rows,
            columns: 512,
            group_shift: 6,
            first_token: 1,
            tile_rows: 4,
            trace: 0,
            slots: 13,
        };
        assert_eq!(params.tiles(), 10);
        assert_eq!(
            params.work([8, 32, 32]),
            [
                8 * 40 * 65,
                if rows < 33 { 32 } else { 64 } * 40 * 512,
                if rows < 33 { 32 } else { 64 } * 40 * 512,
            ]
        );
    }
    use ResourceKind::*;
    let params = ExpertParams {
        assignments: 40,
        rows: 33,
        columns: 512,
        group_shift: 6,
        first_token: 1,
        tile_rows: 4,
        trace: 0,
        slots: 13,
    };
    let work: u128 = params.work([8, 32, 32]).into_iter().sum();
    let mut doubled = params;
    doubled.assignments *= 2;
    let more_work: u128 = doubled.work([8, 32, 32]).into_iter().sum();
    assert_eq!(more_work, 2 * work);
    let forward = command_demand(work).with(Submissions, 2).with(Waits, 2);
    for kind in [Work, Submissions, Waits] {
        let needed = forward.get(kind);
        for amount in [0, needed - 1, needed, needed + 1] {
            let meter = Meter::new(limits().with(kind, amount), Cancellation::default());
            let reserved = meter.reserve(forward, Phase::Forward, place);
            if amount < needed {
                assert!(matches!(reserved, Err(Error::Resource(Resource {
                    kind: limited, requested, available, cause: Cause::Limit, ..
                })) if limited == kind && requested == needed && available == amount));
            } else {
                let mut held = reserved?;
                std::thread::scope(|scope| {
                    let another = scope.spawn(|| meter.reserve(forward, Phase::Forward, place));
                    let second = another.join().unwrap();
                    assert!(
                        matches!(second, Err(Error::Resource(Resource { kind: limited, .. })) if limited == kind)
                    );
                });
                for debit in [
                    DeviceCall::Work(work),
                    DeviceCall::Submit,
                    DeviceCall::Wait,
                    DeviceCall::Submit,
                    DeviceCall::Wait,
                ] {
                    held.issue(debit)?.finish(Outcome::Completed);
                }
                drop(held);
                assert_eq!(meter.usage().completed.get(kind), needed);
                assert!(meter.reserve(forward, Phase::Forward, place).is_err());
            }
        }
        let meter = Meter::new(limits().with(kind, 2 * needed), Cancellation::default());
        let first = meter.reserve(forward, Phase::Forward, place)?;
        let second = meter.reserve(forward, Phase::Forward, place)?;
        drop((first, second));
        assert_eq!(meter.usage().held, Amounts::default());
    }
    synthetic_expert_case(
        Geometry::linear(&[9, 64]).unwrap(),
        0..9,
        false,
        cpu_expert_reference,
    )?;
    synthetic_expert_case(
        Geometry::tiled_columns(2, 512).unwrap(),
        255..264,
        true,
        cpu_expert_reference,
    )?;
    synthetic_expert_case(
        Geometry::tiled_bands(2).unwrap(),
        255..264,
        true,
        cpu_expert_reference,
    )?;
    expert_snapshot_cases(|case, _| cpu_expert_reference(case))?;
    println!("CPU expert pair reference and geometry, real_device_work=0");
    Ok(())
}

#[test]
fn pilot_metal_expert_pair() -> Result<()> {
    use nacre_store::Geometry;

    // Run authenticated and ordered CPU controls before timing either variant.
    expert_pair_cpu_reference_and_extents()?;
    let placement = Device::system_placement(0)
        .expect("the Metal expert-pair pilot requires a usable Metal device");
    autoreleasepool(|_| {
        let meter = Meter::new(limits(), Cancellation::default());
        let start = std::time::Instant::now();
        let device = Device::new_metered(meter, placement)?;
        let mut setup = TransferCounts::default();
        let router = Router::new(&device, &mut setup)?;
        let compile = std::time::Instant::now();
        let experts = Experts::new(&device)?;
        println!(
            "device={:?} placement={placement:?} max_buffer={} recommended_working_set={} current_allocated={} unified={} entries={EXPERT_ENTRIES:?} lanes={:?} expert_compile_ns={} total_setup_ns={} router_table_transfer={setup:?}",
            device.object.name(),
            device.max_buffer_bytes,
            device.object.recommendedMaxWorkingSetSize(),
            device.object.currentAllocatedSize(),
            device.object.hasUnifiedMemory(),
            experts.lanes,
            compile.elapsed().as_nanos(),
            start.elapsed().as_nanos()
        );
        let cell_bytes = size_of::<[i32; 2]>();
        let extent_limit = device.object.maxBufferLength().min(isize::MAX as usize) / cell_bytes;
        for cells in [extent_limit - 1, extent_limit] {
            assert_eq!(device.buffer_bytes::<[i32; 2]>(cells)?, cells * cell_bytes);
        }
        for cells in [0, extent_limit + 1] {
            assert!(matches!(
                device.buffer_bytes::<[i32; 2]>(cells),
                Err(Error::Resource(Resource {
                    kind: ResourceKind::DeviceBytes,
                    cause: Cause::Limit,
                    ..
                }))
            ));
        }
        expert_snapshot_cases(|case, _| case.check(&router, &experts, ExpertTrial::Exact))?;
        let mut row_edges = std::collections::BTreeSet::new();
        for lanes in &experts.lanes[1..] {
            row_edges.extend([lanes.saturating_sub(1).max(2), *lanes, lanes + 1]);
        }
        let mut group_edges = std::collections::BTreeSet::new();
        let lanes = experts.lanes[0];
        group_edges.extend([lanes.saturating_sub(1).max(1), lanes, lanes + 1]);
        for rows in row_edges {
            synthetic_expert_case(
                Geometry::linear(&[rows, 64]).unwrap(),
                0..rows,
                false,
                |case| case.check(&router, &experts, ExpertTrial::Exact),
            )?;
        }
        for groups in group_edges {
            let rows = experts.lanes[1].max(2);
            synthetic_expert_case(
                Geometry::linear(&[rows, groups * 64]).unwrap(),
                0..rows,
                false,
                |case| case.check(&router, &experts, ExpertTrial::Exact),
            )?;
        }
        for geometry in [
            Geometry::tiled_columns(2, 512).unwrap(),
            Geometry::tiled_bands(2).unwrap(),
        ] {
            synthetic_expert_case(geometry, 255..264, true, |case| {
                let mode = if case.label == "skew-ragged" {
                    ExpertTrial::Timed
                } else {
                    ExpertTrial::Exact
                };
                case.check(&router, &experts, mode)
            })?;
        }
        // Cancellation is terminal for this meter, so run it at the end.
        synthetic_expert_case(Geometry::linear(&[9, 64]).unwrap(), 0..9, false, |case| {
            let mode = if case.tokens.len() == 5 {
                ExpertTrial::Cancel
            } else {
                ExpertTrial::Exact
            };
            case.check(&router, &experts, mode)
        })?;
        Ok(())
    })
}

#[cfg(test)]
#[derive(Debug, PartialEq, Eq)]
struct NetworkOracle {
    pair: [Vec<[i32; 2]>; 2],
    hidden: Vec<[i32; 2]>,
    codes: Vec<i8>,
    scales: Vec<u32>,
    down: Vec<[i32; 2]>,
    clamps: [u64; 4],
}

#[cfg(test)]
impl NetworkOracle {
    fn new(weights: [ProjectionWeights<'_>; 3], input: &[i32]) -> Result<Self> {
        use nacre_scorer::{GroupProjector, Projector, SaturationCounter, rn};
        let [gate, up, down] = weights;
        let pair = [
            projection_oracle(gate, input)?,
            projection_oracle(up, input)?,
        ];
        let values = pair
            .each_ref()
            .map(|outputs| outputs.iter().map(|v| v[0]).collect::<Vec<_>>());
        let mut clamps = SaturationCounter::default();
        let hidden = routing::swiglu(&values[0], &values[1], &mut clamps)?;
        assert_eq!(
            clamps.count(),
            0,
            "clipped legal SwiGLU remains within the activation range"
        );
        let (codes, scales) = nacre_scorer::weights::quantize_activations(&hidden, DOWN_GROUP)?;
        let mut expected_codes = Vec::new();
        let mut expected_scales = Vec::new();
        let (groups, remainder) = hidden.as_chunks::<DOWN_GROUP>();
        assert!(remainder.is_empty());
        for group in groups {
            let peak = group.iter().map(|x| x.unsigned_abs()).max().unwrap();
            expected_scales.push(peak);
            for &value in group {
                expected_codes.push(if peak == 0 {
                    0
                } else {
                    rn(127 * i128::from(value), u128::from(peak))? as i8
                });
            }
        }
        compare("CPU g16 codes", &codes, &expected_codes);
        compare("CPU g16 maxima", &scales, &expected_scales);
        let dropped = projection_oracle(down, &hidden)?;
        for (matrix, source, expected) in [
            (gate, input, &pair[0]),
            (up, input, &pair[1]),
            (down, &hidden, &dropped),
        ] {
            let projected = GroupProjector.project(matrix, source)?;
            compare(
                "CPU projection",
                &projected.values,
                &expected.iter().map(|v| v[0]).collect::<Vec<_>>(),
            );
            assert_eq!(projected.saturations, clamp_flags(expected));
        }
        let clamps = [
            clamp_flags(&pair[0]),
            clamp_flags(&pair[1]),
            0,
            clamp_flags(&dropped),
        ];
        Ok(Self {
            pair,
            hidden: hidden.into_iter().map(|value| [value, 0]).collect(),
            codes,
            scales,
            down: dropped,
            clamps,
        })
    }
}

#[cfg(test)]
fn clamp_flags(output: &[[i32; 2]]) -> u64 {
    output.iter().map(|value| value[1] as u64).sum()
}

#[cfg(test)]
#[derive(Debug, PartialEq, Eq)]
struct BlockOracle {
    base: Vec<NetworkOracle>,
    routed: Vec<NetworkOracle>,
    output: Vec<[i32; 2]>,
    counts: Vec<[[u64; 4]; 3]>,
    continuation: Vec<(Position, Option<u64>)>,
}

#[cfg(test)]
fn ordered_block_loss(
    rows: &[[i32; 2]],
    columns: usize,
    positions: &[Position],
) -> Result<Vec<(Position, Option<u64>)>> {
    use nacre_scorer::{V, jobs::token_loss};
    let mut logits = vec![0; V];
    rows.chunks_exact(columns)
        .zip(positions)
        .map(|(row, &position)| {
            let ticks = if position.scored {
                for (logit, value) in logits.iter_mut().zip(row) {
                    *logit = value[0];
                }
                Some(token_loss(&logits, position.absolute % 2)?)
            } else {
                None
            };
            Ok((position, ticks))
        })
        .collect()
}

#[cfg(test)]
fn block_totals(rows: &[(Position, Option<u64>)]) -> Vec<(usize, u64)> {
    let mut totals = std::collections::BTreeMap::new();
    for (position, ticks) in rows {
        *totals.entry(position.sequence).or_default() += ticks.unwrap_or_default();
    }
    totals.into_iter().collect()
}

#[cfg(test)]
fn weighted_block_oracle(
    slots: &[RoutedSlot<'_>],
    routes: &[Assignment],
    shared: &[[i32; 2]],
    down: &[&[[i32; 2]]],
) -> Result<Vec<[i32; 2]>> {
    use nacre_scorer::{SaturationCounter, rn};
    let choices: Vec<_> = routes
        .iter()
        .map(|a| RouterChoice {
            slot: slots[a[0] as usize].slot.id,
            row: a[0] as usize,
            score: a[1],
            weight: i64::from(a[2]),
        })
        .collect();
    let mut order: Vec<_> = (0..choices.len()).collect();
    order.sort_unstable_by_key(|&index| choices[index].slot);
    let mut saturation = SaturationCounter::default();
    let values = routing::combine(
        &choices,
        &down
            .iter()
            .map(|row| row.iter().map(|v| v[0]).collect())
            .collect::<Vec<_>>(),
        &shared.iter().map(|v| v[0]).collect::<Vec<_>>(),
        &mut saturation,
    )?;
    let mut exact = Vec::new();
    for (channel, &base) in shared.iter().enumerate() {
        let sum: i128 = order
            .iter()
            .map(|&i| i128::from(choices[i].weight) * i128::from(down[i][channel][0]))
            .sum();
        let value = rn(sum, P as u128)? + i128::from(base[0]);
        let limit = i128::from(ACTIVATION_MAX);
        let clip = value.clamp(-limit, limit);
        exact.push([clip as i32, i32::from(clip != value)]);
    }
    compare(
        "CPU ascending gather",
        &values,
        &exact.iter().map(|v| v[0]).collect::<Vec<_>>(),
    );
    assert_eq!(saturation.count(), u128::from(clamp_flags(&exact)));
    Ok(exact)
}

#[cfg(test)]
impl BlockOracle {
    fn new(
        case: &PairCase<'_>,
        base: [ProjectionWeights<'_>; 3],
        route: Option<&Reference>,
    ) -> Result<Self> {
        let mut expected = Self {
            base: Vec::new(),
            routed: Vec::new(),
            output: Vec::new(),
            counts: Vec::new(),
            continuation: Vec::new(),
        };
        for (row, input) in case.inputs[case.tokens.clone()].iter().enumerate() {
            let base = NetworkOracle::new(base, input)?;
            let mut counts = [base.clamps, [0; 4], [0; 4]];
            if let Some(route) = route {
                let routes = &route.assignments[row * WINNERS..(row + 1) * WINNERS];
                let start = expected.routed.len();
                for assignment in routes {
                    let weights = case.slots[assignment[0] as usize].projections.unwrap();
                    let network = NetworkOracle::new(weights, input)?;
                    for (total, count) in counts[1].iter_mut().zip(network.clamps) {
                        *total += count;
                    }
                    expected.routed.push(network);
                }
                let down: Vec<_> = expected.routed[start..]
                    .iter()
                    .map(|network| network.down.as_slice())
                    .collect();
                let mixed = weighted_block_oracle(case.slots, routes, &base.down, &down)?;
                counts[2][0] = clamp_flags(&mixed);
                expected.output.extend(mixed);
            } else {
                expected.output.extend_from_slice(&base.down);
            }
            expected.base.push(base);
            expected.counts.push(counts);
        }
        expected.continuation =
            ordered_block_loss(&expected.output, case.router.columns, case.positions)?;
        Ok(expected)
    }

    fn digest(&self) -> u64 {
        self.output
            .iter()
            .flatten()
            .flat_map(|value| value.to_le_bytes())
            .fold(0xcbf2_9ce4_8422_2325, |digest, byte| {
                (digest ^ u64::from(byte)).wrapping_mul(0x100_0000_01b3)
            })
    }
}

#[cfg(test)]
fn synthetic_block_cases(
    width: usize,
    mut check: impl FnMut(&PairCase<'_>, [ProjectionWeights<'_>; 3]) -> Result<Vec<[i32; 2]>>,
) -> Result<()> {
    use nacre_scorer::QuantizedMatrix;
    use nacre_store::Geometry;
    let columns = 64;
    let matrix = |name, rows, columns, value: fn(usize, usize) -> f32| {
        let weights: Vec<_> = (0..rows)
            .flat_map(|row| (0..columns).map(move |col| value(row, col)))
            .collect();
        QuantizedMatrix::new(name, Geometry::linear(&[rows, columns]).unwrap(), &weights)
    };
    let gate = matrix("fixture.gate_proj.weight", width, columns, |row, col| {
        if col == 0 {
            [16.0, -16.0, 0.0, 2.0][row % 4]
        } else {
            0.0
        }
    })?;
    let up = matrix("fixture.up_proj.weight", width, columns, |row, col| {
        if col == 0 {
            [-16.0, 16.0, 0.0, 4.0][row % 4]
        } else {
            0.0
        }
    })?;
    let other = matrix(
        "fixture.other.down_proj.weight",
        columns,
        width,
        |row, col| {
            if col.is_multiple_of(4) {
                16.0 * if row.is_multiple_of(2) { -1.0 } else { 1.0 }
            } else {
                0.0
            }
        },
    )?;
    let down = matrix("fixture.down_proj.weight", columns, width, |row, col| {
        if col.is_multiple_of(4) {
            16.0 * if row.is_multiple_of(2) { 1.0 } else { -1.0 }
        } else {
            0.0
        }
    })?;
    let routes = matrix("fixture.route.weight", 10, columns, |_, col| {
        if col == 1 { -16.0 } else { 0.0 }
    })?;
    let base = [gate.view(), up.view(), down.view()];
    let slots: Vec<_> = (0..10)
        .map(|n| RoutedSlot {
            slot: ExpertSlot {
                id: 7 + 101 * n,
                enabled: n != 1 && n != 5,
            },
            projections: (n != 1 && n != 5).then_some([
                gate.view(),
                up.view(),
                if n % 2 == 0 {
                    down.view()
                } else {
                    other.view()
                },
            ]),
        })
        .collect();
    let inputs: Vec<_> = (0..6)
        .map(|row| {
            let mut input = vec![0; columns];
            input[0] = [A, ACTIVATION_MAX, ACTIVATION_MAX, -ACTIVATION_MAX, A, 0][row];
            input[1] = [0, ACTIVATION_MAX, 0, 0, A / 4, 0][row];
            input
        })
        .collect();
    let positions = expert_positions(inputs.len());
    let bias = [0, 0, A, 0, 0, 0, 0, 0, 0, 0];
    let case = |label, tokens: Range<usize>| PairCase {
        label,
        router: routes.view(),
        slots: &slots,
        bias: &bias,
        inputs: &inputs,
        positions: &positions[tokens.clone()],
        tokens,
    };
    let ordered = check(&case("ragged", 1..6), base)?;
    let mut resumed = check(&case("split", 1..3), base)?;
    resumed.extend(check(&case("resume", 3..6), base)?);
    compare("block split/resume", &resumed, &ordered);
    compare(
        "block alone",
        &check(&case("alone", 2..3), base)?,
        &ordered[columns..2 * columns],
    );
    let reversed: Vec<_> = inputs[1..6].iter().rev().cloned().collect();
    let reverse_positions: Vec<_> = positions[1..6].iter().rev().copied().collect();
    let reversed = check(
        &PairCase {
            inputs: &reversed,
            positions: &reverse_positions,
            ..case("reordered", 0..5)
        },
        base,
    )?;
    let restored: Vec<_> = reversed
        .chunks_exact(columns)
        .rev()
        .flatten()
        .copied()
        .collect();
    compare("block reordered", &restored, &ordered);
    Ok(())
}

#[cfg(test)]
struct GatherVectors {
    assignments: Vec<Assignment>,
    shared: Vec<[i32; 2]>,
    routed: Vec<[i32; 2]>,
    expected: Vec<[i32; 2]>,
}

#[cfg(test)]
fn boundary_gather_vectors() -> GatherVectors {
    let columns = 15;
    let l = ACTIVATION_MAX;
    let base = [
        0,
        0,
        0,
        0,
        l - 1,
        l - 1,
        l - 1,
        -l + 1,
        -l + 1,
        -l + 1,
        23,
        -29,
        l,
        -l,
        1,
    ]
    .into_iter()
    .map(|v| [v, 0])
    .collect::<Vec<_>>();
    let mut routed = vec![[0, 0]; WINNERS * columns];
    // Equal weights are 5/16. The first four cells cover even and odd
    // halfway quotients for both signs. The next six surround both clamps.
    let first = [8, 24, -8, -24, 0, 3, 6, 0, -3, -6, l, -l, -l, l, 16];
    for (v, value) in routed.iter_mut().zip(first) {
        v[0] = value;
    }
    routed[columns + 10][0] = -l;
    routed[columns + 11][0] = l;
    let slots = [7, 1, 6, 3, 0, 5, 2, 4];
    let assignments = slots
        .map(|slot| [slot, P as u32 / 2, 335_544_320, 0, 0])
        .to_vec();
    let expected = [
        [2, 0],
        [8, 0],
        [-2, 0],
        [-8, 0],
        [l - 1, 0],
        [l, 0],
        [l, 1],
        [-l + 1, 0],
        [-l, 0],
        [-l, 1],
        [23, 0],
        [-29, 0],
        [l - 5_242_880, 0],
        [-l + 5_242_880, 0],
        [6, 0],
    ]
    .to_vec();
    GatherVectors {
        assignments,
        shared: base,
        routed,
        expected,
    }
}

#[cfg(test)]
fn down_boundary_vectors(
    check: impl FnOnce(ProjectionWeights<'_>, &[[i32; 32]], &[[i32; 2]]) -> Result<()>,
) -> Result<()> {
    use nacre_scorer::QuantizedMatrix;
    use nacre_store::Geometry;
    let limit = ACTIVATION_MAX;
    let mut weights = [0.0; 64];
    weights[0] = 0.5;
    weights[32] = 1.0;
    weights[48] = 1.0;
    let down = QuantizedMatrix::new(
        "fixture.down_proj.weight",
        Geometry::linear(&[2, 32]).unwrap(),
        &weights,
    )?;
    let inputs = [
        (1, 0),
        (3, 0),
        (-1, 0),
        (-3, 0),
        (limit - 1, 0),
        (limit, 0),
        (limit, 1),
        (-limit + 1, 0),
        (-limit, 0),
        (-limit, -1),
        (limit, -limit),
    ]
    .map(|(first, second)| {
        let mut row = [0; 32];
        row[0] = first;
        row[16] = second;
        row
    });
    let expected = [
        [0, 0],
        [1, 0],
        [2, 0],
        [3, 0],
        [0, 0],
        [-1, 0],
        [-2, 0],
        [-3, 0],
        [limit / 2, 0],
        [limit - 1, 0],
        [limit / 2, 0],
        [limit, 0],
        [limit / 2, 0],
        [limit, 1],
        [-limit / 2, 0],
        [-limit + 1, 0],
        [-limit / 2, 0],
        [-limit, 0],
        [-limit / 2, 0],
        [-limit, 1],
        [limit / 2, 0],
        [0, 0],
    ];
    let oracle = inputs
        .iter()
        .map(|row| projection_oracle(down.view(), row))
        .collect::<Result<Vec<_>>>()?;
    compare(
        "CPU down half ties and clamp neighbors",
        &oracle.concat(),
        &expected,
    );
    check(down.view(), &inputs, &expected)
}

#[cfg(test)]
#[test]
fn expert_block_cpu_reference() -> Result<()> {
    use nacre_scorer::allowance::Placement;
    down_boundary_vectors(|_, _, _| Ok(()))?;
    let GatherVectors {
        assignments,
        shared,
        routed,
        expected,
    } = boundary_gather_vectors();
    let slots: Vec<_> = (0..8)
        .map(|id| RoutedSlot {
            slot: ExpertSlot {
                id: 21 + id * 3,
                enabled: true,
            },
            projections: None,
        })
        .collect();
    compare(
        "CPU weighted boundary vectors",
        &weighted_block_oracle(
            &slots,
            &assignments,
            &shared,
            &routed.chunks_exact(shared.len()).collect::<Vec<_>>(),
        )?,
        &expected,
    );
    assert!(matches!(
        expert_extent(isize::MAX as u128 + 1, Phase::Forward, Placement::Cpu),
        Err(Error::Resource(Resource {
            kind: ResourceKind::ScratchBytes,
            cause: Cause::SizeOverflow,
            ..
        }))
    ));
    for width in [16, 32, 48] {
        synthetic_block_cases(width, |case, weights| {
            let reference = cpu_expert_reference(case)?;
            let block = BlockOracle::new(case, weights, Some(&reference.route))?;
            if case.label == "ragged" {
                assert!(
                    reference.route.assignments[..WINNERS]
                        .iter()
                        .all(|route| route[2] == 0)
                );
                let shared: Vec<_> = block.base[0]
                    .down
                    .iter()
                    .map(|value| [value[0], 0])
                    .collect();
                compare(
                    "zero-weight gather equals shared values",
                    &block.output[..case.router.columns],
                    &shared,
                );
                assert!(block.counts[0][1].iter().sum::<u64>() > 0);
                assert!(
                    block.counts[0][1][3] > 0,
                    "zero-weight routed down must clamp"
                );
            }
            println!(
                "CPU width={width} {} rows={} digest={} device_work=0 totals={:?}",
                case.label,
                case.tokens.len(),
                block.digest(),
                block_totals(&block.continuation)
            );
            Ok(block.output)
        })?;
    }
    let mut original: Option<(BlockOracle, BlockOracle)> = None;
    expert_snapshot_cases(|case, weights| {
        let reference = cpu_expert_reference(case)?;
        let dense = BlockOracle::new(case, weights, None)?;
        let routed = BlockOracle::new(case, weights, Some(&reference.route))?;
        assert_ne!(dense.output, routed.output);
        println!(
            "CPU {} authenticated slices dense={} routed={} ordered_totals={:?} device_work=0",
            case.label,
            dense.digest(),
            routed.digest(),
            block_totals(&routed.continuation)
        );
        match case.label {
            "original" => original = Some((dense, routed)),
            "one-expert-group-patch" => {
                let (before_dense, before_routed) = original.as_ref().unwrap();
                assert_eq!(&dense, before_dense);
                assert_ne!(routed.output, before_routed.output);
            }
            _ => {
                let (before_dense, before_routed) = original.as_ref().unwrap();
                assert_eq!(&dense, before_dense);
                assert_eq!(&routed, before_routed);
            }
        }
        Ok(reference)
    })?;
    Ok(())
}

#[cfg(test)]
fn poison_block(device: &Device, scratch: &mut BlockScratch) -> Result<TransferCounts> {
    let mut copies = TransferCounts::default();
    for buffer in [&mut scratch.base_pair.gate, &mut scratch.base_pair.up] {
        poison_buffer(device, buffer, [i32::MIN; 2], &mut copies)?;
    }
    for rows in std::iter::once(&mut scratch.base).chain(scratch.routed.as_mut()) {
        poison_buffer(device, &mut rows.hidden, [i32::MIN; 2], &mut copies)?;
        poison_buffer(device, &mut rows.down, [i32::MIN; 2], &mut copies)?;
        poison_buffer(device, &mut rows.packed.codes, i8::MIN, &mut copies)?;
        poison_buffer(device, &mut rows.packed.scales, u32::MAX, &mut copies)?;
    }
    if let Some(output) = &mut scratch.gathered {
        poison_buffer(device, output, [i32::MIN; 2], &mut copies)?;
    }
    poison_buffer(device, &mut scratch.counts, [[u64::MAX; 4]; 3], &mut copies)?;
    Ok(copies)
}

#[cfg(test)]
fn verify_network_rows(
    device: &Device,
    pair: &ExpertPair,
    rows: &BlockRows,
    expected: &[NetworkOracle],
    copies: &mut TransferCounts,
) -> Result<()> {
    for (branch, buffer) in [&pair.gate, &pair.up].into_iter().enumerate() {
        // SAFETY: the capture path is shared and the block's successful
        // result proves all preceding writes completed.
        let actual = unsafe { inspect_shared(device, buffer, copies)? };
        let expected: Vec<_> = expected
            .iter()
            .flat_map(|network| network.pair[branch].iter().copied())
            .collect();
        compare("block gate/up", actual, &expected);
    }
    // SAFETY: all four capture buffers were initialized by the completed run.
    unsafe {
        compare(
            "SwiGLU values and flags",
            inspect_shared(device, &rows.hidden, copies)?,
            &expected
                .iter()
                .flat_map(|network| network.hidden.iter().copied())
                .collect::<Vec<_>>(),
        );
        compare(
            "g16 codes",
            inspect_shared(device, &rows.packed.codes, copies)?,
            &expected
                .iter()
                .flat_map(|network| network.codes.iter().copied())
                .collect::<Vec<_>>(),
        );
        compare(
            "g16 scales",
            inspect_shared(device, &rows.packed.scales, copies)?,
            &expected
                .iter()
                .flat_map(|network| network.scales.iter().copied())
                .collect::<Vec<_>>(),
        );
        compare(
            "down values and flags",
            inspect_shared(device, &rows.down, copies)?,
            &expected
                .iter()
                .flat_map(|network| network.down.iter().copied())
                .collect::<Vec<_>>(),
        );
    }
    Ok(())
}

#[cfg(test)]
fn block_boundary_device(block: &ExpertBlock<'_>) -> Result<()> {
    let device = block.router.device;
    let GatherVectors {
        assignments,
        shared,
        routed,
        expected,
    } = boundary_gather_vectors();
    let mut copies = TransferCounts::default();
    let upload = |source: &[[i32; 2]], copies: &mut TransferCounts| {
        let mut buffer = Buffer::new(device, source.len())?;
        device.upload_weight_block(&mut buffer, 0, source, copies)?;
        Ok::<_, Error>(buffer)
    };
    let mut routes = Buffer::new(device, assignments.len())?;
    device.upload_weight_block(&mut routes, 0, &assignments, &mut copies)?;
    let shared = upload(&shared, &mut copies)?;
    let routed = upload(&routed, &mut copies)?;
    let mut output = Buffer::new(device, expected.len())?;
    poison_buffer(device, &mut output, [i32::MIN; 2], &mut copies)?;
    let mut run = BlockExecution::default();
    let pass = BlockPass::Gather;
    let lanes = block.lanes[pass.kernel()];
    let work = expected.len().div_ceil(lanes) as u128
        * lanes as u128
        * (WINNERS * (WINNERS + 1) / 2) as u128;
    let mut hold = device.reserve(command_demand(work), Phase::Forward)?;
    let mut issued = [0; 8];
    issued[pass as usize] = work;
    block.submit(&mut run, &mut hold, 0, &[pass], &issued, |command| {
        let encoder = block.encoder(command, pass)?;
        // SAFETY: fixture buffers initialize one shared row and eight
        // routed rows. Only the distinct output is writable.
        unsafe {
            bind(
                &encoder,
                &[
                    &routes.object,
                    &shared.object,
                    &routed.object,
                    &output.object,
                ],
            );
            constant(&encoder, 4, &(expected.len() as u32));
        }
        block.dispatch(&encoder, pass, expected.len(), 1);
        Ok(())
    })?;
    assert_eq!(run.completed[pass as usize], 1);
    assert!(run.intervals[0] > 0);
    // SAFETY: the single checked gather wrote every cell of the shared output.
    compare(
        "Metal gather signed ties / clamps",
        unsafe { inspect_shared(device, &output, &mut copies)? },
        &expected,
    );
    println!(
        "{} forced signed ties, clamp neighbors and cancellation gpu_ns={} transfers={copies:?}",
        pass.label(),
        run.intervals[0]
    );

    let gate: Vec<_> = [
        -ACTIVATION_MAX,
        -10 * A,
        -A,
        -1,
        0,
        1,
        A,
        10 * A - 1,
        10 * A,
        10 * A + 1,
        ACTIVATION_MAX,
        ACTIVATION_MAX,
        10 * A,
        10 * A,
        10 * A,
        10 * A,
    ]
    .into_iter()
    .map(|value| [value, 0])
    .collect();
    let up: Vec<_> = [
        10 * A,
        -10 * A,
        10 * A,
        1,
        0,
        -A,
        10 * A,
        10 * A,
        10 * A - 1,
        10 * A + 1,
        ACTIVATION_MAX,
        -ACTIVATION_MAX,
        -10 * A - 1,
        -10 * A,
        -10 * A + 1,
        0,
    ]
    .into_iter()
    .map(|value| [value, 0])
    .collect();
    let hidden = routing::swiglu(
        &gate.iter().map(|value| value[0]).collect::<Vec<_>>(),
        &up.iter().map(|value| value[0]).collect::<Vec<_>>(),
        &mut nacre_scorer::SaturationCounter::default(),
    )?;
    let (codes, maxima) = nacre_scorer::weights::quantize_activations(&hidden, DOWN_GROUP)?;
    let pair = ExpertPair {
        gate: upload(&gate, &mut copies)?,
        up: upload(&up, &mut copies)?,
    };
    let rows = BlockRows::allocate(device, DOWN_GROUP, 1, true)?;
    let pass = BlockPass::BasePack;
    let work = block.lanes[pass.kernel()] as u128 * (2 * DOWN_GROUP + 1) as u128;
    let mut hold = device.reserve(command_demand(work), Phase::Forward)?;
    issued[pass as usize] = work;
    block.submit(&mut run, &mut hold, 1, &[pass], &issued, |command| {
        block.pack(command, pass, &pair, &rows, 1, 1)
    })?;
    assert!(run.intervals[1] > 0);
    // SAFETY: the checked packing pass wrote one complete shared group.
    unsafe {
        compare(
            "Metal clipped gate and up",
            inspect_shared(device, &rows.hidden, &mut copies)?,
            &hidden
                .into_iter()
                .map(|value| [value, 0])
                .collect::<Vec<_>>(),
        );
        compare(
            "Metal boundary g16 codes",
            inspect_shared(device, &rows.packed.codes, &mut copies)?,
            &codes,
        );
        compare(
            "Metal boundary g16 maxima",
            inspect_shared(device, &rows.packed.scales, &mut copies)?,
            &maxima,
        );
    }
    down_boundary_vectors(|weights, raw, expected| {
        let (atlas, rows) = ExpertAtlas::prepare(
            device,
            1,
            [weights.columns, DOWN_GROUP],
            &mut copies,
            |_| Ok(Some([weights])),
        )?;
        let packed = device.pack_inputs(
            &raw.iter().map(<[_; 32]>::as_slice).collect::<Vec<_>>(),
            weights.columns,
            DOWN_GROUP,
            &mut Submission::default(),
        )?;
        let source = packed.view(device, 0..raw.len(), weights.columns, DOWN_GROUP)?;
        let mut output = Buffer::new(device, expected.len())?;
        poison_buffer(device, &mut output, [i32::MIN; 2], &mut copies)?;
        let pass = BlockPass::BaseDown;
        let lanes = block.lanes[pass.kernel()];
        let work = (rows as usize).div_ceil(lanes) as u128
            * lanes as u128
            * raw.len() as u128
            * weights.columns as u128;
        let mut hold = device.reserve(command_demand(work), Phase::Forward)?;
        issued[pass as usize] = work;
        block.submit(&mut run, &mut hold, 0, &[pass], &issued, |command| {
            block.project(
                command,
                pass,
                &atlas,
                &source.codes.object,
                &source.scales.object,
                &atlas.codes.object,
                &output,
                BlockProjection {
                    columns: weights.columns as u32,
                    rows,
                    group_shift: DOWN_GROUP.trailing_zeros(),
                    first_token: 0,
                    view: 0,
                    routed: 0,
                },
                raw.len(),
            )
        })?;
        assert_eq!(run.completed[pass as usize], 1);
        assert!(run.intervals[0] > 0);
        // SAFETY: the completed down kernel wrote every poisoned cell.
        compare(
            "Metal down half ties and clamp neighbors",
            unsafe { inspect_shared(device, &output, &mut copies)? },
            expected,
        );
        println!(
            "{} forced signed ties, clamp neighbors and group cancellation gpu_ns={} transfers={copies:?}",
            pass.label(),
            run.intervals[0]
        );
        Ok(())
    })?;
    Ok(())
}

#[cfg(test)]
fn strict_block_run<'a>(
    block: &ExpertBlock<'_>,
    input: BlockInput<'_>,
    weights: &BlockWeights<'_>,
    scratch: &'a mut BlockScratch,
    tiles: ExpertTiles,
    execution: &mut BlockExecution,
) -> Result<BlockOutput<'a>> {
    use nacre_scorer::{
        allowance::strict_attempt,
        weights::{FallbackCounts, count_fallbacks},
    };
    let (meter, placement) = block.router.device.account.as_ref().unwrap();
    let (result, fallbacks) = count_fallbacks(|| {
        strict_attempt(meter.cancellation(), Phase::Forward, *placement, || {
            block.run(input, weights, scratch, tiles, execution)
        })
    });
    assert_eq!(fallbacks, FallbackCounts::default());
    result
}

#[cfg(test)]
fn check_block_on_device(
    block: &ExpertBlock<'_>,
    case: &PairCase<'_>,
    base: [ProjectionWeights<'_>; 3],
    routed: bool,
    exercise_limits: bool,
    cancel: bool,
) -> Result<BlockOracle> {
    use ResourceKind::*;
    let device = block.router.device;
    let (meter, placement) = device.account.as_ref().unwrap();
    let oracle_start = std::time::Instant::now();
    let reference = routed.then(|| cpu_expert_reference(case)).transpose()?;
    let route_ref = reference.as_ref().map(|expected| &expected.route);
    let oracle = BlockOracle::new(case, base, route_ref)?;
    let oracle_ns = oracle_start.elapsed().as_nanos();
    let [columns, width] = [case.router.columns, case.router.group_width()];
    let setup_start = std::time::Instant::now();
    let mut copies = TransferCounts::default();
    let weights = BlockWeights::prepare(device, base, routed.then_some(case.slots), &mut copies)?;
    let setup_ns = setup_start.elapsed().as_nanos();
    let inputs: Vec<_> = case.inputs.iter().map(Vec::as_slice).collect();
    let mut packing = Submission::default();
    let pack_start = std::time::Instant::now();
    let packed = device.pack_inputs(&inputs, columns, width, &mut packing)?;
    let pack_ns = pack_start.elapsed().as_nanos();
    assert_eq!(
        (
            packing.submissions,
            packing.completion_waits,
            packing.transfers.readbacks
        ),
        (1, 1, 0)
    );
    assert!(packing.gpu_ns.is_some_and(|ns| ns > 0));
    let mut routing = Execution {
        capture_plan: true,
        ..Execution::default()
    };
    let route_start = std::time::Instant::now();
    let plan = if let Some(expected) = route_ref {
        let matrix = device.upload_measured(case.router.blocks(), None, &mut copies)?;
        let projection = Projection {
            matrix: &matrix,
            first_row: case.router.first_row,
            rows: case.router.rows,
        };
        let (plan, trace) = autoreleasepool(|_| {
            block.router.build(
                &packed,
                case.tokens.clone(),
                projection,
                case.bias,
                case.slots,
                &mut routing,
                true,
            )
        })?;
        assert_eq!(routing.completed, [1; ENTRIES.len()]);
        assert!(routing.intervals.iter().all(|&ns| ns > 0));
        // SAFETY: the audited route builders returned after completion.
        unsafe {
            let router = block.router;
            compare(
                "router logits",
                router.inspect(&trace.logits, &mut routing)?,
                &expected.logits,
            );
            compare(
                "router sigmoid/rank",
                router.inspect(&trace.trace, &mut routing)?,
                &expected.sigmoid_and_correction,
            );
            compare(
                "router assignments",
                router.inspect(&plan.assignments, &mut routing)?,
                &expected.assignments,
            );
            compare(
                "router histogram and offsets",
                router.inspect(&plan.counts_and_offsets, &mut routing)?,
                &expected.counts_and_offsets,
            );
            compare(
                "router original row mapping",
                router.inspect(&plan.order, &mut routing)?,
                &expected.order,
            );
            compare(
                "router clamp diagnostics",
                router.inspect(&plan.saturations, &mut routing)?,
                &expected.saturations,
            );
        }
        Some(plan)
    } else {
        None
    };
    let route_ns = route_start.elapsed().as_nanos();
    let input = || {
        plan.as_ref().map_or_else(
            || BlockInput::Dense(&packed, case.tokens.clone()),
            BlockInput::Routed,
        )
    };
    let tokens = case.tokens.len();
    let alloc_start = std::time::Instant::now();
    let before_scratch = meter.usage();
    let mut scratch = block.scratch(&weights, tokens, true)?;
    let used_capacity =
        meter.usage().live.get(ScratchBytes) - before_scratch.live.get(ScratchBytes);
    let alloc_ns = alloc_start.elapsed().as_nanos();
    let scratch_capacity = |s: &BlockScratch| {
        let measure = |buffer: &Buffer<[i32; 2]>| measured_expert_buffer(device, buffer);
        let rows = |r: &BlockRows| {
            measure(&r.hidden)
                + measure(&r.down)
                + measured_expert_buffer(device, &r.packed.codes)
                + measured_expert_buffer(device, &r.packed.scales)
        };
        rows(&s.base)
            + s.routed.as_ref().map_or(0, rows)
            + measure(&s.base_pair.gate)
            + measure(&s.base_pair.up)
            + s.gathered.as_ref().map_or(0, measure)
            + measured_expert_buffer(device, &s.counts)
    };
    let capacity = scratch_capacity(&scratch);
    let shape = scratch.shape;
    let block_work = block.work(shape);
    let dispatches = if routed {
        [1; 8]
    } else {
        [1, 1, 1, 1, 0, 0, 0, 1]
    };
    println!(
        "{} {placement:?} routed={routed} shape={}x{}x{} rows_base={tokens} rows_routed={} atlas_and_router_upload={copies:?} setup_ns={setup_ns} pack_ns={pack_ns} pack_gpu_ns={:?} pack_transfers={:?} route_ns={route_ns} route_transfers={:?} route_capture={:?} alloc_ns={alloc_ns} scratch_bytes={capacity} cpu_oracle_with_host_loss_ns={oracle_ns}",
        case.label,
        tokens,
        columns,
        weights.width,
        tokens * WINNERS * usize::from(routed),
        packing.gpu_ns,
        packing.transfers,
        routing.stats.transfers,
        routing.instrumentation
    );
    let run_success = |scratch: &mut BlockScratch, tiles, capture, report| {
        let poison = poison_block(device, scratch)?;
        let before = meter.usage();
        let start = std::time::Instant::now();
        let mut execution = BlockExecution::default();
        execution.pair.capture = capture;
        let result = strict_block_run(block, input(), &weights, scratch, tiles, &mut execution)?;
        let synchronized = start.elapsed().as_nanos();
        let after = meter.usage();
        assert_eq!(execution.completed, dispatches);
        assert_eq!(execution.submitted, dispatches);
        assert_eq!(execution.pair.completed, [usize::from(routed); 3]);
        assert_eq!(
            (
                execution.stats.submissions,
                execution.stats.completion_waits
            ),
            (2, 2)
        );
        assert_eq!(
            execution.stats.failed_completions + execution.pair.stats.failed_completions,
            0
        );
        assert!(execution.intervals.iter().all(|&ns| ns > 0));
        assert_eq!(execution.stats.transfers, TransferCounts::default());
        assert_eq!(execution.pair.stats.transfers, TransferCounts::default());
        let work: u128 = block_work.iter().sum::<u128>()
            + plan.as_ref().map_or(0, |p| {
                ExpertParams {
                    assignments: p.params.assignments,
                    rows: shape.width,
                    columns: shape.columns,
                    group_shift: width.trailing_zeros(),
                    first_token: p.first_token,
                    tile_rows: tiles.rows(),
                    trace: 0,
                    slots: p.params.slots,
                }
                .work(block.experts.lanes)
                .into_iter()
                .sum::<u128>()
            });
        for (resource, expected) in [
            (Work, work),
            (Submissions, 2 + 2 * u128::from(routed)),
            (Waits, 2 + 2 * u128::from(routed)),
        ] {
            assert_eq!(
                after.attempted.get(resource) - before.attempted.get(resource),
                expected
            );
            assert_eq!(
                after.completed.get(resource) - before.completed.get(resource),
                expected
            );
            assert_eq!(after.failed.get(resource), before.failed.get(resource));
        }
        assert!(after.reused.get(ScratchBytes) - before.reused.get(ScratchBytes) >= used_capacity);
        let mut capture_copies = TransferCounts::default();
        if capture {
            verify_network_rows(
                device,
                &result.scratch.base_pair,
                &result.scratch.base,
                &oracle.base,
                &mut capture_copies,
            )?;
            if let Some((pair, rows)) = result
                .routed_pair
                .as_ref()
                .zip(result.scratch.routed.as_ref())
            {
                verify_network_rows(device, pair, rows, &oracle.routed, &mut capture_copies)?;
            }
        }
        let mut output_copies = TransferCounts::default();
        // SAFETY: the synchronized result exclusively borrows the shared
        // scratch and both outputs were fully initialized.
        let (actual, counts) = unsafe {
            (
                inspect_shared(device, result.rows(), &mut output_copies)?,
                inspect_shared(device, result.counts(), &mut output_copies)?,
            )
        };
        compare("block ordered results", actual, &oracle.output);
        compare("per-row and per-network clamps", counts, &oracle.counts);
        let continued = ordered_block_loss(actual, columns, case.positions)?;
        compare(
            "host continuation positions, mask and loss",
            &continued,
            &oracle.continuation,
        );
        assert_eq!(block_totals(&continued), block_totals(&oracle.continuation));
        let verified = start.elapsed().as_nanos();
        if report {
            println!(
                "{} {tiles:?} capture={capture} kernels={:?} completed={:?} pair_completed={:?} pair_gpu_ns={:?} block_gpu_ns={:?} issued={work} block_work={block_work:?} synchronized_ns={synchronized} verified_ns={verified} scratch_reuse={used_capacity} poison={poison:?} pair_capture={:?} capture_reads={capture_copies:?} output_reads={output_copies:?} digest={}",
                case.label,
                BlockPass::ALL.map(BlockPass::label),
                execution.completed,
                execution.pair.completed,
                execution.pair.intervals,
                execution.intervals,
                execution.pair.instrumentation,
                oracle.digest()
            );
        }
        Ok::<_, Error>((work, verified))
    };

    // Successful fixture warmup without intermediate readbacks, then rotate
    // the two forced M-N variants through the same complete block.
    run_success(&mut scratch, ExpertTiles::Grouped, false, false)?;
    let mut samples = [Vec::new(), Vec::new()];
    let trials = if exercise_limits { 5 } else { 1 };
    for trial in 0..trials {
        for step in 0..if routed { 2 } else { 1 } {
            let variant = (trial + step) % 2;
            let (work, verified) = run_success(
                &mut scratch,
                [ExpertTiles::Grouped, ExpertTiles::Single][variant],
                true,
                true,
            )?;
            samples[variant].push(verified);
            assert!(work > 0);
        }
    }
    for (index, samples) in samples
        .iter_mut()
        .enumerate()
        .filter(|(_, s)| !s.is_empty())
    {
        samples.sort_unstable();
        println!(
            "{} routed={routed} variant={index} verified_ns median={} worst={}",
            case.label,
            samples[samples.len() / 2],
            samples.last().unwrap()
        );
    }
    if exercise_limits {
        let before = meter.usage();
        let (work, _) = run_success(&mut scratch, ExpertTiles::Grouped, true, false)?;
        let after = meter.usage();
        assert_eq!(after.live, before.live);
        for (resource, demand) in [
            (Work, work),
            (Submissions, 2 + 2 * u128::from(routed)),
            (Waits, 2 + 2 * u128::from(routed)),
        ] {
            for available in [0, demand - 1, demand, demand + 1] {
                let other = meter.reserve(
                    Amounts::default().with(resource, meter.remaining(resource) - available),
                    Phase::Forward,
                    *placement,
                )?;
                let before = meter.usage();
                if available < demand {
                    let mut probe = BlockExecution::default();
                    let error = strict_block_run(
                        block,
                        input(),
                        &weights,
                        &mut scratch,
                        ExpertTiles::Grouped,
                        &mut probe,
                    )
                    .err()
                    .unwrap();
                    assert!(
                        matches!(error, Error::Resource(Resource { kind, cause: Cause::Limit, .. }) if kind == resource)
                    );
                    assert_eq!(probe.stats.submissions + probe.pair.stats.submissions, 0);
                    assert_eq!(meter.usage().attempted, before.attempted);
                } else {
                    run_success(&mut scratch, ExpertTiles::Grouped, true, false)?;
                }
                drop(other);
                assert_eq!(meter.usage().live, before.live);
                println!(
                    "{} {resource:?} measured={demand} available={available}",
                    case.label
                );
            }
        }
        for resource in [DeviceBytes, HostBytes, ScratchBytes] {
            // Every buffer in this test's capture scratch is shared.
            for available in [0, capacity - 1, capacity, capacity + 1] {
                let before = meter.usage();
                let other = meter.reserve(
                    Amounts::default().with(resource, meter.remaining(resource) - available),
                    Phase::Forward,
                    *placement,
                )?;
                match block.scratch(&weights, tokens, true) {
                    Ok(other_scratch) => {
                        assert!(available >= capacity);
                        assert_eq!(scratch_capacity(&other_scratch), capacity);
                    }
                    Err(error) => {
                        assert!(available < capacity);
                        assert!(
                            matches!(error, Error::Resource(Resource { kind, cause: Cause::Limit, .. }) if kind == resource)
                        );
                    }
                }
                drop(other);
                assert_eq!(meter.usage().live, before.live);
                assert_eq!(meter.usage().held, before.held);
                println!(
                    "{} {resource:?} concurrent_scratch={capacity} available={available}",
                    case.label
                );
            }
        }

        for fault in [BlockFault::GatherSubmit, BlockFault::GatherCompletion] {
            poison_block(device, &mut scratch)?;
            let before = meter.usage();
            let mut probe = BlockExecution {
                fault,
                ..BlockExecution::default()
            };
            let error = strict_block_run(
                block,
                input(),
                &weights,
                &mut scratch,
                ExpertTiles::Grouped,
                &mut probe,
            )
            .err()
            .unwrap();
            let completed_failure = fault == BlockFault::GatherCompletion;
            assert!(
                matches!(error, Error::Resource(Resource { kind, phase, cause: Cause::Device, .. })
                if (kind, phase) == if completed_failure {(Waits, Phase::Completion)} else {(Submissions, Phase::Forward)})
            );
            assert_eq!(probe.stats.submissions, 1 + usize::from(completed_failure));
            assert_eq!(probe.stats.completion_waits, probe.stats.submissions);
            assert_eq!(
                probe.stats.failed_completions,
                usize::from(completed_failure)
            );
            assert_eq!(&probe.completed[..6], &dispatches[..6]);
            assert_eq!(probe.completed[6..], [0, 0]);
            let after = meter.usage();
            assert!(after.attempted.get(Work) > before.attempted.get(Work));
            assert_eq!(
                after.failed.get(Work) - before.failed.get(Work),
                if completed_failure {
                    block_work[6] + block_work[7]
                } else {
                    0
                }
            );
            assert_eq!(after.live, before.live);
            assert_eq!(after.held, before.held);

            // A caller can explicitly choose this whole-slab CPU replay.
            // Charge the replay and retain the original Metal attempt.
            let mut cpu = Some(meter.reserve(
                Amounts::default().with(Work, work),
                Phase::Forward,
                Placement::Cpu,
            )?);
            let charged = issue(&mut cpu, DeviceCall::Work(work))?;
            let replay = BlockOracle::new(case, base, route_ref);
            finish(charged, &replay);
            assert_eq!(replay?, oracle);
            println!(
                "{} fault={fault:?} strict={error:?} submissions={} waits={} failed_waits={} replay=Cpu replay_admitted_work={work} device_work_during_replay=0",
                case.label,
                probe.stats.submissions,
                probe.stats.completion_waits,
                probe.stats.failed_completions
            );
            run_success(&mut scratch, ExpertTiles::Grouped, true, true)?;
        }
    }
    if cancel {
        let mut probe = BlockExecution {
            fault: BlockFault::CancelBeforeGather,
            ..BlockExecution::default()
        };
        let error = strict_block_run(
            block,
            input(),
            &weights,
            &mut scratch,
            ExpertTiles::Grouped,
            &mut probe,
        )
        .err()
        .unwrap();
        assert!(matches!(
            error,
            Error::Resource(Resource {
                cause: Cause::Cancelled,
                ..
            })
        ));
        assert_eq!(probe.stats.submissions, 1);
        assert_eq!(probe.completed[6..], [0, 0]);
        let before = meter.usage();
        let retry = strict_block_run(
            block,
            input(),
            &weights,
            &mut scratch,
            ExpertTiles::Grouped,
            &mut probe,
        );
        assert!(matches!(
            retry,
            Err(Error::Resource(Resource {
                cause: Cause::Cancelled,
                ..
            }))
        ));
        assert_eq!(meter.usage().attempted, before.attempted);
        println!(
            "{} cancelled after down; gather and further work refused",
            case.label
        );
    }
    Ok(oracle)
}

#[cfg(test)]
#[test]
fn pilot_metal_expert_block() -> Result<()> {
    expert_block_cpu_reference()?;
    let placement = Device::system_placement(0)?;
    autoreleasepool(|_| {
        let start = std::time::Instant::now();
        let device = Device::new_metered(Meter::new(limits(), Cancellation::default()), placement)?;
        let mut setup = TransferCounts::default();
        let router = Router::new(&device, &mut setup)?;
        let block = ExpertBlock::new(&router)?;
        println!(
            "device={:?} {placement:?} max_buffer={} working_set={} current_allocated={} unified={} entries={BLOCK_ENTRIES:?} lanes={:?} setup_ns={} table={setup:?}",
            device.object.name(),
            device.max_buffer_bytes,
            device.object.recommendedMaxWorkingSetSize(),
            device.object.currentAllocatedSize(),
            device.object.hasUnifiedMemory(),
            block.lanes,
            start.elapsed().as_nanos()
        );
        block_boundary_device(&block)?;
        expert_snapshot_cases(|case, weights| {
            for routed in [false, true] {
                check_block_on_device(&block, case, weights, routed, false, false)?;
            }
            case.reference()
        })?;
        let lanes = block.lanes[BlockPass::BasePack.kernel()];
        for groups in [lanes.saturating_sub(1).max(1), lanes, lanes + 1] {
            synthetic_block_cases(groups * DOWN_GROUP, |case, weights| {
                let limits = case.label == "ragged" && groups == lanes;
                let output = check_block_on_device(&block, case, weights, true, limits, false)?;
                Ok(output.output)
            })?;
        }
        // Cancellation is terminal for the meter. Run only the final
        // reordered fixture with injection, after the other cases drain.
        synthetic_block_cases(DOWN_GROUP, |case, weights| {
            let output = check_block_on_device(
                &block,
                case,
                weights,
                true,
                false,
                case.label == "reordered",
            )?;
            Ok(output.output)
        })?;
        Ok(())
    })
}
