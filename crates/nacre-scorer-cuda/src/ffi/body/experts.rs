use std::sync::Mutex;

use nacre_model::ExpertSlot;
use nacre_scorer::{
    allowance::{
        Amounts, Attempt, Cancellation, Cause, DeviceCall, Hold, Meter, Outcome, Phase, Placement,
        Resource, ResourceKind,
    },
    routing::WINNERS,
};

use super::*;

const THREADS: u32 = 64;
const TOKEN_TILE: usize = THREADS as usize / 4;
// Two attempts per kernel, one per audit fill, one per readback.
const EXPERT_PENDING: usize = 2 * 8 + 5 + 6;

#[derive(Clone)]
pub(super) struct GroupedKernels {
    swiglu: CudaFunction,
    down: CudaFunction,
    finish: CudaFunction,
}

impl GroupedKernels {
    pub(super) fn load(module: &Arc<CudaModule>) -> Result<Self> {
        Ok(Self {
            swiglu: module.load_function("expert_project_swiglu")?,
            down: module.load_function("expert_project_down")?,
            finish: module.load_function("expert_finish_grouped")?,
        })
    }

    pub(super) fn supports(
        stream: &Arc<CudaStream>,
        experts: &[RoutedExpert<'_>],
        shared: [Layer<'_>; 3],
    ) -> bool {
        shared[0].projection.rows.is_multiple_of(16)
            && experts.iter().all(|expert| {
                expert.layers.iter().zip(shared).zip([64, 64, 16]).all(
                    |((&layer, shared), group)| {
                        let projection = layer.projection;
                        layer.group == group
                            && projection
                                .first
                                .checked_add(projection.rows)
                                .is_some_and(|end| end <= projection.matrix.rows)
                            && Arc::ptr_eq(
                                projection.matrix.codes.stream().context(),
                                stream.context(),
                            )
                            && projection.rows == shared.projection.rows
                            && projection.matrix.groups == shared.projection.matrix.groups
                            && projection.matrix.groups <= PACKED16_MAX_GROUPS as usize / 4
                    },
                )
            })
    }
}

/// Warm submissions retain these immutable weights through completion.
/// The other callers own their matrices on the submitting stream.
fn matrix_addresses(stream: &CudaStream, layer: Layer<'_>) -> [u64; 2] {
    let matrix = layer.projection.matrix;
    let (codes, _codes) = matrix.codes.device_ptr(stream);
    let (scales, _scales) = matrix.scales.device_ptr(stream);
    let scale_offset = layer.projection.first * matrix.groups * size_of::<u32>();
    [
        codes + (scale_offset * matrix.words) as u64,
        scales + scale_offset as u64,
    ]
}

impl Body<'_> {
    pub(super) fn grouped_experts(
        &mut self,
        input: &Rows,
        experts: &[RoutedExpert<'_>],
        shared: [Layer<'_>; 3],
        assignments: &[u32],
        weights: &[u32],
    ) -> Result<Rows> {
        use nacre_scorer::routing::WINNERS;

        // An inverse record is a 16-bit index into this slab's assignments.
        const { assert!(LAUNCH_TOKENS * WINNERS <= u16::MAX as usize) };
        let n = assignments.len();
        let inverse_end = n + n.div_ceil(4);
        let tile_count: usize = experts
            .iter()
            .map(|expert| expert.rows.len().div_ceil(TOKEN_TILE))
            .sum();
        let mut table = buffer(inverse_end + 7 * experts.len() + tile_count)?;
        table.extend(
            assignments
                .iter()
                .zip(weights)
                .map(|(&row, &weight)| u64::from(row) | (u64::from(weight) << 32)),
        );
        table.resize(inverse_end, 0);
        let mut fanout = vec![0; input.rows];
        for (index, &row) in assignments.iter().enumerate() {
            let row = row as usize;
            let slot = WINNERS * row + fanout[row];
            table[n + slot / 4] |= (index as u64) << (16 * (slot % 4));
            fanout[row] += 1;
        }
        let mut offset = 0;
        for expert in experts {
            for layer in expert.layers {
                table.extend(matrix_addresses(self.stream, layer));
            }
            table.push(offset as u64 | ((expert.rows.len() as u64) << 32));
            offset += expert.rows.len();
        }
        let tile_offset = table.len() as u32;
        for (index, expert) in experts.iter().enumerate() {
            table.extend(
                (0..expert.rows.len())
                    .step_by(TOKEN_TILE)
                    .map(|start| index as u64 | ((start as u64) << 32)),
            );
        }
        let mut routes = self.scratch.counts.get(self.stream, table.len())?;
        self.host.upload_u64.push(table);
        self.stats.upload(
            self.stream,
            "CUDA grouped expert routes",
            self.host.upload_u64.last().unwrap(),
            &mut *routes,
        )?;
        let kernels = self.kernels.grouped.as_ref().unwrap();
        let gate_width = shared[0].projection.rows;
        let gate_groups = shared[0].projection.matrix.groups as u32;
        let down_width = shared[2].projection.rows;
        let down_groups = shared[2].projection.matrix.groups as u32;
        let packed = self.pack(input, 64)?;
        let mut codes = self
            .scratch
            .codes
            .get(self.stream, extent(n, gate_width / 4)?)?;
        let mut scales = self
            .scratch
            .codes
            .get(self.stream, extent(n, gate_width / 16)?)?;
        let n32 = n as u32;
        let gate_rows = gate_width as u32;
        let down_rows = down_width as u32;
        let mut activation_counts = self.counters.slice_mut(input.rows..input.rows + n);

        let mut project = self.stream.launch_builder(&kernels.swiglu);
        project
            .arg(&routes)
            .arg(&n32)
            .arg(&tile_offset)
            .arg(&packed.codes)
            .arg(&packed.scales)
            .arg(&gate_rows)
            .arg(&gate_groups)
            .arg(&self.tables.sigmoids)
            .arg(&mut codes)
            .arg(&mut scales)
            .arg(&mut activation_counts);
        let config = LaunchConfig {
            grid_dim: (gate_rows.div_ceil(16), tile_count as u32, 1),
            block_dim: (THREADS, 1, 1),
            shared_mem_bytes: 0,
        };
        *self.launches += 1;
        enqueue(
            project,
            config,
            self.stream,
            self.timing,
            BodyKernel::RoutedExperts,
        )?;
        self.packing.record_fused();

        let mut routed = self.output(n, down_width)?;
        let mut activation_counts = self.counters.slice_mut(input.rows..input.rows + n);
        let mut project = self.stream.launch_builder(&kernels.down);
        project
            .arg(&routes)
            .arg(&n32)
            .arg(&tile_offset)
            .arg(&codes)
            .arg(&scales)
            .arg(&down_rows)
            .arg(&down_groups)
            .arg(&mut activation_counts)
            .arg(&mut routed.values);
        let config = LaunchConfig {
            grid_dim: (down_rows.div_ceil(16), tile_count as u32, 1),
            ..config
        };
        *self.launches += 1;
        enqueue(
            project,
            config,
            self.stream,
            self.timing,
            BodyKernel::RoutedExperts,
        )?;

        self.count_rows = 0..input.rows;
        let ProjectedRows {
            rows: mut output,
            flags,
        } = self.network_output(input, shared, None)?;
        let (mut counts, assignment_counts) = self.counters.split_at_mut(input.rows);
        let assignment_counts = assignment_counts.as_view();
        let winners = WINNERS as u32;
        let mut finish = self.stream.launch_builder(&kernels.finish);
        finish
            .arg(&routes)
            .arg(&n32)
            .arg(&winners)
            .arg(&routed.values)
            .arg(&assignment_counts)
            .arg(&mut output.values)
            .arg(&flags)
            .arg(&mut counts)
            .arg(&down_rows);
        *self.launches += 1;
        enqueue(
            finish,
            row_grid(input.rows, down_width)?,
            self.stream,
            self.timing,
            BodyKernel::RoutedExperts,
        )?;
        Ok(output)
    }
}

#[derive(Clone)]
pub(super) struct ResidentKernels {
    route: [CudaFunction; 5],
    swiglu: CudaFunction,
    down: CudaFunction,
    finish: CudaFunction,
}

impl ResidentKernels {
    pub(super) fn load(module: &Arc<CudaModule>) -> Result<Self> {
        Ok(Self {
            route: [
                module.load_function("router_select")?,
                module.load_function("router_rank")?,
                module.load_function("router_prefix")?,
                module.load_function("router_scatter")?,
                module.load_function("router_expert_tiles")?,
            ],
            swiglu: module.load_function("resident_expert_swiglu")?,
            down: module.load_function("resident_expert_down")?,
            finish: module.load_function("resident_expert_finish")?,
        })
    }
}

/// Bound with the weight upload and shared only by workers of this snapshot.
pub(crate) struct BoundExperts {
    descriptors: CudaSlice<u64>,
    metadata: CudaSlice<i32>,
    shape: ExpertShape,
}

#[derive(Clone, Copy)]
pub(super) struct ExpertShape {
    pub(super) slots: u32,
    pub(super) enabled: usize,
    pub(super) input_width: usize,
    pub(super) gate_rows: u32,
    pub(super) down_rows: u32,
    pub(super) input_groups: u32,
    pub(super) input_group: usize,
    pub(super) down_groups: u32,
}

fn resource(
    placement: Placement,
    kind: ResourceKind,
    cause: Cause,
    n: u128,
    limit: u128,
) -> CudaError {
    Error::from(Resource {
        kind,
        phase: Phase::Forward,
        placement,
        cause,
        requested: n,
        available: limit,
        used: 0,
    })
    .into()
}

fn width_u32(width: usize, placement: Placement) -> Result<u32> {
    u32::try_from(width).map_err(|_| {
        resource(
            placement,
            ResourceKind::ScratchBytes,
            Cause::SizeOverflow,
            width as u128,
            u32::MAX as u128,
        )
    })
}

fn placement(stream: &CudaStream) -> Placement {
    Placement::Cuda {
        ordinal: stream.context().ordinal() as u32,
        stream: 0,
    }
}

impl Device {
    pub(crate) fn bind_experts(
        &mut self,
        slots: &[ExpertSlot],
        bias: &[i32],
        experts: &[Option<[Layer<'_>; 3]>],
        input_width: usize,
        output_width: usize,
    ) -> Result<Arc<BoundExperts>> {
        let stream = &self.stream;
        let placement = placement(stream);
        if self.body_kernels.resident_experts.is_none() {
            return Err(resource(
                placement,
                ResourceKind::Workers,
                Cause::Device,
                1,
                0,
            ));
        }
        let count = width_u32(slots.len(), placement)?;
        let enabled = slots.iter().filter(|slot| slot.enabled).count();
        if enabled < WINNERS
            || slots.len() != bias.len()
            || slots.len() != experts.len()
            || slots.windows(2).any(|pair| pair[0].id >= pair[1].id)
            || bias
                .iter()
                .any(|&v| v.unsigned_abs() > nacre_scorer::M as u32)
        {
            return Err(Error::Shape("CUDA expert slot metadata").into());
        }
        let first = experts
            .iter()
            .flatten()
            .next()
            .ok_or(Error::Shape("CUDA experts"))?;
        let gate_width = first[0].projection.rows;
        let gate_rows = width_u32(gate_width, placement)?;
        let down_rows = width_u32(output_width, placement)?;
        let input_group = first[0].group;
        if !matches!(input_group, 16 | 32 | 64) || !input_width.is_multiple_of(input_group) {
            return Err(Error::Shape("CUDA grouped expert input width").into());
        }
        let input_groups = width_u32(input_width / input_group, placement)?;
        let down_groups = width_u32(gate_width.div_ceil(16), placement)?;
        let descriptor_words = slots.len().checked_mul(6).ok_or_else(|| {
            resource(
                placement,
                ResourceKind::DeviceBytes,
                Cause::SizeOverflow,
                count as u128 * 48,
                0,
            )
        })?;
        let mut descriptors = buffer(descriptor_words)?;
        for (slot, layers) in slots.iter().zip(experts) {
            match (slot.enabled, layers) {
                (false, None) => descriptors.extend([0; 6]),
                (true, Some(layers)) => {
                    let expected = [
                        (gate_width, input_groups, input_group),
                        (gate_width, input_groups, input_group),
                        (output_width, down_groups, 16),
                    ];
                    for (&layer, (rows, groups, group)) in layers.iter().zip(expected) {
                        let p = layer.projection;
                        if layer.group != group
                            || p.rows != rows
                            || p.matrix.groups != groups as usize
                            || p.matrix.words != group / 4
                            || p.first
                                .checked_add(p.rows)
                                .is_none_or(|end| end > p.matrix.rows)
                            || !Arc::ptr_eq(p.matrix.codes.stream().context(), stream.context())
                        {
                            return Err(Error::Shape("CUDA resident expert projection").into());
                        }
                        descriptors.extend(matrix_addresses(stream, layer));
                    }
                }
                _ => return Err(Error::Shape("CUDA enabled expert projections").into()),
            }
        }
        let mut metadata = buffer(extent(slots.len(), 2)?)?;
        metadata.extend_from_slice(bias);
        metadata.extend(slots.iter().map(|slot| i32::from(slot.enabled)));
        let bytes = descriptors.len() as u128 * 8 + metadata.len() as u128 * 4;
        let (free, _) = stream.context().mem_get_info().map_err(|error| CudaError {
            error: resource(
                placement,
                ResourceKind::DeviceBytes,
                Cause::Measurement,
                bytes,
                0,
            )
            .error,
            detail: Some(error.to_string()),
        })?;
        if bytes > free as u128 {
            return Err(resource(
                placement,
                ResourceKind::DeviceBytes,
                Cause::Limit,
                bytes,
                free as u128,
            ));
        }
        let binding = Arc::new(BoundExperts {
            descriptors: write_buffer(stream, descriptors.len())?,
            metadata: write_buffer(stream, metadata.len())?,
            shape: ExpertShape {
                slots: count,
                enabled,
                input_width,
                gate_rows,
                down_rows,
                input_groups,
                input_group,
                down_groups,
            },
        });
        let counts = &mut self.counts;
        let host = self.transfers.submit(
            HostStaging {
                body: Staging {
                    upload_u64: vec![descriptors],
                    upload_i32: vec![metadata],
                    expert_weights: Some(binding),
                    ..Default::default()
                },
                ..Default::default()
            },
            |host| {
                let binding = Arc::get_mut(host.body.expert_weights.as_mut().unwrap()).unwrap();
                counts.upload(
                    stream,
                    "CUDA snapshot expert descriptors",
                    &host.body.upload_u64[0],
                    &mut binding.descriptors,
                )?;
                counts.upload(
                    stream,
                    "CUDA snapshot router metadata",
                    &host.body.upload_i32[0],
                    &mut binding.metadata,
                )
            },
        )?;
        Ok(host.body.expert_weights.unwrap())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExpertFault {
    None,
    #[cfg(test)]
    BeforeDown,
}

#[derive(Clone, Copy)]
pub(super) struct ExpertLayout {
    rows: u32,
    routes: u32,
    assignment_words: usize,
    bucket_words: usize,
    tile_words: usize,
    packed_groups: usize,
    down_cells: usize,
    audit_cells: usize,
    histogram: bool,
    audit: bool,
    work: [u128; 8],
}

impl ExpertLayout {
    pub(super) fn new(
        rows: usize,
        weights: ExpertShape,
        histogram: bool,
        audit: bool,
        at: Placement,
    ) -> Result<Self> {
        if rows == 0 {
            return Err(Error::Shape("empty CUDA expert slab").into());
        }
        let routes = rows as u128 * WINNERS as u128;
        let slots = u128::from(weights.slots);
        let packed = routes * u128::from(weights.down_groups);
        let output = routes * u128::from(weights.down_rows);
        let trace = if audit {
            routes * u128::from(weights.gate_rows) * 3
        } else {
            1
        };
        let measure = |elements: u128, size: usize| {
            let bytes = elements * size as u128;
            if bytes > isize::MAX as u128 {
                return Err(resource(
                    at,
                    ResourceKind::ScratchBytes,
                    Cause::SizeOverflow,
                    bytes,
                    isize::MAX as u128,
                ));
            }
            Ok(elements as usize)
        };
        let nonempty = routes.min(weights.enabled as u128);
        // Every tile beyond the first in a bucket requires another
        // TOKEN_TILE assignments in that bucket.
        let tiles = nonempty + (routes - nonempty) / TOKEN_TILE as u128;
        let routes32 = u32::try_from(routes).map_err(|_| {
            resource(
                at,
                ResourceKind::ScratchBytes,
                Cause::SizeOverflow,
                routes,
                u32::MAX as u128,
            )
        })?;
        Ok(Self {
            rows: width_u32(rows, at)?,
            routes: routes32,
            assignment_words: measure(routes * 4, size_of::<u32>())?,
            bucket_words: measure(2 * slots + 1 + routes, size_of::<u32>())?,
            tile_words: measure(1 + tiles, size_of::<u64>())?,
            packed_groups: measure(4 * packed, size_of::<u32>())? / 4,
            down_cells: measure(output, size_of::<i32>())?,
            audit_cells: measure(trace, size_of::<i32>())?,
            histogram,
            audit,
            work: [
                rows as u128 * slots,
                routes * slots,
                slots,
                routes,
                slots + routes,
                tiles
                    * u128::from(weights.gate_rows.div_ceil(16))
                    * 16
                    * TOKEN_TILE as u128
                    * u128::from(weights.input_groups)
                    * weights.input_group as u128
                    * 2,
                tiles
                    * u128::from(weights.down_rows.div_ceil(16))
                    * 16
                    * TOKEN_TILE as u128
                    * u128::from(weights.down_groups)
                    * 16,
                output,
            ],
        })
    }

    fn device_bytes(self) -> u128 {
        (self.assignment_words as u128
            + self.bucket_words as u128
            + 5 * self.packed_groups as u128
            + self.down_cells as u128
            + self.audit_cells as u128
            + 2)
            * 4
            + (self.tile_words as u128 + u128::from(self.routes)) * 8
    }

    pub(super) fn demand(self, slots: u32) -> Amounts {
        let histogram = u128::from(slots) * 4 * u128::from(self.histogram);
        let audit = u128::from(self.audit)
            * ((self.audit_cells as u128
                + self.assignment_words as u128
                + self.bucket_words as u128
                + self.down_cells as u128)
                * 4
                + self.tile_words as u128 * 8);
        use ResourceKind::*;
        Amounts::default()
            .with(DeviceBytes, self.device_bytes())
            .with(ScratchBytes, self.device_bytes())
            .with(
                HostBytes,
                histogram + audit + EXPERT_PENDING as u128 * size_of::<Attempt>() as u128,
            )
            .with(
                DownloadCalls,
                u128::from(self.histogram) + 5 * u128::from(self.audit),
            )
            .with(DownloadBytes, histogram + audit)
            .with(SetupCalls, 11 + 5 * u128::from(self.audit))
            .with(Submissions, self.work.len() as u128)
            .with(Work, self.work.into_iter().sum())
            .with(Waits, 2)
    }

    pub(super) fn projection_grid(self, rows: u32, limit: u32) -> Result<LaunchConfig> {
        let blocks = (self.tile_words as u64 - 1) * u64::from(rows.div_ceil(16));
        grid(blocks.min(u64::from(limit)) as usize, THREADS)
    }
}

pub(super) struct ExpertWork {
    assignments: Option<CudaSlice<u32>>,
    buckets: Option<CudaSlice<u32>>,
    tiles: Option<CudaSlice<u64>>,
    sources: Option<CudaSlice<u64>>,
    route_trace: Option<CudaSlice<i64>>,
    gates: Option<CudaSlice<i32>>,
    codes: Option<CudaSlice<u32>>,
    scales: Option<CudaSlice<u32>>,
    down: Option<CudaSlice<i32>>,
    pending: Vec<Attempt>,
    hold: Hold,
    layout: ExpertLayout,
    placement: Placement,
    max_grid_x: u32,
}

pub(super) type ExpertRun = Arc<Mutex<ExpertWork>>;

impl ExpertWork {
    fn new(
        stream: &Arc<CudaStream>,
        weights: &BoundExperts,
        rows: usize,
        meter: &Meter,
        histogram: bool,
        audit: bool,
    ) -> Result<Self> {
        let placement = placement(stream);
        let layout = ExpertLayout::new(rows, weights.shape, histogram, audit, placement)?;
        let demand = layout.demand(weights.shape.slots);
        let mut hold = meter.reserve(demand, Phase::Forward, placement)?;
        let measurement = hold.issue(DeviceCall::Setup)?;
        let free = stream.context().mem_get_info().map_err(|err| CudaError {
            error: resource(
                placement,
                ResourceKind::DeviceBytes,
                Cause::Measurement,
                layout.device_bytes(),
                0,
            )
            .error,
            detail: Some(err.to_string()),
        });
        measurement.finish(if free.is_ok() {
            Outcome::Completed
        } else {
            Outcome::Failed
        });
        let (free, _) = free?;
        if layout.device_bytes() > free as u128 {
            return Err(resource(
                placement,
                ResourceKind::DeviceBytes,
                Cause::Limit,
                layout.device_bytes(),
                free as u128,
            ));
        }
        let attribute = hold.issue(DeviceCall::Setup)?;
        let grid = stream
            .context()
            .attribute(cudarc::driver::sys::CUdevice_attribute::CU_DEVICE_ATTRIBUTE_MAX_GRID_DIM_X);
        let max_grid_x = grid.ok().filter(|&value| value > 0);
        attribute.finish(if max_grid_x.is_some() {
            Outcome::Completed
        } else {
            Outcome::Failed
        });
        let max_grid_x = max_grid_x.ok_or_else(|| {
            resource(
                placement,
                ResourceKind::Submissions,
                Cause::Measurement,
                1,
                0,
            )
        })? as u32;
        let pending = buffer(EXPERT_PENDING)?;
        hold.record_allocation(Amounts::default().with(
            ResourceKind::HostBytes,
            (pending.capacity() * size_of::<Attempt>()) as u128,
        ))?;
        Ok(Self {
            assignments: None,
            buckets: None,
            tiles: None,
            sources: None,
            route_trace: None,
            gates: None,
            codes: None,
            scales: None,
            down: None,
            pending,
            hold,
            layout,
            placement,
            max_grid_x,
        })
    }

    fn allocate<T: DeviceRepr>(
        &mut self,
        stream: &Arc<CudaStream>,
        n: usize,
    ) -> Result<CudaSlice<T>> {
        let attempt = self.hold.issue(DeviceCall::Setup)?;
        let result = write_buffer(stream, n);
        attempt.finish(if result.is_ok() {
            Outcome::Completed
        } else {
            Outcome::Failed
        });
        let result = result.map_err(|error| CudaError {
            error: resource(
                self.placement,
                ResourceKind::DeviceBytes,
                Cause::Allocation,
                n as u128 * size_of::<T>() as u128,
                0,
            )
            .error,
            detail: Some(error.to_string()),
        })?;
        let bytes = result.num_bytes() as u128;
        self.hold.record_allocation(
            Amounts::default()
                .with(ResourceKind::DeviceBytes, bytes)
                .with(ResourceKind::ScratchBytes, bytes),
        )?;
        Ok(result)
    }

    pub(super) fn issue_wait(&mut self) -> Result<Attempt> {
        Ok(self.hold.issue(DeviceCall::Wait)?)
    }

    pub(super) fn complete(&mut self, completed: bool) {
        if !completed {
            self.hold.quarantine();
        }
        for attempt in self.pending.drain(..) {
            attempt.finish(if completed {
                Outcome::Completed
            } else {
                Outcome::Uncertain
            });
        }
    }
}

#[derive(Default)]
pub(super) struct ExpertAudit {
    pub(super) assignments: Vec<u32>,
    pub(super) buckets: Vec<u32>,
    pub(super) tiles: Vec<u64>,
    pub(super) gates: Vec<i32>,
    pub(super) down: Vec<i32>,
}

pub(crate) fn local_expert_meter() -> Meter {
    use ResourceKind::*;
    // The warm routed-block interface carries no operation allowance. Use
    // independent checked demands and observed free device memory here.
    let limits = [
        HostBytes,
        DeviceBytes,
        ScratchBytes,
        Work,
        DownloadCalls,
        DownloadBytes,
        SetupCalls,
        Submissions,
        Waits,
    ]
    .into_iter()
    .fold(Amounts::default(), |limits, kind| {
        limits.with(kind, u128::MAX)
    });
    Meter::new(limits, Cancellation::default())
}

impl Device {
    pub(crate) fn expert_body<T>(
        &mut self,
        rows: usize,
        weights: Arc<BoundExperts>,
        meter: &Meter,
        histogram: bool,
        audit: bool,
        run: impl FnOnce(&mut Body<'_>) -> Result<T>,
    ) -> Result<(T, Staging)> {
        self.transfers.ready()?;
        if !Arc::ptr_eq(
            weights.descriptors.stream().context(),
            self.stream.context(),
        ) {
            return Err(resource(
                placement(&self.stream),
                ResourceKind::DeviceBytes,
                Cause::StaleBinding,
                0,
                0,
            ));
        }
        let work = ExpertWork::new(&self.stream, &weights, rows, meter, histogram, audit)?;
        let at = work.placement;
        let result = self.body_with_staging(
            rows,
            Staging {
                expert_work: Some(Arc::new(Mutex::new(work))),
                expert_weights: Some(weights),
                ..Default::default()
            },
            run,
        );
        if self.transfers.ready().is_err()
            && result
                .as_ref()
                .is_err_and(|error| !matches!(error.error, Error::Resource(_)))
        {
            return Err(Error::from(Resource {
                kind: ResourceKind::Waits,
                phase: Phase::Completion,
                placement: at,
                cause: Cause::Device,
                requested: 1,
                available: 0,
                used: 1,
            })
            .into());
        }
        let output = result?;
        meter.cancellation().check(Phase::Completion, at)?;
        Ok(output)
    }
}

fn poison<T: DeviceRepr>(
    stream: &Arc<CudaStream>,
    storage: &mut CudaSlice<T>,
    hold: &mut Hold,
    pending: &mut Vec<Attempt>,
) -> Result<()> {
    let attempt = hold.issue(DeviceCall::Setup)?;
    let bytes = storage.num_bytes();
    let (ptr, _access) = storage.device_ptr_mut(stream);
    // SAFETY: This stream owns the checked allocation, and all bit patterns
    // are valid for the integer arrays passed here. The next launch is ordered.
    driver("CUDA expert audit poison", unsafe {
        cudarc::driver::result::memset_d8_async(ptr, 0x80, bytes, stream.cu_stream())
    })?;
    pending.push(attempt);
    Ok(())
}

impl Body<'_> {
    pub(crate) fn resident_experts(
        &mut self,
        input: &Rows,
        router: Layer<'_>,
        shared: [Layer<'_>; 3],
        fault: ExpertFault,
    ) -> Result<Rows> {
        let binding = self
            .host
            .expert_weights
            .clone()
            .ok_or(Error::Projection("missing CUDA expert binding"))?;
        let running = self
            .host
            .expert_work
            .clone()
            .ok_or(Error::Projection("missing CUDA expert submission"))?;
        let mut work = running
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let shape = binding.shape;
        let layout = work.layout;
        let maximum_grid = work.max_grid_x;
        let kernels = self
            .kernels
            .resident_experts
            .as_ref()
            .ok_or(Error::Projection("missing CUDA grouped kernels"))?;
        self.check_rows(input, shape.input_width)?;
        if shape.slots as usize != router.projection.rows
            || router.group != shape.input_group
            || shared[0].group != shape.input_group
            || shared[1].group != shape.input_group
            || shared[2].group != 16
            || shared[2].projection.rows != shape.down_rows as usize
        {
            return Err(Error::Shape("CUDA resident expert chain").into());
        }

        work.assignments = Some(work.allocate(self.stream, layout.assignment_words)?);
        work.buckets = Some(work.allocate(self.stream, layout.bucket_words)?);
        work.tiles = Some(work.allocate(self.stream, layout.tile_words)?);
        work.sources = Some(work.allocate(self.stream, layout.routes as usize)?);
        work.route_trace = Some(work.allocate(self.stream, 1)?);
        work.codes = Some(work.allocate(self.stream, 4 * layout.packed_groups)?);
        work.scales = Some(work.allocate(self.stream, layout.packed_groups)?);
        work.down = Some(work.allocate(self.stream, layout.down_cells)?);
        work.gates = Some(work.allocate(self.stream, layout.audit_cells)?);
        let ExpertWork {
            assignments,
            buckets,
            tiles,
            sources,
            route_trace,
            codes,
            scales,
            down,
            gates,
            pending,
            hold,
            placement,
            ..
        } = &mut *work;
        let (assignments, buckets, tiles, sources) = (
            assignments.as_mut().unwrap(),
            buckets.as_mut().unwrap(),
            tiles.as_mut().unwrap(),
            sources.as_mut().unwrap(),
        );
        let (codes, scales, down, gates) = (
            codes.as_mut().unwrap(),
            scales.as_mut().unwrap(),
            down.as_mut().unwrap(),
            gates.as_mut().unwrap(),
        );
        if layout.audit {
            poison(self.stream, gates, hold, pending)?;
            poison(self.stream, down, hold, pending)?;
            poison(self.stream, assignments, hold, pending)?;
            poison(self.stream, buckets, hold, pending)?;
            poison(self.stream, tiles, hold, pending)?;
        }
        self.counters = self
            .scratch
            .counts
            .zeros(self.stream, input.rows + layout.routes as usize)?;
        let packed = self.pack(input, shape.input_group)?;
        let logits = self.project_with_kernel(
            input.rows,
            &packed.codes,
            &packed.scales,
            router.projection,
            None,
        )?;
        let logits = self.count_projection(logits, BodyKernel::Projection)?;
        let n = layout.routes;
        let s = shape.slots;
        let rows = layout.rows;
        let [select, rank, prefix, scatter, active_tiles] = &kernels.route;
        let [
            select_work,
            rank_work,
            prefix_work,
            scatter_work,
            tile_work,
            pair_work,
            down_work,
            gather_work,
        ] = layout.work;
        let mut args = self.stream.launch_builder(select);
        args.arg(&logits.values)
            .arg(&binding.metadata)
            .arg(&self.tables.sigmoids)
            .arg(&rows)
            .arg(&s)
            .arg(&0u32)
            .arg(&mut *assignments)
            .arg(route_trace.as_mut().unwrap());
        self.launch_expert(
            args,
            grid(input.rows.div_ceil(BLOCK as usize), BLOCK)?,
            hold,
            pending,
            select_work,
        )?;

        let mut args = self.stream.launch_builder(rank);
        args.arg(&n)
            .arg(&s)
            .arg(&mut *assignments)
            .arg(&mut *buckets);
        self.launch_expert(
            args,
            grid((s as usize).div_ceil(BLOCK as usize), BLOCK)?,
            hold,
            pending,
            rank_work,
        )?;

        let mut args = self.stream.launch_builder(prefix);
        args.arg(&s).arg(&mut *buckets);
        self.launch_expert(args, grid(1, 1)?, hold, pending, prefix_work)?;

        let mut args = self.stream.launch_builder(scatter);
        args.arg(&n)
            .arg(&s)
            .arg(&mut *assignments)
            .arg(&mut *buckets);
        self.launch_expert(
            args,
            grid((n as usize).div_ceil(BLOCK as usize), BLOCK)?,
            hold,
            pending,
            scatter_work,
        )?;

        let mut args = self.stream.launch_builder(active_tiles);
        args.arg(&n)
            .arg(&s)
            .arg(&*buckets)
            .arg(&mut *tiles)
            .arg(&mut *sources);
        self.launch_expert(args, grid(1, 1)?, hold, pending, tile_work)?;

        let mut args = self.stream.launch_builder(&kernels.swiglu);
        let input_words = (shape.input_group / 4) as u32;
        let trace_stride = if layout.audit {
            3 * u64::from(shape.gate_rows)
        } else {
            0
        };
        let mut assignment_counts = self.counters.slice_mut(input.rows..);
        args.arg(&binding.descriptors)
            .arg(&*buckets)
            .arg(&s)
            .arg(&*tiles)
            .arg(&*sources)
            .arg(&packed.codes)
            .arg(&packed.scales)
            .arg(&shape.gate_rows)
            .arg(&shape.input_groups)
            .arg(&input_words)
            .arg(&self.tables.sigmoids)
            .arg(&mut *codes)
            .arg(&mut *scales)
            .arg(&mut assignment_counts)
            .arg(&mut *gates)
            .arg(&trace_stride);
        *self.launches += 1;
        submit_expert(
            args,
            layout.projection_grid(shape.gate_rows, maximum_grid)?,
            self.stream,
            self.timing,
            hold,
            pending,
            pair_work,
        )?;
        self.packing.record_fused();

        #[cfg(test)]
        if fault == ExpertFault::BeforeDown {
            hold.issue(DeviceCall::Submit)?.finish(Outcome::Failed);
            return Err(resource(
                *placement,
                ResourceKind::Submissions,
                Cause::Device,
                1,
                0,
            ));
        }
        let _ = (fault, placement);
        let mut args = self.stream.launch_builder(&kernels.down);
        let mut assignment_counts = self.counters.slice_mut(input.rows..);
        args.arg(&binding.descriptors)
            .arg(&*buckets)
            .arg(&s)
            .arg(&*tiles)
            .arg(&*codes)
            .arg(&*scales)
            .arg(&shape.down_rows)
            .arg(&shape.down_groups)
            .arg(&mut assignment_counts)
            .arg(&mut *down);
        *self.launches += 1;
        submit_expert(
            args,
            layout.projection_grid(shape.down_rows, maximum_grid)?,
            self.stream,
            self.timing,
            hold,
            pending,
            down_work,
        )?;

        let gate = self.project_with_kernel(
            input.rows,
            &packed.codes,
            &packed.scales,
            shared[0].projection,
            None,
        )?;
        let up = self.project_with_kernel(
            input.rows,
            &packed.codes,
            &packed.scales,
            shared[1].projection,
            None,
        )?;
        let shared_input = self.swiglu_pack(&gate, &up, shared[2])?;
        let ProjectedRows {
            rows: mut output,
            flags,
        } = self.project_with_kernel(
            input.rows,
            &shared_input.codes,
            &shared_input.scales,
            shared[2].projection,
            None,
        )?;
        let (mut counts, assignment_counts) = self.counters.split_at_mut(input.rows);
        let assignment_counts = assignment_counts.as_view();
        let mut args = self.stream.launch_builder(&kernels.finish);
        args.arg(&*assignments)
            .arg(&*down)
            .arg(&assignment_counts)
            .arg(&mut output.values)
            .arg(&flags)
            .arg(&mut counts)
            .arg(&shape.down_rows);
        *self.launches += 1;
        submit_expert(
            args,
            row_grid(input.rows, output.width)?,
            self.stream,
            self.timing,
            hold,
            pending,
            gather_work,
        )?;

        let mut readback = ExpertReadback {
            stream: self.stream,
            stats: self.stats,
            hold,
            pending,
        };
        if layout.histogram {
            readback.get(
                &buckets.slice(..s as usize),
                &mut self.host.expert_histogram,
                u32::MAX,
            )?;
        }
        if layout.audit {
            let audit = &mut self.host.expert_audit;
            readback.get(assignments, &mut audit.assignments, u32::MAX)?;
            readback.get(buckets, &mut audit.buckets, u32::MAX)?;
            readback.get(tiles, &mut audit.tiles, u64::MAX)?;
            readback.get(gates, &mut audit.gates, i32::MIN)?;
            readback.get(down, &mut audit.down, i32::MIN)?;
        }
        Ok(output)
    }

    fn launch_expert(
        &mut self,
        args: cudarc::driver::LaunchArgs<'_>,
        config: LaunchConfig,
        hold: &mut Hold,
        pending: &mut Vec<Attempt>,
        work: u128,
    ) -> Result<()> {
        *self.launches += 1;
        submit_expert(args, config, self.stream, self.timing, hold, pending, work)
    }
}

fn submit_expert(
    mut args: cudarc::driver::LaunchArgs<'_>,
    config: LaunchConfig,
    stream: &CudaStream,
    timing: &mut Timing,
    hold: &mut Hold,
    pending: &mut Vec<Attempt>,
    work: u128,
) -> Result<()> {
    let events = timing.start(stream)?;
    let work = hold.issue(DeviceCall::Work(work))?;
    let submit = hold.issue(DeviceCall::Submit)?;
    // SAFETY: The grouped launch ABIs match their checked layouts. All
    // aliases and writes are ordered on this stream, and the staging
    // guard owns the plan, descriptors, and host readbacks through completion.
    let result = budget::launch(|| {
        driver("CUDA resident expert kernel", unsafe {
            args.launch(config)
        })
    });
    if let Err(error) = result {
        submit.finish(Outcome::Failed);
        work.finish(Outcome::Failed);
        return Err(error);
    }
    pending.extend([submit, work]);
    timing.finish(stream, BodyKernel::RoutedExperts.into(), events)
}

struct ExpertReadback<'a> {
    stream: &'a Arc<CudaStream>,
    stats: &'a mut TransferCounts,
    hold: &'a mut Hold,
    pending: &'a mut Vec<Attempt>,
}

impl ExpertReadback<'_> {
    fn get<T: DeviceRepr + Copy>(
        &mut self,
        source: &impl DevicePtr<T>,
        host: &mut Vec<T>,
        sentinel: T,
    ) -> Result<()> {
        *host = buffer(source.len())?;
        host.resize(source.len(), sentinel);
        self.hold.record_allocation(Amounts::default().with(
            ResourceKind::HostBytes,
            host.capacity() as u128 * size_of::<T>() as u128,
        ))?;
        let copy = self
            .hold
            .issue(DeviceCall::Download(source.num_bytes() as u128))?;
        self.stats
            .download(self.stream, "CUDA expert diagnostic download", source, host)?;
        self.pending.push(copy);
        Ok(())
    }
}
