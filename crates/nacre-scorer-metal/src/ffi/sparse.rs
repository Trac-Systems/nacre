//! Resident causal pool selection and attention for one sequence.

use std::ops::Range;

use nacre_scorer::{
    Error, Result, T,
    nonlinear::{EXP_C, LN2, inverse_root},
    sparse::{POOL_SIZE, SELECTED_POOLS},
};

use super::{
    packing::{RawRows, RawView},
    *,
};

/// A checked row range on the worker that owns the input buffer.
pub(super) struct SparseRows<'a>(
    pub(super) RawView<'a>,
    Retained<ProtocolObject<dyn MTLCommandQueue>>,
    usize,
    usize,
);

impl<'a> SparseRows<'a> {
    pub(super) fn new(
        device: &Device,
        raw: &'a RawRows,
        positions: Range<usize>,
        columns: usize,
    ) -> Result<Self> {
        let rows = positions.len();
        Ok(Self(
            raw.view(device, positions, columns)?,
            device.queue.clone(),
            rows,
            columns,
        ))
    }

    fn check(&self, device: &Device, rows: usize, columns: usize) -> Result<()> {
        device.check_input_queue(&self.1)?;
        if (self.2, self.3) != (rows, columns)
            || rows.checked_mul(columns) != Some(self.0.elements.len())
            || self.0.elements.end > self.0.buffer.len
        {
            return Err(Error::Shape("Metal sparse input rows or columns"));
        }
        Ok(())
    }

    fn start(&self) -> u64 {
        self.0.elements.start as u64
    }

    fn buffer(&self) -> &Buffer<i32> {
        self.0.buffer
    }
}

pub(super) struct Parameters<'a> {
    pub(super) gain: SparseRows<'a>,
    pub(super) bias: SparseRows<'a>,
    pub(super) ape: SparseRows<'a>,
    pub(super) channels: usize,
    pub(super) heads: usize,
    pub(super) initial_channels: usize,
    pub(super) initial_heads: usize,
}

pub(super) struct Slab<'a> {
    pub(super) keys: SparseRows<'a>,
    pub(super) gates: SparseRows<'a>,
    /// Query and projected index weights for the last position in this slab.
    pub(super) query: SparseRows<'a>,
    pub(super) weights: SparseRows<'a>,
}

const ENTRIES: [&str; 5] = [
    "nonlinear_norm",
    "sparse_append",
    "sparse_index_weights",
    "sparse_pool_scores",
    "sparse_rank_pools",
];

const SOURCE: &str = concat!(
    shader!("projection.metal"),
    "\n",
    shader!("nonlinear.metal"),
    "\n",
    shader!("sparse.metal"),
);

#[cfg(test)]
const TRACE_SOURCE: &str = concat!(
    "#define NACRE_METAL_SPARSE_TRACE\n",
    shader!("projection.metal"),
    "\n",
    shader!("nonlinear.metal"),
    "\n",
    shader!("sparse.metal"),
);

struct Kernel {
    pipeline: Retained<Pipeline>,
    label: Retained<NSString>,
    lanes: usize,
}

impl Kernel {
    fn new(
        device: &Device,
        library: &Library,
        entry: &str,
        setup: &mut Option<Hold>,
    ) -> Result<Self> {
        let pipeline = setup_call(setup, || {
            compile_pipeline(&device.object, library, entry, device.account.as_ref())
        })?;
        let limit = pipeline
            .threadExecutionWidth()
            .min(pipeline.maxTotalThreadsPerThreadgroup());
        let lanes = if matches!(
            entry,
            "nonlinear_norm" | "attention_maximum" | "attention_denominator"
        ) {
            let scratch = device
                .object
                .maxThreadgroupMemoryLength()
                .saturating_sub(pipeline.staticThreadgroupMemoryLength());
            let limit = limit.min(scratch / size_of::<[u64; 2]>());
            limit.checked_ilog2().map_or(0, |shift| 1 << shift)
        } else {
            limit
        };
        if lanes == 0 {
            return Err(setup_error(
                device.account.as_ref(),
                Cause::Device,
                "Metal sparse lanes",
            ));
        }
        Ok(Self {
            pipeline,
            label: NSString::from_str(entry),
            lanes,
        })
    }

    fn encoder(&self, device: &Device, command: &Command) -> Result<Retained<Encoder>> {
        let encoder = encoder(command, &self.pipeline).map_err(|_| {
            device.resource(
                Phase::Forward,
                ResourceKind::Submissions,
                Cause::Device,
                1,
                0,
            )
        })?;
        encoder.setLabel(Some(&self.label));
        Ok(encoder)
    }
}

/// Explicit setup. Each worker compiles the opt-in stages on its own device.
pub(super) struct Kernels<'a> {
    device: &'a Device,
    norm: Kernel,
    append: Kernel,
    weights: Kernel,
    scores: Kernel,
    rank: Kernel,
    coefficients: Buffer<u64>,
    #[cfg(test)]
    trace: bool,
}

impl<'a> Kernels<'a> {
    pub(super) fn new(device: &'a Device, copies: &mut TransferCounts) -> Result<Self> {
        Self::compile(device, copies, false)
    }

    fn compile(device: &'a Device, copies: &mut TransferCounts, _trace: bool) -> Result<Self> {
        autoreleasepool(|_| {
            #[cfg(test)]
            let source = if _trace { TRACE_SOURCE } else { SOURCE };
            #[cfg(not(test))]
            let source = SOURCE;
            let mut setup = device.reserve(
                Amounts::default().with(ResourceKind::SetupCalls, ENTRIES.len() as u128 + 1),
                Phase::Setup,
            )?;
            let library = setup_call(&mut setup, || {
                compile_library(&device.object, source, device.account.as_ref())
            })?;
            let [norm, append, weights, scores, rank] = ENTRIES;
            let norm = Kernel::new(device, &library, norm, &mut setup)?;
            let append = Kernel::new(device, &library, append, &mut setup)?;
            let weights = Kernel::new(device, &library, weights, &mut setup)?;
            let scores = Kernel::new(device, &library, scores, &mut setup)?;
            let rank = Kernel::new(device, &library, rank, &mut setup)?;
            let constants: [u64; 14] =
                std::array::from_fn(|i| if i == 0 { LN2 } else { EXP_C[i - 1] });
            let mut coefficients = Buffer::allocate(device, constants.len(), true, Phase::Setup)?;
            device.upload_weight_block(&mut coefficients, 0, &constants, copies)?;
            Ok(Self {
                device,
                norm,
                append,
                weights,
                scores,
                rank,
                coefficients,
                #[cfg(test)]
                trace: _trace,
            })
        })
    }

    pub(super) fn prepare(
        &'a self,
        capacity: usize,
        parameters: Parameters<'a>,
    ) -> Result<Cache<'a>> {
        let device = self.device;
        let shape = Shape::new(&parameters)?;
        let (key_cells, pool_cells) = shape.extents(capacity)?;
        parameters.gain.check(device, 1, shape.channels)?;
        parameters.bias.check(device, 1, shape.channels)?;
        parameters.ape.check(device, POOL_SIZE, shape.channels)?;
        for cells in [key_cells, pool_cells] {
            device.buffer_bytes::<i32>(cells)?;
        }
        device.buffer_bytes::<PoolCell>(pool_cells)?;
        let shared = cfg!(test);
        Ok(Cache {
            kernels: self,
            shape,
            parameters,
            capacity,
            visible: 0,
            keys: Buffer::with_storage(device, key_cells, shared)?,
            gates: Buffer::with_storage(device, key_cells, shared)?,
            pools: Buffer::with_storage(device, pool_cells, shared)?,
            #[cfg(test)]
            trace: self
                .trace
                .then(|| -> Result<_> {
                    Ok(CompressionTrace {
                        logits: Buffer::new(device, pool_cells)?,
                        masses: Buffer::new(device, pool_cells)?,
                    })
                })
                .transpose()?,
            #[cfg(test)]
            fault: None,
        })
    }
}

#[derive(Clone, Copy)]
struct Shape {
    channels: usize,
    heads: usize,
    query_columns: usize,
    norm_width: usize,
    inverse_channels: u64,
    inverse_heads: u64,
}

impl Shape {
    fn new(p: &Parameters<'_>) -> Result<Self> {
        Self::checked(p.channels, p.heads, p.initial_channels, p.initial_heads)
    }

    fn checked(
        channels: usize,
        heads: usize,
        norm_width: usize,
        initial_heads: usize,
    ) -> Result<Self> {
        // Launch groups retain their initial width after index growth. Tiny
        // and historical models use their original fixed index shape.
        let valid_channels = match norm_width {
            8 | 128 if channels == norm_width => true,
            64 => channels >= 64 && channels.is_multiple_of(64),
            _ => false,
        };
        if !valid_channels
            || channels > u32::MAX as usize
            || !(2..=u32::MAX as usize).contains(&heads)
        {
            return Err(Error::Shape("Metal sparse index dimensions"));
        }
        Ok(Self {
            channels,
            heads,
            norm_width,
            query_columns: channels
                .checked_mul(heads)
                .ok_or(Error::Overflow("Metal sparse query extent"))?,
            inverse_channels: inverse_root(norm_width)? as u64,
            inverse_heads: inverse_root(initial_heads)? as u64,
        })
    }

    fn extents(self, capacity: usize) -> Result<(usize, usize)> {
        if !(1..=T).contains(&capacity) {
            return Err(Error::Shape("Metal sparse sequence capacity"));
        }
        Ok((
            capacity * self.channels,
            (capacity / POOL_SIZE * self.channels).max(1),
        ))
    }
}

#[derive(Clone, Copy)]
struct Grid {
    x: usize,
    y: usize,
    lanes: usize,
}

impl Grid {
    fn new(items: usize, lanes: usize) -> Self {
        let groups = items.div_ceil(lanes);
        let x = groups.min(u32::MAX as usize);
        Self {
            x,
            y: groups.div_ceil(x),
            lanes,
        }
    }

    fn slots(self) -> u128 {
        self.x as u128 * self.y as u128 * self.lanes as u128
    }

    fn dispatch(self, encoder: &Encoder) {
        dispatch(encoder, self.x, self.y, self.lanes);
    }
}

#[derive(Clone, Copy)]
struct Request {
    first: usize,
    end: usize,
    candidates: usize,
    new_pools: usize,
    selected: usize,
    positions: usize,
    norm_rows: usize,
    norm: Grid,
    append: Grid,
    weights: Grid,
    scores: Option<Grid>,
    append_work: u128,
    select_work: u128,
}

impl Request {
    fn new(shape: Shape, range: Range<usize>, capacity: usize, lanes: [usize; 4]) -> Result<Self> {
        let first = range.start;
        let end = range.end;
        if first >= end || end > capacity {
            return Err(Error::Shape("Metal sparse slab extent"));
        }
        let candidates = end / POOL_SIZE;
        let new_pools = candidates - first / POOL_SIZE;
        let selected = candidates.min(SELECTED_POOLS);
        let positions = selected * POOL_SIZE + end % POOL_SIZE;
        let cells = range.len() * shape.channels;
        let norm_rows = cells / shape.norm_width;
        let mut norm = Grid::new(norm_rows, 1);
        norm.lanes = lanes[0];
        let append = Grid::new(cells.max(new_pools * shape.channels), lanes[1]);
        let weights = Grid::new(shape.heads, lanes[2]);
        let scores = (candidates != 0).then(|| Grid::new(candidates, lanes[3]));

        // Conservative lane-slot work including partial groups, the bounded
        // M-S reductions and wide division/root, and four compression masses.
        let norm_scan = shape.norm_width.div_ceil(lanes[0]) as u128 * 3 * lanes[0] as u128;
        let norm_work =
            norm.x as u128 * norm.y as u128 * (norm_scan + 3 * (lanes[0] - 1) as u128 + 192);
        let append_work =
            norm_work + 2 * append.slots() + new_pools as u128 * shape.channels as u128 * 64;
        let score_work = scores.map_or(0, |grid| {
            grid.slots() * (shape.heads as u128 * (shape.channels as u128 + 1) + 1)
        });
        let heap_depth = selected
            .checked_ilog2()
            .map_or(0, |depth| u128::from(depth) + 1);
        let candidates_work = candidates as u128 * (2 * heap_depth + 2);
        let rank_work = candidates_work
            + selected as u128 * (4 * heap_depth + 2)
            + positions as u128
            + norm_rows as u128
            + shape.heads as u128
            + new_pools as u128 * shape.channels as u128
            + 1;
        Ok(Self {
            first,
            end,
            candidates,
            new_pools,
            selected,
            positions,
            norm_rows,
            norm,
            append,
            weights,
            scores,
            append_work,
            select_work: weights.slots() + score_work + rank_work,
        })
    }

    fn norm_scratch(self) -> usize {
        self.norm.lanes * size_of::<[u64; 2]>()
    }

    fn demand(self) -> Amounts {
        command_demand(self.append_work + self.select_work)
            .with(ResourceKind::Submissions, 2)
            .with(ResourceKind::Waits, 2)
            .with(ResourceKind::ScratchBytes, self.norm_scratch() as u128)
    }
}

// ABI of the M-S nonlinear_norm entry. Centered normalization uses only
// the source, gain, bias, values, and summary arguments.
#[repr(C)]
struct NormParams {
    starts: [u64; 4],
    rows: u64,
    width: u64,
    columns: u64,
    divisor: u64,
    period: u64,
    pitch: u64,
    operation: u32,
    lanes: u32,
}

const CENTERED_NORM: u32 = 3;

#[repr(C)]
struct AppendParams {
    first: u64,
    end: u64,
    channels: u64,
    gate_start: u64,
    ape_start: u64,
    pitch: u64,
    lanes: u32,
    padding: u32,
}

#[derive(Clone, Copy)]
#[repr(C)]
struct SelectParams {
    first: u64,
    end: u64,
    channels: u64,
    heads: u64,
    query_start: u64,
    weight_start: u64,
    inverse_channels: u64,
    inverse_heads: u64,
    norm_rows: u64,
    pitch: u64,
    lanes: u32,
    selected: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
struct PoolCell {
    value: i32,
    clamps: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
struct PoolScore {
    value: i32,
    selected: u32,
    clamps: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub(super) struct Summary {
    pub(super) candidates: u64,
    pub(super) selected: u64,
    pub(super) tail: u64,
    pub(super) norm_clamps: u64,
    pub(super) compression_clamps: u64,
    pub(super) weight_clamps: u64,
    pub(super) score_clamps: u64,
}

pub(super) struct Selection {
    positions: Buffer<u32>,
    ranked: Buffer<u32>,
    summary: Buffer<Summary>,
    position_count: usize,
    selected_count: usize,
    queue: Retained<ProtocolObject<dyn MTLCommandQueue>>,
}

impl Selection {
    pub(super) fn positions(&self, device: &Device) -> Result<(&Buffer<u32>, usize)> {
        device.check_input_queue(&self.queue)?;
        Ok((&self.positions, self.position_count))
    }

    pub(super) fn diagnostics(
        &self,
        device: &Device,
    ) -> Result<(&Buffer<u32>, usize, &Buffer<Summary>)> {
        device.check_input_queue(&self.queue)?;
        Ok((&self.ranked, self.selected_count, &self.summary))
    }
}

#[cfg(test)]
struct CompressionTrace {
    logits: Buffer<[i32; 4]>,
    masses: Buffer<[u32; 4]>,
}

#[cfg(test)]
#[derive(Clone, Copy)]
enum Fault {
    BeforeSelection,
    SelectionCompletion,
}

/// A cache belongs to one pinned parameter set and one causal sequence.
/// Capacity is the caller's requested horizon, charged to live memory.
pub(super) struct Cache<'a> {
    kernels: &'a Kernels<'a>,
    parameters: Parameters<'a>,
    shape: Shape,
    capacity: usize,
    visible: usize,
    keys: Buffer<i32>,
    gates: Buffer<i32>,
    pools: Buffer<PoolCell>,
    #[cfg(test)]
    trace: Option<CompressionTrace>,
    #[cfg(test)]
    fault: Option<Fault>,
}

/// W can consume the selected positions before accepting the provisional
/// append. Dropping this transaction leaves the previous prefix readable.
pub(super) struct Pending<'cache, 'device> {
    cache: &'cache mut Cache<'device>,
    end: usize,
    selection: Selection,
}

impl Pending<'_, '_> {
    pub(super) fn selection(&self) -> &Selection {
        &self.selection
    }

    pub(super) fn commit(self) -> Result<Selection> {
        self.cache.check_completion()?;
        self.cache.visible = self.end;
        Ok(self.selection)
    }
}

struct Workspace {
    normalized: Buffer<i32>,
    norms: Buffer<super::nonlinear::Summary>,
    weights: Buffer<[i32; 2]>,
    scores: Buffer<PoolScore>,
    selection: Selection,
}

impl Workspace {
    fn new(device: &Device, shape: Shape, r: Request, shared: bool) -> Result<Self> {
        Ok(Self {
            normalized: Buffer::with_storage(device, (r.end - r.first) * shape.channels, shared)?,
            norms: Buffer::with_storage(device, r.norm_rows, shared)?,
            weights: Buffer::with_storage(device, shape.heads, shared)?,
            scores: Buffer::with_storage(device, r.candidates.max(1), shared)?,
            selection: Selection {
                positions: Buffer::with_storage(device, r.positions, shared)?,
                ranked: Buffer::with_storage(device, r.selected.max(1), shared)?,
                summary: Buffer::with_storage(device, 1, shared)?,
                position_count: r.positions,
                selected_count: r.selected,
                queue: device.queue.clone(),
            },
        })
    }
}

impl<'device> Cache<'device> {
    pub(super) fn visible(&self) -> usize {
        self.visible
    }

    fn check_completion(&self) -> Result<()> {
        if let Some((meter, placement)) = &self.kernels.device.account {
            meter.cancellation().check(Phase::Completion, *placement)?;
        }
        Ok(())
    }

    pub(super) fn stage(
        &mut self,
        positions: Range<usize>,
        slab: &Slab<'_>,
        stats: &mut Submission,
    ) -> Result<Pending<'_, 'device>> {
        self.execute(
            positions,
            slab,
            stats,
            #[cfg(test)]
            None,
        )
    }

    fn execute(
        &mut self,
        positions: Range<usize>,
        slab: &Slab<'_>,
        stats: &mut Submission,
        #[cfg(test)] mut audit: Option<&mut Audit>,
    ) -> Result<Pending<'_, 'device>> {
        let k = self.kernels;
        let device = k.device;
        if positions.start != self.visible {
            return Err(Error::Shape(
                "Metal sparse slab must extend the committed prefix",
            ));
        }
        let r = Request::new(
            self.shape,
            positions,
            self.capacity,
            [
                k.norm.lanes,
                k.append.lanes,
                k.weights.lanes,
                k.scores.lanes,
            ],
        )?;
        slab.keys
            .check(device, r.end - r.first, self.shape.channels)?;
        slab.gates
            .check(device, r.end - r.first, self.shape.channels)?;
        slab.query.check(device, 1, self.shape.query_columns)?;
        slab.weights.check(device, 1, self.shape.heads)?;
        let mut hold = device.reserve(r.demand(), Phase::Forward)?;
        let shared = cfg!(test);
        let workspace = Workspace::new(device, self.shape, r, shared)?;
        #[cfg(test)]
        let workspace = {
            let mut workspace = workspace;
            if let Some(audit) = &mut audit {
                audit.poison(device, &mut workspace)?;
            }
            workspace
        };

        for buffer in [
            &self.keys,
            &self.gates,
            slab.keys.buffer(),
            slab.gates.buffer(),
            slab.query.buffer(),
            slab.weights.buffer(),
            self.parameters.gain.buffer(),
            self.parameters.bias.buffer(),
            self.parameters.ape.buffer(),
        ] {
            buffer.record_reuse()?;
        }
        self.pools.record_reuse()?;
        k.coefficients.record_reuse()?;

        autoreleasepool(|_| {
            device.submit_metered(stats, &mut hold, r.append_work, |command, stats| {
                self.encode_append(command, slab, &workspace, r, stats)
            })?;
            self.check_completion()?;
            #[cfg(test)]
            if let Some(audit) = &mut audit {
                audit.append_ns = stats.gpu_ns;
            }
            #[cfg(test)]
            let simulate_completion = match self.fault.take() {
                Some(Fault::BeforeSelection) => {
                    return Err(device.resource(
                        Phase::Forward,
                        ResourceKind::Submissions,
                        Cause::Device,
                        1,
                        0,
                    ));
                }
                Some(Fault::SelectionCompletion) => true,
                None => false,
            };
            #[cfg(test)]
            if simulate_completion {
                device.fail_next_completion.set(true);
            }
            let selected =
                device.submit_metered(stats, &mut hold, r.select_work, |command, stats| {
                    self.encode_selection(command, slab, &workspace, r, stats)
                });
            #[cfg(test)]
            if simulate_completion {
                device.fail_next_completion.set(false);
            }
            selected?;
            self.check_completion()?;
            #[cfg(test)]
            if let Some(audit) = &mut audit {
                audit.select_ns = stats.gpu_ns;
                audit.read(device, self, &workspace, r)?;
            }
            Ok(Pending {
                cache: self,
                end: r.end,
                selection: workspace.selection,
            })
        })
    }

    fn encode_append(
        &self,
        command: &Command,
        slab: &Slab<'_>,
        w: &Workspace,
        r: Request,
        stats: &mut Submission,
    ) -> Result<()> {
        let k = self.kernels;
        let width = self.shape.norm_width as u64;
        let p = NormParams {
            starts: [
                slab.keys.start(),
                self.parameters.gain.start(),
                self.parameters.bias.start(),
                0,
            ],
            rows: r.norm_rows as u64,
            width,
            columns: width,
            divisor: width,
            period: self.shape.channels as u64 / width,
            pitch: r.norm.x as u64,
            operation: CENTERED_NORM,
            lanes: r.norm.lanes as u32,
        };
        let norm = k.norm.encoder(k.device, command)?;
        // SAFETY: M-S centered uses one complete width per group, with gain
        // and bias repeated once per token. Checked slices and workspace sizes
        // cover each region. Only the unused gate slots are omitted.
        unsafe {
            bind(
                &norm,
                &[
                    &slab.keys.buffer().object,
                    &self.parameters.gain.buffer().object,
                    &self.parameters.bias.buffer().object,
                ],
            );
            norm.setBuffer_offset_atIndex(Some(&w.normalized.object), 0, 6);
            norm.setBuffer_offset_atIndex(Some(&w.norms.object), 0, 7);
            norm.setThreadgroupMemoryLength_atIndex(r.norm_scratch(), 0);
            constant(&norm, 8, &p);
        }
        r.norm.dispatch(&norm);
        #[cfg(test)]
        {
            let width = self.shape.norm_width;
            let fixed = 3 * (r.norm.lanes - 1) as u128 + 192;
            trace_dispatch_work(
                ENTRIES[0],
                (3 * width as u128 + fixed) * r.norm_rows as u128,
                3 * width.div_ceil(r.norm.lanes) as u128 * r.norm.lanes as u128 + fixed,
            );
        }
        stats.record_launches(false, 1);
        norm.endEncoding();

        let p = AppendParams {
            first: r.first as u64,
            end: r.end as u64,
            channels: self.shape.channels as u64,
            gate_start: slab.gates.start(),
            ape_start: self.parameters.ape.start(),
            pitch: r.append.x as u64,
            lanes: r.append.lanes as u32,
            padding: 0,
        };
        let append = k.append.encoder(k.device, command)?;
        // SAFETY: the normalizer has finished encoding on the same command.
        // Old tail rows are initialized by a committed prefix. New writes
        // are guarded by end and affect only the unchecked suffix of each
        // cache allocation. Buffers live through the synchronous wait.
        unsafe {
            bind(
                &append,
                &[
                    &w.normalized.object,
                    &slab.gates.buffer().object,
                    &self.parameters.ape.buffer().object,
                    &self.keys.object,
                    &self.gates.object,
                    &self.pools.object,
                    &k.coefficients.object,
                ],
            );
            #[cfg(test)]
            if let Some(trace) = &self.trace {
                append.setBuffer_offset_atIndex(Some(&trace.logits.object), 0, 7);
                append.setBuffer_offset_atIndex(Some(&trace.masses.object), 0, 8);
            }
            constant(&append, 9, &p);
        }
        r.append.dispatch(&append);
        #[cfg(test)]
        {
            let channels = self.shape.channels as u128;
            let compression = r.new_pools as u128 * channels * 64;
            trace_kernel_work(
                ENTRIES[1],
                2 * (r.end - r.first) as u128 * channels + compression,
                |[x, y, lanes]| 2 * x as u128 * y as u128 * lanes as u128 + compression,
            );
        }
        stats.record_launches(false, 1);
        append.endEncoding();
        Ok(())
    }

    fn encode_selection(
        &self,
        command: &Command,
        slab: &Slab<'_>,
        w: &Workspace,
        r: Request,
        stats: &mut Submission,
    ) -> Result<()> {
        let k = self.kernels;
        let mut p = SelectParams {
            first: r.first as u64,
            end: r.end as u64,
            channels: self.shape.channels as u64,
            heads: self.shape.heads as u64,
            query_start: slab.query.start(),
            weight_start: slab.weights.start(),
            inverse_channels: self.shape.inverse_channels,
            inverse_heads: self.shape.inverse_heads,
            norm_rows: r.norm_rows as u64,
            pitch: r.weights.x as u64,
            lanes: r.weights.lanes as u32,
            selected: r.selected as u32,
        };
        let weights = k.weights.encoder(k.device, command)?;
        // SAFETY: both weight ranges contain exactly heads elements and the
        // shader guards the padded end. The device is checked before binding.
        unsafe {
            bind(
                &weights,
                &[&slab.weights.buffer().object, &w.weights.object],
            );
            constant(&weights, 2, &p);
        }
        r.weights.dispatch(&weights);
        #[cfg(test)]
        trace_lane_work(ENTRIES[2], self.shape.heads, 1, 1);
        stats.record_launches(false, 1);
        weights.endEncoding();

        if let Some(grid) = r.scores {
            p.pitch = grid.x as u64;
            p.lanes = grid.lanes as u32;
            let scores = k.scores.encoder(k.device, command)?;
            // SAFETY: only complete pools below end are scored. The previous
            // command initialized newly completed pools and the encoder above
            // writes every weight before this encoder runs.
            unsafe {
                bind(
                    &scores,
                    &[
                        &self.pools.object,
                        &slab.query.buffer().object,
                        &w.weights.object,
                        &w.scores.object,
                    ],
                );
                constant(&scores, 4, &p);
            }
            grid.dispatch(&scores);
            #[cfg(test)]
            trace_lane_work(
                ENTRIES[3],
                r.candidates,
                1,
                self.shape.heads as u128 * (self.shape.channels as u128 + 1) + 1,
            );
            stats.record_launches(false, 1);
            scores.endEncoding();
        }

        let rank = k.rank.encoder(k.device, command)?;
        // SAFETY: rank runs with one thread. All scores read were initialized
        // above. The ranked and expanded buffers cover the exact selected
        // count and all visible tail positions, respectively.
        unsafe {
            bind(
                &rank,
                &[
                    &w.scores.object,
                    &self.pools.object,
                    &w.weights.object,
                    &w.norms.object,
                    &w.selection.ranked.object,
                    &w.selection.positions.object,
                    &w.selection.summary.object,
                ],
            );
            constant(&rank, 7, &p);
        }
        dispatch(&rank, 1, 1, 1);
        #[cfg(test)]
        {
            let depth = r
                .selected
                .checked_ilog2()
                .map_or(0, |depth| u128::from(depth) + 1);
            let work = r.candidates as u128 * (2 * depth + 2)
                + r.selected as u128 * (4 * depth + 2)
                + (r.positions + r.norm_rows + self.shape.heads + 1) as u128
                + r.new_pools as u128 * self.shape.channels as u128;
            trace_dispatch_work(ENTRIES[4], work, work);
        }
        stats.record_launches(false, 1);
        rank.endEncoding();
        Ok(())
    }
}

#[cfg(test)]
#[derive(Default)]
struct Audit {
    copies: TransferCounts,
    append_ns: Option<u64>,
    select_ns: Option<u64>,
    snapshot: Option<Snapshot>,
}

#[cfg(test)]
#[derive(Debug, PartialEq, Eq)]
struct Snapshot {
    keys: Vec<i32>,
    gates: Vec<i32>,
    pools: Vec<PoolCell>,
    logits: Vec<[i32; 4]>,
    masses: Vec<[u32; 4]>,
    weights: Vec<[i32; 2]>,
    scores: Vec<PoolScore>,
    ranked: Vec<u32>,
    positions: Vec<u32>,
    summary: Summary,
}

#[cfg(test)]
impl Audit {
    fn poison(&mut self, device: &Device, w: &mut Workspace) -> Result<()> {
        poison(device, &mut w.normalized, i32::MIN, &mut self.copies)?;
        poison(
            device,
            &mut w.norms,
            super::nonlinear::Summary {
                clamps: u64::MAX,
                mean: i64::MIN,
                squares: [u64::MAX; 2],
                root: u64::MAX,
                rate: i64::MIN,
                beta: i64::MIN,
            },
            &mut self.copies,
        )?;
        poison(device, &mut w.weights, [i32::MIN; 2], &mut self.copies)?;
        poison(
            device,
            &mut w.scores,
            PoolScore {
                value: i32::MIN,
                selected: u32::MAX,
                clamps: u64::MAX,
            },
            &mut self.copies,
        )?;
        poison(device, &mut w.selection.ranked, u32::MAX, &mut self.copies)?;
        poison(
            device,
            &mut w.selection.positions,
            u32::MAX,
            &mut self.copies,
        )?;
        poison(
            device,
            &mut w.selection.summary,
            Summary {
                candidates: u64::MAX,
                selected: u64::MAX,
                tail: u64::MAX,
                norm_clamps: u64::MAX,
                compression_clamps: u64::MAX,
                weight_clamps: u64::MAX,
                score_clamps: u64::MAX,
            },
            &mut self.copies,
        )
    }

    fn read(
        &mut self,
        device: &Device,
        cache: &Cache<'_>,
        w: &Workspace,
        r: Request,
    ) -> Result<()> {
        let copies = &mut self.copies;
        let key_cells = r.end * cache.shape.channels;
        let pool_cells = r.candidates * cache.shape.channels;
        let (logits, masses) = if let Some(trace) = &cache.trace {
            (
                download(device, &trace.logits, copies)?[..pool_cells].to_vec(),
                download(device, &trace.masses, copies)?[..pool_cells].to_vec(),
            )
        } else {
            (Vec::new(), Vec::new())
        };
        let keys = download(device, &cache.keys, copies)?;
        let gates = download(device, &cache.gates, copies)?;
        let pools = download(device, &cache.pools, copies)?;
        assert!(
            keys[key_cells..].iter().all(|&value| value == i32::MIN),
            "future keys"
        );
        assert!(
            gates[key_cells..].iter().all(|&value| value == i32::MIN),
            "future gates"
        );
        assert!(
            pools[pool_cells..]
                .iter()
                .all(|&value| value.value == i32::MIN),
            "future pools"
        );
        self.snapshot = Some(Snapshot {
            keys: keys[..key_cells].to_vec(),
            gates: gates[..key_cells].to_vec(),
            pools: pools[..pool_cells].to_vec(),
            logits,
            masses,
            weights: download(device, &w.weights, copies)?.to_vec(),
            scores: download(device, &w.scores, copies)?[..r.candidates].to_vec(),
            ranked: download(device, &w.selection.ranked, copies)?[..r.selected].to_vec(),
            positions: download(device, &w.selection.positions, copies)?.to_vec(),
            summary: download(device, &w.selection.summary, copies)?[0],
        });
        Ok(())
    }
}

#[cfg(test)]
fn poison<T: Copy>(
    device: &Device,
    buffer: &mut Buffer<T>,
    value: T,
    copies: &mut TransferCounts,
) -> Result<()> {
    let count = buffer.len as u128 * size_of::<T>() as u128;
    let mut hold = device.reserve(
        Amounts::default()
            .with(ResourceKind::UploadCalls, 1)
            .with(ResourceKind::UploadBytes, count),
        Phase::Forward,
    )?;
    let attempt = issue(&mut hold, DeviceCall::Upload(count))?;
    buffer.poison(value, copies);
    finish(attempt, &Ok(()));
    Ok(())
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
    // SAFETY: all test buffers are shared, poisoned before submission,
    // and read only after the synchronous command boundary.
    unsafe { buffer.read_metered(copies, &mut hold) }
}

#[cfg(test)]
#[derive(Clone)]
struct Case {
    width: usize,
    norm: usize,
    heads: usize,
    base_heads: usize,
    gain: Vec<i32>,
    bias: Vec<i32>,
    ape: Vec<i32>,
    keys: Vec<i32>,
    gates: Vec<i32>,
    query: Vec<i32>,
    weights: Vec<i32>,
}

#[cfg(test)]
impl Case {
    fn synthetic(visible: usize, norm: usize, width: usize, heads: usize, ties: bool) -> Self {
        use nacre_scorer::A;
        let varied =
            |i: usize, period: usize| ((i % period) as i32 - (period / 2) as i32) * (A / 4);
        let mut keys = Vec::new();
        let mut gates = Vec::new();
        for row in 0..visible {
            let time = if ties { row % 4 } else { row };
            for c in 0..width {
                keys.push(varied(time * 17 + c * 3, 37));
                gates.push(match (time + c) % 7 {
                    0 => ACTIVATION_MAX,
                    1 => -ACTIVATION_MAX,
                    _ => varied(time * 13 + c, 23),
                });
            }
        }
        Self {
            width,
            norm,
            heads,
            base_heads: if norm == 8 { 2 } else { 4 },
            gain: (0..width)
                .map(|c| {
                    if c.is_multiple_of(9) {
                        ACTIVATION_MAX
                    } else {
                        A + varied(c, 9)
                    }
                })
                .collect(),
            bias: (0..width)
                .map(|c| {
                    if c.is_multiple_of(13) {
                        -ACTIVATION_MAX
                    } else {
                        varied(c, 17)
                    }
                })
                .collect(),
            ape: (0..4 * width)
                .map(|i| varied(i * 5 + i / width, 19))
                .collect(),
            keys,
            gates,
            query: (0..heads * width)
                .map(|i| {
                    if i % 5 == 0 {
                        ACTIVATION_MAX
                    } else {
                        varied(i, 61)
                    }
                })
                .collect(),
            weights: (0..heads)
                .map(|j| {
                    if j % 3 == 0 {
                        ACTIVATION_MAX
                    } else {
                        -A - varied(j, 5)
                    }
                })
                .collect(),
        }
    }

    fn reference(&self, first: usize, end: usize) -> Result<Snapshot> {
        use nacre_scorer::{
            SaturationCounter,
            nonlinear::{layer_norm, softmax},
            sparse::*,
        };
        let c = self.width;
        let mut norm_clamps = SaturationCounter::default();
        let mut keys = Vec::new();
        for (i, group) in self.keys[..end * c].chunks_exact(self.norm).enumerate() {
            let from = i * self.norm % c;
            let to = from + self.norm;
            let mut clamped = SaturationCounter::default();
            keys.extend(layer_norm(
                group,
                &self.gain[from..to],
                &self.bias[from..to],
                &mut clamped,
            )?);
            if i * self.norm >= first * c {
                norm_clamps.add(clamped.count())?;
            }
        }

        let mut logits = Vec::new();
        let mut masses = Vec::new();
        let mut pools = Vec::new();
        let mut compression_clamps = 0u64;
        for pool in 0..end / 4 {
            let from = 4 * pool * c;
            let key_rows: Vec<_> = keys[from..from + 4 * c]
                .chunks_exact(c)
                .map(<[i32]>::to_vec)
                .collect();
            let gates: Vec<_> = self.gates[from..from + 4 * c]
                .chunks_exact(c)
                .map(<[i32]>::to_vec)
                .collect();
            let mut checked_count = SaturationCounter::default();
            let compressed = compress_pool(&key_rows, &gates, &self.ape, &mut checked_count)?;
            let mut pool_clamps = 0u64;
            for (j, &expected) in compressed.iter().enumerate() {
                let mut count = SaturationCounter::default();
                let mut adjusted = [0; 4];
                for b in 0..4 {
                    adjusted[b] =
                        count.sat(i128::from(gates[b][j]) + i128::from(self.ape[b * c + j]))?;
                }
                let mass = softmax(&adjusted)?;
                let values: Vec<_> = key_rows.iter().map(|row| row[j]).collect();
                assert_eq!(
                    mass.weighted_mean(&values, &mut count)?,
                    expected,
                    "pool {pool} channel {j}"
                );
                pool_clamps += count.count() as u64;
                logits.push(adjusted);
                masses.push(mass.masses().try_into().unwrap());
                pools.push(PoolCell {
                    value: expected,
                    clamps: count.count() as u32,
                });
            }
            assert_eq!(
                pool_clamps as u128,
                checked_count.count(),
                "pool {pool} clamps"
            );
            if pool >= first / 4 {
                compression_clamps += pool_clamps;
            }
        }
        let mut count = SaturationCounter::default();
        let scaled = index_weights_scaled(&self.weights, self.base_heads, &mut count)?;
        let weight_clamps = count.count() as u64;
        let weights = scaled
            .iter()
            .zip(&self.weights)
            .map(|(&w, &projected)| {
                let mut local = SaturationCounter::default();
                assert_eq!(
                    local
                        .gate(projected, inverse_root(self.base_heads).unwrap())
                        .unwrap(),
                    w
                );
                [w, local.count() as i32]
            })
            .collect();

        let mut scores = Vec::new();
        let mut total_score_clamps = 0;
        for pool in pools.chunks_exact(c) {
            let mut count = SaturationCounter::default();
            let pooled: Vec<_> = pool.iter().map(|cell| cell.value).collect();
            let value = pool_score_scaled(&self.query, &pooled, &scaled, self.norm, &mut count)?;
            let clamps = count.count() as u64;
            total_score_clamps += clamps;
            scores.push(PoolScore {
                value,
                clamps,
                selected: 0,
            });
        }
        let ordered = select_pools(
            &scores.iter().map(|score| score.value).collect::<Vec<_>>(),
            end,
        )?;
        for &id in &ordered.pools {
            scores[id].selected = 1;
        }
        Ok(Snapshot {
            keys,
            gates: self.gates[..end * c].to_vec(),
            pools,
            logits,
            masses,
            weights,
            scores,
            ranked: ordered.pools.iter().map(|&id| id as u32).collect(),
            positions: ordered.positions.iter().map(|&id| id as u32).collect(),
            summary: Summary {
                candidates: (end / 4) as u64,
                selected: ordered.pools.len() as u64,
                tail: (end % 4) as u64,
                norm_clamps: norm_clamps.count() as u64,
                compression_clamps,
                weight_clamps,
                score_clamps: total_score_clamps,
            },
        })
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
        UploadCalls,
        UploadBytes,
        DownloadCalls,
        DownloadBytes,
        DeviceCopyCalls,
        DeviceCopyBytes,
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
#[test]
fn sparse_cpu_reference_and_admission() -> Result<()> {
    use nacre_scorer::allowance::Cancellation;
    let ties = Case::synthetic(2053, 8, 8, 2, true);
    for end in [2, 3, 4, 5, 249, 250, 251, 2050, 2051, 2052, 2053] {
        let expected = ties.reference(end - 1, end)?;
        assert_eq!(
            expected.ranked,
            (0..(end / 4).min(512) as u32).collect::<Vec<_>>()
        );
        assert_eq!(
            expected.positions,
            (0..end.min(2048) as u32)
                .chain(((end / 4 * 4).max(2048) as u32)..end as u32)
                .collect::<Vec<_>>()
        );
        if end == 2052 {
            assert_eq!(expected.scores[511].value, expected.scores[512].value);
            assert_eq!(expected.scores[511].selected, 1);
            assert_eq!(expected.scores[512].selected, 0);
        }
    }
    let grown = Case::synthetic(5, 64, 128, 5, false).reference(3, 5)?;
    assert!(grown.summary.norm_clamps > 0);
    assert!(grown.summary.compression_clamps > 0);
    assert!(grown.masses.iter().flatten().any(|&value| value == 0));
    assert!(
        grown
            .masses
            .iter()
            .flatten()
            .any(|&value| value == nacre_scorer::P as u32)
    );

    let shape = Shape::checked(64, 4, 64, 4)?;
    assert!(shape.extents(0).is_err());
    assert_eq!(shape.extents(T - 1)?, ((T - 1) * 64, (T / 4 - 1) * 64));
    assert_eq!(shape.extents(T)?, (T * 64, (T / 4) * 64));
    assert!(shape.extents(T + 1).is_err());
    assert!(shape.extents(usize::MAX).is_err());
    assert!(Shape::checked(usize::MAX, usize::MAX, 64, 4).is_err());
    for end in [T - 1, T] {
        let r = Request::new(shape, end - 1..end, T, [32; 4])?;
        assert_eq!(r.positions, 2048 + end % 4);
        assert_eq!(r.candidates, end / 4);
        assert_eq!(r.new_pools, usize::from(end.is_multiple_of(4)));
    }
    for items in [31, 32, 33] {
        assert_eq!(
            Grid::new(items, 32).slots(),
            items.div_ceil(32) as u128 * 32
        );
    }
    let grid_boundary = u32::MAX as usize;
    for items in [grid_boundary - 1, grid_boundary, grid_boundary + 1] {
        let g = Grid::new(items, 1);
        assert_eq!(g.x, items.min(grid_boundary));
        assert_eq!(g.y, 1 + usize::from(items > grid_boundary));
    }
    let r = Request::new(shape, 3..4, T, [32; 4])?;
    let bigger = Request::new(shape, 3..5, T, [32; 4])?;
    let placement = Placement::Metal {
        registry_id: 0,
        queue: 0,
    };
    for kind in [
        ResourceKind::Work,
        ResourceKind::Submissions,
        ResourceKind::Waits,
        ResourceKind::ScratchBytes,
    ] {
        let demand = r.demand().get(kind);
        for amount in [0, demand - 1, demand, demand + 1] {
            let meter = Meter::new(limits().with(kind, amount), Cancellation::default());
            let reserved = meter.reserve(r.demand(), Phase::Forward, placement);
            if amount < demand {
                assert!(matches!(reserved, Err(Error::Resource(e))
                    if e.kind == kind && e.cause == Cause::Limit && e.requested == demand));
            } else {
                let held = reserved?;
                std::thread::scope(|s| {
                    let meter = &meter;
                    assert!(
                        s.spawn(move || meter
                            .reserve(r.demand(), Phase::Forward, placement)
                            .is_err())
                            .join()
                            .unwrap()
                    );
                });
                drop(held);
                drop(meter.reserve(r.demand(), Phase::Forward, placement)?);
            }
            assert_eq!(meter.usage().held, Amounts::default());
        }
    }
    let work = r.demand().get(ResourceKind::Work);
    let account = Meter::new(
        limits().with(ResourceKind::Work, 2 * work),
        Cancellation::default(),
    );
    for _ in 0..2 {
        account
            .reserve(r.demand(), Phase::Forward, placement)?
            .issue(DeviceCall::Work(work))?
            .finish(Outcome::Completed);
    }
    assert!(
        account
            .reserve(r.demand(), Phase::Forward, placement)
            .is_err()
    );
    let work = bigger.demand().get(ResourceKind::Work);
    let account = Meter::new(
        limits().with(ResourceKind::Work, work),
        Cancellation::default(),
    );
    drop(account.reserve(bigger.demand(), Phase::Forward, placement)?);
    let overflow = account.reserve(
        Amounts::default().with(ResourceKind::Work, u128::MAX),
        Phase::Forward,
        placement,
    );
    assert!(matches!(overflow, Err(Error::Resource(e)) if e.kind == ResourceKind::Work));
    println!("Metal sparse: CPU sparse reference and admission control device_dispatches=0");
    Ok(())
}

#[cfg(test)]
fn upload_test(
    device: &Device,
    values: &[i32],
    copies: &mut TransferCounts,
) -> Result<Buffer<i32>> {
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

#[cfg(test)]
struct ResidentCase {
    keys: Buffer<i32>,
    gates: Buffer<i32>,
    gain: Buffer<i32>,
    bias: Buffer<i32>,
    ape: Buffer<i32>,
    query: Buffer<i32>,
    weights: Buffer<i32>,
}

#[cfg(test)]
impl ResidentCase {
    fn upload(device: &Device, case: &Case, copies: &mut TransferCounts) -> Result<Self> {
        Ok(Self {
            keys: upload_test(device, &case.keys, copies)?,
            gates: upload_test(device, &case.gates, copies)?,
            gain: upload_test(device, &case.gain, copies)?,
            bias: upload_test(device, &case.bias, copies)?,
            ape: upload_test(device, &case.ape, copies)?,
            query: upload_test(device, &case.query, copies)?,
            weights: upload_test(device, &case.weights, copies)?,
        })
    }

    fn rows<'a>(
        device: &Device,
        buffer: &'a Buffer<i32>,
        rows: Range<usize>,
        columns: usize,
    ) -> SparseRows<'a> {
        let elements = rows.start * columns..rows.end * columns;
        assert!(elements.end <= buffer.len);
        SparseRows(
            RawView { buffer, elements },
            device.queue.clone(),
            rows.len(),
            columns,
        )
    }

    fn prepare<'a>(
        &'a self,
        kernels: &'a Kernels<'a>,
        case: &Case,
        capacity: usize,
        copies: &mut TransferCounts,
    ) -> Result<Cache<'a>> {
        let device = kernels.device;
        let mut cache = kernels.prepare(
            capacity,
            Parameters {
                gain: Self::rows(device, &self.gain, 0..1, case.width),
                bias: Self::rows(device, &self.bias, 0..1, case.width),
                ape: Self::rows(device, &self.ape, 0..4, case.width),
                channels: case.width,
                heads: case.heads,
                initial_channels: case.norm,
                initial_heads: case.base_heads,
            },
        )?;
        poison(device, &mut cache.keys, i32::MIN, copies)?;
        poison(device, &mut cache.gates, i32::MIN, copies)?;
        poison(
            device,
            &mut cache.pools,
            PoolCell {
                value: i32::MIN,
                clamps: u32::MAX,
            },
            copies,
        )?;
        if let Some(trace) = &mut cache.trace {
            poison(device, &mut trace.logits, [i32::MIN; 4], copies)?;
            poison(device, &mut trace.masses, [u32::MAX; 4], copies)?;
        }
        Ok(cache)
    }

    fn slab(&self, device: &Device, case: &Case, positions: Range<usize>) -> Slab<'_> {
        Slab {
            keys: Self::rows(device, &self.keys, positions.clone(), case.width),
            gates: Self::rows(device, &self.gates, positions, case.width),
            query: Self::rows(device, &self.query, 0..1, case.heads * case.width),
            weights: Self::rows(device, &self.weights, 0..1, case.heads),
        }
    }
}

#[cfg(test)]
fn same<T: PartialEq + std::fmt::Debug>(label: &str, actual: &[T], expected: &[T]) {
    assert_eq!(actual.len(), expected.len(), "{label} length");
    if let Some((i, (actual, expected))) = actual
        .iter()
        .zip(expected)
        .enumerate()
        .find(|(_, (a, b))| a != b)
    {
        panic!("{label}[{i}]: actual {actual:?}, expected {expected:?}");
    }
}

#[cfg(test)]
fn compare(actual: &Snapshot, expected: &Snapshot, trace: bool) {
    same("biased normalized keys", &actual.keys, &expected.keys);
    same("cached compression gates", &actual.gates, &expected.gates);
    same("complete pools", &actual.pools, &expected.pools);
    if trace {
        same("adjusted logits", &actual.logits, &expected.logits);
        same("four-way masses", &actual.masses, &expected.masses);
    }
    same("scaled index weights", &actual.weights, &expected.weights);
    same(
        "scores, clamp counts and selected mask",
        &actual.scores,
        &expected.scores,
    );
    same("ranked pools", &actual.ranked, &expected.ranked);
    same("ordered positions", &actual.positions, &expected.positions);
    assert_eq!(actual.summary, expected.summary);
}

#[cfg(test)]
fn verify_step(
    cache: &mut Cache<'_>,
    range: Range<usize>,
    slab: &Slab<'_>,
    expected: &Snapshot,
) -> Result<(Snapshot, u128)> {
    let k = cache.kernels;
    let device = k.device;
    let (meter, placement) = device.account.as_ref().unwrap();
    let r = Request::new(
        cache.shape,
        range.clone(),
        cache.capacity,
        [
            k.norm.lanes,
            k.append.lanes,
            k.weights.lanes,
            k.scores.lanes,
        ],
    )?;
    let before = meter.usage();
    let mut stats = Submission::default();
    let mut audit = Audit::default();
    let start = std::time::Instant::now();
    let pending = cache.execute(range.clone(), slab, &mut stats, Some(&mut audit))?;
    assert_eq!(pending.selection().positions(device)?.1, r.positions);
    assert_eq!(pending.selection().diagnostics(device)?.1, r.selected);
    let actual = audit.snapshot.take().expect("completed sparse readback");
    compare(&actual, expected, k.trace);
    let selected = pending.commit()?;
    assert_eq!(cache.visible(), range.end);
    drop(selected);

    let checked_ns = start.elapsed().as_nanos();
    let after = meter.usage();
    let append_ns = audit
        .append_ns
        .filter(|&value| value > 0)
        .expect("positive append GPU interval");
    let select_ns = audit
        .select_ns
        .filter(|&value| value > 0)
        .expect("positive selection GPU interval");
    assert_eq!(stats.submissions, 2);
    assert_eq!(stats.scalar_launches, 4 + usize::from(r.scores.is_some()));
    assert_eq!(stats.completion_waits, 2);
    assert_eq!(stats.failed_completions, 0);
    assert_eq!(
        stats.transfers,
        TransferCounts::default(),
        "no host scheduling transfers"
    );
    let work = r.append_work + r.select_work;
    for (kind, demand) in [
        (ResourceKind::Submissions, 2),
        (ResourceKind::Waits, 2),
        (ResourceKind::Work, work),
        (ResourceKind::UploadCalls, audit.copies.uploads as u128),
        (ResourceKind::UploadBytes, audit.copies.upload_bytes as u128),
        (ResourceKind::DownloadCalls, audit.copies.readbacks as u128),
        (
            ResourceKind::DownloadBytes,
            audit.copies.readback_bytes as u128,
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
            "{kind:?} failed"
        );
    }
    assert_eq!(after.live, before.live);
    let mut digest = 0xcbf29ce484222325u64;
    for v in actual
        .keys
        .iter()
        .map(|&v| v as u32)
        .chain(actual.ranked.iter().copied())
        .chain(actual.positions.iter().copied())
        .chain(actual.scores.iter().map(|v| v.value as u32))
    {
        digest = (digest ^ u64::from(v)).wrapping_mul(0x100000001b3);
    }
    let useful_dots =
        r.candidates as u128 * cache.shape.channels as u128 * cache.shape.heads as u128;
    let entries: Vec<_> = ENTRIES
        .into_iter()
        .filter(|&entry| entry != ENTRIES[3] || r.candidates > 0)
        .collect();
    println!(
        "Metal sparse: {placement:?} range={range:?} trace={} entries={entries:?} dispatches={} submits=2 waits=2 \
         lanes={:?} work={work} useful_dot_terms={useful_dots} compression_cells={} append_ns={append_ns} \
         select_ns={select_ns} verified_wall_ns={checked_ns} instrumentation={:?} digest={digest:016x} {:?}",
        k.trace,
        entries.len(),
        [
            k.norm.lanes,
            k.append.lanes,
            k.weights.lanes,
            k.scores.lanes
        ],
        r.new_pools * cache.shape.channels,
        audit.copies,
        actual.summary,
    );
    Ok((actual, checked_ns))
}

#[cfg(test)]
fn verify_command_admission(placement: Placement) -> Result<()> {
    use nacre_scorer::allowance::Cancellation;
    let baseline = Meter::new(limits(), Cancellation::default());
    let mut device = Device::new_metered(baseline.clone(), placement)?;
    let case = Case::synthetic(4, 8, 8, 2, false);
    let expected = case.reference(0, 4)?;
    let demand = {
        let mut copies = TransferCounts::default();
        let k = Kernels::new(&device, &mut copies)?;
        let resident = ResidentCase::upload(&device, &case, &mut copies)?;
        let mut cache = resident.prepare(&k, &case, 4, &mut copies)?;
        let before = baseline.usage();
        verify_step(
            &mut cache,
            0..4,
            &resident.slab(&device, &case, 0..4),
            &expected,
        )?;
        let after = baseline.usage();
        [
            ResourceKind::Work,
            ResourceKind::Submissions,
            ResourceKind::Waits,
        ]
        .map(|kind| (kind, after.completed.get(kind) - before.completed.get(kind)))
    };
    assert_eq!(baseline.usage().live, Amounts::default());
    for (kind, measured) in demand {
        assert!(measured > 0);
        for amount in [0, measured - 1, measured, measured + 1] {
            let meter = Meter::new(limits().with(kind, amount), Cancellation::default());
            device.account = Some((meter.clone(), placement));
            {
                let mut copies = TransferCounts::default();
                let k = Kernels::new(&device, &mut copies)?;
                let resident = ResidentCase::upload(&device, &case, &mut copies)?;
                let mut cache = resident.prepare(&k, &case, 4, &mut copies)?;
                let slab = resident.slab(&device, &case, 0..4);
                if amount < measured {
                    let mut stats = Submission::default();
                    let before = meter.usage();
                    let result = cache.stage(0..4, &slab, &mut stats);
                    assert!(matches!(result, Err(Error::Resource(e))
                        if e.kind == kind && e.cause == Cause::Limit && e.requested == measured));
                    drop(result);
                    assert_eq!(cache.visible(), 0);
                    assert_eq!(stats.submissions, 0);
                    assert_eq!(meter.usage(), before);
                } else {
                    verify_step(&mut cache, 0..4, &slab, &expected)?;
                    assert_eq!(meter.usage().completed.get(kind), measured);
                }
            }
            assert_eq!(meter.usage().held, Amounts::default());
            assert_eq!(meter.usage().live, Amounts::default());
        }
        println!("Metal sparse: measured command admission kind={kind:?} demand={measured}");
    }
    let byte_limit = device.max_buffer_bytes.min(isize::MAX as usize);
    assert_eq!(device.buffer_bytes::<u8>(byte_limit - 1)?, byte_limit - 1);
    assert_eq!(device.buffer_bytes::<u8>(byte_limit)?, byte_limit);
    assert!(matches!(device.buffer_bytes::<u8>(byte_limit + 1),
        Err(Error::Resource(e)) if e.kind == ResourceKind::DeviceBytes && e.cause == Cause::Limit));
    assert!(matches!(device.buffer_bytes::<PoolCell>(usize::MAX),
        Err(Error::Resource(e)) if e.kind == ResourceKind::DeviceBytes && e.cause == Cause::SizeOverflow));
    println!("Metal sparse: measured per-buffer byte limit={byte_limit}");
    Ok(())
}

#[cfg(test)]
fn verify_failures(kernels: &Kernels<'_>) -> Result<()> {
    use nacre_scorer::allowance::DeviceCall;
    let case = Case::synthetic(5, 8, 8, 2, false);
    let device = kernels.device;
    let (meter, _) = device.account.as_ref().unwrap();
    let mut copies = TransferCounts::default();
    let resident = ResidentCase::upload(device, &case, &mut copies)?;
    let mut cache = resident.prepare(kernels, &case, 5, &mut copies)?;
    let expected = case.reference(0, 3)?;
    verify_step(
        &mut cache,
        0..3,
        &resident.slab(device, &case, 0..3),
        &expected,
    )?;
    let slab = resident.slab(device, &case, 3..4);
    let expected = case.reference(3, 4)?;
    let r = Request::new(
        cache.shape,
        3..4,
        cache.capacity,
        [
            kernels.norm.lanes,
            kernels.append.lanes,
            kernels.weights.lanes,
            kernels.scores.lanes,
        ],
    )?;
    for (fault, submissions, failed_waits, work) in [
        (Fault::BeforeSelection, 1, 0, r.append_work),
        (
            Fault::SelectionCompletion,
            2,
            1,
            r.append_work + r.select_work,
        ),
    ] {
        let before = meter.usage();
        let mut stats = Submission::default();
        let mut audit = Audit::default();
        cache.fault = Some(fault);
        let result = cache.execute(3..4, &slab, &mut stats, Some(&mut audit));
        assert!(matches!(result, Err(Error::Resource(e)) if e.cause == Cause::Device));
        drop(result);
        assert!(audit.snapshot.is_none());
        assert_eq!(cache.visible(), 3);
        assert_eq!(stats.submissions, submissions);
        assert_eq!(stats.scalar_launches, if submissions == 1 { 2 } else { 5 });
        assert_eq!(stats.completion_waits, submissions);
        assert_eq!(stats.failed_completions, failed_waits);
        assert_eq!(stats.transfers, TransferCounts::default());
        let after = meter.usage();
        assert_eq!(after.live, before.live);
        assert_eq!(after.held, before.held);
        assert_eq!(
            after.attempted.get(ResourceKind::Work) - before.attempted.get(ResourceKind::Work),
            work
        );
        assert_eq!(
            after.completed.get(ResourceKind::Work) - before.completed.get(ResourceKind::Work),
            r.append_work
        );
        assert_eq!(
            after.failed.get(ResourceKind::Waits) - before.failed.get(ResourceKind::Waits),
            failed_waits as u128
        );
        let keys = download(device, &cache.keys, &mut copies)?;
        same(
            "prefix after failed fourth key",
            &keys[..3 * case.width],
            &expected.keys[..3 * case.width],
        );
        println!(
            "Metal sparse: unpublished fourth key submits={submissions} failed_waits={failed_waits} attempted_work={work}"
        );
    }

    let replay_work = (case.heads * case.width + 4 * case.width) as u128;
    let mut replay = meter.reserve(
        Amounts::default().with(ResourceKind::Work, replay_work),
        Phase::Replay,
        Placement::Cpu,
    )?;
    let attempt = replay.issue(DeviceCall::Work(replay_work))?;
    let replay_result = case.reference(3, 4);
    finish(Some(attempt), &replay_result);
    let replay_result = replay_result?;
    assert_eq!(cache.visible(), 3);
    println!("Metal sparse: explicit CPU replay range=3..4 work={replay_work} device_dispatches=0");
    compare(&replay_result, &expected, true);

    // Also model a W failure after successful selection by dropping its
    // pending result. The subsequent attempt must still append at position 3.
    drop(cache.stage(3..4, &slab, &mut Submission::default())?);
    assert_eq!(cache.visible(), 3);
    verify_step(&mut cache, 3..4, &slab, &expected)?;

    let slab = resident.slab(device, &case, 4..5);
    let pending = cache.stage(4..5, &slab, &mut Submission::default())?;
    meter.cancellation().cancel();
    assert!(matches!(pending.commit(), Err(Error::Resource(e)) if e.cause == Cause::Cancelled));
    assert_eq!(cache.visible(), 4);
    let mut stats = Submission::default();
    assert!(matches!(cache.stage(4..5, &slab, &mut stats),
        Err(Error::Resource(e)) if e.cause == Cause::Cancelled));
    assert_eq!(stats.submissions, 0);
    Ok(())
}

#[cfg(test)]
fn projection_i128(weights: crate::ProjectionWeights<'_>, row: &[i32]) -> Result<ProjectionOutput> {
    use nacre_scorer::{SaturationCounter, rn};
    let width = weights.group_width();
    assert_eq!(row.len(), weights.columns);
    let groups: Vec<_> = row
        .chunks_exact(width)
        .map(|values| {
            let peak = values
                .iter()
                .map(|value| value.unsigned_abs())
                .max()
                .unwrap();
            let codes = values
                .iter()
                .map(|&v| {
                    if peak == 0 {
                        0
                    } else {
                        rn(127 * i128::from(v), u128::from(peak)).unwrap() as i8
                    }
                })
                .collect::<Vec<_>>();
            (peak, codes)
        })
        .collect();
    let mut saturation = SaturationCounter::default();
    let mut values = Vec::new();
    for row_id in 0..weights.rows {
        let mut groups = groups.iter();
        let mut sum = 0i128;
        for segment in weights.row_segments(row_id)? {
            for (w, &scale) in segment.codes.chunks_exact(width).zip(segment.scales) {
                let (peak, a) = groups.next().expect("next logical activation group");
                let dot = w
                    .iter()
                    .zip(a)
                    .map(|(&w, &a)| i128::from(w) * i128::from(a))
                    .sum::<i128>();
                sum += dot * i128::from(*peak) * i128::from(scale);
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
fn verified_projection(weights: crate::ProjectionWeights<'_>, row: &[i32]) -> Result<Vec<i32>> {
    use nacre_scorer::{GroupProjector, Projector};
    let expected = projection_i128(weights, row)?;
    assert_eq!(
        GroupProjector.project(weights, row)?,
        expected,
        "ordered group projection"
    );
    Ok(expected.values)
}

#[cfg(test)]
fn host_loss(
    case: &Case,
    end: usize,
    positions: &[u32],
    head: crate::ProjectionWeights<'_>,
) -> Result<(Vec<i32>, u128, u64)> {
    use nacre_scorer::{A, SaturationCounter, V, sparse::attend_head_scaled, token_loss};
    let width = case.norm;
    let kv: Vec<Vec<_>> = (0..end)
        .map(|position| {
            (0..2 * width)
                .map(|c| ((position * 13 + c * 19) as i32 % 41 - 20) * (A / 8))
                .collect()
        })
        .collect();
    let positions: Vec<_> = positions.iter().map(|&v| v as usize).collect();
    let mut saturation = SaturationCounter::default();
    let attended = attend_head_scaled(
        &case.query[..width],
        &kv,
        &positions,
        0,
        width,
        width,
        &mut saturation,
    )?;
    let row: Vec<_> = attended
        .iter()
        .copied()
        .cycle()
        .take(head.columns)
        .collect();
    let projection = projection_i128(head, &row)?;
    saturation.add(u128::from(projection.saturations))?;
    let mut logits = vec![0; V];
    logits[..projection.values.len()].copy_from_slice(&projection.values);
    let target = (end % projection.values.len()) as u32;
    let ticks = token_loss(&logits, target)?;
    Ok((projection.values, saturation.count(), ticks))
}

#[cfg(test)]
const ATTENTION_FIELDS: [&str; 5] = [
    "layers.3.self_attn.q_a_proj.weight",
    "layers.3.self_attn.kv_a_proj_with_mqa.weight",
    "layers.3.self_attn.q_b_proj.weight",
    "layers.3.self_attn.kv_b_proj.weight",
    "layers.3.self_attn.o_proj.weight",
];

#[cfg(test)]
const ATTENTION_GAINS: [&str; 2] = [
    "layers.3.self_attn.q_a_layernorm.weight",
    "layers.3.self_attn.kv_a_layernorm.weight",
];

#[cfg(test)]
struct AttentionWeights<'a> {
    matrices: [crate::ProjectionWeights<'a>; 5],
    gain: [Vec<i32>; 2],
    divisor: [usize; 2],
    shape: AttentionShape,
    scale: usize,
}

#[cfg(test)]
fn attention_fixture_input(width: usize, t: usize) -> Vec<i32> {
    (0..width)
        .map(|j| ((j * 17 + t * 7) as i32 % 29 - 14) * (nacre_scorer::A / 4))
        .collect()
}

#[cfg(test)]
fn authenticated_cases(
    with_attention: bool,
    mut check: impl FnMut(
        &str,
        &Case,
        crate::ProjectionWeights<'_>,
        Option<AttentionWeights<'_>>,
    ) -> Result<()>,
) -> Result<()> {
    use nacre_model::{Config, Weights};
    use nacre_scorer::{QuantizedMatrix, QuantizedWeights};
    use nacre_store::{Block, Geometry, Manifest, Patch, Point, Release, Store, StructuralChange};
    // Private disposable fixture. Cleanup happens on both failure and success.
    struct Directory(std::path::PathBuf);
    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let clock = std::time::Instant::now();
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = Directory(std::env::temp_dir().join(format!("p70mv-{}-{nonce}", std::process::id())));
    std::fs::create_dir(&dir.0).unwrap();
    let store = Store::open(&dir.0).unwrap();

    const KEY: &str = "layers.3.self_attn.indexer.wk.weight";
    const GATE: &str = "layers.3.self_attn.indexer.index_kpool_compress_gate";
    const QUERY: &str = "layers.3.self_attn.indexer.wq_b.weight";
    const WEIGHT: &str = "layers.3.self_attn.indexer.weights_proj.weight";
    const GAIN: &str = "layers.3.self_attn.indexer.k_norm.weight";
    const BIAS: &str = "layers.3.self_attn.indexer.k_norm.bias";
    const APE: &str = "layers.3.self_attn.indexer.index_kpool_compress_ape";
    const HEAD: &str = "lm_head.weight";

    let config = Config::nacre_tiny();
    let make = |config: Config, edit| {
        let mut weights = Weights::zero(config).unwrap();
        for field in [KEY, GATE, QUERY, WEIGHT, BIAS, APE] {
            for (i, value) in weights.tensor_mut(field).unwrap().iter_mut().enumerate() {
                *value = ((i % 19) as f32 - 9.0) * 0.125;
            }
        }
        weights.tensor_mut(GAIN).unwrap().fill(1.0);
        weights.tensor_mut(HEAD).unwrap()[..48]
            .iter_mut()
            .enumerate()
            .for_each(|(i, v)| {
                *v = ((i % 11) as f32 - 5.0) * 0.25;
            });
        if with_attention {
            for field in ATTENTION_FIELDS {
                for (i, value) in weights.tensor_mut(field).unwrap().iter_mut().enumerate() {
                    *value = ((i * 13 + i / 7) as f32 % 43.0 - 21.0) / 16.0;
                }
            }
            for field in ATTENTION_GAINS {
                for (i, value) in weights.tensor_mut(field).unwrap().iter_mut().enumerate() {
                    *value = if i % 5 == 0 {
                        12.0
                    } else {
                        0.75 + i as f32 / 64.0
                    };
                }
            }
        }
        if let Some(field) = edit {
            weights.tensor_mut(field).unwrap()[0] += 2.0;
        }
        store.ingest(&weights).unwrap()
    };
    let patch = |before: &Manifest, after: &Manifest, packed: &QuantizedWeights| {
        let releases = std::array::from_fn(|i| {
            let manifest = [before, after][i];
            Release::new(
                3,
                0,
                [i as u8; 32],
                Point {
                    height: i as u64,
                    model: manifest.model_hash(),
                },
            )
            .unwrap()
        });
        let patch = Patch::build(releases[0], releases[1], before, after.clone()).unwrap();
        let verified = patch
            .verify(before, |left, right| {
                assert_eq!([*left, *right], releases);
                Ok(())
            })
            .unwrap();
        assert_eq!(
            store
                .apply(&verified, |_, _| panic!("fixture field missing"))
                .unwrap(),
            after.model_hash()
        );
        packed.requantize(&store, &verified).unwrap()
    };
    let baseline = make(config.clone(), None);
    let edit = make(config.clone(), Some(KEY));
    let grown = make(
        nacre_store::transition_batch(
            &config,
            &[StructuralChange::Widen(Block::Main(0), config.d + 16)],
        )
        .unwrap(),
        None,
    );
    let original = QuantizedWeights::from_store(&store, &baseline)?;
    let edited = patch(&baseline, &edit, &original);
    let rollback = patch(&edit, &baseline, &edited);
    let grown = patch(&baseline, &grown, &original);
    let cold = Store::open(&dir.0).unwrap();
    let reopened =
        QuantizedWeights::from_store(&cold, &cold.read_manifest(baseline.model_hash()).unwrap())?;
    let original_block = &original.blocks(KEY)?[0];
    let grown_block = &grown.blocks(KEY)?[0];
    assert_eq!(original_block.key(), grown_block.key());
    assert_eq!(
        original_block.codes().as_ptr(),
        grown_block.codes().as_ptr()
    );
    assert_ne!(
        original_block.key().digest,
        edited.blocks(KEY)?[0].key().digest
    );
    println!(
        "Metal sparse: tiny authenticated setup edit rollback reopen and reuse wall={:?}",
        clock.elapsed()
    );

    let mut variants = vec![
        ("tiny", &original),
        ("tiny edit", &edited),
        ("tiny rollback", &rollback),
        ("tiny cold reopen", &reopened),
        ("tiny growth with reuse", &grown),
    ];
    let attention_patch;
    let attention_rollback;
    if with_attention {
        let changed = make(config.clone(), Some(ATTENTION_FIELDS[1]));
        attention_patch = patch(&baseline, &changed, &original);
        attention_rollback = patch(&changed, &baseline, &attention_patch);
        assert_ne!(
            original.blocks(ATTENTION_FIELDS[1])?[0].key().digest,
            attention_patch.blocks(ATTENTION_FIELDS[1])?[0].key().digest
        );
        assert_eq!(
            original.blocks(ATTENTION_FIELDS[3])?[0].codes().as_ptr(),
            attention_patch.blocks(ATTENTION_FIELDS[3])?[0]
                .codes()
                .as_ptr(),
        );
        variants.push(("tiny KV edit", &attention_patch));
        variants.push(("tiny KV rollback", &attention_rollback));
    }
    let mut initial = None;
    for (label, model) in variants {
        let mut case = Case::synthetic(5, 8, 8, 2, false);
        case.gain = model.direct(GAIN)?;
        case.bias = model.direct(BIAS)?;
        case.ape = model.direct(APE)?;
        case.keys.clear();
        case.gates.clear();
        for t in 0..5 {
            let x = attention_fixture_input(config.h, t);
            case.keys
                .extend(verified_projection(model.matrix(KEY)?, &x)?);
            case.gates
                .extend(verified_projection(model.matrix(GATE)?, &x)?);
        }
        case.query =
            verified_projection(model.matrix(QUERY)?, &attention_fixture_input(config.q, 4))?;
        case.weights =
            verified_projection(model.matrix(WEIGHT)?, &attention_fixture_input(config.h, 4))?;
        match label {
            "tiny" => initial = Some(case.keys.clone()),
            "tiny edit" => {
                let (at, (before, after)) = initial
                    .as_ref()
                    .unwrap()
                    .iter()
                    .zip(&case.keys)
                    .enumerate()
                    .find(|(_, (a, b))| a != b)
                    .expect("one-group edit changes projected keys");
                println!(
                    "Metal sparse: tiny edited first changed projected key[{at}] {before} -> {after}"
                );
            }
            _ => assert_eq!(&case.keys, initial.as_ref().unwrap()),
        }
        let mut head = model.matrix(HEAD)?;
        head.rows = 3;
        let attention = with_attention
            .then(|| -> Result<_> {
                let [qa, ka, qb, kb, out] = ATTENTION_FIELDS;
                Ok(AttentionWeights {
                    matrices: [
                        model.matrix(qa)?,
                        model.matrix(ka)?,
                        model.matrix(qb)?,
                        model.matrix(kb)?,
                        model.matrix(out)?,
                    ],
                    gain: [
                        model.direct(ATTENTION_GAINS[0])?,
                        model.direct(ATTENTION_GAINS[1])?,
                    ],
                    divisor: [config.q, config.k],
                    shape: AttentionShape::new(config.a, config.u, config.w, config.u)?,
                    scale: config.u,
                })
            })
            .transpose()?;
        check(label, &case, head, attention)?;
    }

    let launch = Config::nacre();
    let clock = std::time::Instant::now();
    let authenticated = |name, geometry: Geometry| -> Result<_> {
        let values: Vec<_> = (0..geometry.shape().iter().product::<usize>())
            .map(|j| ((j % 29) as f32 - 14.0) / 32.0)
            .collect();
        let mut reassembled = vec![0.0; values.len()];
        for chunk in 0..geometry.chunk_count() {
            let bytes = geometry.gather(chunk, &values).unwrap();
            let digest = store.put_field(&bytes).unwrap();
            let verified = cold
                .read_field(digest, geometry.chunk_elements(chunk).unwrap())
                .unwrap();
            assert_eq!(&verified, &bytes);
            geometry
                .scatter(chunk, &verified, &mut reassembled)
                .unwrap();
        }
        QuantizedMatrix::new(name, geometry, &reassembled)
    };
    let key = authenticated(KEY, Geometry::linear(&[launch.i, launch.h]).unwrap())?;
    let head = authenticated(HEAD, Geometry::tiled_columns(1, launch.h).unwrap())?;
    let mut case = Case::synthetic(5, launch.i, launch.i, launch.j, false);
    case.keys.clear();
    for t in 0..5 {
        case.keys.extend(verified_projection(
            key.view(),
            &attention_fixture_input(launch.h, t),
        )?);
    }
    let mut head = head.view();
    head.rows = 3;
    println!(
        "Metal sparse: launch canonical slice read and quantization wall={:?}",
        clock.elapsed()
    );
    if !with_attention {
        return check("launch authenticated slices", &case, head, None);
    }
    let clock = std::time::Instant::now();
    let [qa, ka, qb, kb, out] = ATTENTION_FIELDS;
    let linear =
        |name, rows, columns| authenticated(name, Geometry::linear(&[rows, columns]).unwrap());
    for (label, ranks) in [
        ("launch authenticated slices", [launch.q, launch.k]),
        ("launch grown latent ranks", [launch.q + 64, launch.k + 64]),
    ] {
        let [q, k] = ranks;
        let qa = linear(qa, q, launch.h)?;
        let ka = linear(ka, k, launch.h)?;
        let qb = linear(qb, launch.a * launch.u, q)?;
        let kb = linear(kb, launch.a * (launch.u + launch.w), k)?;
        let out = linear(out, launch.h, launch.a * launch.w)?;
        let gain = ranks.map(|width| vec![nacre_scorer::A; width]);
        println!(
            "Metal attention: {label} matrix authentication and packing wall={:?}",
            clock.elapsed()
        );
        check(
            label,
            &case,
            head,
            Some(AttentionWeights {
                matrices: [qa.view(), ka.view(), qb.view(), kb.view(), out.view()],
                gain,
                divisor: [launch.q, launch.k],
                shape: AttentionShape::new(launch.a, launch.u, launch.w, launch.u)?,
                scale: launch.u,
            }),
        )?;
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn sparse_cpu_authenticated_continuation() -> Result<()> {
    authenticated_cases(false, |label, case, head, _| {
        let mut ordered = Vec::new();
        for (t, expected_mask) in [(3, false), (4, true), (5, true)] {
            let expected = case.reference(t - 1, t)?;
            let ticks = expected_mask
                .then(|| host_loss(case, t, &expected.positions, head).map(|v| v.2))
                .transpose()?;
            ordered.push(ticks);
        }
        println!("Metal sparse: {label} ordered CPU ticks={ordered:?} device_dispatches=0");
        assert!(ordered[0].is_none());
        assert!(ordered[1..].iter().all(Option::is_some));
        Ok(())
    })
}

#[cfg(test)]
#[test]
fn pilot_metal_pool_mask() -> Result<()> {
    use nacre_scorer::allowance::Cancellation;
    sparse_cpu_reference_and_admission()?;
    sparse_cpu_authenticated_continuation()?;
    let placement = Device::system_placement(0)
        .expect("M-V requires a usable Metal device (MTLCreateSystemDefaultDevice)");
    let meter = Meter::new(limits(), Cancellation::default());
    let device = Device::new_metered(meter.clone(), placement)?;
    let mut copies = TransferCounts::default();
    let setup = std::time::Instant::now();
    let trace = Kernels::compile(&device, &mut copies, true)?;
    let plain = Kernels::new(&device, &mut copies)?;
    assert_eq!(copies.uploads, 2);
    assert_eq!(copies.upload_bytes, 2 * 14 * size_of::<u64>());
    println!(
        "Metal sparse: {:?} {placement:?} setup={:?} setup_copies={copies:?}",
        device.object.name(),
        setup.elapsed()
    );

    let case = Case::synthetic(2053, 8, 8, 2, true);
    let expected: Vec<_> = [2, 3, 4, 5, 249, 250, 251, 2050, 2051, 2052, 2053]
        .into_iter()
        .scan(0, |first, end| {
            let start = *first;
            *first = end;
            Some((start..end, case.reference(start, end).unwrap()))
        })
        .collect();
    let setup = std::time::Instant::now();
    let resident = ResidentCase::upload(&device, &case, &mut copies)?;
    println!(
        "Metal sparse: synthetic resident input setup={:?} copies={copies:?}",
        setup.elapsed()
    );
    for (range, snapshot) in &expected {
        assert_eq!(snapshot.summary.candidates, (range.end / 4) as u64);
    }
    let mut repeats = [Vec::new(), Vec::new()];
    for order in [[0, 1], [1, 0], [0, 1]] {
        for id in order {
            let kernels = [&trace, &plain][id];
            let setup = std::time::Instant::now();
            let mut cache = resident.prepare(kernels, &case, 2053, &mut copies)?;
            println!(
                "Metal sparse: cache preparation trace={} wall={:?}",
                kernels.trace,
                setup.elapsed()
            );
            let mut checked = 0;
            for (range, expected) in &expected {
                let slab = resident.slab(&device, &case, range.clone());
                let (_, ns) = verify_step(&mut cache, range.clone(), &slab, expected)?;
                checked += ns;
            }
            repeats[id].push(checked);
        }
    }
    for (id, times) in repeats.iter_mut().enumerate() {
        println!(
            "Metal sparse: trace={} raw checked wall ns={times:?}",
            id == 0
        );
        times.sort_unstable();
        println!(
            "Metal sparse: trace={} median={} worst={}",
            id == 0,
            times[1],
            times[2]
        );
    }

    // Grown channels exercise independent biased 64-channel groups and
    // oversized signed dots. Their varying rows also reorder pool ranks.
    let grown = Case::synthetic(37, 64, 128, 5, false);
    let resident = ResidentCase::upload(&device, &grown, &mut copies)?;
    let mut cache = resident.prepare(&trace, &grown, 37, &mut copies)?;
    for range in [0..3, 3..17, 17..37] {
        let expected = grown.reference(range.start, range.end)?;
        verify_step(
            &mut cache,
            range.clone(),
            &resident.slab(&device, &grown, range),
            &expected,
        )?;
    }

    authenticated_cases(false, |label, case, head, _| {
        let mut shorter = case.clone();
        let stride = shorter.width;
        // A second sequence reuses the authenticated model. Rotate the
        // projected inputs by one token so the two caches have distinct rows.
        shorter.keys.rotate_left(stride);
        shorter.gates.rotate_left(stride);
        let cases = [case, &shorter];
        let residents = [
            ResidentCase::upload(&device, case, &mut copies)?,
            ResidentCase::upload(&device, &shorter, &mut copies)?,
        ];
        let alone = [(0, 0..3), (0, 3..4), (0, 4..5), (1, 0..2), (1, 2..4)];
        let interleaved = [(1, 0..2), (0, 0..3), (1, 2..4), (0, 3..4), (0, 4..5)];
        let mut ordered_runs = Vec::new();
        for (kernels, schedule) in [(&trace, alone), (&plain, interleaved)] {
            let mut caches = [
                residents[0].prepare(kernels, case, 5, &mut copies)?,
                residents[1].prepare(kernels, &shorter, 4, &mut copies)?,
            ];
            let mut ordered = [[None; 6]; 2];
            for (id, range) in schedule {
                let input = cases[id];
                let end = range.end;
                let expected = input.reference(range.start, end)?;
                let scored = end > [3, 2][id];
                let reference = scored
                    .then(|| host_loss(input, end, &expected.positions, head))
                    .transpose()?;
                let slab = residents[id].slab(&device, input, range.clone());
                let (actual, _) = verify_step(&mut caches[id], range, &slab, &expected)?;
                let host_start = std::time::Instant::now();
                let continued = scored
                    .then(|| host_loss(input, end, &actual.positions, head))
                    .transpose()?;
                assert_eq!(
                    continued,
                    reference,
                    "{label} sequence {id} position {}",
                    end - 1
                );
                ordered[id][end - 1] = continued.map(|(_, _, ticks)| ticks);
                println!(
                    "Metal sparse: {label} sequence={id} position={} scored={scored} host_continuation={:?}",
                    end - 1,
                    host_start.elapsed()
                );
            }
            ordered_runs.push(ordered);
        }
        assert_eq!(ordered_runs[0], ordered_runs[1]);
        let totals = ordered_runs[0].map(|ticks| ticks.into_iter().flatten().sum::<u64>());
        println!(
            "Metal sparse: {label} ordered ticks={:?} totals={totals:?}",
            ordered_runs[0]
        );
        Ok(())
    })?;

    verify_command_admission(placement)?;
    verify_failures(&trace)?;
    Ok(())
}

const ATTENTION_SOURCE: &str = concat!(
    shader!("projection.metal"),
    "\n",
    shader!("nonlinear.metal"),
    "\n",
    shader!("sparse.metal"),
    "\n",
    shader!("packing.metal"),
    "\n",
    shader!("attention.metal"),
);

const ATTENTION_ENTRIES: [&str; 8] = [
    "attention_append_kv",
    "attention_logits",
    "attention_maximum",
    "attention_masses",
    "attention_denominator",
    "attention_means",
    "pack_activations",
    "attention_project",
];

pub(super) struct AttentionKernels<'device> {
    device: &'device Device,
    append: Kernel,
    logits: Kernel,
    maximum: Kernel,
    masses: Kernel,
    denominator: Kernel,
    means: Kernel,
    pack: Kernel,
    project: Kernel,
}

impl<'device> AttentionKernels<'device> {
    pub(super) fn new(device: &'device Device) -> Result<Self> {
        autoreleasepool(|_| {
            let mut setup = device.reserve(
                Amounts::default().with(
                    ResourceKind::SetupCalls,
                    1 + ATTENTION_ENTRIES.len() as u128,
                ),
                Phase::Setup,
            )?;
            let library = setup_call(&mut setup, || {
                compile_finish_library(
                    &device.object,
                    ATTENTION_SOURCE,
                    device.account.as_ref(),
                    device.finish,
                )
            })?;
            let mut compile = |name| Kernel::new(device, &library, name, &mut setup);
            let [
                append,
                logits,
                maximum,
                masses,
                denominator,
                means,
                pack,
                project,
            ] = ATTENTION_ENTRIES;
            Ok(Self {
                device,
                append: compile(append)?,
                logits: compile(logits)?,
                maximum: compile(maximum)?,
                masses: compile(masses)?,
                denominator: compile(denominator)?,
                means: compile(means)?,
                pack: compile(pack)?,
                project: compile(project)?,
            })
        })
    }

    pub(super) fn prepare(
        &'device self,
        index: Cache<'device>,
        shape: AttentionShape,
        output: Projection<'device>,
    ) -> Result<AttentionCache<'device>> {
        self.device.check_input_queue(&index.kernels.device.queue)?;
        self.device.check_dimensions(
            output.matrix,
            output.first_row,
            output.rows,
            shape.values,
            output.matrix.layout.width,
            1,
        )?;
        if index.visible != 0 {
            return Err(Error::Shape("Metal attention requires a fresh index cache"));
        }
        let cells = index.capacity.checked_mul(shape.kv).ok_or_else(|| {
            self.device.resource(
                Phase::Setup,
                ResourceKind::DeviceBytes,
                Cause::SizeOverflow,
                index.capacity as u128 * shape.kv as u128 * size_of::<i32>() as u128,
                self.device.max_buffer_bytes as u128,
            )
        })?;
        let kv = Buffer::allocate(self.device, cells, cfg!(test), Phase::Setup)?;
        Ok(AttentionCache {
            kernels: self,
            index,
            shape,
            kv,
            output,
        })
    }

    pub(super) fn normalize_latent(
        &self,
        index: &Kernels<'_>,
        source: &SparseRows<'_>,
        gain: &SparseRows<'_>,
        divisor: usize,
        stats: &mut Submission,
    ) -> Result<NormalizedLatent> {
        let device = self.device;
        device.check_input_queue(&index.device.queue)?;
        let (rows, width) = (source.2, source.3);
        source.check(device, rows, width)?;
        gain.check(device, 1, width)?;
        if !(1..=width).contains(&divisor) {
            return Err(Error::Shape("Metal attention latent RMS divisor"));
        }
        let grid = Grid {
            lanes: index.norm.lanes,
            ..Grid::new(rows, 1)
        };
        let work = grid.slots() * (2 * width.div_ceil(grid.lanes) as u128 + 3)
            + grid.x as u128 * grid.y as u128 * 192;
        let scratch = grid.lanes * size_of::<[u64; 2]>();
        let mut hold = device.reserve(
            command_demand(work).with(ResourceKind::ScratchBytes, scratch as u128),
            Phase::Forward,
        )?;
        let normalized = NormalizedLatent {
            values: Buffer::with_storage(device, source.0.elements.len(), cfg!(test))?,
            summary: Buffer::with_storage(device, rows, cfg!(test))?,
            queue: device.queue.clone(),
            rows,
            width,
        };
        let params = NormParams {
            starts: [source.start(), gain.start(), 0, 0],
            rows: rows as u64,
            width: width as u64,
            columns: width as u64,
            divisor: divisor as u64,
            period: 1,
            pitch: grid.x as u64,
            operation: 1, // M-S weighted_rms
            lanes: grid.lanes as u32,
        };
        source.buffer().record_reuse()?;
        gain.buffer().record_reuse()?;
        autoreleasepool(|_| {
            device.submit_metered(stats, &mut hold, work, |command, stats| {
                let encoder = index.norm.encoder(device, command)?;
                // SAFETY: the checked resident ranges cover every complete
                // source row and its shared gain. Weighted RMS uses only the
                // source, gain, values and summary arguments.
                unsafe {
                    bind(&encoder, &[&source.buffer().object, &gain.buffer().object]);
                    encoder.setBuffer_offset_atIndex(Some(&normalized.values.object), 0, 6);
                    encoder.setBuffer_offset_atIndex(Some(&normalized.summary.object), 0, 7);
                    encoder.setThreadgroupMemoryLength_atIndex(scratch, 0);
                    constant(&encoder, 8, &params);
                }
                grid.dispatch(&encoder);
                #[cfg(test)]
                trace_dispatch_work(
                    "nonlinear_norm",
                    (2 * width as u128 + 3 * grid.lanes as u128 + 192) * rows as u128,
                    grid.lanes as u128 * (2 * width.div_ceil(grid.lanes) as u128 + 3) + 192,
                );
                stats.record_launches(false, 1);
                encoder.endEncoding();
                Ok(())
            })
        })?;
        Ok(normalized)
    }

    /// Project ready activations with logical activation groups on the same
    /// queue. Used for both latent branches and their expanded heads.
    pub(super) fn project(
        &self,
        source: &SparseRows<'_>,
        matrix: Projection<'_>,
        stats: &mut Submission,
    ) -> Result<ProjectedRows> {
        source.check(self.device, source.2, matrix.matrix.layout.columns)?;
        let work = AttentionProjection::measure(self, matrix, source.2)?;
        let mut hold = self.device.reserve(command_demand(work), Phase::Forward)?;
        let projection = AttentionProjection::new(self.device, matrix, source.2, work)?;
        source.buffer().record_reuse()?;
        projection.record_reuse()?;
        autoreleasepool(|_| {
            self.device
                .submit_metered(stats, &mut hold, projection.work, |command, stats| {
                    projection.encode(self, command, source, stats)
                })
        })?;
        Ok(projection.output)
    }
}

#[derive(Clone, Copy)]
pub(super) struct AttentionShape {
    heads: usize,
    key: usize,
    value: usize,
    query: usize,
    kv: usize,
    values: usize,
    inverse: u64,
}

impl AttentionShape {
    pub(super) fn new(heads: usize, key: usize, value: usize, initial_key: usize) -> Result<Self> {
        let extent = |width: usize| {
            heads
                .checked_mul(width)
                .filter(|&n| (1..=u32::MAX as usize).contains(&n))
                .ok_or(Error::Shape("Metal sparse attention head extent"))
        };
        let stride = key
            .checked_add(value)
            .ok_or(Error::Shape("Metal sparse attention key/value stride"))?;
        Ok(Self {
            heads,
            key,
            value,
            query: extent(key)?,
            kv: extent(stride)?,
            values: extent(value)?,
            inverse: inverse_root(initial_key)? as u64,
        })
    }
}

pub(super) struct NormalizedLatent {
    values: Buffer<i32>,
    pub(super) summary: Buffer<super::nonlinear::Summary>,
    queue: Retained<ProtocolObject<dyn MTLCommandQueue>>,
    rows: usize,
    width: usize,
}

impl NormalizedLatent {
    pub(super) fn rows(&self) -> SparseRows<'_> {
        SparseRows(
            RawView {
                buffer: &self.values,
                elements: 0..self.values.len,
            },
            self.queue.clone(),
            self.rows,
            self.width,
        )
    }
}

pub(super) struct ProjectedRows {
    values: Buffer<i32>,
    clamps: Buffer<u32>,
    rows: usize,
    columns: usize,
    queue: Retained<ProtocolObject<dyn MTLCommandQueue>>,
}

impl ProjectedRows {
    pub(super) fn view(&self, device: &Device, rows: Range<usize>) -> Result<SparseRows<'_>> {
        device.check_input_queue(&self.queue)?;
        if rows.start >= rows.end || rows.end > self.rows {
            return Err(Error::Shape("Metal attention projection view"));
        }
        Ok(self.view_unchecked(rows))
    }

    fn view_unchecked(&self, rows: Range<usize>) -> SparseRows<'_> {
        SparseRows(
            RawView {
                buffer: &self.values,
                elements: rows.start * self.columns..rows.end * self.columns,
            },
            self.queue.clone(),
            rows.len(),
            self.columns,
        )
    }

    pub(super) fn counts(&self, device: &Device) -> Result<&Buffer<u32>> {
        device.check_input_queue(&self.queue)?;
        Ok(&self.clamps)
    }
}

struct AttentionProjection<'a> {
    matrix: Projection<'a>,
    codes: Buffer<i8>,
    scales: Buffer<u32>,
    output: ProjectedRows,
    work: u128,
}

impl<'a> AttentionProjection<'a> {
    fn measure(k: &AttentionKernels<'_>, matrix: Projection<'a>, rows: usize) -> Result<u128> {
        let device = k.device;
        let layout = matrix.matrix.layout;
        device.check_dispatch(
            matrix.matrix,
            matrix.first_row,
            matrix.rows,
            layout.columns,
            layout.width,
            rows,
        )?;
        let groups = layout.columns / layout.width;
        let pack_slots = Grid::new(groups, k.pack.lanes).slots();
        let project_slots = Grid::new(matrix.rows, k.project.lanes).slots();
        Ok(rows as u128
            * (pack_slots * (2 * layout.width as u128 + 1)
                + project_slots * (layout.columns as u128 + groups as u128 + 1)))
    }

    fn new(device: &Device, matrix: Projection<'a>, rows: usize, work: u128) -> Result<Self> {
        let layout = matrix.matrix.layout;
        let groups = layout.columns / layout.width;
        let shared = cfg!(test);
        Ok(Self {
            matrix,
            codes: Buffer::with_storage(device, rows * layout.columns, shared)?,
            scales: Buffer::with_storage(device, rows * groups, shared)?,
            output: ProjectedRows {
                values: Buffer::with_storage(device, rows * matrix.rows, shared)?,
                clamps: Buffer::with_storage(device, rows * matrix.rows, shared)?,
                rows,
                columns: matrix.rows,
                queue: device.queue.clone(),
            },
            work,
        })
    }

    fn record_reuse(&self) -> Result<()> {
        self.matrix.matrix.codes.record_reuse()?;
        self.matrix.matrix.scales.record_reuse()
    }

    fn encode(
        &self,
        k: &AttentionKernels<'_>,
        command: &Command,
        source: &SparseRows<'_>,
        stats: &mut Submission,
    ) -> Result<()> {
        #[repr(C)]
        struct PackingParams {
            columns: u32,
            width: u32,
        }
        let layout = self.matrix.matrix.layout;
        let pack = k.pack.encoder(k.device, command)?;
        // SAFETY: the source is an aligned, checked activation subrange.
        // Each token has complete logical groups. Scratch covers every group
        // and both encoders and their buffers survive command completion.
        unsafe {
            pack.setBuffer_offset_atIndex(
                Some(&source.buffer().object),
                source.0.elements.start * size_of::<i32>(),
                0,
            );
            pack.setBuffer_offset_atIndex(Some(&self.codes.object), 0, 1);
            pack.setBuffer_offset_atIndex(Some(&self.scales.object), 0, 2);
            constant(
                &pack,
                3,
                &PackingParams {
                    columns: layout.columns as u32,
                    width: layout.width as u32,
                },
            );
        }
        dispatch(
            &pack,
            (layout.columns / layout.width).div_ceil(k.pack.lanes),
            self.output.rows,
            k.pack.lanes,
        );
        #[cfg(test)]
        trace_lane_work(
            ATTENTION_ENTRIES[6],
            layout.columns / layout.width,
            self.output.rows,
            2 * layout.width as u128 + 1,
        );
        stats.record_launches(false, 1);
        pack.endEncoding();

        let project = k.project.encoder(k.device, command)?;
        // SAFETY: check_dispatch validates projection layout, matrix range
        // and batch extents. Packing and projection execute in command order.
        unsafe {
            bind(
                &project,
                &[
                    &self.matrix.matrix.codes.object,
                    &self.matrix.matrix.scales.object,
                    &self.codes.object,
                    &self.scales.object,
                    &self.output.values.object,
                    &self.output.clamps.object,
                ],
            );
            constant(&project, 6, &self.matrix.params(0));
            k.device.bind_finish_counter(&project);
        }
        dispatch(
            &project,
            self.matrix.rows.div_ceil(k.project.lanes),
            self.output.rows,
            k.project.lanes,
        );
        #[cfg(test)]
        trace_lane_work(
            ATTENTION_ENTRIES[7],
            self.matrix.rows,
            self.output.rows,
            (layout.columns + layout.columns / layout.width + 1) as u128,
        );
        stats.record_launches(false, 1);
        project.endEncoding();
        Ok(())
    }
}

#[derive(Clone, Copy)]
struct AttentionRequest {
    grids: [Grid; 6],
    cells: usize,
    positions: usize,
    work: [u128; 2],
    scratch: usize,
    traffic: [u128; 3],
}

impl AttentionRequest {
    fn new(shape: AttentionShape, range: Range<usize>, lanes: [usize; 6]) -> Result<Self> {
        if range.start >= range.end || range.end > T {
            return Err(Error::Shape("Metal attention causal range"));
        }
        let positions =
            (range.end / POOL_SIZE).min(SELECTED_POOLS) * POOL_SIZE + range.end % POOL_SIZE;
        let cells = shape.heads * positions;
        let reduction = |lanes| Grid {
            lanes,
            ..Grid::new(shape.heads, 1)
        };
        let grids = [
            Grid::new(range.len() * shape.kv, lanes[0]),
            Grid::new(cells, lanes[1]),
            reduction(lanes[2]),
            Grid::new(cells, lanes[3]),
            reduction(lanes[4]),
            Grid::new(shape.values, lanes[5]),
        ];
        let [append, logits, maximum, masses, denominator, means] = grids.map(Grid::slots);
        let reduction_work = |issued, lanes| issued * (positions.div_ceil(lanes) as u128 + 1);
        let work = [
            append + logits * (shape.key as u128 + 1) + reduction_work(maximum, lanes[2]),
            masses * 16 + reduction_work(denominator, lanes[4]) + means * (positions as u128 + 128),
        ];
        Ok(Self {
            grids,
            cells,
            positions,
            work,
            scratch: lanes[2].max(lanes[4]) * size_of::<[u64; 2]>(),
            traffic: [
                range.len() as u128 * shape.kv as u128 * size_of::<i32>() as u128,
                cells as u128 * shape.key as u128 * size_of::<i32>() as u128,
                cells as u128 * shape.value as u128 * size_of::<i32>() as u128,
            ],
        })
    }

    fn demand(self, projection: u128) -> Amounts {
        command_demand(self.work[0] + self.work[1] + projection)
            .with(ResourceKind::Submissions, 2)
            .with(ResourceKind::Waits, 2)
            .with(ResourceKind::ScratchBytes, self.scratch as u128)
            .with(ResourceKind::DeviceCopyCalls, 1)
            .with(ResourceKind::DeviceCopyBytes, self.traffic[0])
    }

    fn append_kv(
        &self,
        stats: &mut Submission,
        hold: &mut Option<Hold>,
        submit: impl FnOnce(&mut Submission, &mut Option<Hold>) -> Result<()>,
    ) -> Result<()> {
        let bytes = self.traffic[0];
        let count =
            usize::try_from(bytes).map_err(|_| Error::Overflow("Metal attention KV copy"))?;
        let attempt = issue(hold, DeviceCall::Copy(bytes))?;
        let result = submit(stats, hold);
        finish(attempt, &result);
        result?;
        stats.device_copies += 1;
        stats.device_copy_bytes += count;
        Ok(())
    }
}

#[derive(Clone, Copy)]
#[repr(C)]
struct AttentionParams {
    first: u64,
    end: u64,
    kv_start: u64,
    query_start: u64,
    heads: u64,
    key_width: u64,
    value_width: u64,
    positions: u64,
    inverse: u64,
    pitch: u64,
    lanes: u32,
    capture: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub(super) struct AttentionHead {
    maximum: i32,
    logit_clamps: u32,
    denominator: u64,
}

struct AttentionWorkspace {
    logits: Buffer<[i32; 2]>,
    heads: Buffer<AttentionHead>,
    masses: Buffer<u32>,
    values: Buffer<i32>,
    dots: Buffer<[u64; 2]>,
    sums: Buffer<[u64; 2]>,
}

impl AttentionWorkspace {
    fn new(
        device: &Device,
        shape: AttentionShape,
        request: AttentionRequest,
        capture: bool,
    ) -> Result<Self> {
        let shared = cfg!(test);
        Ok(Self {
            logits: Buffer::with_storage(device, request.cells, shared)?,
            heads: Buffer::with_storage(device, shape.heads, shared)?,
            masses: Buffer::with_storage(device, request.cells, shared)?,
            values: Buffer::with_storage(device, shape.values, shared)?,
            dots: Buffer::with_storage(device, if capture { request.cells } else { 1 }, shared)?,
            sums: Buffer::with_storage(device, if capture { shape.values } else { 1 }, shared)?,
        })
    }
}

#[derive(Default)]
pub(super) struct AttentionExecution {
    pub(super) index: Submission,
    pub(super) attention: Submission,
    /// Attempted/completed KV bytes in device kernels. The append writes
    /// the first count and reads the same number from the projected slab.
    /// The other counts are original key and value reads, respectively.
    pub(super) attempted_kv: [u128; 3],
    pub(super) completed_kv: [u128; 3],
    #[cfg(test)]
    capture: bool,
    #[cfg(test)]
    fault: Option<AttentionFault>,
    #[cfg(test)]
    intervals: [u64; 2],
    #[cfg(test)]
    instrumentation: TransferCounts,
}

#[cfg(test)]
#[derive(Clone, Copy, PartialEq, Eq)]
enum AttentionFault {
    AfterMaximum,
    OutputCompletion,
    CancelAfterMaximum,
}

pub(super) struct AttentionCache<'device> {
    kernels: &'device AttentionKernels<'device>,
    index: Cache<'device>,
    shape: AttentionShape,
    kv: Buffer<i32>,
    output: Projection<'device>,
}

pub(super) struct AttentionOutput {
    pub(super) projected: ProjectedRows,
    pub(super) heads: Buffer<AttentionHead>,
    #[cfg(test)]
    audit: AttentionAudit,
}

#[cfg(test)]
struct AttentionAudit {
    logits: Buffer<[i32; 2]>,
    masses: Buffer<u32>,
    values: Buffer<i32>,
    dots: Buffer<[u64; 2]>,
    sums: Buffer<[u64; 2]>,
}

pub(super) struct AttentionPending<'cache, 'device> {
    index: Pending<'cache, 'device>,
    output: AttentionOutput,
}

impl AttentionPending<'_, '_> {
    pub(super) fn output(&self) -> &AttentionOutput {
        &self.output
    }

    pub(super) fn commit(self) -> Result<(AttentionOutput, Selection)> {
        Ok((self.output, self.index.commit()?))
    }
}

impl<'device> AttentionCache<'device> {
    pub(super) fn visible(&self) -> usize {
        self.index.visible()
    }

    fn request(&self, range: Range<usize>) -> Result<AttentionRequest> {
        let k = self.kernels;
        if range.start != self.visible() || range.end > self.index.capacity {
            return Err(Error::Shape(
                "Metal attention must extend the committed prefix",
            ));
        }
        AttentionRequest::new(
            self.shape,
            range,
            [
                k.append.lanes,
                k.logits.lanes,
                k.maximum.lanes,
                k.masses.lanes,
                k.denominator.lanes,
                k.means.lanes,
            ],
        )
    }

    pub(super) fn stage(
        &mut self,
        range: Range<usize>,
        index_slab: &Slab<'_>,
        query: &SparseRows<'_>,
        kv: &SparseRows<'_>,
        execution: &mut AttentionExecution,
    ) -> Result<AttentionPending<'_, 'device>> {
        let k = self.kernels;
        let device = k.device;
        let shape = self.shape;
        let r = self.request(range.clone())?;
        query.check(device, 1, shape.query)?;
        kv.check(device, range.len(), shape.kv)?;
        let work = AttentionProjection::measure(k, self.output, 1)?;
        let mut hold = device.reserve(r.demand(work), Phase::Forward)?;
        let projection = AttentionProjection::new(device, self.output, 1, work)?;
        #[cfg(test)]
        let capture = execution.capture;
        #[cfg(not(test))]
        let capture = false;
        let w = AttentionWorkspace::new(device, shape, r, capture)?;
        #[cfg(test)]
        let (w, projection) = if capture {
            let mut w = w;
            let mut projection = projection;
            let copies = &mut execution.instrumentation;
            poison(device, &mut w.logits, [i32::MIN; 2], copies)?;
            poison(
                device,
                &mut w.heads,
                AttentionHead {
                    maximum: i32::MIN,
                    logit_clamps: u32::MAX,
                    denominator: u64::MAX,
                },
                copies,
            )?;
            poison(device, &mut w.masses, u32::MAX, copies)?;
            poison(device, &mut w.values, i32::MIN, copies)?;
            poison(device, &mut w.dots, [u64::MAX; 2], copies)?;
            poison(device, &mut w.sums, [u64::MAX; 2], copies)?;
            poison(device, &mut projection.output.values, i32::MIN, copies)?;
            poison(device, &mut projection.output.clamps, u32::MAX, copies)?;
            (w, projection)
        } else {
            (w, projection)
        };

        self.kv.record_reuse()?;
        query.buffer().record_reuse()?;
        kv.buffer().record_reuse()?;
        projection.record_reuse()?;
        self.index.kernels.coefficients.record_reuse()?;
        let coefficients = &self.index.kernels.coefficients;
        let index = self
            .index
            .stage(range.clone(), index_slab, &mut execution.index)?;
        let (positions, count) = index.selection().positions(device)?;
        if count != r.positions {
            return Err(Error::Projection("Metal attention selection extent"));
        }
        let params = AttentionParams {
            first: range.start as u64,
            end: range.end as u64,
            kv_start: kv.start(),
            query_start: query.start(),
            heads: shape.heads as u64,
            key_width: shape.key as u64,
            value_width: shape.value as u64,
            positions: count as u64,
            inverse: shape.inverse,
            pitch: 0,
            lanes: 0,
            capture: u32::from(capture),
        };
        let means = SparseRows(
            RawView {
                buffer: &w.values,
                elements: 0..shape.values,
            },
            device.queue.clone(),
            1,
            shape.values,
        );
        let cache = &self.kv.object;
        let positions = &positions.object;
        let stats = &mut execution.attention;
        let submissions_before = stats.submissions;
        let maximum = r.append_kv(stats, &mut hold, |stats, hold| {
            autoreleasepool(|_| {
                device.submit_metered(stats, hold, r.work[0], |command, stats| {
                    let mut encode = |stage, kernel, buffers: &[_], reduction| {
                        encode_attention(
                            device,
                            command,
                            stats,
                            kernel,
                            (params, r.grids[stage], stage),
                            buffers,
                            reduction,
                        )
                    };
                    encode(0, &k.append, &[&kv.buffer().object, cache], false)?;
                    encode(
                        1,
                        &k.logits,
                        &[
                            positions,
                            &query.buffer().object,
                            cache,
                            &w.logits.object,
                            &w.dots.object,
                        ],
                        false,
                    )?;
                    encode(2, &k.maximum, &[&w.logits.object, &w.heads.object], true)
                })
            })
        });
        record_kv_traffic(
            execution,
            submissions_before,
            0..2,
            r.traffic,
            maximum.is_ok(),
        );
        maximum?;
        index.cache.check_completion()?;
        #[cfg(test)]
        {
            execution.intervals[0] = execution.attention.gpu_ns.unwrap_or_default();
            if execution.fault == Some(AttentionFault::AfterMaximum) {
                execution.fault = None;
                return Err(device.resource(
                    Phase::Forward,
                    ResourceKind::Submissions,
                    Cause::Device,
                    1,
                    0,
                ));
            }
            if execution.fault == Some(AttentionFault::CancelAfterMaximum) {
                execution.fault = None;
                device.account.as_ref().unwrap().0.cancellation().cancel();
                index.cache.check_completion()?;
            }
            if execution.fault.take() == Some(AttentionFault::OutputCompletion) {
                device.fail_next_completion.set(true);
            }
        }

        let stats = &mut execution.attention;
        let submissions_before = stats.submissions;
        let projected = autoreleasepool(|_| {
            device.submit_metered(
                stats,
                &mut hold,
                r.work[1] + projection.work,
                |command, stats| {
                    let mut encode = |stage, kernel, buffers: &[_], reduction| {
                        encode_attention(
                            device,
                            command,
                            stats,
                            kernel,
                            (params, r.grids[stage], stage),
                            buffers,
                            reduction,
                        )
                    };
                    encode(
                        3,
                        &k.masses,
                        &[
                            &w.logits.object,
                            &w.heads.object,
                            &coefficients.object,
                            &w.masses.object,
                        ],
                        false,
                    )?;
                    encode(
                        4,
                        &k.denominator,
                        &[&w.masses.object, &w.heads.object],
                        true,
                    )?;
                    encode(
                        5,
                        &k.means,
                        &[
                            positions,
                            cache,
                            &w.masses.object,
                            &w.heads.object,
                            &w.values.object,
                            &w.sums.object,
                        ],
                        false,
                    )?;
                    projection.encode(k, command, &means, stats)
                },
            )
        });
        #[cfg(test)]
        device.fail_next_completion.set(false);
        record_kv_traffic(
            execution,
            submissions_before,
            2..3,
            r.traffic,
            projected.is_ok(),
        );
        projected?;
        index.cache.check_completion()?;
        #[cfg(test)]
        {
            execution.intervals[1] = execution.attention.gpu_ns.unwrap_or_default();
        }
        Ok(AttentionPending {
            index,
            output: AttentionOutput {
                projected: projection.output,
                heads: w.heads,
                #[cfg(test)]
                audit: AttentionAudit {
                    logits: w.logits,
                    masses: w.masses,
                    values: w.values,
                    dots: w.dots,
                    sums: w.sums,
                },
            },
        })
    }
}

fn record_kv_traffic(
    execution: &mut AttentionExecution,
    submissions_before: usize,
    indices: Range<usize>,
    bytes: [u128; 3],
    complete: bool,
) {
    if execution.attention.submissions != submissions_before {
        for i in indices {
            execution.attempted_kv[i] += bytes[i];
            if complete {
                execution.completed_kv[i] += bytes[i];
            }
        }
    }
}

fn encode_attention(
    device: &Device,
    command: &Command,
    stats: &mut Submission,
    kernel: &Kernel,
    (mut params, grid, _stage): (AttentionParams, Grid, usize),
    buffers: &[&Retained<ProtocolObject<dyn MTLBuffer>>],
    reduction: bool,
) -> Result<()> {
    params.pitch = grid.x as u64;
    params.lanes = grid.lanes as u32;
    let encoder = kernel.encoder(device, command)?;
    // SAFETY: the six call sites bind buffers in their declared order.
    // The checked shape, queue and selection extent cover every read and
    // write. Reduction scratch matches the pipeline's admitted lane count.
    // All buffers stay alive through the synchronous wait.
    unsafe {
        for (i, buffer) in buffers.iter().enumerate() {
            encoder.setBuffer_offset_atIndex(Some(buffer), 0, i);
        }
        constant(&encoder, buffers.len(), &params);
        if reduction {
            encoder.setThreadgroupMemoryLength_atIndex(grid.lanes * size_of::<[u64; 2]>(), 0);
        }
    }
    grid.dispatch(&encoder);
    #[cfg(test)]
    {
        let name = ATTENTION_ENTRIES[_stage];
        let heads = params.heads as usize;
        let positions = params.positions as usize;
        match _stage {
            0 => trace_lane_work(
                name,
                (params.end - params.first) as usize
                    * heads
                    * (params.key_width + params.value_width) as usize,
                1,
                1,
            ),
            1 => trace_lane_work(name, heads * positions, 1, u128::from(params.key_width) + 1),
            2 | 4 => trace_dispatch_work(
                name,
                (positions + grid.lanes) as u128 * heads as u128,
                grid.lanes as u128 * (positions.div_ceil(grid.lanes) + 1) as u128,
            ),
            3 => trace_lane_work(name, heads * positions, 1, 16),
            5 => trace_lane_work(
                name,
                heads * params.value_width as usize,
                1,
                positions as u128 + 128,
            ),
            _ => unreachable!("Metal sparse attention shader stage"),
        }
    }
    stats.record_launches(false, 1);
    encoder.endEncoding();
    Ok(())
}

#[cfg(test)]
#[derive(Debug, PartialEq, Eq)]
struct AttentionReference {
    dots: Vec<[u64; 2]>,
    logits: Vec<[i32; 2]>,
    heads: Vec<AttentionHead>,
    masses: Vec<u32>,
    sums: Vec<[u64; 2]>,
    values: Vec<i32>,
    projected: ProjectionOutput,
}

#[cfg(test)]
fn attention_reference(
    shape: AttentionShape,
    scale: usize,
    query: &[i32],
    kv: &[i32],
    positions: &[u32],
    projection: crate::ProjectionWeights<'_>,
) -> Result<AttentionReference> {
    use nacre_scorer::{A, P, SaturationCounter, nonlinear::exp, rn, sparse::attend_head_scaled};
    let mut reference = AttentionReference {
        dots: Vec::new(),
        logits: Vec::new(),
        heads: Vec::new(),
        masses: Vec::new(),
        sums: Vec::new(),
        values: Vec::new(),
        projected: ProjectionOutput {
            values: Vec::new(),
            saturations: 0,
        },
    };
    let packed_kv = kv
        .chunks_exact(shape.kv)
        .map(<[i32]>::to_vec)
        .collect::<Vec<_>>();
    let ordered_positions = positions.iter().map(|&p| p as usize).collect::<Vec<_>>();
    let limbs = |x: i128| [x as u64, (x >> 64) as u64];
    let limit = i128::from(ACTIVATION_MAX);
    let inverse = i128::from(inverse_root(scale)?);
    let stride = shape.key + shape.value;
    for (head, q) in query.chunks_exact(shape.key).enumerate() {
        let start = reference.logits.len();
        let offset = head * stride;
        for &p in &ordered_positions {
            let key = &packed_kv[p][offset..offset + shape.key];
            let dot = q
                .iter()
                .zip(key)
                .map(|(&a, &b)| i128::from(a) * i128::from(b))
                .sum::<i128>();
            let scaled = rn(dot * inverse, A as u128 * P as u128)?;
            reference.dots.push(limbs(dot));
            reference.logits.push([
                scaled.clamp(-limit, limit) as i32,
                i32::from(scaled.abs() > limit),
            ]);
        }
        let logits = &reference.logits[start..];
        let maximum = logits.iter().map(|x| x[0]).max().unwrap();
        let logit_clamps = logits.iter().map(|x| x[1] as u32).sum();
        let masses = logits
            .iter()
            .map(|x| exp(i64::from(x[0] - maximum) * (P / i64::from(A))).map(|x| x as u32))
            .collect::<Result<Vec<_>>>()?;
        let denominator = masses.iter().map(|&x| u64::from(x)).sum::<u64>();
        reference.heads.push(AttentionHead {
            maximum,
            logit_clamps,
            denominator,
        });
        reference.masses.extend_from_slice(&masses);
        let start = reference.values.len();
        for j in 0..shape.value {
            let sum = ordered_positions
                .iter()
                .zip(&masses)
                .map(|(&pos, &mass)| {
                    i128::from(packed_kv[pos][offset + shape.key + j]) * i128::from(mass)
                })
                .sum::<i128>();
            reference.sums.push(limbs(sum));
            reference
                .values
                .push(rn(sum, u128::from(denominator))? as i32);
        }
        let mut saturation = SaturationCounter::default();
        same(
            "serial CPU head",
            &reference.values[start..],
            &attend_head_scaled(
                q,
                &packed_kv,
                &ordered_positions,
                head,
                shape.value,
                scale,
                &mut saturation,
            )?,
        );
        assert_eq!(saturation.count(), u128::from(logit_clamps));
    }
    reference.projected = projection_i128(projection, &reference.values)?;
    Ok(reference)
}

#[cfg(test)]
struct AttentionFixture {
    index: Case,
    shape: AttentionShape,
    scale: usize,
    query: Vec<i32>,
    kv: Vec<i32>,
}

#[cfg(test)]
impl AttentionFixture {
    fn synthetic(visible: usize, grown: bool) -> Result<Self> {
        use nacre_scorer::A;
        let (scale, key, value, heads) = if grown {
            (128, 192, 128, 5)
        } else {
            (8, 8, 8, 2)
        };
        let norm = if grown { 64 } else { 8 };
        let shape = AttentionShape::new(heads, key, value, scale)?;
        let index = Case::synthetic(
            visible,
            norm,
            if grown { 128 } else { 8 },
            if grown { 5 } else { 2 },
            !grown,
        );
        let limit = ACTIVATION_MAX;
        let mut query = Vec::new();
        for head in 0..heads {
            query.extend((0..key).map(|c| match head {
                0 => 0,
                1 => limit,
                _ => ((head * 13 + c * 3) as i32 % 29 - 14) * (A / 4),
            }));
        }
        let mut kv = Vec::new();
        for pos in 0..visible {
            for head in 0..heads {
                kv.extend((0..key).map(|c| match head {
                    1 if pos % 7 == 0 => limit,
                    1 if pos % 7 == 1 => -limit,
                    _ => ((head * 3 + pos * 11 + c * 13) as i32 % 37 - 18) * (A / 4),
                }));
                kv.extend((0..value).map(|c| {
                    let odd = (pos % 2) as i32;
                    match c {
                        0 => limit,
                        1 => -limit,
                        2 => odd,
                        3 => -1 - odd,
                        4 if odd == 0 => -limit,
                        4 => limit,
                        _ => ((pos * 11 + head * 5 + c * 3) as i32 % 31 - 15) * (A / 2),
                    }
                }));
            }
        }
        Ok(Self {
            index,
            shape,
            scale,
            query,
            kv,
        })
    }

    fn reference(
        &self,
        end: usize,
        positions: &[u32],
        output: crate::ProjectionWeights<'_>,
    ) -> Result<AttentionReference> {
        attention_reference(
            self.shape,
            self.scale,
            &self.query,
            &self.kv[..end * self.shape.kv],
            positions,
            output,
        )
    }
}

#[cfg(test)]
fn attention_test_matrix(columns: usize) -> Result<nacre_scorer::QuantizedMatrix> {
    use nacre_store::Geometry;
    let values = (0..5 * columns)
        .map(|i| match i / columns {
            0 => {
                if i == 0 {
                    16.0
                } else {
                    0.0
                }
            }
            1 => {
                if i == columns {
                    -16.0
                } else {
                    0.0
                }
            }
            _ => ((i % 29) as f32 - 14.0) / 32.0,
        })
        .collect::<Vec<_>>();
    nacre_scorer::QuantizedMatrix::new(
        "layers.3.self_attn.o_proj.weight",
        Geometry::linear(&[5, columns]).unwrap(),
        &values,
    )
}

#[cfg(test)]
#[test]
fn sparse_attention_cpu_reference_and_extents() -> Result<()> {
    use nacre_scorer::{P, allowance::Cancellation, sparse::MAX_ATTENDED};
    let fixture = AttentionFixture::synthetic(2053, false)?;
    let shape = fixture.shape;
    let output = attention_test_matrix(shape.values)?;
    let full = fixture.index.reference(0, 2051)?;
    let expected = fixture.reference(2051, &full.positions, output.view())?;
    assert_eq!(expected.heads[0].maximum, 0);
    assert_eq!(
        expected.heads[0].denominator,
        MAX_ATTENDED as u64 * P as u64
    );
    assert!(
        expected.masses[..MAX_ATTENDED]
            .iter()
            .all(|&mass| u64::from(mass) == P as u64)
    );
    assert_ne!(expected.sums[0][1], 0);
    assert_eq!(expected.sums[1][1], u64::MAX - expected.sums[0][1]);
    assert!(expected.heads[1].logit_clamps > 0);
    assert!(expected.masses[MAX_ATTENDED..].contains(&0));
    assert!(expected.projected.saturations >= 2);

    let four = fixture.index.reference(0, 4)?;
    let four = fixture.reference(4, &four.positions, output.view())?;
    assert_eq!(
        &four.values[2..5],
        &[0, -2, 0],
        "signed nearest-even ties and cancellation"
    );

    let grown = AttentionFixture::synthetic(37, true)?;
    let matrix = attention_test_matrix(grown.shape.values)?;
    let prefix = grown.index.reference(0, 37)?;
    assert_eq!(
        grown
            .reference(37, &prefix.positions, matrix.view())?
            .values
            .len(),
        640
    );
    assert!(AttentionShape::new(1, 0, 8, 8).is_err());
    assert!(AttentionShape::new(1, usize::MAX, 1, 8).is_err());
    assert!(AttentionShape::new(usize::MAX, 8, 8, 8).is_err());
    assert!(AttentionRequest::new(shape, T..T + 1, [32; 6]).is_err());
    let protocol_end = AttentionRequest::new(shape, T - 1..T, [32; 6])?;
    assert_eq!(protocol_end.positions, MAX_ATTENDED - 3);
    let large = AttentionShape::new(1, 128, nacre_model::MAX_DIMENSION - 128, 128)?;
    let large = AttentionRequest::new(large, 0..T, [32; 6])?;
    assert!(large.work[1] > protocol_end.work[1]);

    let request = AttentionRequest::new(shape, 0..2051, [32; 6])?;
    assert_eq!(request.cells, shape.heads * MAX_ATTENDED);
    assert_eq!(
        request.traffic,
        [
            2051 * shape.kv as u128 * 4,
            request.cells as u128 * shape.key as u128 * 4,
            request.cells as u128 * shape.value as u128 * 4
        ]
    );
    let demand = request.demand(0);
    for kind in [
        ResourceKind::Work,
        ResourceKind::Submissions,
        ResourceKind::Waits,
        ResourceKind::ScratchBytes,
    ] {
        let d = demand.get(kind);
        for amount in [0, d - 1, d, d + 1] {
            let meter = Meter::new(limits().with(kind, amount), Cancellation::default());
            let hold = meter.reserve(demand, Phase::Forward, Placement::Cpu);
            if amount < d {
                assert!(
                    matches!(hold, Err(Error::Resource(e)) if e.kind == kind && e.requested == d)
                );
            } else {
                assert!(hold.is_ok());
                std::thread::scope(|scope| {
                    scope
                        .spawn(|| {
                            assert!(matches!(
                                meter.reserve(demand, Phase::Forward, Placement::Cpu),
                                Err(Error::Resource(e)) if e.kind == kind
                            ))
                        })
                        .join()
                        .unwrap();
                });
                drop(hold);
                assert!(
                    meter
                        .reserve(demand, Phase::Forward, Placement::Cpu)
                        .is_ok()
                );
            }
            assert_eq!(meter.usage().attempted, Amounts::default());
            assert_eq!(meter.usage().held, Amounts::default());
        }
    }
    println!(
        "Metal attention: CPU arithmetic and sizing oracle device_dispatches=0 positions={MAX_ATTENDED} demand={demand:?}"
    );
    Ok(())
}

#[cfg(test)]
fn upload_projection<'a>(
    device: &Device,
    weights: crate::ProjectionWeights<'_>,
    copies: &mut TransferCounts,
    holder: &'a mut Option<Matrix>,
) -> Result<Projection<'a>> {
    let matrix = holder.insert(device.upload_measured(weights.blocks(), None, copies)?);
    Ok(Projection {
        matrix,
        rows: weights.rows,
        first_row: weights.first_row,
    })
}

#[cfg(test)]
struct AttentionStep<'a> {
    range: Range<usize>,
    index: Slab<'a>,
    query: SparseRows<'a>,
    kv: SparseRows<'a>,
    expected_index: &'a Snapshot,
    expected: &'a AttentionReference,
}

#[cfg(test)]
fn compare_attention(
    device: &Device,
    pending: &AttentionPending<'_, '_>,
    step: &AttentionStep<'_>,
    execution: &mut AttentionExecution,
) -> Result<(Vec<i32>, TransferCounts)> {
    let output = pending.output();
    let mut output_copies = TransferCounts::default();
    let values = download(device, &output.projected.values, &mut output_copies)?.to_vec();
    same(
        "output projection",
        &values,
        &step.expected.projected.values,
    );
    let clamps = download(device, output.projected.counts(device)?, &mut output_copies)?;
    assert!(clamps.iter().all(|&clamp| clamp <= 1));
    assert_eq!(
        clamps.iter().map(|&x| u64::from(x)).sum::<u64>(),
        step.expected.projected.saturations,
        "output projection saturation count"
    );
    let heads = download(device, &output.heads, &mut output_copies)?;
    same(
        "per-head maximum, denominator and logit clamps",
        heads,
        &step.expected.heads,
    );

    let copies = &mut execution.instrumentation;
    let selection = pending.index.selection();
    let (positions, _) = selection.positions(device)?;
    let (ranked, selected, summary) = selection.diagnostics(device)?;
    same(
        "selected original positions",
        download(device, positions, copies)?,
        &step.expected_index.positions,
    );
    same(
        "ranked pools",
        &download(device, ranked, copies)?[..selected],
        &step.expected_index.ranked,
    );
    assert_eq!(
        download(device, summary, copies)?,
        &[step.expected_index.summary]
    );

    if execution.capture {
        let w = &output.audit;
        same(
            "raw Q/K dots",
            download(device, &w.dots, copies)?,
            &step.expected.dots,
        );
        same(
            "logits and clamp flags",
            download(device, &w.logits, copies)?,
            &step.expected.logits,
        );
        same(
            "integer masses",
            download(device, &w.masses, copies)?,
            &step.expected.masses,
        );
        same(
            "signed wide weighted numerators",
            download(device, &w.sums, copies)?,
            &step.expected.sums,
        );
        same(
            "rounded head means in concatenation order",
            download(device, &w.values, copies)?,
            &step.expected.values,
        );
    }
    Ok((values, output_copies))
}

#[cfg(test)]
fn verify_attention_step(
    cache: &mut AttentionCache<'_>,
    step: &AttentionStep<'_>,
    capture: bool,
) -> Result<(Vec<i32>, u128)> {
    use nacre_scorer::weights::{FallbackCounts, count_fallbacks};
    let device = cache.kernels.device;
    let (meter, placement) = device.account.as_ref().unwrap();
    let r = cache.request(step.range.clone())?;
    let index = cache.index.kernels;
    let index_request = Request::new(
        cache.index.shape,
        step.range.clone(),
        cache.index.capacity,
        [
            index.norm.lanes,
            index.append.lanes,
            index.weights.lanes,
            index.scores.lanes,
        ],
    )?;
    let projection_work = AttentionProjection::measure(cache.kernels, cache.output, 1)?;
    let issued_work = index_request.append_work
        + index_request.select_work
        + r.work[0]
        + r.work[1]
        + projection_work;
    let before = meter.usage();
    let mut execution = AttentionExecution {
        capture,
        ..AttentionExecution::default()
    };
    let start = std::time::Instant::now();
    let (pending, fallbacks) = count_fallbacks(|| {
        cache.stage(
            step.range.clone(),
            &step.index,
            &step.query,
            &step.kv,
            &mut execution,
        )
    });
    let pending = pending?;
    assert_eq!(fallbacks, FallbackCounts::default());
    let (values, output_copies) = compare_attention(device, &pending, step, &mut execution)?;
    let (output, selected) = pending.commit()?;
    drop((output, selected));
    let checked = start.elapsed().as_nanos();
    assert_eq!(cache.visible(), step.range.end);
    assert_eq!(execution.completed_kv, r.traffic);
    assert_eq!(execution.attempted_kv, r.traffic);
    let after = meter.usage();
    for stats in [&execution.index, &execution.attention] {
        assert_eq!(
            (
                stats.submissions,
                stats.completion_waits,
                stats.failed_completions
            ),
            (2, 2, 0)
        );
        assert_eq!(stats.transfers, TransferCounts::default());
    }
    assert_eq!(
        execution.index.scalar_launches,
        4 + usize::from(step.range.end >= POOL_SIZE)
    );
    assert_eq!(execution.attention.scalar_launches, ATTENTION_ENTRIES.len());
    assert!(
        execution.intervals.into_iter().all(|ns| ns > 0),
        "positive synchronized GPU intervals"
    );
    assert_eq!(output_copies.readbacks, 3);
    assert_eq!(
        output_copies.readback_bytes,
        values.len() * (size_of::<i32>() + size_of::<u32>())
            + cache.shape.heads * size_of::<AttentionHead>()
    );
    for (kind, demand) in [
        (ResourceKind::Submissions, 4),
        (ResourceKind::Waits, 4),
        (ResourceKind::DeviceCopyCalls, 1),
        (ResourceKind::DeviceCopyBytes, r.traffic[0]),
        (
            ResourceKind::UploadCalls,
            execution.instrumentation.uploads as u128,
        ),
        (
            ResourceKind::UploadBytes,
            execution.instrumentation.upload_bytes as u128,
        ),
        (
            ResourceKind::DownloadCalls,
            (output_copies.readbacks + execution.instrumentation.readbacks) as u128,
        ),
        (
            ResourceKind::DownloadBytes,
            (output_copies.readback_bytes + execution.instrumentation.readback_bytes) as u128,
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
    }
    let work = after.attempted.get(ResourceKind::Work) - before.attempted.get(ResourceKind::Work);
    assert_eq!(work, issued_work);
    assert_eq!(
        after.completed.get(ResourceKind::Work) - before.completed.get(ResourceKind::Work),
        work
    );
    assert_eq!(after.failed, before.failed);
    assert_eq!(after.live, before.live);
    assert_eq!(after.held, before.held);
    let digest = values.iter().fold(0xcbf29ce484222325u64, |digest, &value| {
        (digest ^ u64::from(value as u32)).wrapping_mul(0x100000001b3)
    });
    println!(
        "Metal attention: {placement:?} range={:?} heads={} attended={} capture={capture}          entries={ATTENTION_ENTRIES:?} finish=wide work={work} useful_terms={:?}          kv_device_bytes={:?} submissions=4 waits=4 fallback={fallbacks:?}          gpu_ns={:?} verified_wall_ns={checked} output={output_copies:?}          instrumentation={:?} digest={digest:016x}",
        step.range,
        cache.shape.heads,
        r.positions,
        [r.traffic[1] / 4, r.traffic[2] / 4],
        r.traffic,
        execution.intervals,
        execution.instrumentation,
    );
    Ok((values, checked))
}

#[cfg(test)]
struct ResidentAttention {
    index: ResidentCase,
    query: Buffer<i32>,
    kv: Buffer<i32>,
}

#[cfg(test)]
impl ResidentAttention {
    fn upload(
        device: &Device,
        fixture: &AttentionFixture,
        copies: &mut TransferCounts,
    ) -> Result<Self> {
        Ok(Self {
            index: ResidentCase::upload(device, &fixture.index, copies)?,
            query: upload_test(device, &fixture.query, copies)?,
            kv: upload_test(device, &fixture.kv, copies)?,
        })
    }

    fn step<'a>(
        &'a self,
        device: &Device,
        fixture: &AttentionFixture,
        range: Range<usize>,
        expected: (&'a Snapshot, &'a AttentionReference),
    ) -> AttentionStep<'a> {
        AttentionStep {
            index: self.index.slab(device, &fixture.index, range.clone()),
            query: ResidentCase::rows(device, &self.query, 0..1, fixture.shape.query),
            kv: ResidentCase::rows(device, &self.kv, range.clone(), fixture.shape.kv),
            range,
            expected_index: expected.0,
            expected: expected.1,
        }
    }
}

#[cfg(test)]
fn verify_synthetic_attention(
    k: &AttentionKernels<'_>,
    index: &Kernels<'_>,
    grown: bool,
) -> Result<()> {
    let device = k.device;
    let room = if grown { 37 } else { 2053 };
    let fixture = AttentionFixture::synthetic(room, grown)?;
    let output = attention_test_matrix(fixture.shape.values)?;
    let output = output.view();
    let mut ends = if grown {
        vec![1, 3, 5, 17, 37]
    } else {
        vec![1, 2, 3, 4, 5, 249, 250, 251, 2050, 2051, 2052, 2053]
    };
    for lanes in [
        k.logits.lanes,
        k.maximum.lanes,
        k.masses.lanes,
        k.denominator.lanes,
        k.means.lanes,
    ] {
        for end in [lanes.saturating_sub(1), lanes, lanes + 1] {
            if (1..=room).contains(&end) {
                ends.push(end);
            }
        }
    }
    ends.sort_unstable();
    ends.dedup();
    let mut first = 0;
    let mut expected = Vec::new();
    for end in ends {
        let selected = fixture.index.reference(first, end)?;
        let attention = fixture.reference(end, &selected.positions, output)?;
        expected.push((first..end, selected, attention));
        first = end;
    }
    let mut copies = TransferCounts::default();
    let start = std::time::Instant::now();
    let resident = ResidentAttention::upload(device, &fixture, &mut copies)?;
    let mut matrix = None;
    let output = upload_projection(device, output, &mut copies, &mut matrix)?;
    println!(
        "Metal attention: synthetic grown={grown} preparation={:?} setup_copies={copies:?}",
        start.elapsed()
    );

    let mut samples = [Vec::new(), Vec::new()];
    let repeats = if grown { 1 } else { 3 };
    for trial in 0..=repeats {
        for id in if trial % 2 == 0 { [0, 1] } else { [1, 0] } {
            let start = std::time::Instant::now();
            let index_cache = resident
                .index
                .prepare(index, &fixture.index, room, &mut copies)?;
            let mut cache = k.prepare(index_cache, fixture.shape, output)?;
            println!(
                "Metal attention: cache preparation grown={grown} capture={} warmup={} wall={:?}",
                id == 0,
                trial == 0,
                start.elapsed()
            );
            let mut wall_ns = 0;
            for (range, selected, reference) in &expected {
                let step = resident.step(device, &fixture, range.clone(), (selected, reference));
                let (_, ns) = verify_attention_step(&mut cache, &step, id == 0)?;
                wall_ns += ns;
            }
            if trial != 0 {
                samples[id].push(wall_ns);
            }
        }
    }
    for (id, times) in samples.iter_mut().enumerate() {
        println!(
            "Metal attention: synthetic grown={grown} capture={} verified wall ns raw={times:?}",
            id == 0
        );
        times.sort_unstable();
        println!(
            "Metal attention: median={} worst={}",
            times[times.len() / 2],
            times[times.len() - 1]
        );
    }
    Ok(())
}

#[cfg(test)]
fn verify_attention_failures(k: &AttentionKernels<'_>, index: &Kernels<'_>) -> Result<()> {
    use nacre_scorer::allowance::DeviceCall;
    let device = k.device;
    let (meter, _) = device.account.as_ref().unwrap();
    let fixture = AttentionFixture::synthetic(5, false)?;
    let output = attention_test_matrix(fixture.shape.values)?;
    let output = output.view();
    let mut copies = TransferCounts::default();
    let resident = ResidentAttention::upload(device, &fixture, &mut copies)?;
    let mut matrix = None;
    let view = upload_projection(device, output, &mut copies, &mut matrix)?;
    let index_cache = resident
        .index
        .prepare(index, &fixture.index, 5, &mut copies)?;
    let mut cache = k.prepare(index_cache, fixture.shape, view)?;
    poison(device, &mut cache.kv, i32::MIN, &mut copies)?;

    let selected = fixture.index.reference(0, 3)?;
    let expected = fixture.reference(3, &selected.positions, output)?;
    let step = resident.step(device, &fixture, 0..3, (&selected, &expected));
    verify_attention_step(&mut cache, &step, true)?;

    let selected = fixture.index.reference(3, 4)?;
    let expected = fixture.reference(4, &selected.positions, output)?;
    let step = resident.step(device, &fixture, 3..4, (&selected, &expected));
    let r = cache.request(3..4)?;
    for (fault, submissions, failed_waits, cause) in [
        (AttentionFault::AfterMaximum, 1, 0, Cause::Device),
        (AttentionFault::OutputCompletion, 2, 1, Cause::Device),
    ] {
        let before = meter.usage();
        let mut execution = AttentionExecution {
            capture: true,
            fault: Some(fault),
            ..AttentionExecution::default()
        };
        let result = cache.stage(
            step.range.clone(),
            &step.index,
            &step.query,
            &step.kv,
            &mut execution,
        );
        assert!(matches!(result, Err(Error::Resource(e)) if e.cause == cause));
        drop(result);
        assert_eq!(cache.visible(), 3);
        assert_eq!(execution.index.submissions, 2);
        assert_eq!(execution.attention.submissions, submissions);
        assert_eq!(execution.attention.completion_waits, submissions);
        assert_eq!(execution.attention.failed_completions, failed_waits);
        assert!(execution.intervals[0] > 0);
        let mut attempted = r.traffic;
        if submissions == 1 {
            attempted[2] = 0;
        }
        assert_eq!(execution.attempted_kv, attempted);
        assert_eq!(execution.completed_kv, [r.traffic[0], r.traffic[1], 0]);
        assert_eq!(execution.attention.transfers, TransferCounts::default());
        let after = meter.usage();
        assert_eq!(after.live, before.live);
        assert_eq!(after.held, before.held);
        assert_eq!(
            after.failed.get(ResourceKind::Waits) - before.failed.get(ResourceKind::Waits),
            failed_waits as u128,
        );
        let attempted =
            after.attempted.get(ResourceKind::Work) - before.attempted.get(ResourceKind::Work);
        assert!(attempted > r.work[0]);
        assert_eq!(
            after.attempted.get(ResourceKind::Waits) - before.attempted.get(ResourceKind::Waits),
            (submissions + 2) as u128,
        );
        let kv = download(device, &cache.kv, &mut copies)?;
        same(
            "original KV prefix after failure",
            &kv[..3 * fixture.shape.kv],
            &fixture.kv[..3 * fixture.shape.kv],
        );
        assert!(kv[4 * fixture.shape.kv..].iter().all(|&x| x == i32::MIN));
        println!(
            "Metal attention: strict failed command submits={submissions} failed_waits={failed_waits} attempted_work={attempted}"
        );
    }

    let replay_work = r.traffic[1] / 4 + r.traffic[2] / 4 + (output.columns * output.rows) as u128;
    let mut replay = meter.reserve(
        Amounts::default().with(ResourceKind::Work, replay_work),
        Phase::Replay,
        Placement::Cpu,
    )?;
    let attempt = replay.issue(DeviceCall::Work(replay_work))?;
    let replayed = (|| {
        let selection = fixture.index.reference(3, 4)?;
        same(
            "replay positions",
            &selection.positions,
            &step.expected_index.positions,
        );
        fixture.reference(4, &selection.positions, output)
    })();
    finish(Some(attempt), &replayed);
    assert_eq!(&replayed?, step.expected);
    assert_eq!(cache.visible(), 3);
    println!(
        "Metal attention: explicit CPU replay range=3..4 device_dispatches=0 reason=MetalCompletion work={replay_work}"
    );

    // A synchronized stage is still provisional until the caller accepts it.
    drop(cache.stage(
        step.range.clone(),
        &step.index,
        &step.query,
        &step.kv,
        &mut AttentionExecution::default(),
    )?);
    assert_eq!(cache.visible(), 3);
    verify_attention_step(&mut cache, &step, true)?;

    let selected = fixture.index.reference(4, 5)?;
    let expected = fixture.reference(5, &selected.positions, output)?;
    let step = resident.step(device, &fixture, 4..5, (&selected, &expected));
    let mut execution = AttentionExecution {
        fault: Some(AttentionFault::CancelAfterMaximum),
        ..AttentionExecution::default()
    };
    let stopped = cache.stage(
        step.range.clone(),
        &step.index,
        &step.query,
        &step.kv,
        &mut execution,
    );
    assert!(matches!(stopped, Err(Error::Resource(e)) if e.cause == Cause::Cancelled));
    drop(stopped);
    assert_eq!(cache.visible(), 4);
    assert_eq!(execution.attention.submissions, 1);
    let stopped = cache.stage(
        step.range.clone(),
        &step.index,
        &step.query,
        &step.kv,
        &mut execution,
    );
    assert!(matches!(stopped, Err(Error::Resource(e)) if e.cause == Cause::Cancelled));
    assert_eq!(execution.attention.submissions, 1);
    Ok(())
}

#[cfg(test)]
#[test]
fn guarded_attention_projection_counts_wide_continuations() -> Result<()> {
    use nacre_scorer::allowance::Cancellation;

    let placement = Device::system_placement(0)?;
    let meter = Meter::new(limits(), Cancellation::default());
    let mut copies = TransferCounts::default();
    let device = Device::with_finish(meter, placement, Finish::Guarded, &mut copies)?;
    let attention = AttentionKernels::new(&device)?;
    let layout = Layout {
        rows: 2,
        columns: 64,
        width: 64,
        address: super::super::AddressLayout::Linear,
    };
    let mut codes = [0; 128];
    codes[..64].fill(127);
    let matrix = device.upload_width_matrix(layout, &codes, &[1 << 28, 0], &mut copies)?;
    let mut stats = Submission::default();
    let raw = device.upload_raw_rows(&[&[1 << 24; 64]], 64, 64, &mut stats)?;
    let source = SparseRows::new(&device, &raw, 0..1, 64)?;
    let before = device.wide_continuations(&mut copies)?;
    let output = attention.project(
        &source,
        Projection {
            matrix: &matrix,
            first_row: 0,
            rows: 2,
        },
        &mut stats,
    )?;
    assert_eq!(
        download(&device, &output.values, &mut copies)?,
        &[ACTIVATION_MAX, 0]
    );
    assert_eq!(device.wide_continuations(&mut copies)? - before, 1);
    Ok(())
}

#[cfg(test)]
#[test]
fn pilot_metal_attention_layer() -> Result<()> {
    use nacre_scorer::allowance::Cancellation;
    sparse_attention_cpu_reference_and_extents()?;
    let placement = Device::system_placement(0)
        .expect("M-W requires a usable Metal device (MTLCreateSystemDefaultDevice)");
    let meter = Meter::new(limits(), Cancellation::default());
    let device = Device::new_metered(meter.clone(), placement)?;
    let mut copies = TransferCounts::default();
    let clock = std::time::Instant::now();
    let index = Kernels::new(&device, &mut copies)?;
    let attention = AttentionKernels::new(&device)?;
    println!(
        "Metal attention: revision=d8bb1ab release={} device={:?} {placement:?} max_buffer={}          unified={} compile={:?} setup_copies={copies:?}",
        !cfg!(debug_assertions),
        device.object.name(),
        device.max_buffer_bytes,
        device.object.hasUnifiedMemory(),
        clock.elapsed(),
    );
    for grown in [false, true] {
        verify_synthetic_attention(&attention, &index, grown)?;
    }
    authenticated_attention(Some((&attention, &index)))?;
    verify_attention_admission(placement)?;
    verify_attention_failures(&attention, &index)
}

#[cfg(test)]
struct LatentReference {
    before_norm: Vec<ProjectionOutput>,
    norm: Vec<Vec<i32>>,
    norm_clamps: Vec<u64>,
    expanded: Vec<ProjectionOutput>,
    expanded_rows: Vec<i32>,
}

#[cfg(test)]
fn latent_reference(
    input: &[Vec<i32>],
    first: crate::ProjectionWeights<'_>,
    (gain, divisor): (&[i32], usize),
    second: crate::ProjectionWeights<'_>,
) -> Result<LatentReference> {
    use nacre_scorer::{SaturationCounter, nonlinear::rms_fixed};
    let mut reference = LatentReference {
        before_norm: Vec::new(),
        norm: Vec::new(),
        norm_clamps: Vec::new(),
        expanded: Vec::new(),
        expanded_rows: Vec::new(),
    };
    for row in input {
        let projected = projection_i128(first, row)?;
        let mut clamps = SaturationCounter::default();
        let norm = rms_fixed(&projected.values, Some(gain), divisor, &mut clamps)?;
        let expanded = projection_i128(second, &norm)?;
        reference.expanded_rows.extend_from_slice(&expanded.values);
        reference.before_norm.push(projected);
        reference.norm.push(norm);
        reference.norm_clamps.push(clamps.count() as u64);
        reference.expanded.push(expanded);
    }
    Ok(reference)
}

#[cfg(test)]
fn verify_projection_rows(
    device: &Device,
    projection: &ProjectedRows,
    expected: &[ProjectionOutput],
    copies: &mut TransferCounts,
) -> Result<()> {
    let output = download(device, &projection.values, copies)?;
    let clamps = download(device, &projection.clamps, copies)?;
    assert_eq!(output.len(), expected.len() * projection.columns);
    for (row, ((values, clamps), exp)) in output
        .chunks_exact(projection.columns)
        .zip(clamps.chunks_exact(projection.columns))
        .zip(expected)
        .enumerate()
    {
        same(
            &format!("resident projection row {row}"),
            values,
            &exp.values,
        );
        assert!(clamps.iter().all(|&x| x <= 1));
        assert_eq!(
            clamps.iter().map(|&x| u64::from(x)).sum::<u64>(),
            exp.saturations
        );
    }
    Ok(())
}

#[cfg(test)]
fn verify_latent(
    k: &AttentionKernels<'_>,
    index: &Kernels<'_>,
    source: &SparseRows<'_>,
    (first, second): (Projection<'_>, Projection<'_>),
    (gain, divisor): (&[i32], usize),
    reference: &LatentReference,
) -> Result<ProjectedRows> {
    let device = k.device;
    let mut setup = TransferCounts::default();
    let mut readback = TransferCounts::default();
    let gain_buffer = upload_test(device, gain, &mut setup)?;
    let gain_rows = ResidentCase::rows(device, &gain_buffer, 0..1, gain.len());
    let mut stats = Submission::default();
    let mut interval = [None; 3];
    let projected = k.project(source, first, &mut stats)?;
    interval[0] = stats.gpu_ns;
    let latent = k.normalize_latent(
        index,
        &projected.view(device, 0..source.2)?,
        &gain_rows,
        divisor,
        &mut stats,
    )?;
    interval[1] = stats.gpu_ns;
    let expanded = k.project(&latent.rows(), second, &mut stats)?;
    interval[2] = stats.gpu_ns;
    assert!(interval.into_iter().all(|ns| ns.is_some_and(|ns| ns > 0)));
    assert_eq!(
        (
            stats.submissions,
            stats.completion_waits,
            stats.failed_completions,
            stats.scalar_launches
        ),
        (3, 3, 0, 5)
    );
    assert_eq!(stats.transfers, TransferCounts::default());
    verify_projection_rows(device, &projected, &reference.before_norm, &mut readback)?;
    for (actual, expected) in download(device, &latent.values, &mut readback)?
        .chunks_exact(latent.width)
        .zip(&reference.norm)
    {
        same("latent RMS activations", actual, expected);
    }
    let norms = download(device, &latent.summary, &mut readback)?;
    assert_eq!(norms.len(), reference.norm_clamps.len());
    for (actual, expected) in norms.iter().zip(&reference.norm_clamps) {
        assert_eq!(actual.clamps, *expected, "latent RMS clamps");
    }
    verify_projection_rows(device, &expanded, &reference.expanded, &mut readback)?;
    println!(
        "Metal attention: latent rows={} widths={:?} finish=wide gpu_ns={interval:?}         dispatches=5 submissions=3 waits=3 setup={setup:?} instrumentation={readback:?}",
        source.2,
        [source.3, first.rows, second.rows]
    );
    Ok(expanded)
}

#[cfg(test)]
struct AuthenticatedSequence {
    input: Vec<Vec<i32>>,
    index: Case,
    query: LatentReference,
    kv: LatentReference,
    steps: Vec<(Snapshot, AttentionReference)>,
    ticks: Vec<Option<u64>>,
}

#[cfg(test)]
fn continuation_ticks(result: ProjectionOutput, target: u32) -> Result<u64> {
    let mut logits = vec![0; nacre_scorer::V];
    logits[..result.values.len()].copy_from_slice(&result.values);
    nacre_scorer::token_loss(&logits, target)
}

#[cfg(test)]
fn authenticated_sequence(
    original: &Case,
    weights: &AttentionWeights<'_>,
    head: crate::ProjectionWeights<'_>,
    id: usize,
) -> Result<AuthenticatedSequence> {
    use nacre_scorer::{GroupProjector, Projector};
    let len = [5, 4][id];
    let mask_prefix = [3, 2][id];
    let [qa, ka, qb, kb, out] = weights.matrices;
    let input = (0..len)
        .map(|t| attention_fixture_input(qa.columns, t + id))
        .collect::<Vec<_>>();
    let query = latent_reference(&input, qa, (&weights.gain[0], weights.divisor[0]), qb)?;
    let kv = latent_reference(&input, ka, (&weights.gain[1], weights.divisor[1]), kb)?;
    let mut index = original.clone();
    if id != 0 {
        index.keys.rotate_left(index.width);
        index.gates.rotate_left(index.width);
    }
    let mut steps = Vec::new();
    let mut ticks = Vec::new();
    for t in 0..len {
        let selected = index.reference(t, t + 1)?;
        let reference = attention_reference(
            weights.shape,
            weights.scale,
            &query.expanded[t].values,
            &kv.expanded_rows[..(t + 1) * weights.shape.kv],
            &selected.positions,
            out,
        )?;
        let expected = GroupProjector.project(out, &reference.values)?;
        assert_eq!(reference.projected, expected);
        let target = ((t + id) % head.rows) as u32;
        ticks.push(if t >= mask_prefix {
            let vocab = projection_i128(head, &reference.projected.values)?;
            assert_eq!(GroupProjector.project(head, &expected.values)?, vocab);
            Some(continuation_ticks(vocab, target)?)
        } else {
            None
        });
        steps.push((selected, reference));
    }
    Ok(AuthenticatedSequence {
        input,
        index,
        query,
        kv,
        steps,
        ticks,
    })
}

#[cfg(test)]
fn verify_authenticated_attention(
    k: &AttentionKernels<'_>,
    index: &Kernels<'_>,
    label: &str,
    weights: &AttentionWeights<'_>,
    head: crate::ProjectionWeights<'_>,
    sequences: &[AuthenticatedSequence; 2],
) -> Result<()> {
    let device = k.device;
    let mut copies = TransferCounts::default();
    let start = std::time::Instant::now();
    let [qa, ka, qb, kb, out] = weights
        .matrices
        .map(|w| device.upload_measured(w.blocks(), None, &mut copies));
    let matrices = [qa?, ka?, qb?, kb?, out?];
    let [qa, ka, qb, kb, out] = std::array::from_fn(|i| Projection {
        matrix: &matrices[i],
        first_row: weights.matrices[i].first_row,
        rows: weights.matrices[i].rows,
    });
    let residents = sequences
        .each_ref()
        .map(|sequence| ResidentCase::upload(device, &sequence.index, &mut copies));
    let [one, two] = residents;
    let residents = [one?, two?];
    println!(
        "Metal attention: {label} device preparation={:?} setup_copies={copies:?}",
        start.elapsed()
    );

    let mut expanded = Vec::new();
    for sequence in sequences {
        let len = sequence.input.len();
        let input = sequence.input.concat();
        let input_buffer = upload_test(device, &input, &mut copies)?;
        let input = ResidentCase::rows(device, &input_buffer, 0..len, qa.matrix.layout.columns);
        expanded.push((
            verify_latent(
                k,
                index,
                &input,
                (qa, qb),
                (&weights.gain[0], weights.divisor[0]),
                &sequence.query,
            )?,
            verify_latent(
                k,
                index,
                &input,
                (ka, kb),
                (&weights.gain[1], weights.divisor[1]),
                &sequence.kv,
            )?,
        ));
    }
    let alone = [
        (0, 0),
        (0, 1),
        (0, 2),
        (0, 3),
        (0, 4),
        (1, 0),
        (1, 1),
        (1, 2),
        (1, 3),
    ];
    let reordered = [
        (1, 0),
        (0, 0),
        (0, 1),
        (1, 1),
        (1, 2),
        (0, 2),
        (0, 3),
        (1, 3),
        (0, 4),
    ];
    let mut runs = Vec::new();
    for (capture, schedule) in [(true, alone), (false, reordered)] {
        let [one, two] = std::array::from_fn(|i| {
            let case = &sequences[i].index;
            let index = residents[i].prepare(index, case, sequences[i].input.len(), &mut copies)?;
            k.prepare(index, weights.shape, out)
        });
        let mut caches = [one?, two?];
        let mut ordered = [vec![None; 5], vec![None; 4]];
        let checked = std::time::Instant::now();
        for (id, t) in schedule {
            let seq = &sequences[id];
            let expected = &seq.steps[t];
            let (query, kv) = &expanded[id];
            let step = AttentionStep {
                range: t..t + 1,
                index: residents[id].slab(device, &seq.index, t..t + 1),
                query: query.view(device, t..t + 1)?,
                kv: kv.view(device, t..t + 1)?,
                expected_index: &expected.0,
                expected: &expected.1,
            };
            let (actual, _) = verify_attention_step(&mut caches[id], &step, capture)?;
            let host = std::time::Instant::now();
            let ticks = seq.ticks[t]
                .map(|_| {
                    let target = ((t + id) % head.rows) as u32;
                    continuation_ticks(projection_i128(head, &actual)?, target)
                })
                .transpose()?;
            assert_eq!(ticks, seq.ticks[t], "{label} sequence {id} position {t}");
            ordered[id][t] = ticks;
            println!(
                "Metal attention: {label} sequence={id} position={t} target_ticks={ticks:?} host_continuation={:?}",
                host.elapsed()
            );
        }
        let totals = ordered
            .each_ref()
            .map(|row| row.iter().flatten().copied().sum::<u64>());
        println!(
            "Metal attention: {label} capture={capture} through_host_check={:?} totals={totals:?}",
            checked.elapsed()
        );
        runs.push(ordered);
    }
    assert_eq!(runs[0], runs[1], "reordered independently cached sequences");
    Ok(())
}

#[cfg(test)]
fn authenticated_attention(device: Option<(&AttentionKernels<'_>, &Kernels<'_>)>) -> Result<()> {
    let mut original: Option<Vec<i32>> = None;
    authenticated_cases(true, |label, case, head, attention| {
        let weights = attention.unwrap();
        let sequences = [
            authenticated_sequence(case, &weights, head, 0)?,
            authenticated_sequence(case, &weights, head, 1)?,
        ];
        let original_kv = &sequences[0].kv.expanded_rows;
        match label {
            "tiny" => original = Some(original_kv.clone()),
            "tiny KV edit" => {
                let (i, (&a, &b)) = original
                    .as_ref()
                    .unwrap()
                    .iter()
                    .zip(original_kv)
                    .enumerate()
                    .find(|(_, (a, b))| a != b)
                    .expect("one-group KV edit changes a head");
                println!("Metal attention: edited first changed expanded KV[{i}] {a} -> {b}");
            }
            "launch authenticated slices" | "launch grown latent ranks" => {}
            _ => assert_eq!(original.as_ref().unwrap(), original_kv),
        }
        let ticks = sequences.each_ref().map(|s| &s.ticks);
        let totals = ticks.map(|row| row.iter().flatten().copied().sum::<u64>());
        println!(
            "Metal attention: {label} CPU oracle device_dispatches=0 ordered_ticks={ticks:?} totals={totals:?}"
        );
        if let Some((k, index)) = device {
            verify_authenticated_attention(k, index, label, &weights, head, &sequences)?;
        }
        Ok(())
    })
}

#[cfg(test)]
#[test]
fn sparse_attention_cpu_authenticated_continuation() -> Result<()> {
    authenticated_attention(None)
}

#[cfg(test)]
fn verify_attention_admission(placement: Placement) -> Result<()> {
    use nacre_scorer::allowance::{Cancellation, Usage};
    let fixture = AttentionFixture::synthetic(4, false)?;
    let matrix = attention_test_matrix(fixture.shape.values)?;
    let reference = fixture.index.reference(0, 4)?;
    let expected = fixture.reference(4, &reference.positions, matrix.view())?;
    let run = |budget| {
        let meter = Meter::new(budget, Cancellation::default());
        let result = (|| {
            let device = Device::new_metered(meter.clone(), placement)?;
            let mut copies = TransferCounts::default();
            let index = Kernels::new(&device, &mut copies)?;
            let k = AttentionKernels::new(&device)?;
            let resident = ResidentAttention::upload(&device, &fixture, &mut copies)?;
            let mut weights = None;
            let output = upload_projection(&device, matrix.view(), &mut copies, &mut weights)?;
            let index = resident
                .index
                .prepare(&index, &fixture.index, 4, &mut copies)?;
            let mut cache = k.prepare(index, fixture.shape, output)?;
            let step = resident.step(&device, &fixture, 0..4, (&reference, &expected));
            let (values, _) = verify_attention_step(&mut cache, &step, true)?;
            Ok(values)
        })();
        let usage = meter.usage();
        assert_eq!(
            usage.live,
            Amounts::default(),
            "live allocations after attention attempt"
        );
        assert_eq!(
            usage.held,
            Amounts::default(),
            "held resources after attention attempt"
        );
        (result, usage)
    };

    let (baseline, measured) = run(limits());
    let baseline = baseline?;
    let high_water = |usage: Usage, kind| match kind {
        ResourceKind::HostBytes | ResourceKind::DeviceBytes | ResourceKind::ScratchBytes => {
            usage.peak_held.get(kind)
        }
        _ => usage.attempted.get(kind),
    };
    for kind in [
        ResourceKind::Work,
        ResourceKind::HostBytes,
        ResourceKind::DeviceBytes,
        ResourceKind::ScratchBytes,
        ResourceKind::SetupCalls,
        ResourceKind::Submissions,
        ResourceKind::Waits,
        ResourceKind::UploadCalls,
        ResourceKind::UploadBytes,
        ResourceKind::DownloadCalls,
        ResourceKind::DownloadBytes,
        ResourceKind::DeviceCopyCalls,
        ResourceKind::DeviceCopyBytes,
    ] {
        let d = high_water(measured, kind);
        assert!(d > 0);
        for amount in [0, d - 1, d, d + 1] {
            let (result, usage) = run(limits().with(kind, amount));
            assert!(high_water(usage, kind) <= amount);
            if amount < d {
                assert!(
                    matches!(result, Err(Error::Resource(e)) if e.kind == kind && e.cause == Cause::Limit),
                    "resource {kind:?} limit {amount} demand {d} result {result:?}"
                );
            } else {
                same("output at measured resource boundary", &result?, &baseline);
            }
            println!(
                "Metal attention: measured {kind:?} demand={d} supplied={amount} used={}",
                high_water(usage, kind)
            );
        }
    }
    Ok(())
}

/// Snapshot-bound direct index parameters shared across causal sequence caches.
pub(super) struct StackParameters {
    gain: RawRows,
    bias: RawRows,
    ape: RawRows,
    channels: usize,
}

impl StackParameters {
    pub(super) fn upload(
        device: &Device,
        [gain, bias, ape]: [&[i32]; 3],
        stats: &mut Submission,
    ) -> Result<Self> {
        let channels = gain.len();
        if channels == 0
            || bias.len() != channels
            || channels.checked_mul(POOL_SIZE) != Some(ape.len())
        {
            return Err(Error::Shape("Metal sparse index parameters"));
        }
        let ape_rows = std::array::from_fn::<_, POOL_SIZE, _>(|row| {
            &ape[row * channels..(row + 1) * channels]
        });
        Ok(Self {
            gain: device.upload_raw_rows(&[gain], channels, 1, stats)?,
            bias: device.upload_raw_rows(&[bias], channels, 1, stats)?,
            ape: device.upload_raw_rows(&ape_rows, channels, 1, stats)?,
            channels,
        })
    }

    pub(super) fn view(
        &self,
        device: &Device,
        shape: nacre_scorer::forward::device::SparseShape,
    ) -> Result<Parameters<'_>> {
        if self.channels != shape.index_width {
            return Err(Error::Shape("Metal sparse cache index width"));
        }
        Ok(Parameters {
            gain: SparseRows::new(device, &self.gain, 0..1, self.channels)?,
            bias: SparseRows::new(device, &self.bias, 0..1, self.channels)?,
            ape: SparseRows::new(device, &self.ape, 0..POOL_SIZE, self.channels)?,
            channels: self.channels,
            heads: shape.index_heads,
            initial_channels: shape.initial_index_width,
            initial_heads: shape.initial_index_heads,
        })
    }
}

impl AttentionPending<'_, '_> {
    /// Read the selection and head summaries and the projection clamp flags.
    pub(super) fn stack_counts(
        &self,
        transfer: &super::packing::RowTransfers,
        stats: &mut Submission,
    ) -> Result<u64> {
        let device = self.index.cache.kernels.device;
        let selection = self.index.selection();
        let mut summary = [Summary::default()];
        transfer.download(device, &selection.summary, &mut summary, stats)?;
        let summary = summary[0];
        let head_count = self.output.heads.len;
        let mut heads = super::HostStorage::new(device, head_count, Phase::Forward)?;
        heads.data.resize(
            head_count,
            AttentionHead {
                maximum: i32::MIN,
                logit_clamps: 0,
                denominator: 0,
            },
        );
        transfer.download(device, &self.output.heads, &mut heads.data, stats)?;
        // The projection writes one clamp flag per output channel for this token.
        let flags = self.output.projected.counts(device)?;
        let mut clamps = super::HostStorage::new(device, flags.len, Phase::Forward)?;
        clamps.data.resize(flags.len, 0);
        transfer.download(device, flags, &mut clamps.data, stats)?;
        if clamps.iter().any(|&flag| flag > 1) {
            return Err(device.resource(
                Phase::Completion,
                ResourceKind::Work,
                Cause::Device,
                1,
                0,
            ));
        }
        let terms = [
            summary.norm_clamps,
            summary.compression_clamps,
            summary.weight_clamps,
            summary.score_clamps,
        ];
        let mut total = 0u64;
        for value in terms
            .into_iter()
            .chain(heads.iter().map(|head| u64::from(head.logit_clamps)))
            .chain(clamps.iter().copied().map(u64::from))
        {
            total = total
                .checked_add(value)
                .ok_or(Error::Overflow("Metal sparse clamps"))?;
        }
        Ok(total)
    }
}

#[test]
fn sparse_stack_download_accepts_projection_flags() -> Result<()> {
    let columns = nacre_model::Config::nacre_tiny().layers[3].h;
    let flags = vec![0u32; columns];
    super::packing::check_download_layout(columns, &flags)
}

#[test]
fn sparse_stack_download_rejects_wrong_layout() {
    let columns = nacre_model::Config::nacre_tiny().layers[3].h;
    for result in [
        super::packing::check_download_layout(columns, &[0u32]),
        super::packing::check_download_layout(columns, &vec![0u16; columns]),
    ] {
        assert!(matches!(
            result,
            Err(Error::Shape("Metal resident download layout"))
        ));
    }
}

#[test]
fn sparse_stack_download_bookkeeping_matches_meter() -> Result<()> {
    use ResourceKind::{DeviceCopyBytes, DeviceCopyCalls, DownloadBytes, DownloadCalls};
    use nacre_scorer::allowance::Cancellation;

    let config = nacre_model::Config::nacre_tiny();
    let layer = &config.layers[3];
    let nacre_model::AttentionShape::Sparse { a, u, w, .. } = layer.shape else {
        panic!("expected the tiny sparse layer");
    };
    let shape = AttentionShape::new(a, u, w, config.u)?;
    let summary = [Summary::default()];
    let heads = vec![
        AttentionHead {
            maximum: 0,
            logit_clamps: 0,
            denominator: 1,
        };
        a
    ];
    let flags = vec![0u32; layer.h];
    super::packing::check_download_layout(layer.h, &flags)?;

    let meter = Meter::new(limits(), Cancellation::default());
    let mut stats = super::stack::Stats::default();
    let placement = Placement::Simulated { worker: 0 };
    let downloads = Amounts::default()
        .with(DownloadCalls, 3)
        .with(DownloadBytes, 152);
    for positions in [3, 16, 9] {
        let mut attention = Submission::default();
        let mut readouts = Submission::default();
        for position in 0..positions {
            let request = AttentionRequest::new(shape, position..position + 1, [1; 6])?;
            let mut hold = Some(meter.reserve(request.demand(0), Phase::Forward, placement)?);
            request.append_kv(&mut attention, &mut hold, |_, _| Ok(()))?;

            let mut hold = Some(meter.reserve(downloads, Phase::Forward, placement)?);
            readback_metered(&summary, &mut readouts.transfers, &mut hold)?;
            readback_metered(&heads, &mut readouts.transfers, &mut hold)?;
            readback_metered(&flags, &mut readouts.transfers, &mut hold)?;
        }
        stats.record(readouts, false);
        stats.record(attention, false);
    }
    let transfers = stats.commands.transfers;
    let before_failure = meter.usage();
    for (kind, actual, expected) in [
        (DownloadCalls, transfers.readbacks, 84),
        (DownloadBytes, transfers.readback_bytes, 4_256),
        (DeviceCopyCalls, stats.device_copy_calls, 28),
        (DeviceCopyBytes, stats.device_copy_bytes, 3_584),
    ] {
        assert_eq!(actual, expected, "{kind:?}");
        assert_eq!(
            before_failure.attempted.get(kind),
            actual as u128,
            "{kind:?}"
        );
        assert_eq!(
            before_failure.completed.get(kind),
            actual as u128,
            "{kind:?}"
        );
    }

    let request = AttentionRequest::new(shape, 0..1, [1; 6])?;
    let mut failed = Submission::default();
    let mut hold = Some(meter.reserve(request.demand(0), Phase::Forward, placement)?);
    let failure = Error::Projection("simulated Metal KV append failure");
    assert!(matches!(
        request.append_kv(&mut failed, &mut hold, |_, _| Err(failure.clone())),
        Err(Error::Projection("simulated Metal KV append failure"))
    ));
    drop(hold);
    stats.record(failed, true);
    let after_failure = meter.usage();
    assert_eq!(stats.device_copy_calls, 28);
    assert_eq!(stats.device_copy_bytes, 3_584);
    assert_eq!(after_failure.attempted.get(DeviceCopyCalls), 29);
    assert_eq!(after_failure.attempted.get(DeviceCopyBytes), 3_712);
    assert_eq!(after_failure.completed, before_failure.completed);
    assert_eq!(after_failure.held, Amounts::default());
    println!(
        "Metal sparse stack: tiny sparse CPU bookkeeping downloads={transfers:?} copies=28 copy_bytes=3584"
    );
    Ok(())
}
