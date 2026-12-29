//! Metal adapters for the scorer's ordered layer scheduler.

use std::{
    any::Any,
    cell::{Cell, RefCell},
    ops::Range,
    time::{Duration, Instant},
};

use nacre_scorer::{
    forward::device::{
        ExpertBatch, HeadSelection, KdaBatch, MixCollapse, ResidentCounts, ResidentOutput,
        RoutedBlock, RoutedOutput, SparseBatch, SparseShape, WarmBody, WarmInput, WarmKda,
        WarmLogitRow, WarmRoutedBlock, WarmSlab, WarmSparse, WarmStreams,
    },
    kda::Run,
    mixing::STREAMS,
    weights::HostStage,
};

use super::{
    kda, mixing,
    nonlinear::{self, NonlinearRows, Stage},
    packing::{CheckedRows, RawRows, RawView, RowTransfers},
    router, sparse, *,
};
use crate::{HeadLoss, MetalProjector, ProjectionWeights, QuantizedWeights};

const SOURCE: &str = concat!(
    "#define NACRE_METAL_STACK\n",
    shader!("projection.metal"),
    "\n",
    shader!("nonlinear.metal"),
    "\n",
    shader!("mixing.metal"),
    "\n",
    shader!("head.metal"),
);

pub(crate) struct Worker<'a> {
    projector: &'a MetalProjector,
    device: &'a Device,
    transfer: RowTransfers,
    mixing: mixing::Kernels,
    nonlinear: nonlinear::Kernels,
    taps: kda::TapKernel<'a>,
    sequence: kda::SequenceKernel<'a>,
    router: router::Router<'a>,
    index: sparse::Kernels<'a>,
    attention: sparse::AttentionKernels<'a>,
    finish: StackKernel,
    copy: StackKernel,
    mix_summary: StackKernel,
}

struct StackKernel {
    pipeline: Retained<Pipeline>,
    label: Retained<NSString>,
    lanes: usize,
}

impl StackKernel {
    fn new(
        device: &Device,
        library: &Library,
        name: &str,
        setup: &mut Option<Hold>,
    ) -> Result<Self> {
        let pipeline = setup_call(setup, || {
            compile_pipeline(&device.object, library, name, device.account.as_ref())
        })?;
        let width = pipeline
            .threadExecutionWidth()
            .min(pipeline.maxTotalThreadsPerThreadgroup())
            .min(device.object.maxThreadsPerThreadgroup().width);
        let shift = width.checked_ilog2().ok_or_else(|| {
            device.resource(Phase::Setup, ResourceKind::Work, Cause::Measurement, 1, 0)
        })?;
        Ok(Self {
            pipeline,
            label: NSString::from_str(name),
            lanes: 1 << shift,
        })
    }

    fn encoder(&self, command: &Command) -> Result<Retained<Encoder>> {
        let encoder = encoder(command, &self.pipeline)?;
        encoder.setLabel(Some(&self.label));
        Ok(encoder)
    }
}

impl<'a> Worker<'a> {
    pub(crate) fn new(projector: &'a MetalProjector, setup: &mut TransferCounts) -> Result<Self> {
        let device = &projector.device;
        if !projector.strict || device.account.is_none() {
            return Err(Error::Projection(
                "resident Metal stack requires a strict metered projector",
            ));
        }
        autoreleasepool(|_| {
            let mut hold = device.reserve(
                Amounts::default().with(ResourceKind::SetupCalls, 4),
                Phase::Setup,
            )?;
            let library = setup_call(&mut hold, || {
                compile_library(&device.object, SOURCE, device.account.as_ref())
            })?;
            let finish = StackKernel::new(device, &library, "mix_finish", &mut hold)?;
            let copy = StackKernel::new(device, &library, "stack_copy_words", &mut hold)?;
            let mix_summary = StackKernel::new(device, &library, "stack_mix_summary", &mut hold)?;
            device.prepare_exp(setup)?;
            Ok(Self {
                projector,
                device,
                finish,
                copy,
                mix_summary,
                transfer: RowTransfers::new(device)?,
                mixing: mixing::Kernels::new(device, setup)?,
                nonlinear: nonlinear::Kernels::new(device, setup)?,
                taps: kda::TapKernel::new(device, setup)?,
                sequence: kda::SequenceKernel::resident(device)?,
                router: router::Router::new(device, setup)?,
                index: sparse::Kernels::new(device, setup)?,
                attention: sparse::AttentionKernels::new(device)?,
            })
        })
    }

    pub(crate) fn bind<'worker>(
        &'worker self,
        snapshot: &QuantizedWeights,
        counts: &mut TransferCounts,
    ) -> Result<Stack<'worker, 'a>> {
        if snapshot.binding() != self.projector.binding {
            return Err(self.device.resource(
                Phase::Bind,
                ResourceKind::DeviceBytes,
                Cause::StaleBinding,
                0,
                0,
            ));
        }
        let config = snapshot.config();
        let active = config.layers.iter().filter(|layer| !layer.bypass).count();
        let mut taps = HostStorage::new(self.device, active, Phase::Setup)?;
        let mut sparse = HostStorage::new(self.device, active, Phase::Setup)?;
        for (index, _) in config.layers.iter().enumerate().filter(|(_, l)| !l.bypass) {
            let scope = format!("layers.{index}.self_attn");
            let names = ["q", "k", "v"].map(|part| format!("{scope}.{part}_conv1d.weight"));
            if let Some(tensor) = self.projector.tensors.get(&names[0]) {
                let [q, k, v] = names.each_ref().map(|name| snapshot.convolution(name));
                let layer = self.taps.layer(index, [q?, k?, v?], counts)?;
                taps.data.push((tensor.name(), (index, layer)));
            } else {
                let name = |suffix| format!("{scope}.indexer.{suffix}");
                let direct = |suffix| HostStorage::direct(self.device, snapshot, &name(suffix));
                let gain = direct("k_norm.weight")?;
                let bias = direct("k_norm.bias")?;
                let ape = direct("index_kpool_compress_ape")?;
                let tensor = self
                    .projector
                    .tensors
                    .get(&format!("{scope}.o_proj.weight"))
                    .ok_or(Error::Projection("missing bound Metal sparse weights"))?;
                let mut setup = Submission::default();
                let parameters =
                    sparse::StackParameters::upload(self.device, [&gain, &bias, &ape], &mut setup);
                counts.uploads += setup.transfers.uploads;
                counts.upload_bytes += setup.transfers.upload_bytes;
                sparse.data.push((tensor.name(), parameters?));
            }
        }
        let block = router::ExpertBlock::new(&self.router)?;
        let mixed_row = config.h as u128 * STREAMS as u128 * size_of::<i32>() as u128;
        let limits = (
            self.device.stack_rows(mixed_row)?,
            self.device.head_batch_limit(head::Mode::Loss)?,
        );
        Ok(Stack {
            worker: self,
            taps,
            sparse,
            block,
            width: config.h,
            limits,
            stats: RefCell::new(Stats::default()),
            #[cfg(test)]
            fail_head_after: std::cell::Cell::new(None),
            #[cfg(test)]
            cancel_at_head: std::cell::Cell::new(false),
            #[cfg(test)]
            audit: RefCell::new(None),
        })
    }
}

/// All buffers here are local to the scheduler attempt or immutable setup.
pub(crate) struct Stack<'worker, 'device> {
    worker: &'worker Worker<'device>,
    taps: HostStorage<(&'device str, (usize, kda::TapLayer<'worker, 'device>))>,
    sparse: HostStorage<(&'device str, sparse::StackParameters)>,
    block: router::ExpertBlock<'worker>,
    width: usize,
    limits: (usize, usize),
    stats: RefCell<Stats>,
    #[cfg(test)]
    fail_head_after: std::cell::Cell<Option<usize>>,
    #[cfg(test)]
    cancel_at_head: std::cell::Cell<bool>,
    #[cfg(test)]
    audit: RefCell<Option<Audit>>,
}

#[cfg(test)]
#[derive(Default)]
pub(crate) struct Audit {
    pub(crate) hidden: Vec<Vec<i32>>,
    pub(crate) head: Vec<AuditHead>,
    pub(crate) projections: std::collections::BTreeMap<String, Vec<AuditProjection>>,
    pub(crate) streams: std::collections::BTreeMap<String, Vec<Vec<i32>>>,
    pub(crate) recurrent: std::collections::BTreeMap<usize, Vec<AuditRecurrent>>,
    pub(crate) sparse_positions: std::collections::BTreeMap<String, Vec<Vec<u32>>>,
    pub(crate) transfers: TransferCounts,
}

#[cfg(test)]
impl Audit {
    fn record_downloads(&mut self, before: TransferCounts, after: TransferCounts) {
        self.transfers.readbacks += after.readbacks - before.readbacks;
        self.transfers.readback_bytes += after.readback_bytes - before.readback_bytes;
    }
}

#[cfg(test)]
pub(crate) struct AuditRecurrent {
    pub(crate) position: usize,
    pub(crate) history: Vec<i32>,
    pub(crate) cells: Vec<i64>,
}

#[cfg(test)]
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct AuditProjection {
    pub(crate) input: Vec<i32>,
    pub(crate) output: ProjectionOutput,
}

#[cfg(test)]
pub(crate) struct AuditHead {
    pub(crate) target: u32,
    pub(crate) max: i32,
    pub(crate) target_logit: i32,
    pub(crate) denominator: u64,
    pub(crate) logits: Vec<i32>,
    pub(crate) masses: Vec<u32>,
}

#[derive(Default)]
pub(crate) struct Stats {
    pub(crate) commands: crate::WarmStats,
    pub(crate) embedding: Duration,
    pub(crate) exact_log: Duration,
    pub(crate) host_conversions: Duration,
    pub(crate) route_diagnostics: Duration,
    pub(crate) run_planning: Duration,
    #[cfg(test)]
    pub(crate) launches: usize,
    #[cfg(test)]
    pub(crate) cooperative_launches: usize,
    #[cfg(test)]
    pub(crate) failed_completions: usize,
    #[cfg(test)]
    pub(crate) active_ns: u128,
    #[cfg(test)]
    pub(crate) head_kernel: Option<&'static str>,
    pub(crate) linear_rows: usize,
    pub(crate) sparse_rows: usize,
    pub(crate) dense_rows: usize,
    pub(crate) routed_rows: usize,
    pub(crate) head_rows: usize,
    pub(crate) device_copy_calls: usize,
    pub(crate) device_copy_bytes: usize,
}

impl Stats {
    pub(super) fn record(&mut self, submission: Submission, failed: bool) {
        self.device_copy_calls += submission.device_copies;
        self.device_copy_bytes += submission.device_copy_bytes;
        #[cfg(test)]
        {
            self.launches += submission.scalar_launches + submission.tile_launches;
            self.cooperative_launches += submission.tile_launches;
            self.failed_completions += submission.failed_completions;
            self.active_ns += submission.linear_gpu_ns;
            self.head_kernel = submission.head_kernel.or(self.head_kernel);
        }
        self.commands.record_projection(submission, failed);
    }
}

impl Stack<'_, '_> {
    pub(crate) fn limits(&self) -> (usize, usize) {
        self.limits
    }
    pub(crate) fn take_stats(&self) -> Stats {
        self.stats.take()
    }

    pub(crate) fn host_stage(&self, stage: HostStage, elapsed: Duration) {
        let mut stats = self.stats.borrow_mut();
        let counter = match stage {
            HostStage::Embedding => &mut stats.embedding,
            HostStage::Conversions => &mut stats.host_conversions,
            HostStage::HeadLog => &mut stats.exact_log,
            HostStage::Routing => &mut stats.route_diagnostics,
            HostStage::RecurrentState => &mut stats.run_planning,
            _ => return,
        };
        *counter += elapsed;
    }

    fn record(&self, submission: Submission, failed: bool) {
        self.stats.borrow_mut().record(submission, failed);
    }

    fn activity<R>(&self, run: impl FnOnce(&mut Submission) -> Result<R>) -> Result<R> {
        let mut stats = Submission::default();
        let result = run(&mut stats);
        self.record(stats, result.is_err());
        result
    }

    fn device(&self) -> &Device {
        self.worker.device
    }

    fn matrix(&self, weights: ProjectionWeights<'_>) -> Result<Projection<'_>> {
        self.worker.projector.resident_projection(weights)
    }

    fn read<T: Copy>(
        &self,
        buffer: &Buffer<T>,
        zero: T,
        stats: &mut Submission,
    ) -> Result<HostStorage<T>> {
        let device = self.device();
        let mut values = HostStorage::new(device, buffer.len, Phase::Forward)?;
        values.data.resize(buffer.len, zero);
        self.worker
            .transfer
            .download(device, buffer, &mut values.data, stats)?;
        Ok(values)
    }

    fn upload(&self, rows: &[Vec<i32>], columns: usize, stats: &mut Submission) -> Result<RawRows> {
        let device = self.device();
        let mut inputs = HostStorage::new(device, rows.len(), Phase::Forward)?;
        inputs.data.extend(rows.iter().map(Vec::as_slice));
        device.upload_raw_rows(&inputs.data, columns, 1, stats)
    }

    fn project(
        &self,
        source: RawView<'_>,
        view: Projection<'_>,
        rows: usize,
        stats: &mut Submission,
    ) -> Result<CheckedRows> {
        let [result] = self.project_many(source, [view], rows, stats)?;
        Ok(result)
    }

    fn project_many<const N: usize>(
        &self,
        source: RawView<'_>,
        views: [Projection<'_>; N],
        rows: usize,
        stats: &mut Submission,
    ) -> Result<[CheckedRows; N]> {
        let device = self.device();
        let mut packed = HostStorage::<Inputs>::new(device, N, Phase::Forward)?;
        let mut output = HostStorage::new(device, N, Phase::Forward)?;
        for view in views {
            let layout = view.matrix.layout;
            if rows.checked_mul(layout.columns) != Some(source.elements.len()) {
                return Err(Error::Shape("Metal stack projection input extent"));
            }
            let inputs = match packed
                .iter()
                .position(|inputs| inputs.width == layout.width)
            {
                Some(index) => &packed[index],
                None => {
                    let source = RawView {
                        buffer: source.buffer,
                        elements: source.elements.clone(),
                    };
                    packed.data.push(device.pack_resident(
                        source,
                        layout.columns,
                        layout.width,
                        stats,
                    )?);
                    packed.last().expect("prepared Metal activation pack")
                }
            };
            let cells = device.project_cells_resident(view, inputs, stats)?;
            let result = self
                .worker
                .transfer
                .unpack(device, &cells, rows, view.rows, stats)?;
            #[cfg(test)]
            self.audit_projection(&source, view, &result, rows, stats)?;
            output.data.push(result);
        }
        output
            .data
            .try_into()
            .map_err(|_| Error::Projection("Metal projection result extent"))
    }

    #[cfg(test)]
    fn audit_projection(
        &self,
        source: &RawView<'_>,
        view: Projection<'_>,
        result: &CheckedRows,
        rows: usize,
        stats: &mut Submission,
    ) -> Result<()> {
        let mut audit = self.audit.borrow_mut();
        let Some(audit) = audit.as_mut() else {
            return Ok(());
        };
        let name = self
            .worker
            .projector
            .tensors
            .0
            .iter()
            .find_map(|tensor| {
                tensor
                    .matrix
                    .as_ref()
                    .filter(|matrix| ptr::eq(*matrix, view.matrix))
                    .map(|_| tensor.name())
            })
            .ok_or(Error::Projection("missing Metal projection audit name"))?;
        let read_before = stats.transfers;
        let inputs = self.read(source.buffer, i32::MIN, stats)?;
        let device = self.device();
        let values = self.read(
            result.rows.view(device, 0..rows, view.rows)?.buffer,
            i32::MIN,
            stats,
        )?;
        let counts = result.check(device, stats)?;
        audit.record_downloads(read_before, stats.transfers);
        let trace = audit.projections.entry(name.to_owned()).or_default();
        for ((input, values), &saturations) in inputs[source.elements.clone()]
            .chunks_exact(view.matrix.layout.columns)
            .zip(values.chunks_exact(view.rows))
            .zip(counts)
        {
            trace.push(AuditProjection {
                input: input.to_vec(),
                output: ProjectionOutput {
                    values: values.to_vec(),
                    saturations,
                },
            });
        }
        Ok(())
    }

    fn mixing_counts(
        &self,
        pending: &mixing::Pending<'_>,
        prior: &[u64],
        stats: &mut Submission,
    ) -> Result<HostStorage<u64>> {
        let device = self.device();
        let kernel = &self.worker.mix_summary;
        let rows = prior.len();
        if pending.coefficients.len != rows
            || pending.rms.len != rows
            || pending.collapse_clamps.len != rows
        {
            return Err(Error::Shape("Metal stream summary extent"));
        }
        let groups = rows.div_ceil(kernel.lanes);
        let work = groups as u128 * kernel.lanes as u128;
        let mut hold = device.reserve(command_demand(work), Phase::Forward)?;
        let summaries = Buffer::with_storage(device, rows, false)?;
        pending.coefficients.record_reuse()?;
        pending.rms.record_reuse()?;
        pending.collapse_clamps.record_reuse()?;
        autoreleasepool(|_| {
            device.submit_metered(stats, &mut hold, work, |command, stats| {
                let enc = kernel.encoder(command)?;
                // SAFETY: every input provides one initialized record per row.
                // Each active lane writes one summary within the checked extent.
                unsafe {
                    bind(
                        &enc,
                        &[
                            &pending.coefficients.object,
                            &pending.rms.object,
                            &pending.collapse_clamps.object,
                            &summaries.object,
                        ],
                    );
                    constant(&enc, 4, &(rows as u64));
                }
                dispatch(&enc, groups, 1, kernel.lanes);
                #[cfg(test)]
                trace_dispatch_work("stack_mix_summary", rows as u128, kernel.lanes as u128);
                enc.endEncoding();
                stats.record_launches(false, 1);
                Ok(())
            })
        })?;
        let mut counts = self.read(&summaries, 0, stats)?;
        for (total, &clamps) in counts.data.iter_mut().zip(prior) {
            add(total, clamps)?;
        }
        Ok(counts)
    }

    fn norm(
        &self,
        rows: &NonlinearRows<'_>,
        width: usize,
        divisor: usize,
        gain: &[i32],
        stats: &mut Submission,
    ) -> Result<nonlinear::Output> {
        let device = self.device();
        let gain_width = gain.len();
        let gain = device.upload_raw_rows(&[gain], gain_width, 1, stats)?;
        self.worker.nonlinear.run(
            device,
            rows,
            width,
            Stage::Rms {
                divisor,
                gain: Some(NonlinearRows::new(device, &gain, 0..1, gain_width)?),
            },
            stats,
        )
    }

    fn sum_counts(
        &self,
        total: &mut [u64],
        counts: &Buffer<nonlinear::Summary>,
        stats: &mut Submission,
    ) -> Result<()> {
        if total.is_empty() || !counts.len.is_multiple_of(total.len()) {
            return Err(Error::Projection("Metal nonlinear summary extent"));
        }
        let count = counts.len / total.len();
        let summaries = self.read(counts, nonlinear::Summary::default(), stats)?;
        for (total, entries) in total.iter_mut().zip(summaries.chunks_exact(count)) {
            for item in entries {
                add(total, item.clamps)?;
            }
        }
        Ok(())
    }
}

impl HostStorage<u64> {
    fn into_counts(self) -> ResidentCounts {
        ResidentCounts::new(self.data, self._memory)
    }
}

#[test]
fn downloaded_counts_own_their_host_charge() -> Result<()> {
    let rows = 32;
    let bytes = (rows * size_of::<u64>()) as u128;
    let demand = Amounts::default().with(ResourceKind::HostBytes, bytes);
    let meter = Meter::new(demand, Default::default());
    let placement = Placement::Simulated { worker: 0 };
    let mut memory = meter.reserve(demand, Phase::Forward, placement)?;
    memory.record_allocation(demand)?;
    let downloaded = HostStorage {
        data: vec![1; rows],
        _memory: Some(memory),
    };
    let counts = downloaded.into_counts();
    assert_eq!(meter.usage().live.get(ResourceKind::HostBytes), bytes);
    assert!(
        matches!(meter.reserve(demand, Phase::Forward, placement), Err(Error::Resource(r)) if r.kind == ResourceKind::HostBytes)
    );
    assert_eq!(counts.iter().sum::<u64>(), rows as u64);
    drop(counts);
    assert_eq!(meter.usage().live.get(ResourceKind::HostBytes), 0);
    Ok(())
}

fn add(total: &mut u64, value: u64) -> Result<()> {
    *total = total
        .checked_add(value)
        .ok_or(Error::Overflow("Metal stack count"))?;
    Ok(())
}

enum Rows {
    Raw(Box<RawRows>),
    Normalized(Box<nonlinear::Output>),
}

impl Rows {
    fn view(
        &self,
        device: &Device,
        rows: Range<usize>,
        shape: (usize, usize),
    ) -> Result<RawView<'_>> {
        let (tokens, columns) = shape;
        if rows.start >= rows.end || rows.end > tokens {
            return Err(Error::Shape("Metal stack resident row range"));
        }
        match self {
            Self::Raw(raw) => raw.view(device, rows, columns),
            Self::Normalized(output) => {
                let (buffer, _) = output.buffers(device)?;
                if tokens.checked_mul(columns) != Some(buffer.len) {
                    return Err(Error::Shape("Metal stack normalized row extent"));
                }
                Ok(RawView {
                    buffer,
                    elements: rows.start * columns..rows.end * columns,
                })
            }
        }
    }
}

struct Slab {
    rows: Rows,
    tokens: usize,
    columns: usize,
}

struct LogitRow<'stack, 'worker, 'device> {
    stack: &'stack Stack<'worker, 'device>,
    weights: Projection<'stack>,
    packed: Inputs,
    next: Cell<usize>,
}

impl WarmLogitRow for LogitRow<'_, '_, '_> {
    fn project_tile(&self, first: usize, out: &mut [[u8; 4]]) -> Result<u64> {
        let end = first
            .checked_add(out.len())
            .filter(|&end| !out.is_empty() && first == self.next.get() && end <= self.weights.rows)
            .ok_or(Error::Shape("Metal file-backed vocabulary tile"))?;
        let stack = self.stack;
        let device = stack.device();
        let clamps = stack.activity(|stats| {
            let view = Projection {
                first_row: self.weights.first_row + first,
                rows: out.len(),
                ..self.weights
            };
            let cells = device.project_cells_resident(view, &self.packed, stats)?;
            let result = stack
                .worker
                .transfer
                .unpack(device, &cells, 1, out.len(), stats)?;
            let values = stack.read(result.rows.view(device, 0..1, out.len())?.buffer, 0, stats)?;
            for (dst, &value) in out.iter_mut().zip(values.iter()) {
                *dst = value.to_le_bytes();
            }
            Ok(result.check(device, stats)?[0])
        })?;
        self.next.set(end);
        if end == self.weights.rows {
            stack.stats.borrow_mut().head_rows += 1;
        }
        Ok(clamps)
    }
}

impl Slab {
    fn raw(rows: RawRows, tokens: usize, columns: usize) -> Self {
        Self {
            rows: Rows::Raw(Box::new(rows)),
            tokens,
            columns,
        }
    }

    fn resident(storage: &dyn Any) -> Result<&Self> {
        storage
            .downcast_ref()
            .ok_or(Error::Projection("foreign Metal stack resident slab"))
    }

    fn input(input: WarmInput<'_>) -> Result<&Self> {
        match input {
            WarmInput::Resident(storage) => Self::resident(storage),
            WarmInput::Host(_) => Err(Error::Projection("Metal stack requires resident body rows")),
        }
    }

    fn view(&self, device: &Device, rows: Range<usize>) -> Result<RawView<'_>> {
        self.rows.view(device, rows, (self.tokens, self.columns))
    }

    fn output(self, saturations: HostStorage<u64>) -> ResidentOutput {
        ResidentOutput {
            storage: Box::new(self),
            saturations: saturations.into_counts(),
        }
    }
}

impl Device {
    fn stack_rows(&self, row_bytes: u128) -> Result<usize> {
        let available = (self.working_set_available(Phase::Forward)? as u128)
            .min(self.max_buffer_bytes as u128)
            .min(isize::MAX as u128);
        let rows = (available / row_bytes).min(u32::MAX as u128) as usize;
        if rows == 0 {
            return Err(self.resource(
                Phase::Forward,
                ResourceKind::DeviceBytes,
                Cause::Limit,
                row_bytes,
                available,
            ));
        }
        Ok(rows)
    }
}

impl Worker<'_> {
    fn copy_rows(
        &self,
        source: RawView<'_>,
        destination: &Buffer<i32>,
        offset: usize,
        stats: &mut Submission,
    ) -> Result<()> {
        let device = self.device;
        let words = source.elements.len();
        if words == 0
            || source.elements.end > source.buffer.len
            || offset
                .checked_add(words)
                .is_none_or(|end| end > destination.len)
            || ptr::eq(source.buffer, destination)
        {
            return Err(Error::Shape("Metal stack resident copy range"));
        }
        let lanes = self.copy.lanes;
        let max_pitch = u32::MAX as usize / lanes * lanes;
        let pitch = words.min(max_pitch).div_ceil(lanes) * lanes;
        let height = words.div_ceil(pitch);
        u32::try_from(height).map_err(|_| {
            device.resource(
                Phase::Forward,
                ResourceKind::Work,
                Cause::SizeOverflow,
                height as u128,
                u32::MAX as u128,
            )
        })?;
        let work = pitch as u128 * height as u128;
        let bytes = device.buffer_bytes::<i32>(words)?;
        let mut hold = device.reserve(
            command_demand(work)
                .with(ResourceKind::DeviceCopyCalls, 1)
                .with(ResourceKind::DeviceCopyBytes, bytes as u128),
            Phase::Forward,
        )?;
        source.buffer.record_reuse()?;
        destination.record_reuse()?;
        let attempt = issue(&mut hold, DeviceCall::Copy(bytes as u128))?;
        let result = autoreleasepool(|_| {
            device.submit_metered(stats, &mut hold, work, |command, stats| {
                let enc = self.copy.encoder(command)?;
                // SAFETY: ranges cover exactly the initialized input and writable
                // output, the allocations are distinct and the shader guards padding.
                unsafe {
                    bind(&enc, &[&source.buffer.object, &destination.object]);
                    constant(
                        &enc,
                        2,
                        &[
                            source.elements.start as u64,
                            offset as u64,
                            words as u64,
                            pitch as u64,
                        ],
                    );
                }
                dispatch(&enc, pitch / lanes, height, lanes);
                #[cfg(test)]
                trace_dispatch_work("stack_copy_words", words as u128, lanes as u128);
                enc.endEncoding();
                stats.record_launches(false, 1);
                Ok(())
            })
        });
        finish(attempt, &result);
        result?;
        stats.device_copies += 1;
        stats.device_copy_bytes += bytes;
        Ok(())
    }
}

struct Streams<'stack, 'worker, 'device> {
    stack: &'stack Stack<'worker, 'device>,
    values: Slab,
    coefficients: Option<Buffer<mixing::Coefficients>>,
    prefix: usize,
    update_clamps: HostStorage<u64>,
    #[cfg(test)]
    audit_mix: Option<String>,
}

#[repr(C)]
struct MixFinish {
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

impl Streams<'_, '_, '_> {
    // M-T owns the shader. The scheduler calls collapse and update separately,
    // so only its owned coefficients cross that boundary.
    fn finish_mix(
        &self,
        module: Option<&Slab>,
        stats: &mut Submission,
    ) -> Result<(Option<Slab>, RawRows, HostStorage<u64>)> {
        let device = self.stack.device();
        let source = self.values.view(device, 0..self.values.tokens)?;
        let kernel = &self.stack.worker.finish;
        let tokens = self.values.tokens;
        let width = self.stack.width;
        let output = module
            .map(|slab| {
                if slab.tokens != tokens || slab.columns > self.prefix {
                    return Err(Error::Shape("Metal stream update rows or prefix"));
                }
                slab.view(device, 0..tokens)
            })
            .transpose()?;
        let coefficients = match (module, &self.coefficients) {
            (Some(_), Some(coefficients)) => Some(coefficients),
            (None, None) => None,
            _ => return Err(Error::Projection("unexpected Metal stream update")),
        };
        let params = MixFinish {
            start: source.elements.start as u64,
            width: width as u64,
            prefix: self.prefix as u64,
            divisor: 0,
            tokens: tokens as u64,
            module_start: output.as_ref().map_or(0, |row| row.elements.start as u64),
            module_width: module.map_or(0, |slab| slab.columns as u64),
            lanes: kernel.lanes as u32,
            trace: 0,
            interrupt: 0,
            bypass: u32::from(module.is_none()),
        };
        let work = (width.div_ceil(kernel.lanes) as u128
            * kernel.lanes as u128
            * if module.is_some() {
                STREAMS * (STREAMS + 2)
            } else {
                STREAMS
            } as u128
            + kernel.lanes as u128
            - 1)
            * tokens as u128;
        let scratch = kernel.lanes * size_of::<[u64; 2]>();
        let mut hold = device.reserve(
            command_demand(work).with(ResourceKind::ScratchBytes, scratch as u128),
            Phase::Forward,
        )?;
        let mean = Buffer::<i32>::with_storage(device, source.elements.len() / STREAMS, false)?;
        let next = module
            .map(|_| Buffer::<i32>::with_storage(device, source.elements.len(), false))
            .transpose()?;
        let counts = Buffer::<u64>::with_storage(device, tokens, false)?;
        source.buffer.record_reuse()?;
        if let Some(output) = &output {
            output.buffer.record_reuse()?;
        }
        if let Some(coefficients) = coefficients {
            coefficients.record_reuse()?;
        }
        autoreleasepool(|_| {
            device.submit_metered(stats, &mut hold, work, |command, stats| {
                let enc = kernel.encoder(command)?;
                // SAFETY: the source and next contain four streams per token.
                // When bypassing, the shader only reads source and writes mean and counts.
                // Otherwise coefficients contain one complete transform per token.
                unsafe {
                    bind(
                        &enc,
                        &[
                            &source.buffer.object,
                            output
                                .as_ref()
                                .map_or(&source.buffer.object, |row| &row.buffer.object),
                            coefficients.map_or(&source.buffer.object, |value| &value.object),
                            next.as_ref().map_or(&mean.object, |value| &value.object),
                            &mean.object,
                            &counts.object,
                        ],
                    );
                    constant(&enc, 6, &params);
                    enc.setThreadgroupMemoryLength_atIndex(scratch, 0);
                }
                dispatch(&enc, tokens, 1, kernel.lanes);
                #[cfg(test)]
                {
                    let terms = if output.is_some() {
                        STREAMS * (STREAMS + 2)
                    } else {
                        STREAMS
                    } as u128;
                    let reduction = (kernel.lanes - 1) as u128;
                    trace_dispatch_work(
                        "mix_finish",
                        (width as u128 * terms + reduction) * tokens as u128,
                        width.div_ceil(kernel.lanes) as u128 * kernel.lanes as u128 * terms
                            + reduction,
                    );
                }
                enc.endEncoding();
                stats.record_launches(false, 1);
                Ok(())
            })
        })?;
        let next = next
            .map(|buffer| RawRows::from_buffer(device, buffer, tokens, width * STREAMS))
            .transpose()?
            .map(|raw| Slab::raw(raw, tokens, width * STREAMS));
        Ok((
            next,
            RawRows::from_buffer(device, mean, tokens, width)?,
            self.stack.read(&counts, 0, stats)?,
        ))
    }
}

impl WarmStreams for Streams<'_, '_, '_> {
    fn collapse(&mut self, stage: MixCollapse<'_>) -> Result<ResidentOutput> {
        if self.coefficients.is_some() {
            return Err(Error::Projection("Metal stream update is missing"));
        }
        let stack = self.stack;
        let device = stack.device();
        let Rows::Raw(raw) = &self.values.rows else {
            return Err(Error::Projection("Metal stream storage must be raw"));
        };
        let rows = self.values.tokens;
        let prefix = stage.projection.columns / STREAMS;
        let old = mixing::MixingRows::new(device, raw, 0..rows, STREAMS, stack.width)?;
        let (output, coefficients) = stack.activity(|stats| {
            let mut setup = TransferCounts::default();
            let parameters = mixing::Parameters::upload(
                device,
                stage
                    .scale
                    .try_into()
                    .map_err(|_| Error::Shape("Metal mHC scales"))?,
                stage
                    .base
                    .try_into()
                    .map_err(|_| Error::Shape("Metal mHC base"))?,
                &mut setup,
            );
            stats.transfers.uploads += setup.uploads;
            stats.transfers.upload_bytes += setup.upload_bytes;
            let mut mix = mixing::Execution::default();
            let pending = stack.worker.mixing.begin(
                device,
                &old,
                &mixing::Transform {
                    projection: stack.matrix(stage.projection)?,
                    parameters: &parameters?,
                    prefix,
                    initial_width: stage.initial_width,
                },
                &mut mix,
            );
            stack.record(mix.submission, false);
            let pending = pending?;
            let hidden = stack.norm(
                &NonlinearRows::from_activation(device, &pending.hidden())?,
                stack.width,
                stage.initial_width,
                stage.gain,
                stats,
            )?;
            let mut counts = stack.mixing_counts(&pending, &self.update_clamps, stats)?;
            stack.sum_counts(&mut counts, hidden.buffers(device)?.1, stats)?;
            Ok((
                Slab {
                    rows: Rows::Normalized(Box::new(hidden)),
                    tokens: rows,
                    columns: stage.gain.len(),
                }
                .output(counts),
                pending.coefficients,
            ))
        })?;
        self.coefficients = Some(coefficients);
        self.prefix = prefix;
        #[cfg(test)]
        if stack.audit.borrow().is_some() {
            self.audit_mix = Some(stage.projection.name.to_owned());
        }
        Ok(output)
    }

    fn update(&mut self, output: WarmSlab) -> Result<()> {
        let WarmSlab::Resident(storage) = output else {
            return Err(Error::Projection(
                "Metal stream update requires resident output",
            ));
        };
        let slab = Slab::resident(&*storage)?;
        let stack = self.stack;
        let (next, clamps) = stack.activity(|stats| {
            let (next, _, clamps) = self.finish_mix(Some(slab), stats)?;
            let next = next.ok_or(Error::Projection("missing Metal stream update"))?;
            #[cfg(test)]
            if let Some(audit) = stack.audit.borrow_mut().as_mut() {
                let name = self
                    .audit_mix
                    .take()
                    .ok_or(Error::Projection("missing Metal stream audit name"))?;
                let view = next.view(stack.device(), 0..next.tokens)?;
                let before = stats.transfers;
                let rows = stack.read(view.buffer, i32::MIN, stats)?;
                audit.record_downloads(before, stats.transfers);
                audit.streams.entry(name).or_default().extend(
                    rows[view.elements]
                        .chunks_exact(next.columns)
                        .map(<[i32]>::to_vec),
                );
            }
            Ok((next, clamps))
        })?;
        self.values = next;
        self.update_clamps = clamps;
        self.coefficients = None;
        Ok(())
    }

    fn finish(
        self: Box<Self>,
        gain: &[i32],
        divisor: usize,
    ) -> Result<(ResidentOutput, ResidentCounts)> {
        let stack = self.stack;
        let device = stack.device();
        stack.activity(|stats| {
            let (_, mean, bypass_counts) = self.finish_mix(None, stats)?;
            let tokens = self.values.tokens;
            let hidden = stack.norm(
                &NonlinearRows::new(device, &mean, 0..tokens, stack.width)?,
                stack.width,
                divisor,
                gain,
                stats,
            )?;
            let mut counts = HostStorage::filled(device, tokens, 0, Phase::Forward)?;
            stack.sum_counts(&mut counts, hidden.buffers(device)?.1, stats)?;
            #[cfg(test)]
            if let Some(audit) = stack.audit.borrow_mut().as_mut() {
                let read_before = stats.transfers;
                let rows = stack.read(hidden.buffers(device)?.0, i32::MIN, stats)?;
                audit.record_downloads(read_before, stats.transfers);
                audit
                    .hidden
                    .extend(rows.chunks_exact(stack.width).map(<[i32]>::to_vec));
            }
            let mut mixing = self.update_clamps;
            for (count, &value) in mixing.iter_mut().zip(bypass_counts.iter()) {
                add(count, value)?;
            }
            Ok((
                Slab {
                    rows: Rows::Normalized(Box::new(hidden)),
                    tokens,
                    columns: stack.width,
                }
                .output(counts),
                mixing.into_counts(),
            ))
        })
    }
}

fn check_runs(runs: &[Run], sequences: usize, tokens: usize) -> Result<()> {
    let mut end = 0;
    let mut previous = None;
    for run in runs {
        if previous.is_some_and(|sequence| run.sequence <= sequence)
            || run.sequence >= sequences
            || run.rows.start != end
            || run.rows.end > tokens
            || run.rows.is_empty()
        {
            return Err(Error::Shape("Metal causal run order"));
        }
        end = run.rows.end;
        previous = Some(run.sequence);
    }
    if end != tokens || tokens == 0 {
        return Err(Error::Shape("Metal causal run extent"));
    }
    Ok(())
}

struct KdaState<'stack, 'device> {
    recurrence: kda::SequenceState<'device>,
    taps: kda::TapHistory<'stack>,
}

struct Kda<'stack, 'worker, 'device> {
    stack: &'stack Stack<'worker, 'device>,
    states: HostStorage<Option<KdaState<'stack, 'device>>>,
    heads: usize,
    width: usize,
    layer: Option<usize>,
    failed: bool,
}

impl<'stack, 'device> Kda<'stack, '_, 'device> {
    fn advance_inner(&mut self, runs: &[Run], batch: KdaBatch<'_>) -> Result<ResidentOutput> {
        let stack = self.stack;
        let device = stack.device();
        let hidden = Slab::input(batch.hidden)?;
        check_runs(runs, self.states.len(), hidden.tokens)?;
        let (_, (layer, taps)) = stack
            .taps
            .iter()
            .find(|(name, _)| *name == batch.tap_weights[0].name)
            .ok_or(Error::Projection("missing bound Metal convolution weights"))?;
        for weights in batch.tap_weights {
            stack.matrix(weights)?;
        }
        if self.layer.is_some_and(|previous| previous != *layer) {
            return Err(Error::Projection("Metal recurrent cache layer changed"));
        }
        self.layer = Some(*layer);
        let channels = self
            .heads
            .checked_mul(self.width)
            .ok_or(Error::Overflow("Metal stack KDA channels"))?;
        let output = stack.matrix(batch.output)?;
        let qkv = batch.qkv_weights.map(|w| stack.matrix(w));
        let [q, k, v] = qkv;
        let gates = batch.gate_weights.map(|w| stack.matrix(w));
        let [f_a, f_b, beta, g_a, g_b] = gates;
        let [q, k, v, f_a, f_b, beta, g_a, g_b] = [q?, k?, v?, f_a?, f_b?, beta?, g_a?, g_b?];
        stack.activity(|stats| {
            let [q_rows, k_rows, v_rows, f_a_rows, beta_rows, g_a_rows] = stack.project_many(
                hidden.view(device, 0..hidden.tokens)?,
                [q, k, v, f_a, beta, g_a],
                hidden.tokens,
                stats,
            )?;
            let f = stack.project(
                f_a_rows.rows.view(device, 0..hidden.tokens, f_a.rows)?,
                f_b,
                hidden.tokens,
                stats,
            )?;
            let gate = stack.project(
                g_a_rows.rows.view(device, 0..hidden.tokens, g_a.rows)?,
                g_b,
                hidden.tokens,
                stats,
            )?;
            let bias = device.upload_raw_rows(&[batch.bias], channels, 1, stats)?;
            let mut uploads = TransferCounts::default();
            let rates = nonlinear::Rates::upload(device, batch.a_log, &mut uploads);
            stats.transfers.uploads += uploads.uploads;
            stats.transfers.upload_bytes += uploads.upload_bytes;
            let rates = rates?;
            let buffer = Buffer::with_storage(device, extent(hidden.tokens, output.rows)?, false)?;
            let mut counts = HostStorage::filled(device, hidden.tokens, 0, Phase::Forward)?;
            for projection in [
                &q_rows, &k_rows, &v_rows, &f_a_rows, &beta_rows, &g_a_rows, &f, &gate,
            ] {
                for (count, value) in counts.iter_mut().zip(projection.check(device, stats)?) {
                    add(count, *value)?;
                }
            }

            for run in runs {
                let state = &mut self.states.data[run.sequence];
                if state.is_none() {
                    let cells = extent(channels, self.width)?;
                    let mut initial = HostStorage::new(device, cells, Phase::Setup)?;
                    initial.data.resize(cells, 0i64);
                    *state = Some(KdaState {
                        recurrence: stack.worker.sequence.state(
                            (run.sequence, *layer),
                            0,
                            self.width,
                            self.heads,
                            &initial,
                            stats,
                        )?,
                        taps: taps.history(run.sequence)?,
                    });
                }
                let state = state.as_mut().expect("prepared Metal KDA cache");
                let [q_tap, k_tap, v_tap] = [&q_rows, &k_rows, &v_rows].map(|projected| {
                    kda::TapRows::new(device, &projected.rows, run.rows.clone(), channels)
                });
                let tap_input = [q_tap?, k_tap?, v_tap?];
                let start = state.recurrence.position();
                let rows = run.rows.len();
                let ((ready, result), pending_taps) =
                    taps.stage(&mut state.taps, start, tap_input, stats, |tap, stats| {
                        let query = stack.worker.nonlinear.run(
                            device,
                            &NonlinearRows::from_taps(device, tap.branch(0)?)?,
                            self.width,
                            Stage::Query {
                                initial_channels: batch.initial_width,
                            },
                            stats,
                        )?;
                        let key = stack.worker.nonlinear.run(
                            device,
                            &NonlinearRows::from_taps(device, tap.branch(1)?)?,
                            self.width,
                            Stage::Unit,
                            stats,
                        )?;
                        let forget = stack.worker.nonlinear.run(
                            device,
                            &NonlinearRows::new(device, &f.rows, run.rows.clone(), channels)?,
                            self.width,
                            Stage::Forget {
                                beta: NonlinearRows::new(
                                    device,
                                    &beta_rows.rows,
                                    run.rows.clone(),
                                    self.heads,
                                )?,
                                bias: NonlinearRows::new(device, &bias, 0..1, channels)?,
                                rates: &rates,
                            },
                            stats,
                        )?;
                        let pending = stack.worker.sequence.advance_resident(
                            kda::ResidentSequenceRun {
                                state: &mut state.recurrence,
                                taps: tap,
                                key: &key,
                                query: &query,
                                forget: &forget,
                            },
                            stats,
                        )?;
                        let reads = stack.worker.transfer.unpack(
                            device,
                            &pending.reads,
                            rows,
                            channels,
                            stats,
                        )?;
                        let norm = stack.norm(
                            &NonlinearRows::new(device, &reads.rows, 0..rows, channels)?,
                            self.width,
                            batch.initial_width,
                            batch.gain,
                            stats,
                        )?;
                        let gated = stack.worker.nonlinear.run(
                            device,
                            &norm.activations()?,
                            channels,
                            Stage::Gated {
                                gate: NonlinearRows::new(
                                    device,
                                    &gate.rows,
                                    run.rows.clone(),
                                    channels,
                                )?,
                            },
                            stats,
                        )?;
                        let result = stack.project(gated.activations()?.0, output, rows, stats)?;
                        let counts = &mut counts[run.rows.clone()];
                        let taps_counts = stack.read(tap.clamps(), 0, stats)?;
                        for branch in taps_counts.chunks_exact(rows * channels) {
                            for (count, terms) in
                                counts.iter_mut().zip(branch.chunks_exact(channels))
                            {
                                for &term in terms {
                                    add(count, u64::from(term))?;
                                }
                            }
                        }
                        for projection in [&reads, &result] {
                            for (count, value) in
                                counts.iter_mut().zip(projection.check(device, stats)?)
                            {
                                add(count, *value)?;
                            }
                        }
                        for values in [&query, &key, &forget, &norm, &gated] {
                            stack.sum_counts(counts, values.buffers(device)?.1, stats)?;
                        }
                        Ok((pending.check(stats)?, result))
                    })?;
                stack.worker.copy_rows(
                    result.rows.view(device, 0..rows, output.rows)?,
                    &buffer,
                    run.rows.start * output.rows,
                    stats,
                )?;
                if let Some((meter, placement)) = &device.account {
                    meter.cancellation().check(Phase::Completion, *placement)?;
                }
                ready.publish();
                pending_taps.publish();
                #[cfg(test)]
                if let Some(audit) = stack.audit.borrow_mut().as_mut() {
                    let mut history =
                        HostStorage::filled(device, extent(channels, 9)?, 0, Phase::Forward)?;
                    let mut cells = HostStorage::filled(
                        device,
                        extent(channels, self.width)?,
                        0,
                        Phase::Forward,
                    )?;
                    let before = stats.transfers;
                    let position = state.recurrence.checkpoint(&mut cells, stats)?;
                    if taps.checkpoint(&state.taps, &mut history, stats)? != position {
                        return Err(Error::Projection("Metal audited causal bank positions"));
                    }
                    audit.record_downloads(before, stats.transfers);
                    audit
                        .recurrent
                        .entry(*layer)
                        .or_default()
                        .push(AuditRecurrent {
                            position,
                            history: history.to_vec(),
                            cells: cells.to_vec(),
                        });
                }
            }
            Ok(Slab::raw(
                RawRows::from_buffer(device, buffer, hidden.tokens, output.rows)?,
                hidden.tokens,
                output.rows,
            )
            .output(counts))
        })
    }
}

impl WarmKda for Kda<'_, '_, '_> {
    fn advance(&mut self, runs: &[Run], batch: KdaBatch<'_>) -> Result<ResidentOutput> {
        if self.failed {
            return Err(Error::Projection("discarded Metal recurrent cache"));
        }
        let result = self.advance_inner(runs, batch);
        self.failed = result.is_err();
        if let Ok(output) = &result {
            self.stack.stats.borrow_mut().linear_rows += output.saturations.len();
        }
        result
    }
}

fn extent(rows: usize, columns: usize) -> Result<usize> {
    rows.checked_mul(columns)
        .ok_or(Error::Overflow("Metal stack row extent"))
}

struct Sparse<'stack, 'worker, 'device> {
    stack: &'stack Stack<'worker, 'device>,
    states: HostStorage<(usize, Option<sparse::AttentionCache<'stack>>)>,
    shape: SparseShape,
    layer: Option<&'stack str>,
    failed: bool,
}

impl Sparse<'_, '_, '_> {
    fn advance_inner(
        &mut self,
        runs: &[Run],
        batch: SparseBatch<'_>,
        input: WarmInput<'_>,
    ) -> Result<ResidentOutput> {
        let stack = self.stack;
        let input = Slab::input(input)?;
        let device = stack.device();
        check_runs(runs, self.states.len(), input.tokens)?;
        let (name, parameters) = stack
            .sparse
            .iter()
            .find(|(name, _)| *name == batch.output.name)
            .ok_or(Error::Projection("missing bound Metal sparse weights"))?;
        if self.layer.is_some_and(|layer| layer != *name) {
            return Err(Error::Projection("Metal sparse cache layer changed"));
        }
        self.layer = Some(name);
        let shape = self.shape;
        let attention = sparse::AttentionShape::new(
            shape.heads,
            shape.key_width,
            shape.value_width,
            shape.initial_key_width,
        )?;
        let output = stack.matrix(batch.output)?;
        let [query, index_query] = batch.query.next else {
            return Err(Error::Shape("Metal sparse query projections"));
        };
        let [kv] = batch.key_value.next else {
            return Err(Error::Shape("Metal sparse key/value projections"));
        };
        let [query, index_query, kv] = [
            stack.matrix(*query)?,
            stack.matrix(*index_query)?,
            stack.matrix(*kv)?,
        ];
        let mut execution = sparse::AttentionExecution::default();
        let result = stack.activity(|stats| {
            let [gate_weights, index_weights] = batch.index_branches;
            let [query_latent, kv_latent, ik, gates, weights] = stack.project_many(
                input.view(device, 0..input.tokens)?,
                [
                    stack.matrix(batch.query.projection)?,
                    stack.matrix(batch.key_value.projection)?,
                    stack.matrix(batch.index_key)?,
                    stack.matrix(gate_weights)?,
                    stack.matrix(index_weights)?,
                ],
                input.tokens,
                stats,
            )?;
            let q_width = batch.query.projection.rows;
            let kv_width = batch.key_value.projection.rows;
            let query_norm = stack.norm(
                &NonlinearRows::new(device, &query_latent.rows, 0..input.tokens, q_width)?,
                q_width,
                batch.query.divisor,
                batch.query.gain,
                stats,
            )?;
            let kv_norm = stack.norm(
                &NonlinearRows::new(device, &kv_latent.rows, 0..input.tokens, kv_width)?,
                kv_width,
                batch.key_value.divisor,
                batch.key_value.gain,
                stats,
            )?;
            let [q, iq] = stack.project_many(
                query_norm.activations()?.0,
                [query, index_query],
                input.tokens,
                stats,
            )?;
            let values = stack.project(kv_norm.activations()?.0, kv, input.tokens, stats)?;
            let mut rows = HostStorage::filled(device, input.tokens, 0, Phase::Forward)?;
            for projection in [
                &query_latent,
                &kv_latent,
                &q,
                &iq,
                &values,
                &ik,
                &gates,
                &weights,
            ] {
                for (sum, &clamps) in rows.iter_mut().zip(projection.check(device, stats)?) {
                    add(sum, clamps)?;
                }
            }
            for norm in [&query_norm, &kv_norm] {
                stack.sum_counts(&mut rows, norm.buffers(device)?.1, stats)?;
            }
            let out = Buffer::with_storage(device, extent(input.tokens, output.rows)?, false)?;
            let mut counts = HostStorage::filled(device, runs.len(), 0, Phase::Forward)?;
            for (run, count) in runs.iter().zip(counts.iter_mut()) {
                let (capacity, cache) = &mut self.states.data[run.sequence];
                if cache.is_none() {
                    let index = stack
                        .worker
                        .index
                        .prepare(*capacity, parameters.view(device, shape)?)?;
                    *cache = Some(stack.worker.attention.prepare(index, attention, output)?);
                }
                let cache = cache.as_mut().expect("prepared Metal attention cache");
                for row in run.rows.clone() {
                    let [key, gate, iq, weight, q, values] = [
                        (&ik, shape.index_width),
                        (&gates, shape.index_width),
                        (&iq, index_query.rows),
                        (&weights, shape.index_heads),
                        (&q, query.rows),
                        (&values, kv.rows),
                    ]
                    .map(|(data, width)| {
                        sparse::SparseRows::new(device, &data.rows, row..row + 1, width)
                    });
                    let slab = sparse::Slab {
                        keys: key?,
                        gates: gate?,
                        query: iq?,
                        weights: weight?,
                    };
                    let pos = cache.visible();
                    let pending =
                        cache.stage(pos..pos + 1, &slab, &q?, &values?, &mut execution)?;
                    add(count, rows[row])?;
                    add(count, pending.stack_counts(&stack.worker.transfer, stats)?)?;
                    let output_view = pending.output().projected.view(device, 0..1)?;
                    stack
                        .worker
                        .copy_rows(output_view.0, &out, row * output.rows, stats)?;
                    let (_output, _selection) = pending.commit()?;
                    #[cfg(test)]
                    if let Some(audit) = stack.audit.borrow_mut().as_mut() {
                        let (positions, count) = _selection.positions(device)?;
                        let before = stats.transfers;
                        let data = stack.read(positions, u32::MAX, stats)?;
                        audit.record_downloads(before, stats.transfers);
                        audit
                            .sparse_positions
                            .entry((*name).to_owned())
                            .or_default()
                            .push(data[..count].to_vec());
                    }
                }
            }
            Ok(Slab::raw(
                RawRows::from_buffer(device, out, input.tokens, output.rows)?,
                input.tokens,
                output.rows,
            )
            .output(counts))
        });
        stack.record(execution.index, false);
        stack.record(execution.attention, false);
        result
    }
}

impl WarmSparse for Sparse<'_, '_, '_> {
    fn advance(
        &mut self,
        runs: &[Run],
        batch: SparseBatch<'_>,
        input: WarmInput<'_>,
    ) -> Result<ResidentOutput> {
        if self.failed {
            return Err(Error::Projection("discarded Metal sparse cache"));
        }
        let rows = Slab::input(input)?.tokens;
        let result = self.advance_inner(runs, batch, input);
        self.failed = result.is_err();
        if result.is_ok() {
            self.stack.stats.borrow_mut().sparse_rows += rows;
        }
        result
    }
}

impl Stack<'_, '_> {
    fn feed_forward(
        &self,
        input: WarmInput<'_>,
        base: [ProjectionWeights<'_>; 3],
        route: Option<RoutedBlock<'_>>,
        histogram: bool,
    ) -> Result<RoutedOutput> {
        let input = Slab::input(input)?;
        let device = self.device();
        for weights in base {
            self.matrix(weights)?;
        }
        let mut router_stats = router::Execution::default();
        let mut block_stats = router::BlockExecution::default();
        let result = self.activity(|stats| {
            let weights = router::BlockWeights::prepare(
                device,
                base,
                route.as_ref().map(|route| route.slots),
                &mut stats.transfers,
            )?;
            let (columns, group) = weights.grouping();
            if columns != input.columns {
                return Err(Error::Shape("Metal expert input width"));
            }
            let packed = device.pack_resident(
                input.view(device, 0..input.tokens)?,
                columns,
                group,
                stats,
            )?;
            let plan = route
                .as_ref()
                .map(|route| {
                    self.worker.router.run(
                        &packed,
                        0..input.tokens,
                        self.matrix(route.router)?,
                        route.correction_bias,
                        route.slots,
                        &mut router_stats,
                    )
                })
                .transpose()?;
            let runtime_input = plan.as_ref().map_or_else(
                || router::BlockInput::Dense(&packed, 0..input.tokens),
                router::BlockInput::Routed,
            );
            let mut scratch = self.block.scratch(&weights, input.tokens, false)?;
            let block = self.block.run(
                runtime_input,
                &weights,
                &mut scratch,
                router::ExpertTiles::Grouped,
                &mut block_stats,
            )?;
            let result = block.activations(device, &self.worker.transfer, stats)?;
            let summary = self.read(block.counts(), [[0; 4]; 3], stats)?;
            let checks = result.check(device, stats)?;
            let mut counts = HostStorage::filled(device, input.tokens, 0, Phase::Forward)?;
            for ((count, groups), &final_flags) in
                counts.iter_mut().zip(summary.iter().copied()).zip(checks)
            {
                if final_flags
                    != if plan.is_some() {
                        groups[2][0]
                    } else {
                        groups[0][3]
                    }
                {
                    return Err(Error::Projection("Metal expert block clamp count mismatch"));
                }
                for value in groups.into_iter().flatten() {
                    add(count, value)?;
                }
            }
            if let Some(plan) = &plan {
                for (count, value) in counts
                    .iter_mut()
                    .zip(self.read(plan.saturations(), 0, stats)?.iter().copied())
                {
                    add(count, u64::from(value))?;
                }
            }
            let histogram = match (histogram, route.as_ref(), plan.as_ref()) {
                (true, Some(route), Some(plan)) => {
                    let mut histogram =
                        HostStorage::filled(device, route.slots.len(), 0, Phase::Forward)?;
                    let assignments = self.read(plan.assignments(), [u32::MAX; 5], stats)?;
                    let started = Instant::now();
                    for assignment in assignments.iter() {
                        let slot = histogram
                            .get_mut(assignment[0] as usize)
                            .ok_or(Error::Projection("Metal routing histogram slot"))?;
                        add(slot, 1)?;
                    }
                    self.host_stage(HostStage::Routing, started.elapsed());
                    histogram.into_counts()
                }
                _ => ResidentCounts::default(),
            };
            let output = Slab::raw(result.rows, input.tokens, base[2].rows).output(counts);
            Ok(RoutedOutput { output, histogram })
        });
        self.record(router_stats.stats, false);
        self.record(block_stats.stats, false);
        self.record(block_stats.pair.stats, false);
        if result.is_ok() {
            let mut stats = self.stats.borrow_mut();
            if route.is_some() {
                stats.routed_rows += input.tokens;
            } else {
                stats.dense_rows += input.tokens;
            }
        }
        result
    }

    fn resident_head(
        &self,
        weights: ProjectionWeights<'_>,
        selection: &[HeadSelection<'_>],
        targets: &[u32],
    ) -> Result<Vec<(u64, u64)>> {
        let device = self.device();
        let view = self.matrix(weights)?;
        device.check_full_head(view)?;
        let tokens = targets.len();
        if tokens == 0 {
            return Ok(Vec::new());
        }
        let selected = selection.iter().try_fold(0usize, |total, group| {
            total
                .checked_add(group.indices.len())
                .ok_or(Error::Overflow("Metal head selection"))
        })?;
        if selected != tokens || selection.iter().any(|group| group.indices.is_empty()) {
            return Err(Error::Shape("Metal resident head selection"));
        }
        let result = self.activity(|stats| {
            let cells = extent(tokens, weights.columns)?;
            let buffer = Buffer::with_storage(device, cells, false)?;
            let mut row = 0;
            for group in selection {
                let slab = Slab::resident(group.storage)?;
                if slab.columns != weights.columns {
                    return Err(Error::Shape("Metal head input width"));
                }
                for range in group.indices.chunk_by(|a, b| a.checked_add(1) == Some(*b)) {
                    let start = range[0] as usize;
                    self.worker.copy_rows(
                        slab.view(device, start..start + range.len())?,
                        &buffer,
                        row * weights.columns,
                        stats,
                    )?;
                    row += range.len();
                }
            }
            let raw = RawRows::from_buffer(device, buffer, tokens, weights.columns)?;
            let packed = device.pack_resident(
                raw.view(device, 0..tokens, weights.columns)?,
                weights.columns,
                weights.group_width(),
                stats,
            )?;
            #[cfg(test)]
            let fail = self.fail_head_after.get().is_some_and(|remaining| {
                if remaining == 0 {
                    true
                } else {
                    self.fail_head_after.set(Some(remaining - 1));
                    false
                }
            });
            #[cfg(test)]
            if fail {
                self.fail_head_after.set(None);
                device.fail_next_completion.set(true);
            }
            let mode = head::Mode::Loss;
            #[cfg(test)]
            let mode = if self.audit.borrow().is_some() {
                head::Mode::Audit
            } else {
                mode
            };
            #[cfg(test)]
            if self.cancel_at_head.replace(false) {
                device.account.as_ref().unwrap().0.cancellation().cancel();
            }
            let reduced = device.reduce_head(view, &packed, targets, mode, stats);
            #[cfg(test)]
            if fail {
                device.fail_next_completion.set(false);
            }
            let reduced = reduced?;
            #[cfg(test)]
            if let Some((logits, masses)) = reduced.audit
                && let Some(audit) = self.audit.borrow_mut().as_mut()
            {
                audit.transfers.readbacks += 2;
                audit.transfers.readback_bytes +=
                    size_of_val(logits.as_slice()) + size_of_val(masses.as_slice());
                for (((logits, masses), result), &target) in logits
                    .chunks_exact(weights.rows)
                    .zip(masses.chunks_exact(weights.rows))
                    .zip(&reduced.reductions)
                    .zip(targets)
                {
                    audit.head.push(AuditHead {
                        target,
                        max: result.peak.max,
                        target_logit: result.peak.target,
                        denominator: result
                            .mass_sum
                            .ok_or(Error::Projection("missing audited Metal head mass"))?,
                        logits: logits.to_vec(),
                        masses: masses.to_vec(),
                    });
                }
            }
            let started = Instant::now();
            let results = reduced
                .reductions
                .into_iter()
                .map(|value| {
                    let loss = HeadLoss::from_reduction(value)?;
                    Ok((loss.loss, loss.peak.clamps))
                })
                .collect::<Result<Vec<_>>>();
            self.host_stage(HostStage::HeadLog, started.elapsed());
            results
        });
        if result.is_ok() {
            self.stats.borrow_mut().head_rows += tokens;
        }
        result
    }

    #[cfg(test)]
    pub(crate) fn measure_capacity<T>(&self, run: impl FnOnce() -> T) -> (T, Amounts) {
        let device = self.device();
        let meter = &device.account.as_ref().expect("metered Metal stack").0;
        let baseline = meter.usage().held;
        assert!(device.linear_peak.replace(Some(baseline)).is_none());
        let result = run();
        let peak = device
            .linear_peak
            .take()
            .expect("Metal capacity measurement");
        let delta = LINEAR_CAPACITY
            .into_iter()
            .fold(Amounts::default(), |capacity, kind| {
                capacity.with(kind, peak.get(kind) - baseline.get(kind))
            });
        (result, delta)
    }

    #[cfg(test)]
    pub(crate) fn start_audit(&self) {
        *self.audit.borrow_mut() = Some(Audit::default());
    }

    #[cfg(test)]
    pub(crate) fn take_audit(&self) -> Audit {
        self.audit.take().expect("started Metal stack audit")
    }

    #[cfg(test)]
    pub(crate) fn cancel_at_head(&self) {
        self.cancel_at_head.set(true);
    }

    #[cfg(test)]
    pub(crate) fn fail_head_after(&self, completed: usize) {
        self.fail_head_after.set(Some(completed));
    }
}

impl WarmRoutedBlock for Stack<'_, '_> {
    fn run(
        &self,
        input: WarmInput<'_>,
        block: RoutedBlock<'_>,
        histogram: bool,
    ) -> Result<RoutedOutput> {
        self.feed_forward(input, block.shared, Some(block), histogram)
    }
}

impl WarmBody for Stack<'_, '_> {
    fn streams(&self, input: Vec<Vec<i32>>) -> Result<Box<dyn WarmStreams + '_>> {
        let tokens = input.len();
        let columns = extent(self.width, STREAMS)?;
        let update_clamps = HostStorage::filled(self.device(), tokens, 0, Phase::Forward)?;
        let raw = self.activity(|stats| self.upload(&input, columns, stats))?;
        Ok(Box::new(Streams {
            stack: self,
            values: Slab::raw(raw, tokens, columns),
            coefficients: None,
            prefix: 0,
            update_clamps,
            #[cfg(test)]
            audit_mix: None,
        }))
    }

    fn routed_block(&self) -> Option<&dyn WarmRoutedBlock> {
        Some(self)
    }

    fn moe_router(
        &self,
        _: ProjectionWeights<'_>,
        _: WarmInput<'_>,
    ) -> Result<Vec<ProjectionOutput>> {
        Err(Error::Projection(
            "Metal stack requires resident routing and dispatch",
        ))
    }

    fn moe_experts(
        &self,
        _: WarmInput<'_>,
        _: &[ExpertBatch<'_>],
        _: [ProjectionWeights<'_>; 3],
    ) -> Result<ResidentOutput> {
        Err(Error::Projection(
            "Metal stack requires resident routing and dispatch",
        ))
    }

    fn swiglu_resident(
        &self,
        weights: [ProjectionWeights<'_>; 3],
        input: WarmInput<'_>,
    ) -> Result<ResidentOutput> {
        self.feed_forward(input, weights, None, false)
            .map(|result| result.output)
    }

    fn sparse_layer(
        &self,
        sequence_lengths: &[usize],
        shape: SparseShape,
    ) -> Result<Box<dyn WarmSparse + '_>> {
        let mut states = HostStorage::new(self.device(), sequence_lengths.len(), Phase::Forward)?;
        states
            .data
            .extend(sequence_lengths.iter().map(|&len| (len, None)));
        Ok(Box::new(Sparse {
            stack: self,
            states,
            shape,
            layer: None,
            failed: false,
        }))
    }

    fn kda_layer(
        &self,
        sequences: usize,
        heads: usize,
        width: usize,
    ) -> Result<Box<dyn WarmKda + '_>> {
        let mut states = HostStorage::new(self.device(), sequences, Phase::Forward)?;
        states.data.resize_with(sequences, || None);
        Ok(Box::new(Kda {
            stack: self,
            states,
            heads,
            width,
            layer: None,
            failed: false,
        }))
    }

    fn head_loss(
        &self,
        weights: ProjectionWeights<'_>,
        selection: &[HeadSelection<'_>],
        targets: &[u32],
    ) -> Result<Vec<(u64, u64)>> {
        self.resident_head(weights, selection, targets)
    }

    fn supports_logit_spill(&self) -> bool {
        true
    }

    fn logit_row(
        &self,
        weights: ProjectionWeights<'_>,
        storage: &dyn Any,
        index: u32,
    ) -> Result<Box<dyn WarmLogitRow + '_>> {
        let slab = Slab::resident(storage)?;
        let index = index as usize;
        if index >= slab.tokens || slab.columns != weights.columns {
            return Err(Error::Shape("Metal file-backed hidden row"));
        }
        let device = self.device();
        let view = self.matrix(weights)?;
        device.check_full_head(view)?;
        self.activity(|stats| {
            let source = slab.view(device, index..index + 1)?;
            let staging;
            let source = if source.elements != (0..source.buffer.len) {
                staging = Buffer::with_storage(device, weights.columns, false)?;
                self.worker.copy_rows(source, &staging, 0, stats)?;
                RawView {
                    buffer: &staging,
                    elements: 0..weights.columns,
                }
            } else {
                source
            };
            let packed =
                device.pack_resident(source, weights.columns, weights.group_width(), stats)?;
            Ok(Box::new(LogitRow {
                stack: self,
                weights: view,
                packed,
                next: Cell::new(0),
            }) as Box<dyn WarmLogitRow>)
        })
    }

    fn readback(&self, _: &dyn Any) -> Result<Vec<Vec<i32>>> {
        Err(Error::Projection(
            "strict Metal stack cannot materialize host body rows",
        ))
    }

    fn depthwise_silu(
        &self,
        _: ProjectionWeights<'_>,
        _: &[Vec<[i32; 4]>],
    ) -> Result<Vec<ProjectionOutput>> {
        Err(Error::Projection(
            "Metal stack requires resident convolution histories",
        ))
    }
}
