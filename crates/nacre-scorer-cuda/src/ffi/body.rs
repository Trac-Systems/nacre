use std::{cell::RefCell, collections::BTreeMap, ops::Range, rc::Rc, sync::OnceLock};

use cudarc::driver::CudaModule;

use super::*;

mod experts;
pub(crate) use experts::BoundExperts;
pub(crate) use experts::{ExpertFault, local_expert_meter};
mod router;
mod scratch;
mod sparse;
pub(super) use router::RouteSubmission;
use scratch::Buffer;
pub(super) use scratch::Scratch;
pub use sparse::SPARSE_KERNEL_NAMES;
pub(crate) use sparse::{SparseInputs, SparseState};
#[cfg(test)]
pub(crate) use tests::{
    authenticated_projection_slice, expert_projection_oracle,
    recurrence::{
        LayerTrace, ProjectionLaunch, check_full_linear_snapshots, layer_intervals, trace_enabled,
        trace_layer,
    },
    with_projection_store,
};

const BLOCK: u32 = 128;
const SIGMOID_LEN: usize = 32 * nacre_scorer::A as usize + 1;
const EXP_WORDS: usize = 1 + nacre_scorer::nonlinear::EXP_C.len();
pub(crate) const BODY_TABLE_BYTES: usize =
    SIGMOID_LEN * size_of::<u32>() + EXP_WORDS * size_of::<i64>();

pub(super) struct Tables {
    sigmoids: CudaSlice<u32>,
    exponential: CudaSlice<i64>,
}

fn sigmoid_table() -> Result<&'static [u32]> {
    static TABLE: OnceLock<Vec<u32>> = OnceLock::new();
    if let Some(table) = TABLE.get() {
        return Ok(table);
    }
    let mut table = buffer(SIGMOID_LEN)?;
    for delta in 0..SIGMOID_LEN as i32 {
        table.push(nacre_scorer::nonlinear::sig_a(delta)?);
    }
    let _ = TABLE.set(table);
    Ok(TABLE.get().unwrap())
}

#[derive(Clone, Copy)]
pub(crate) enum BodyKernel {
    Norms,
    Gates,
    Activations,
    Mixing,
    Packing,
    Projection,
    Depthwise,
    Recurrent,
    SparseAppend,
    SparseCompress,
    SparseScore,
    SparseSelect,
    SparseAttend,
    SparseCountRuns,
    SwigluPack,
    RoutedExperts,
}

#[derive(Clone, Copy)]
enum TimedKernel {
    Body(BodyKernel),
    Pack,
    TapPack,
}

impl From<BodyKernel> for TimedKernel {
    fn from(stage: BodyKernel) -> Self {
        Self::Body(stage)
    }
}

struct Timing {
    available: Option<Vec<CopyInterval>>,
    recorded: Vec<(TimedKernel, CopyInterval)>,
}

impl Timing {
    fn start(&mut self, stream: &CudaStream) -> Result<Option<CopyInterval>> {
        let Some(available) = &mut self.available else {
            return Ok(None);
        };
        let interval = match available.pop() {
            Some(interval) => interval,
            None => CopyInterval::new(stream)?,
        };
        driver("CUDA body timing start", interval.start.record(stream))?;
        Ok(Some(interval))
    }

    fn finish(
        &mut self,
        stream: &CudaStream,
        stage: TimedKernel,
        interval: Option<CopyInterval>,
    ) -> Result<()> {
        if let Some(interval) = interval {
            driver("CUDA body timing end", interval.end.record(stream))?;
            self.recorded.push((stage, interval));
        }
        Ok(())
    }
}

pub const BODY_KERNEL_NAMES: [&str; 16] = [
    "norms",
    "gates",
    "activations",
    "stream_mixing",
    "activation_quantization_and_packing",
    "projection",
    "depthwise",
    "recurrent_state",
    SPARSE_KERNEL_NAMES[0],
    SPARSE_KERNEL_NAMES[1],
    SPARSE_KERNEL_NAMES[2],
    SPARSE_KERNEL_NAMES[3],
    SPARSE_KERNEL_NAMES[4],
    SPARSE_KERNEL_NAMES[5],
    "swiglu_pack",
    "routed_experts",
];

#[derive(Clone)]
pub(super) struct Kernels {
    norm: CudaFunction,
    activate: CudaFunction,
    swiglu_pack: CudaFunction,
    convolve_qkv: CudaFunction,
    kda_norm: CudaFunction,
    kda_gates: CudaFunction,
    kda_pack: CudaFunction,
    kda_read: CudaFunction,
    count: CudaFunction,
    expert_accumulate: CudaFunction,
    grouped: Option<experts::GroupedKernels>,
    resident_experts: Option<experts::ResidentKernels>,
    expert_finish: CudaFunction,
    mix_coeff: CudaFunction,
    mix_apply: CudaFunction,
    sparse: sparse::Kernels,
    #[cfg_attr(
        not(test),
        allow(
            dead_code,
            reason = "The expert consumer will activate resident routing"
        )
    )]
    router: router::Kernels,
    #[cfg(test)]
    probe: CudaFunction,
}

impl Kernels {
    pub(super) fn load(module: &Arc<CudaModule>, mma: bool) -> Result<Self> {
        Ok(Self {
            norm: module.load_function("body_norm")?,
            activate: module.load_function("body_activate")?,
            swiglu_pack: module.load_function("body_swiglu_pack")?,
            convolve_qkv: module.load_function("body_convolve_qkv")?,
            kda_norm: module.load_function("body_kda_norm")?,
            kda_gates: module.load_function("body_kda_gates")?,
            kda_pack: module.load_function("body_kda_pack")?,
            kda_read: module.load_function("body_kda_read")?,
            count: module.load_function("body_count")?,
            expert_accumulate: module.load_function("body_expert_accumulate")?,
            grouped: mma
                .then(|| experts::GroupedKernels::load(module))
                .transpose()?,
            resident_experts: mma
                .then(|| experts::ResidentKernels::load(module))
                .transpose()?,
            expert_finish: module.load_function("body_expert_finish")?,
            mix_coeff: module.load_function("body_mix_coeff")?,
            mix_apply: module.load_function("body_mix_apply")?,
            sparse: sparse::Kernels::load(module)?,
            router: router::Kernels::load(module)?,
            #[cfg(test)]
            probe: module.load_function("body_nonlinear_probe")?,
        })
    }
}

#[derive(Default)]
pub(crate) struct Staging {
    upload_i32: Vec<Vec<i32>>,
    upload_u32: Vec<Vec<u32>>,
    pub(super) head_indices: Vec<u32>,
    upload_i64: Vec<Vec<i64>>,
    upload_u64: Vec<Vec<u64>>,
    pub(crate) values: Vec<Vec<i32>>,
    pub(crate) wide: Vec<Vec<i64>>,
    pub(crate) counts: Vec<u64>,
    state: Option<ResidentState>,
    sparse: Option<sparse::Storage>,
    mixing: Option<Arc<ResidentMixing>>,
    expert_weights: Option<Arc<BoundExperts>>,
    pub(crate) expert_histogram: Vec<u32>,
    expert_audit: experts::ExpertAudit,
    expert_work: Option<experts::ExpertRun>,
    #[cfg(test)]
    packed_probe: Vec<Vec<u32>>,
    #[cfg(test)]
    layer_trace: Vec<tests::recurrence::TraceEntry>,
}

pub(crate) struct ResidentMixing {
    pub(crate) host: [Vec<i32>; 3],
    pub(crate) device: [CudaSlice<i32>; 3],
}

impl Staging {
    pub(super) fn head_selection(head_indices: Vec<u32>) -> Self {
        Self {
            head_indices,
            ..Default::default()
        }
    }
}

pub(crate) struct Rows {
    pub(super) values: Buffer<i32>,
    pub(crate) rows: usize,
    pub(crate) width: usize,
    uploaded: bool,
    packed: Option<RefCell<BTreeMap<usize, Rc<BodyPackedRows>>>>,
}

pub(super) type HeadBuffer = Buffer<i32>;

#[derive(Clone)]
pub(crate) struct HeadRows {
    pub(super) values: Arc<Buffer<i32>>,
    pub(crate) rows: usize,
    pub(crate) width: usize,
}

struct ProjectedRows {
    rows: Rows,
    flags: Buffer<u8>,
}

struct BodyPackedRows {
    codes: Buffer<u32>,
    scales: Buffer<u32>,
}

impl Rows {
    pub(crate) fn into_head(self) -> HeadRows {
        HeadRows {
            values: Arc::new(self.values),
            rows: self.rows,
            width: self.width,
        }
    }

    // The collapsed hidden slab fans out across submissions on one stream.
    pub(crate) fn share_packing(mut self) -> Self {
        self.packed = Some(RefCell::default());
        self
    }
}

pub(crate) struct Coefficients(Buffer<i64>);

pub(crate) enum Norm<'a> {
    Rms {
        gain: Option<&'a CudaSlice<i32>>,
        divisor: usize,
    },
    Gather {
        width: usize,
        divisor: usize,
    },
    Centered {
        gain: &'a CudaSlice<i32>,
        bias: &'a CudaSlice<i32>,
        width: usize,
    },
    Gated {
        gain: &'a CudaSlice<i32>,
        gate: &'a Rows,
        groups: usize,
        divisor: usize,
    },
}

#[derive(Clone, Copy)]
pub(crate) struct Layer<'a> {
    pub(crate) projection: Projection<'a>,
    pub(crate) group: usize,
}

pub(crate) struct RoutedExpert<'a> {
    pub(crate) layers: [Layer<'a>; 3],
    pub(crate) rows: &'a [(usize, u32)],
}

pub(crate) struct Body<'a> {
    stream: &'a Arc<CudaStream>,
    stats: &'a mut TransferCounts,
    host: &'a mut Staging,
    table: &'a CudaSlice<u32>,
    tables: &'a Tables,
    kernels: &'a Kernels,
    activation: &'a activation::Kernels,
    packing: &'a mut activation::PackWork,
    tap_packing: &'a mut activation::PackWork,
    depthwise: &'a CudaFunction,
    recurrent: &'a CudaFunction,
    dp4a: &'a CudaFunction,
    mma: &'a Option<MmaKernels>,
    scratch: &'a Scratch,
    counters: Buffer<u64>,
    count_rows: Range<usize>,
    read_counts: usize,
    launches: &'a mut usize,
    sparse_launches: &'a mut [usize; SPARSE_KERNEL_NAMES.len()],
    timing: &'a mut Timing,
}

impl Device {
    pub(crate) fn upload_mixing(&mut self, host: [Vec<i32>; 3]) -> Result<Arc<ResidentMixing>> {
        self.transfers.ready()?;
        let [scale, base, gain] = host.each_ref();
        let stream = &self.stream;
        let device = [
            write_buffer(stream, scale.len())?,
            write_buffer(stream, base.len())?,
            write_buffer(stream, gain.len())?,
        ];
        let mut staging = self.transfers.submit(
            HostStaging {
                body: Staging {
                    mixing: Some(Arc::new(ResidentMixing { host, device })),
                    ..Default::default()
                },
                ..Default::default()
            },
            |staging| {
                let mixing = Arc::get_mut(staging.body.mixing.as_mut().unwrap()).unwrap();
                for (src, dst) in mixing.host.iter().zip(&mut mixing.device) {
                    self.counts
                        .upload(stream, "CUDA mixing parameter upload", src, dst)?;
                }
                Ok(())
            },
        )?;
        Ok(staging.body.mixing.take().unwrap())
    }

    pub(crate) fn prepare_body_tables(&mut self) -> Result<()> {
        use nacre_scorer::nonlinear::{EXP_C, LN2};
        self.transfers.ready()?;
        if self.body_tables.is_some() {
            return Ok(());
        }
        let host_sigmoids = sigmoid_table()?;
        let host_exp = [LN2].into_iter().chain(EXP_C).map(|v| v as i64).collect();
        let stream = &self.stream;
        let mut sigmoids = write_buffer(stream, SIGMOID_LEN)?;
        let mut exponential = write_buffer(stream, EXP_WORDS)?;
        self.transfers.submit(
            HostStaging {
                body: Staging {
                    upload_i64: vec![host_exp],
                    ..Default::default()
                },
                ..Default::default()
            },
            |host| {
                self.counts.upload(
                    stream,
                    "CUDA body sigmoid table",
                    host_sigmoids,
                    &mut sigmoids,
                )?;
                self.counts.upload(
                    stream,
                    "CUDA body exponential coefficients",
                    &host.body.upload_i64[0],
                    &mut exponential,
                )
            },
        )?;
        self.body_tables = Some(Arc::new(Tables {
            sigmoids,
            exponential,
        }));
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn fail_next_body_wait(&mut self) {
        self.transfers.waiter().failures = 1;
    }

    pub(crate) fn body<T>(
        &mut self,
        rows: usize,
        run: impl FnOnce(&mut Body<'_>) -> Result<T>,
    ) -> Result<(T, Staging)> {
        self.body_with_staging(rows, Staging::default(), run)
    }

    pub(crate) fn body_mixing<T>(
        &mut self,
        rows: usize,
        mixing: Option<&Arc<ResidentMixing>>,
        run: impl FnOnce(&mut Body<'_>) -> Result<T>,
    ) -> Result<(T, Staging)> {
        // Keep the shared input buffers alive if completion fails and the
        // submission is quarantined.
        let staging = Staging {
            mixing: mixing.cloned(),
            ..Default::default()
        };
        self.body_with_staging(rows, staging, run)
    }

    fn body_with_staging<T>(
        &mut self,
        rows: usize,
        staging: Staging,
        run: impl FnOnce(&mut Body<'_>) -> Result<T>,
    ) -> Result<(T, Staging)> {
        self.transfers.ready()?;
        if !(1..=LAUNCH_TOKENS).contains(&rows) {
            return Err(Error::Projection("CUDA body batch size").into());
        }
        let table = self.body_head_table()?;
        self.prepare_body_tables()?;
        let tables = self.body_tables.as_ref().unwrap();
        let mut result = None;
        let mut timing = Timing {
            available: self
                .host_conversion
                .is_some()
                .then(|| std::mem::take(&mut self.body_timing_events)),
            recorded: Vec::new(),
        };
        let mut packing = activation::PackWork::default();
        let mut tap_packing = activation::PackWork::default();
        let recurrent = staging.state.is_some();
        let count_words = rows + usize::from(recurrent);
        let completion = staging
            .expert_work
            .is_some()
            .then_some(transfer::Completion {
                issue: |host: &mut HostStaging| {
                    host.body
                        .expert_work
                        .as_ref()
                        .unwrap()
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .issue_wait()
                },
                finish: |host: &mut HostStaging, completed| {
                    host.body
                        .expert_work
                        .as_ref()
                        .unwrap()
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .complete(completed)
                },
            });
        let host = self.transfers.submit_with_completion(
            HostStaging {
                _matrices: self.shared_matrices.clone(),
                _head_table: Some(table.clone()),
                _body_tables: Some(tables.clone()),
                body: staging,
                ..Default::default()
            },
            completion,
            |host| {
                let mut body = Body {
                    stream: &self.stream,
                    stats: &mut self.counts,
                    host: &mut host.body,
                    table: &table,
                    tables,
                    kernels: &self.body_kernels,
                    activation: &self.activation_kernels,
                    packing: &mut packing,
                    tap_packing: &mut tap_packing,
                    depthwise: &self.depthwise,
                    recurrent: &self.kda_kernel,
                    dp4a: &self.dp4a,
                    mma: &self.mma,
                    scratch: &self.body_scratch,
                    counters: self.body_scratch.counts.zeros(&self.stream, count_words)?,
                    count_rows: 0..rows,
                    read_counts: count_words,
                    launches: &mut self.body_launches,
                    sparse_launches: &mut self.sparse_launches,
                    timing: &mut timing,
                };
                result = Some(run(&mut body)?);
                body.host.counts.resize(body.read_counts, 0);
                body.stats.download(
                    body.stream,
                    "CUDA body saturation download",
                    &body.counters.slice(..body.read_counts),
                    &mut body.host.counts,
                )
            },
        );
        let (mut pack, mut taps) = (crate::StageStats::default(), crate::StageStats::default());
        packing.record(&mut pack)?;
        tap_packing.record(&mut taps)?;
        self.body_launches += pack.activation_gathers;
        let mut host = match host {
            Ok(host) => host,
            Err(error) => {
                self.pack_stats += pack;
                self.depthwise_pack_stats += taps;
                return Err(error);
            }
        };
        for (stage, events) in timing.recorded {
            let time = event_duration(&events.start, &events.end)?;
            pack.kernel_time += time;
            let stage = match stage {
                TimedKernel::Body(stage) => stage,
                TimedKernel::Pack => {
                    pack.activation_pack_time += time;
                    BodyKernel::Packing
                }
                TimedKernel::TapPack => {
                    taps.activation_pack_time += time;
                    BodyKernel::Packing
                }
            };
            #[cfg(test)]
            tests::recurrence::record_layer_interval(stage, time);
            self.body_kernel_times[stage as usize] += time;
            if matches!(stage, BodyKernel::Recurrent) {
                self.kda_traffic.kernel_time += time;
            }
            timing.available.as_mut().unwrap().push(events);
        }
        if let Some(available) = timing.available {
            self.body_timing_events = available;
        }
        self.pack_stats += pack;
        self.depthwise_pack_stats += taps;
        // The extra recurrence status word is copied with the per-row
        // counts after the output projection, under the same transfer guard.
        let status = if recurrent {
            host.body.counts.pop().expect("CUDA recurrence status word")
        } else {
            0
        };
        match status {
            0 => (),
            status if status & 1 != 0 => {
                // Device evidence alone is a local failure; the CPU path decides.
                return Err(Error::Projection("CUDA KDA recurrence overflow").into());
            }
            _ => return Err(Error::Projection("invalid CUDA KDA read").into()),
        }
        #[cfg(test)]
        tests::recurrence::publish_trace(&mut host.body.layer_trace);
        Ok((result.expect("completed CUDA body submission"), host.body))
    }

    pub(crate) fn take_body_kernel_times(&mut self) -> [Duration; BODY_KERNEL_NAMES.len()] {
        std::mem::take(&mut self.body_kernel_times)
    }

    pub(super) fn body_submission_stats(
        &mut self,
        submission_waits: usize,
        submission_wait_time: Duration,
    ) -> crate::StageStats {
        let activity = self.body_scratch.take_activity();
        crate::StageStats {
            submission_waits,
            submission_wait_time,
            body_kernel_launches: std::mem::take(&mut self.body_launches),
            sparse_kernel_launches: std::mem::take(&mut self.sparse_launches),
            body_allocations: activity.allocations,
            body_allocation_bytes: activity.allocated_bytes,
            body_buffer_reuses: activity.reuses,
            ..Default::default()
        }
    }
}

pub(crate) const BODY_IDLE_SCRATCH_LIMIT: usize = Scratch::IDLE_BYTE_LIMIT;

fn write_buffer<T: DeviceRepr>(stream: &Arc<CudaStream>, count: usize) -> Result<CudaSlice<T>> {
    // SAFETY: Each caller completely initializes the active extent by an
    // exact-length upload, a kernel that writes every cell, or a device
    // sentinel fill before another launch can read the allocation.
    driver("CUDA body output allocation", unsafe {
        stream.alloc(count)
    })
}

fn buffer<T>(count: usize) -> Result<Vec<T>> {
    let mut result = Vec::new();
    result
        .try_reserve_exact(count)
        .map_err(|_| Error::Allocation("CUDA body staging"))?;
    Ok(result)
}

fn extent(rows: usize, width: usize) -> Result<usize> {
    rows.checked_mul(width)
        .filter(|&n| n != 0)
        .ok_or_else(|| Error::Shape("CUDA body extent").into())
}

fn grid(blocks: usize, threads: u32) -> Result<LaunchConfig> {
    let blocks = u32::try_from(blocks)
        .ok()
        .filter(|n| (1..=i32::MAX as u32).contains(n))
        .ok_or(Error::Allocation("CUDA body launch grid"))?;
    Ok(LaunchConfig {
        grid_dim: (blocks, 1, 1),
        block_dim: (threads, 1, 1),
        shared_mem_bytes: 0,
    })
}

fn row_grid(rows: usize, width: usize) -> Result<LaunchConfig> {
    let mut launch = grid(width.div_ceil(BLOCK as usize), BLOCK)?;
    launch.grid_dim.1 = rows as u32;
    Ok(launch)
}

fn enqueue(
    mut args: cudarc::driver::LaunchArgs<'_>,
    config: LaunchConfig,
    stream: &CudaStream,
    timing: &mut Timing,
    stage: BodyKernel,
) -> Result<()> {
    let events = timing.start(stream)?;
    // SAFETY: Call sites supply the fixed ABI and checked device extents.
    // Buffers belong to this stream or are shared immutably across warm
    // workers. Transfers retains host allocations and shared owners.
    budget::launch(|| driver("CUDA body kernel", unsafe { args.launch(config) }))?;
    timing.finish(stream, stage.into(), events)
}

impl Body<'_> {
    pub(crate) fn separate_stream_finish_counts(&mut self, rows: usize) -> Result<()> {
        self.counters = self.scratch.counts.zeros(self.stream, 2 * rows)?;
        self.read_counts = 2 * rows;
        Ok(())
    }

    pub(crate) fn count_stream_finish(&mut self, rows: usize) {
        self.count_rows = rows..2 * rows;
    }

    fn launch(
        &mut self,
        args: cudarc::driver::LaunchArgs<'_>,
        config: LaunchConfig,
        stage: BodyKernel,
    ) -> Result<()> {
        *self.launches += 1;
        enqueue(args, config, self.stream, self.timing, stage)
    }

    pub(crate) fn upload(&mut self, values: Vec<i32>) -> Result<Buffer<i32>> {
        let mut device = self.scratch.words.get(self.stream, values.len())?;
        self.host.upload_i32.push(values);
        self.stats.upload(
            self.stream,
            "CUDA body upload",
            self.host.upload_i32.last().unwrap(),
            &mut *device,
        )?;
        Ok(device)
    }

    #[cfg(test)]
    fn upload_wide(&mut self, values: Vec<i64>) -> Result<Buffer<i64>> {
        let mut device = self.scratch.wide.get(self.stream, values.len())?;
        self.host.upload_i64.push(values);
        self.stats.upload(
            self.stream,
            "CUDA body exponential coefficients",
            self.host.upload_i64.last().unwrap(),
            &mut *device,
        )?;
        Ok(device)
    }

    pub(crate) fn rows<R: AsRef<[i32]>>(&mut self, rows: &[R], width: usize) -> Result<Rows> {
        let count = extent(rows.len(), width)?;
        let mut flat = buffer(count)?;
        for row in rows {
            let row = row.as_ref();
            if row.len() != width
                || row
                    .iter()
                    .any(|&v| v.unsigned_abs() > nacre_scorer::M as u32)
            {
                return Err(Error::Projection("CUDA body input row").into());
            }
            flat.extend_from_slice(row);
        }
        let values = self.upload(flat)?;
        Ok(Rows {
            values,
            rows: rows.len(),
            width,
            uploaded: true,
            packed: None,
        })
    }

    fn output(&self, rows: usize, width: usize) -> Result<Rows> {
        let count = extent(rows, width)?;
        Ok(Rows {
            values: self.scratch.words.get(self.stream, count)?,
            rows,
            width,
            uploaded: false,
            packed: None,
        })
    }

    pub(crate) fn check_source(&self, rows: &Rows, width: usize) -> Result<()> {
        if rows.width != width || !Arc::ptr_eq(rows.values.stream(), self.stream) {
            return Err(Error::Projection("CUDA resident row stream or shape mismatch").into());
        }
        Ok(())
    }

    pub(crate) fn check_rows(&self, rows: &Rows, width: usize) -> Result<()> {
        if rows.rows != self.count_rows.len() {
            return Err(Error::Projection("CUDA resident row count mismatch").into());
        }
        self.check_source(rows, width)
    }

    pub(crate) fn download(&mut self, rows: &Rows) -> Result<()> {
        self.check_rows(rows, rows.width)?;
        self.download_values(&rows.values)
    }

    pub(crate) fn download_head(&mut self, rows: &HeadRows) -> Result<()> {
        if !Arc::ptr_eq(rows.values.stream(), self.stream) {
            return Err(Error::Projection("CUDA head rows stream mismatch").into());
        }
        self.download_values(&rows.values)
    }

    fn download_values(&mut self, values: &CudaSlice<i32>) -> Result<()> {
        let mut output = buffer(values.len())?;
        output.resize(values.len(), 0);
        self.host.values.push(output);
        self.stats.download(
            self.stream,
            "CUDA body activation download",
            values,
            self.host.values.last_mut().unwrap(),
        )
    }

    fn download_wide(&mut self, output: &CudaSlice<i64>) -> Result<()> {
        let mut host = buffer(output.len())?;
        host.resize(output.len(), 0);
        self.host.wide.push(host);
        self.stats.download(
            self.stream,
            "CUDA body fixed-point download",
            output,
            self.host.wide.last_mut().unwrap(),
        )
    }

    fn count(&mut self, flags: &CudaSlice<u8>, stage: BodyKernel) -> Result<()> {
        let rows = self.count_rows.len();
        if !flags.len().is_multiple_of(rows) {
            return Err(Error::Shape("CUDA body saturation extent").into());
        }
        let width = (flags.len() / rows) as u64;
        let mut args = self.stream.launch_builder(&self.kernels.count);
        let mut counters = self.counters.slice_mut(self.count_rows.clone());
        args.arg(flags).arg(&width).arg(&mut counters);
        let config = grid(rows, BLOCK)?;
        *self.launches += 1;
        enqueue(args, config, self.stream, self.timing, stage)
    }

    pub(crate) fn norm(&mut self, input: &Rows, norm: Norm<'_>) -> Result<Rows> {
        let mut groups = 1;
        let mut centered_width = 0;
        let (mode, gain, bias, divisor, out_width) = match norm {
            Norm::Rms { gain, divisor } => (
                0u32,
                gain,
                &*input.values,
                divisor,
                gain.map_or(input.width, CudaSlice::len),
            ),
            Norm::Gather { width, divisor } => {
                if !width.is_multiple_of(4) || !input.width.is_multiple_of(4) {
                    return Err(Error::Shape("CUDA stream gather").into());
                }
                (1, None, &*input.values, divisor, width)
            }
            Norm::Centered { gain, bias, width } => {
                if width == 0 || gain.len() != input.width || bias.len() != input.width {
                    return Err(Error::Shape("CUDA centered gain or bias").into());
                }
                groups = input.width / width;
                centered_width = width;
                (2, Some(gain), bias, width, groups * width)
            }
            Norm::Gated {
                gain,
                gate,
                groups: n,
                divisor,
            } => {
                if gate.width != input.width
                    || gate.rows != input.rows
                    || gain.len() != input.width / n.max(1)
                {
                    return Err(Error::Shape("CUDA recurrent output gate").into());
                }
                groups = n;
                (3, Some(gain), &*gate.values, divisor, input.width)
            }
        };
        if groups == 0
            || (mode != 2 && !input.width.is_multiple_of(groups))
            || divisor == 0
            || out_width > input.width
        {
            return Err(Error::Shape("CUDA norm dimensions").into());
        }
        let width = if mode == 2 {
            centered_width
        } else {
            input.width / groups
        } as u64;
        let stride = input.width as u64;
        let n_out = (out_width / groups) as u64;
        let divisor = divisor as u64;
        let blocks = extent(input.rows, groups)?;
        let groups = u32::try_from(groups).map_err(|_| Error::Shape("CUDA norm groups"))?;
        let mut out = self.output(input.rows, out_width)?;
        let mut counters = self.counters.slice_mut(self.count_rows.clone());
        let has_gain = u8::from(gain.is_some());
        let mut args = self.stream.launch_builder(&self.kernels.norm);
        args.arg(&input.values)
            .arg(gain.unwrap_or(&input.values))
            .arg(bias)
            .arg(&self.tables.sigmoids)
            .arg(&mut out.values)
            .arg(&mut counters)
            .arg(&width)
            .arg(&n_out)
            .arg(&divisor)
            .arg(&stride)
            .arg(&groups)
            .arg(&mode)
            .arg(&has_gain);
        *self.launches += 1;
        enqueue(
            args,
            grid(blocks, BLOCK)?,
            self.stream,
            self.timing,
            BodyKernel::Norms,
        )?;
        Ok(out)
    }

    pub(crate) fn activate(&mut self, gate: &Rows, up: Option<&Rows>) -> Result<Rows> {
        if up.is_some_and(|up| up.width != gate.width || up.rows != gate.rows) {
            return Err(Error::Shape("CUDA activation widths").into());
        }
        let mut out = self.output(gate.rows, gate.width)?;
        let mut counters = self.counters.slice_mut(self.count_rows.clone());
        let width = out.width as u64;
        let clipped = u8::from(up.is_some());
        let mut args = self.stream.launch_builder(&self.kernels.activate);
        args.arg(&gate.values).arg(&up.unwrap_or(gate).values);
        args.arg(&self.tables.sigmoids)
            .arg(&mut out.values)
            .arg(&mut counters)
            .arg(&width)
            .arg(&clipped);
        *self.launches += 1;
        enqueue(
            args,
            row_grid(out.rows, out.width)?,
            self.stream,
            self.timing,
            BodyKernel::Activations,
        )?;
        Ok(out)
    }

    pub(crate) fn convolve_qkv(
        &mut self,
        projected: &[Rows],
        weights: [Layer<'_>; 3],
        runs: &DeviceRuns,
    ) -> Result<[Rows; 3]> {
        let [q, k, v] = projected else {
            return Err(Error::Shape("CUDA convolution branches").into());
        };
        let channels = q.width;
        if runs.rows != q.rows || !Arc::ptr_eq(runs.words.stream(), self.stream) {
            return Err(Error::Shape("CUDA convolution run table").into());
        }
        for (input, layer) in projected.iter().zip(weights) {
            self.check_rows(input, channels)?;
            let p = layer.projection;
            if layer.group != 4
                || p.rows != channels
                || p.matrix.groups != 1
                || p.matrix.words != 1
                || p.first
                    .checked_add(channels)
                    .is_none_or(|end| end > p.matrix.rows)
                || !Arc::ptr_eq(p.matrix.codes.context(), self.stream.context())
            {
                return Err(Error::Shape("CUDA convolution weight layout").into());
            }
        }
        let mut q_out = self.output(q.rows, channels)?;
        let mut k_out = self.output(q.rows, channels)?;
        let mut v_out = self.output(q.rows, channels)?;
        let state = self
            .host
            .state
            .as_mut()
            .ok_or(Error::Projection("missing CUDA convolution state"))?;
        if channels != state.channels || runs.sequences != state.sequences {
            return Err(Error::Shape("CUDA convolution history width").into());
        }
        if state.convolution.is_none() {
            state.convolution = Some(self.stream.alloc_zeros::<i32>(state.history_cells)?);
        }
        let history = state.convolution.as_mut().unwrap();
        let launch_channels =
            u32::try_from(channels).map_err(|_| Error::Shape("CUDA convolution channels"))?;
        let mut config = row_grid(runs.words.len() / 3, channels)?;
        config.grid_dim.2 = 3;
        let codes = weights.map(|layer| {
            let p = layer.projection;
            p.matrix.codes.slice(p.first..p.first + channels)
        });
        let scales = weights.map(|layer| {
            let p = layer.projection;
            p.matrix.scales.slice(p.first..p.first + channels)
        });
        let mut counters = self.counters.slice_mut(self.count_rows.clone());
        let mut args = self.stream.launch_builder(&self.kernels.convolve_qkv);
        args.arg(&q.values).arg(&k.values).arg(&v.values);
        for words in &codes {
            args.arg(words);
        }
        for scales in &scales {
            args.arg(scales);
        }
        args.arg(&runs.words)
            .arg(history)
            .arg(&self.tables.sigmoids)
            .arg(&mut q_out.values)
            .arg(&mut k_out.values)
            .arg(&mut v_out.values)
            .arg(&mut counters)
            .arg(&launch_channels);
        *self.launches += 1;
        enqueue(
            args,
            config,
            self.stream,
            self.timing,
            BodyKernel::Depthwise,
        )?;
        self.tap_packing.record_fused();
        Ok([q_out, k_out, v_out])
    }

    fn pack(&mut self, input: &Rows, group: usize) -> Result<Rc<BodyPackedRows>> {
        if let Some(packed) = &input.packed
            && let Some(input) = packed.borrow().get(&group)
        {
            return Ok(input.clone());
        }
        let layout = activation::Layout::new(input.rows, input.width, group)?;
        let mut codes = self.scratch.codes.get(self.stream, layout.codes())?;
        let mut scales = self.scratch.codes.get(self.stream, layout.scales())?;
        let events = self.timing.start(self.stream)?;
        self.activation.pack(
            self.stream,
            &input.values,
            (&mut codes, &mut scales),
            layout,
            self.packing,
            !input.uploaded,
        )?;
        *self.launches += 1;
        self.timing.finish(self.stream, TimedKernel::Pack, events)?;
        let packed = Rc::new(BodyPackedRows { codes, scales });
        if let Some(cache) = &input.packed {
            cache.borrow_mut().insert(group, packed.clone());
        }
        Ok(packed)
    }

    pub(crate) fn project(&mut self, input: &Rows, layers: &[Layer<'_>]) -> Result<Vec<Rows>> {
        self.project_layers(input, layers, None)?
            .into_iter()
            .map(|result| self.count_projection(result, BodyKernel::Projection))
            .collect()
    }

    fn project_layers(
        &mut self,
        input: &Rows,
        layers: &[Layer<'_>],
        selected: Option<&CudaView<'_, u32>>,
    ) -> Result<Vec<ProjectedRows>> {
        let tokens = selected.map_or(input.rows, CudaView::len);
        let mut prepared = BTreeMap::new();
        let mut outputs = Vec::with_capacity(layers.len());
        for layer in layers {
            let packed = match prepared.entry(layer.group) {
                std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
                std::collections::btree_map::Entry::Vacant(entry) => {
                    let source = self.pack(input, layer.group)?;
                    let packed = if let Some(indices) = selected {
                        let layout = activation::Layout::new(tokens, input.width, layer.group)?;
                        let mut codes = self.scratch.codes.get(self.stream, layout.codes())?;
                        let mut scales = self.scratch.codes.get(self.stream, layout.scales())?;
                        self.activation.gather(
                            self.stream,
                            (&source.codes, &source.scales),
                            indices,
                            (&mut codes, &mut scales),
                            layout,
                        )?;
                        self.packing.gathers += 1;
                        Rc::new(BodyPackedRows { codes, scales })
                    } else {
                        source
                    };
                    entry.insert(packed)
                }
            };
            outputs.push(self.project_with_kernel(
                tokens,
                &packed.codes,
                &packed.scales,
                layer.projection,
                None,
            )?);
        }
        Ok(outputs)
    }

    pub(crate) fn project_one(&mut self, input: &Rows, layer: Layer<'_>) -> Result<Rows> {
        let result = self.project_single(input, layer)?;
        self.count_projection(result, BodyKernel::Projection)
    }

    fn project_single(&mut self, input: &Rows, layer: Layer<'_>) -> Result<ProjectedRows> {
        let packed = self.pack(input, layer.group)?;
        self.project_with_kernel(
            input.rows,
            &packed.codes,
            &packed.scales,
            layer.projection,
            None,
        )
    }

    pub(crate) fn network(&mut self, input: &Rows, layers: [Layer<'_>; 3]) -> Result<Rows> {
        let result = self.network_output(input, layers, None)?;
        self.count_projection(result, BodyKernel::Projection)
    }

    fn network_output(
        &mut self,
        input: &Rows,
        [gate, up, down]: [Layer<'_>; 3],
        selected: Option<&CudaView<'_, u32>>,
    ) -> Result<ProjectedRows> {
        let projected = self.project_layers(input, &[gate, up], selected)?;
        let gate = &projected[0];
        let up = &projected[1];
        let packed = self.swiglu_pack(gate, up, down)?;
        self.project_with_kernel(
            gate.rows.rows,
            &packed.codes,
            &packed.scales,
            down.projection,
            None,
        )
    }

    fn swiglu_pack(
        &mut self,
        gate: &ProjectedRows,
        up: &ProjectedRows,
        down: Layer<'_>,
    ) -> Result<BodyPackedRows> {
        self.check_rows(&up.rows, gate.rows.width)?;
        #[cfg(test)]
        {
            self.trace_rows("ff.gate", &gate.rows)?;
            self.trace_rows("ff.up", &up.rows)?;
        }
        let layout = activation::Layout::new(gate.rows.rows, gate.rows.width, down.group)?;
        if layout.groups != down.projection.matrix.groups
            || layout.words() != down.projection.matrix.words
        {
            return Err(Error::Shape("CUDA SwiGLU down projection geometry").into());
        }
        let mut codes = self.scratch.codes.get(self.stream, layout.codes())?;
        let mut scales = self.scratch.codes.get(self.stream, layout.scales())?;
        let groups = layout.groups as u32;
        let width = layout.width as u32;
        let words = layout.words() as u32;
        let lanes = words.next_power_of_two();
        let lane_shift = lanes.trailing_zeros();
        let config = row_grid(layout.rows, extent(layout.groups, lanes as usize)?)?;
        let mut counters = self.counters.slice_mut(self.count_rows.clone());
        let mut args = self.stream.launch_builder(&self.kernels.swiglu_pack);
        args.arg(&gate.rows.values)
            .arg(&up.rows.values)
            .arg(&gate.flags)
            .arg(&up.flags)
            .arg(&self.tables.sigmoids)
            .arg(&mut codes)
            .arg(&mut scales)
            .arg(&mut counters)
            .arg(&groups)
            .arg(&width)
            .arg(&words)
            .arg(&lane_shift);
        *self.launches += 1;
        enqueue(
            args,
            config,
            self.stream,
            self.timing,
            BodyKernel::SwigluPack,
        )?;
        self.packing.record_fused();
        #[cfg(test)]
        {
            self.trace_packed("ff.packed_codes", &codes)?;
            self.trace_packed("ff.packed_scales", &scales)?;
        }
        Ok(BodyPackedRows { codes, scales })
    }

    pub(crate) fn experts(
        &mut self,
        input: &Rows,
        experts: &[RoutedExpert<'_>],
        shared: [Layer<'_>; 3],
    ) -> Result<Rows> {
        use nacre_scorer::{P, routing::WINNERS};
        let rows = input.rows;
        let assignments = extent(rows, WINNERS)?;
        let width = shared[2].projection.rows;
        let mut fanout = vec![0usize; rows];
        let mut table = buffer(2 * assignments)?;
        let mut weights = buffer(assignments)?;
        for expert in experts {
            if expert.rows.is_empty()
                || expert.rows.windows(2).any(|pair| pair[0].0 >= pair[1].0)
                || expert.layers[2].projection.rows != width
            {
                return Err(Error::Shape("CUDA routed expert layout").into());
            }
            for &(row, weight) in expert.rows {
                if row >= rows || u64::from(weight) > 5 * P as u64 / 2 || fanout[row] == WINNERS {
                    return Err(Error::Shape("CUDA routed expert assignment").into());
                }
                fanout[row] += 1;
                table.push(row as u32);
                weights.push(weight);
            }
        }
        if table.len() != assignments {
            return Err(Error::Shape("CUDA routed expert coverage").into());
        }
        self.counters = self.scratch.counts.zeros(self.stream, rows + assignments)?;
        if self.kernels.grouped.is_some()
            && experts::GroupedKernels::supports(self.stream, experts, shared)
        {
            return self.grouped_experts(input, experts, shared, &table, &weights);
        }
        let mut sum = self.scratch.wide.zeros(self.stream, extent(rows, width)?)?;
        table.extend(weights);
        let mut selectors = self.scratch.codes.get(self.stream, table.len())?;
        self.host.upload_u32.push(table);
        self.stats.upload(
            self.stream,
            "CUDA expert assignments",
            self.host.upload_u32.last().unwrap(),
            &mut *selectors,
        )?;
        let mut offset = 0;
        for expert in experts {
            let end = offset + expert.rows.len();
            let indices = selectors.slice(offset..end);
            let weights = selectors.slice(assignments + offset..assignments + end);
            self.count_rows = rows + offset..rows + end;
            let output = self.network_output(input, expert.layers, Some(&indices))?;
            self.accumulate_expert(&output, &indices, &weights, &mut sum)?;
            offset = end;
        }
        self.count_rows = 0..rows;
        let output = self.network_output(input, shared, None)?;
        let ProjectedRows {
            rows: mut output,
            flags,
        } = output;
        let width = output.width as u64;
        let mut counters = self.counters.slice_mut(self.count_rows.clone());
        let mut args = self.stream.launch_builder(&self.kernels.expert_finish);
        args.arg(&sum)
            .arg(&mut output.values)
            .arg(&flags)
            .arg(&mut counters)
            .arg(&width);
        *self.launches += 1;
        enqueue(
            args,
            row_grid(rows, output.width)?,
            self.stream,
            self.timing,
            BodyKernel::Activations,
        )?;
        Ok(output)
    }

    fn accumulate_expert(
        &mut self,
        output: &ProjectedRows,
        indices: &CudaView<'_, u32>,
        weights: &CudaView<'_, u32>,
        sum: &mut CudaSlice<i64>,
    ) -> Result<()> {
        let width = output.rows.width as u64;
        let offset = self.count_rows.start as u64;
        let mut args = self.stream.launch_builder(&self.kernels.expert_accumulate);
        args.arg(&output.rows.values)
            .arg(&output.flags)
            .arg(indices)
            .arg(weights)
            .arg(sum)
            .arg(&mut self.counters)
            .arg(&width)
            .arg(&offset);
        let config = row_grid(output.rows.rows, output.rows.width)?;
        *self.launches += 1;
        enqueue(
            args,
            config,
            self.stream,
            self.timing,
            BodyKernel::Activations,
        )
    }

    pub(crate) fn depthwise(&mut self, taps: &[Vec<[i32; 4]>], layer: Layer<'_>) -> Result<Rows> {
        let channels = layer.projection.rows;
        if layer.group != 4
            || layer.projection.matrix.groups != 1
            || taps.len() != self.count_rows.len()
        {
            return Err(Error::Shape("CUDA resident depthwise layout").into());
        }
        let width = extent(channels, 4)?;
        let input = taps
            .iter()
            .map(|row| row.as_flattened())
            .collect::<Vec<_>>();
        let input = self.rows(&input, width)?;
        let layout = activation::Layout::new(taps.len(), width, 4)?;
        let mut codes = self.scratch.codes.get(self.stream, layout.codes())?;
        let mut scales = self.scratch.codes.get(self.stream, layout.scales())?;
        let events = self.timing.start(self.stream)?;
        self.activation.pack(
            self.stream,
            &input.values,
            (&mut codes, &mut scales),
            layout,
            self.tap_packing,
            false,
        )?;
        *self.launches += 1;
        self.timing
            .finish(self.stream, TimedKernel::TapPack, events)?;
        let result = self.project_with_kernel(
            taps.len(),
            &codes,
            &scales,
            layer.projection,
            Some(self.depthwise),
        )?;
        self.count_projection(result, BodyKernel::Depthwise)
    }

    fn project_with_kernel(
        &mut self,
        tokens: usize,
        codes: &CudaSlice<u32>,
        scales: &CudaSlice<u32>,
        projection: Projection<'_>,
        depthwise: Option<&CudaFunction>,
    ) -> Result<ProjectedRows> {
        let matrix = projection.matrix;
        if tokens != self.count_rows.len()
            || projection
                .first
                .checked_add(projection.rows)
                .is_none_or(|end| end > matrix.rows)
            || scales.len()
                != tokens
                    * if depthwise.is_some() {
                        projection.rows
                    } else {
                        matrix.groups
                    }
            || codes.len() != scales.len() * matrix.words
            || !Arc::ptr_eq(matrix.codes.stream().context(), self.stream.context())
        {
            return Err(Error::Shape("CUDA body projection extent").into());
        }
        let (path, config) = select_launch(
            projection.rows as u32,
            matrix.groups as u32,
            matrix.words as u32,
            tokens as u32,
            self.mma.is_some() && depthwise.is_none(),
            matrix.prefer_shared,
            KernelMode::Warm,
        )?;
        let kernel = match depthwise {
            Some(kernel) => kernel,
            None => Device::kernel(self.mma, self.dp4a, path, matrix.words as u32)?,
        };
        let mut out = self.output(tokens, projection.rows)?;
        #[cfg(test)]
        if tests::recurrence::trace_enabled() {
            invalidate_reads(self.stream, &mut out.values)?;
        }
        let mut flags = self.scratch.flags.get(self.stream, out.values.len())?;
        let tile = ResidentTile {
            projection,
            codes: codes.slice(..),
            scales: scales.slice(..),
            values: out.values.slice_mut(..),
            clamped: flags.slice_mut(..),
            tokens: tokens as u32,
        };
        let events = self.timing.start(self.stream)?;
        tile.launch(self.stream, kernel, config, false)?;
        #[cfg(test)]
        self.trace_projection(ProjectionLaunch {
            path,
            rows: projection.rows,
            groups: matrix.groups,
            words: matrix.words,
            tokens,
            grid: config.grid_dim,
            block: config.block_dim,
        });
        let stage = if depthwise.is_some() {
            BodyKernel::Depthwise
        } else {
            BodyKernel::Projection
        };
        *self.launches += 1;
        self.timing.finish(self.stream, stage.into(), events)?;
        Ok(ProjectedRows { rows: out, flags })
    }

    fn count_projection(&mut self, result: ProjectedRows, stage: BodyKernel) -> Result<Rows> {
        self.count(&result.flags, stage)?;
        Ok(result.rows)
    }

    pub(crate) fn mix_coeff(
        &mut self,
        projected: &Rows,
        scale: &CudaSlice<i32>,
        base: &CudaSlice<i32>,
        tracing: bool,
    ) -> Result<Coefficients> {
        if projected.width != 24 || scale.len() != 3 || base.len() != 24 {
            return Err(Error::Shape("CUDA stream coefficients").into());
        }
        let mut coeff = self.scratch.wide.get(self.stream, projected.values.len())?;
        let mut counters = self.counters.slice_mut(self.count_rows.clone());
        let mut trace = self.scratch.wide.get(
            self.stream,
            if tracing { projected.rows * 40 * 16 } else { 1 },
        )?;
        let rows = projected.rows as u32;
        let trace_flag = u8::from(tracing);
        let mut args = self.stream.launch_builder(&self.kernels.mix_coeff);
        args.arg(&projected.values)
            .arg(scale)
            .arg(base)
            .arg(self.table)
            .arg(&self.tables.sigmoids)
            .arg(&mut coeff)
            .arg(&mut counters)
            .arg(&mut trace)
            .arg(&rows)
            .arg(&trace_flag);
        let config = grid(projected.rows.div_ceil(BLOCK as usize / 32), BLOCK)?;
        *self.launches += 1;
        enqueue(args, config, self.stream, self.timing, BodyKernel::Mixing)?;
        #[cfg(test)]
        self.trace_wide("mix.coefficients", &coeff)?;
        if tracing {
            self.download_wide(&coeff)?;
            self.download_wide(&trace)?;
        }
        Ok(Coefficients(coeff))
    }

    pub(crate) fn mix_collapse(&mut self, streams: &Rows, coeff: &Coefficients) -> Result<Rows> {
        self.mix_apply(streams, Some(coeff), None, 0)
    }

    pub(crate) fn mix_update(
        &mut self,
        streams: &Rows,
        coeff: &Coefficients,
        output: &Rows,
    ) -> Result<Rows> {
        self.mix_apply(streams, Some(coeff), Some(output), 1)
    }

    pub(crate) fn mix_mean(&mut self, streams: &Rows) -> Result<Rows> {
        self.mix_apply(streams, None, None, 2)
    }

    fn mix_apply(
        &mut self,
        streams: &Rows,
        coeff: Option<&Coefficients>,
        module: Option<&Rows>,
        mode: u32,
    ) -> Result<Rows> {
        let width = streams.width / 4;
        if streams.rows != self.count_rows.len()
            || !streams.width.is_multiple_of(4)
            || coeff.is_some_and(|c| c.0.len() != 24 * streams.rows)
            || module.is_some_and(|output| {
                output.width > width
                    || output.rows != streams.rows
                    || !Arc::ptr_eq(output.values.stream(), self.stream)
            })
            || !Arc::ptr_eq(streams.values.stream(), self.stream)
            || coeff.is_some_and(|c| !Arc::ptr_eq(c.0.stream(), self.stream))
        {
            return Err(Error::Shape("CUDA stream update extent").into());
        }
        let unused = if coeff.is_none() {
            Some(self.scratch.wide.get(self.stream, 1)?)
        } else {
            None
        };
        let coeff = coeff.map(|c| &c.0).or(unused.as_ref()).unwrap();
        let mut out = self.output(streams.rows, if mode == 1 { streams.width } else { width })?;
        let mut counters = self.counters.slice_mut(self.count_rows.clone());
        let module_width = module.map_or(0, |row| row.width) as u64;
        let width = width as u64;
        let mut args = self.stream.launch_builder(&self.kernels.mix_apply);
        args.arg(&streams.values)
            .arg(&module.unwrap_or(streams).values)
            .arg(coeff)
            .arg(&mut out.values)
            .arg(&mut counters)
            .arg(&width)
            .arg(&module_width)
            .arg(&mode);
        *self.launches += 1;
        enqueue(
            args,
            row_grid(out.rows, out.width)?,
            self.stream,
            self.timing,
            BodyKernel::Mixing,
        )?;
        #[cfg(test)]
        self.trace_rows(
            ["mix.collapsed", "mix.updated", "head.mean"][mode as usize],
            &out,
        )?;
        Ok(out)
    }

    pub(crate) fn kda_norm(
        &mut self,
        query: &Rows,
        key: &Rows,
        width: usize,
        inverse: i64,
    ) -> Result<Buffer<i64>> {
        if width == 0
            || key.rows != query.rows
            || key.width != query.width
            || !key.width.is_multiple_of(width)
        {
            return Err(Error::Shape("CUDA recurrent norm dimensions").into());
        }
        let mut out = self
            .scratch
            .wide
            .get(self.stream, extent(2, key.values.len())?)?;
        let blocks = key.values.len() / width;
        let width = width as u64;
        let mut args = self.stream.launch_builder(&self.kernels.kda_norm);
        args.arg(&query.values)
            .arg(&key.values)
            .arg(&mut out)
            .arg(&width)
            .arg(&inverse);
        self.launch(args, grid(blocks, BLOCK)?, BodyKernel::Norms)?;
        Ok(out)
    }

    pub(crate) fn kda_gates(
        &mut self,
        f: &Rows,
        beta: &Rows,
        bias: &CudaSlice<i32>,
        a_log: &CudaSlice<i32>,
    ) -> Result<Buffer<i64>> {
        let heads = beta.width;
        if heads == 0
            || beta.rows != f.rows
            || !f.width.is_multiple_of(heads)
            || bias.len() != f.width
            || a_log.len() != heads
        {
            return Err(Error::Shape("CUDA recurrent gate dimensions").into());
        }
        let mut counters = self.counters.slice_mut(self.count_rows.clone());
        let mut out = self.scratch.wide.get(
            self.stream,
            f.values
                .len()
                .checked_add(beta.values.len())
                .ok_or(Error::Allocation("CUDA recurrent gates"))?,
        )?;
        let width = (f.width / heads) as u64;
        let heads = u32::try_from(heads).map_err(|_| Error::Shape("CUDA recurrent heads"))?;
        let mut args = self.stream.launch_builder(&self.kernels.kda_gates);
        args.arg(&f.values)
            .arg(&beta.values)
            .arg(bias)
            .arg(a_log)
            .arg(&self.tables.sigmoids)
            .arg(&self.tables.exponential)
            .arg(&mut out)
            .arg(&mut counters)
            .arg(&width)
            .arg(&heads);
        *self.launches += 1;
        enqueue(
            args,
            grid(beta.values.len(), BLOCK)?,
            self.stream,
            self.timing,
            BodyKernel::Gates,
        )?;
        Ok(out)
    }
}

#[cfg(test)]
mod tests;

// State for the resident body path. It uses the same recurrence entry
// point and ABI as the standalone state path, with device-produced steps.
struct ResidentState {
    recurrence: CudaSlice<i64>,
    convolution: Option<CudaSlice<i32>>,
    sequences: usize,
    channels: usize,
    width: usize,
    history_cells: usize,
}

pub(crate) struct RunTable {
    words: Vec<i32>,
    rows: usize,
    sequences: usize,
}

pub(crate) struct DeviceRuns {
    words: Buffer<i32>,
    rows: usize,
    sequences: usize,
}

pub(crate) struct RecurrentState {
    storage: Option<ResidentState>,
    sequences: usize,
    pub(crate) heads: usize,
    pub(crate) width: usize,
    cells: usize,
    history_cells: usize,
    poisoned: bool,
}

impl RecurrentState {
    pub(crate) fn new(sequences: usize, heads: usize, width: usize) -> Result<Self> {
        if !(1..=usize::from(u16::MAX)).contains(&sequences)
            || heads == 0
            || u32::try_from(width).is_err()
            || !(width == 8 || (width != 0 && width.is_multiple_of(64)))
            || heads
                .checked_mul(width.div_ceil(4))
                .is_none_or(|tiles| tiles > i32::MAX as usize)
        {
            return Err(Error::Shape("CUDA body recurrent state").into());
        }
        let cells = sequences
            .checked_mul(heads)
            .and_then(|n| n.checked_mul(width))
            .and_then(|n| n.checked_mul(width))
            .filter(|&n| n <= isize::MAX as usize / size_of::<i64>())
            .ok_or(Error::Allocation("CUDA body recurrent state"))?;
        let history_cells = sequences
            .checked_mul(heads)
            .and_then(|n| n.checked_mul(width))
            .and_then(|n| n.checked_mul(9))
            .filter(|&n| n <= isize::MAX as usize / size_of::<i32>())
            .ok_or(Error::Allocation("CUDA convolution history"))?;
        Ok(Self {
            storage: None,
            sequences,
            heads,
            width,
            cells,
            history_cells,
            poisoned: false,
        })
    }

    pub(crate) fn run_table(
        &self,
        runs: &[nacre_scorer::kda::Run],
        rows: usize,
    ) -> Result<RunTable> {
        let mut table = buffer(runs.len() * 3)?;
        let mut next = 0;
        let mut previous = None;
        for run in runs {
            if run.sequence >= self.sequences
                || previous.is_some_and(|seq| seq >= run.sequence)
                || run.rows.start != next
                || run.rows.is_empty()
                || run.rows.end > rows
                || run.rows.end > i32::MAX as usize
            {
                return Err(Error::Shape("CUDA body recurrent run").into());
            }
            table.extend([
                run.sequence as i32,
                run.rows.start as i32,
                run.rows.end as i32,
            ]);
            next = run.rows.end;
            previous = Some(run.sequence);
        }
        if table.is_empty() || next != rows {
            return Err(Error::Shape("CUDA body recurrent run coverage").into());
        }
        Ok(RunTable {
            words: table,
            rows,
            sequences: self.sequences,
        })
    }
}

impl Device {
    pub(crate) fn body_recurrent<T>(
        &mut self,
        rows: usize,
        run_count: usize,
        state: &mut RecurrentState,
        run: impl FnOnce(&mut Body<'_>) -> Result<T>,
    ) -> Result<(T, Staging)> {
        self.transfers.ready()?;
        if state.poisoned
            || state
                .storage
                .as_ref()
                .is_some_and(|s| !Arc::ptr_eq(s.recurrence.stream(), &self.stream))
        {
            return Err(Error::Projection(
                "CUDA body recurrent state after failed slab or on another stream",
            )
            .into());
        }
        let storage = match state.storage.take() {
            Some(storage) => storage,
            None => {
                let recurrence = self.stream.alloc_zeros(state.cells)?;
                self.kda_traffic.initialization_bytes += recurrence.num_bytes() as u128;
                ResidentState {
                    recurrence,
                    convolution: None,
                    sequences: state.sequences,
                    channels: state.heads * state.width,
                    width: state.width,
                    history_cells: state.history_cells,
                }
            }
        };
        state.poisoned = true;
        let (result, mut host) = self.body_with_staging(
            rows,
            Staging {
                state: Some(storage),
                ..Default::default()
            },
            run,
        )?;
        let cells = (state.heads as u128) * (state.width as u128);
        let words = if matches!(state.width, 8 | 64) {
            (run_count as u128) * cells
        } else {
            2 * (rows as u128) * cells
        } * (state.width as u128);
        let bytes = words * size_of::<i64>() as u128;
        self.kda_traffic.state_read_bytes += bytes;
        self.kda_traffic.state_write_bytes += bytes;
        state.storage = host.state.take();
        state.poisoned = false;
        Ok((result, host))
    }
}

impl Body<'_> {
    pub(crate) fn upload_runs(&mut self, runs: RunTable) -> Result<DeviceRuns> {
        let rows = runs.rows;
        Ok(DeviceRuns {
            words: self.upload(runs.words)?,
            rows,
            sequences: runs.sequences,
        })
    }

    pub(crate) fn recurrent(
        &mut self,
        table: &DeviceRuns,
        normalized: &CudaSlice<i64>,
        gates: &CudaSlice<i64>,
        value: &Rows,
        width: usize,
    ) -> Result<Rows> {
        if width == 0
            || !value.width.is_multiple_of(width)
            || self.count_rows != (0..value.rows)
            || self.counters.len() != value.rows + 1
            || table.rows != value.rows
            || !Arc::ptr_eq(table.words.stream(), self.stream)
        {
            return Err(Error::Shape("CUDA body recurrent row dimensions").into());
        }
        let cells = value.values.len();
        let steps = cells / width;
        let needed = extent(steps, 4 * width + 1)?
            .checked_add(table.words.len())
            .ok_or(Error::Allocation("CUDA body recurrent step layout"))?;
        if normalized.len() != 2 * cells || gates.len() != cells + steps {
            return Err(Error::Shape("CUDA body recurrent step dimensions").into());
        }
        let run_words = table.words.len() as u64;
        let mut packed = self.scratch.words.get(self.stream, needed)?;
        let cells = cells as u64;
        let width64 = width as u64;
        let words = needed as u64;
        let mut args = self.stream.launch_builder(&self.kernels.kda_pack);
        args.arg(&table.words)
            .arg(normalized)
            .arg(gates)
            .arg(&value.values)
            .arg(&mut packed)
            .arg(&run_words)
            .arg(&cells)
            .arg(&width64)
            .arg(&words);
        self.launch(
            args,
            grid(needed.div_ceil(BLOCK as usize), BLOCK)?,
            BodyKernel::Packing,
        )?;

        self.advance_recurrent(table, &packed, value, width)
    }

    fn advance_recurrent(
        &mut self,
        table: &DeviceRuns,
        packed: &Buffer<i32>,
        value: &Rows,
        width: usize,
    ) -> Result<Rows> {
        if width == 0
            || !value.width.is_multiple_of(width)
            || self.count_rows != (0..value.rows)
            || self.counters.len() != value.rows + 1
            || table.rows != value.rows
            || !Arc::ptr_eq(table.words.stream(), self.stream)
        {
            return Err(Error::Shape("CUDA body recurrent row dimensions").into());
        }
        let runs = u32::try_from(table.words.len() / 3)
            .map_err(|_| Error::Shape("CUDA body recurrent runs"))?;
        let mut output = self.output(value.rows, value.width)?;
        invalidate_reads(self.stream, &mut output.values)?;
        let mut trace = self.scratch.wide.get(self.stream, 1)?;
        let (width, heads) = (width as u32, (value.width / width) as u32);
        let tiles = width.div_ceil(4);
        let first = 0u32;
        let capture = 0u32;
        let mut config = grid((tiles * heads) as usize, BLOCK)?;
        config.grid_dim.1 = runs;
        let state = self
            .host
            .state
            .as_mut()
            .ok_or(Error::Projection("missing CUDA resident KDA state"))?;
        if state.channels != value.width
            || state.width != width as usize
            || state.sequences != table.sequences
        {
            return Err(Error::Shape("CUDA recurrent state dimensions").into());
        }
        let mut args = self.stream.launch_builder(self.recurrent);
        args.arg(&mut state.recurrence)
            .arg(packed)
            .arg(&mut output.values)
            .arg(&mut trace)
            .arg(&width)
            .arg(&heads)
            .arg(&tiles)
            .arg(&first)
            .arg(&width)
            .arg(&capture);
        *self.launches += 1;
        enqueue(
            args,
            config,
            self.stream,
            self.timing,
            BodyKernel::Recurrent,
        )?;

        self.read_recurrent(&mut output)?;
        Ok(output)
    }

    fn read_recurrent(&mut self, output: &mut Rows) -> Result<()> {
        let read_width = output.width as u64;
        let mut args = self.stream.launch_builder(&self.kernels.kda_read);
        args.arg(&mut output.values)
            .arg(&mut self.counters)
            .arg(&read_width);
        *self.launches += 1;
        enqueue(
            args,
            row_grid(output.rows, output.width)?,
            self.stream,
            self.timing,
            BodyKernel::Recurrent,
        )
    }
}

fn invalidate_reads(stream: &CudaStream, output: &mut CudaSlice<i32>) -> Result<()> {
    let count = output.num_bytes();
    let (ptr, _record) = output.device_ptr_mut(stream);
    // SAFETY: The entire owned allocation is on this stream. Every byte
    // pattern is a valid i32 and 0x7f7f7f7f is outside the KDA read range.
    let result =
        unsafe { cudarc::driver::result::memset_d8_async(ptr, 0x7f, count, stream.cu_stream()) };
    copy_result(
        stream,
        "CUDA resident recurrent read initialization",
        result,
    )
}
