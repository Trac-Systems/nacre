//! Compact vocabulary reductions over the ordinary finished CUDA logits.
use std::sync::OnceLock;

use cudarc::driver::CudaModule;
use nacre_scorer::{A, P, V, arithmetic::ACTIVATION_MAX, nonlinear::exp};

use super::{transfer::initialize, *};
use crate::{HEAD_LAUNCH_TOKENS, HeadMax};

const BAND_ROWS: u32 = 1024;
const THREADS: u32 = 128;
const TILE_ROWS: u32 = 16;
const TILE_KERNELS: [&str; 4] = [
    "head_project_tile_peak",
    "head_merge_tile_peaks",
    "head_project_tile_mass",
    "head_merge_tile_masses",
];
const BAND_REDUCTIONS: [&str; 4] = [
    "head_band_max",
    "head_global_max",
    "head_band_mass",
    "head_total_mass",
];

#[derive(Clone)]
struct TileKernels {
    peak: CudaFunction,
    mass: CudaFunction,
    merge_peak: CudaFunction,
    merge_mass: CudaFunction,
}
const MAX_DELTA: u32 = 32 * A as u32;

#[derive(Clone)]
pub(super) struct Kernels {
    tile: Option<TileKernels>,
    band_max: CudaFunction,
    global_max: CudaFunction,
    band_mass: CudaFunction,
    total_mass: CudaFunction,
    #[cfg(test)]
    distribution: CudaFunction,
}

impl Kernels {
    pub(super) fn load(module: &Arc<CudaModule>, mma: bool) -> Result<Self> {
        let tile = if mma {
            Some(TileKernels {
                peak: module.load_function(TILE_KERNELS[0])?,
                mass: module.load_function(TILE_KERNELS[2])?,
                merge_peak: module.load_function(TILE_KERNELS[1])?,
                merge_mass: module.load_function(TILE_KERNELS[3])?,
            })
        } else {
            None
        };
        Ok(Self {
            tile,
            band_max: module.load_function(BAND_REDUCTIONS[0])?,
            global_max: module.load_function(BAND_REDUCTIONS[1])?,
            band_mass: module.load_function(BAND_REDUCTIONS[2])?,
            total_mass: module.load_function(BAND_REDUCTIONS[3])?,
            #[cfg(test)]
            distribution: module.load_function("head_distribution")?,
        })
    }

    fn reduce(
        &self,
        stream: &Arc<CudaStream>,
        buffers: &mut Buffers,
        logits: (&CudaSlice<i32>, &CudaSlice<u8>),
        batch: u32,
        with_mass: bool,
        launches: &mut usize,
    ) -> Result<()> {
        let (values, clamped) = logits;
        let rows = V as u32;
        let bands = rows.div_ceil(BAND_ROWS);
        let words = words(with_mass) as u32;
        let band_cfg = LaunchConfig {
            grid_dim: (bands, batch, 1),
            block_dim: (THREADS, 1, 1),
            shared_mem_bytes: 0,
        };
        let token_cfg = LaunchConfig {
            grid_dim: (batch, 1, 1),
            ..band_cfg
        };
        let mut band_max = stream.launch_builder(&self.band_max);
        band_max
            .arg(values)
            .arg(clamped)
            .arg(&mut buffers.partials)
            .arg(&rows);
        // SAFETY: All buffers are sized for this batch and stream. Each CTA
        // has 128 threads and owns one band of up to 1024 finished logits.
        *launches += 1;
        budget::launch(|| {
            driver("CUDA head band maximum launch", unsafe {
                band_max.launch(band_cfg)
            })
        })?;

        let mut global_max = stream.launch_builder(&self.global_max);
        global_max
            .arg(values)
            .arg(&buffers.targets)
            .arg(&buffers.partials)
            .arg(&mut buffers.summary)
            .arg(&rows)
            .arg(&bands)
            .arg(&words);
        // SAFETY: The same stream orders the checked target IDs and band
        // writes before this launch. Each CTA writes its own summary.
        *launches += 1;
        budget::launch(|| {
            driver("CUDA head global maximum launch", unsafe {
                global_max.launch(token_cfg)
            })
        })?;

        if with_mass {
            let table = buffers
                .table
                .as_ref()
                .ok_or(Error::Projection("missing CUDA head exp table"))?;
            let mut band_mass = stream.launch_builder(&self.band_mass);
            band_mass
                .arg(values)
                .arg(&buffers.summary)
                .arg(table.as_ref())
                .arg(&mut buffers.partials)
                .arg(&rows)
                .arg(&MAX_DELTA);
            // SAFETY: The maximum is ready on this stream, the table is
            // indexed only through MAX_DELTA, and the band slots are reused
            // after global_max has finished reading them.
            *launches += 1;
            budget::launch(|| {
                driver("CUDA head band mass launch", unsafe {
                    band_mass.launch(band_cfg)
                })
            })?;

            let mut total_mass = stream.launch_builder(&self.total_mass);
            total_mass
                .arg(&buffers.partials)
                .arg(&mut buffers.summary)
                .arg(&bands);
            // SAFETY: One block per token merges the prior launch's bands
            // and fills the third word of each three-word summary.
            *launches += 1;
            budget::launch(|| {
                driver("CUDA head total mass launch", unsafe {
                    total_mass.launch(token_cfg)
                })
            })?;
        }
        Ok(())
    }
}

impl TileKernels {
    fn run(
        &self,
        stream: &Arc<CudaStream>,
        buffers: &mut Buffers,
        projection: Projection<'_>,
        inputs: (&CudaSlice<u32>, &CudaSlice<u32>),
        batch: u32,
        launches: &mut usize,
    ) -> Result<()> {
        let matrix = projection.matrix;
        let first = projection.first as u32;
        let rows = projection.rows as u32;
        let groups = matrix.groups as u32;
        let tiles = rows.div_ceil(TILE_ROWS);
        let threads = (4 * batch).next_power_of_two().clamp(32, 256);
        let tile_cfg = LaunchConfig {
            grid_dim: (tiles * batch.div_ceil(threads / 4), 1, 1),
            block_dim: (threads, 1, 1),
            shared_mem_bytes: 0,
        };
        let merge_cfg = LaunchConfig {
            grid_dim: (batch.div_ceil(32), 1, 1),
            block_dim: (THREADS, 1, 1),
            shared_mem_bytes: 0,
        };
        let mut peak = stream.launch_builder(&self.peak);
        peak.arg(&matrix.codes)
            .arg(&matrix.scales)
            .arg(inputs.0)
            .arg(inputs.1)
            .arg(&buffers.targets)
            .arg(&mut buffers.partials)
            .arg(&mut buffers.summary)
            .arg(&first)
            .arg(&rows)
            .arg(&groups)
            .arg(&batch);
        // SAFETY: Each block writes a unique tile for its tokens. The
        // checked target is in exactly one of the tiles for each token.
        *launches += 1;
        budget::launch(|| driver("CUDA head tile peak", unsafe { peak.launch(tile_cfg) }))?;
        let mut merge_peak = stream.launch_builder(&self.merge_peak);
        merge_peak
            .arg(&buffers.partials)
            .arg(&mut buffers.summary)
            .arg(&tiles)
            .arg(&batch);
        // SAFETY: The stream orders the tile and target writes before the merge.
        *launches += 1;
        budget::launch(|| {
            driver("CUDA head merge peaks", unsafe {
                merge_peak.launch(merge_cfg)
            })
        })?;

        let table = buffers.table.as_ref().unwrap();
        let mut mass = stream.launch_builder(&self.mass);
        mass.arg(&matrix.codes)
            .arg(&matrix.scales)
            .arg(inputs.0)
            .arg(inputs.1)
            .arg(&mut buffers.partials)
            .arg(&buffers.summary)
            .arg(table.as_ref())
            .arg(&first)
            .arg(&rows)
            .arg(&groups)
            .arg(&batch)
            .arg(&MAX_DELTA);
        // SAFETY: Each block overwrites only its own partials, after reading
        // that tile's extrema. The stream orders the global peak first.
        *launches += 1;
        budget::launch(|| driver("CUDA head tile mass", unsafe { mass.launch(tile_cfg) }))?;
        let mut merge_mass = stream.launch_builder(&self.merge_mass);
        merge_mass
            .arg(&buffers.partials)
            .arg(&mut buffers.summary)
            .arg(&tiles)
            .arg(&batch);
        // SAFETY: Each token consumes all its initialized mass partials.
        *launches += 1;
        budget::launch(|| {
            driver("CUDA head merge masses", unsafe {
                merge_mass.launch(merge_cfg)
            })
        })?;
        Ok(())
    }
}

pub(crate) fn resident_head_scratch_bound(batch: u128) -> u128 {
    batch * (4 + 8 * (V as u32).div_ceil(TILE_ROWS) as u128 + 24)
}

pub(crate) fn head_scratch_bound(batch: u128) -> u128 {
    let bands = (V as u32).div_ceil(BAND_ROWS) as u128;
    // One target ID, one partial word per vocabulary band and three summary words.
    batch * (4 + 8 * bands + 24)
}

pub(super) struct Buffers {
    targets: CudaSlice<u32>,
    // Maximum and flags, then reused for the mass subtotals.
    partials: CudaSlice<u64>,
    summary: CudaSlice<u64>,
    table: Option<Arc<CudaSlice<u32>>>,
}

impl Buffers {
    fn new(stream: &Arc<CudaStream>) -> Result<Self> {
        Ok(Self {
            targets: stream.alloc_zeros(1)?,
            partials: stream.alloc_zeros(1)?,
            summary: stream.alloc_zeros(1)?,
            table: None,
        })
    }
}

#[derive(Default)]
pub(crate) struct HeadTiming {
    pub(crate) projection: Duration,
    pub(crate) reduction: Duration,
    pub(crate) transfers: TransferCounts,
    #[cfg(test)]
    pub(crate) path: KernelPath,
}

pub(crate) struct Reduction {
    pub(crate) peak: HeadMax,
    pub(crate) mass_sum: Option<u64>,
}

#[cfg(test)]
pub(super) struct HeadCapture {
    pub(super) fused: bool,
    pub(super) path: Option<KernelPath>,
    pub(super) targets: Vec<u32>,
    pub(super) summaries: Vec<(HeadMax, Option<u64>)>,
    pub(super) fixture: Option<(Vec<ProjectionOutput>, Vec<i32>)>,
}

#[cfg(test)]
thread_local! {
    static HEAD_CAPTURE: std::cell::RefCell<Option<Vec<HeadCapture>>> = const {
        std::cell::RefCell::new(None)
    };
    static HEAD_INTERVALS: std::cell::RefCell<Option<Vec<HeadInterval>>> = const {
        std::cell::RefCell::new(None)
    };
}

#[cfg(test)]
#[derive(Debug)]
pub(super) struct HeadInterval {
    pub(super) rows: usize,
    pub(super) kernel: &'static str,
    pub(super) reduction_kernels: &'static [&'static str],
    pub(super) launches: usize,
    pub(super) projection: Duration,
    pub(super) reduction: Duration,
    pub(super) packing: Duration,
}

#[cfg(test)]
pub(crate) fn capture_active() -> bool {
    HEAD_CAPTURE.with_borrow(Option::is_some)
}

#[cfg(test)]
pub(super) fn capture<T>(run: impl FnOnce() -> T) -> (T, Vec<HeadCapture>) {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            HEAD_CAPTURE.replace(None);
        }
    }

    assert!(HEAD_CAPTURE.replace(Some(Vec::new())).is_none());
    let _reset = Reset;
    let result = run();
    (result, HEAD_CAPTURE.take().unwrap())
}

fn words(with_mass: bool) -> usize {
    2 + usize::from(with_mass)
}

#[cfg(test)]
pub(super) fn intervals<T>(run: impl FnOnce() -> T) -> (T, Vec<HeadInterval>) {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            HEAD_INTERVALS.replace(None);
        }
    }

    assert!(HEAD_INTERVALS.replace(Some(Vec::new())).is_none());
    let _reset = Reset;
    let result = run();
    (result, HEAD_INTERVALS.take().unwrap())
}

fn exp_table() -> Result<&'static [u32]> {
    static TABLE: OnceLock<Vec<u32>> = OnceLock::new();
    if let Some(table) = TABLE.get() {
        return Ok(table);
    }
    let mut table = Vec::new();
    table
        .try_reserve_exact(MAX_DELTA as usize + 1)
        .map_err(|_| Error::Allocation("CUDA head exp table"))?;
    for delta in 0..=MAX_DELTA {
        table.push(exp(-i64::from(delta) * (P / i64::from(A)))? as u32);
    }
    // A concurrent first call can publish the same deterministic table.
    let _ = TABLE.set(table);
    Ok(TABLE.get().unwrap())
}

fn checked_summaries(output: &[u64], batch: usize, with_mass: bool) -> Result<Vec<Reduction>> {
    let invalid = || Error::Projection("invalid CUDA head result");
    if output.len() != batch * words(with_mass) {
        return Err(invalid().into());
    }
    let mut results = Vec::new();
    results
        .try_reserve_exact(batch)
        .map_err(|_| Error::Allocation("CUDA head results"))?;
    for token in output.chunks_exact(words(with_mass)) {
        let max = token[0] as i32;
        let target = (token[0] >> 32) as i32;
        let clamps = token[1];
        let mass_sum = token.get(2).copied();
        if max.unsigned_abs() > ACTIVATION_MAX as u32
            || target.unsigned_abs() > ACTIVATION_MAX as u32
            || target > max
            || clamps > V as u64
            || mass_sum.is_some_and(|sum| !(P as u64..=V as u64 * P as u64).contains(&sum))
        {
            return Err(invalid().into());
        }
        results.push(Reduction {
            peak: HeadMax {
                max,
                target,
                clamps,
            },
            mass_sum,
        });
    }
    Ok(results)
}

pub(crate) struct HeadSegment<'a> {
    pub(crate) rows: &'a body::HeadRows,
    pub(crate) indices: &'a [u32],
}

pub(crate) enum HeadInput<'a> {
    Raw(RawInput),
    #[cfg(test)]
    Packed(PackedRows),
    Resident {
        segments: &'a [HeadSegment<'a>],
        group: usize,
    },
}

impl Device {
    pub(super) fn share_head_table(&mut self, source: &Self) -> Result<()> {
        let mut buffers = Buffers::new(&self.stream)?;
        buffers.table = source.head_buffers.as_ref().and_then(|b| b.table.clone());
        self.head_buffers = Some(buffers);
        Ok(())
    }

    pub(super) fn head_scratch_bytes(&self) -> usize {
        self.head_buffers.as_ref().map_or(0, |buffers| {
            buffers.targets.num_bytes() + buffers.partials.num_bytes() + buffers.summary.num_bytes()
        })
    }

    pub(super) fn body_head_table(&self) -> Result<Arc<CudaSlice<u32>>> {
        self.head_buffers
            .as_ref()
            .and_then(|b| b.table.clone())
            .ok_or_else(|| Error::Projection("missing shared CUDA activation table").into())
    }

    pub(crate) fn prepare_head_table(&mut self) -> Result<()> {
        self.transfers.ready()?;
        let stream = &self.stream;
        if self.head_buffers.is_none() {
            self.head_buffers = Some(Buffers::new(stream)?);
        }
        let buffers = self.head_buffers.as_mut().unwrap();
        if buffers.table.is_none() {
            let table = exp_table()?;
            // SAFETY: only the exact-length guarded table upload can write
            // this allocation before it is exposed to a kernel.
            let mut device = unsafe { stream.alloc(table.len()) }?;
            self.transfers.submit(HostStaging::default(), |_| {
                self.counts
                    .upload(stream, "CUDA head exp upload", table, &mut device)
            })?;
            buffers.table = Some(Arc::new(device));
        }
        Ok(())
    }

    pub(crate) fn supports_resident_head_tiles(&self, group: usize, columns: usize) -> bool {
        group == 64
            && columns / 64 <= PACKED16_MAX_GROUPS as usize / 4
            && self.head_kernels.tile.is_some()
    }

    pub(crate) fn project_resident_head(
        &mut self,
        projection: Projection<'_>,
        segments: &[HeadSegment<'_>],
        group: usize,
        targets: &[u32],
    ) -> Result<Vec<Reduction>> {
        self.project_head(
            projection,
            HeadInput::Resident { segments, group },
            targets,
            true,
            None,
        )
    }

    pub(crate) fn project_head(
        &mut self,
        projection: Projection<'_>,
        input: HeadInput<'_>,
        targets: &[u32],
        with_mass: bool,
        timing: Option<&mut HeadTiming>,
    ) -> Result<Vec<Reduction>> {
        self.transfers.ready()?;
        let matrix = projection.matrix;
        let batch = targets.len();
        let fused = with_mass
            && matches!(&input, HeadInput::Resident { group: 64, .. })
            && self.supports_resident_head_tiles(64, matrix.groups * 64);
        let limit = if fused {
            nacre_scorer::forward::SHARED_CONTEXT_IDS
        } else {
            HEAD_LAUNCH_TOKENS
        };
        if projection.rows != V
            || projection
                .first
                .checked_add(V)
                .is_none_or(|end| end > matrix.rows)
            || !(1..=limit).contains(&batch)
            || !self.matches_resident_context(matrix)
            || targets.iter().any(|&target| target as usize >= V)
        {
            return Err(Error::Projection("invalid CUDA head launch").into());
        }
        let scale_count = batch
            .checked_mul(matrix.groups)
            .ok_or(Error::Allocation("CUDA head input scales"))?;
        let code_count = scale_count
            .checked_mul(matrix.words)
            .ok_or(Error::Allocation("CUDA head input codes"))?;
        let (raw, packed, resident, indices) = match input {
            HeadInput::Raw(input) => {
                let layout = input.layout();
                if layout.rows != batch
                    || layout.groups != matrix.groups
                    || layout.words() != matrix.words
                {
                    return Err(Error::Projection("invalid CUDA head raw input").into());
                }
                (Some(input), None, None, Vec::new())
            }
            #[cfg(test)]
            HeadInput::Packed(input) => {
                Self::validate(&input)?;
                if input.rows != batch
                    || input.groups != matrix.groups
                    || input.words != matrix.words
                {
                    return Err(Error::Projection("invalid CUDA head packed input").into());
                }
                (None, Some(input), None, Vec::new())
            }
            HeadInput::Resident { segments, group } => {
                if !(1..=64).contains(&group) || group.div_ceil(4) != matrix.words {
                    return Err(Error::Shape("CUDA head activation group").into());
                }
                let width = matrix
                    .groups
                    .checked_mul(group)
                    .ok_or(Error::Shape("CUDA head width"))?;
                let mut indices = Vec::new();
                indices
                    .try_reserve_exact(batch)
                    .map_err(|_| Error::Allocation("CUDA head row selection"))?;
                for segment in segments {
                    if segment.rows.width != width
                        || segment.indices.is_empty()
                        || !Arc::ptr_eq(
                            segment.rows.values.stream(),
                            self.head_source.as_ref().ok_or(Error::Projection(
                                "CUDA resident head requires its priority stream",
                            ))?,
                        )
                        || segment
                            .indices
                            .iter()
                            .any(|&i| i as usize >= segment.rows.rows)
                        || segment.indices.len() > batch - indices.len()
                    {
                        return Err(Error::Projection("invalid CUDA head row selection").into());
                    }
                    indices.extend_from_slice(segment.indices);
                }
                if indices.len() != batch {
                    return Err(Error::Shape("CUDA head row selection count").into());
                }
                (None, None, Some((segments, group)), indices)
            }
        };
        let summary_words = batch * words(with_mass);
        let use_pinned = self.head_source.is_some();
        if use_pinned && !self.pinned.is_allocated() {
            // A drained error drops its staging. After the ready check above
            // only a healthy worker may obtain new storage for a later call.
            self.pinned = pinned::Copies::allocate(&self.stream, crate::warm_head_pinned_bytes())?;
        }
        if use_pinned {
            self.pinned
                .admit_head(batch, resident.is_some(), summary_words)?;
        }
        if let Some(input) = &raw {
            ensure_capacity(
                &self.stream,
                &mut self.activation_buffers.raw,
                input.layout().values(),
            )?;
        }
        if with_mass {
            self.prepare_head_table()?;
        }
        let stream = &self.stream;
        if self.head_buffers.is_none() {
            self.head_buffers = Some(Buffers::new(stream)?);
        }
        let buffers = self.head_buffers.as_mut().unwrap();
        let count = V * batch;
        ensure_capacity(stream, &mut self.input_codes, code_count)?;
        ensure_capacity(stream, &mut self.input_scales, scale_count)?;
        if !fused {
            ensure_capacity(stream, &mut self.values, count)?;
            ensure_capacity(stream, &mut self.clamped, count)?;
        }
        ensure_capacity(stream, &mut buffers.targets, batch)?;
        ensure_capacity(
            stream,
            &mut buffers.partials,
            (V as u32).div_ceil(if fused { TILE_ROWS } else { BAND_ROWS }) as usize * batch,
        )?;
        ensure_capacity(stream, &mut buffers.summary, summary_words)?;
        let started = self.host_conversion.map(|_| Instant::now());
        let prepared = initialize(
            &mut self.readback.head,
            summary_words,
            u64::MAX,
            "CUDA head readback",
        );
        if let Some((elapsed, started)) = self.host_conversion.as_mut().zip(started) {
            *elapsed += started.elapsed();
        }
        prepared?;
        let timed = timing.is_some();
        let profile = timed || self.host_conversion.is_some();
        if timing.is_some() && !fused {
            invalidate_outputs(stream, &mut self.values, &mut self.clamped, count)?;
        }
        let reduction_events = if profile && !fused {
            Some(CopyInterval::new(stream)?)
        } else {
            None
        };
        let tile_events = (fused && profile)
            .then(|| CopyInterval::new(stream))
            .transpose()?;
        let (path, cfg) = select_launch(
            V as u32,
            matrix.groups as u32,
            matrix.words as u32,
            batch as u32,
            self.mma.is_some(),
            matrix.prefer_shared,
            KernelMode::Auto,
        )?;
        let kernel = Self::kernel(&self.mma, &self.dp4a, path, matrix.words as u32)?;
        let before = self.counts;
        let mut projection_events = None;
        let mut work = activation::PackWork::new(profile);
        #[cfg(test)]
        let (fault, fail_wait) = match self.fault {
            Some(Fault::HeadWaitCountdown(left)) => {
                self.fault = (left > 1).then(|| Fault::HeadWaitCountdown(left - 1));
                (None, left <= 1)
            }
            _ => (Fault::for_next_projection(&mut self.fault), false),
        };
        // Keep input, target IDs and readback owned until verified completion.
        let mut owned_targets = Vec::new();
        owned_targets
            .try_reserve_exact(batch)
            .map_err(|_| Error::Allocation("CUDA head targets"))?;
        owned_targets.extend_from_slice(targets);
        let mut pinned_summary = None;
        #[cfg(test)]
        if fail_wait {
            self.transfers.waiter().failures = 1;
        }
        let mut launches = 0;
        let staging = self.transfers.submit(
            HostStaging {
                raw,
                packed,
                readback: std::mem::take(&mut self.readback),
                targets: owned_targets,
                _matrices: self.shared_matrices.clone(),
                _head_table: buffers.table.clone(),
                body: body::Staging::head_selection(indices),
                _head_inputs: resident.map_or_else(Vec::new, |(segments, _)| {
                    segments
                        .iter()
                        .map(|segment| segment.rows.values.clone())
                        .collect()
                }),
                pinned: std::mem::take(&mut self.pinned),
                ..Default::default()
            },
            |host| {
                #[cfg(test)]
                if fault.is_some() || fail_wait || capture_active() {
                    if !fused && !timed {
                        invalidate_outputs(stream, &mut self.values, &mut self.clamped, count)?;
                    }
                    let mut summary = buffers.summary.slice_mut(..summary_words);
                    let (ptr, _record) = summary.device_ptr_mut(stream);
                    // SAFETY: The active summary is on this stream, is uniquely
                    // borrowed and retained by the worker through completion.
                    driver("CUDA head summary poison", unsafe {
                        cudarc::driver::result::memset_d8_async(
                            ptr,
                            0xff,
                            summary_words * size_of::<u64>(),
                            stream.cu_stream(),
                        )
                    })?;
                }
                if let Some(input) = &host.raw {
                    input.upload(&mut self.counts, stream, &mut self.activation_buffers.raw)?;
                    self.activation_kernels.pack(
                        stream,
                        &self.activation_buffers.raw,
                        (&mut self.input_codes, &mut self.input_scales),
                        input.layout(),
                        &mut work,
                        false,
                    )?;
                }
                if let Some(input) = &host.packed {
                    self.counts.upload(
                        stream,
                        "CUDA head input codes",
                        &input.codes,
                        &mut self.input_codes,
                    )?;
                    self.counts.upload(
                        stream,
                        "CUDA head input scales",
                        &input.scales,
                        &mut self.input_scales,
                    )?;
                }
                if let Some((segments, group)) = resident {
                    host.pinned.upload(
                        &mut self.counts,
                        stream,
                        &host.body.head_indices,
                        &mut buffers.targets,
                    )?;
                    let mut start = 0;
                    for segment in segments {
                        let end = start + segment.indices.len();
                        let selected = buffers.targets.slice(start..end);
                        let scales = start * matrix.groups..end * matrix.groups;
                        let codes = scales.start * matrix.words..scales.end * matrix.words;
                        let layout =
                            activation::Layout::new(end - start, segment.rows.width, group)?;
                        self.activation_kernels.pack_into(
                            stream,
                            (&*segment.rows.values, Some(selected)),
                            (
                                self.input_codes.slice_mut(codes),
                                self.input_scales.slice_mut(scales),
                            ),
                            layout,
                            &mut work,
                            true,
                        )?;
                        start = end;
                    }
                }
                if use_pinned {
                    host.pinned.upload(
                        &mut self.counts,
                        stream,
                        &host.targets,
                        &mut buffers.targets,
                    )?;
                } else {
                    self.counts.upload(
                        stream,
                        "CUDA head target IDs",
                        &host.targets,
                        &mut buffers.targets,
                    )?;
                }
                if fused {
                    if let Some(events) = &tile_events {
                        driver("CUDA head tile start", events.start.record(stream))?;
                    }
                    self.head_kernels.tile.as_ref().unwrap().run(
                        stream,
                        buffers,
                        projection,
                        (&self.input_codes, &self.input_scales),
                        batch as u32,
                        &mut launches,
                    )?;
                    #[cfg(test)]
                    inject(fault, Fault::AfterLaunch)?;
                    if let Some(events) = &tile_events {
                        driver("CUDA head tile end", events.end.record(stream))?;
                    }
                } else {
                    launches += 1;
                    projection_events = ResidentTile {
                        projection,
                        codes: self.input_codes.slice(..code_count),
                        scales: self.input_scales.slice(..scale_count),
                        values: self.values.slice_mut(..count),
                        clamped: self.clamped.slice_mut(..count),
                        tokens: batch as u32,
                    }
                    .launch(stream, kernel, cfg, profile)?;
                    #[cfg(test)]
                    inject(fault, Fault::AfterLaunch)?;
                    if let Some(events) = &reduction_events {
                        driver("CUDA head reduction start", events.start.record(stream))?;
                    }
                    self.head_kernels.reduce(
                        stream,
                        buffers,
                        (&self.values, &self.clamped),
                        batch as u32,
                        with_mass,
                        &mut launches,
                    )?;
                    if let Some(events) = &reduction_events {
                        driver("CUDA head reduction end", events.end.record(stream))?;
                    }
                }
                let summary = buffers.summary.slice(..summary_words);
                if use_pinned {
                    pinned_summary =
                        Some(host.pinned.download(&mut self.counts, stream, &summary)?);
                    Ok(())
                } else {
                    self.counts.download(
                        stream,
                        "CUDA head summary download",
                        &summary,
                        &mut host.readback.head,
                    )
                }
            },
        );
        self.pack_stats.head_kernel_launches += launches;
        if staging.is_err() {
            // These counters describe enqueue work. Preserve it even if
            // completion failed and timing events cannot be read safely.
            work.record_attempts(&mut self.pack_stats);
        }
        let staging = staging?;
        self.readback = staging.readback;
        if let Some(copy) = pinned_summary {
            self.readback
                .head
                .copy_from_slice(staging.pinned.read(copy));
        }
        self.pinned = staging.pinned.recycle();
        let mut pack = crate::StageStats::default();
        work.record(&mut pack)?;
        self.body_kernel_times[body::BodyKernel::Packing as usize] += pack.activation_pack_time;
        let packing_time = pack.activation_pack_time;
        self.pack_stats += pack;
        let tile_time = tile_events
            .as_ref()
            .map(|events| event_duration(&events.start, &events.end))
            .transpose()?
            .unwrap_or_default();
        let projection_time = projection_events
            .as_ref()
            .map(|(start, end)| event_duration(start, end))
            .transpose()?
            .unwrap_or_default();
        let reduction_time = reduction_events
            .as_ref()
            .map(|events| event_duration(&events.start, &events.end))
            .transpose()?
            .unwrap_or_default();
        self.pack_stats.kernel_time += packing_time + tile_time + projection_time + reduction_time;
        if fused {
            self.pack_stats.head_tile_batches += 1;
            self.pack_stats.head_tile_kernel_time += tile_time;
        }
        if let Some(timing) = timing {
            if fused {
                timing.projection = tile_time;
                timing.reduction = Duration::ZERO;
            } else {
                timing.projection = projection_time;
                timing.reduction = reduction_time;
            }
            timing.transfers = self.counts.since(before);
            #[cfg(test)]
            {
                timing.path = path;
            }
        }
        let started = self.host_conversion.map(|_| Instant::now());
        let result = checked_summaries(&self.readback.head, batch, with_mass);
        if let Some((elapsed, started)) = self.host_conversion.as_mut().zip(started) {
            *elapsed += started.elapsed();
        }
        let result = result?;
        self.pack_stats.head_rows += result.len();
        #[cfg(test)]
        if profile {
            HEAD_INTERVALS.with_borrow_mut(|intervals| {
                if let Some(out) = intervals {
                    out.push(HeadInterval {
                        rows: batch,
                        kernel: if fused {
                            TILE_KERNELS[0]
                        } else {
                            path.symbol(matrix.words)
                        },
                        reduction_kernels: if fused {
                            &TILE_KERNELS[1..]
                        } else {
                            &BAND_REDUCTIONS[..if with_mass { 4 } else { 2 }]
                        },
                        launches,
                        projection: projection_time + tile_time,
                        reduction: reduction_time,
                        packing: packing_time,
                    });
                }
            });
        }
        #[cfg(test)]
        if capture_active() {
            let fixture = if fused {
                None
            } else {
                Some(self.read_head_fixture(batch, with_mass)?)
            };
            HEAD_CAPTURE.with_borrow_mut(|capture| {
                capture.as_mut().unwrap().push(HeadCapture {
                    fused,
                    path: (!fused).then_some(path),
                    targets: targets.to_vec(),
                    summaries: result.iter().map(|r| (r.peak, r.mass_sum)).collect(),
                    fixture,
                });
            });
        }
        Ok(result)
    }

    /// Test-only readback of the scratch from the immediately preceding head.
    #[cfg(test)]
    pub(crate) fn read_head_fixture(
        &mut self,
        batch: usize,
        with_mass: bool,
    ) -> Result<(Vec<ProjectionOutput>, Vec<i32>)> {
        self.transfers.ready()?;
        let count = batch * V;
        if self.readback.head.len() != batch * words(with_mass)
            || self.values.len() < count
            || self.clamped.len() < count
        {
            return Err(Error::Projection("invalid CUDA head probe extent").into());
        }
        let stream = &self.stream;
        let mut staging = HostStaging::default();
        staging.readback.prepare(count)?;
        let mut mass_probe = if with_mass {
            let buffers = self.head_buffers.as_ref().unwrap();
            let table = buffers.table.as_ref().unwrap();
            initialize(&mut staging.masses, count, -1, "CUDA head mass probe")?;
            Some((stream.alloc_zeros::<i32>(count)?, buffers, table))
        } else {
            None
        };
        let staging = self.transfers.submit(staging, |host| {
            self.counts.download(
                stream,
                "CUDA head logit probe",
                &self.values.slice(..count),
                &mut host.readback.values,
            )?;
            self.counts.download(
                stream,
                "CUDA head clamp probe",
                &self.clamped.slice(..count),
                &mut host.readback.clamped,
            )?;
            if let Some((masses, buffers, table)) = &mut mass_probe {
                let rows = V as u32;
                let mut launch = stream.launch_builder(&self.head_kernels.distribution);
                launch
                    .arg(&self.values)
                    .arg(&buffers.summary)
                    .arg(table.as_ref())
                    .arg(&mut *masses)
                    .arg(&rows)
                    .arg(&MAX_DELTA);
                // SAFETY: Each active probe cell has its own output. The
                // validated extents cover the preceding launch's buffers.
                budget::launch(|| {
                    driver("CUDA head distribution probe", unsafe {
                        launch.launch(LaunchConfig {
                            grid_dim: (rows.div_ceil(THREADS), batch as u32, 1),
                            block_dim: (THREADS, 1, 1),
                            shared_mem_bytes: 0,
                        })
                    })
                })?;
                self.counts
                    .download(stream, "CUDA head masses probe", masses, &mut host.masses)?;
            }
            Ok(())
        })?;
        Ok((staging.readback.outputs(V, batch)?, staging.masses))
    }
}

#[cfg(test)]
mod tests {
    use nacre_scorer::nonlinear::softmax;

    use super::*;

    #[test]
    fn exact_head_table_matches_cpu_on_every_grid_point() {
        let table = exp_table().unwrap();
        assert_eq!(table.len(), 2_097_153);
        for (index, band) in table.chunks(V - 1).enumerate() {
            let start = index * (V - 1);
            let logits: Vec<_> = std::iter::once(0)
                .chain((start..start + band.len()).map(|delta| -(delta as i32)))
                .collect();
            assert_eq!(softmax(&logits).unwrap().masses()[1..], *band);
        }
        assert_eq!(table[MAX_DELTA as usize], 0);
        assert_eq!(
            softmax(&[0, -(MAX_DELTA as i32) - 1, -ACTIVATION_MAX])
                .unwrap()
                .masses(),
            [P as u32, 0, 0]
        );
    }

    #[test]
    fn compact_readback_checks_extents_and_arithmetic_bounds() {
        let pack = |max: i32, target: i32| (u64::from(target as u32) << 32) | u64::from(max as u32);
        let valid = [pack(-1, -ACTIVATION_MAX), V as u64, P as u64];
        let result = checked_summaries(&valid, 1, true).unwrap().pop().unwrap();
        assert_eq!(
            result.peak,
            HeadMax {
                max: -1,
                target: -ACTIVATION_MAX,
                clamps: V as u64
            }
        );
        assert_eq!(result.mass_sum, Some(P as u64));
        assert!(checked_summaries(&valid[..2], 1, true).is_err());
        assert!(checked_summaries(&[u64::MAX; 3], 1, true).is_err());
        for invalid in [
            [pack(1, 2), 0, P as u64],
            [pack(ACTIVATION_MAX + 1, 0), 0, P as u64],
            [pack(0, -ACTIVATION_MAX - 1), 0, P as u64],
            [pack(0, 0), V as u64 + 1, P as u64],
            [pack(0, 0), 0, P as u64 - 1],
            [pack(0, 0), 0, V as u64 * P as u64 + 1],
        ] {
            assert!(checked_summaries(&invalid, 1, true).is_err());
        }
        assert!(
            checked_summaries(&valid[..2], 1, false).unwrap()[0]
                .mass_sum
                .is_none()
        );
    }
}
