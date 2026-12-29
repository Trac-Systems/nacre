//! Stream-local activation packing and common-input projection schedules.
use cudarc::driver::CudaModule;
use nacre_scorer::{arithmetic::ACTIVATION_MAX, weights::ProjectionPathOutput};

use super::strict::{DeviceBudget, Pending, Slot, host_scratch_bytes, host_vector};
use super::*;

pub(crate) struct RawInput {
    values: Vec<i32>,
    rows: usize,
    width: usize,
    groups: usize,
}

impl RawInput {
    pub(crate) fn rows(inputs: &[&[i32]], columns: usize, width: usize) -> Result<Self> {
        if inputs.iter().any(|row| row.len() != columns) {
            return Err(Error::Shape("CUDA activation dimensions").into());
        }
        Self::collect(
            inputs.iter().copied(),
            Layout::new(inputs.len(), columns, width)?,
        )
    }

    pub(crate) fn taps(inputs: &[Vec<[i32; 4]>], channels: usize) -> Result<Self> {
        if inputs.iter().any(|row| row.len() != channels) {
            return Err(Error::Shape("CUDA depthwise input channels").into());
        }
        Self::collect(
            inputs.iter().map(|row| row.as_flattened()),
            Layout::taps(inputs.len(), channels)?,
        )
    }

    fn collect<'a>(input: impl Iterator<Item = &'a [i32]>, layout: Layout) -> Result<Self> {
        let mut values = Vec::new();
        values
            .try_reserve_exact(layout.values())
            .map_err(|_| Error::Allocation("CUDA raw activations"))?;
        for row in input {
            if row
                .iter()
                .map(|value| value.unsigned_abs())
                .max()
                .unwrap_or(0)
                > ACTIVATION_MAX as u32
            {
                return Err(Error::Domain("activation range").into());
            }
            values.extend_from_slice(row);
        }
        debug_assert_eq!(values.len(), layout.values());
        Ok(Self {
            values,
            rows: layout.rows,
            width: layout.width,
            groups: layout.groups,
        })
    }

    pub(super) fn layout(&self) -> Layout {
        Layout {
            rows: self.rows,
            width: self.width,
            groups: self.groups,
        }
    }

    pub(super) fn upload(
        &self,
        counts: &mut TransferCounts,
        stream: &Arc<CudaStream>,
        raw: &mut CudaSlice<i32>,
    ) -> Result<()> {
        counts.upload(stream, "CUDA raw activations upload", &self.values, raw)
    }
}

#[derive(Clone, Copy)]
pub(super) struct Layout {
    pub(super) rows: usize,
    pub(super) width: usize,
    pub(super) groups: usize,
}

impl Layout {
    fn taps(tokens: usize, channels: usize) -> Result<Self> {
        let rows = tokens
            .checked_mul(channels)
            .ok_or(Error::Allocation("CUDA raw tap groups"))?;
        // Raw taps use the packer's independent grid. The matrix row cap
        // applies to the weight channels, not to token/channel pairs.
        Self::new(rows, 4, 4)
    }

    pub(super) fn new(rows: usize, columns: usize, width: usize) -> Result<Self> {
        if rows == 0 || columns == 0 || !(1..=64).contains(&width) || !columns.is_multiple_of(width)
        {
            return Err(Error::Shape("CUDA activation group geometry").into());
        }
        let groups = columns / width;
        rows.checked_mul(columns)
            .ok_or(Error::Allocation("CUDA raw activation count"))?;
        Ok(Self {
            rows,
            width,
            groups,
        })
    }

    pub(super) fn words(self) -> usize {
        self.width.div_ceil(4)
    }
    pub(super) fn scales(self) -> usize {
        self.rows * self.groups
    }
    pub(super) fn codes(self) -> usize {
        self.scales() * self.words()
    }
    pub(super) fn values(self) -> usize {
        self.scales() * self.width
    }

    fn pack_blocks(self, lanes: u32) -> Result<u32> {
        (self.scales() as u64)
            .checked_mul(u64::from(lanes))
            .map(|threads| threads.div_ceil(128))
            .filter(|&blocks| blocks <= i32::MAX as u64)
            .map(|blocks| blocks as u32)
            .ok_or_else(|| Error::Projection("invalid CUDA activation pack grid").into())
    }
}

#[derive(Clone)]
pub(super) struct Kernels {
    pack: CudaFunction,
    clamps: CudaFunction,
    gather: CudaFunction,
}

impl Kernels {
    pub(super) fn load(module: &Arc<CudaModule>) -> Result<Self> {
        Ok(Self {
            pack: module.load_function("pack_activations")?,
            clamps: module.load_function("count_resident_clamps")?,
            gather: module.load_function("gather_activations")?,
        })
    }

    pub(super) fn pack(
        &self,
        stream: &Arc<CudaStream>,
        input: &CudaSlice<i32>,
        (codes, scales): (&mut CudaSlice<u32>, &mut CudaSlice<u32>),
        layout: Layout,
        work: &mut PackWork,
        resident: bool,
    ) -> Result<()> {
        self.pack_into(
            stream,
            (input, None),
            (codes.slice_mut(..), scales.slice_mut(..)),
            layout,
            work,
            resident,
        )
    }

    pub(super) fn pack_into(
        &self,
        stream: &Arc<CudaStream>,
        (input, selected): (&CudaSlice<i32>, Option<CudaView<'_, u32>>),
        (mut codes, mut scales): (CudaViewMut<'_, u32>, CudaViewMut<'_, u32>),
        layout: Layout,
        work: &mut PackWork,
        resident: bool,
    ) -> Result<()> {
        let words = layout.words() as u32;
        let width = layout.width as u32;
        let groups = layout.scales() as u64;
        let lanes = words.next_power_of_two();
        let lane_shift = lanes.trailing_zeros();
        let blocks = layout.pack_blocks(lanes)?;
        let groups_per_row = if let Some(indices) = &selected {
            if indices.len() != layout.rows {
                return Err(Error::Projection("invalid CUDA activation selection length").into());
            }
            u32::try_from(layout.groups).map_err(|_| Error::Shape("CUDA activation group count"))?
        } else {
            if input.len() < layout.values() {
                return Err(Error::Projection("invalid CUDA activation pack source").into());
            }
            0
        };
        if codes.len() < layout.codes() || scales.len() < layout.scales() {
            return Err(Error::Projection("invalid CUDA activation pack buffers").into());
        }
        let mut launch = stream.launch_builder(&self.pack);
        launch.arg(input);
        if let Some(indices) = &selected {
            launch.arg(indices);
        } else {
            launch.arg(input); // Unused without selection.
        }
        launch
            .arg(&mut codes)
            .arg(&mut scales)
            .arg(&groups)
            .arg(&width)
            .arg(&words)
            .arg(&lane_shift)
            .arg(&groups_per_row);
        if work.timed {
            launch.record_kernel_launch(CUevent_flags::CU_EVENT_DEFAULT);
        }
        // SAFETY: callers validate all selected row indices before upload.
        // The checked lengths cover the output groups, and each lane writes
        // a disjoint word. Whole warps execute the shuffles.
        let events = budget::launch(|| {
            driver("CUDA activation pack", unsafe {
                launch.launch(LaunchConfig {
                    grid_dim: (blocks, 1, 1),
                    block_dim: (128, 1, 1),
                    shared_mem_bytes: 0,
                })
            })
        })?;
        work.launches += 1;
        work.resident += usize::from(resident);
        if let Some(events) = events {
            work.events.push(events);
        }
        Ok(())
    }

    fn clamps(
        &self,
        stream: &Arc<CudaStream>,
        values: &CudaSlice<i32>,
        flags: &CudaSlice<u8>,
        counts: &mut CudaViewMut<'_, u32>,
        rows: usize,
    ) -> Result<()> {
        let tokens = counts.len();
        let rows = rows as u32;
        let mut launch = stream.launch_builder(&self.clamps);
        launch.arg(values).arg(flags).arg(counts).arg(&rows);
        // SAFETY: the source buffers contain tokens * rows entries and
        // each warp reduces one token into its disjoint count slot.
        budget::launch(|| {
            driver("CUDA resident clamp reduction", unsafe {
                launch.launch(LaunchConfig {
                    grid_dim: (tokens as u32, 1, 1),
                    block_dim: (32, 1, 1),
                    shared_mem_bytes: 0,
                })
            })
        })?;
        Ok(())
    }

    pub(super) fn gather(
        &self,
        stream: &Arc<CudaStream>,
        (source_codes, source_scales): (&CudaSlice<u32>, &CudaSlice<u32>),
        indices: &CudaView<'_, u32>,
        (codes, scales): (&mut CudaSlice<u32>, &mut CudaSlice<u32>),
        layout: Layout,
    ) -> Result<()> {
        let groups = layout.groups as u32;
        let words = layout.words() as u32;
        let stride = groups
            .checked_mul(words)
            .ok_or(Error::Projection("invalid CUDA activation gather stride"))?;
        let mut launch = stream.launch_builder(&self.gather);
        launch
            .arg(source_codes)
            .arg(source_scales)
            .arg(indices)
            .arg(codes)
            .arg(scales)
            .arg(&groups)
            .arg(&words);
        // SAFETY: the source width matches layout, host indices were checked
        // against the source row count before upload, and the destination has
        // space for the gathered rows and scales.
        budget::launch(|| {
            driver("CUDA activation gather", unsafe {
                launch.launch(LaunchConfig {
                    grid_dim: (stride.div_ceil(128), layout.rows as u32, 1),
                    block_dim: (128, 1, 1),
                    shared_mem_bytes: 0,
                })
            })
        })?;
        Ok(())
    }
}

#[derive(Default)]
pub(super) struct PackWork {
    timed: bool,
    launches: usize,
    fused: usize,
    resident: usize,
    pub(super) gathers: usize,
    events: Vec<(CudaEvent, CudaEvent)>,
}

impl PackWork {
    pub(super) fn new(timed: bool) -> Self {
        Self {
            timed,
            ..Default::default()
        }
    }

    pub(super) fn record_attempts(&self, stage: &mut crate::StageStats) {
        stage.activation_packs += self.launches;
        stage.resident_requantizations += self.resident;
        stage.activation_gathers += self.gathers;
        stage.fused_activation_packs += self.fused;
    }

    pub(super) fn record(self, stage: &mut crate::StageStats) -> Result<()> {
        self.record_attempts(stage);
        for (start, end) in self.events {
            stage.activation_pack_time += event_duration(&start, &end)?;
        }
        Ok(())
    }

    pub(super) fn record_fused(&mut self) {
        self.launches += 1;
        self.resident += 1;
        self.fused += 1;
    }
}

pub(super) struct Buffers {
    pub(super) raw: CudaSlice<i32>,
    intermediate: CudaSlice<i32>,
    flags: CudaSlice<u8>,
    codes: CudaSlice<u32>,
    scales: CudaSlice<u32>,
    counts: CudaSlice<u32>,
    indices: CudaSlice<u32>,
}

impl Buffers {
    pub(super) fn new(stream: &Arc<CudaStream>) -> Result<Self> {
        Ok(Self {
            raw: stream.alloc_zeros(1)?,
            intermediate: stream.alloc_zeros(1)?,
            flags: stream.alloc_zeros(1)?,
            codes: stream.alloc_zeros(1)?,
            scales: stream.alloc_zeros(1)?,
            counts: stream.alloc_zeros(1)?,
            indices: stream.alloc_zeros(1)?,
        })
    }

    pub(super) fn bytes(&self) -> usize {
        self.raw.num_bytes()
            + self.intermediate.num_bytes()
            + self.flags.num_bytes()
            + self.codes.num_bytes()
            + self.scales.num_bytes()
            + self.counts.num_bytes()
            + self.indices.num_bytes()
    }

    fn grow_chain(
        &mut self,
        stream: &Arc<CudaStream>,
        [values, codes, scales, counts]: [usize; 4],
        mut budget: Option<&mut DeviceBudget>,
        pending: &mut Option<Pending>,
    ) -> Result<()> {
        DeviceBudget::grow(
            budget.as_deref_mut(),
            pending,
            Slot::Intermediate,
            stream,
            &mut self.intermediate,
            values,
        )?;
        DeviceBudget::grow(
            budget.as_deref_mut(),
            pending,
            Slot::Flags,
            stream,
            &mut self.flags,
            values,
        )?;
        DeviceBudget::grow(
            budget.as_deref_mut(),
            pending,
            Slot::ChainCodes,
            stream,
            &mut self.codes,
            codes,
        )?;
        DeviceBudget::grow(
            budget.as_deref_mut(),
            pending,
            Slot::ChainScales,
            stream,
            &mut self.scales,
            scales,
        )?;
        DeviceBudget::grow(
            budget,
            pending,
            Slot::ChainCounts,
            stream,
            &mut self.counts,
            counts,
        )
    }
}

pub(crate) struct PackedInput {
    pub(super) codes: CudaSlice<u32>,
    pub(super) scales: CudaSlice<u32>,
    pub(super) layout: Layout,
    _allocation: Option<Arc<strict::Allocation>>,
}

pub(crate) enum Source {
    Raw(RawInput),
    Packed(Arc<PackedInput>, Option<Vec<u32>>),
}

impl Source {
    fn layout(&self) -> Layout {
        match self {
            Self::Raw(raw) => raw.layout(),
            Self::Packed(packed, indices) => Layout {
                rows: indices.as_ref().map_or(packed.layout.rows, Vec::len),
                ..packed.layout
            },
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Path<'a> {
    pub(crate) first: Projection<'a>,
    pub(crate) width: usize,
    pub(crate) next: Option<(Projection<'a>, usize)>,
}

struct Kernel<'a> {
    projection: Projection<'a>,
    func: CudaFunction,
    cfg: LaunchConfig,
    layout: Layout,
    tokens: usize,
}

impl<'a> Kernel<'a> {
    fn units(&self, depthwise: bool) -> u128 {
        let values = self.layout.values() as u128;
        if depthwise {
            values
        } else {
            values * self.projection.rows as u128
        }
    }

    fn launch(
        &self,
        stream: &Arc<CudaStream>,
        codes: &CudaSlice<u32>,
        scales: &CudaSlice<u32>,
        values: CudaViewMut<'_, i32>,
        clamped: CudaViewMut<'_, u8>,
    ) -> Result<()> {
        ResidentTile {
            projection: self.projection,
            codes: codes.slice(..self.layout.codes()),
            scales: scales.slice(..self.layout.scales()),
            values,
            clamped,
            tokens: self.tokens as u32,
        }
        .launch(stream, &self.func, self.cfg, false)?;
        Ok(())
    }
}

struct ScheduledPath<'a> {
    first: Kernel<'a>,
    next: Option<Kernel<'a>>,
    offset: usize,
    count_offset: usize,
}

impl ScheduledPath<'_> {
    fn final_rows(&self) -> usize {
        self.next.as_ref().unwrap_or(&self.first).projection.rows
    }
}

impl Device {
    pub(crate) fn prepare_activations(&mut self, input: RawInput) -> Result<Arc<PackedInput>> {
        self.transfers.ready()?;
        let stream = &self.stream;
        let layout = input.layout();
        let packed_bytes =
            (layout.codes() as u128 + layout.scales() as u128) * size_of::<u32>() as u128;
        let upload_bytes = std::mem::size_of_val(input.values.as_slice());
        let units = layout.values() as u128;
        let mut strict = self
            .strict
            .as_ref()
            .map(|budget| budget.forward(Some(upload_bytes), &[], units))
            .transpose()?;
        let allocation = self
            .strict
            .as_ref()
            .map(|budget| budget.allocate(packed_bytes))
            .transpose()?;
        Pending::begin(&mut strict)?;
        let completion = strict::completion(&strict);
        let mut work = PackWork::new(self.host_conversion.is_some());
        let mut staging = self.transfers.submit_with_completion(
            HostStaging {
                strict,
                raw: Some(input),
                _activation_storage: allocation.clone(),
                ..Default::default()
            },
            completion,
            |host| {
                DeviceBudget::grow(
                    self.strict.as_mut(),
                    &mut host.strict,
                    Slot::Raw,
                    stream,
                    &mut self.activation_buffers.raw,
                    layout.values(),
                )?;
                host.preparing = Some(PackedInput {
                    codes: stream.alloc_zeros(layout.codes())?,
                    scales: stream.alloc_zeros(layout.scales())?,
                    layout,
                    _allocation: allocation,
                });
                if let Some(allocation) = &host._activation_storage {
                    allocation.record(packed_bytes)?;
                }
                Pending::call(
                    &mut host.strict,
                    DeviceCall::Upload(upload_bytes as u128),
                    || {
                        host.raw.as_ref().unwrap().upload(
                            &mut self.counts,
                            stream,
                            &mut self.activation_buffers.raw,
                        )
                    },
                )?;
                let packed = host.preparing.as_mut().unwrap();
                Pending::call(&mut host.strict, DeviceCall::Work(units), || {
                    self.activation_kernels.pack(
                        stream,
                        &self.activation_buffers.raw,
                        (&mut packed.codes, &mut packed.scales),
                        layout,
                        &mut work,
                        false,
                    )
                })
            },
        )?;
        let mut packed = crate::StageStats::default();
        work.record(&mut packed)?;
        packed.kernel_time = packed.activation_pack_time;
        self.pack_stats += packed;
        Ok(Arc::new(staging.preparing.take().unwrap()))
    }

    fn activation_kernel<'a>(
        &self,
        projection: Projection<'a>,
        layout: Layout,
        tokens: usize,
        depthwise: bool,
    ) -> Result<Kernel<'a>> {
        let matrix = projection.matrix;
        if !self.matches_resident_context(matrix)
            || projection.rows == 0
            || projection
                .first
                .checked_add(projection.rows)
                .is_none_or(|end| end > matrix.rows)
            || layout.groups != matrix.groups
            || layout.words() != matrix.words
            || (depthwise && (layout.width != 4 || layout.rows != tokens * projection.rows))
        {
            return Err(Error::Projection("invalid CUDA activation projection").into());
        }
        let (path, cfg) = select_launch(
            projection.rows as u32,
            matrix.groups as u32,
            matrix.words as u32,
            tokens as u32,
            self.mma.is_some() && !depthwise,
            matrix.prefer_shared,
            KernelMode::Auto,
        )?;
        let func = if depthwise {
            &self.depthwise
        } else {
            Self::kernel(&self.mma, &self.dp4a, path, matrix.words as u32)?
        };
        Ok(Kernel {
            projection,
            func: func.clone(),
            cfg,
            layout,
            tokens,
        })
    }

    pub(crate) fn project_activations(
        &mut self,
        paths: &[Path<'_>],
        input: Source,
        tokens: usize,
        depthwise: bool,
    ) -> Result<Vec<Vec<ProjectionPathOutput>>> {
        self.transfers.ready()?;
        let input_layout = input.layout();
        if paths.is_empty()
            || !(1..=LAUNCH_TOKENS).contains(&tokens)
            || (!depthwise && input_layout.rows != tokens)
            || (depthwise && (paths.len() != 1 || paths[0].next.is_some()))
        {
            return Err(Error::Projection("invalid CUDA activation batch").into());
        }
        if let Source::Packed(packed, rows) = &input
            && (depthwise
                || !Arc::ptr_eq(packed.codes.stream(), &self.stream)
                || paths.iter().any(|path| path.width != input_layout.width)
                || rows
                    .as_ref()
                    .is_some_and(|rows| rows.iter().any(|&row| row as usize >= packed.layout.rows)))
        {
            return Err(Error::Projection("invalid CUDA prepared activation selection").into());
        }
        let columns = input_layout.groups * input_layout.width;
        let mut schedule = Vec::with_capacity(paths.len());
        let mut total = 0;
        let mut count_total = 0;
        let mut capacity = [0; 2];
        for path in paths {
            let layout = Layout::new(input_layout.rows, columns, path.width)?;
            capacity[0] = capacity[0].max(layout.codes());
            capacity[1] = capacity[1].max(layout.scales());
            let first = self.activation_kernel(path.first, layout, tokens, depthwise)?;
            let next = path
                .next
                .map(|(next, width)| {
                    let layout = Layout::new(tokens, path.first.rows, width)?;
                    self.activation_kernel(next, layout, tokens, false)
                })
                .transpose()?;
            let path = ScheduledPath {
                first,
                next,
                offset: total,
                count_offset: count_total,
            };
            total = total
                .checked_add(path.final_rows() * tokens)
                .ok_or(Error::Allocation("CUDA projection output count"))?;
            if path.next.is_some() {
                count_total = count_total
                    .checked_add(tokens)
                    .ok_or(Error::Allocation("CUDA intermediate count"))?;
            }
            schedule.push(path);
        }
        let stream = &self.stream;
        let upload_bytes = match &input {
            Source::Raw(input) => Some(std::mem::size_of_val(input.values.as_slice())),
            Source::Packed(_, Some(indices)) => Some(std::mem::size_of_val(indices.as_slice())),
            Source::Packed(_, None) => None,
        };
        let mut order = (0..schedule.len()).collect::<Vec<_>>();
        order.sort_unstable_by_key(|&index| schedule[index].first.layout.width);
        let mut chain = [0, 0, 0, count_total];
        let mut units = match &input {
            Source::Packed(_, Some(_)) => (input_layout.codes() + input_layout.scales()) as u128,
            _ => 0,
        };
        let metered = self.strict.is_some();
        let mut output_bytes = if metered {
            host_vector::<Vec<ProjectionPathOutput>>(paths.len())?
        } else {
            0
        };
        let mut packed_width = 0;
        for &index in &order {
            let path = &schedule[index];
            let layout = path.first.layout;
            if matches!(input, Source::Raw(_)) && packed_width != layout.width {
                units += layout.values() as u128;
                packed_width = layout.width;
            }
            units += path.first.units(depthwise);
            if let Some(next) = &path.next {
                let layout = next.layout;
                chain[0] = chain[0].max(layout.values());
                chain[1] = chain[1].max(layout.codes());
                chain[2] = chain[2].max(layout.scales());
                units += 2 * layout.values() as u128 + next.units(false);
            }
            if metered {
                output_bytes += tokens as u128 * host_vector::<i32>(path.final_rows())?
                    + host_vector::<ProjectionOutput>(tokens)?
                    + host_vector::<ProjectionPathOutput>(tokens)?;
            }
        }
        let download_bytes = [
            total * size_of::<i32>(),
            total * size_of::<u8>(),
            count_total * size_of::<u32>(),
        ];
        let downloads = &download_bytes[..2 + usize::from(count_total != 0)];
        let mut strict = self
            .strict
            .as_ref()
            .map(|budget| budget.forward(upload_bytes, downloads, units))
            .transpose()?;
        let started = self.host_conversion.map(|_| Instant::now());
        let mut output_storage = self.readback.prepare_activation(
            total,
            count_total,
            output_bytes,
            self.strict.as_ref(),
        )?;
        if let Some((elapsed, started)) = self.host_conversion.as_mut().zip(started) {
            *elapsed += started.elapsed();
        }
        let mut work = PackWork::new(self.host_conversion.is_some());
        Pending::begin(&mut strict)?;
        let completion = strict::completion(&strict);
        let buffers = &mut self.activation_buffers;
        #[cfg(test)]
        let fault = Fault::for_next_projection(&mut self.fault);
        let mut launches = 0;
        let staging = self.transfers.submit_with_completion(
            HostStaging {
                strict,
                activation_source: Some(input),
                readback: std::mem::take(&mut self.readback),
                _matrices: self.shared_matrices.clone(),
                ..Default::default()
            },
            completion,
            |host| {
                let source = host.activation_source.as_ref().unwrap();
                match source {
                    Source::Raw(input) => DeviceBudget::grow(
                        self.strict.as_mut(),
                        &mut host.strict,
                        Slot::Raw,
                        stream,
                        &mut buffers.raw,
                        input.layout().values(),
                    )?,
                    Source::Packed(_, Some(indices)) => DeviceBudget::grow(
                        self.strict.as_mut(),
                        &mut host.strict,
                        Slot::Indices,
                        stream,
                        &mut buffers.indices,
                        indices.len(),
                    )?,
                    Source::Packed(_, None) => {}
                }
                DeviceBudget::grow(
                    self.strict.as_mut(),
                    &mut host.strict,
                    Slot::InputCodes,
                    stream,
                    &mut self.input_codes,
                    capacity[0],
                )?;
                DeviceBudget::grow(
                    self.strict.as_mut(),
                    &mut host.strict,
                    Slot::InputScales,
                    stream,
                    &mut self.input_scales,
                    capacity[1],
                )?;
                DeviceBudget::grow(
                    self.strict.as_mut(),
                    &mut host.strict,
                    Slot::Values,
                    stream,
                    &mut self.values,
                    total,
                )?;
                DeviceBudget::grow(
                    self.strict.as_mut(),
                    &mut host.strict,
                    Slot::Clamped,
                    stream,
                    &mut self.clamped,
                    total,
                )?;
                buffers.grow_chain(stream, chain, self.strict.as_mut(), &mut host.strict)?;
                let upload = DeviceCall::Upload(upload_bytes.unwrap_or_default() as u128);
                match source {
                    Source::Raw(raw) => Pending::call(&mut host.strict, upload, || {
                        raw.upload(&mut self.counts, stream, &mut buffers.raw)
                    })?,
                    Source::Packed(packed, Some(indices)) => {
                        Pending::call(&mut host.strict, upload, || {
                            self.counts.upload(
                                stream,
                                "CUDA activation selection indices",
                                indices,
                                &mut buffers.indices,
                            )
                        })?;
                        Pending::call(
                            &mut host.strict,
                            DeviceCall::Work(
                                (input_layout.codes() + input_layout.scales()) as u128,
                            ),
                            || {
                                self.activation_kernels.gather(
                                    stream,
                                    (&packed.codes, &packed.scales),
                                    &buffers.indices.slice(..),
                                    (&mut self.input_codes, &mut self.input_scales),
                                    input_layout,
                                )
                            },
                        )?;
                        work.gathers += 1;
                    }
                    Source::Packed(_, None) => {}
                }
                let mut packed_width = 0;
                for index in order {
                    let path = &schedule[index];
                    let layout = path.first.layout;
                    if matches!(source, Source::Raw(_)) && layout.width != packed_width {
                        Pending::call(
                            &mut host.strict,
                            DeviceCall::Work(layout.values() as u128),
                            || {
                                self.activation_kernels.pack(
                                    stream,
                                    &buffers.raw,
                                    (&mut self.input_codes, &mut self.input_scales),
                                    layout,
                                    &mut work,
                                    false,
                                )
                            },
                        )?;
                        packed_width = layout.width;
                    }
                    let (codes, scales) = match source {
                        Source::Packed(packed, None) => (&packed.codes, &packed.scales),
                        _ => (&self.input_codes, &self.input_scales),
                    };
                    let range = path.offset..path.offset + path.final_rows() * tokens;
                    let values = self.values.slice_mut(range.clone());
                    let flags = self.clamped.slice_mut(range);
                    if let Some(next) = &path.next {
                        let count = next.layout.values();
                        Pending::call(
                            &mut host.strict,
                            DeviceCall::Work(path.first.units(false)),
                            || {
                                launches += 1;
                                path.first.launch(
                                    stream,
                                    codes,
                                    scales,
                                    buffers.intermediate.slice_mut(..count),
                                    buffers.flags.slice_mut(..count),
                                )
                            },
                        )?;
                        #[cfg(test)]
                        inject(fault, Fault::AfterLaunch)?;
                        Pending::call(&mut host.strict, DeviceCall::Work(count as u128), || {
                            self.activation_kernels.pack(
                                stream,
                                &buffers.intermediate,
                                (&mut buffers.codes, &mut buffers.scales),
                                next.layout,
                                &mut work,
                                true,
                            )
                        })?;
                        Pending::call(&mut host.strict, DeviceCall::Work(count as u128), || {
                            self.activation_kernels.clamps(
                                stream,
                                &buffers.intermediate,
                                &buffers.flags,
                                &mut buffers
                                    .counts
                                    .slice_mut(path.count_offset..path.count_offset + tokens),
                                path.first.projection.rows,
                            )
                        })?;
                        Pending::call(
                            &mut host.strict,
                            DeviceCall::Work(next.units(false)),
                            || {
                                launches += 1;
                                next.launch(stream, &buffers.codes, &buffers.scales, values, flags)
                            },
                        )?;
                    } else {
                        Pending::call(
                            &mut host.strict,
                            DeviceCall::Work(path.first.units(depthwise)),
                            || {
                                launches += 1;
                                path.first.launch(stream, codes, scales, values, flags)
                            },
                        )?;
                        #[cfg(test)]
                        inject(fault, Fault::AfterLaunch)?;
                    }
                }
                Pending::call(
                    &mut host.strict,
                    DeviceCall::Download(download_bytes[0] as u128),
                    || {
                        self.counts.download(
                            stream,
                            "CUDA activation projection values",
                            &self.values.slice(..total),
                            &mut host.readback.values,
                        )
                    },
                )?;
                Pending::call(
                    &mut host.strict,
                    DeviceCall::Download(download_bytes[1] as u128),
                    || {
                        self.counts.download(
                            stream,
                            "CUDA activation projection flags",
                            &self.clamped.slice(..total),
                            &mut host.readback.clamped,
                        )
                    },
                )?;
                if count_total != 0 {
                    Pending::call(
                        &mut host.strict,
                        DeviceCall::Download(download_bytes[2] as u128),
                        || {
                            self.counts.download(
                                stream,
                                "CUDA intermediate clamp counts",
                                &buffers.counts.slice(..count_total),
                                &mut host.readback.intermediate,
                            )
                        },
                    )?;
                }
                #[cfg(test)]
                inject(fault, Fault::Unwind)?;
                Ok(())
            },
        );
        self.pack_stats.projection_kernel_launches += launches;
        if staging.is_err() {
            // A later failure still leaves the packs already submitted in the ledger.
            work.record_attempts(&mut self.pack_stats);
        }
        let staging = staging?;
        self.readback = staging.readback;
        work.record(&mut self.pack_stats)?;
        let started = self.host_conversion.map(|_| Instant::now());
        if let Some(hold) = &mut output_storage {
            hold.record_allocation(host_scratch_bytes(output_bytes))?;
        }
        let outputs = schedule
            .iter()
            .map(|path| {
                let range = path.offset..path.offset + path.final_rows() * tokens;
                let outputs = transfer::checked_outputs(
                    &self.readback.values[range.clone()],
                    &self.readback.clamped[range],
                    path.final_rows(),
                    tokens,
                )?;
                outputs
                    .into_iter()
                    .enumerate()
                    .map(|(index, output)| {
                        let intermediate_saturations = if path.next.is_some() {
                            let count =
                                self.readback.intermediate[path.count_offset + index] as usize;
                            if count > path.first.projection.rows {
                                return Err(Error::Projection(
                                    "invalid CUDA intermediate clamp count",
                                )
                                .into());
                            }
                            count as u64
                        } else {
                            0
                        };
                        Ok(ProjectionPathOutput {
                            output,
                            intermediate_saturations,
                        })
                    })
                    .collect()
            })
            .collect();
        if let Some((elapsed, started)) = self.host_conversion.as_mut().zip(started) {
            *elapsed += started.elapsed();
        }
        outputs
    }
}

#[cfg(test)]
mod tests;
