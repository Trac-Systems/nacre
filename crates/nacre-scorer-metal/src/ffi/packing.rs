//! Checked row storage and the device activation packer.

use std::ops::Range;

use super::*;

const ENTRY: &str = "pack_activations";

pub(super) struct Kernel {
    pipeline: Retained<Pipeline>,
    lanes: usize,
}

impl Kernel {
    pub(super) fn new(
        device: &ProtocolObject<dyn MTLDevice>,
        account: &(Meter, Placement),
        setup: &mut Option<Hold>,
    ) -> Result<Self> {
        let library = setup_call(setup, || {
            compile_library(device, shader!("packing.metal"), Some(account))
        })?;
        setup_call(setup, || {
            let pipeline = compile_pipeline(device, &library, ENTRY, Some(account))?;
            let lanes = pipeline
                .threadExecutionWidth()
                .min(pipeline.maxTotalThreadsPerThreadgroup());
            let shift = lanes.checked_ilog2().ok_or_else(|| {
                setup_error(
                    Some(account),
                    Cause::Device,
                    "Metal packing threadgroup size is zero",
                )
            })?;
            // A power-of-two group keeps the rounded grid inside the
            // shader's uint lane coordinates, even at u32::MAX groups.
            Ok(Self {
                pipeline,
                lanes: 1 << shift,
            })
        })
    }
}

#[repr(C)]
struct Params {
    columns: u32,
    width: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Geometry {
    rows: u32,
    columns: u32,
    width: u32,
}

impl Geometry {
    fn new(rows: usize, columns: usize, width: usize) -> Result<Self> {
        if rows == 0
            || columns == 0
            || !width.is_power_of_two()
            || width > 64
            || !columns.is_multiple_of(width)
        {
            return Err(Error::Shape("Metal activation grouping"));
        }
        Ok(Self {
            rows: u32::try_from(rows).map_err(|_| Error::Shape("Metal activation row extent"))?,
            columns: u32::try_from(columns)
                .map_err(|_| Error::Shape("Metal activation column extent"))?,
            width: width as u32,
        })
    }

    fn cells(self) -> usize {
        // Both dimensions were narrowed to u32. macOS targets are 64-bit.
        self.rows as usize * self.columns as usize
    }

    fn dispatch(self, lanes: usize) -> (usize, u128) {
        let groups = (self.columns / self.width) as usize;
        let blocks = groups.div_ceil(lanes);
        let work = blocks as u128 * lanes as u128 * self.rows as u128 * self.width as u128 * 2;
        (blocks, work)
    }
}

pub(super) struct RawRows {
    buffer: Buffer<i32>,
    rows: usize,
    columns: usize,
    queue: Retained<ProtocolObject<dyn MTLCommandQueue>>,
}

fn checked_extent(rows: Range<usize>, total: usize, stride: usize) -> Result<Range<usize>> {
    if rows.start >= rows.end || rows.end > total {
        return Err(Error::Shape("Metal resident row range"));
    }
    let elements = |row: usize| {
        row.checked_mul(stride)
            .ok_or(Error::Shape("Metal resident row extent"))
    };
    Ok(elements(rows.start)?..elements(rows.end)?)
}

/// Immutable raw rows, retaining the source allocation for the borrow.
pub(super) struct RawView<'a> {
    pub(super) buffer: &'a Buffer<i32>,
    pub(super) elements: Range<usize>,
}

impl RawRows {
    pub(super) fn from_buffer(
        device: &Device,
        buffer: Buffer<i32>,
        rows: usize,
        columns: usize,
    ) -> Result<Self> {
        if rows == 0 || columns == 0 || rows.checked_mul(columns) != Some(buffer.len) {
            return Err(Error::Shape("Metal resident raw layout"));
        }
        Ok(Self {
            buffer,
            rows,
            columns,
            queue: device.queue.clone(),
        })
    }

    pub(super) fn view(
        &self,
        device: &Device,
        rows: Range<usize>,
        columns: usize,
    ) -> Result<RawView<'_>> {
        device.check_input_queue(&self.queue)?;
        if columns != self.columns {
            return Err(Error::Shape("Metal resident raw columns"));
        }
        Ok(RawView {
            buffer: &self.buffer,
            elements: checked_extent(rows, self.rows, columns)?,
        })
    }
}

/// Converts the projection and feed-forward cell ABI into scalar rows.
pub(super) struct RowTransfers {
    queue: Retained<ProtocolObject<dyn MTLCommandQueue>>,
    unpack: Retained<Pipeline>,
    unpack_lanes: usize,
    copy: Retained<Pipeline>,
    copy_lanes: usize,
}

pub(super) fn check_download_layout<T>(elements: usize, out: &[T]) -> Result<()> {
    if out.len() != elements || !size_of::<T>().is_multiple_of(4) {
        return Err(Error::Shape("Metal resident download layout"));
    }
    Ok(())
}

pub(super) struct CheckedRows {
    pub(super) rows: RawRows,
    counts: Buffer<u64>,
    columns: usize,
}

impl CheckedRows {
    /// A deferred completion check. Counts remain in original token order.
    pub(super) fn check(&self, device: &Device, stats: &mut Submission) -> Result<&[u64]> {
        // SAFETY: unpack wrote each row's count in shared storage and drained.
        let counts = unsafe { device.download_shared(&self.counts, stats)? };
        if counts.iter().any(|&count| count > self.columns as u64) {
            return Err(device.resource(
                Phase::Completion,
                ResourceKind::Work,
                Cause::Device,
                1,
                0,
            ));
        }
        Ok(counts)
    }
}

impl RowTransfers {
    pub(super) fn new(device: &Device) -> Result<Self> {
        let mut setup = device.reserve(
            Amounts::default().with(ResourceKind::SetupCalls, 3),
            Phase::Setup,
        )?;
        let account = device.account.as_ref();
        let library = setup_call(&mut setup, || {
            compile_library(&device.object, shader!("packing.metal"), account)
        })?;
        let mut kernel = |name| -> Result<_> {
            let pipe = setup_call(&mut setup, || {
                compile_pipeline(&device.object, &library, name, account)
            })?;
            let lanes = pipe
                .threadExecutionWidth()
                .min(pipe.maxTotalThreadsPerThreadgroup())
                .min(device.object.maxThreadsPerThreadgroup().width);
            if lanes == 0 {
                return Err(Error::Projection("Metal row transfer threadgroup size"));
            }
            Ok((pipe, lanes))
        };
        let (unpack, unpack_lanes) = kernel("unpack_activation_cells")?;
        let (copy, copy_lanes) = kernel("copy_linear_words")?;
        Ok(Self {
            queue: device.queue.clone(),
            unpack,
            unpack_lanes,
            copy,
            copy_lanes,
        })
    }

    pub(super) fn unpack(
        &self,
        device: &Device,
        cells: &Buffer<[i32; 2]>,
        rows: usize,
        columns: usize,
        stats: &mut Submission,
    ) -> Result<CheckedRows> {
        device.check_input_queue(&self.queue)?;
        if rows == 0 || columns == 0 || rows.checked_mul(columns) != Some(cells.len) {
            return Err(Error::Shape("Metal unpacked cell layout"));
        }
        let columns_u32 =
            u32::try_from(columns).map_err(|_| Error::Shape("Metal unpacked row width"))?;
        u32::try_from(rows).map_err(|_| Error::Shape("Metal unpacked row count"))?;
        let scratch = (self.unpack_lanes * size_of::<u64>()).next_multiple_of(16);
        let work = (columns.div_ceil(self.unpack_lanes) as u128 + 1)
            * self.unpack_lanes as u128
            * rows as u128;
        let mut hold = device.reserve(
            command_demand(work).with(ResourceKind::ScratchBytes, scratch as u128),
            Phase::Forward,
        )?;
        cells.record_reuse()?;
        let values = Buffer::with_storage(device, cells.len, false)?;
        let counts = Buffer::new(device, rows)?;
        autoreleasepool(|_| {
            device.submit_metered(stats, &mut hold, work, |command, _| {
                let enc = encoder(command, &self.unpack)?;
                // SAFETY: checked extents cover the full grid of disjoint rows.
                // One u64 scratch slot is allocated for each lane.
                unsafe {
                    bind(&enc, &[&cells.object, &values.object, &counts.object]);
                    constant(&enc, 3, &columns_u32);
                    enc.setThreadgroupMemoryLength_atIndex(scratch, 0);
                }
                dispatch(&enc, rows, 1, self.unpack_lanes);
                #[cfg(test)]
                trace_dispatch_work(
                    "unpack_activation_cells",
                    (columns + self.unpack_lanes) as u128 * rows as u128,
                    (columns.div_ceil(self.unpack_lanes) as u128 + 1) * self.unpack_lanes as u128,
                );
                enc.endEncoding();
                Ok(())
            })
        })?;
        Ok(CheckedRows {
            rows: RawRows::from_buffer(device, values, rows, columns)?,
            counts,
            columns,
        })
    }

    /// Copy an initialized device result into shared storage for publication
    /// or explicit instrumentation. The caller chooses which reads to meter.
    pub(super) fn download<T: Copy>(
        &self,
        device: &Device,
        buffer: &Buffer<T>,
        out: &mut [T],
        stats: &mut Submission,
    ) -> Result<()> {
        device.check_input_queue(&self.queue)?;
        check_download_layout(buffer.len, out)?;
        let bytes = device.buffer_bytes::<T>(buffer.len)?;
        let words = bytes / 4;
        let lanes = self.copy_lanes;
        let max_pitch = u32::MAX as usize / lanes * lanes;
        let pitch = words.min(max_pitch).div_ceil(lanes) * lanes;
        let height = words.div_ceil(pitch);
        u32::try_from(height).map_err(|_| Error::Shape("Metal resident copy grid"))?;
        let work = pitch as u128 * height as u128;
        let mut hold = device.reserve(
            command_demand(work)
                .with(ResourceKind::DeviceCopyCalls, 1)
                .with(ResourceKind::DeviceCopyBytes, bytes as u128),
            Phase::Forward,
        )?;
        buffer.record_reuse()?;
        let shared = Buffer::<T>::new(device, buffer.len)?;
        let copy = issue(&mut hold, DeviceCall::Copy(bytes as u128))?;
        let copied = autoreleasepool(|_| {
            device.submit_metered(stats, &mut hold, work, |command, _| {
                let enc = encoder(command, &self.copy)?;
                // SAFETY: both allocations cover exactly the same number of
                // words, and the shader guards the padded tail.
                unsafe {
                    bind(&enc, &[&buffer.object, &shared.object]);
                    constant(&enc, 2, &[words as u64, pitch as u64]);
                }
                dispatch(&enc, pitch / lanes, height, lanes);
                #[cfg(test)]
                trace_dispatch_work("copy_linear_words", words as u128, lanes as u128);
                enc.endEncoding();
                Ok(())
            })
        });
        finish(copy, &copied);
        copied?;
        stats.device_copies += 1;
        stats.device_copy_bytes += bytes;
        // SAFETY: the synchronous copy initialized this shared allocation
        // from the supplied device result and has no outstanding writers.
        out.copy_from_slice(unsafe { device.download_shared(&shared, stats)? });
        Ok(())
    }
}

/// A logical row slice over the device-owned codes and maxima.
#[allow(dead_code, reason = "the resident router will bind checked slices")]
pub(super) struct PackedView<'a> {
    pub(super) codes: &'a Buffer<i8>,
    pub(super) scales: &'a Buffer<u32>,
    pub(super) code_elements: Range<usize>,
    pub(super) scale_elements: Range<usize>,
}

impl Inputs {
    pub(super) fn view(
        &self,
        device: &Device,
        rows: Range<usize>,
        columns: usize,
        width: usize,
    ) -> Result<PackedView<'_>> {
        device.check_input_queue(&self.queue)?;
        if columns != self.columns || width != self.width {
            return Err(Error::Shape("Metal resident packed grouping"));
        }
        Ok(PackedView {
            codes: &self.codes,
            scales: &self.scales,
            code_elements: checked_extent(rows.clone(), self.tokens, columns)?,
            scale_elements: checked_extent(rows, self.tokens, columns / width)?,
        })
    }
}

impl Device {
    pub(crate) fn uses_device_packing(&self) -> bool {
        self.packer.is_some()
    }

    pub(crate) fn pack_inputs(
        &self,
        inputs: &[&[i32]],
        columns: usize,
        width: usize,
        stats: &mut Submission,
    ) -> Result<Inputs> {
        autoreleasepool(|_| {
            let raw = self.upload_raw_rows(inputs, columns, width, stats)?;
            self.pack_raw_rows(&raw, width, stats)
        })
    }

    pub(super) fn upload_raw_rows(
        &self,
        inputs: &[&[i32]],
        columns: usize,
        width: usize,
        stats: &mut Submission,
    ) -> Result<RawRows> {
        let layout = Geometry::new(inputs.len(), columns, width)?;
        let bytes = self.buffer_bytes::<i32>(layout.cells())?;
        // Validate the full request before touching any shared storage.
        for input in inputs {
            if input.len() != columns {
                return Err(Error::Shape("Metal activation row columns"));
            }
            if input
                .iter()
                .any(|value| value.unsigned_abs() > ACTIVATION_MAX as u32)
            {
                return Err(Error::Domain("activation range"));
            }
        }
        let mut traffic = self.reserve(
            Amounts::default()
                .with(ResourceKind::UploadCalls, inputs.len() as u128)
                .with(ResourceKind::UploadBytes, bytes as u128),
            Phase::Forward,
        )?;
        let mut buffer = Buffer::new(self, layout.cells())?;
        for (row, input) in inputs.iter().enumerate() {
            buffer.upload_metered(row * columns, input, &mut stats.transfers, &mut traffic)?;
        }
        Ok(RawRows {
            buffer,
            rows: inputs.len(),
            columns,
            queue: self.queue.clone(),
        })
    }

    fn pack_raw_rows(&self, raw: &RawRows, width: usize, stats: &mut Submission) -> Result<Inputs> {
        self.pack_resident(
            raw.view(self, 0..raw.rows, raw.columns)?,
            raw.columns,
            width,
            stats,
        )
    }

    pub(super) fn pack_resident(
        &self,
        view: RawView<'_>,
        columns: usize,
        width: usize,
        stats: &mut Submission,
    ) -> Result<Inputs> {
        if columns == 0
            || view.elements != (0..view.buffer.len)
            || !view.buffer.len.is_multiple_of(columns)
        {
            return Err(Error::Shape("Metal packing needs full resident rows"));
        }
        let rows = view.buffer.len / columns;
        let kernel = self
            .packer
            .as_ref()
            .ok_or(Error::Projection("Metal packing pipeline unavailable"))?;
        let layout = Geometry::new(rows, columns, width)?;
        let (blocks, work) = layout.dispatch(kernel.lanes);
        let mut hold = self.reserve(command_demand(work), Phase::Forward)?;
        view.buffer.record_reuse()?;
        // Tracked private storage stays on the device. Shared output is
        // used only in the audit so instrumentation can inspect all groups.
        #[cfg(test)]
        let audit = stats.trace.audit;
        #[cfg(not(test))]
        let audit = false;
        let codes = Buffer::with_storage(self, layout.cells(), audit)?;
        let scales = Buffer::with_storage(self, layout.cells() / width, audit)?;
        #[cfg(test)]
        let (codes, scales) = {
            let (mut codes, mut scales) = (codes, scales);
            if audit {
                self.poison(&mut codes, i8::MIN, stats)?;
                self.poison(&mut scales, u32::MAX, stats)?;
            }
            (codes, scales)
        };
        let params = Params {
            columns: layout.columns,
            width: layout.width,
        };
        self.submit_metered(stats, &mut hold, work, |command, _| {
            let encoder = encoder(command, &kernel.pipeline)?;
            debug_assert_eq!(view.elements, 0..layout.cells());
            // SAFETY: the ready raw view and checked geometry cover the
            // entire grid, and the guarded tail cannot write past a row.
            // The three buffers outlive this synchronous submission.
            unsafe {
                bind(
                    &encoder,
                    &[&view.buffer.object, &codes.object, &scales.object],
                );
                constant(&encoder, 3, &params);
            }
            dispatch(&encoder, blocks, rows, kernel.lanes);
            #[cfg(test)]
            trace_lane_work("pack_activations", columns / width, rows, 2 * width as u128);
            encoder.endEncoding();
            Ok(())
        })?;
        #[cfg(test)]
        {
            stats.trace.packs += 1;
            stats.trace.pack_work += work;
            stats.trace.packed_cells += layout.cells();
            stats.trace.pack_gpu_ns = stats.gpu_ns;
        }
        Ok(Inputs {
            codes,
            scales,
            tokens: rows,
            columns,
            width,
            queue: self.queue.clone(),
        })
    }
}

#[cfg(test)]
#[derive(Default)]
pub(super) struct Trace {
    audit: bool,
    packs: usize,
    pack_work: u128,
    packed_cells: usize,
    pack_gpu_ns: Option<u64>,
    pub(super) projection_launches: usize,
    pub(super) head_launches: usize,
    pub(super) consumer_work: u128,
    instrumentation: TransferCounts,
}

#[cfg(test)]
impl Device {
    pub(super) fn poison<T: Copy>(
        &self,
        buffer: &mut Buffer<T>,
        value: T,
        stats: &mut Submission,
    ) -> Result<()> {
        let mut values = Vec::new();
        values
            .try_reserve_exact(buffer.len)
            .map_err(|_| Error::Allocation("Metal audit poison"))?;
        values.resize(buffer.len, value);
        let mut hold = self.reserve(
            Amounts::default().with(ResourceKind::UploadCalls, 1).with(
                ResourceKind::UploadBytes,
                size_of_val(values.as_slice()) as u128,
            ),
            Phase::Forward,
        )?;
        buffer.upload_metered(0, &values, &mut stats.trace.instrumentation, &mut hold)
    }

    fn audit_packed<'a>(
        &self,
        inputs: &'a Inputs,
        stats: &mut Submission,
    ) -> Result<(&'a [i8], &'a [u32])> {
        assert!(stats.trace.audit && stats.trace.packs > 0);
        let mut hold = self.reserve(
            Amounts::default()
                .with(ResourceKind::DownloadCalls, 2)
                .with(
                    ResourceKind::DownloadBytes,
                    inputs.codes.len as u128 + inputs.scales.len as u128 * 4,
                ),
            Phase::Forward,
        )?;
        // SAFETY: this test requested shared buffers and returned from a
        // completed pack command. Inputs expose no mutable alias.
        unsafe {
            let codes = inputs
                .codes
                .read_metered(&mut stats.trace.instrumentation, &mut hold)?;
            let scales = inputs
                .scales
                .read_metered(&mut stats.trace.instrumentation, &mut hold)?;
            Ok((codes, scales))
        }
    }
}

#[cfg(test)]
fn pilot_limits() -> Amounts {
    use ResourceKind::*;
    // The test changes individual credits around measured demand.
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
fn assert_same<T: std::fmt::Debug + PartialEq>(actual: &[T], expected: &[T], field: &str) {
    assert_eq!(actual.len(), expected.len(), "{field} length");
    if let Some((index, (got, want))) = actual
        .iter()
        .zip(expected)
        .enumerate()
        .find(|(_, (got, want))| got != want)
    {
        panic!("{field}[{index}] expected {want:?}, got {got:?}");
    }
}

#[cfg(test)]
fn fixture_rows(columns: usize, width: usize) -> [Vec<i32>; 3] {
    [
        vec![0; columns],
        (0..columns)
            .map(|i| {
                let group = i / width;
                let position = i % width;
                match group % 4 {
                    0 => [254, 1, 3, -1, -3][position % 5],
                    1 => [-254, -1, -3, 1, 3][position % 5],
                    2 => [ACTIVATION_MAX, -ACTIVATION_MAX, 0, 1, -1][position % 5],
                    _ => (position as i32 - 7) * 114,
                }
            })
            .collect(),
        (0..columns).map(|i| (i as i32 % 31 - 17) * 123).collect(),
    ]
}

#[cfg(test)]
fn audit_groups(device: &Device, inputs: &[&[i32]], width: usize) -> Result<(Vec<i8>, Vec<u32>)> {
    let mut stats = Submission::default();
    stats.trace.audit = true;
    let columns = inputs[0].len();
    let raw = device.upload_raw_rows(inputs, columns, width, &mut stats)?;
    let packed = device.pack_raw_rows(&raw, width, &mut stats)?;
    let (codes, scales) = device.audit_packed(&packed, &mut stats)?;
    assert_eq!(stats.submissions, 1);
    assert_eq!(stats.completion_waits, 1);
    assert_eq!(stats.trace.packs, 1);
    assert_eq!(stats.trace.packed_cells, columns * inputs.len());
    assert!(stats.trace.pack_work >= (2 * columns * inputs.len()) as u128);
    assert!(stats.trace.pack_gpu_ns.is_some_and(|ns| ns > 0));
    assert_eq!(
        stats.transfers,
        TransferCounts {
            uploads: inputs.len(),
            upload_bytes: columns * inputs.len() * 4,
            ..TransferCounts::default()
        }
    );
    let audit_bytes = codes.len() + scales.len() * 4;
    assert_eq!(
        stats.trace.instrumentation,
        TransferCounts {
            uploads: 2,
            upload_bytes: audit_bytes,
            readbacks: 2,
            readback_bytes: audit_bytes,
        }
    );
    let view = router::RouterRows::new(device, &packed, 1..2, columns, width)?.0;
    assert_eq!(view.code_elements, columns..2 * columns);
    assert_eq!(view.scale_elements, columns / width..2 * columns / width);
    assert_eq!(view.codes.len, codes.len());
    assert_eq!(view.scales.len, scales.len());
    assert!(router::RouterRows::new(device, &packed, 0..1, columns, width / 2).is_err());
    let raw_slice = columns..2 * columns;
    let kda = kda::KdaRows::new(device, &raw, 1..2, columns / width, width)?;
    assert_eq!(kda.values.elements, raw_slice);
    assert_eq!(kda.channels, width);
    let mix = mixing::MixingRows::new(device, &raw, 1..2, columns / width, width)?;
    assert_eq!(mix.values.elements, raw_slice);
    assert_eq!(mix.stream_width, width);
    assert_eq!(
        nonlinear::NonlinearRows::new(device, &raw, 1..2, columns)?
            .0
            .elements,
        raw_slice
    );
    assert_eq!(
        sparse::SparseRows::new(device, &raw, 1..2, columns)?
            .0
            .elements,
        raw_slice
    );
    assert!(
        sparse::SparseRows::new(device, &raw, inputs.len()..inputs.len() + 1, columns).is_err()
    );
    assert!(kda::KdaRows::new(device, &raw, 0..1, usize::MAX, 2).is_err());

    for (row, input) in inputs.iter().enumerate() {
        let (expected_codes, expected_scales) =
            nacre_scorer::weights::quantize_activations(input, width)?;
        let code_range = row * columns..(row + 1) * columns;
        let groups = columns / width;
        let scale_range = row * groups..(row + 1) * groups;
        assert_same(
            &codes[code_range],
            &expected_codes,
            &format!("width {width} row {row} codes"),
        );
        assert_same(
            &scales[scale_range],
            &expected_scales,
            &format!("width {width} row {row} maxima"),
        );
    }
    Ok((codes.to_vec(), scales.to_vec()))
}

#[cfg(test)]
fn check_packing_admission(device: &mut Device, placement: Placement) -> Result<()> {
    use ResourceKind::*;
    use nacre_scorer::allowance::Cancellation;
    let rows = fixture_rows(64, 16);
    let inputs = rows.each_ref().map(Vec::as_slice);
    let measured = Meter::new(pilot_limits(), Cancellation::default());
    device.account = Some((measured.clone(), placement));
    let expected = audit_groups(device, &inputs, 16)?;
    let usage = measured.usage();
    assert_eq!(usage.live, Amounts::default());
    assert_eq!(usage.held, Amounts::default());
    assert_eq!(usage.failed, Amounts::default());
    assert_eq!(usage.uncertain, Amounts::default());
    assert_eq!(usage.attempted, usage.completed);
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
        let demand = usage.attempted.get(kind).max(usage.peak_held.get(kind));
        // Reservations for consumables span different calls. Attempted is
        // their total, while peak held is the concurrent storage demand.
        assert!(demand > 0, "{kind:?}");
        for limit in [0, demand - 1, demand, demand + 1] {
            let meter = Meter::new(pilot_limits().with(kind, limit), Cancellation::default());
            device.account = Some((meter.clone(), placement));
            let actual = audit_groups(device, &inputs, 16);
            if limit < demand {
                assert!(
                    matches!(actual, Err(Error::Resource(resource))
                    if resource.kind == kind && resource.cause == Cause::Limit),
                    "{kind:?} {limit} {actual:?}"
                );
            } else {
                assert_eq!(actual?, expected, "{kind:?} {limit}");
            }
            let actual = meter.usage();
            assert!(actual.attempted.get(kind) <= limit);
            assert!(actual.peak_held.get(kind) <= limit);
            assert_eq!(actual.live, Amounts::default());
            assert_eq!(actual.held, Amounts::default());
        }
        println!("pack admission {kind:?} demand={demand}");
    }
    device.account = Some((measured, placement));
    let cancel = Cancellation::default();
    let meter = Meter::new(pilot_limits(), cancel.clone());
    device.account = Some((meter.clone(), placement));
    cancel.cancel();
    assert!(matches!(audit_groups(device, &inputs, 16),
        Err(Error::Resource(resource)) if resource.cause == Cause::Cancelled));
    assert_eq!(meter.usage().attempted, Amounts::default());
    device.account = Some((
        Meter::new(pilot_limits(), Cancellation::default()),
        placement,
    ));
    Ok(())
}

#[cfg(test)]
fn i128_reference(
    weights: crate::ProjectionWeights<'_>,
    input: &[i32],
) -> Result<ProjectionOutput> {
    let width = weights.group_width();
    let (codes, scales) = nacre_scorer::weights::quantize_activations(input, width)?;
    let mut values = Vec::new();
    let mut saturations = 0;
    const DIVISOR: i128 = 270_599_716_864;
    for row in 0..weights.rows {
        let mut group = 0;
        let mut sum = 0i128;
        for segment in weights.row_segments(row)? {
            for (weight_codes, &weight_scale) in
                segment.codes.chunks_exact(width).zip(segment.scales)
            {
                let activation_scale = scales[group];
                if weight_scale != 0 && activation_scale != 0 {
                    let dot = weight_codes
                        .iter()
                        .zip(&codes[group * width..][..width])
                        .map(|(&w, &a)| i128::from(w) * i128::from(a))
                        .sum::<i128>();
                    sum += dot * i128::from(activation_scale) * i128::from(weight_scale);
                }
                group += 1;
            }
        }
        assert_eq!(group, scales.len());
        let quotient = sum.abs() / DIVISOR;
        let remainder = sum.abs() % DIVISOR;
        let increment = remainder * 2 > DIVISOR || (remainder * 2 == DIVISOR && quotient % 2 == 1);
        let rounded = (quotient + i128::from(increment)) * sum.signum();
        let limit = i128::from(ACTIVATION_MAX);
        let clamped = rounded.clamp(-limit, limit);
        values.push(clamped as i32);
        saturations += u64::from(rounded != clamped);
    }
    Ok(ProjectionOutput {
        values,
        saturations,
    })
}

#[cfg(test)]
fn assert_projections(actual: &[ProjectionOutput], expected: &[ProjectionOutput], field: &str) {
    assert_eq!(actual.len(), expected.len(), "{field} tokens");
    for (token, (actual, expected)) in actual.iter().zip(expected).enumerate() {
        assert_same(
            &actual.values,
            &expected.values,
            &format!("{field} token {token}"),
        );
        assert_eq!(
            actual.saturations, expected.saturations,
            "{field} token {token} clamps"
        );
    }
}

#[cfg(test)]
fn exercise_pair(device: &Device, placement: Placement) -> Result<()> {
    use crate::{GroupProjector, Projector};
    use ResourceKind::*;
    use nacre_scorer::QuantizedMatrix;
    use nacre_store::Geometry;

    let meter = &device.account.as_ref().unwrap().0;
    let columns = 48;
    let matrix_rows = 257;
    let values: Vec<_> = (0..matrix_rows * columns)
        .map(|i| (i as i32 % 17 - 8) as f32 * 0.125)
        .collect();
    let fixture = QuantizedMatrix::new(
        "fixture.down_proj.weight",
        Geometry::linear(&[matrix_rows, columns]).unwrap(),
        &values,
    )?;
    let mut first = fixture.view();
    first.rows = 31;
    let mut second = fixture.view();
    second.first_row = 32;
    second.rows = matrix_rows - 32;
    let widths = [first.group_width(), second.group_width()];
    assert_eq!(widths, [16, 16]);

    let rows = fixture_rows(columns, widths[0]);
    let input = [rows[1].as_slice(), &rows[0], &rows[2], &rows[1], &rows[2]];
    let expected = [first, second].map(|weights| {
        input
            .iter()
            .map(|row| i128_reference(weights, row).unwrap())
            .collect::<Vec<_>>()
    });
    let started = std::time::Instant::now();
    let matrix = device.upload(fixture.view().blocks(), None)?;
    let legacy = Device::with_cooperative_projection(true).unwrap();
    let legacy_matrix = legacy.upload(fixture.view().blocks(), None)?;
    println!(
        "pair setup including both weight uploads and host-pack control compilation {:?}",
        started.elapsed()
    );
    let views = [first, second].map(|weights| Projection {
        matrix: &matrix,
        first_row: weights.first_row,
        rows: weights.rows,
    });
    let stale = legacy.upload_inputs(
        columns,
        widths[0],
        1,
        &[0; 48],
        &[0; 3],
        &mut TransferCounts::default(),
    )?;
    assert!(matches!(device.check_projection(views[0], &stale),
        Err(Error::Resource(resource)) if resource.cause == Cause::StaleBinding && resource.placement == placement));
    let before = meter.usage();
    let mut stats = Submission::default();
    let raw = device.upload_raw_rows(&input, columns, widths[0], &mut stats)?;
    let packed = device.pack_raw_rows(&raw, widths[0], &mut stats)?;
    let mut pair = device.prepare_pair(packed, [first.rows, second.rows])?;
    assert_eq!(stats.transfers.readbacks, 0);
    assert_eq!(stats.trace.packs, 1);
    let useful_pack = input.len() * columns * 2;
    assert!(stats.trace.pack_work >= useful_pack as u128);
    assert_eq!(
        meter.usage().completed.get(Work) - before.completed.get(Work),
        stats.trace.pack_work
    );

    let mut failed = Submission::default();
    device.poison(&mut pair.output, [i32::MIN, -1], &mut failed)?;
    device.fail_next.set(true);
    assert!(matches!(device.project_pair(&mut pair, views, &mut failed),
        Err(Error::Resource(resource)) if resource.kind == Submissions && resource.cause == Cause::Device));
    assert_eq!(failed.submissions, 0);
    assert_eq!(failed.transfers.readbacks, 0);

    let prior = meter.usage();
    device.fail_next_completion.set(true);
    assert!(matches!(device.project_pair(&mut pair, views, &mut failed),
        Err(Error::Resource(resource)) if resource.kind == Waits && resource.phase == Phase::Completion));
    assert_eq!(failed.submissions, 1);
    assert_eq!(failed.completion_waits, 1);
    assert_eq!(failed.failed_completions, 1);
    assert_eq!((failed.scalar_launches, failed.tile_launches), (0, 4));
    assert_eq!(failed.transfers.readbacks, 0);
    let failed_usage = meter.usage();
    assert_eq!(failed_usage.failed.get(Waits) - prior.failed.get(Waits), 1);
    let tile = device
        .tile
        .as_ref()
        .expect("cooperative activation-pack pipeline")
        .geometry(widths[0])?;
    let padded_tokens = input.len().next_multiple_of(tile.tokens);
    let issued_pair = (padded_tokens * (first.rows + second.rows) * columns) as u128;
    assert_eq!(
        failed_usage.failed.get(Work) - prior.failed.get(Work),
        issued_pair
    );
    assert_eq!(failed_usage.uncertain, Amounts::default());
    drop(pair);

    // From the same immutable raw rows, a fresh pack and pair must recover.
    let mut retry = Submission::default();
    let packed = device.pack_raw_rows(&raw, widths[0], &mut retry)?;
    let mut pair = device.prepare_pair(packed, [first.rows, second.rows])?;
    let output = device.project_pair(&mut pair, views, &mut retry)?;
    for (got, want) in output.iter().zip(&expected) {
        assert_projections(got, want, "repacked pair");
    }
    assert_eq!(retry.trace.packs, 1);
    assert_eq!(retry.trace.projection_launches, 2);
    assert_eq!((retry.scalar_launches, retry.tile_launches), (0, 2));
    assert_eq!(retry.trace.consumer_work, issued_pair);
    assert_eq!(retry.submissions, 2);
    assert_eq!(retry.completion_waits, 2);
    assert_eq!(
        retry.transfers,
        TransferCounts {
            readbacks: 1,
            readback_bytes: input.len() * (first.rows + second.rows) * size_of::<[i32; 2]>(),
            ..TransferCounts::default()
        }
    );

    // Explicit isolated CPU replay under the same meter. EP owns the whole
    // column retry in the production checked endpoint.
    let work = (input.len() * columns * (first.rows + second.rows)) as u128;
    let mut replay = meter.reserve(
        Amounts::default().with(Work, work),
        Phase::Replay,
        Placement::Cpu,
    )?;
    let attempt = replay.issue(DeviceCall::Work(work))?;
    let cpu = [first, second].map(|weights| GroupProjector.project_batch(weights, &input));
    for (got, want) in cpu.into_iter().zip(&expected) {
        assert_projections(&got?, want, "explicit CPU replay");
    }
    attempt.finish(Outcome::Completed);
    println!("isolated CPU replay work={work} device_submissions=0");

    let digest = expected
        .iter()
        .flatten()
        .flat_map(|row| row.values.iter().copied())
        .fold(0xcbf2_9ce4_8422_2325u64, |hash, value| {
            (hash ^ u64::from(value as u32)).wrapping_mul(0x100_0000_01b3)
        });
    let mut intervals = [[0u128; 3]; 2];
    let mut device_intervals = [[0u128; 3]; 2];
    for trial in 0..3 {
        for variant in [trial % 2, (trial + 1) % 2] {
            let start = std::time::Instant::now();
            let device = if variant == 0 { &legacy } else { device };
            let views = if variant == 0 {
                views.map(|view| Projection {
                    matrix: &legacy_matrix,
                    ..view
                })
            } else {
                views
            };
            let mut stats = Submission::default();
            let packed = crate::prepare_inputs(device, &input, columns, widths[0], &mut stats)?;
            let prepared_wall = start.elapsed();
            let mut pair = device.prepare_pair(packed, [first.rows, second.rows])?;
            let result = device.project_pair(&mut pair, views, &mut stats)?;
            assert_eq!((stats.scalar_launches, stats.tile_launches), (0, 2));
            for (got, want) in result.iter().zip(&expected) {
                assert_projections(got, want, "timed pair");
            }
            intervals[variant][trial] = start.elapsed().as_nanos();
            let projection_ns = stats
                .gpu_ns
                .filter(|&ns| ns > 0)
                .expect("pair GPU interval");
            let packing_ns = if variant == 0 {
                assert_eq!(stats.trace.packs, 0);
                assert_eq!(stats.submissions, 1);
                0
            } else {
                assert_eq!(stats.trace.packs, 1);
                assert_eq!(stats.submissions, 2);
                stats
                    .trace
                    .pack_gpu_ns
                    .filter(|&ns| ns > 0)
                    .expect("packing GPU interval")
            };
            assert_eq!(stats.completion_waits, stats.submissions);
            assert_eq!(stats.transfers.readbacks, 1);
            device_intervals[variant][trial] = u128::from(packing_ns) + u128::from(projection_ns);
            println!(
                "pair variant={variant} trial={trial} digest={digest:016x} prepare_wall_ns={} pack_gpu_ns={packing_ns} projection_gpu_ns={projection_ns} verified_wall_ns={} transfers={:?}",
                prepared_wall.as_nanos(),
                intervals[variant][trial],
                stats.transfers
            );
        }
    }
    for (variant, (wall, gpu)) in intervals.iter_mut().zip(&mut device_intervals).enumerate() {
        wall.sort_unstable();
        gpu.sort_unstable();
        println!(
            "pair variant={variant} median_wall_ns={} worst_wall_ns={} median_gpu_ns={} worst_gpu_ns={}",
            wall[1], wall[2], gpu[1], gpu[2]
        );
    }
    Ok(())
}

#[cfg(test)]
fn exercise_head(device: &Device) -> Result<()> {
    use nacre_scorer::{A, P, QuantizedMatrix, V, nonlinear::softmax};
    use nacre_store::Geometry;

    // The J/K head fixtures put nonzero groups in both physical column tiles
    // and tie the maximum across bands, including the first and last targets.
    let mut weights = vec![0.0; V * head::COLUMNS];
    for (row, left, right) in [
        (0, 1.0, 1.0),
        (255, 2.0, 0.0),
        (256, 0.0, 2.0),
        (1024, 1.0, -1.0),
        (V - 2, -1.0, -1.0),
        (V - 1, 1.0, 1.0),
    ] {
        weights[row * head::COLUMNS] = left;
        weights[row * head::COLUMNS + 256] = right;
    }
    let fixture = QuantizedMatrix::new(
        "lm_head.weight",
        Geometry::tiled_columns(V / 256, head::COLUMNS).unwrap(),
        &weights,
    )?;
    drop(weights);
    let cases = [
        (0, 0, 0),
        (A, A, V as u32 - 1),
        (19 * A, 19 * A, 0),
        (19 * A, 19 * A, 2),
        (ACTIVATION_MAX, ACTIVATION_MAX, V as u32 - 2),
        (3 * A, A, 256),
        (-3 * A, A, 1024),
        (16 * A, 16 * A, 2),
        (16 * A, 16 * A + 1, 2),
    ];
    let rows = cases.map(|(left, right, _)| {
        let mut row = [0; head::COLUMNS];
        row[0] = left;
        row[256] = right;
        row
    });
    let order = [0, 3, 5, 1, 6, 8, 2, 4, 7, 1];
    let inputs = order.map(|position| rows[position].as_slice());
    let targets = order.map(|position| cases[position].2);
    let expected: Vec<_> = rows
        .iter()
        .map(|row| i128_reference(fixture.view(), row))
        .collect::<Result<_>>()?;
    assert_eq!(softmax(&expected[0].values)?.sum(), V as u64 * P as u64);
    assert_eq!(softmax(&expected[3].values)?.masses()[2], 0);
    assert_eq!(expected[4].saturations, 5);
    for tied in [0, 255, 256, V - 1] {
        assert_eq!(expected[1].values[tied], 2 * A);
    }

    let ordered = order.map(|position| &expected[position]);
    verify_head(device, &fixture, &inputs, &targets, &ordered, "boundary")?;

    // Use the dense source and ordered inputs from the J/K timing controls
    // for a second full-logit audit, including both physical column tiles.
    let weights: Vec<f32> = (0..V * head::COLUMNS)
        .map(|i| ((((i * 43) ^ (i / head::COLUMNS * 317)) % 127) as i32 - 63) as f32 / 1024.0)
        .collect();
    let fixture = QuantizedMatrix::new(
        "lm_head.weight",
        Geometry::tiled_columns(V / 256, head::COLUMNS).unwrap(),
        &weights,
    )?;
    drop(weights);
    let hidden: [[i32; head::COLUMNS]; 4] = std::array::from_fn(|token| {
        std::array::from_fn(|i| (((i * 13 + token * 59) % 97) as i32 - 48) * (A / 32))
    });
    let inputs = hidden.each_ref().map(|input| input.as_slice());
    let targets = [0, V as u32 - 1, 257, 1024];
    let expected = hidden
        .each_ref()
        .map(|row| i128_reference(fixture.view(), row))
        .into_iter()
        .collect::<Result<Vec<_>>>()?;
    let ordered: Vec<_> = expected.iter().collect();
    verify_head(device, &fixture, &inputs, &targets, &ordered, "dense J/K")
}

#[cfg(test)]
fn verify_head(
    device: &Device,
    fixture: &nacre_scorer::QuantizedMatrix,
    inputs: &[&[i32]],
    targets: &[u32],
    expected: &[&ProjectionOutput],
    fixture_name: &str,
) -> Result<()> {
    use crate::{HeadLoss, HeadMax};
    use nacre_scorer::{V, nonlinear::softmax, token_loss};
    let mass: Vec<_> = expected
        .iter()
        .map(|row| softmax(&row.values))
        .collect::<Result<_>>()?;
    let digest = expected
        .iter()
        .flat_map(|row| &row.values)
        .fold(0xcbf2_9ce4_8422_2325u64, |hash, &value| {
            (hash ^ u64::from(value as u32)).wrapping_mul(0x100_0000_01b3)
        });
    let start = std::time::Instant::now();
    let matrix = device.upload(fixture.view().blocks(), None)?;
    println!(
        "head {fixture_name} weight_upload_wall={:?}",
        start.elapsed()
    );
    let view = Projection {
        matrix: &matrix,
        first_row: 0,
        rows: V,
    };
    let mut stats = Submission::default();
    let start = std::time::Instant::now();
    let packed =
        crate::prepare_inputs(device, inputs, head::COLUMNS, head::GROUP_WIDTH, &mut stats)?;
    let packed_wall = start.elapsed();
    assert_eq!(stats.trace.packs, 1);
    assert_eq!(stats.transfers.readbacks, 0);
    let pack_ns = stats
        .trace
        .pack_gpu_ns
        .filter(|&ns| ns > 0)
        .expect("head input pack GPU interval");
    let start = std::time::Instant::now();
    let mut exp = TransferCounts::default();
    device.prepare_exp(&mut exp)?;
    println!(
        "head exp setup wall={:?} transfers={exp:?}",
        start.elapsed()
    );
    for (label, mode, launches) in [
        ("maximum", head::Mode::Maximum, 2),
        ("loss", head::Mode::Loss, 4),
        ("audit", head::Mode::Audit, 4),
    ] {
        let mut stats = Submission::default();
        let start = std::time::Instant::now();
        let output = device.project_head(view, &packed, targets, mode, &mut stats)?;
        assert_eq!(output.reductions.len(), inputs.len());
        assert_eq!(stats.trace.head_launches, launches);
        assert!(stats.trace.consumer_work > 0);
        assert_eq!(stats.submissions, 1);
        assert_eq!(stats.completion_waits, 1);
        let audit = output.audit.as_ref();
        for (token, (result, wanted)) in output.reductions.into_iter().zip(expected).enumerate() {
            let target = targets[token];
            let peak = HeadMax {
                max: *wanted.values.iter().max().unwrap(),
                target: wanted.values[target as usize],
                clamps: wanted.saturations,
            };
            assert_eq!(result.peak, peak, "head {label} token {token}");
            if matches!(mode, head::Mode::Maximum) {
                assert_eq!(result.mass_sum, None);
            } else {
                let loss = HeadLoss::from_reduction(result)?;
                assert_eq!(loss.mass_sum, mass[token].sum());
                assert_eq!(loss.loss, token_loss(&wanted.values, target)?);
                if let Some((logits, masses)) = audit {
                    let range = token * V..(token + 1) * V;
                    assert_same(
                        &logits[range.clone()],
                        &wanted.values,
                        &format!("head token {token} logits"),
                    );
                    assert_same(
                        &masses[range.clone()],
                        mass[token].masses(),
                        &format!("head token {token} masses"),
                    );
                    // Host reference continuation from the returned logits.
                    assert_eq!(loss.loss, token_loss(&logits[range], target)?);
                }
            }
        }
        let audit_bytes = if audit.is_some() {
            inputs.len() * V * 8
        } else {
            0
        };
        let compact_words = if matches!(mode, head::Mode::Maximum) {
            4
        } else {
            6
        };
        assert_eq!(
            stats.transfers,
            TransferCounts {
                uploads: 1,
                upload_bytes: size_of_val(targets),
                readbacks: if audit.is_some() { 3 } else { 1 },
                readback_bytes: inputs.len() * compact_words * 4 + audit_bytes,
            }
        );
        let gpu_ns = stats
            .gpu_ns
            .filter(|&ns| ns > 0)
            .expect("head GPU interval");
        println!(
            "head {fixture_name} {label} digest={digest:016x} pack_wall={packed_wall:?} pack_gpu_ns={pack_ns} gpu_ns={gpu_ns} verified_wall={:?} transfers={:?} audit_readback_bytes={audit_bytes}",
            start.elapsed(),
            stats.transfers
        );
    }
    Ok(())
}

#[cfg(test)]
fn snapshot_fixtures() -> Result<[crate::QuantizedWeights; 6]> {
    use crate::QuantizedWeights;
    use nacre_model::{Config, Weights};
    use nacre_store::{Block, Manifest, Patch, Point, Release, Store, StructuralChange};

    struct FixtureDirectory(std::path::PathBuf);
    impl Drop for FixtureDirectory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    let path = std::env::temp_dir().join(format!(
        "nacre-mi-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
    ));
    std::fs::create_dir(&path).unwrap();
    let dir = FixtureDirectory(path);
    let store = Store::open(&dir.0).unwrap();
    let cfg = Config::nacre_tiny();
    let head = "lm_head.weight";
    let embed = "embed_tokens.weight";
    let gate = "layers.0.mlp.gate_proj.weight";
    let fixture = |config: Config, changed: bool| {
        let mut weights = Weights::zero(config).unwrap();
        weights.tensor_mut(embed).unwrap()[..cfg.h].fill(1.0);
        weights.tensor_mut("norm.weight").unwrap().fill(1.0);
        weights.tensor_mut(head).unwrap()[0] = if changed { 2.0 } else { 1.0 };
        weights.tensor_mut(gate).unwrap()[0] = 0.5;
        store.ingest(&weights).unwrap()
    };
    let baseline = fixture(cfg.clone(), false);
    let changed = fixture(cfg.clone(), true);
    let checked_patch = |before: &Manifest, after: &Manifest, weights: &QuantizedWeights| {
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
            .verify(before, |a, b| {
                assert_eq!([*a, *b], releases);
                Ok(())
            })
            .unwrap();
        assert_eq!(
            store
                .apply(&checked, |_, _| panic!("fixture fields are resident"))
                .unwrap(),
            after.model_hash()
        );
        weights.requantize(&store, &checked).unwrap()
    };
    let original = QuantizedWeights::from_store(&store, &baseline)?;
    let edited = checked_patch(&baseline, &changed, &original);
    let restored = checked_patch(&changed, &baseline, &edited);
    let cold_store = Store::open(&dir.0).unwrap();
    let reopened = QuantizedWeights::from_store(&cold_store, &baseline)?;
    let grow = |width| {
        nacre_store::transition_batch(&cfg, &[StructuralChange::Widen(Block::Main(0), width)])
            .unwrap()
    };
    let narrow_width = nacre_scorer::weights::CHUNK_ELEMENTS / cfg.h;
    let narrow_manifest = fixture(grow(narrow_width), true);
    let wide_manifest = fixture(grow(narrow_width + 16), true);
    let narrow = QuantizedWeights::from_store(&store, &narrow_manifest)?;
    let wide = checked_patch(&narrow_manifest, &wide_manifest, &narrow);
    let (a, b) = (&narrow.blocks(gate)?[0], &wide.blocks(gate)?[0]);
    assert_eq!(a.key().digest, b.key().digest);
    assert_ne!(a.key(), b.key());
    assert_ne!(a.codes().as_ptr(), b.codes().as_ptr());

    Ok([original, edited, restored, reopened, narrow, wide])
}

#[cfg(test)]
fn exercise_snapshots(placement: Placement) -> Result<()> {
    use crate::{MetalProjector, Projector, WarmStats};
    use nacre_scorer::{A, Scorer, Sequence, allowance::Cancellation};
    let [original, edited, restored, reopened, narrow, wide] = snapshot_fixtures()?;
    let head = "lm_head.weight";
    let embed = "embed_tokens.weight";
    let gate = "layers.0.mlp.gate_proj.weight";
    let columns = original.config().h;
    let meter = Meter::new(pilot_limits(), Cancellation::default());
    let mut setup = WarmStats::default();
    let base = MetalProjector::new_metered(&original, meter.clone(), placement, &mut setup)?;
    assert_eq!(
        base.scoring_binding(),
        Some((original.binding(), placement))
    );
    assert_eq!(setup.failed_device_calls, 0);
    let patched = base.for_snapshot(&edited)?;
    assert!(std::rc::Rc::ptr_eq(
        &base.tensors[embed],
        &patched.tensors[embed]
    ));
    assert!(!std::rc::Rc::ptr_eq(
        &base.tensors[head],
        &patched.tensors[head]
    ));
    let rolled = patched.for_snapshot(&restored)?;
    let grown_from = patched.for_snapshot(&narrow)?;
    let grown = grown_from.for_snapshot(&wide)?;
    assert!(std::rc::Rc::ptr_eq(
        &grown_from.tensors[embed],
        &grown.tensors[embed]
    ));
    assert!(!std::rc::Rc::ptr_eq(
        &grown_from.tensors[gate],
        &grown.tensors[gate]
    ));

    let input = vec![A; columns];
    let zero = vec![0; columns];
    let inputs = [input.as_slice(), zero.as_slice(), input.as_slice()];
    assert!(base.project_batch(edited.matrix(head)?, &inputs).is_err());
    assert!(grown.project_batch(narrow.matrix(gate)?, &inputs).is_err());
    for (projection, model, name) in [
        (&base, &original, head),
        (&patched, &edited, head),
        (&rolled, &restored, head),
        (&base, &reopened, head),
        (&grown_from, &narrow, gate),
        (&grown, &wide, gate),
    ] {
        let mut weights = model.matrix(name)?;
        weights.rows = 7;
        let expected = inputs
            .iter()
            .map(|input| i128_reference(weights, input))
            .collect::<Result<Vec<_>>>()?;
        let actual = projection.project_batch(weights, &inputs)?;
        assert_projections(&actual, &expected, name);
        assert!(projection.take_warm_stats().completion_waits >= 2);
    }

    let jobs = [
        Sequence {
            ids: vec![0, 0, 0, 1, 0],
            first: 3,
        },
        Sequence {
            ids: vec![0, (nacre_scorer::V - 1) as u32, 1],
            first: 1,
        },
        Sequence {
            ids: vec![1, 0],
            first: 1,
        },
    ];
    let cpu = Scorer::from_quantized(reopened);
    let expected = jobs
        .iter()
        .map(|job| {
            cpu.score_with_diagnostics(std::slice::from_ref(job))
                .map(|mut scores| scores.remove(0))
        })
        .collect::<Result<Vec<_>>>()?;
    let gpu = Scorer::from_quantized_with_projector(original, base);
    assert_eq!(gpu.score_prefill(&jobs, 2)?, expected);
    let (profiled, counters) = gpu.score_prefill_profiled(&jobs, 2)?;
    assert_eq!(profiled, expected);
    assert_eq!(counters.fallbacks, Default::default());
    let reordered = [jobs[2].clone(), jobs[0].clone(), jobs[1].clone()];
    assert_eq!(
        gpu.score_prefill(&reordered, 3)?,
        [expected[2], expected[0], expected[1]]
    );
    println!(
        "authenticated tiny, one head group change, rollback, cold reopen, growth reusing bytes and ragged/reordered scores passed"
    );
    Ok(())
}

#[test]
fn packing_cpu_fixtures_and_extents() -> Result<()> {
    use crate::{GroupProjector, Projector};
    use nacre_scorer::{A, allowance::Cancellation};
    let [original, edited, restored, reopened, narrow, wide] = snapshot_fixtures()?;
    let input = vec![A; original.config().h];
    let head = "lm_head.weight";
    let expected = i128_reference(original.row(head, 0)?, &input)?;
    assert_ne!(i128_reference(edited.row(head, 0)?, &input)?, expected);
    assert_eq!(i128_reference(restored.row(head, 0)?, &input)?, expected);
    assert_eq!(
        GroupProjector.project(reopened.row(head, 0)?, &input)?,
        expected
    );
    let gate = "layers.0.mlp.gate_proj.weight";
    assert!(wide.matrix(gate)?.rows > narrow.matrix(gate)?.rows);
    assert_eq!(
        i128_reference(wide.row(gate, 0)?, &input)?,
        i128_reference(narrow.row(gate, 0)?, &input)?
    );
    let largest = Geometry::new(u32::MAX as usize, u32::MAX as usize, 1)?;
    assert_eq!(largest.cells() as u128, u128::from(u32::MAX).pow(2));
    assert!(Geometry::new(u32::MAX as usize + 1, 64, 64).is_err());
    assert!(Geometry::new(1, 63, 64).is_err());
    assert!(Geometry::new(0, 64, 64).is_err());
    assert!(checked_extent(1..2, 2, usize::MAX).is_err());
    assert!(checked_extent(0..0, 1, 64).is_err());

    let placement = Placement::Metal {
        registry_id: 0,
        queue: 0,
    };
    let setup = ResourceKind::SetupCalls;
    let limit = pilot_limits().with(setup, Device::SETUP_CALLS - 1);
    let meter = Meter::new(limit, Cancellation::default());
    assert!(matches!(Device::new_metered(meter.clone(), placement),
        Err(Error::Resource(resource))
            if resource.kind == setup
                && resource.requested == Device::SETUP_CALLS
                && resource.available == Device::SETUP_CALLS - 1));
    assert_eq!(meter.usage().attempted, Amounts::default());

    let shape = Geometry::new(3, 64, 16)?;
    let (_, work) = shape.dispatch(32);
    let budget = command_demand(work);
    let meter = Meter::new(budget, Cancellation::default());
    let hold = meter.reserve(budget, Phase::Forward, placement)?;
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                assert!(matches!(meter.reserve(budget, Phase::Forward, placement),
                Err(Error::Resource(resource))
                    if resource.kind == ResourceKind::Work && resource.available == 0));
            })
            .join()
            .unwrap();
    });
    drop(hold);
    let _hold = meter.reserve(budget, Phase::Forward, placement)?;
    println!("CPU fixture and extent control, zero real device work");
    Ok(())
}

#[test]
fn pilot_metal_activation_pack() -> Result<()> {
    use nacre_scorer::allowance::Cancellation;
    let placement = Device::system_placement(0)
        .expect("the Metal activation-pack pilot requires a usable MTLDevice");
    let meter = Meter::new(pilot_limits(), Cancellation::default());
    let start = std::time::Instant::now();
    let mut device = Device::new_metered(meter.clone(), placement)?;
    let lanes = device.packer.as_ref().unwrap().lanes;
    println!(
        "Metal activation pack: {} placement={placement:?} kernel={ENTRY} lanes={lanes} compile_and_queue_wall={:?}",
        device.width_device_info(),
        start.elapsed()
    );
    assert_eq!(
        meter.usage().completed.get(ResourceKind::SetupCalls),
        Device::SETUP_CALLS
    );
    for width in [4, 16, 64] {
        for groups in [1, lanes.saturating_sub(1).max(1), lanes, lanes + 1] {
            let rows = fixture_rows(groups * width, width);
            let input = [rows[2].as_slice(), &rows[0], &rows[1]];
            audit_groups(&device, &input, width)?;
        }
    }
    let invalid = &[i32::MIN, 0, 0, 0];
    assert!(matches!(
        device.pack_inputs(&[invalid], 4, 4, &mut Submission::default()),
        Err(Error::Domain("activation range"))
    ));
    assert!(matches!(device.buffer_bytes::<i32>(usize::MAX),
        Err(Error::Resource(resource)) if resource.cause == Cause::SizeOverflow));
    check_packing_admission(&mut device, placement)?;
    exercise_pair(&device, placement)?;
    exercise_head(&device)?;
    exercise_snapshots(placement)?;
    let usage = device.account.as_ref().unwrap().0.usage();
    assert_eq!(
        usage.failed.get(ResourceKind::Waits),
        1,
        "one injected failed wait"
    );
    assert_eq!(usage.uncertain, Amounts::default());
    println!(
        "Metal activation pack: final EP usage (includes explicit CPU replay and the drained failed wait) {usage:?}"
    );
    Ok(())
}
