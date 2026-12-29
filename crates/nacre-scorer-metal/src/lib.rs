//! Metal implementation of the exact integer projection boundary (spec 03).
//! The crate is empty on other operating systems.
#![cfg(target_os = "macos")]
#![deny(unsafe_code)]

use std::alloc::Layout as AllocLayout;
use std::cell::Cell;
use std::fmt;
use std::rc::Rc;

use nacre_scorer::allowance::{Amounts, Hold, Meter, Phase, Placement, ResourceKind::HostBytes};
use nacre_scorer::finish::{Finish, FinishDevice};
use nacre_scorer::jobs::token_loss_from_denominator;
use nacre_scorer::weights::{CHUNK_ELEMENTS, SnapshotBinding, quantize_activations};
use nacre_scorer::{
    ChunkLayout, Error, GroupBlock, GroupBlockKey, GroupProjector, ProjectionOutput,
    ProjectionWeights, Projector, QuantizedWeights, Result, ScorerDefinitions, V,
};

/// A shader file from `src/`. This crate's unit tests read it as written.
/// Every other build reads the build.rs copy without the
/// `#if defined(NACRE_TEST_*)` sections, so no test kernel ships.
#[cfg(test)]
macro_rules! shader {
    ($name:literal) => {
        include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/src/", $name))
    };
}
#[cfg(not(test))]
macro_rules! shader {
    ($name:literal) => {
        include_str!(concat!(env!("OUT_DIR"), "/shaders/", $name))
    };
}

mod body;
pub use body::{
    MetalLinearLayer, MetalLinearOutput, MetalLinearRows, MetalLinearRun, MetalLinearScratch,
    MetalLinearState, MetalLinearStats, MetalLinearWorker, MetalStackProjector, MetalStackStats,
    MetalStackWorker,
};

#[allow(unsafe_code)]
mod ffi;

/// Current Metal allocations of this process on the default device.
pub fn allocated_bytes() -> Option<u64> {
    ffi::allocated_bytes()
}

#[cfg(test)]
mod tests;

const MSL_SOURCE: &str = concat!(shader!("projection.metal"), shader!("head.metal"));
// Small matrices and individual depthwise taps do not amortize a synchronous
// Metal submission. This is a local scheduling choice, independent of scoring.
const MIN_DEVICE_CELLS: usize = 16_384;

#[derive(Debug)]
pub struct InitializationError(String);

impl fmt::Display for InitializationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for InitializationError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
enum AddressLayout {
    Linear = 0,
    RowBand = 1,
    ColumnBand = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Layout {
    rows: usize,
    columns: usize,
    width: usize,
    address: AddressLayout,
}

impl Layout {
    fn supports_group_width(width: usize) -> bool {
        width.is_power_of_two() && width <= 64
    }

    fn from_blocks(blocks: &[GroupBlock]) -> Option<Self> {
        let first = blocks.first()?.key();
        let (rows, columns) = match first.shape.as_slice() {
            [rows, columns] => (*rows, *columns),
            [rows, 1, 4] => (*rows, 4),
            _ => return None,
        };
        let width = first.group_width;
        let address = match (first.layout, first.format) {
            (ChunkLayout::Linear, 1 | 2) => AddressLayout::Linear,
            (ChunkLayout::VocabularyTile { .. }, 1) => AddressLayout::RowBand,
            (ChunkLayout::VocabularyTile { .. }, 2) => AddressLayout::ColumnBand,
            _ => return None,
        };
        if rows == 0
            || columns == 0
            || u32::try_from(rows).is_err()
            || u32::try_from(columns).is_err()
            || !Self::supports_group_width(width)
            || !columns.is_multiple_of(width)
            || (address != AddressLayout::Linear
                && (!rows.is_multiple_of(256) || !columns.is_multiple_of(256)))
        {
            return None;
        }
        let elements = rows.checked_mul(columns)?;
        if blocks.len() != elements.div_ceil(CHUNK_ELEMENTS) {
            return None;
        }
        for (j, block) in blocks.iter().enumerate() {
            let key = block.key();
            let count = (elements - j * CHUNK_ELEMENTS).min(CHUNK_ELEMENTS);
            let expected_layout = match address {
                AddressLayout::Linear => ChunkLayout::Linear,
                AddressLayout::RowBand => ChunkLayout::VocabularyTile {
                    band: j / (columns / 256),
                    column_tile: j % (columns / 256),
                },
                AddressLayout::ColumnBand => ChunkLayout::VocabularyTile {
                    band: j % (rows / 256),
                    column_tile: j / (rows / 256),
                },
            };
            if key.shape != first.shape
                || key.format != first.format
                || key.profile != first.profile
                || key.group_width != width
                || key.chunk != j
                || key.layout != expected_layout
                || key.elements != count
                || block.codes().len() != count
                || block.scales().len() != count / width
            {
                return None;
            }
        }
        Some(Self {
            rows,
            columns,
            width,
            address,
        })
    }

    fn elements(self) -> usize {
        // Checked when this layout was constructed from validated blocks.
        self.rows * self.columns
    }
}

struct ResidentTensor {
    // Keep the physical block identities for incremental uploads.
    keys: Vec<GroupBlockKey>,
    matrix: Option<ffi::Matrix>,
    _storage: Option<Hold>,
}

impl ResidentTensor {
    fn name(&self) -> &str {
        &self.keys[0].tensor
    }

    fn upload(
        device: &ffi::Device,
        blocks: &[GroupBlock],
        previous: Option<&Rc<Self>>,
        stats: &mut WarmStats,
    ) -> Result<Rc<Self>> {
        if let Some(old) = previous.filter(|old| {
            old.keys.len() == blocks.len()
                && old
                    .keys
                    .iter()
                    .zip(blocks)
                    .all(|(key, block)| key == block.key())
        }) && let Some(matrix) = &old.matrix
        {
            matrix.record_reuse()?;
            return Ok(Rc::clone(old));
        }
        let mut bytes =
            rc_bytes::<Self>()?.get(HostBytes) + host_vector::<GroupBlockKey>(blocks.len())?;
        for block in blocks {
            let key = block.key();
            bytes += host_vector::<u8>(key.tensor.len())? + host_vector::<usize>(key.shape.len())?;
        }
        let demand = Amounts::default().with(HostBytes, bytes);
        let mut storage = device.reserve(demand, Phase::Setup)?;
        let mut keys = Vec::new();
        keys.try_reserve_exact(blocks.len())
            .map_err(|_| Error::Allocation("Metal block keys"))?;
        keys.extend(blocks.iter().map(|block| block.key().clone()));
        let previous_buffers = previous.and_then(|old| {
            old.matrix
                .as_ref()
                .map(|matrix| (old.keys.as_slice(), matrix))
        });
        let matrix = device.upload_measured(blocks, previous_buffers, &mut stats.transfers);
        stats.failed_device_calls += usize::from(matrix.is_err());
        let matrix = if device.uses_device_packing() {
            Some(matrix?)
        } else {
            matrix.ok()
        };
        if let Some(hold) = &mut storage {
            hold.record_allocation(demand)?;
        }
        Ok(Rc::new(Self {
            keys,
            matrix,
            _storage: storage,
        }))
    }
}

struct ResidentTensors(Vec<Rc<ResidentTensor>>);

impl ResidentTensors {
    fn get(&self, name: &str) -> Option<&Rc<ResidentTensor>> {
        self.0
            .binary_search_by(|tensor| tensor.name().cmp(name))
            .ok()
            .map(|index| &self.0[index])
    }
}

#[cfg(test)]
impl std::ops::Index<&str> for ResidentTensors {
    type Output = Rc<ResidentTensor>;

    fn index(&self, name: &str) -> &Self::Output {
        self.get(name).expect("resident Metal tensor")
    }
}

fn rc_bytes<T>() -> Result<Amounts> {
    let layout = AllocLayout::new::<[usize; 2]>()
        .extend(AllocLayout::new::<T>())
        .map_err(|_| Error::Overflow("Metal resident object layout"))?
        .0
        .pad_to_align();
    let bytes = nacre_host::alloc::layout_bytes(layout)
        .ok_or(Error::Overflow("Metal resident object backing"))?;
    Ok(Amounts::default().with(HostBytes, bytes))
}

fn resident_names(snapshot: &QuantizedWeights) -> impl Iterator<Item = &str> + Clone {
    snapshot.tensor_shapes().filter_map(|(name, shape)| {
        (shape.len() != 1 && !name.ends_with("index_kpool_compress_ape")).then_some(name)
    })
}

fn host_vector<T>(count: usize) -> Result<u128> {
    nacre_host::alloc::collection_bytes::<T>(count)
        .ok_or(Error::Overflow("Metal tensor metadata backing"))
}

fn index_bytes(count: usize) -> Result<Amounts> {
    Ok(Amounts::default().with(HostBytes, host_vector::<Rc<ResidentTensor>>(count)?))
}

/// Compiled Metal pipelines and the immutable uploads for one quantized
/// model version. Create a new projector with `for_snapshot` after applying
/// a patch, then pass the snapshot and projector to `Scorer::with_quantized`.
/// The original projector and its uploads remain valid for existing sessions.
///
/// Direct reads use the reference implementation. Unsupported shapes,
/// nonresident tensors, insufficient device buffers and failed submissions
/// fall back to `GroupProjector` using the supplied projection view.
pub struct MetalProjector {
    device: Rc<ffi::Device>,
    tensors: ResidentTensors,
    model_hash: [u8; 32],
    definitions: ScorerDefinitions,
    binding: SnapshotBinding,
    strict: bool,
    force_device: bool,
    warm_stats: Cell<WarmStats>,
    _index_storage: Option<Hold>,
    _device_storage: Option<Rc<Hold>>,
}

/// Explicit host access to shared payload buffers on unified memory.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TransferCounts {
    pub uploads: usize,
    pub upload_bytes: usize,
    pub readbacks: usize,
    pub readback_bytes: usize,
}

/// Metal work attributed to one setup or warm pass.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WarmStats {
    pub submissions: usize,
    pub completion_waits: usize,
    pub transfers: TransferCounts,
    /// CPU projection selections, including a selection rejected by strict mode.
    /// Fixed host work such as embedding reads and recurrence is outside this count.
    pub cpu_selections: usize,
    /// Failed setup or device projection operations, counted once per call.
    pub failed_device_calls: usize,
}

impl WarmStats {
    pub fn has_fallback(self) -> bool {
        self.cpu_selections != 0 || self.failed_device_calls != 0
    }

    fn record_projection(&mut self, submission: ffi::Submission, failed: bool) {
        self.submissions += submission.submissions;
        self.completion_waits += submission.completion_waits;
        self.transfers.uploads += submission.transfers.uploads;
        self.transfers.upload_bytes += submission.transfers.upload_bytes;
        self.transfers.readbacks += submission.transfers.readbacks;
        self.transfers.readback_bytes += submission.transfers.readback_bytes;
        self.failed_device_calls += usize::from(failed);
    }
}

/// The exact maximum, requested target logit and saturation count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeadMax {
    pub max: i32,
    pub target: i32,
    pub clamps: u64,
}

/// The compact head result with its exact denominator and final token loss.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeadLoss {
    pub peak: HeadMax,
    pub mass_sum: u64,
    pub loss: u64,
}

impl HeadLoss {
    fn from_reduction(result: ffi::head::Reduction) -> Result<Self> {
        let peak = result.peak;
        let mass_sum = result
            .mass_sum
            .ok_or(Error::Projection("missing Metal head mass"))?;
        let loss = token_loss_from_denominator(peak.max, peak.target, mass_sum)?;
        Ok(Self {
            peak,
            mass_sum,
            loss,
        })
    }
}

/// One packed input and reusable result buffer tied to a projector snapshot.
pub struct ResidentBatch<'a> {
    projector: &'a MetalProjector,
    pair: ffi::Pair,
    upload: TransferCounts,
}

impl ResidentBatch<'_> {
    /// The one-time shared writes used to prepare the resident input.
    pub fn upload_transfers(&self) -> TransferCounts {
        self.upload
    }

    /// Encode two projections and read back their combined result once.
    /// Both views must match the initial row counts and input grouping.
    pub fn project_pair(
        &mut self,
        first: ProjectionWeights<'_>,
        second: ProjectionWeights<'_>,
    ) -> Result<([Vec<ProjectionOutput>; 2], TransferCounts)> {
        let mut stats = ffi::Submission::default();
        let results = self.project_pair_measured(first, second, &mut stats);
        let transfers = stats.transfers;
        if self.projector.device.uses_device_packing() {
            self.projector.warm_stats.update(|mut total| {
                total.record_projection(stats, results.is_err());
                total
            });
        }
        Ok((results?, transfers))
    }

    fn project_pair_measured(
        &mut self,
        first: ProjectionWeights<'_>,
        second: ProjectionWeights<'_>,
        stats: &mut ffi::Submission,
    ) -> Result<[Vec<ProjectionOutput>; 2]> {
        let views = [
            self.projector.resident_projection(first)?,
            self.projector.resident_projection(second)?,
        ];
        self.projector
            .device
            .project_pair(&mut self.pair, views, stats)
    }
}

impl MetalProjector {
    /// Get the registry ID checked scoring uses to pin its Metal worker placement.
    pub fn system_placement(queue: u32) -> Result<Placement> {
        ffi::Device::system_placement(queue)
    }

    /// Query the available working set before preparing resident weights.
    pub fn system_capacity() -> Result<usize> {
        ffi::Device::system_capacity()
    }

    /// Sample the Metal driver's allocated bytes before, during and after a
    /// worker runs on this thread. Measurements require an otherwise idle
    /// device because the counter is shared by the device's queues.
    pub fn measure_worker_allocations<T>(run: impl FnOnce() -> T) -> Result<(T, [usize; 3])> {
        ffi::Device::system_allocation_samples(run)
    }

    /// Opt into device activation packing and cooperative projections with a
    /// caller-owned EP meter. The checked endpoint owns any CPU replay.
    pub fn new_metered(
        snapshot: &QuantizedWeights,
        meter: Meter,
        placement: Placement,
        setup: &mut WarmStats,
    ) -> Result<Self> {
        Self::prepare_metered(snapshot, meter, placement, setup, |meter, placement, _| {
            ffi::Device::new_metered(meter, placement)
        })
    }

    /// Force an exact finish for strict metered projection, grouped experts
    /// and vocabulary head work using the regular projector.
    pub fn new_metered_with_finish(
        snapshot: &QuantizedWeights,
        meter: Meter,
        placement: Placement,
        finish: Finish,
        setup: &mut WarmStats,
    ) -> Result<Self> {
        Self::prepare_metered(
            snapshot,
            meter,
            placement,
            setup,
            |meter, placement, setup| {
                ffi::Device::with_finish(meter, placement, finish, &mut setup.transfers)
            },
        )
    }

    fn prepare_metered(
        snapshot: &QuantizedWeights,
        meter: Meter,
        placement: Placement,
        setup: &mut WarmStats,
        init: impl FnOnce(Meter, Placement, &mut WarmStats) -> Result<ffi::Device>,
    ) -> Result<Self> {
        *setup = WarmStats::default();
        if !matches!(placement, Placement::Metal { .. }) {
            return Err(Error::InvalidInput("Metal strict projection placement"));
        }
        let index = meter.reserve(
            index_bytes(resident_names(snapshot).count())?,
            Phase::Setup,
            placement,
        )?;
        let device_demand = rc_bytes::<ffi::Device>()?;
        let mut storage = meter.reserve(device_demand, Phase::Setup, placement)?;
        let device =
            init(meter, placement, setup).inspect_err(|_| setup.failed_device_calls += 1)?;
        storage.record_allocation(device_demand)?;
        let mut projector =
            Self::prepare(Rc::new(device), snapshot, None, true, setup, Some(index))?;
        projector._device_storage = Some(Rc::new(storage));
        Ok(projector)
    }

    pub fn finish_mode(&self) -> Finish {
        self.device.finish
    }

    /// Identify this metered Metal worker and its active compiler environment.
    pub fn finish_device(&self) -> Result<FinishDevice> {
        self.device.finish_device()
    }

    /// Execute a strict whole-workload call on the prepared worker that
    /// qualified against the current snapshot, placement and resource plan.
    pub fn run_measured<T>(
        candidates: [Option<&Self>; 3],
        snapshot: &QuantizedWeights,
        decision: &mut nacre_scorer::finish::FinishDecision,
        key: &nacre_scorer::finish::FinishKey,
        eligibility: nacre_scorer::finish::Eligibility,
        run: impl FnOnce(Finish, &Self) -> Result<T>,
    ) -> Result<T> {
        let bound_accounts = candidates.map(|projector| {
            projector
                .and_then(|projector| projector.device.meter())
                .is_some_and(|meter| decision.uses_account(meter))
        });
        decision.execute(key, eligibility, |finish| {
            key.check_snapshot(snapshot)?;
            let projector = candidates[finish.index()]
                .ok_or(Error::Projection("measured Metal worker unavailable"))?;
            if !projector.strict
                || !bound_accounts[finish.index()]
                || projector.binding != key.snapshot
                || projector.finish_mode() != finish
                || projector.finish_device()? != key.device
            {
                return Err(Error::Projection("measured Metal worker mismatch"));
            }
            run(finish, projector)
        })
    }

    /// Read guarded continuations for the projection, grouped expert and
    /// head pipelines. Instrumentation has a separately metered readback.
    pub fn wide_continuations(&self, counts: &mut TransferCounts) -> Result<u64> {
        self.device.wide_continuations(counts)
    }

    /// Compile the embedded kernel and prepare the snapshot's projection
    /// tensors. Failure to obtain a device or compile a pipeline is reported
    /// during initialization, so the caller can select the CPU scorer instead.
    pub fn new(snapshot: &QuantizedWeights) -> std::result::Result<Self, InitializationError> {
        Self::new_for_warm(snapshot, false, &mut WarmStats::default())
    }

    /// Prepare a warm projector and retain setup counts even if initialization fails.
    pub fn new_for_warm(
        snapshot: &QuantizedWeights,
        strict: bool,
        setup: &mut WarmStats,
    ) -> std::result::Result<Self, InitializationError> {
        Self::new_with_device(snapshot, strict, setup, ffi::Device::new)
    }

    /// Run even small projections on Metal for a strict backend measurement.
    pub fn new_for_benchmark(
        snapshot: &QuantizedWeights,
    ) -> std::result::Result<Self, InitializationError> {
        let mut projector = Self::new_for_warm(snapshot, true, &mut WarmStats::default())?;
        projector.force_device = true;
        Ok(projector)
    }

    /// Explicitly select the experimental SIMD tile for device projections.
    /// The caller can require strict device execution for measurements.
    pub fn new_with_cooperative_projection(
        snapshot: &QuantizedWeights,
        strict: bool,
        setup: &mut WarmStats,
    ) -> std::result::Result<Self, InitializationError> {
        Self::new_with_device(snapshot, strict, setup, || {
            ffi::Device::with_cooperative_projection(true)
        })
    }

    fn new_with_device(
        snapshot: &QuantizedWeights,
        strict: bool,
        setup: &mut WarmStats,
        init: impl FnOnce() -> std::result::Result<ffi::Device, InitializationError>,
    ) -> std::result::Result<Self, InitializationError> {
        *setup = WarmStats::default();
        let device = init().inspect_err(|_| setup.failed_device_calls += 1)?;
        Self::prepare(Rc::new(device), snapshot, None, strict, setup, None)
            .map_err(|error| InitializationError(error.to_string()))
    }

    /// Return and clear projection counts for the current pass.
    pub fn take_warm_stats(&self) -> WarmStats {
        self.warm_stats.take()
    }

    /// Prepare a model version on the same device, retaining identical tensor
    /// uploads and copying matching blocks from changed tensors into their
    /// new immutable buffers. No canonical weight fields are read here.
    pub fn for_snapshot(&self, snapshot: &QuantizedWeights) -> Result<Self> {
        let index = self
            .device
            .reserve(index_bytes(resident_names(snapshot).count())?, Phase::Setup)?;
        Self::prepare(
            Rc::clone(&self.device),
            snapshot,
            Some(self),
            self.strict,
            &mut WarmStats::default(),
            index,
        )
    }

    pub fn model_hash(&self) -> [u8; 32] {
        self.model_hash
    }

    fn prepare(
        device: Rc<ffi::Device>,
        snapshot: &QuantizedWeights,
        previous: Option<&Self>,
        strict: bool,
        stats: &mut WarmStats,
        mut index: Option<Hold>,
    ) -> Result<Self> {
        let names = resident_names(snapshot);
        let mut tensors = Vec::new();
        tensors
            .try_reserve_exact(names.clone().count())
            .map_err(|_| Error::Allocation("Metal tensor index"))?;
        if let Some(hold) = &mut index {
            hold.record_allocation(index_bytes(tensors.capacity())?)?;
        }
        for name in names {
            let blocks = snapshot.blocks(name)?;
            let old = previous.and_then(|projector| projector.tensors.get(name));
            tensors.push(ResidentTensor::upload(&device, blocks, old, stats)?);
        }
        tensors.sort_unstable_by(|a, b| a.name().cmp(b.name()));
        Ok(Self {
            device,
            tensors: ResidentTensors(tensors),
            model_hash: snapshot.model_hash(),
            definitions: snapshot.definitions(),
            binding: snapshot.binding(),
            strict,
            force_device: previous.is_some_and(|projector| projector.force_device),
            warm_stats: Cell::default(),
            _index_storage: index,
            _device_storage: previous.and_then(|projector| projector._device_storage.clone()),
        })
    }

    /// Prepare one packed input buffer for repeated pairs of
    /// projections with the same input columns and logical group width.
    pub fn prepare_resident_batch(
        &self,
        weights: [ProjectionWeights<'_>; 2],
        inputs: &[&[i32]],
    ) -> Result<ResidentBatch<'_>> {
        let [first, second] = weights;
        if inputs.is_empty()
            || first.columns != second.columns
            || first.group_width() != second.group_width()
        {
            return Err(Error::Projection("Metal resident batch dimensions"));
        }
        let columns = first.columns;
        let width = first.group_width();
        for weights in weights {
            let view = self.resident_projection(weights)?;
            self.device.check_dispatch(
                view.matrix,
                view.first_row,
                view.rows,
                columns,
                width,
                inputs.len(),
            )?;
        }
        self.device
            .check_pair_extent(inputs.len(), [first.rows, second.rows])?;
        let mut packing = ffi::Submission::default();
        let packed = prepare_inputs(&self.device, inputs, columns, width, &mut packing);
        let upload = packing.transfers;
        if self.device.uses_device_packing() {
            self.warm_stats.update(|mut stats| {
                stats.record_projection(packing, packed.is_err());
                stats
            });
        }
        let pair = self
            .device
            .prepare_pair(packed?, [first.rows, second.rows])?;
        Ok(ResidentBatch {
            projector: self,
            pair,
            upload,
        })
    }

    /// Return the global maximum, target logit and clamp count for the full
    /// resident launch vocabulary head. Results follow the input order.
    pub fn head_max_batch(
        &self,
        weights: ProjectionWeights<'_>,
        inputs: &[&[i32]],
        targets: &[u32],
    ) -> Result<Vec<HeadMax>> {
        self.head_batch(
            weights,
            inputs,
            targets,
            ffi::head::Mode::Maximum,
            |result| Ok(result.peak),
        )
    }

    /// Score inputs against the full resident launch vocabulary head. The
    /// device returns compact reductions and the host finishes the pinned Log.
    pub fn head_loss_batch(
        &self,
        weights: ProjectionWeights<'_>,
        inputs: &[&[i32]],
        targets: &[u32],
    ) -> Result<Vec<HeadLoss>> {
        self.head_batch(
            weights,
            inputs,
            targets,
            ffi::head::Mode::Loss,
            HeadLoss::from_reduction,
        )
    }

    fn head_batch<T>(
        &self,
        weights: ProjectionWeights<'_>,
        inputs: &[&[i32]],
        targets: &[u32],
        mode: ffi::head::Mode,
        finish: impl Fn(ffi::head::Reduction) -> Result<T>,
    ) -> Result<Vec<T>> {
        if weights.name != "lm_head.weight" {
            return Err(Error::Shape("full format-2 Metal launch head"));
        }
        let view = self.resident_projection(weights)?;
        self.device.check_head(view)?;
        if inputs.len() != targets.len() || targets.iter().any(|&id| id as usize >= V) {
            return Err(Error::InvalidInput("Metal head target IDs"));
        }
        let mut results = Vec::new();
        results
            .try_reserve_exact(inputs.len())
            .map_err(|_| Error::Allocation("Metal head batch"))?;
        if inputs.is_empty() {
            return Ok(results);
        }
        let limit = self.device.head_batch_limit(mode)?;
        for (inputs, targets) in inputs.chunks(limit).zip(targets.chunks(limit)) {
            let mut stats = ffi::Submission::default();
            let output = head_resident(&self.device, view, inputs, targets, mode, &mut stats);
            if self.device.uses_device_packing() {
                self.warm_stats.update(|mut total| {
                    total.record_projection(stats, output.is_err());
                    total
                });
            }
            for result in output?.reductions {
                results.push(finish(result)?);
            }
        }
        Ok(results)
    }

    fn resident_projection(&self, weights: ProjectionWeights<'_>) -> Result<ffi::Projection<'_>> {
        weights.validate()?;
        if weights.model_hash() != Some(&self.model_hash)
            || weights
                .blocks()
                .first()
                .is_none_or(|block| block.key().definitions != self.definitions)
        {
            return Err(Error::Projection("Metal snapshot mismatch"));
        }
        let resident = self
            .tensors
            .get(weights.name)
            .ok_or(Error::Projection("Metal tensor not resident"))?;
        let matrix = resident
            .matrix
            .as_ref()
            .ok_or(Error::Projection("Metal tensor not resident"))?;
        Ok(ffi::Projection {
            matrix,
            first_row: weights.first_row,
            rows: weights.rows,
        })
    }

    #[cfg(test)]
    fn project_on_device(
        &self,
        weights: ProjectionWeights<'_>,
        inputs: &[&[i32]],
    ) -> Result<Vec<ProjectionOutput>> {
        self.project_on_device_measured(weights, inputs, &mut ffi::Submission::default())
    }

    fn project_on_device_measured(
        &self,
        weights: ProjectionWeights<'_>,
        inputs: &[&[i32]],
        stats: &mut ffi::Submission,
    ) -> Result<Vec<ProjectionOutput>> {
        let view = self.resident_projection(weights)?;
        project_resident_measured(&self.device, view, weights, inputs, stats, &mut || {})
    }

    /// Project independent tokens exactly as [`Projector::project_batch`]
    /// and run `reference` on this thread while the device computes them.
    /// The reference runs once: after the projection is committed and before
    /// its completion wait, or after the call when the call stopped earlier
    /// or selected the CPU. Device work and transfers are counted as for
    /// `project_batch`.
    pub fn project_batch_beside<R>(
        &self,
        weights: ProjectionWeights<'_>,
        inputs: &[&[i32]],
        reference: impl FnOnce() -> R,
    ) -> (Result<Vec<ProjectionOutput>>, R) {
        let mut reference = Some(reference);
        let mut answer = None;
        let mut beside = || {
            if let Some(run) = reference.take() {
                answer = Some(run());
            }
        };
        let result = if inputs.is_empty() {
            GroupProjector.project_batch(weights, inputs)
        } else {
            project_or_cpu(
                &self.warm_stats,
                self.strict,
                weights,
                inputs.len(),
                self.force_device || self.device.uses_device_packing(),
                |stats| {
                    let view = self.resident_projection(weights)?;
                    project_resident_measured(
                        &self.device,
                        view,
                        weights,
                        inputs,
                        stats,
                        &mut beside,
                    )
                },
                || GroupProjector.project_batch(weights, inputs),
            )
        };
        beside();
        (result, answer.expect("the reference ran once"))
    }
}

fn use_device(weights: ProjectionWeights<'_>, count: usize) -> bool {
    weights
        .rows
        .saturating_mul(weights.columns)
        .saturating_mul(count)
        >= MIN_DEVICE_CELLS
}

fn select_cpu(stats: &Cell<WarmStats>, strict: bool) -> Result<()> {
    stats.update(|mut stats| {
        stats.cpu_selections += 1;
        stats
    });
    if strict {
        return Err(Error::Projection(
            "strict Metal rejected CPU projection selection",
        ));
    }
    Ok(())
}

fn project_or_cpu<T>(
    stats: &Cell<WarmStats>,
    strict: bool,
    weights: ProjectionWeights<'_>,
    count: usize,
    force_device: bool,
    device: impl FnOnce(&mut ffi::Submission) -> Result<T>,
    cpu: impl FnOnce() -> Result<T>,
) -> Result<T> {
    if force_device || use_device(weights, count) {
        let mut submission = ffi::Submission::default();
        let result = device(&mut submission);
        stats.update(|mut stats| {
            stats.record_projection(submission, result.is_err());
            stats
        });
        match result {
            Ok(output) => return Ok(output),
            Err(error) if strict => return Err(error),
            Err(_) => {}
        }
    }
    select_cpu(stats, strict)?;
    cpu()
}

impl Projector for MetalProjector {
    fn scoring_binding(&self) -> Option<(SnapshotBinding, Placement)> {
        self.device
            .placement()
            .map(|placement| (self.binding.clone(), placement))
    }

    fn project(&self, weights: ProjectionWeights<'_>, input: &[i32]) -> Result<ProjectionOutput> {
        project_or_cpu(
            &self.warm_stats,
            self.strict,
            weights,
            1,
            self.force_device || self.device.uses_device_packing(),
            |stats| {
                let mut outputs = self.project_on_device_measured(weights, &[input], stats)?;
                Ok(outputs.pop().expect("one device output"))
            },
            || GroupProjector.project(weights, input),
        )
    }

    fn project_batch(
        &self,
        weights: ProjectionWeights<'_>,
        inputs: &[&[i32]],
    ) -> Result<Vec<ProjectionOutput>> {
        if inputs.is_empty() {
            return GroupProjector.project_batch(weights, inputs);
        }
        project_or_cpu(
            &self.warm_stats,
            self.strict,
            weights,
            inputs.len(),
            self.force_device || self.device.uses_device_packing(),
            |stats| self.project_on_device_measured(weights, inputs, stats),
            || GroupProjector.project_batch(weights, inputs),
        )
    }

    fn projection_fallback(&self, _: ProjectionWeights<'_>, error: &Error) -> Result<()> {
        if self.strict {
            // A strict projector may already have rejected this call. Preserve
            // that error without recording a second CPU selection.
            return Err(match error {
                Error::Projection(_) | Error::Resource(_) | Error::Allocation(_) => error.clone(),
                _ => Error::Projection("strict Metal rejected a checked CPU projection retry"),
            });
        }
        select_cpu(&self.warm_stats, false)
    }
}

#[cfg(test)]
fn project_resident(
    device: &ffi::Device,
    matrix: &ffi::Matrix,
    weights: ProjectionWeights<'_>,
    inputs: &[&[i32]],
) -> Result<Vec<ProjectionOutput>> {
    let view = ffi::Projection {
        matrix,
        first_row: weights.first_row,
        rows: weights.rows,
    };
    project_resident_measured(
        device,
        view,
        weights,
        inputs,
        &mut ffi::Submission::default(),
        &mut || {},
    )
}

fn project_resident_measured(
    device: &ffi::Device,
    view: ffi::Projection<'_>,
    weights: ProjectionWeights<'_>,
    inputs: &[&[i32]],
    stats: &mut ffi::Submission,
    beside: &mut dyn FnMut(),
) -> Result<Vec<ProjectionOutput>> {
    weights.validate()?;
    if inputs.is_empty() {
        return Ok(vec![]);
    }
    let width = weights.group_width();
    device.check_dispatch(
        view.matrix,
        view.first_row,
        view.rows,
        weights.columns,
        width,
        inputs.len(),
    )?;
    project_measured_beside(device, view, inputs, weights.columns, width, stats, beside)
}

#[cfg(test)]
fn project_measured(
    device: &ffi::Device,
    view: ffi::Projection<'_>,
    inputs: &[&[i32]],
    columns: usize,
    width: usize,
    stats: &mut ffi::Submission,
) -> Result<Vec<ProjectionOutput>> {
    project_measured_beside(device, view, inputs, columns, width, stats, &mut || {})
}

fn project_measured_beside(
    device: &ffi::Device,
    view: ffi::Projection<'_>,
    inputs: &[&[i32]],
    columns: usize,
    width: usize,
    stats: &mut ffi::Submission,
    beside: &mut dyn FnMut(),
) -> Result<Vec<ProjectionOutput>> {
    let packed = prepare_inputs(device, inputs, columns, width, stats)?;
    device.project_beside(view, &packed, stats, beside)
}

fn head_resident(
    device: &ffi::Device,
    view: ffi::Projection<'_>,
    inputs: &[&[i32]],
    targets: &[u32],
    mode: ffi::head::Mode,
    stats: &mut ffi::Submission,
) -> Result<ffi::head::Output> {
    let packed = prepare_inputs(
        device,
        inputs,
        ffi::head::COLUMNS,
        ffi::head::GROUP_WIDTH,
        stats,
    )?;
    device.project_head(view, &packed, targets, mode, stats)
}

fn prepare_inputs(
    device: &ffi::Device,
    inputs: &[&[i32]],
    columns: usize,
    width: usize,
    stats: &mut ffi::Submission,
) -> Result<ffi::Inputs> {
    if device.uses_device_packing() {
        device.pack_inputs(inputs, columns, width, stats)
    } else {
        upload_inputs(device, inputs, columns, width, &mut stats.transfers)
    }
}

fn upload_inputs(
    device: &ffi::Device,
    inputs: &[&[i32]],
    columns: usize,
    width: usize,
    counts: &mut TransferCounts,
) -> Result<ffi::Inputs> {
    let tokens = inputs.len();
    let code_count = columns
        .checked_mul(tokens)
        .ok_or(Error::Shape("Metal input batch size"))?;
    let scale_count = code_count / width;
    let mut codes = Vec::new();
    let mut scales = Vec::new();
    codes
        .try_reserve_exact(code_count)
        .map_err(|_| Error::Allocation("Metal activation codes"))?;
    scales
        .try_reserve_exact(scale_count)
        .map_err(|_| Error::Allocation("Metal activation scales"))?;
    for input in inputs {
        if input.len() != columns {
            return Err(Error::Shape("projection dimensions"));
        }
        let (a, m) = quantize_activations(input, width)?;
        codes.extend(a);
        scales.extend(m);
    }
    device.upload_inputs(columns, width, tokens, &codes, &scales, counts)
}

#[cfg(test)]
mod warm_tests {
    use super::*;
    use nacre_scorer::QuantizedMatrix;
    use nacre_store::Geometry;

    #[test]
    fn pilot_device_metal_projection_policy_and_counts() -> Result<()> {
        let small = QuantizedMatrix::new(
            "fixture.weight",
            Geometry::linear(&[1, 4]).unwrap(),
            &[0.5; 4],
        )?;
        let large = QuantizedMatrix::new(
            "fixture.weight",
            Geometry::linear(&[128, 128]).unwrap(),
            &vec![0.5; MIN_DEVICE_CELLS],
        )?;
        let stats = Cell::new(WarmStats::default());
        let small_input = [65_536; 4];
        let large_input = [65_536; 128];

        for strict in [false, true] {
            let small_view = small.view();
            let small_output = project_or_cpu(
                &stats,
                strict,
                small_view,
                1,
                false,
                |_| panic!("small projection must choose CPU"),
                || {
                    assert!(!strict, "strict mode must reject before running CPU");
                    GroupProjector.project(small_view, &small_input)
                },
            );
            if strict {
                assert!(
                    small_output
                        .unwrap_err()
                        .to_string()
                        .contains("CPU projection selection")
                );
            } else {
                assert_eq!(
                    small_output?,
                    GroupProjector.project(small_view, &small_input)?
                );
            }
            assert_eq!(
                stats.take(),
                WarmStats {
                    cpu_selections: 1,
                    ..WarmStats::default()
                },
            );

            let large_view = large.view();
            let successful_transfers = TransferCounts {
                uploads: 2,
                upload_bytes: 144,
                readbacks: 1,
                readback_bytes: 1024,
            };
            let expected = GroupProjector.project(large_view, &large_input)?;
            assert_eq!(
                project_or_cpu(
                    &stats,
                    strict,
                    large_view,
                    1,
                    false,
                    |submission| {
                        submission.transfers = successful_transfers;
                        submission.commit_and_wait(|| {}, || Ok(()))?;
                        Ok(expected.clone())
                    },
                    || panic!("successful device projection must return directly"),
                )?,
                expected,
            );
            let failed = project_or_cpu(
                &stats,
                strict,
                large_view,
                1,
                false,
                |submission| {
                    submission.transfers.uploads = 2;
                    submission.transfers.upload_bytes = 144;
                    submission.commit_and_wait(
                        || {},
                        || Err(Error::Projection("fake Metal completion failure")),
                    )?;
                    unreachable!("failed wait must stop before readback");
                },
                || {
                    assert!(!strict, "strict mode must reject before running CPU");
                    GroupProjector.project(large_view, &large_input)
                },
            );
            if strict {
                assert!(
                    failed
                        .unwrap_err()
                        .to_string()
                        .contains("fake Metal completion failure")
                );
            } else {
                assert_eq!(failed?, expected);
            }
            assert_eq!(
                stats.take(),
                WarmStats {
                    submissions: 2,
                    completion_waits: 2,
                    transfers: TransferCounts {
                        uploads: 4,
                        upload_bytes: 288,
                        ..successful_transfers
                    },
                    cpu_selections: usize::from(!strict),
                    failed_device_calls: 1,
                },
            );
            assert_eq!(stats.get(), WarmStats::default());
        }
        Ok(())
    }
}
