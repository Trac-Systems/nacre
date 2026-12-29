//! Weight decoding, canonical chunk quantization and the learned projection boundary.
use std::cell::Cell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use nacre_codec::Hash;
use nacre_model::{Config, FeedForward, LayerConfig, PackedAxis, Profile, TensorSpec, Weights};
pub use nacre_store::{CHUNK_ELEMENTS, ChunkLayout};
use nacre_store::{Geometry, Manifest, Store, TILE_SIDE, VerifiedPatch, chunk_hash};

use crate::allowance::{
    allocate_buffer, capacity_bytes, collect_buffer, share_buffer, shared, try_collect_buffer,
};
use crate::arithmetic::{ACTIVATION_MAX, activations, round_unsigned};
use crate::{A, Error, M, Result, SaturationCounter, buffer, rn, sat};

pub mod lanes;

pub const WEIGHT_MAX: u32 = 16 * M as u32;

/// Decode canonical binary32 bits into units M. Reject values above 16
/// before any rounding, including values that would round back to 16.
pub fn decode_weight(bits: u32) -> Result<i32> {
    let magnitude = bits & 0x7fff_ffff;
    if magnitude >= 0x7f80_0000 {
        return Err(Error::InvalidWeight("nonfinite binary32"));
    }
    if magnitude > 0x4180_0000 {
        return Err(Error::InvalidWeight("binary32 magnitude above 16"));
    }
    let exponent = ((magnitude >> 23) & 255) as i32;
    if exponent == 0 {
        return Ok(0);
    }
    let significand = i128::from((magnitude & 0x7f_ffff) | 0x80_0000);
    let shift = exponent - 126;
    let rounded = if shift >= 0 {
        significand * (1i128 << shift)
    } else if shift < -24 {
        0
    } else {
        rn(significand, 1u128 << -shift)?
    };
    let signed = if bits >> 31 == 0 { rounded } else { -rounded };
    i32::try_from(signed).map_err(|_| Error::Overflow("decoded binary32"))
}

/// The one-scalar group used for vectors and compression offsets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScalarGroup {
    pub scale: u32,
    pub code: i8,
}

pub fn quantize_scalar(x: i32) -> Result<ScalarGroup> {
    let scale = x.unsigned_abs();
    if scale > WEIGHT_MAX {
        return Err(Error::InvalidWeight("decoded magnitude above 16"));
    }
    let code = if x < 0 {
        -127
    } else if x > 0 {
        127
    } else {
        0
    };
    Ok(ScalarGroup { scale, code })
}

pub fn quantize_vector(bits: &[u32]) -> Result<Vec<ScalarGroup>> {
    if bits.is_empty() || bits.len() > crate::MAX_AXIS {
        return Err(Error::Shape("scalar groups"));
    }
    try_collect_buffer(
        bits.iter()
            .map(|&bits| quantize_scalar(decode_weight(bits)?)),
    )
}

/// Direct read of a quantized code and scale, returning an activation.
pub fn direct_read(code: i8, scale: u32) -> Result<i32> {
    if scale > WEIGHT_MAX || code == i8::MIN || (scale == 0 && code != 0) {
        return Err(Error::InvalidWeight("invalid quantized weight"));
    }
    Ok(sat(rn(i128::from(code) * i128::from(scale), 127 * 256)?))
}

impl ScalarGroup {
    pub fn read(self) -> Result<i32> {
        if self.scale != 0 && !matches!(self.code, -127 | 127) {
            return Err(Error::InvalidWeight("noncanonical scalar group"));
        }
        direct_read(self.code, self.scale)
    }
}

pub const QUANTIZER_VERSION: u16 = 1;
pub const SCORER_DEFINITION: u16 = 6;
pub const DOT_DIVISOR: u128 = 127 * 127 * A as u128 * 256;

/// 01, 02 and 03 file selectors, independent of wire and arithmetic versions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ScorerDefinitions([u16; 3]);

impl ScorerDefinitions {
    pub const CURRENT: Self = Self([
        nacre_model::MODEL_DEFINITION,
        nacre_store::MANIFEST_DEFINITION,
        SCORER_DEFINITION,
    ]);
    pub const FILES_3_5_5: Self = Self([3, 5, 5]);
    pub const FILES_3_4_4: Self = Self([3, 4, 4]);

    pub const fn selectors(self) -> [u16; 3] {
        self.0
    }

    fn default_for(config: &Config) -> Self {
        if config.is_historical() {
            Self::FILES_3_4_4
        } else {
            Self::CURRENT
        }
    }

    fn check(self, config: &Config) -> Result<()> {
        if self != Self::FILES_3_4_4 && config.is_historical() {
            return Err(Error::Shape(
                "historical production format under current definitions",
            ));
        }
        Ok(())
    }
}

/// The position and geometry are part of the key even when several chunks
/// have identical bytes. Together with the shape, first logical coordinate
/// and group width, the layout determines every group boundary in the block.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct GroupBlockKey {
    pub format: u16,
    pub definitions: ScorerDefinitions,
    pub profile: Profile,
    pub layout: ChunkLayout,
    pub chunk: usize,
    pub tensor: String,
    pub shape: Vec<usize>,
    pub first_row: usize,
    pub first_column: usize,
    pub elements: usize,
    pub group_width: usize,
    pub quantizer_version: u16,
    pub packed_axis: Option<PackedAxis>,
    pub digest: Hash,
}

#[derive(Clone, Copy)]
struct TensorDomain {
    format: u16,
    definitions: ScorerDefinitions,
    profile: Profile,
    packed_axis: Option<PackedAxis>,
}

impl TensorDomain {
    fn canonical(config: &Config, name: &str, definitions: ScorerDefinitions) -> Self {
        let packed_axis = config.packed_axis(name);
        Self {
            format: config.manifest_format(),
            definitions,
            profile: config.profile,
            packed_axis,
        }
    }

    fn standalone(geometry: &Geometry, profile: Profile) -> Self {
        Self {
            format: geometry.vocabulary_format().unwrap_or(1),
            definitions: ScorerDefinitions::CURRENT,
            profile,
            packed_axis: None,
        }
    }
}

/// Quantized groups in canonical *physical chunk* order. Codes are packed
/// consecutively, with one scale per group. No group spans two blocks.
#[derive(Clone, Debug)]
pub struct GroupBlock {
    key: GroupBlockKey,
    codes: Arc<[i8]>,
    scales: Arc<[u32]>,
    nonzero: OnceLock<usize>,
}

impl GroupBlock {
    pub fn key(&self) -> &GroupBlockKey {
        &self.key
    }

    pub fn codes(&self) -> &[i8] {
        &self.codes
    }

    pub fn scales(&self) -> &[u32] {
        &self.scales
    }

    fn nonzero(&self, scalar: bool) -> usize {
        *self.nonzero.get_or_init(|| {
            if scalar {
                // Canonical width-one codes are ±127 or zero. Ties at
                // x=±128 round to direct-read zero.
                self.scales.iter().filter(|&&scale| scale > 128).count()
            } else {
                self.codes.iter().filter(|&&code| code != 0).count()
            }
        })
    }

    fn new(key: GroupBlockKey, bytes: &[u8]) -> Result<Self> {
        let width = key.group_width;
        if bytes.len() != key.elements * 4 || !key.elements.is_multiple_of(width) {
            return Err(Error::Shape("chunk group alignment"));
        }
        let mut codes = buffer(key.elements)?;
        let mut scales = buffer(key.elements / width)?;
        let mut decoded = [0; 64];
        for group in bytes.chunks_exact(width * 4) {
            for (x, word) in decoded[..width]
                .iter_mut()
                .zip(group.as_chunks::<4>().0.iter())
            {
                *x = decode_weight(u32::from_le_bytes(*word))?;
            }
            let scale = group_max(&decoded[..width]);
            scales.push(scale);
            for &x in &decoded[..width] {
                codes.push(group_code(x, scale));
            }
        }
        Ok(Self {
            key,
            codes: share_buffer(codes)?,
            scales: share_buffer(scales)?,
            nonzero: OnceLock::new(),
        })
    }
}

fn buffer_name(name: &str) -> Result<String> {
    allocate_buffer(name.len() as u128, || {
        let mut value = String::new();
        value
            .try_reserve_exact(name.len())
            .map_err(|_| Error::Allocation("tensor name"))?;
        value.push_str(name);
        Ok(value)
    })
}

fn filled_buffer<T: Clone>(count: usize, value: T) -> Result<Vec<T>> {
    let mut values = buffer(count)?;
    values.resize(count, value);
    Ok(values)
}

fn copy_config(config: &Config) -> Result<Config> {
    fn copy_layer(layer: &LayerConfig) -> Result<LayerConfig> {
        let feed_forward = match &layer.feed_forward {
            FeedForward::Dense { width } => FeedForward::Dense { width: *width },
            FeedForward::Moe { width, slots } => FeedForward::Moe {
                width: *width,
                slots: collect_buffer(slots.iter().cloned())?,
            },
        };
        Ok(LayerConfig {
            feed_forward,
            ..*layer
        })
    }

    let layers = try_collect_buffer(config.layers.iter().map(copy_layer))?;
    Ok(config.with_layers(layers, copy_layer(&config.mtp)?))
}

pub(crate) fn group_max(values: &[i32]) -> u32 {
    values.iter().map(|x| x.unsigned_abs()).max().unwrap_or(0)
}

pub(crate) fn group_code(x: i32, scale: u32) -> i8 {
    if scale == 0 {
        return 0;
    }
    // The unsigned numerator is below 2³⁸ even for i32::MIN.
    let magnitude =
        round_unsigned(127 * u64::from(x.unsigned_abs()), u64::from(scale)).min(127) as i8;
    if x < 0 { -magnitude } else { magnitude }
}

/// Quantize one activation row using the same fixed group geometry as its
/// projection weights. Returns the codes in logical order and one scale
/// per group. Used by the reference and device projection backends.
pub fn quantize_activations(input: &[i32], width: usize) -> Result<(Vec<i8>, Vec<u32>)> {
    if !(1..=64).contains(&width) || !input.len().is_multiple_of(width) {
        return Err(Error::Shape("activation group alignment"));
    }
    activations(input, crate::MAX_AXIS)?;
    let mut codes = buffer(input.len())?;
    let mut scales = buffer(input.len() / width)?;
    for group in input.chunks_exact(width) {
        let scale = group_max(group);
        scales.push(scale);
        for &x in group {
            codes.push(group_code(x, scale));
        }
    }
    Ok((codes, scales))
}

/// Quantize one independent four-tap activation group without allocating.
pub fn quantize_activation_taps(taps: [i32; 4]) -> Result<([i8; 4], u32)> {
    activations(&taps, 4)?;
    let scale = group_max(&taps);
    Ok((taps.map(|x| group_code(x, scale)), scale))
}

/// One contiguous portion of a logical row, containing complete groups.
#[derive(Clone, Copy, Debug)]
pub struct GroupSegment<'a> {
    pub codes: &'a [i8],
    pub scales: &'a [u32],
}

/// A logical row range of a quantized matrix or depthwise convolution.
/// The snapshot owns the codes and scales. Backends can iterate a row in
/// logical column order even when its groups reside in several 256x256 tiles.
#[derive(Clone, Copy, Debug)]
pub struct ProjectionWeights<'a> {
    pub name: &'a str,
    pub first_row: usize,
    pub rows: usize,
    pub columns: usize,
    tensor: &'a Tensor,
    model_hash: Option<&'a Hash>,
}

impl<'a> ProjectionWeights<'a> {
    pub fn group_width(&self) -> usize {
        self.tensor.group_width
    }

    /// Validate the public row range and dimensions against the backing tensor.
    pub fn validate(&self) -> Result<()> {
        if self.rows == 0
            || self.name != self.tensor.blocks[0].key.tensor
            || self.columns != self.tensor.columns
            || self.columns > crate::MAX_AXIS
            || self.rows > crate::MAX_AXIS
            || self
                .first_row
                .checked_add(self.rows)
                .is_none_or(|end| end > self.tensor.rows)
        {
            return Err(Error::Shape("projection dimensions"));
        }
        Ok(())
    }

    /// Canonical physical blocks of the entire backing tensor.
    pub fn blocks(&self) -> &'a [GroupBlock] {
        &self.tensor.blocks
    }

    /// The immutable model version owning this view. Standalone kernel
    /// fixtures have no canonical model identity.
    pub fn model_hash(&self) -> Option<&'a Hash> {
        self.model_hash
    }

    pub fn row_segments(&self, row: usize) -> Result<impl Iterator<Item = GroupSegment<'a>>> {
        self.validate()?;
        if row >= self.rows {
            return Err(Error::Shape("projection row index"));
        }
        Ok(self.tensor.row_segments(self.first_row + row))
    }

    pub(crate) fn single_row(self, row: usize) -> Result<Self> {
        if row >= self.rows {
            return Err(Error::Shape("projection row index"));
        }
        Ok(Self {
            first_row: self.first_row + row,
            rows: 1,
            ..self
        })
    }

    /// Shared immutable storage identity for a device cache. Holding this
    /// allocation prevents identity reuse even after the snapshot is dropped.
    pub fn shared_blocks(&self) -> Arc<[GroupBlock]> {
        Arc::clone(&self.tensor.blocks)
    }

    #[cfg(test)]
    fn decoded_row(&self, row: usize) -> &[i32] {
        let start = (self.first_row + row) * self.columns;
        &self.tensor.decoded[start..start + self.columns]
    }
}

/// Activation outputs and the number of outputs whose prescribed sat clamped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProjectionOutput {
    pub values: Vec<i32>,
    pub saturations: u64,
}

/// All learned matrix-vector projections use this boundary, including the
/// four-tap depthwise convolution (one row and four inputs per call).
/// Exclusive host work around a projection backend's prefill calls.
#[derive(Clone, Copy, Debug)]
pub enum HostStage {
    Activations,
    ActivationQuantizationAndPacking,
    Conversions,
    ConvolutionHistory,
    Embedding,
    HeadLog,
    Mixing,
    Norms,
    RecurrentState,
    Routing,
    SparseAttention,
}

#[doc(hidden)]
#[inline]
pub fn time_host_stage<T>(
    projector: &impl Projector,
    stage: HostStage,
    run: impl FnOnce() -> T,
) -> T {
    let start = projector.profiles_host_stages().then(Instant::now);
    let result = run();
    if let Some(start) = start {
        projector.record_host_stage(stage, start.elapsed());
    }
    result
}

/// Direct embedding reads use the same quantized groups through a separate
/// entry point. The checked projection boundary retries a failed backend
/// operation with the CPU reference before applying state or diagnostics.
/// Local resource exhaustion uses [`Error::Allocation`].
pub trait Projector {
    fn project(&self, weights: ProjectionWeights<'_>, input: &[i32]) -> Result<ProjectionOutput>;

    /// Identify the snapshot and placement actually prepared by the backend.
    /// A checked endpoint requires this binding for injected execution.
    fn scoring_binding(&self) -> Option<(SnapshotBinding, crate::allowance::Placement)> {
        None
    }

    /// Reconcile completion before the caller can publish a strict attempt.
    /// Backends with asynchronous work must drain or quarantine pending
    /// storage before returning, including after a projection has failed.
    fn complete_attempt(&self) -> Result<()> {
        Ok(())
    }

    /// Enable fine-grained measurement of host work outside device submissions.
    fn profiles_host_stages(&self) -> bool {
        false
    }

    fn record_host_stage(&self, _stage: HostStage, _elapsed: Duration) {}

    /// Opt into the strict warm body operations for layer-wise prefill.
    fn warm_body(&self) -> Option<&dyn crate::forward::device::WarmBody> {
        None
    }

    /// Opt into layer-wise prefill for independent inputs to this backend.
    fn batches_prefill_layers(&self) -> bool {
        false
    }

    /// Opt into compact loss scoring, with separate body and head slab limits.
    /// Both limits must be positive. The head limit applies to compact results.
    fn compact_prefill_limits(&self) -> Option<(usize, usize)> {
        None
    }

    /// Optional resident head batch extent across a group of causal sequences.
    fn resident_head_batch_rows(
        &self,
        _weights: ProjectionWeights<'_>,
        batch: usize,
        _sequences: usize,
    ) -> usize {
        batch
    }

    /// Return the exact loss and full-head saturation count for each target,
    /// in input order. Called only by prefill with compact scoring enabled.
    fn compact_head_loss(
        &self,
        _weights: ProjectionWeights<'_>,
        _inputs: &[&[i32]],
        _targets: &[u32],
    ) -> Result<Vec<(u64, u64)>> {
        Err(Error::Projection("compact head loss unavailable"))
    }

    /// Observe or reject a checked retry before the CPU reference runs.
    fn projection_fallback(&self, _weights: ProjectionWeights<'_>, _error: &Error) -> Result<()> {
        Ok(())
    }

    /// Project independent tokens through the same logical row range. Keep
    /// input order and each token's exact result and saturation count. A
    /// backend can override this boundary for prefill batching.
    fn project_batch(
        &self,
        weights: ProjectionWeights<'_>,
        inputs: &[&[i32]],
    ) -> Result<Vec<ProjectionOutput>> {
        weights.validate()?;
        let mut outputs = buffer(inputs.len())?;
        for input in inputs {
            outputs.push(self.project(weights, input)?);
        }
        Ok(outputs)
    }

    /// Project paths with a common input, preserving path and token order.
    /// A path has an optional second matrix that consumes the first matrix's
    /// output directly. Each result includes the intermediate clamp count.
    /// Backends that do not support this schedule leave it to the caller.
    #[doc(hidden)]
    fn supports_shared_projections(&self) -> bool {
        false
    }

    #[doc(hidden)]
    fn project_shared(
        &self,
        _paths: &[ProjectionPath<'_>],
        _inputs: &[&[i32]],
    ) -> Result<Vec<Vec<ProjectionPathOutput>>> {
        Err(Error::Projection("shared projections unavailable"))
    }

    /// Retain packed rows across a host routing decision.
    #[doc(hidden)]
    fn prepare_projection_input(
        &self,
        _weights: ProjectionWeights<'_>,
        _inputs: &[&[i32]],
    ) -> Option<Result<Box<dyn PreparedProjectionInput + '_>>> {
        None
    }

    /// Apply one four-tap weight row per channel to independent prepared
    /// windows, preserving position order and individual saturation counts.
    fn project_depthwise_batch(
        &self,
        weights: ProjectionWeights<'_>,
        inputs: &[Vec<[i32; 4]>],
    ) -> Result<Vec<ProjectionOutput>> {
        validate_depthwise(weights, inputs)?;
        let mut outputs = buffer(inputs.len())?;
        for input in inputs {
            let mut values = buffer(weights.rows)?;
            let mut saturation = SaturationCounter::default();
            for (row, taps) in input.iter().enumerate() {
                let values_for_row =
                    project_checked(self, weights.single_row(row)?, taps, &mut saturation)?;
                values.push(values_for_row[0]);
            }
            outputs.push(ProjectionOutput {
                values,
                saturations: u64::try_from(saturation.count())
                    .map_err(|_| Error::Overflow("projection saturation count"))?,
            });
        }
        Ok(outputs)
    }

    fn read_embedding(&self, weights: ProjectionWeights<'_>) -> Result<ProjectionOutput> {
        validate_embedding(weights)?;
        let mut values = buffer(weights.columns)?;
        let width = weights.group_width();
        for segment in weights.row_segments(0)? {
            for (codes, &scale) in segment.codes.chunks_exact(width).zip(segment.scales) {
                for &code in codes {
                    values.push(direct_read(code, scale)?);
                }
            }
        }
        Ok(ProjectionOutput {
            values,
            saturations: 0,
        })
    }
}

#[doc(hidden)]
#[derive(Clone, Copy)]
pub struct ProjectionPath<'a> {
    pub first: ProjectionWeights<'a>,
    pub next: Option<ProjectionWeights<'a>>,
}

#[doc(hidden)]
pub struct ProjectionPathOutput {
    pub output: ProjectionOutput,
    pub intermediate_saturations: u64,
}

#[doc(hidden)]
pub trait PreparedProjectionInput {
    fn project(
        &self,
        paths: &[ProjectionPath<'_>],
        indices: Option<&[usize]>,
    ) -> Result<Vec<Vec<ProjectionPathOutput>>>;
}

pub(crate) fn project_shared_checked(
    projector: &impl Projector,
    paths: &[ProjectionPath<'_>],
    inputs: &[&[i32]],
    prepared: Option<(&dyn PreparedProjectionInput, Option<&[usize]>)>,
) -> Result<Vec<Vec<ProjectionPathOutput>>> {
    let first = paths
        .first()
        .ok_or(Error::Shape("empty projection paths"))?;
    crate::allowance::checkpoint()?;
    let result = match prepared {
        Some((prepared, indices)) => prepared.project(paths, indices),
        None => projector.project_shared(paths, inputs),
    };
    let check = |results: Vec<Vec<ProjectionPathOutput>>| {
        if results.len() != paths.len() {
            return Err(Error::Projection("invalid shared projection path count"));
        }
        for (path, outputs) in paths.iter().zip(&results) {
            if outputs.len() != inputs.len() {
                return Err(Error::Projection("invalid shared projection batch length"));
            }
            let rows = path.next.map_or(path.first.rows, |next| next.rows);
            let intermediate_rows = path.next.map_or(0, |_| path.first.rows);
            for output in outputs {
                validate_output(&output.output, rows, false)?;
                if output.intermediate_saturations > intermediate_rows as u64 {
                    return Err(Error::Projection("invalid intermediate saturation count"));
                }
            }
        }
        Ok(results)
    };
    match result.and_then(check) {
        Ok(outputs) => Ok(outputs),
        Err(error) => (|| {
            let error = crate::allowance::retry_projection(error)?;
            projector.projection_fallback(first.first, &error)?;
            record_batch_fallback(inputs.len());
            let mut results = buffer(paths.len())?;
            for path in paths {
                let first = GroupProjector.project_batch(path.first, inputs)?;
                let mut outputs = buffer(first.len())?;
                for output in first {
                    let result = if let Some(next) = path.next {
                        ProjectionPathOutput {
                            output: GroupProjector.project(next, &output.values)?,
                            intermediate_saturations: output.saturations,
                        }
                    } else {
                        ProjectionPathOutput {
                            output,
                            intermediate_saturations: 0,
                        }
                    };
                    outputs.push(result);
                }
                results.push(outputs);
            }
            check(results)
        })(),
    }
}

fn validate_embedding(weights: ProjectionWeights<'_>) -> Result<()> {
    weights.validate()?;
    if weights.name != "embed_tokens.weight" || weights.rows != 1 {
        return Err(Error::Shape("embedding row"));
    }
    Ok(())
}

/// Checked projection calls that retried through the CPU implementation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FallbackCounts {
    pub embeddings: u64,
    pub projections: u64,
    pub batches: u64,
    pub batch_rows: u64,
}

thread_local! {
    static FALLBACKS: Cell<Option<FallbackCounts>> = const { Cell::new(None) };
}

pub fn count_fallbacks<T>(run: impl FnOnce() -> T) -> (T, FallbackCounts) {
    struct Restore(Option<FallbackCounts>);
    impl Drop for Restore {
        fn drop(&mut self) {
            let inner = FALLBACKS.get().unwrap_or_default();
            FALLBACKS.set(self.0.map(|mut outer| {
                outer.embeddings += inner.embeddings;
                outer.projections += inner.projections;
                outer.batches += inner.batches;
                outer.batch_rows += inner.batch_rows;
                outer
            }));
        }
    }

    let _restore = Restore(FALLBACKS.replace(Some(FallbackCounts::default())));
    let result = run();
    (result, FALLBACKS.get().unwrap_or_default())
}

pub(crate) fn record_batch_fallback(rows: usize) {
    record_fallback(|counts| {
        counts.batches += 1;
        counts.batch_rows += rows as u64;
    });
}

fn record_fallback(record: impl FnOnce(&mut FallbackCounts)) {
    FALLBACKS.update(|mut counts| {
        if let Some(counts) = &mut counts {
            record(counts);
        }
        counts
    });
}

// A retry uses the original input and saturation count. Projection calls
// cannot advance the forward cache.
fn with_cpu_fallback<T>(
    saturation: &mut SaturationCounter,
    attempt: impl FnOnce(&mut SaturationCounter) -> Result<T>,
    reference: impl FnOnce(&mut SaturationCounter, &Error) -> Result<T>,
) -> Result<T> {
    crate::allowance::checkpoint()?;
    let mut pending = *saturation;
    let output = match attempt(&mut pending) {
        Ok(output) => output,
        Err(error) => {
            let error = crate::allowance::retry_projection(error)?;
            pending = *saturation;
            reference(&mut pending, &error)?
        }
    };
    *saturation = pending;
    Ok(output)
}

pub(crate) fn project_checked(
    projector: &(impl Projector + ?Sized),
    weights: ProjectionWeights<'_>,
    input: &[i32],
    saturation: &mut SaturationCounter,
) -> Result<Vec<i32>> {
    weights.validate()?;
    if input.len() != weights.columns {
        return Err(Error::Shape("projection dimensions"));
    }
    activations(input, crate::MAX_AXIS)?;
    let checked = |output, pending: &mut SaturationCounter| {
        check_output(output, weights.rows, false, pending)
    };
    with_cpu_fallback(
        saturation,
        |pending| checked(projector.project(weights, input)?, pending),
        |pending, error| {
            projector.projection_fallback(weights, error)?;
            record_fallback(|counts| counts.projections += 1);
            checked(GroupProjector.project(weights, input)?, pending)
        },
    )
}

pub(crate) fn project_batch_checked(
    projector: &impl Projector,
    weights: ProjectionWeights<'_>,
    inputs: &[&[i32]],
    saturation: &mut SaturationCounter,
) -> Result<Vec<Vec<i32>>> {
    with_projected_batch(projector, weights, inputs, |outputs| {
        let mut pending = *saturation;
        let mut rows = buffer(outputs.len())?;
        for output in outputs {
            pending.add(u128::from(output.saturations))?;
            rows.push(output.values);
        }
        *saturation = pending;
        Ok(rows)
    })
}

pub(crate) fn project_batch_outputs(
    projector: &impl Projector,
    weights: ProjectionWeights<'_>,
    inputs: &[&[i32]],
) -> Result<Vec<ProjectionOutput>> {
    with_projected_batch(projector, weights, inputs, Ok)
}

fn with_projected_batch<T>(
    projector: &impl Projector,
    weights: ProjectionWeights<'_>,
    inputs: &[&[i32]],
    mut consume: impl FnMut(Vec<ProjectionOutput>) -> Result<T>,
) -> Result<T> {
    weights.validate()?;
    for input in inputs {
        if input.len() != weights.columns {
            return Err(Error::Shape("projection dimensions"));
        }
        activations(input, crate::MAX_AXIS)?;
    }
    checked_batch(
        weights.rows,
        inputs.len(),
        || projector.project_batch(weights, inputs),
        |error| {
            projector.projection_fallback(weights, error)?;
            record_batch_fallback(inputs.len());
            GroupProjector.project_batch(weights, inputs)
        },
        &mut consume,
    )
}

fn validate_depthwise(weights: ProjectionWeights<'_>, inputs: &[Vec<[i32; 4]>]) -> Result<()> {
    weights.validate()?;
    if weights.columns != 4
        || weights.group_width() != 4
        || inputs.iter().any(|input| input.len() != weights.rows)
    {
        return Err(Error::Shape("depthwise projection dimensions"));
    }
    for input in inputs {
        activations(input.as_flattened(), crate::MAX_AXIS.saturating_mul(4))?;
    }
    Ok(())
}

pub(crate) fn project_depthwise_checked(
    projector: &impl Projector,
    weights: ProjectionWeights<'_>,
    inputs: &[Vec<[i32; 4]>],
) -> Result<Vec<ProjectionOutput>> {
    validate_depthwise(weights, inputs)?;
    checked_batch(
        weights.rows,
        inputs.len(),
        || projector.project_depthwise_batch(weights, inputs),
        |error| {
            projector.projection_fallback(weights, error)?;
            record_batch_fallback(inputs.len());
            GroupProjector.project_depthwise_batch(weights, inputs)
        },
        Ok,
    )
}

fn checked_batch<T>(
    columns: usize,
    rows: usize,
    project: impl FnOnce() -> Result<Vec<ProjectionOutput>>,
    fallback: impl FnOnce(&Error) -> Result<Vec<ProjectionOutput>>,
    mut consume: impl FnMut(Vec<ProjectionOutput>) -> Result<T>,
) -> Result<T> {
    let mut checked = |outputs: Vec<ProjectionOutput>| {
        if outputs.len() != rows {
            return Err(Error::Projection("invalid projection batch length"));
        }
        for output in &outputs {
            validate_output(output, columns, false)?;
        }
        consume(outputs)
    };
    crate::allowance::checkpoint()?;
    match project().and_then(&mut checked) {
        Ok(outputs) => Ok(outputs),
        Err(error) => {
            let error = crate::allowance::retry_projection(error)?;
            checked(fallback(&error)?)
        }
    }
}

pub(crate) fn embedding_checked(
    projector: &impl Projector,
    weights: ProjectionWeights<'_>,
    saturation: &mut SaturationCounter,
) -> Result<Vec<i32>> {
    validate_embedding(weights)?;
    let checked = |output, pending: &mut SaturationCounter| {
        check_output(output, weights.columns, true, pending)
    };
    with_cpu_fallback(
        saturation,
        |pending| checked(projector.read_embedding(weights)?, pending),
        |pending, _| {
            record_fallback(|counts| counts.embeddings += 1);
            checked(GroupProjector.read_embedding(weights)?, pending)
        },
    )
}

fn check_output(
    output: ProjectionOutput,
    expected: usize,
    embedding: bool,
    saturation: &mut SaturationCounter,
) -> Result<Vec<i32>> {
    validate_output(&output, expected, embedding)?;
    saturation.add(u128::from(output.saturations))?;
    Ok(output.values)
}

fn validate_output(output: &ProjectionOutput, expected: usize, embedding: bool) -> Result<()> {
    if output.values.len() != expected || output.saturations > expected as u64 {
        return Err(Error::Projection(
            "invalid projection output shape or saturation count",
        ));
    }
    activations(&output.values, crate::MAX_AXIS)
        .map_err(|_| Error::Projection("invalid projection activation"))?;
    if output.saturations != 0 {
        let boundaries = output
            .values
            .iter()
            .filter(|&&value| value.unsigned_abs() == ACTIVATION_MAX as u32)
            .count();
        if output.saturations > boundaries as u64 {
            return Err(Error::Projection("invalid saturation count"));
        }
    }
    if embedding
        && output
            .values
            .iter()
            .any(|&value| value.unsigned_abs() > (16 * A) as u32)
    {
        return Err(Error::Projection("invalid decoded embedding"));
    }
    Ok(())
}

/// Production CPU reference. Inputs are quantized once per projection and
/// shared by every output row. Every row accumulates exact signed products.
#[derive(Clone, Copy, Debug, Default)]
pub struct GroupProjector;

/// A group contains at most 64 codes in [-127, 127]. Every partial dot
/// fits i32 (64 * 127² = 1,032,256), and multiplying by an activation
/// scale of at most 2²⁴ still fits i64. The weight scale can require i128.
#[inline]
fn scaled_group_dot(q: &[i8], a: &[i8], magnitude: u32) -> i64 {
    #[inline]
    fn dot16(q: &[i8; 16], a: &[i8; 16]) -> i32 {
        // Two products are bounded by 2 * 127² = 32,258. Pair in i16
        // and widen every pair before accumulating the full group.
        q.as_chunks::<2>()
            .0
            .iter()
            .zip(a.as_chunks::<2>().0)
            .map(|(&[w0, w1], &[x0, x1])| {
                i32::from(i16::from(w0) * i16::from(x0) + i16::from(w1) * i16::from(x1))
            })
            .sum()
    }

    let d = if let (Ok(q), Ok(a)) = (q.try_into(), a.try_into()) {
        let q: &[i8; 64] = q;
        let a: &[i8; 64] = a;
        q.iter()
            .zip(a)
            .map(|(&w, &x)| i32::from(w) * i32::from(x))
            .sum()
    } else if let (Ok(q), Ok(a)) = (q.try_into(), a.try_into()) {
        dot16(q, a)
    } else {
        q.iter()
            .zip(a)
            .map(|(&w, &x)| i32::from(w) * i32::from(x))
            .sum()
    };
    i64::from(d) * i64::from(magnitude)
}

#[inline]
fn four_tap(codes: &[i8; 4], scale: u32, input: &[i32; 4]) -> Result<i128> {
    let m = group_max(input);
    let a = input.map(|x| group_code(x, m));
    let dot = scaled_group_dot(codes, &a, m);
    // Four maximum products can accumulate to nearly 2^68.
    match dot.checked_mul(i64::from(scale)) {
        Some(sum) => sum.rounded(),
        None => rn(i128::from(dot) * i128::from(scale), DOT_DIVISOR),
    }
}

impl Projector for GroupProjector {
    fn batches_prefill_layers(&self) -> bool {
        true
    }

    fn project(&self, weights: ProjectionWeights<'_>, input: &[i32]) -> Result<ProjectionOutput> {
        weights.validate()?;
        if weights.tensor.max_scale == 0 {
            if input.len() != weights.columns {
                return Err(Error::Shape("projection dimensions"));
            }
            activations(input, crate::MAX_AXIS)?;
            let mut values = buffer(weights.rows)?;
            values.resize(weights.rows, 0);
            return Ok(ProjectionOutput {
                values,
                saturations: 0,
            });
        }
        if weights.rows == 1
            && weights.group_width() == 4
            && weights.columns == 4
            && let Ok(input) = <&[i32; 4]>::try_from(input)
        {
            activations(input, 4)?;
            let segment = weights
                .tensor
                .row_segments(weights.first_row)
                .next()
                .expect("validated four-tap row");
            let codes = segment.codes.first_chunk().expect("validated four-tap row");
            let rounded = four_tap(codes, segment.scales[0], input)?;
            let value = sat(rounded);
            let mut values = buffer(1)?;
            values.push(value);
            return Ok(ProjectionOutput {
                values,
                saturations: u64::from(i128::from(value) != rounded),
            });
        }
        let mut input = BatchProjection::new(weights, input)?;
        project_tile::<1, 0, _>(
            weights.tensor,
            weights.first_row..weights.first_row + weights.rows,
            [&mut input],
        )?;
        Ok(input.output)
    }

    fn project_batch(
        &self,
        weights: ProjectionWeights<'_>,
        inputs: &[&[i32]],
    ) -> Result<Vec<ProjectionOutput>> {
        weights.validate()?;
        if inputs.len() <= 1 || weights.tensor.max_scale == 0 {
            let mut outputs = buffer(inputs.len())?;
            for input in inputs {
                outputs.push(self.project(weights, input)?);
            }
            return Ok(outputs);
        }
        let mut batch = buffer(inputs.len())?;
        for &input in inputs {
            batch.push(BatchProjection::new(weights, input)?);
        }
        project_inputs(
            weights,
            weights.first_row..weights.first_row + weights.rows,
            &mut batch,
        )?;
        let mut outputs = buffer(batch.len())?;
        outputs.extend(batch.into_iter().map(|input| input.output));
        Ok(outputs)
    }

    fn project_depthwise_batch(
        &self,
        weights: ProjectionWeights<'_>,
        inputs: &[Vec<[i32; 4]>],
    ) -> Result<Vec<ProjectionOutput>> {
        validate_depthwise(weights, inputs)?;
        let mut outputs = buffer(inputs.len())?;
        for _ in inputs {
            outputs.push(ProjectionOutput {
                values: buffer(weights.rows)?,
                saturations: 0,
            });
        }
        for row in 0..weights.rows {
            let segment = weights
                .tensor
                .row_segments(weights.first_row + row)
                .next()
                .expect("validated four-tap row");
            let codes = segment.codes.first_chunk().expect("validated four-tap row");
            let scale = segment.scales[0];
            for (input, output) in inputs.iter().zip(&mut outputs) {
                let rounded = if scale == 0 {
                    0
                } else {
                    four_tap(codes, scale, &input[row])?
                };
                let value = sat(rounded);
                output.values.push(value);
                output.saturations += u64::from(i128::from(value) != rounded);
            }
        }
        Ok(outputs)
    }
}

/// One input's quantized activation groups, shared by every output row.
struct ActivationCodes {
    codes: Vec<i8>,
    scales: Vec<u32>,
    fits_i64: bool,
}

impl ActivationCodes {
    fn new(weights: ProjectionWeights<'_>, input: &[i32]) -> Result<Self> {
        if input.len() != weights.columns {
            return Err(Error::Shape("projection dimensions"));
        }
        let width = weights.group_width();
        let (codes, scales) = quantize_activations(input, width)?;
        let scale_sum: u64 = scales.iter().map(|&s| u64::from(s)).sum();
        // One term is bounded by the maximum absolute dot times both
        // scales. The sum of those bounds also bounds every partial sum.
        let bound = 127
            * 127
            * width as u128
            * u128::from(scale_sum)
            * u128::from(weights.tensor.max_scale);
        Ok(Self {
            codes,
            scales,
            fits_i64: bound <= i64::MAX as u128,
        })
    }
}

/// An input's codes, owned or borrowed, and the output rows computed so
/// far, appended in row order.
struct BatchProjection<A = ActivationCodes> {
    input: A,
    output: ProjectionOutput,
}

impl BatchProjection {
    fn new(weights: ProjectionWeights<'_>, input: &[i32]) -> Result<Self> {
        let input = ActivationCodes::new(weights, input)?;
        Ok(Self {
            input,
            output: ProjectionOutput {
                values: buffer(weights.rows)?,
                saturations: 0,
            },
        })
    }
}

/// Rows `rows` of the backing tensor for every input of `batch`, appended
/// to each output in row order. Each (row, input) value is computed alone,
/// so the visiting order below never changes a value or a count.
fn project_inputs<A: std::borrow::Borrow<ActivationCodes>>(
    weights: ProjectionWeights<'_>,
    rows: std::ops::Range<usize>,
    batch: &mut [BatchProjection<A>],
) -> Result<()> {
    let width = weights.group_width();
    if weights.tensor.tile_strides.is_none() && batch.len() <= 8 && matches!(width, 16 | 64) {
        // A routed bucket can occupy the entire eight-position slab.
        // Visit each packed group once for that bucket, even above four
        // inputs. Each output still sees its groups in logical order
        // with the same bound, final division, and saturation.
        match (width, &mut *batch) {
            (_, []) => Ok(()),
            (_, [a]) => project_tile::<1, 0, A>(weights.tensor, rows, [a]),
            (16, bucket) => project_bucket::<16, A>(weights.tensor, rows, bucket),
            (64, bucket) => project_bucket::<64, A>(weights.tensor, rows, bucket),
            _ => unreachable!("checked packed group width"),
        }
    } else {
        // Keep a small band of packed rows hot while visiting all inputs.
        let row_bytes = weights.columns + 4 * (weights.columns / width);
        let tile_rows = (128 * 1024 / row_bytes).clamp(1, 256);
        for start in rows.clone().step_by(tile_rows) {
            let end = (start + tile_rows).min(rows.end);
            let (tiles, tail) = batch.as_chunks_mut::<4>();
            for tile in tiles {
                project_tile::<4, 0, A>(weights.tensor, start..end, tile.each_mut())?;
            }
            match tail {
                [] => {}
                [a] => project_tile::<1, 0, A>(weights.tensor, start..end, [a])?,
                [a, b] => project_tile::<2, 0, A>(weights.tensor, start..end, [a, b])?,
                [a, b, c] => project_tile::<3, 0, A>(weights.tensor, start..end, [a, b, c])?,
                _ => unreachable!("remainder of four-input projection tile"),
            }
        }
        Ok(())
    }
}

fn project_bucket<const WIDTH: usize, A: std::borrow::Borrow<ActivationCodes>>(
    tensor: &Tensor,
    rows: std::ops::Range<usize>,
    bucket: &mut [BatchProjection<A>],
) -> Result<()> {
    match bucket {
        [a, b] => project_tile::<2, WIDTH, A>(tensor, rows, [a, b]),
        [a, b, c] => project_tile::<3, WIDTH, A>(tensor, rows, [a, b, c]),
        [a, b, c, d] => project_tile::<4, WIDTH, A>(tensor, rows, [a, b, c, d]),
        [a, b, c, d, e] => project_tile::<5, WIDTH, A>(tensor, rows, [a, b, c, d, e]),
        [a, b, c, d, e, f] => project_tile::<6, WIDTH, A>(tensor, rows, [a, b, c, d, e, f]),
        [a, b, c, d, e, f, g] => project_tile::<7, WIDTH, A>(tensor, rows, [a, b, c, d, e, f, g]),
        [a, b, c, d, e, f, g, h] => {
            project_tile::<8, WIDTH, A>(tensor, rows, [a, b, c, d, e, f, g, h])
        }
        _ => unreachable!("checked bucket size"),
    }
}

fn project_tile<const N: usize, const WIDTH: usize, A: std::borrow::Borrow<ActivationCodes>>(
    tensor: &Tensor,
    rows: std::ops::Range<usize>,
    tile: [&mut BatchProjection<A>; N],
) -> Result<()> {
    if tile.iter().all(|input| input.input.borrow().fits_i64) {
        project_tile_with::<N, WIDTH, i64, A>(tensor, rows, tile)
    } else {
        project_tile_with::<N, WIDTH, i128, A>(tensor, rows, tile)
    }
}

trait DotSum: Copy + Default {
    fn add_group(&mut self, scaled_dot: i64, scale: u32);
    fn rounded(self) -> Result<i128>;
}

impl DotSum for i64 {
    #[inline]
    fn add_group(&mut self, scaled_dot: i64, scale: u32) {
        *self += scaled_dot * i64::from(scale);
    }

    #[inline]
    fn rounded(self) -> Result<i128> {
        let magnitude = i128::from(round_unsigned(self.unsigned_abs(), DOT_DIVISOR as u64));
        Ok(if self < 0 { -magnitude } else { magnitude })
    }
}

impl DotSum for i128 {
    #[inline]
    fn add_group(&mut self, scaled_dot: i64, scale: u32) {
        // Each cell contributes less than 2⁶⁶ in magnitude. With fewer
        // than 2³² columns, every partial sum has magnitude below 2⁹⁸.
        *self += i128::from(scaled_dot) * i128::from(scale);
    }

    #[inline]
    fn rounded(self) -> Result<i128> {
        rn(self, DOT_DIVISOR)
    }
}

fn project_tile_with<
    const N: usize,
    const WIDTH: usize,
    S: DotSum,
    A: std::borrow::Borrow<ActivationCodes>,
>(
    tensor: &Tensor,
    rows: std::ops::Range<usize>,
    mut tile: [&mut BatchProjection<A>; N],
) -> Result<()> {
    let width = if WIDTH == 0 {
        tensor.group_width
    } else {
        WIDTH
    };
    for row in rows {
        let mut sums = [S::default(); N];
        let mut group = 0;
        for segment in tensor.row_segments(row) {
            for (q, &s) in segment.codes.chunks_exact(width).zip(segment.scales) {
                if s != 0 {
                    let start = group * width;
                    for (input, sum) in tile.iter().zip(&mut sums) {
                        let input = input.input.borrow();
                        let a = &input.codes[start..start + width];
                        sum.add_group(scaled_group_dot(q, a, input.scales[group]), s);
                    }
                }
                group += 1;
            }
        }
        for (input, sum) in tile.iter_mut().zip(sums) {
            let rounded = sum.rounded()?;
            let value = sat(rounded);
            input.output.values.push(value);
            input.output.saturations += u64::from(i128::from(value) != rounded);
        }
    }
    Ok(())
}

pub(crate) fn store_error(error: nacre_store::Error, invalid: Error) -> Error {
    match error {
        nacre_store::Error::Allocation(message)
        | nacre_store::Error::Model(nacre_model::Error::Allocation(message)) => {
            Error::Allocation(message)
        }
        nacre_store::Error::Encoding(nacre_codec::Error::AllocationFailed) => {
            Error::Allocation("store decode")
        }
        nacre_store::Error::Io(_)
        | nacre_store::Error::Unavailable(_)
        | nacre_store::Error::Capacity { .. } => Error::Projection("local store unavailable"),
        _ => invalid,
    }
}

/// A stored snapshot could not be loaded or quantized.
#[derive(Debug)]
pub enum StoredWeightsError {
    Io(std::io::Error),
    Score(Error),
}

impl From<Error> for StoredWeightsError {
    fn from(error: Error) -> Self {
        Self::Score(error)
    }
}

impl From<StoredWeightsError> for Error {
    fn from(error: StoredWeightsError) -> Self {
        match error {
            StoredWeightsError::Io(_) => Self::Projection("local store unavailable"),
            StoredWeightsError::Score(error) => error,
        }
    }
}

/// Immutable validated quantized snapshot of one model version. Every tensor,
/// including bypassed and disabled storage, is checked at construction time.
/// Blocks keep the physical canonical chunk ordering, including repeated
/// digests, so incremental snapshots can match complete keys before reuse.
pub struct QuantizedWeights {
    identity: SnapshotBinding,
    config: Config,
    model_hash: Hash,
    definitions: ScorerDefinitions,
    active_nonzero: OnceLock<u128>,
    tensors: HashMap<String, Tensor>,
}

/// Identity of one immutable quantized snapshot, independent of its model ID.
#[derive(Clone, Debug)]
pub struct SnapshotBinding(Arc<()>);

impl PartialEq for SnapshotBinding {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for SnapshotBinding {}

/// Admission sizes for the canonical host pack and its cold scratch.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QuantizationSpace {
    pub resident: u128,
    pub scratch: u128,
}

/// Local measurement of manifest-backed cold or incremental quantization.
/// The encoded packed length counts logical groups, even if their in-memory
/// buffers share a zero field or are reused by another snapshot.
#[derive(Clone, Copy, Debug, Default)]
pub struct QuantizationMeasurement {
    pub field_input: Duration,
    pub quantization: Duration,
    pub raw_field_bytes: u128,
    pub peak_raw_field_bytes: usize,
    pub packed_bytes: u128,
    /// Codes and scales backed by distinct buffers in this snapshot.
    pub resident_weight_bytes: u128,
}

#[derive(Debug)]
struct Tensor {
    geometry: Geometry,
    rows: usize,
    columns: usize,
    group_width: usize,
    scalar: bool,
    max_scale: u32,
    tile_strides: Option<[usize; 2]>,
    blocks: Arc<[GroupBlock]>,
    #[cfg(test)]
    decoded: Vec<i32>,
}

pub(crate) fn tensor_rows(name: &str, shape: &[usize]) -> Result<(usize, usize, bool)> {
    match shape {
        [n] => Ok((*n, 1, true)),
        [rows, columns] => Ok((*rows, *columns, name.ends_with("index_kpool_compress_ape"))),
        [rows, 1, 4] => Ok((*rows, 4, false)),
        _ => Err(Error::Shape("quantized tensor")),
    }
}

pub(crate) fn group_width(name: &str, columns: usize, scalar: bool) -> usize {
    if scalar {
        1
    } else if name.ends_with("down_proj.weight") {
        16
    } else {
        columns.min(64)
    }
}

fn tensor_index(count: usize) -> Result<HashMap<String, Tensor>> {
    allocate_buffer(capacity_bytes::<(String, Tensor)>(count), || {
        let mut tensors = HashMap::new();
        tensors
            .try_reserve(count)
            .map_err(|_| Error::Allocation("model tensor index"))?;
        Ok(tensors)
    })
}

impl Tensor {
    fn new(
        config: &Config,
        spec: &TensorSpec,
        values: &[f32],
        definitions: ScorerDefinitions,
    ) -> Result<Self> {
        let geometry = Geometry::for_manifest(
            config.manifest_format(),
            config.profile,
            &spec.name,
            &spec.shape,
        )
        .map_err(|_| Error::Shape("canonical tensor geometry"))?;
        Self::from_geometry(
            TensorDomain::canonical(config, &spec.name, definitions),
            spec,
            geometry.clone(),
            None,
            None,
            |j| {
                geometry
                    .gather(j, values)
                    .map_err(|error| store_error(error, Error::InvalidWeight("canonical chunk")))
            },
        )
    }

    /// The digest is known when reading an authenticated manifest. It permits
    /// deciding reuse before reading or hashing any bytes of an unchanged block.
    fn from_geometry<E: From<Error>>(
        domain: TensorDomain,
        spec: &TensorSpec,
        geometry: Geometry,
        digests: Option<&[Hash]>,
        old: Option<&Tensor>,
        mut load: impl FnMut(usize) -> std::result::Result<Vec<u8>, E>,
    ) -> std::result::Result<Self, E> {
        let (rows, columns, scalar) = tensor_rows(&spec.name, &spec.shape)?;
        if rows == 0
            || columns == 0
            || (rows as u128).checked_mul(columns as u128) != Some(geometry.elements())
        {
            return Err(Error::Shape("tensor dimensions").into());
        }
        let group_width = group_width(&spec.name, columns, scalar);
        if group_width == 0
            || !columns.is_multiple_of(group_width)
            || !CHUNK_ELEMENTS.is_multiple_of(group_width)
        {
            return Err(Error::Shape("tensor group alignment").into());
        }
        let mut blocks = buffer(geometry.chunk_count())?;
        let mut zeros = HashMap::<usize, usize>::new();
        #[cfg(test)]
        let mut decoded = {
            let count = usize::try_from(geometry.elements())
                .map_err(|_| Error::Allocation("decoded test tensor"))?;
            let mut values = buffer(count)?;
            values.resize(count, 0);
            values
        };
        for chunk in 0..geometry.chunk_count() {
            crate::allowance::checkpoint()?;
            let start = geometry
                .logical(chunk, 0)
                .map_err(|_| Error::Shape("chunk coordinate"))?;
            let mut key = GroupBlockKey {
                format: domain.format,
                definitions: domain.definitions,
                profile: domain.profile,
                layout: geometry
                    .layout(chunk)
                    .map_err(|_| Error::Shape("chunk layout"))?,
                chunk,
                tensor: buffer_name(&spec.name)?,
                shape: collect_buffer(spec.shape.iter().copied())?,
                first_row: (start / columns as u128) as usize,
                first_column: (start % columns as u128) as usize,
                elements: geometry
                    .chunk_elements(chunk)
                    .map_err(|_| Error::Shape("chunk elements"))?,
                group_width,
                quantizer_version: QUANTIZER_VERSION,
                packed_axis: domain.packed_axis,
                digest: digests.map_or([0; 32], |d| d[chunk]),
            };
            if let Some(old) = old
                && digests.is_some()
                && let Some(block) = old.blocks.get(chunk)
                && block.key == key
            {
                #[cfg(test)]
                for range in geometry
                    .chunk_runs(chunk)
                    .map_err(|_| Error::Shape("chunk runs"))?
                {
                    decoded[range.clone()].copy_from_slice(&old.decoded[range]);
                }
                blocks.push(GroupBlock {
                    key,
                    codes: Arc::clone(&block.codes),
                    scales: Arc::clone(&block.scales),
                    nonzero: block.nonzero.clone(),
                });
                continue;
            }
            if digests.is_some()
                && key.digest
                    == nacre_store::zero_hash(key.elements)
                        .map_err(|_| Error::Shape("zero chunk length"))?
            {
                let block = if let Some(&first) = zeros.get(&key.elements) {
                    let zero: &GroupBlock = &blocks[first];
                    GroupBlock {
                        key,
                        codes: Arc::clone(&zero.codes),
                        scales: Arc::clone(&zero.scales),
                        nonzero: OnceLock::from(0),
                    }
                } else {
                    allocate_buffer(size_of::<(usize, usize)>() as u128, || {
                        zeros
                            .try_reserve(1)
                            .map_err(|_| Error::Allocation("zero blocks"))
                    })?;
                    zeros.insert(key.elements, blocks.len());
                    GroupBlock {
                        codes: share_buffer(filled_buffer(key.elements, 0)?)?,
                        scales: share_buffer(filled_buffer(key.elements / group_width, 0)?)?,
                        nonzero: OnceLock::from(0),
                        key,
                    }
                };
                blocks.push(block);
                continue;
            }
            let bytes = load(chunk)?;
            let digest = chunk_hash(&bytes).map_err(|_| Error::InvalidWeight("canonical chunk"))?;
            if digests.is_some() && digest != key.digest {
                return Err(Error::InvalidWeight("chunk digest").into());
            }
            key.digest = digest;
            let block = GroupBlock::new(key, &bytes)?;
            #[cfg(test)]
            {
                let mut words = bytes.as_chunks::<4>().0.iter();
                for range in geometry
                    .chunk_runs(chunk)
                    .map_err(|_| Error::Shape("chunk runs"))?
                {
                    for value in &mut decoded[range] {
                        *value = decode_weight(u32::from_le_bytes(*words.next().unwrap()))?;
                    }
                }
            }
            blocks.push(block);
        }
        let max_scale = blocks
            .iter()
            .flat_map(|block| block.scales.iter().copied())
            .max()
            .unwrap_or(0);
        // Derive the physical row-band and column-tile strides from the
        // canonical geometry once. Both vocabulary layouts store complete
        // tile rows and differ only in the order of the tiles.
        let tile_strides = if geometry.is_tiled() {
            let row = if rows <= TILE_SIDE {
                0
            } else {
                geometry
                    .locate(TILE_SIDE as u128 * columns as u128)
                    .map_err(|_| Error::Shape("vocabulary row tile"))?
                    .0
            };
            let column = geometry
                .locate(TILE_SIDE as u128)
                .map_err(|_| Error::Shape("vocabulary column tile"))?
                .0;
            Some([row, column])
        } else {
            None
        };
        Ok(Self {
            geometry,
            rows,
            columns,
            group_width,
            scalar,
            max_scale,
            tile_strides,
            blocks: share_buffer(blocks)?,
            #[cfg(test)]
            decoded,
        })
    }

    /// Walk complete group runs at logical column 0 through the end of one
    /// row. For tiled chunks, each run is a 256-column tile-row segment. For linear
    /// chunks a row may cross a chunk boundary at a nonzero column.
    fn row_segments(&self, row: usize) -> impl Iterator<Item = GroupSegment<'_>> {
        let mut column = 0;
        let row_start = row as u128 * self.columns as u128;
        std::iter::from_fn(move || {
            if column == self.columns {
                return None;
            }
            let (chunk, offset, length) =
                if let Some([row_stride, column_stride]) = self.tile_strides {
                    (
                        (row / TILE_SIDE) * row_stride + (column / TILE_SIDE) * column_stride,
                        (row % TILE_SIDE) * TILE_SIDE,
                        TILE_SIDE,
                    )
                } else {
                    self.geometry
                        .logical_run(row_start + column as u128, self.columns - column)
                        .expect("validated quantized row geometry")
                };
            let block = &self.blocks[chunk];
            column += length;
            Some(GroupSegment {
                codes: &block.codes[offset..offset + length],
                scales: &block.scales
                    [offset / self.group_width..(offset + length) / self.group_width],
            })
        })
    }
}

impl QuantizedWeights {
    pub fn new(weights: &Weights) -> Result<Self> {
        Self::with_definitions(weights, ScorerDefinitions::default_for(weights.config()))
    }

    pub fn with_definitions(weights: &Weights, definitions: ScorerDefinitions) -> Result<Self> {
        let config = copy_config(weights.config())?;
        definitions.check(&config)?;
        let expected = config.tensor_table().map_err(|error| match error {
            nacre_model::Error::Allocation(message) => Error::Allocation(message),
            _ => Error::Shape("model config"),
        })?;
        if expected != weights.table()
            || expected.len() != weights.tensors().len()
            || expected
                .iter()
                .zip(weights.tensors())
                .any(|(spec, values)| spec.count != values.len() as u128)
        {
            return Err(Error::Shape("model tensor layout"));
        }
        let mut tensors = tensor_index(expected.len())?;
        for (spec, values) in expected.into_iter().zip(weights.tensors()) {
            let tensor = Tensor::new(&config, &spec, values, definitions)?;
            tensors.insert(spec.name, tensor);
        }
        let manifest = Manifest::build(config.clone(), |spec, _, j| {
            Ok(tensors[&spec.name].blocks[j].key.digest)
        })
        .map_err(|error| store_error(error, Error::Shape("canonical manifest")))?;
        Ok(Self {
            identity: SnapshotBinding(shared(())?),
            config,
            model_hash: manifest.model_hash(),
            definitions,
            active_nonzero: OnceLock::new(),
            tensors,
        })
    }

    /// Quantize a stored manifest, reading one field at a time.
    pub fn from_store(store: &Store, manifest: &Manifest) -> Result<Self> {
        Self::from_store_with_definitions(
            store,
            manifest,
            ScorerDefinitions::default_for(manifest.config()),
        )
    }

    /// Quantize stored fields while retaining any native read error.
    pub fn from_store_with_io(
        store: &Store,
        manifest: &Manifest,
    ) -> std::result::Result<Self, StoredWeightsError> {
        Self::from_manifest(
            store,
            manifest,
            ScorerDefinitions::default_for(manifest.config()),
            None,
            None,
        )
    }

    pub fn from_store_with_definitions(
        store: &Store,
        manifest: &Manifest,
        definitions: ScorerDefinitions,
    ) -> Result<Self> {
        Ok(Self::from_manifest(
            store,
            manifest,
            definitions,
            None,
            None,
        )?)
    }

    pub fn from_store_measured(
        store: &Store,
        manifest: &Manifest,
        definitions: ScorerDefinitions,
    ) -> Result<(Self, QuantizationMeasurement)> {
        let mut measurement = QuantizationMeasurement::default();
        let snapshot =
            Self::from_manifest(store, manifest, definitions, None, Some(&mut measurement))?;
        Ok((snapshot, measurement))
    }

    /// Rebuild only blocks whose complete canonical keys changed. Matching
    /// blocks retain their immutable shared codes/scales; the prior snapshot
    /// remains usable by sessions pinned to its model hash.
    pub fn requantize(&self, store: &Store, patch: &VerifiedPatch<'_>) -> Result<Self> {
        if self.model_hash != patch.patch().source().point.model {
            return Err(Error::Shape("patch source snapshot"));
        }
        Ok(Self::from_manifest(
            store,
            patch.target_manifest(),
            self.definitions,
            Some(self),
            None,
        )?)
    }

    pub fn requantize_measured(
        &self,
        store: &Store,
        patch: &VerifiedPatch<'_>,
    ) -> Result<(Self, QuantizationMeasurement)> {
        if self.model_hash != patch.patch().source().point.model {
            return Err(Error::Shape("patch source snapshot"));
        }
        let mut measurement = QuantizationMeasurement::default();
        let snapshot = Self::from_manifest(
            store,
            patch.target_manifest(),
            self.definitions,
            Some(self),
            Some(&mut measurement),
        )?;
        Ok((snapshot, measurement))
    }

    fn from_manifest(
        store: &Store,
        manifest: &Manifest,
        definitions: ScorerDefinitions,
        old: Option<&Self>,
        mut measurement: Option<&mut QuantizationMeasurement>,
    ) -> std::result::Result<Self, StoredWeightsError> {
        let started = measurement.as_ref().map(|_| Instant::now());
        let config = copy_config(manifest.config())?;
        definitions.check(&config)?;
        let mut tensors = tensor_index(manifest.tensors().len())?;
        for entry in manifest.tensors() {
            let geometry = entry.geometry();
            let previous = old.and_then(|snapshot| snapshot.tensors.get(entry.name()));
            let tensor = Tensor::from_geometry::<StoredWeightsError>(
                TensorDomain::canonical(&config, entry.name(), definitions),
                entry.spec(),
                geometry.clone(),
                Some(entry.chunks()),
                previous,
                |j| {
                    let read_started = measurement.as_ref().map(|_| Instant::now());
                    let length = geometry
                        .chunk_elements(j)
                        .map_err(|_| Error::Shape("chunk length"))?;
                    let mut bytes = filled_buffer(length * size_of::<f32>(), 0)?;
                    store
                        .read_field_into(entry.chunks()[j], length, &mut bytes)
                        .map_err(|error| match error {
                            nacre_store::Error::Io(error) => StoredWeightsError::Io(error),
                            other => {
                                store_error(other, Error::Projection("canonical chunk unavailable"))
                                    .into()
                            }
                        })?;
                    if let Some((measurement, since)) = measurement.as_deref_mut().zip(read_started)
                    {
                        measurement.field_input += since.elapsed();
                        measurement.raw_field_bytes += bytes.len() as u128;
                        measurement.peak_raw_field_bytes =
                            measurement.peak_raw_field_bytes.max(bytes.len());
                    }
                    Ok(bytes)
                },
            )?;
            tensors.insert(buffer_name(entry.name())?, tensor);
        }
        if let Some((measurement, since)) = measurement.zip(started) {
            measurement.quantization = since.elapsed().saturating_sub(measurement.field_input);
            measurement.packed_bytes = crate::cost::packed_bytes(&config)?;
            // Blocks only share code/scale allocations within a tensor.
            let mut seen = HashSet::new();
            for tensor in tensors.values() {
                seen.clear();
                for block in tensor.blocks.iter() {
                    let storage = (block.codes.as_ptr(), block.scales.as_ptr());
                    if seen.len() == seen.capacity() && !seen.contains(&storage) {
                        allocate_buffer(size_of_val(&storage) as u128, || {
                            seen.try_reserve(1)
                                .map_err(|_| Error::Allocation("resident block index"))
                        })?;
                    }
                    if seen.insert(storage) {
                        measurement.resident_weight_bytes +=
                            block.codes.len() as u128 + 4 * block.scales.len() as u128;
                    }
                }
            }
        }
        Ok(Self {
            identity: SnapshotBinding(shared(())?),
            config,
            model_hash: manifest.model_hash(),
            definitions,
            active_nonzero: OnceLock::new(),
            tensors,
        })
    }

    pub fn binding(&self) -> SnapshotBinding {
        self.identity.clone()
    }

    /// Size the actual chunk layout before reading or packing any field.
    /// Include the per-tensor zero sharing used by the cold builder.
    pub fn quantization_space(manifest: &Manifest) -> Result<QuantizationSpace> {
        let mut space = QuantizationSpace::default();
        for tensor in manifest.tensors() {
            let (_, columns, scalar) = tensor_rows(tensor.name(), tensor.shape())?;
            let width = group_width(tensor.name(), columns, scalar);
            let mut last_zero_size = None;
            let block_metadata = (size_of::<GroupBlock>()
                + tensor.name().len()
                + size_of_val(tensor.shape())) as u128;
            // Converting the completed block index to shared storage overlaps
            // both copies until the shared index takes ownership of its rows.
            space.scratch = space
                .scratch
                .max(capacity_bytes::<GroupBlock>(tensor.chunks().len()));
            space.resident += (size_of::<Tensor>() * 2
                + size_of::<String>() * 2
                + 2 * tensor.name().len()
                + size_of_val(tensor.shape())) as u128;
            for (chunk, digest) in tensor.chunks().iter().enumerate() {
                let elements = tensor
                    .geometry()
                    .chunk_elements(chunk)
                    .map_err(|_| Error::Shape("chunk elements"))?;
                let zero = *digest
                    == nacre_store::zero_hash(elements)
                        .map_err(|_| Error::Shape("zero chunk length"))?;
                space.resident += block_metadata;
                if !zero || last_zero_size != Some(elements) {
                    let bytes = (elements + elements / width * size_of::<u32>()) as u128;
                    space.resident += bytes + 4 * size_of::<usize>() as u128;
                    let raw = if zero {
                        0
                    } else {
                        elements as u128 * size_of::<f32>() as u128
                    };
                    // Vec to Arc conversion can overlap the source and copied buffers.
                    space.scratch = space.scratch.max(raw + bytes + block_metadata);
                }
                if zero {
                    last_zero_size = Some(elements);
                }
            }
        }
        Ok(space)
    }

    pub fn model_hash(&self) -> Hash {
        self.model_hash
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    pub fn definitions(&self) -> ScorerDefinitions {
        self.definitions
    }

    /// Conservative nonzero coefficients per loss or graded position under
    /// 06. Cached on the verified snapshot including its Config flags.
    pub fn active_nonzero_coefficients(&self) -> u128 {
        use crate::delivery::{Activity, activity};
        *self.active_nonzero.get_or_init(|| {
            let mut common = 0;
            let mut layers = BTreeMap::<usize, BTreeMap<u32, u128>>::new();
            for (name, tensor) in &self.tensors {
                if name == "embed_tokens.weight" {
                    continue;
                }
                let count = || {
                    tensor
                        .blocks
                        .iter()
                        .map(|block| block.nonzero(tensor.scalar) as u128)
                        .sum::<u128>()
                };
                match activity(&self.config, name) {
                    Activity::Inactive => {}
                    Activity::All => common += count(),
                    Activity::Expert(layer, slot) => {
                        *layers.entry(layer).or_default().entry(slot).or_default() += count();
                    }
                    Activity::Router(slots) => {
                        for (row, _) in slots.iter().enumerate().filter(|(_, slot)| slot.enabled) {
                            common += tensor
                                .row_segments(row)
                                .map(|part| {
                                    if tensor.scalar {
                                        part.scales.iter().filter(|&&scale| scale > 128).count()
                                            as u128
                                    } else {
                                        part.codes.iter().filter(|&&code| code != 0).count() as u128
                                    }
                                })
                                .sum::<u128>();
                        }
                    }
                }
            }
            for experts in layers.into_values() {
                let mut counts = experts.into_values().collect::<Vec<_>>();
                counts.sort_unstable();
                common += counts
                    .into_iter()
                    .take(nacre_model::SELECTED_EXPERTS)
                    .sum::<u128>();
            }
            common
        })
    }

    fn tensor(&self, name: &str) -> Result<&Tensor> {
        self.tensors
            .get(name)
            .ok_or(Error::Shape("missing model tensor"))
    }

    /// Iterate over names and validated shapes already owned by this snapshot.
    pub fn tensor_shapes(&self) -> impl Iterator<Item = (&str, &[usize])> + Clone {
        self.tensors
            .iter()
            .map(|(name, tensor)| (name.as_str(), tensor.geometry.shape()))
    }

    pub fn blocks(&self, name: &str) -> Result<&[GroupBlock]> {
        Ok(&self.tensor(name)?.blocks)
    }

    pub fn direct(&self, name: &str) -> Result<Vec<i32>> {
        let tensor = self.direct_tensor(name)?;
        let mut values = buffer(tensor.rows * tensor.columns)?;
        for value in Self::direct_values(tensor) {
            values.push(value?);
        }
        Ok(values)
    }

    /// Number of decoded values needed by a caller-owned scalar buffer.
    pub fn direct_len(&self, name: &str) -> Result<usize> {
        let tensor = self.direct_tensor(name)?;
        Ok(tensor.rows * tensor.columns)
    }

    /// Decode scalar values into an already allocated destination.
    pub fn direct_into(&self, name: &str, values: &mut [i32]) -> Result<()> {
        let tensor = self.direct_tensor(name)?;
        if values.len() != tensor.rows * tensor.columns {
            return Err(Error::Shape("scalar-group output length"));
        }
        for (out, value) in values.iter_mut().zip(Self::direct_values(tensor)) {
            *out = value?;
        }
        Ok(())
    }

    fn direct_tensor(&self, name: &str) -> Result<&Tensor> {
        let tensor = self.tensor(name)?;
        if !tensor.scalar {
            return Err(Error::Shape("scalar-group tensor"));
        }
        Ok(tensor)
    }

    fn direct_values(tensor: &Tensor) -> impl Iterator<Item = Result<i32>> + '_ {
        tensor.blocks.iter().flat_map(|block| {
            block
                .codes
                .iter()
                .zip(block.scales.iter())
                .map(|(&code, &scale)| direct_read(code, scale))
        })
    }

    pub fn matrix<'a>(&'a self, name: &'a str) -> Result<ProjectionWeights<'a>> {
        let tensor = self.tensor(name)?;
        if tensor.geometry.shape().len() != 2 || tensor.scalar {
            return Err(Error::Shape("matrix tensor"));
        }
        Ok(ProjectionWeights {
            name,
            first_row: 0,
            rows: tensor.rows,
            columns: tensor.columns,
            tensor,
            model_hash: Some(&self.model_hash),
        })
    }

    pub fn row<'a>(&'a self, name: &'a str, row: usize) -> Result<ProjectionWeights<'a>> {
        let tensor = self.tensor(name)?;
        if tensor.scalar || row >= tensor.rows {
            return Err(Error::Shape("row tensor or index"));
        }
        Ok(ProjectionWeights {
            name,
            first_row: row,
            rows: 1,
            columns: tensor.columns,
            tensor,
            model_hash: Some(&self.model_hash),
        })
    }

    /// View all channels of a four-tap depthwise convolution.
    pub fn convolution<'a>(&'a self, name: &'a str) -> Result<ProjectionWeights<'a>> {
        let tensor = self.tensor(name)?;
        if tensor.geometry.shape().len() != 3 || tensor.columns != 4 {
            return Err(Error::Shape("depthwise convolution tensor"));
        }
        Ok(ProjectionWeights {
            name,
            first_row: 0,
            rows: tensor.rows,
            columns: tensor.columns,
            tensor,
            model_hash: Some(&self.model_hash),
        })
    }
}

/// A standalone quantized matrix for kernel fixtures and microbenchmarks.
/// Uses the identical decoder, group alignment and chunk geometry as a model
/// snapshot, but does not represent a canonical model (no manifest identity).
pub struct QuantizedMatrix {
    tensor: Tensor,
}

impl QuantizedMatrix {
    /// Profile inferred from the geometry: tiled chunks imply nacre, linear tiny.
    pub fn new(name: &str, geometry: Geometry, values: &[f32]) -> Result<Self> {
        let profile = if geometry.is_tiled() {
            Profile::Nacre
        } else {
            Profile::NacreTiny
        };
        Self::with_profile(profile, name, geometry, values)
    }

    pub fn with_profile(
        profile: Profile,
        name: &str,
        geometry: Geometry,
        values: &[f32],
    ) -> Result<Self> {
        let shape = geometry.shape();
        if shape.len() != 2
            || shape.iter().any(|&dim| dim > crate::MAX_AXIS)
            || geometry.elements() != values.len() as u128
            || name.ends_with("index_kpool_compress_ape")
        {
            return Err(Error::Shape("standalone matrix dimensions"));
        }
        let spec = TensorSpec {
            name: name.into(),
            shape: shape.to_vec(),
            count: geometry.elements(),
            growable_axes: vec![],
        };
        let tensor = Tensor::from_geometry(
            TensorDomain::standalone(&geometry, profile),
            &spec,
            geometry.clone(),
            None,
            None,
            |j| {
                geometry
                    .gather(j, values)
                    .map_err(|error| store_error(error, Error::InvalidWeight("canonical chunk")))
            },
        )?;
        Ok(Self { tensor })
    }

    pub fn projection(&self) -> ProjectionWeights<'_> {
        ProjectionWeights {
            name: &self.tensor.blocks[0].key.tensor,
            first_row: 0,
            rows: self.tensor.rows,
            columns: self.tensor.columns,
            tensor: &self.tensor,
            model_hash: None,
        }
    }

    /// Same as `projection`.
    pub fn view(&self) -> ProjectionWeights<'_> {
        self.projection()
    }
}

/// Exact, uncompressed dot reference solely for exercising projector integration.
#[cfg(test)]
pub(crate) struct ExactProjector;
#[cfg(test)]
impl Projector for ExactProjector {
    fn project(&self, weights: ProjectionWeights<'_>, input: &[i32]) -> Result<ProjectionOutput> {
        let mut saturation = SaturationCounter::default();
        let values = (0..weights.rows)
            .map(|row| {
                let sum: i128 = weights
                    .decoded_row(row)
                    .iter()
                    .zip(input)
                    .map(|(&w, &x)| i128::from(w) * i128::from(x))
                    .sum();
                saturation.sat(rn(sum, M as u128)?)
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(ProjectionOutput {
            values,
            saturations: saturation.count().try_into().unwrap(),
        })
    }

    fn read_embedding(&self, weights: ProjectionWeights<'_>) -> Result<ProjectionOutput> {
        validate_embedding(weights)?;
        let values = weights
            .decoded_row(0)
            .iter()
            .map(|&x| Ok(sat(rn(i128::from(x), 256)?)))
            .collect::<Result<Vec<_>>>()?;
        Ok(ProjectionOutput {
            values,
            saturations: 0,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nacre_codec::{HashContext, h};

    use num_bigint::BigUint;
    use proptest::prelude::*;

    #[cfg(unix)]
    #[test]
    fn stored_weights_distinguish_missing_data_from_native_read_failure() {
        use std::{fs, io, path::PathBuf};

        struct Scratch(PathBuf);
        impl Drop for Scratch {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        let path =
            std::env::temp_dir().join(format!("nacre-stored-weights-{}", std::process::id()));
        fs::create_dir(&path).unwrap();
        let scratch = Scratch(path);
        let store = Store::open(scratch.0.join("store")).unwrap();
        let mut field = [0; 64];
        field[..4].copy_from_slice(&1f32.to_le_bytes());
        let digest = chunk_hash(&field).unwrap();
        let manifest = Manifest::build(Config::nacre_tiny(), |spec, geometry, chunk| {
            if spec.name == "norm.weight" {
                Ok(digest)
            } else {
                nacre_store::zero_hash(geometry.chunk_elements(chunk)?)
            }
        })
        .unwrap();

        assert!(matches!(
            store.read_field(digest, field.len() / 4),
            Err(nacre_store::Error::Unavailable(id)) if id == digest
        ));
        assert!(matches!(
            QuantizedWeights::from_store_with_io(&store, &manifest),
            Err(StoredWeightsError::Score(Error::Projection(
                "local store unavailable"
            )))
        ));

        let chunk = store.chunk_path(digest);
        let shard = chunk.parent().unwrap();
        fs::write(shard, []).unwrap();
        let native = fs::File::open(&chunk).unwrap_err();
        assert_eq!(native.kind(), io::ErrorKind::NotADirectory);
        assert!(matches!(
            QuantizedWeights::from_store_with_io(&store, &manifest),
            Err(StoredWeightsError::Io(error))
                if error.kind() == native.kind() && error.raw_os_error() == native.raw_os_error()
        ));

        fs::remove_file(shard).unwrap();
        assert_eq!(store.put_field(&field).unwrap(), digest);
        let weights = QuantizedWeights::from_store_with_io(&store, &manifest).unwrap();
        assert!(matches!(
            weights.blocks("absent.weight"),
            Err(Error::Shape("missing model tensor"))
        ));
    }

    #[test]
    fn standalone_scalar_groups_and_down_rows_above_token_limit() {
        let width = 1_048_592;
        let groups = quantize_vector(&vec![0; width]).unwrap();
        assert_eq!(groups.len(), width);
        assert!(groups.iter().all(|g| g.scale == 0 && g.code == 0));

        let name = "layers.0.mlp.down_proj.weight";
        let geometry = Geometry::new(Profile::NacreTiny, name, &[1, width]).unwrap();
        let matrix = QuantizedMatrix::new(name, geometry, &vec![0.0; width]).unwrap();
        let output = GroupProjector
            .project(matrix.view(), &vec![0; width])
            .unwrap();
        assert_eq!(
            output,
            ProjectionOutput {
                values: vec![0],
                saturations: 0
            }
        );
    }

    #[test]
    fn signed_group_accumulator_bounds() {
        for width in [4, 8, 16, 63, 64] {
            for input_code in [-127, 127] {
                let expected_dot = i128::from(127 * i32::from(input_code)) * width as i128;
                let expected = expected_dot * i128::from(ACTIVATION_MAX);
                assert!(i32::try_from(expected_dot).is_ok());
                assert_eq!(
                    i128::from(scaled_group_dot(
                        &[127; 64][..width],
                        &[input_code; 64][..width],
                        ACTIVATION_MAX as u32
                    )),
                    expected
                );
                if width == 64 {
                    assert!(i64::try_from(expected * i128::from(WEIGHT_MAX)).is_err());
                }
            }
        }
        let half = DOT_DIVISOR as i64 / 2;
        for value in [
            i64::MIN,
            -3 * half,
            -half - 1,
            -half,
            0,
            half,
            half + 1,
            3 * half,
            i64::MAX,
        ] {
            assert_eq!(value.rounded(), rn(i128::from(value), DOT_DIVISOR));
        }
    }

    #[test]
    fn tiled_batch_matches_wide_row_arithmetic_across_a_band_boundary() {
        let geometry = Geometry::tiled_columns(2, 512).unwrap();
        let values = (0..512 * 512)
            .map(|index| match (index * 17 + index / 67) % 7 {
                0 => 16.0,
                1 => -16.0,
                2 => -0.5,
                3 => 0.125,
                _ => 0.0,
            })
            .collect::<Vec<_>>();
        let matrix = QuantizedMatrix::new("lm_head.weight", geometry, &values).unwrap();
        let mut weights = matrix.view();
        weights.first_row = 253;
        weights.rows = 9;
        let zero = [0; 512];
        let small = std::array::from_fn::<_, 512, _>(|i| (i as i32 - 200) * 13);
        let large = [ACTIVATION_MAX; 512];
        let negative = [-ACTIVATION_MAX; 512];
        let inputs = [
            &small[..],
            &large,
            &negative,
            &zero,
            &large,
            &small,
            &negative,
        ];
        assert!(
            BatchProjection::new(weights, &small)
                .unwrap()
                .input
                .fits_i64
        );
        assert!(
            !BatchProjection::new(weights, &large)
                .unwrap()
                .input
                .fits_i64
        );
        let expected = inputs.map(|input| {
            let (codes, scales) = quantize_activations(input, 64).unwrap();
            let mut sats = SaturationCounter::default();
            let values = (0..weights.rows)
                .map(|row| {
                    let mut groups = codes.as_chunks::<64>().0.iter().zip(&scales);
                    let mut sum = 0i128;
                    for segment in weights.row_segments(row).unwrap() {
                        for (q, &s) in segment.codes.as_chunks::<64>().0.iter().zip(segment.scales)
                        {
                            let (a, &m) = groups.next().unwrap();
                            for (&q, &a) in q.iter().zip(a) {
                                sum +=
                                    i128::from(q) * i128::from(a) * i128::from(m) * i128::from(s);
                            }
                        }
                    }
                    sats.sat(rn(sum, DOT_DIVISOR).unwrap()).unwrap()
                })
                .collect();
            ProjectionOutput {
                values,
                saturations: sats.count().try_into().unwrap(),
            }
        });
        for count in 0..=inputs.len() {
            assert_eq!(
                GroupProjector
                    .project_batch(weights, &inputs[..count])
                    .unwrap(),
                expected[..count]
            );
        }
    }

    #[test]
    fn packed_expert_buckets_match_independent_rows() {
        let columns = 192;
        let rows = CHUNK_ELEMENTS.div_ceil(columns) + 2;
        // The range includes a row split across two packed blocks.
        let values = (0..rows * columns)
            .map(|i| [16.0, -16.0, 0.125, -0.5, 0.0][(i + i / 17) % 5])
            .collect::<Vec<_>>();
        let inputs = (0..8)
            .map(|row| match row {
                0 => vec![ACTIVATION_MAX; columns],
                1 => vec![-ACTIVATION_MAX; columns],
                2 => vec![0; columns],
                _ => (0..columns)
                    .map(|i| (i as i32 - 100) * (13 * row))
                    .collect(),
            })
            .collect::<Vec<_>>();
        let inputs = inputs.iter().map(Vec::as_slice).collect::<Vec<_>>();
        for projection in ["gate_proj", "up_proj", "down_proj"] {
            let name = format!("layers.3.mlp.experts.0.{projection}.weight");
            let matrix =
                QuantizedMatrix::new(&name, Geometry::linear(&[rows, columns]).unwrap(), &values)
                    .unwrap();
            let mut weights = matrix.view();
            weights.first_row = CHUNK_ELEMENTS / columns - 1;
            weights.rows = 3;
            assert!(
                !BatchProjection::new(weights, inputs[0])
                    .unwrap()
                    .input
                    .fits_i64
            );
            assert!(
                BatchProjection::new(weights, inputs[3])
                    .unwrap()
                    .input
                    .fits_i64
            );
            let expected = inputs
                .iter()
                .map(|input| GroupProjector.project(weights, input).unwrap())
                .collect::<Vec<_>>();
            for bucket in [inputs.as_slice(), &inputs[2..]] {
                let expected = &expected[inputs.len() - bucket.len()..];
                for count in 0..=bucket.len() {
                    assert_eq!(
                        GroupProjector
                            .project_batch(weights, &bucket[..count])
                            .unwrap(),
                        expected[..count],
                    );
                }
            }
        }
    }

    #[test]
    fn depthwise_batch_preserves_per_position_tap_rounding_and_saturations() {
        let values = [16., -16., 16., -16., 0.125, -0.5, 0.25, 1., 0., 0., 0., 0.];
        let kernel = QuantizedMatrix::new(
            "q_conv1d.weight",
            Geometry::linear(&[3, 4]).unwrap(),
            &values,
        )
        .unwrap();
        let weights = kernel.view();
        let inputs = vec![
            vec![
                [
                    ACTIVATION_MAX,
                    -ACTIVATION_MAX,
                    ACTIVATION_MAX,
                    -ACTIVATION_MAX
                ];
                3
            ],
            vec![[0, 0, 0, 25], [0, 0, 25, -127], [0; 4]],
            vec![[904, -305, 17, -25], [0, 25, -127, 13], [ACTIVATION_MAX; 4]],
        ];
        let expected = inputs
            .iter()
            .map(|input| {
                let outputs = input
                    .iter()
                    .enumerate()
                    .map(|(row, taps)| {
                        GroupProjector
                            .project(weights.single_row(row).unwrap(), taps)
                            .unwrap()
                    })
                    .collect::<Vec<_>>();
                ProjectionOutput {
                    values: outputs.iter().map(|output| output.values[0]).collect(),
                    saturations: outputs.iter().map(|output| output.saturations).sum(),
                }
            })
            .collect::<Vec<_>>();
        assert!(expected[0].saturations > 0);
        assert_eq!(
            project_depthwise_checked(&GroupProjector, weights, &inputs).unwrap(),
            expected,
        );
    }

    proptest! {
        #[test]
        fn narrow_group_quantization_matches_reference(x in any::<i32>(), scale in any::<u32>()) {
            let expected = if scale == 0 { 0 } else {
                rn(127 * i128::from(x), u128::from(scale)).unwrap().clamp(-127, 127) as i8
            };
            prop_assert_eq!(group_code(x, scale), expected);
        }

        #[test]
        fn bit_decode_matches_exact_dyadic(bits in any::<u32>()) {
            let b = (bits >> 23) & 255;
            let f = bits & 0x7f_ffff;
            let decoded = decode_weight(bits);
            if b == 255 {
                prop_assert!(decoded.is_err());
            } else {
                // Independent arbitrary-width rational in units M, including
                // subnormals with denominator 2^125.
                let (mantissa, power) = if b == 0 { (f, -125) } else { (f | (1 << 23), b as i32 - 126) };
                let (numerator, denominator) = if power >= 0 {
                    (BigUint::from(mantissa) << power as usize, BigUint::from(1u8))
                } else {
                    (BigUint::from(mantissa), BigUint::from(1u8) << (-power) as usize)
                };
                if numerator > &denominator * WEIGHT_MAX {
                    prop_assert!(decoded.is_err());
                } else {
                    let q = &numerator / &denominator;
                    let twice = (&numerator % &denominator) * 2u8;
                    let rounded = if twice > denominator || (twice == denominator && q.bit(0)) { q + 1u8 } else { q };
                    let value = decoded.unwrap();
                    prop_assert_eq!(BigUint::from(value.unsigned_abs()), rounded);
                    prop_assert_eq!(value < 0, bits >> 31 != 0 && value != 0);
                }
            }
        }
    }

    #[test]
    fn binary32_weight_bound_before_rounding() {
        assert_eq!(decode_weight(0x4180_0000).unwrap(), 16 * M);
        assert_eq!(decode_weight(0xc180_0000).unwrap(), -16 * M);
        assert!(decode_weight(0x4180_0001).is_err());
        assert!(decode_weight(0xc180_0001).is_err());
        assert!(decode_weight(0x7f80_0000).is_err());
        assert!(decode_weight(0x7fc0_0000).is_err());
    }

    #[test]
    fn weight_rounding_and_scalar_groups() {
        for bits in [0, 0x8000_0000, 1, 0x807f_ffff, 0x3300_0000] {
            assert_eq!(decode_weight(bits).unwrap(), 0);
        }
        assert_eq!(decode_weight(0x3300_0001).unwrap(), 1);
        assert_eq!(decode_weight(0x33c0_0000).unwrap(), 2);
        assert_eq!(decode_weight(0xb3c0_0000).unwrap(), -2);
        let groups = quantize_vector(&[0x3f80_0000, 0xbf80_0000, 0x8000_0000]).unwrap();
        assert_eq!(
            groups[0],
            ScalarGroup {
                scale: M as u32,
                code: 127
            }
        );
        assert_eq!(groups[1].read().unwrap(), -A);
        assert_eq!(groups[2], ScalarGroup { scale: 0, code: 0 });
        assert_eq!(groups[0].read().unwrap(), A);
        assert!(direct_read(-128, M as u32).is_err());
        assert!(direct_read(1, 0).is_err());
    }

    fn tensor_from_bits(name: &str, shape: &[usize], bits: &[u32], profile: Profile) -> Tensor {
        let spec = TensorSpec {
            name: name.into(),
            shape: shape.to_vec(),
            count: bits.len() as u128,
            growable_axes: vec![],
        };
        let values = bits.iter().copied().map(f32::from_bits).collect::<Vec<_>>();
        let geometry = if profile == Profile::Nacre
            && matches!(name, "embed_tokens.weight" | "lm_head.weight")
        {
            Geometry::tiled_bands(shape[0] / nacre_store::TILE_SIDE).unwrap()
        } else {
            Geometry::new(profile, name, shape).unwrap()
        };
        Tensor::from_geometry(
            TensorDomain::standalone(&geometry, profile),
            &spec,
            geometry.clone(),
            None,
            None,
            |j| Ok::<_, Error>(geometry.gather(j, &values).unwrap()),
        )
        .unwrap()
    }

    fn view<'a>(name: &'a str, tensor: &'a Tensor) -> ProjectionWeights<'a> {
        ProjectionWeights {
            name,
            first_row: 0,
            rows: tensor.rows,
            columns: tensor.columns,
            tensor,
            model_hash: None,
        }
    }

    #[test]
    fn partial_batch_failure_replays_with_original_saturation_count() {
        struct BadBatch;
        impl Projector for BadBatch {
            fn project(
                &self,
                weights: ProjectionWeights<'_>,
                input: &[i32],
            ) -> Result<ProjectionOutput> {
                GroupProjector.project(weights, input)
            }
            fn project_batch(
                &self,
                weights: ProjectionWeights<'_>,
                inputs: &[&[i32]],
            ) -> Result<Vec<ProjectionOutput>> {
                let mut outputs = GroupProjector.project_batch(weights, inputs)?;
                outputs[1].values.clear();
                Ok(outputs)
            }
        }
        let tensor = tensor_from_bits("matrix", &[1, 64], &[0x4180_0000; 64], Profile::Nacre);
        let weights = view("matrix", &tensor);
        let positive = [ACTIVATION_MAX; 64];
        let negative = [-ACTIVATION_MAX; 64];
        let inputs = [&positive[..], &negative[..]];
        let mut saturation = SaturationCounter::default();
        saturation.add(7).unwrap();
        let ((actual, error), fallbacks) = count_fallbacks(|| {
            let actual = project_batch_checked(&BadBatch, weights, &inputs, &mut saturation);
            // Prevalidation failures never reach the backend.
            let error = project_checked(&BadBatch, weights, &[0; 63], &mut saturation).unwrap_err();
            (actual, error)
        });
        assert_eq!(
            actual.unwrap(),
            [vec![ACTIVATION_MAX], vec![-ACTIVATION_MAX]]
        );
        assert_eq!(saturation.count(), 9);
        assert_eq!(
            fallbacks,
            FallbackCounts {
                batches: 1,
                batch_rows: 2,
                ..FallbackCounts::default()
            }
        );
        assert_eq!(
            error.vector_failure(),
            Some(crate::Failure::ArithmeticOrShape)
        );
        assert_eq!(
            store_error(nacre_store::Error::Allocation("test"), Error::Shape("test"))
                .vector_failure(),
            None
        );
        assert_eq!(
            store_error(
                nacre_store::Error::Model(nacre_model::Error::Allocation("test")),
                Error::InvalidWeight("test")
            )
            .vector_failure(),
            None
        );
        assert_eq!(
            Error::Encoding(nacre_codec::Error::AllocationFailed).vector_failure(),
            None
        );
        assert!(Error::Encoding(nacre_codec::Error::AllocationFailed).is_local_failure());
        let invalid_nbe = Error::Encoding(nacre_codec::Error::UnknownEnumTag(7));
        assert!(!invalid_nbe.is_local_failure());
        assert_eq!(invalid_nbe.vector_failure(), None);
    }

    #[test]
    fn maximum_group_and_single_rounding_vectors() {
        let four = tensor_from_bits("taps", &[1, 4], &[0x4180_0000; 4], Profile::NacreTiny);
        for input in [ACTIVATION_MAX, -ACTIVATION_MAX] {
            let actual = GroupProjector
                .project(view("taps", &four), &[input; 4])
                .unwrap();
            assert_eq!(actual.values, [input]);
            assert_eq!(actual.saturations, 1);
        }

        let tensor = tensor_from_bits("matrix", &[1, 64], &[0x4180_0000; 64], Profile::Nacre);
        let weights = view("matrix", &tensor);
        assert_eq!(tensor.blocks[0].codes(), &[127; 64]);
        assert_eq!(tensor.blocks[0].scales(), &[WEIGHT_MAX]);
        let d = 64 * 127 * 127;
        assert_eq!(d, 1_032_256);
        let sum = i128::from(d) * i128::from(ACTIVATION_MAX) * i128::from(WEIGHT_MAX);
        assert_eq!(sum, 4_648_867_736_950_958_718_976);
        assert_eq!(rn(sum, DOT_DIVISOR).unwrap(), 17_179_869_184);
        let actual = GroupProjector
            .project(weights, &[ACTIVATION_MAX; 64])
            .unwrap();
        assert_eq!(actual.values, [ACTIVATION_MAX]);
        assert_eq!(actual.saturations, 1);
        let actual = GroupProjector
            .project(weights, &[-ACTIVATION_MAX; 64])
            .unwrap();
        assert_eq!(actual.values, [-ACTIVATION_MAX]);
        assert_eq!(actual.saturations, 1);

        // Encode s = 4194305 and s = 4194304 exactly as binary32. Each
        // group has a single contributing coordinate, so m=1, d=127^2.
        let mut input = [0; 128];
        input[0] = 1;
        input[64] = 1;
        for (bits, scale, expected) in [(0x3e80_0002, 4_194_305, 1), (0x3e80_0000, 4_194_304, 0)] {
            let mut words = [0; 128];
            words[0] = bits;
            words[64] = bits;
            let tensor = tensor_from_bits("matrix", &[1, 128], &words, Profile::Nacre);
            assert_eq!(tensor.blocks[0].scales(), &[scale; 2]);
            let sum = 2 * 16_129 * i128::from(scale);
            assert_eq!(
                sum,
                if expected == 1 {
                    135_299_890_690
                } else {
                    DOT_DIVISOR as i128 / 2
                }
            );
            let per_group = rn(16_129 * i128::from(scale), 127 * 127 * A as u128).unwrap();
            assert_eq!(per_group, 64);
            assert_eq!(rn(2 * per_group, 256).unwrap(), 0);
            let weights = view("matrix", &tensor);
            let actual = GroupProjector.project(weights, &input).unwrap();
            assert_eq!(actual.values, [expected]);
            assert_eq!(actual.saturations, 0);
            let actual = GroupProjector.project(weights, &input.map(|x| -x)).unwrap();
            assert_eq!(actual.values, [-expected]);
            input[64] = -1;
            assert_eq!(GroupProjector.project(weights, &input).unwrap().values, [0]);
            input[64] = 1;
        }
        assert_eq!(DOT_DIVISOR, 270_599_716_864);
    }

    #[test]
    fn group_ties_and_direct_embedding_reads() {
        // Scale 254 in units M gives code half-ties for decoded 1 and 3.
        let bits = [
            0x377e_0000,
            0x3380_0000,
            0x3440_0000,
            0xb380_0000,
            0xb440_0000,
            0,
            0,
            0,
        ];
        let tensor = tensor_from_bits("matrix", &[1, 8], &bits, Profile::NacreTiny);
        assert_eq!(tensor.blocks[0].scales(), &[254]);
        assert_eq!(tensor.blocks[0].codes(), &[127, 0, 2, 0, -2, 0, 0, 0]);
        let weights = view("matrix", &tensor);
        assert_eq!(
            GroupProjector.project(weights, &[0; 8]).unwrap().values,
            [0]
        );
        assert!(GroupProjector.project(weights, &[i32::MIN; 8]).is_err());
        assert!(GroupProjector.project(weights, &[0; 7]).is_err());

        let bits = [0x3f80_0000, 0x3e80_0000, 0xbe80_0000, 0, 0, 0, 0, 0];
        let tensor = tensor_from_bits("embed_tokens.weight", &[1, 8], &bits, Profile::NacreTiny);
        let weights = view("embed_tokens.weight", &tensor);
        assert_eq!(tensor.blocks[0].codes(), &[127, 32, -32, 0, 0, 0, 0, 0]);
        assert_eq!(
            GroupProjector.read_embedding(weights).unwrap().values,
            [A, 16513, -16513, 0, 0, 0, 0, 0]
        );
        // Empty input is no longer a matrix projection request.
        assert!(GroupProjector.project(weights, &[]).is_err());

        // The raw bytes, including the sign of zero, remain part of the
        // cache key even where the quantized groups are identical.
        let mut changed = bits;
        changed[7] = 0x8000_0000;
        let changed =
            tensor_from_bits("embed_tokens.weight", &[1, 8], &changed, Profile::NacreTiny);
        assert_eq!(tensor.blocks[0].codes(), changed.blocks[0].codes());
        assert_eq!(tensor.blocks[0].scales(), changed.blocks[0].scales());
        assert_ne!(
            tensor.blocks[0].key().digest,
            changed.blocks[0].key().digest
        );
    }

    #[test]
    fn tile_row_reassembly_and_physical_chunk_digests() {
        // Two bands exercise both row and column boundaries without
        // allocating an entire production vocabulary tensor.
        let rows = 512;
        let columns = 2048;
        let name = "embed_tokens.weight";
        let words = (0..rows * columns)
            .map(|i| {
                let row = i / columns;
                let col = i % columns;
                ((i % 2) as u32) << 31 | 0x3d00_0000 | (((row * 109 + col * 37) as u32) & 0x7f_ffff)
            })
            .collect::<Vec<_>>();
        let tiled = tensor_from_bits(name, &[rows, columns], &words, Profile::Nacre);
        let linear = tensor_from_bits(name, &[rows, columns], &words, Profile::NacreTiny);
        assert_eq!(tiled.blocks.len(), 16);
        for (j, block) in tiled.blocks.iter().enumerate() {
            let band = j / 8;
            let column_tile = j % 8;
            let mut bytes = vec![];
            for row in 256 * band..256 * (band + 1) {
                for col in 256 * column_tile..256 * (column_tile + 1) {
                    bytes.extend_from_slice(&words[row * columns + col].to_le_bytes());
                }
            }
            let key = block.key();
            assert_eq!(
                key.layout,
                ChunkLayout::VocabularyTile { band, column_tile }
            );
            assert_eq!(key.chunk, j);
            assert_eq!(key.first_row, 256 * band);
            assert_eq!(key.first_column, 256 * column_tile);
            assert_eq!(key.digest, h(HashContext::Chunk, &bytes));
            assert_eq!(key.group_width, 64);
        }
        let mut tiled_view = view(name, &tiled);
        let mut linear_view = view(name, &linear);
        let input = (0..columns)
            .map(|i| (i as i32 - 913) * 157)
            .collect::<Vec<_>>();
        assert_eq!(
            GroupProjector.project(tiled_view, &input).unwrap(),
            GroupProjector.project(linear_view, &input).unwrap()
        );
        for row in [0, 255, 256, 511] {
            tiled_view.first_row = row;
            tiled_view.rows = 1;
            linear_view.first_row = row;
            linear_view.rows = 1;
            assert_eq!(
                GroupProjector.read_embedding(tiled_view).unwrap(),
                GroupProjector.read_embedding(linear_view).unwrap()
            );
        }
    }

    #[test]
    fn linear_chunk_phase_and_down_projection_growth() {
        // At row 1365 the first 16 coordinates are in chunk 0 and the
        // remaining 32 are in chunk 1. No scale changes with the split.
        let rows = 1366;
        let cols = 48;
        let mut words = vec![0; rows * cols];
        words[(rows - 1) * cols..].fill(0x3f80_0000);
        let tensor = tensor_from_bits(
            "mlp.down_proj.weight",
            &[rows, cols],
            &words,
            Profile::NacreTiny,
        );
        let key = tensor.blocks[1].key();
        assert_eq!(
            (key.first_row, key.first_column, key.elements),
            (1365, 16, 32)
        );
        assert_eq!(key.group_width, 16);
        let mut view = view("mlp.down_proj.weight", &tensor);
        view.first_row = rows - 1;
        view.rows = 1;
        assert_eq!(
            GroupProjector.project(view, &[A; 48]).unwrap().values,
            [48 * A]
        );

        let mut weights = Weights::zero(Config::nacre_tiny()).unwrap();
        let name = "layers.0.mlp.down_proj.weight";
        let down = weights.tensor_mut(name).unwrap();
        down[0] = f32::from_bits(0x3f80_0000);
        down[16] = f32::from_bits(0x3e80_0000);
        down[32] = f32::from_bits(0xbf00_0000);
        let old = QuantizedWeights::new(&weights).unwrap();
        weights
            .grow_intermediate(nacre_model::Block::Main(0), 64)
            .unwrap();
        let grown = QuantizedWeights::new(&weights).unwrap();
        let old_view = old.row(name, 0).unwrap();
        let grown_view = grown.row(name, 0).unwrap();
        assert_eq!(old_view.group_width(), 16);
        assert_eq!(grown_view.group_width(), 16);
        let old_block = &old.blocks(name).unwrap()[0];
        let grown_block = &grown.blocks(name).unwrap()[0];
        assert_eq!(&old_block.codes()[..48], &grown_block.codes()[..48]);
        assert_eq!(&old_block.scales()[..3], &grown_block.scales()[..3]);
        assert_ne!(old_block.key(), grown_block.key());
        let input = [A; 48];
        let mut grown_input = [0; 64];
        grown_input[..48].copy_from_slice(&input);
        assert_eq!(
            GroupProjector.project(old_view, &input).unwrap(),
            GroupProjector.project(grown_view, &grown_input).unwrap()
        );
        assert_eq!(
            grown.matrix("mtp.eh_proj.weight").unwrap().group_width(),
            32
        );
        assert_eq!(
            grown
                .row("layers.0.self_attn.q_conv1d.weight", 0)
                .unwrap()
                .group_width(),
            4
        );
    }
}
