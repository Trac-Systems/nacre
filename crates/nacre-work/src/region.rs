use std::ops::Range;

use candle_core::{DType, Device, Tensor, Var};
use nacre_model::Weights;
use nacre_store::{Binding, PinnedVersion};

use crate::{Error, ReplayMetadata, Result, StepRandom};

fn finite(values: &[f32], name: &'static str) -> Result<()> {
    if values.iter().any(|value| !value.is_finite()) {
        return Err(Error::NonFinite(name));
    }
    Ok(())
}

fn same_bits(a: &[f32], b: &[f32]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(a, b)| a.to_bits() == b.to_bits())
}

fn float_bytes(cells: u128) -> Result<usize> {
    let bytes = cells.checked_mul(4).ok_or(Error::Limit("tensor bytes"))?;
    if bytes > isize::MAX as u128 {
        return Err(Error::Limit("tensor bytes"));
    }
    usize::try_from(bytes).map_err(|_| Error::Limit("tensor bytes"))
}

/// The rectangle is bound against a canonical Weights layout before this
/// type is constructed. Runs are in global logical row-major order, even
/// for the tiled vocabulary tensors (Weights holds their logical values).
struct Rectangle {
    binding: Binding,
    shape: Vec<usize>,
    strides: Vec<usize>,
    cells: usize,
    owner_cells: usize,
}

impl Rectangle {
    fn new(binding: Binding, cells: u128) -> Result<Self> {
        float_bytes(cells)?;
        let cells = usize::try_from(cells).map_err(|_| Error::Limit("region cells"))?;
        let shape = binding
            .axes
            .iter()
            .map(|axis| (axis.hi - axis.lo) as usize)
            .collect();
        let mut strides = vec![0; binding.shape.len()];
        let mut stride = 1u128;
        for (axis, &dim) in binding.shape.iter().enumerate().rev() {
            strides[axis] = usize::try_from(stride).map_err(|_| Error::Limit("tensor stride"))?;
            stride = stride
                .checked_mul(dim as u128)
                .ok_or(Error::Limit("tensor shape"))?;
        }
        float_bytes(stride)?;
        let owner_cells = usize::try_from(stride).map_err(|_| Error::Limit("owner cells"))?;
        Ok(Self {
            binding,
            shape,
            strides,
            cells,
            owner_cells,
        })
    }

    fn runs(&self) -> impl Iterator<Item = Range<usize>> + '_ {
        let last = self.shape.len() - 1;
        let width = self.shape[last];
        (0..self.cells / width).map(move |mut row| {
            // Every coordinate is within the validated owner's shape, whose
            // complete product fits in usize. These partial products and
            // sums are therefore bounded by owner_cells.
            let mut start = self.binding.axes[last].lo as usize;
            for axis in (0..last).rev() {
                let coordinate = self.binding.axes[axis].lo as usize + row % self.shape[axis];
                row /= self.shape[axis];
                start += coordinate * self.strides[axis];
            }
            start..start + width
        })
    }

    fn read(&self, weights: &Weights) -> Result<Vec<f32>> {
        let owner = weights
            .tensor(&self.binding.name)
            .ok_or(Error::Invalid("region owner"))?;
        if owner.len() != self.owner_cells {
            return Err(Error::Invalid("owner shape"));
        }
        let mut values = Vec::new();
        values
            .try_reserve_exact(self.cells)
            .map_err(|_| Error::Limit("region allocation"))?;
        for run in self.runs() {
            values.extend_from_slice(&owner[run]);
        }
        Ok(values)
    }
}

/// Step-local settings and deterministic random source. Use `constant` to
/// turn captured values into CPU fp32 inputs without differentiating them.
/// The trusted local objective controls construction of its own Candle graph.
pub struct StepContext<'a> {
    pub step: u32,
    pub objective_settings: &'a [u8],
    pub random: StepRandom,
    remaining_constant_elements: u64,
}

impl StepContext<'_> {
    /// A checked, detached constant. The sum of constant elements allocated
    /// through this method in a step is limited by `limits.graph_elements`.
    pub fn constant(&mut self, values: &[f32], shape: &[usize]) -> Result<Tensor> {
        let cells = shape.iter().try_fold(1u128, |cells, &dim| {
            cells
                .checked_mul(dim as u128)
                .ok_or(Error::Limit("constant shape"))
        })?;
        float_bytes(cells)?;
        if cells != values.len() as u128 || cells == 0 {
            return Err(Error::Invalid("constant shape"));
        }
        let count = u64::try_from(cells).map_err(|_| Error::Limit("constant cells"))?;
        let remaining = self
            .remaining_constant_elements
            .checked_sub(count)
            .ok_or(Error::Limit("constant cells"))?;
        finite(values, "constant")?;
        let tensor = Tensor::from_slice(values, shape, &Device::Cpu)?;
        self.remaining_constant_elements = remaining;
        Ok(tensor)
    }
}

/// Gradient in the declared rectangle's local shape and traversal order.
#[derive(Debug)]
pub struct ApproximateGradient {
    pub loss: f32,
    pub values: Vec<f32>,
}

/// A frozen, bounded copy of one canonical model Region. The original model
/// is never handed to Candle or the objective. Repeated runs start from the
/// same copied bytes, with fresh variables and a fresh local random stream.
pub struct ApproximateRegion {
    metadata: ReplayMetadata,
    rectangle: Rectangle,
    original: Vec<f32>,
}

impl ApproximateRegion {
    pub fn open(weights: &Weights, metadata: ReplayMetadata) -> Result<Self> {
        metadata.encode_settings()?;
        let binding = metadata.region.resolve_weights(weights)?;
        let rectangle = Rectangle::new(binding, metadata.region.cells()?)?;
        let original = rectangle.read(weights)?;
        finite(&original, "region input")?;
        if original.iter().any(|value| value.abs() > 16.0) {
            return Err(Error::Invalid("region weight magnitude"));
        }
        Ok(Self {
            metadata,
            rectangle,
            original,
        })
    }

    /// Open a bounded region from an authenticated snapshot with no full
    /// model allocation. Format-2 tiles are traversed in logical row order.
    pub fn open_pinned(version: &PinnedVersion, metadata: ReplayMetadata) -> Result<Self> {
        metadata.encode_settings()?;
        let manifest = version.manifest();
        let region = &metadata.region;
        let binding = region.resolve(manifest)?;
        let rectangle = Rectangle::new(binding, region.cells()?)?;
        let owner = &manifest.tensors()[region.tensor_id as usize];
        let mut original = Vec::new();
        original
            .try_reserve_exact(rectangle.cells)
            .map_err(|_| Error::Limit("region allocation"))?;
        let cache_limit = if owner.geometry().is_tiled() {
            owner.shape()[1] / nacre_store::TILE_SIDE
        } else {
            1
        };
        let mut fields = std::collections::BTreeMap::new();
        region.visit_runs(manifest, |j, range| {
            if !fields.contains_key(&j) && fields.len() == cache_limit {
                fields.clear();
            }
            let bytes = match fields.entry(j) {
                std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
                std::collections::btree_map::Entry::Vacant(entry) => entry.insert(
                    version
                        .store()
                        .read_field(owner.chunks()[j], owner.geometry().chunk_elements(j)?)?,
                ),
            };
            original.extend(
                bytes[range]
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .copied()
                    .map(f32::from_le_bytes),
            );
            Ok(())
        })?;
        finite(&original, "region input")?;
        if original.iter().any(|value| value.abs() > 16.0) {
            return Err(Error::Invalid("region weight magnitude"));
        }
        Ok(Self {
            metadata,
            rectangle,
            original,
        })
    }

    pub fn metadata(&self) -> &ReplayMetadata {
        &self.metadata
    }

    pub fn shape(&self) -> &[usize] {
        &self.rectangle.shape
    }

    pub fn original(&self) -> &[f32] {
        &self.original
    }

    /// Approximate derivative at the frozen region, with the optimizer's
    /// step-zero settings and random stream. The loss must be a scalar CPU
    /// fp32 Candle tensor depending on this region as its only variable.
    pub fn gradient(
        &self,
        objective: impl FnOnce(&Tensor, &mut StepContext<'_>) -> Result<Tensor>,
    ) -> Result<ApproximateGradient> {
        self.gradient_at(&self.original, 0, objective)
    }

    fn gradient_at(
        &self,
        values: &[f32],
        step: u32,
        objective: impl FnOnce(&Tensor, &mut StepContext<'_>) -> Result<Tensor>,
    ) -> Result<ApproximateGradient> {
        let variable = Var::from_slice(values, self.shape(), &Device::Cpu)?;
        let parameter = variable.as_tensor();
        let mut context = StepContext {
            step,
            objective_settings: &self.metadata.objective_settings,
            random: StepRandom::new(self.metadata.seed, step),
            remaining_constant_elements: self.metadata.limits.graph_elements,
        };
        let loss = objective(parameter, &mut context)?;
        if loss.rank() != 0 || !loss.device().is_cpu() || loss.dtype() != DType::F32 {
            return Err(Error::Invalid("expected scalar CPU fp32 loss"));
        }
        if !same_bits(&parameter.flatten_all()?.to_vec1::<f32>()?, values) {
            return Err(Error::Invalid("objective mutated its variable"));
        }
        let nodes = loss.sorted_nodes();
        if nodes.len() as u128 > u128::from(self.metadata.limits.graph_nodes) {
            return Err(Error::Limit("gradient graph nodes"));
        }
        let mut graph_elements = 0u128;
        let mut found = false;
        for node in &nodes {
            if !node.device().is_cpu() || node.dtype() != DType::F32 {
                return Err(Error::Invalid("non-CPU or non-fp32 gradient graph"));
            }
            graph_elements = graph_elements
                .checked_add(node.elem_count() as u128)
                .ok_or(Error::Limit("gradient graph elements"))?;
            if graph_elements > u128::from(self.metadata.limits.graph_elements) {
                return Err(Error::Limit("gradient graph elements"));
            }
            if node.is_variable() {
                if node.id() != parameter.id() {
                    return Err(Error::Invalid("gradient outside declared region"));
                }
                found = true;
            }
        }
        if !found {
            return Err(Error::Invalid("loss disconnected from region"));
        }
        // Reject nonfinite tracked intermediates even if a later reduction
        // happens to hide them. Detached inputs should use context.constant.
        for node in nodes {
            finite(&node.flatten_all()?.to_vec1::<f32>()?, "gradient graph")?;
        }
        let loss_value = loss.to_scalar::<f32>()?;
        let gradients = loss.backward()?;
        let gradient = gradients
            .get(parameter)
            .ok_or(Error::Invalid("missing region gradient"))?;
        if gradient.dims() != self.shape()
            || gradient.dtype() != DType::F32
            || !gradient.device().is_cpu()
        {
            return Err(Error::Invalid("gradient shape or type"));
        }
        let values = gradient.flatten_all()?.to_vec1::<f32>()?;
        finite(&values, "gradient")?;
        Ok(ApproximateGradient {
            loss: loss_value,
            values,
        })
    }

    /// Perform the declared number of SGD steps on a private region copy.
    /// Each update widens operands to binary64 on CPU, subtracts the scaled
    /// gradient, then rounds once to binary32. All model writes remain staged
    /// until the complete run succeeds. The final candidate is subject to
    /// exact ordinary-edit validation and integer scoring by the caller.
    pub fn optimize(
        &self,
        mut objective: impl FnMut(&Tensor, &mut StepContext<'_>) -> Result<Tensor>,
    ) -> Result<ApproximateReplacement> {
        let mut values = self.original.clone();
        for step in 0..self.metadata.steps {
            let gradient = self.gradient_at(&values, step, &mut objective)?;
            for (value, derivative) in values.iter_mut().zip(gradient.values) {
                let delta = self.metadata.learning_rate * f64::from(derivative);
                let next = f64::from(*value) - delta;
                *value = next as f32;
                if !delta.is_finite() || !next.is_finite() || !value.is_finite() {
                    return Err(Error::NonFinite("optimizer update"));
                }
            }
        }
        if values.iter().any(|value| value.abs() > 16.0) {
            return Err(Error::Invalid("candidate weight magnitude"));
        }
        Ok(ApproximateReplacement {
            metadata: self.metadata.clone(),
            binding: self.rectangle.binding.clone(),
            original: self.original.clone(),
            values,
        })
    }
}

/// CPU-rounded Replace data in spec 04 traversal order. This type carries no
/// score, improvement claim or approval. In development, the contributor
/// policy must independently prohibit fixture or disallowed model outputs in
/// actual edits; this arithmetic engine is used with disposable test data.
pub struct ApproximateReplacement {
    metadata: ReplayMetadata,
    binding: Binding,
    original: Vec<f32>,
    values: Vec<f32>,
}

impl ApproximateReplacement {
    pub fn metadata(&self) -> &ReplayMetadata {
        &self.metadata
    }

    /// Final exact binary32 bits for the declared region's Replace operation.
    pub fn values(&self) -> &[f32] {
        &self.values
    }

    /// Install only the region in an explicitly disposable scratch model for
    /// evaluation. Check the binding and original bits before the first
    /// write; a failed check leaves the model wholly intact. A real payload
    /// still needs full 01–04 validation, provenance and the integer scorer.
    pub fn apply_to_scratch(&self, weights: &mut Weights) -> Result<()> {
        let binding = self.metadata.region.resolve_weights(weights)?;
        if binding != self.binding {
            return Err(Error::Invalid("changed region binding"));
        }
        let rectangle = Rectangle::new(binding, self.metadata.region.cells()?)?;
        if !same_bits(&rectangle.read(weights)?, &self.original) {
            return Err(Error::Invalid("changed region input"));
        }
        let owner = weights
            .tensor_mut(&rectangle.binding.name)
            .ok_or(Error::Invalid("region owner"))?;
        let mut values = self.values.as_slice();
        for run in rectangle.runs() {
            let (replacement, remainder) = values.split_at(run.len());
            owner[run].copy_from_slice(replacement);
            values = remainder;
        }
        debug_assert!(values.is_empty());
        Ok(())
    }
}
