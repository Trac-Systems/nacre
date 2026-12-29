use std::{borrow::Cow, collections::HashMap, fs::File, io::Read, path::Path};

use safetensors::{Dtype, SafeTensors, View, serialize_to_file};

use crate::config::{allocation_bytes, sum};
use crate::{
    Config, Error, ExpertSlot, FeedForward, GrowMap, GrowthAxis, LayerConfig, Result, TensorSpec,
    export_name,
};

/// The logical identity of a layer. MTP keeps its identity as main layers grow.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Block {
    Main(usize),
    Mtp,
}

impl Block {
    fn prefix(self) -> String {
        match self {
            Self::Main(index) => format!("layers.{index}"),
            Self::Mtp => "mtp".into(),
        }
    }

    fn layer(self, config: &mut Config) -> Result<&mut LayerConfig> {
        match self {
            Self::Main(index) => config
                .layers
                .get_mut(index)
                .ok_or_else(|| Error::InvalidConfig("layer index".into())),
            Self::Mtp => Ok(&mut config.mtp),
        }
    }
}

/// Canonical tensor data, indexed in tensor-table order. All values are fp32.
/// The config and table are immutable except through checked layout changes.
#[derive(Debug)]
pub struct Weights {
    config: Config,
    table: Vec<TensorSpec>,
    tensors: Vec<Vec<f32>>,
    index: HashMap<String, usize>,
}

fn zeros(count: u128) -> Result<Vec<f32>> {
    let count = usize::try_from(count).map_err(|_| Error::Allocation("tensor length"))?;
    let mut values = Vec::new();
    values
        .try_reserve_exact(count)
        .map_err(|_| Error::Allocation("tensor allocation"))?;
    values.resize(count, 0.0);
    Ok(values)
}

/// Check the declared header length and expected fp32 payload before reading
/// the file into memory. safetensors still parses and validates the header,
/// offsets, names and dtypes after this bounded read.
fn read_checkpoint(path: &Path, payload_bytes: u128) -> Result<Vec<u8>> {
    // safetensors 0.8.0's maximum JSON header length.
    const MAX_HEADER_BYTES: u64 = 100_000_000;
    let mut file = File::open(path)?;
    let mut header_size = [0u8; 8];
    file.read_exact(&mut header_size)?;
    let header_bytes = u64::from_le_bytes(header_size);
    if header_bytes > MAX_HEADER_BYTES {
        return Err(safetensors::SafeTensorError::HeaderTooLarge.into());
    }
    let size = sum(&[8, u128::from(header_bytes), payload_bytes])?;
    if size != u128::from(file.metadata()?.len()) {
        return Err(Error::InvalidWeights("checkpoint byte count".into()));
    }
    if size > isize::MAX as u128 {
        return Err(Error::Allocation("checkpoint buffer"));
    }
    let size = size as usize;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(size)
        .map_err(|_| Error::Allocation("checkpoint buffer"))?;
    bytes.extend(header_size);
    bytes.resize(size, 0);
    file.read_exact(&mut bytes[8..])?;
    if file.read(&mut [0u8])? != 0 {
        return Err(Error::InvalidWeights("trailing checkpoint data".into()));
    }
    Ok(bytes)
}

impl Weights {
    /// Genesis data for an unmodified profile. Also useful for constructing a
    /// zero-filled grown layout before copying its old values.
    pub fn zero(config: Config) -> Result<Self> {
        let table = config.weight_table()?;
        let tensors = table
            .iter()
            .map(|spec| zeros(spec.count))
            .collect::<Result<Vec<_>>>()?;
        Ok(Self::with_table(config, table, tensors))
    }

    pub fn from_tensors(config: Config, tensors: Vec<Vec<f32>>) -> Result<Self> {
        let table = config.weight_table()?;
        if table.len() != tensors.len()
            || table
                .iter()
                .zip(&tensors)
                .any(|(spec, values)| spec.count != values.len() as u128)
        {
            return Err(Error::InvalidWeights(
                "tensor count or shape mismatch".into(),
            ));
        }
        let weights = Self::with_table(config, table, tensors);
        weights.check_finite()?;
        Ok(weights)
    }

    fn with_table(config: Config, table: Vec<TensorSpec>, tensors: Vec<Vec<f32>>) -> Self {
        let index = table
            .iter()
            .enumerate()
            .map(|(index, spec)| (spec.name.clone(), index))
            .collect();
        Self {
            config,
            table,
            tensors,
            index,
        }
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    pub fn table(&self) -> &[TensorSpec] {
        &self.table
    }

    pub fn tensors(&self) -> &[Vec<f32>] {
        &self.tensors
    }

    pub fn tensor(&self, name: &str) -> Option<&[f32]> {
        self.index
            .get(name)
            .map(|&index| self.tensors[index].as_slice())
    }

    pub fn tensor_mut(&mut self, name: &str) -> Option<&mut [f32]> {
        let index = *self.index.get(name)?;
        Some(self.tensors[index].as_mut_slice())
    }

    pub(crate) fn check_finite(&self) -> Result<()> {
        if self
            .tensors
            .iter()
            .flatten()
            .any(|value| !value.is_finite())
        {
            return Err(Error::NonFinite("weights"));
        }
        Ok(())
    }

    /// Load a complete fp32 safetensors file with Flash export names. The
    /// supplied config contains the structural flags and logical slot IDs;
    /// standard safetensors tensor names alone cannot encode these flags.
    pub fn load_safetensors(config: Config, path: impl AsRef<Path>) -> Result<Self> {
        let table = config.weight_table()?;
        let count = table
            .iter()
            .try_fold(0u128, |total, spec| sum(&[total, spec.count]))?;
        let bytes = read_checkpoint(path.as_ref(), allocation_bytes(count)?)?;
        let checkpoint = SafeTensors::deserialize(&bytes)?;
        if checkpoint.len() != table.len() {
            return Err(Error::InvalidWeights(
                "unexpected checkpoint tensor count".into(),
            ));
        }
        let mut tensors = Vec::new();
        for spec in &table {
            let name = Self::safetensors_name(&config, &spec.name)?;
            let view = checkpoint.tensor(&name)?;
            if view.dtype() != Dtype::F32 || view.shape() != spec.shape {
                return Err(Error::InvalidWeights(format!(
                    "shape or dtype mismatch for {name}"
                )));
            }
            let mut values = zeros(spec.count)?;
            for (value, bytes) in values.iter_mut().zip(view.data().as_chunks::<4>().0) {
                *value = f32::from_le_bytes(*bytes);
                if !value.is_finite() {
                    return Err(Error::NonFinite("checkpoint"));
                }
            }
            tensors.push(values);
        }
        Ok(Self::with_table(config, table, tensors))
    }

    /// Write fp32 data with the reference names. Retain the config alongside
    /// this export to restore masks and bypass flags when loading it back.
    pub fn save_safetensors(&self, path: impl AsRef<Path>) -> Result<()> {
        self.check_finite()?;
        let views = self
            .table
            .iter()
            .zip(&self.tensors)
            .map(|(spec, values)| {
                Ok((
                    Self::safetensors_name(&self.config, &spec.name)?,
                    F32View {
                        shape: &spec.shape,
                        values,
                    },
                ))
            })
            .collect::<Result<Vec<_>>>()?;
        serialize_to_file(views, None, path.as_ref())?;
        Ok(())
    }

    fn safetensors_name(config: &Config, logical_name: &str) -> Result<String> {
        if config.manifest_format() == 2 {
            config.checkpoint_name(logical_name)
        } else {
            Ok(export_name(logical_name, config.n))
        }
    }

    /// Allocate a new, disabled routed slot, preserving all old logical
    /// values, including router rows that follow the inserted ID.
    pub fn allocate_slot(&mut self, block: Block, id: u32) -> Result<()> {
        let mut config = self.config.clone();
        let FeedForward::Moe { slots, .. } = &mut block.layer(&mut config)?.feed_forward else {
            return Err(Error::InvalidConfig(
                "cannot add a slot to a dense layer".into(),
            ));
        };
        let row = slots
            .binary_search_by_key(&id, |slot| slot.id)
            .err()
            .ok_or_else(|| Error::InvalidConfig("slot already allocated".into()))?;
        slots.insert(row, ExpertSlot { id, enabled: false });
        self.rebuild(config, Some((block.prefix(), row)), None)
    }

    /// Grow every expert network in the chosen MoE, or the chosen dense
    /// network. Newly appended coordinates are all positive zero.
    pub fn grow_intermediate(&mut self, block: Block, new_width: usize) -> Result<()> {
        let mut config = self.config.clone();
        let width = match &mut block.layer(&mut config)?.feed_forward {
            FeedForward::Dense { width } | FeedForward::Moe { width, .. } => width,
        };
        if new_width <= *width {
            return Err(Error::InvalidConfig("new width must be larger".into()));
        }
        *width = new_width;
        self.rebuild(config, None, None)
    }

    /// Append complete all-zero main blocks with their bypass flags set.
    pub fn append_bypassed_layers(&mut self, count: usize) -> Result<()> {
        let mut config = self.config.clone();
        let n = config
            .n
            .checked_add(count)
            .filter(|&n| n <= config.layer_limit())
            .ok_or(Error::Capacity("main layer count"))?;
        if count == 0 {
            return Err(Error::InvalidConfig(
                "must append at least one layer".into(),
            ));
        }
        config
            .layers
            .try_reserve(count)
            .map_err(|_| Error::Allocation("main layers"))?;
        for index in config.n..n {
            let mut layer = config.initial_layer(index);
            layer.bypass = true;
            config.layers.push(layer);
        }
        config.n = n;
        self.rebuild(config, None, None)
    }

    /// Grow just one format-2 axis, copying old words bit for bit.
    pub fn grow(&mut self, block: Option<Block>, axis: GrowthAxis, size: usize) -> Result<()> {
        let config = self.config.grown(block, axis, size)?;
        self.rebuild(config, None, Some(axis))
    }

    fn rebuild(
        &mut self,
        config: Config,
        inserted_slot: Option<(String, usize)>,
        growth: Option<GrowthAxis>,
    ) -> Result<()> {
        let table = config.weight_table()?;
        self.rebuild_layout(config, table, inserted_slot, growth)
    }

    fn rebuild_layout(
        &mut self,
        config: Config,
        table: Vec<TensorSpec>,
        inserted_slot: Option<(String, usize)>,
        growth: Option<GrowthAxis>,
    ) -> Result<()> {
        // Stage only new owners and resized buffers. Retain the old model
        // intact until every allocation and remap has succeeded.
        let mut tensors = Vec::new();
        tensors
            .try_reserve_exact(table.len())
            .map_err(|_| Error::Allocation("tensor table"))?;
        for spec in &table {
            let unchanged = self
                .index
                .get(&spec.name)
                .is_some_and(|&index| self.table[index].shape == spec.shape);
            tensors.push(if unchanged {
                Vec::new()
            } else {
                zeros(spec.count)?
            });
        }
        let mut next = Self::with_table(config, table, tensors);
        let router_names = inserted_slot.map(|(prefix, row)| {
            (
                format!("{prefix}.mlp.gate.weight"),
                format!("{prefix}.mlp.gate.e_score_correction_bias"),
                row,
            )
        });
        for (spec, old) in self.table.iter().zip(&self.tensors) {
            let index = next.index[&spec.name];
            let new_spec = &next.table[index];
            let new = &mut next.tensors[index];
            if let Some((gate, bias, row)) = &router_names
                && (spec.name == *gate || spec.name == *bias)
            {
                let stride = if spec.shape.len() == 1 {
                    1
                } else {
                    spec.shape[1]
                };
                let offset = row * stride;
                new[..offset].copy_from_slice(&old[..offset]);
                new[offset + stride..].copy_from_slice(&old[offset..]);
            } else if spec.shape == new_spec.shape {
                continue;
            } else if let Some(axis) = growth {
                let map = GrowMap::new(
                    &self.config,
                    &next.config,
                    axis,
                    &spec.name,
                    &spec.shape,
                    &new_spec.shape,
                )?;
                let end = new.len() as u128;
                let mut start = 0;
                while start < end {
                    let (source, len) = map.source_run(start, end);
                    if let Some(source) = source {
                        let src = source as usize;
                        new[start as usize..(start + len) as usize]
                            .copy_from_slice(&old[src..src + len as usize]);
                    }
                    start += len;
                }
            } else {
                match (spec.shape.as_slice(), new_spec.shape.as_slice()) {
                    ([rows, cols], [new_rows, new_cols]) if cols == new_cols && rows < new_rows => {
                        new[..old.len()].copy_from_slice(old);
                    }
                    ([rows, cols], [new_rows, new_cols]) if rows == new_rows && cols < new_cols => {
                        for (old_row, new_row) in
                            old.chunks_exact(*cols).zip(new.chunks_exact_mut(*new_cols))
                        {
                            new_row[..old_row.len()].copy_from_slice(old_row);
                        }
                    }
                    _ => {
                        return Err(Error::InvalidConfig(format!(
                            "unexpected shape change of {}",
                            spec.name
                        )));
                    }
                }
            }
        }
        for (spec, data) in self.table.iter().zip(&mut self.tensors) {
            let index = next.index[&spec.name];
            if next.tensors[index].is_empty() {
                next.tensors[index] = std::mem::take(data);
            }
        }
        *self = next;
        Ok(())
    }
}

struct F32View<'a> {
    shape: &'a [usize],
    values: &'a [f32],
}

impl View for F32View<'_> {
    fn dtype(&self) -> Dtype {
        Dtype::F32
    }

    fn shape(&self) -> &[usize] {
        self.shape
    }

    fn data(&self) -> Cow<'_, [u8]> {
        Cow::Owned(
            self.values
                .iter()
                .flat_map(|value| value.to_le_bytes())
                .collect(),
        )
    }

    fn data_len(&self) -> usize {
        self.values.len() * 4
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::GrowthAxis::*;

    // Keep the production residual and attention sizes. Limit the vocabulary
    // and FF networks so all remaps can run through the scalar workbench in CI.
    fn local_probe_config(mut config: Config) -> Config {
        config.v = 8;
        config.n = 4;
        config.layers.truncate(config.n);
        for layer in config.layers.iter_mut().chain([&mut config.mtp]) {
            match &mut layer.feed_forward {
                FeedForward::Dense { width } => *width = 64,
                FeedForward::Moe { width, slots } => {
                    *width = 64;
                    slots.truncate(9);
                    slots[1].enabled = false;
                    slots[8].id = 288;
                }
            }
        }
        config
    }

    fn probe_table(config: &Config) -> Vec<TensorSpec> {
        config
            .generate_table(config.count_layout().unwrap().total)
            .unwrap()
    }

    fn seed(weights: &mut Weights) {
        for (spec, data) in weights.table.iter().zip(&mut weights.tensors) {
            if spec.name.ends_with("layernorm.weight")
                || spec.name.ends_with("norm.weight")
                || spec.name.ends_with("hnorm.weight")
                || spec.name.ends_with("enorm.weight")
            {
                data.fill(1.0);
            } else {
                // Fractional values at both ends of each packed extent,
                // including a signed zero and a subnormal.
                for (i, value) in data.iter_mut().enumerate() {
                    if i % 47 == 0 || i % 257 == 0 {
                        *value = ((i % 31) as f32 - 15.0) / 128.0;
                    }
                }
                data[1] = -0.0;
                data[2] = f32::from_bits(1);
            }
        }
    }

    fn logits(weights: &Weights) -> (Vec<Vec<f32>>, Vec<Vec<f32>>) {
        let out = weights.forward(&[0, 1, 2, 3, 4]).unwrap();
        assert_ne!(out.logits[0], out.logits[1]);
        assert!(out.draft_logits.iter().flatten().any(|&v| v != 0.0));
        (out.logits, out.draft_logits)
    }

    #[test]
    fn production_fp32_neutral_growth_on_every_axis() {
        let mut canonical = Config::nacre();
        let config = local_probe_config(canonical.clone());
        let table = probe_table(&config);
        let data = table
            .iter()
            .map(|spec| zeros(spec.count).unwrap())
            .collect();
        let mut weights = Weights::with_table(config, table, data);
        seed(&mut weights);

        let expected = logits(&weights);
        canonical = canonical.grown(None, Residual, 768).unwrap();
        let config = local_probe_config(canonical.clone());
        let table = probe_table(&config);
        weights
            .rebuild_layout(config, table, None, Some(Residual))
            .unwrap();
        assert_eq!(logits(&weights), expected, "global residual");
        assert_eq!(
            weights.tensor("embed_tokens.weight").unwrap()[1].to_bits(),
            0x8000_0000
        );
        assert_eq!(
            weights.tensor("embed_tokens.weight").unwrap()[2].to_bits(),
            1
        );
        assert!(
            weights.tensor("embed_tokens.weight").unwrap()[512..768]
                .iter()
                .all(|v| v.to_bits() == 0)
        );

        for name in ["embed_tokens.weight", "norm.weight", "lm_head.weight"] {
            weights.tensor_mut(name).unwrap()[767] = 0.75;
        }
        let mut seen_shapes = [false; 5];
        weights
            .forward_hidden_with_hook(&[0, 1], true, |event| {
                let crate::ActivationValues::Floats(values) = event.values else {
                    return Ok(());
                };
                match (event.scope, event.name) {
                    ("layers.0.attn", "normalized_streams") => {
                        assert_eq!(values.len(), 4 * 768);
                        if event.position == 0 {
                            assert_ne!(values[767], 0.0);
                        }
                        seen_shapes[0] = true;
                    }
                    ("layers.0.attn", "input") => {
                        assert_eq!(values.len(), 512);
                        seen_shapes[1] = true;
                    }
                    ("layers.0", "post_attention_streams") => {
                        assert_eq!(values.len(), 4 * 768);
                        if event.position == 0 {
                            assert_ne!(values[767], 0.0);
                        }
                        seen_shapes[2] = true;
                    }
                    ("mtp", "fusion_input") => {
                        assert_eq!(values.len(), 2 * 512);
                        seen_shapes[3] = true;
                    }
                    ("mtp", "output_residual") => {
                        assert_eq!(values.len(), 768);
                        seen_shapes[4] = true;
                    }
                    _ => {}
                }
                Ok(())
            })
            .unwrap();
        assert_eq!(seen_shapes, [true; 5]);
        let expected = logits(&weights);
        for (layer, axis, to) in [
            (Some(Block::Main(0)), BlockWidth, 768),
            (Some(Block::Main(0)), KdaHeads, 9),
            (Some(Block::Main(0)), KdaChannels, 128),
            (Some(Block::Main(3)), MlaHeads, 5),
            (Some(Block::Main(3)), KeyChannels, 192),
            (Some(Block::Main(3)), ValueChannels, 192),
            (Some(Block::Main(3)), QueryRank, 320),
            (Some(Block::Main(3)), KvRank, 192),
            (Some(Block::Main(3)), IndexHeads, 5),
            (Some(Block::Main(3)), IndexChannels, 128),
            (Some(Block::Mtp), BlockWidth, 768),
            (Some(Block::Mtp), MlaHeads, 6),
            (Some(Block::Mtp), KeyChannels, 192),
            (Some(Block::Mtp), ValueChannels, 256),
            (Some(Block::Mtp), QueryRank, 320),
            (Some(Block::Mtp), KvRank, 192),
            (Some(Block::Mtp), IndexHeads, 5),
            (Some(Block::Mtp), IndexChannels, 128),
        ] {
            canonical = canonical.grown(layer, axis, to).unwrap();
            let config = local_probe_config(canonical.clone());
            let table = probe_table(&config);
            weights
                .rebuild_layout(config, table, None, Some(axis))
                .unwrap();
            assert_eq!(logits(&weights), expected, "{layer:?} {axis:?}");
        }
    }
}
