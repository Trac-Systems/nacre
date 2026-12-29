use crate::config::{
    CONV_KERNEL, MIX_ROWS, POOL_SIZE, STREAMS, allocation_bytes, shape_count, sum,
};
use crate::{AttentionShape, Config, Error, FeedForward, LayerConfig, LayoutStats, Result};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TensorSpec {
    pub name: String,
    pub shape: Vec<usize>,
    pub count: u128,
    /// Zero-based axes which can grow. Expert and layer sequences grow separately.
    pub growable_axes: Vec<usize>,
}

/// Independent segments within one flattened logical axis. KV expansion
/// has separate key and value spans inside every head.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PackedAxis {
    pub dimension: u8,
    pub segments: usize,
    pub first_width: usize,
    pub second_width: usize,
}

/// The Flash checkpoint name for a logical name from the tensor table.
/// `main_layers` is the current number of main blocks, hence the export
/// layer index of the logically named MTP block.
pub fn export_name(logical_name: &str, main_layers: usize) -> String {
    if logical_name == "lm_head.weight" {
        logical_name.into()
    } else if let Some(suffix) = logical_name.strip_prefix("mtp.") {
        format!("model.language_model.layers.{main_layers}.{suffix}")
    } else {
        format!("model.language_model.{logical_name}")
    }
}

impl Config {
    /// Identify packed segments that can have different meanings
    /// even when the flattened tensor dimensions are identical.
    pub fn packed_axis(&self, name: &str) -> Option<PackedAxis> {
        if name == "mtp.eh_proj.weight" {
            return Some(PackedAxis {
                dimension: 1,
                segments: 2,
                first_width: self.mtp.h,
                second_width: 0,
            });
        }
        let (prefix, suffix) = if let Some((prefix, suffix)) = name.split_once(".self_attn.") {
            (prefix, suffix)
        } else {
            let (prefix, suffix) = name.rsplit_once('.')?;
            let layer = self
                .layers
                .get(prefix.strip_prefix("layers.")?.parse::<usize>().ok()?)?;
            return matches!(suffix, "hc_attn_fn" | "hc_ffn_fn").then_some(PackedAxis {
                dimension: 1,
                segments: 4,
                first_width: layer.h,
                second_width: 0,
            });
        };
        let layer = if prefix == "mtp" {
            &self.mtp
        } else {
            self.layers
                .get(prefix.strip_prefix("layers.")?.parse::<usize>().ok()?)?
        };
        let (dimension, segments, first_width, second_width) = match layer.shape {
            AttentionShape::Linear { b, c } => match suffix {
                "q_proj.weight" | "k_proj.weight" | "v_proj.weight" | "f_b_proj.weight"
                | "g_b_proj.weight" | "q_conv1d.weight" | "k_conv1d.weight" | "v_conv1d.weight"
                | "dt_bias" => (0, b, c, 0),
                "o_proj.weight" => (1, b, c, 0),
                _ => return None,
            },
            AttentionShape::Sparse { a, u, w, j, i, .. } => match suffix {
                "q_b_proj.weight" => (0, a, u, 0),
                "kv_b_proj.weight" => (0, a, u, w),
                "o_proj.weight" => (1, a, w, 0),
                "indexer.wq_b.weight" => (0, j, i, 0),
                _ => return None,
            },
        };
        Some(PackedAxis {
            dimension,
            segments,
            first_width,
            second_width,
        })
    }

    /// Full-checkpoint disk name. Routed owners are numbered by allocated
    /// row, so reading the original IDs also requires the exact config.
    pub fn checkpoint_name(&self, logical_name: &str) -> Result<String> {
        let Some((prefix, rest)) = logical_name.split_once(".mlp.experts.") else {
            return Ok(export_name(logical_name, self.n));
        };
        let invalid = || Error::InvalidConfig("checkpoint expert name or row".into());
        let layer = if prefix == "mtp" {
            &self.mtp
        } else {
            let index = prefix
                .strip_prefix("layers.")
                .and_then(|i| i.parse::<usize>().ok())
                .ok_or_else(invalid)?;
            self.layers.get(index).ok_or_else(invalid)?
        };
        let (id, suffix) = rest.split_once('.').ok_or_else(invalid)?;
        let id = id.parse::<u32>().map_err(|_| invalid())?;
        let FeedForward::Moe { slots, .. } = &layer.feed_forward else {
            return Err(invalid());
        };
        let row = slots
            .binary_search_by_key(&id, |slot| slot.id)
            .map_err(|_| invalid())?;
        Ok(export_name(
            &format!("{prefix}.mlp.experts.{row}.{suffix}"),
            self.n,
        ))
    }

    /// Generate the canonical table in 01's order, including all allocated
    /// expert slots in numeric ID order and the MTP block after the head.
    pub fn tensor_table(&self) -> Result<Vec<TensorSpec>> {
        self.materialize_layout(self.layout_stats()?)
    }

    /// In-memory weights additionally require the complete fp32 payload to
    /// fit the host allocation range. Streaming manifest validation uses the
    /// canonical u128 limits independently of that local resource constraint.
    pub(crate) fn weight_table(&self) -> Result<Vec<TensorSpec>> {
        let stats = self.layout_stats()?;
        allocation_bytes(stats.parameters)?;
        self.materialize_layout(stats)
    }

    fn materialize_layout(&self, stats: LayoutStats) -> Result<Vec<TensorSpec>> {
        let table = self.generate_table(stats.parameters)?;
        if table.len() as u128 != stats.tensors {
            return Err(Error::InvalidConfig(
                "tensor table count differs from preflight".into(),
            ));
        }
        Ok(table)
    }

    pub(crate) fn preflight_layout(&self, expected: u128) -> Result<LayoutStats> {
        let mut table = Table {
            specs: Vec::new(),
            count: 0,
            preflight: Some(LayoutStats::new(self)?),
            format_two: self.manifest_format() == 2,
        };
        self.fill_table(&mut table)?;
        let stats = table.preflight.expect("preflight mode").finish(expected)?;
        if self.is_historical() {
            stats.check_historical_limits()?;
        }
        Ok(stats)
    }

    // Only canonical callers go through tensor_table. The private release
    // checkpoint fixture can explicitly simulate a different layout.
    pub(crate) fn generate_table(&self, expected: u128) -> Result<Vec<TensorSpec>> {
        let mut table = Table {
            specs: Vec::new(),
            count: 0,
            preflight: None,
            format_two: self.manifest_format() == 2,
        };
        self.fill_table(&mut table)?;
        if table.count != expected {
            return Err(Error::InvalidConfig(
                "tensor table total differs from formula".into(),
            ));
        }
        Ok(table.specs)
    }

    fn fill_table(&self, table: &mut Table) -> Result<()> {
        table.resizable("", "embed_tokens.weight", &[self.v, self.h], &[1])?;
        for (index, layer) in self.layers.iter().enumerate() {
            let prefix = format!("layers.{index}");
            table.common(layer.h, &prefix, true)?;
            table.attention(&prefix, layer)?;
            table.feed_forward(layer.h, &prefix, &layer.feed_forward)?;
        }
        table.resizable("", "norm.weight", &[self.h], &[0])?;
        table.resizable("", "lm_head.weight", &[self.v, self.h], &[1])?;
        let h = self.mtp.h;
        table.resizable("mtp", "enorm.weight", &[h], &[0])?;
        table.resizable("mtp", "hnorm.weight", &[h], &[0])?;
        table.resizable("mtp", "eh_proj.weight", &[h, extent(&[2, h])?], &[0, 1])?;
        table.common(h, "mtp", false)?;
        table.attention("mtp", &self.mtp)?;
        table.feed_forward(h, "mtp", &self.mtp.feed_forward)?;
        table.resizable("mtp", "shared_head.norm.weight", &[h], &[0])?;
        Ok(())
    }
}

fn extent(shape: &[usize]) -> Result<usize> {
    usize::try_from(shape_count(shape)?).map_err(|_| Error::Capacity("tensor axis"))
}

struct Table {
    specs: Vec<TensorSpec>,
    count: u128,
    preflight: Option<LayoutStats>,
    format_two: bool,
}

impl Table {
    fn push(&mut self, prefix: &str, suffix: &str, shape: &[usize], axes: &[usize]) -> Result<()> {
        if let Some(stats) = &mut self.preflight {
            let name_bytes = prefix.len() + usize::from(!prefix.is_empty()) + suffix.len();
            return stats.record(name_bytes, shape, 1);
        }
        let count = shape_count(shape)?;
        self.count = sum(&[self.count, count])?;
        self.specs
            .try_reserve(1)
            .map_err(|_| Error::Allocation("tensor table"))?;
        self.specs.push(TensorSpec {
            name: if prefix.is_empty() {
                suffix.into()
            } else {
                format!("{prefix}.{suffix}")
            },
            shape: shape.to_vec(),
            count,
            growable_axes: axes.to_vec(),
        });
        Ok(())
    }

    fn resizable(
        &mut self,
        prefix: &str,
        suffix: &str,
        shape: &[usize],
        axes: &[usize],
    ) -> Result<()> {
        self.push(
            prefix,
            suffix,
            shape,
            if self.format_two { axes } else { &[] },
        )
    }

    fn common(&mut self, h: usize, prefix: &str, with_hc: bool) -> Result<()> {
        self.resizable(prefix, "input_layernorm.weight", &[h], &[0])?;
        self.resizable(prefix, "post_attention_layernorm.weight", &[h], &[0])?;
        if with_hc {
            for site in ["attn", "ffn"] {
                self.resizable(
                    prefix,
                    &format!("hc_{site}_fn"),
                    &[MIX_ROWS, extent(&[STREAMS, h])?],
                    &[1],
                )?;
                self.push(prefix, &format!("hc_{site}_base"), &[MIX_ROWS], &[])?;
                self.push(prefix, &format!("hc_{site}_scale"), &[3], &[])?;
            }
        }
        Ok(())
    }

    fn attention(&mut self, prefix: &str, layer: &LayerConfig) -> Result<()> {
        let h = layer.h;
        let prefix = format!("{prefix}.self_attn");
        match layer.shape {
            AttentionShape::Linear { b, c } => {
                let r = extent(&[b, c])?;
                for name in ["q_proj.weight", "k_proj.weight", "v_proj.weight"] {
                    self.resizable(&prefix, name, &[r, h], &[0, 1])?;
                }
                for name in ["q_conv1d.weight", "k_conv1d.weight", "v_conv1d.weight"] {
                    self.resizable(&prefix, name, &[r, 1, CONV_KERNEL], &[0])?;
                }
                for (name, shape) in [
                    ("f_a_proj.weight", vec![c, h]),
                    ("f_b_proj.weight", vec![r, c]),
                    ("dt_bias", vec![r]),
                    ("A_log", vec![b]),
                    ("b_proj.weight", vec![b, h]),
                    ("g_a_proj.weight", vec![c, h]),
                    ("g_b_proj.weight", vec![r, c]),
                    ("o_norm.weight", vec![c]),
                    ("o_proj.weight", vec![h, r]),
                ] {
                    let axes: &[_] = match (shape.len(), name) {
                        (1, _) => &[0],
                        (_, "indexer.index_kpool_compress_ape") => &[1],
                        _ => &[0, 1],
                    };
                    self.resizable(&prefix, name, &shape, axes)?;
                }
            }
            AttentionShape::Sparse {
                a,
                u,
                w,
                q,
                k,
                j,
                i,
            } => {
                let kv_channels = usize::try_from(sum(&[u as u128, w as u128])?)
                    .map_err(|_| Error::Capacity("KV channels"))?;
                for (name, shape) in [
                    ("q_a_proj.weight", vec![q, h]),
                    ("q_a_layernorm.weight", vec![q]),
                    ("q_b_proj.weight", vec![extent(&[a, u])?, q]),
                    ("kv_a_proj_with_mqa.weight", vec![k, h]),
                    ("kv_a_layernorm.weight", vec![k]),
                    ("kv_b_proj.weight", vec![extent(&[a, kv_channels])?, k]),
                    ("o_proj.weight", vec![h, extent(&[a, w])?]),
                    ("indexer.wq_b.weight", vec![extent(&[j, i])?, q]),
                    ("indexer.wk.weight", vec![i, h]),
                    ("indexer.k_norm.weight", vec![i]),
                    ("indexer.k_norm.bias", vec![i]),
                    ("indexer.weights_proj.weight", vec![j, h]),
                    ("indexer.index_kpool_compress_ape", vec![POOL_SIZE, i]),
                    ("indexer.index_kpool_compress_gate", vec![i, h]),
                ] {
                    let axes: &[_] = match (shape.len(), name) {
                        (1, _) => &[0],
                        (_, "indexer.index_kpool_compress_ape") => &[1],
                        _ => &[0, 1],
                    };
                    self.resizable(&prefix, name, &shape, axes)?;
                }
            }
        }
        Ok(())
    }

    fn network(&mut self, prefix: &str, h: usize, width: usize) -> Result<()> {
        for (suffix, shape, axes) in network_tensors(h, width) {
            self.push(
                prefix,
                suffix,
                &shape,
                if self.format_two { &[0, 1] } else { &axes },
            )?;
        }
        Ok(())
    }

    fn feed_forward(&mut self, h: usize, prefix: &str, ff: &FeedForward) -> Result<()> {
        let prefix = format!("{prefix}.mlp");
        match ff {
            FeedForward::Dense { width } => self.network(&prefix, h, *width),
            FeedForward::Moe { width, slots } => {
                self.push(
                    &prefix,
                    "gate.weight",
                    &[slots.len(), h],
                    if self.format_two { &[0, 1] } else { &[0] },
                )?;
                self.push(
                    &prefix,
                    "gate.e_score_correction_bias",
                    &[slots.len()],
                    &[0],
                )?;
                self.network(&format!("{prefix}.shared_experts"), h, *width)?;
                if let Some(stats) = &mut self.preflight {
                    // Group the expert IDs by decimal length. IDs need not
                    // be consecutive (or all enabled), but each allocated
                    // expert has the same three matrix shapes.
                    let mut lengths = [0u128; 10];
                    for slot in slots {
                        let digits = slot.id.checked_ilog10().unwrap_or(0) as usize + 1;
                        lengths[digits - 1] += 1;
                    }
                    for (i, repetitions) in lengths.into_iter().enumerate() {
                        if repetitions == 0 {
                            continue;
                        }
                        let digits = i + 1;
                        let name_bytes = prefix.len() + ".experts.".len() + digits + 1;
                        for (suffix, shape, _) in network_tensors(h, *width) {
                            stats.record(name_bytes + suffix.len(), &shape, repetitions)?;
                        }
                    }
                } else {
                    for slot in slots {
                        self.network(&format!("{prefix}.experts.{}", slot.id), h, *width)?;
                    }
                }
                Ok(())
            }
        }
    }
}

fn network_tensors(h: usize, width: usize) -> [(&'static str, [usize; 2], [usize; 1]); 3] {
    [
        ("gate_proj.weight", [width, h], [0]),
        ("up_proj.weight", [width, h], [0]),
        ("down_proj.weight", [h, width], [1]),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ExpertSlot;
    use std::{collections::HashSet, fs, path::Path};

    #[test]
    fn release_checkpoint_index_matches_every_tensor_name() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let index = root.join(".local/inputs/index.json");
        let release_config = root.join(".local/inputs/config.json");
        if !index.exists() || !release_config.exists() {
            eprintln!("skipping release name check (local index or config missing)");
            return;
        }
        let json: serde_json::Value = serde_json::from_slice(&fs::read(index).unwrap()).unwrap();
        let names = json["weight_map"].as_object().unwrap();
        let json: serde_json::Value =
            serde_json::from_slice(&fs::read(release_config).unwrap()).unwrap();
        let text = &json["text_config"];
        let size = |name: &str| text[name].as_u64().unwrap() as usize;
        let mut config = Config::nacre();
        config.v = size("vocab_size");
        config.t = size("max_position_embeddings");
        config.h = size("hidden_size");
        config.n = size("num_hidden_layers");
        config.z = size("first_k_dense_replace");
        config.d = size("intermediate_size");
        config.f = size("moe_intermediate_size");
        config.e = size("n_routed_experts");
        config.b = text["linear_attn_config"]["num_heads"].as_u64().unwrap() as usize;
        config.c = text["linear_attn_config"]["head_dim"].as_u64().unwrap() as usize;
        config.r = config.b * config.c;
        config.a = size("num_attention_heads");
        config.u = size("qk_nope_head_dim");
        config.w = size("v_head_dim");
        config.q = size("q_lora_rank");
        config.k = size("kv_lora_rank");
        config.j = size("index_n_heads");
        config.i = size("index_head_dim");
        assert_eq!(
            [
                config.v, config.t, config.h, config.n, config.z, config.d, config.f, config.e,
                config.b, config.c, config.r, config.a, config.u, config.w, config.q, config.k,
                config.j, config.i
            ],
            [
                154880, 1048576, 4096, 45, 3, 12288, 2048, 288, 64, 128, 8192, 64, 256, 256, 1536,
                512, 32, 128
            ]
        );
        config.layers = (0..config.n).map(|l| config.initial_layer(l)).collect();
        config.mtp.h = config.h;
        config.mtp.shape = config.initial_attention(config.mtp.attention);
        config.mtp.feed_forward = FeedForward::Moe {
            width: config.f,
            slots: (0..config.e as u32)
                .map(|id| ExpertSlot { id, enabled: true })
                .collect(),
        };
        let table = config
            .generate_table(config.count_layout().unwrap().total)
            .unwrap();
        let mapped: HashSet<_> = table
            .iter()
            .map(|spec| export_name(&spec.name, config.n))
            .collect();
        assert_eq!(mapped.len(), table.len());
        assert_eq!(mapped.len(), 38_423);
        for name in &mapped {
            assert!(names.contains_key(name), "missing export tensor: {name}");
        }
        // FP8 scales and the vision tower are outside the logical fp32 table.
        for name in names.keys().filter(|name| {
            (name.starts_with("model.language_model.") || *name == "lm_head.weight")
                && !name.ends_with(".weight_scale_inv")
        }) {
            assert!(mapped.contains(name), "unmapped release tensor: {name}");
        }
        let shape = |name| &table.iter().find(|spec| spec.name == name).unwrap().shape;
        assert_eq!(shape("layers.0.self_attn.q_conv1d.weight"), &[8192, 1, 4]);
        assert_eq!(shape("layers.3.self_attn.kv_b_proj.weight"), &[32768, 512]);
        assert_eq!(shape("mtp.eh_proj.weight"), &[4096, 8192]);
        assert_eq!(shape("mtp.mlp.experts.287.down_proj.weight"), &[4096, 2048]);
    }
}
