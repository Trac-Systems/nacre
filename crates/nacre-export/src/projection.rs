//! Spec 02 configuration projection and physical tensor layout.

use std::collections::BTreeSet;

use nacre_codec::List;
use nacre_model::{AttentionKind, AttentionShape, Config, FeedForward, TensorSpec};
use serde_json::{Value, json};

use crate::{Codec, Error, LayerMap, Result, Row};

/// The SHA-256 of the supplied release configuration at 46a050b. The
/// retained text fields and exclusion templates below are pinned to it.
pub const REFERENCE_CONFIG_SHA256: &str =
    "bb8f01c42cb92a52ca72e65afb4d5bd8d11aef083cd210e8de25dfb904f23e9f";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PhysicalSizes {
    pub dense: usize,
    pub expert: usize,
    pub rows: usize,
}

impl PhysicalSizes {
    pub fn new(config: &Config) -> Self {
        let mut result = Self {
            dense: 0,
            expert: 0,
            rows: 0,
        };
        for layer in config.layers.iter().chain([&config.mtp]) {
            match &layer.feed_forward {
                FeedForward::Dense { width } => result.dense = result.dense.max(*width),
                FeedForward::Moe { width, slots } => {
                    result.expert = result.expert.max(*width);
                    result.rows = result.rows.max(slots.len());
                }
            }
        }
        result
    }
}

pub(crate) fn layer_map(config: &Config) -> Result<List<LayerMap, { crate::index::MAX_LAYERS }>> {
    let mut mapping = Vec::new();
    for (number, layer) in config.layers.iter().chain([&config.mtp]).enumerate() {
        let rows = match &layer.feed_forward {
            FeedForward::Dense { .. } => Vec::new(),
            FeedForward::Moe { slots, .. } => slots
                .iter()
                .map(|slot| Row {
                    slot: slot.id,
                    enabled: slot.enabled,
                })
                .collect(),
        };
        mapping.push(LayerMap {
            layer: u32::try_from(number).map_err(|_| Error::Invalid("layer index"))?,
            bypass: layer.bypass,
            rows: List::new(rows)?,
        });
    }
    Ok(List::new(mapping)?)
}

#[derive(Clone, Debug)]
pub(crate) struct Mapping {
    pub name: String,
    pub shape: Vec<usize>,
}

/// Physical name and shape for each canonical ordinal. Stable slot IDs are
/// converted to allocated row numbers, never to the enabled-only sequence.
pub(crate) fn tensor_mapping<'a>(
    config: &Config,
    table: impl IntoIterator<Item = &'a TensorSpec>,
) -> Result<Vec<Mapping>> {
    let table = table.into_iter();
    let physical = PhysicalSizes::new(config);
    let mut names = BTreeSet::new();
    let mut result = Vec::new();
    result
        .try_reserve_exact(table.size_hint().0)
        .map_err(|_| Error::Invalid("export tensor mapping allocation"))?;
    for spec in table {
        let mut shape = spec.shape.clone();
        let layer = if let Some(rest) = spec.name.strip_prefix("layers.") {
            let (number, _) = rest.split_once('.').ok_or(Error::Invalid("tensor layer"))?;
            let number = number
                .parse::<usize>()
                .map_err(|_| Error::Invalid("tensor layer"))?;
            Some(
                config
                    .layers
                    .get(number)
                    .ok_or(Error::Invalid("tensor layer"))?,
            )
        } else if spec.name.starts_with("mtp.") {
            Some(&config.mtp)
        } else {
            None
        };
        if let Some(layer) = layer {
            match &layer.feed_forward {
                FeedForward::Dense { .. } => {
                    if config.manifest_format() == 1
                        && let Some(&axis) = spec.growable_axes.first()
                    {
                        shape[axis] = physical.dense;
                    }
                }
                FeedForward::Moe { .. } => {
                    if config.manifest_format() == 1
                        && let Some(&axis) = spec.growable_axes.first()
                    {
                        shape[axis] = if spec.name.ends_with(".mlp.gate.weight")
                            || spec.name.ends_with(".mlp.gate.e_score_correction_bias")
                        {
                            physical.rows
                        } else {
                            physical.expert
                        };
                    }
                }
            }
        }
        let name = config.checkpoint_name(&spec.name)?;
        if !names.insert(name.clone()) {
            return Err(Error::Invalid("non-injective tensor mapping"));
        }
        result.push(Mapping { name, shape });
    }
    Ok(result)
}

/// Every shard contains at least one tensor. Derive a file-count ceiling
/// without materializing the tensor index or enumerating padded experts.
pub(crate) fn max_export_files(manifest: &nacre_store::Manifest) -> u128 {
    let config = manifest.config();
    let mut tensors = manifest.tensors().len() as u128;
    if config.manifest_format() == 1 {
        let rows = PhysicalSizes::new(config).rows;
        for layer in config.layers.iter().chain([&config.mtp]) {
            if let FeedForward::Moe { slots, .. } = &layer.feed_forward {
                tensors += 3 * (rows - slots.len()) as u128;
            }
        }
    }
    tensors + crate::folder::FIXED_FILES.len() as u128
}

/// Trailing expert rows have no canonical tensor owner. They exist as
/// all-positive-zero matrices in the padded runtime geometry.
pub(crate) fn padding_experts(config: &Config) -> impl Iterator<Item = (String, Vec<usize>)> + '_ {
    let sizes = PhysicalSizes::new(config);
    // Enumerate in UTF-8 name order, allocating only the row indices for one
    // layer at a time even when the padding is very large.
    let mut layers: Vec<_> = (0..=config.n).collect();
    layers.sort_by_cached_key(|layer| layer.to_string());
    layers.into_iter().flat_map(move |layer| {
        let cfg = if layer == config.n {
            &config.mtp
        } else {
            &config.layers[layer]
        };
        let start = match &cfg.feed_forward {
            FeedForward::Dense { .. } => sizes.rows,
            FeedForward::Moe { slots, .. } => slots.len(),
        };
        let end = if config.manifest_format() == 2 {
            start
        } else {
            sizes.rows
        };
        let mut rows: Vec<_> = (start..end).collect();
        rows.sort_by_cached_key(|row| row.to_string());
        rows.into_iter().flat_map(move |row| {
            let prefix = format!("model.language_model.layers.{layer}.mlp.experts.{row}");
            [
                (
                    format!("{prefix}.down_proj.weight"),
                    vec![config.h, sizes.expert],
                ),
                (
                    format!("{prefix}.gate_proj.weight"),
                    vec![sizes.expert, config.h],
                ),
                (
                    format!("{prefix}.up_proj.weight"),
                    vec![sizes.expert, config.h],
                ),
            ]
        })
    })
}

// Release quantization_config includes several fused/runtime aliases in
// addition to the actual disk modules. Keep those text aliases; omit vision.
const COMMON: &[&str] = &[
    "hc_attn_base",
    "hc_attn_fn",
    "hc_attn_scale",
    "hc_ffn_base",
    "hc_ffn_fn",
    "hc_ffn_scale",
    "input_layernorm",
    "post_attention_layernorm",
];
const ROUTER: &[&str] = &["mlp.gate", "mlp.gate.e_score_correction_bias"];
const LINEAR: &[&str] = &[
    "self_attn.A_log",
    "self_attn.b_proj",
    "self_attn.dt_bias",
    "self_attn.f_a_proj",
    "self_attn.f_b_proj",
    "self_attn.fused_qkvbfg_a_proj",
    "self_attn.g_a_proj",
    "self_attn.g_b_proj",
    "self_attn.k_conv1d",
    "self_attn.k_proj",
    "self_attn.o_norm",
    "self_attn.o_proj",
    "self_attn.q_conv1d",
    "self_attn.q_proj",
    "self_attn.qkv_proj",
    "self_attn.v_conv1d",
    "self_attn.v_proj",
];
const SPARSE: &[&str] = &[
    "self_attn.indexer.index_kpool_compress_ape",
    "self_attn.indexer.index_kpool_compress_gate",
    "self_attn.indexer.k_norm",
    "self_attn.indexer.k_norm.bias",
    "self_attn.indexer.weights_proj",
    "self_attn.indexer.wk",
    "self_attn.indexer.wq_b",
    "self_attn.kv_a_layernorm",
    "self_attn.kv_b_proj",
    "self_attn.q_a_layernorm",
];
const MTP: &[&str] = &[
    "eh_proj",
    "enorm",
    "hnorm",
    "input_layernorm",
    "post_attention_layernorm",
    "shared_head.norm",
];

pub(crate) fn exclusions(config: &Config) -> BTreeSet<String> {
    let mut names = [
        "attn_mha",
        "attn_mqa",
        "dt_bias",
        "hyper_connection",
        "lm_head",
        "mapping_proj",
        "model.language_model.embed_tokens",
        "model.language_model.norm",
        "router",
        "weights_proj",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect::<BTreeSet<_>>();
    for (number, layer) in config.layers.iter().chain([&config.mtp]).enumerate() {
        let common = if number == config.n { MTP } else { COMMON };
        let router = if matches!(layer.feed_forward, FeedForward::Moe { .. }) {
            ROUTER
        } else {
            &[]
        };
        let attn = match layer.attention {
            AttentionKind::Linear => LINEAR,
            AttentionKind::Sparse => SPARSE,
        };
        for suffix in common.iter().chain(router).chain(attn) {
            names.insert(format!("model.language_model.layers.{number}.{suffix}"));
        }
    }
    names
}

pub(crate) fn quantized(name: &str, shape: &[usize], excluded: &BTreeSet<String>) -> bool {
    if shape.len() != 2 || !name.ends_with(".weight") {
        return false;
    }
    // Match complete path components, including the release's generic aliases.
    let mut module = name.strip_suffix(".weight").expect("weight suffix");
    loop {
        if excluded.contains(module) || module.split('.').any(|part| excluded.contains(part)) {
            return false;
        }
        let Some((parent, _)) = module.rsplit_once('.') else {
            break;
        };
        module = parent;
    }
    true
}

/// Standalone text configuration. The unchanged values from the pinned
/// release text_config are retained explicitly for reproducibility without
/// an external config file at import time.
pub fn project_config(config: &Config, codec: Codec) -> Result<Value> {
    config.validate()?;
    if codec == Codec::Gguf {
        return Err(Error::Invalid("unsupported export codec"));
    }
    let sizes = PhysicalSizes::new(config);
    let mut linear_shape = [0; 2];
    let mut sparse_shape = [0; 7];
    for layer in config.layers.iter().chain([&config.mtp]) {
        match layer.shape {
            AttentionShape::Linear { b, c } => {
                for (maximum, extent) in linear_shape.iter_mut().zip([b, c]) {
                    *maximum = (*maximum).max(extent);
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
                for (maximum, extent) in sparse_shape.iter_mut().zip([a, u, w, q, k, j, i]) {
                    *maximum = (*maximum).max(extent);
                }
            }
        }
    }
    let [b, c] = linear_shape;
    let [a, u, w, q, k, j, i] = sparse_shape;
    let mut linear = Vec::new();
    let mut sparse = Vec::new();
    let mut attention_types = Vec::new();
    let mut mlp_types = Vec::new();
    for (number, layer) in config.layers.iter().enumerate() {
        attention_types.push(match layer.attention {
            AttentionKind::Linear => {
                linear.push(number);
                "linear_attention"
            }
            AttentionKind::Sparse => {
                sparse.push(number);
                "deepseek_sparse_attention"
            }
        });
        mlp_types.push(match layer.feed_forward {
            FeedForward::Dense { .. } => "dense",
            FeedForward::Moe { .. } => "sparse",
        });
    }
    let mut value = json!({
        "architectures": ["Glm5NextForCausalLM"],
        "model_type": "glm5_next_text", "dtype": if codec == Codec::F32 { "float32" } else { "bfloat16" },
        "vocab_size": config.v, "hidden_size": config.h, "max_position_embeddings": config.t,
        "num_hidden_layers": config.n, "first_k_dense_replace": config.z, "num_nextn_predict_layers": 1,
        "layer_types": attention_types, "mlp_layer_types": mlp_types, "indexer_types": vec!["full"; config.n],
        "linear_attn_config": {
            "num_heads": b, "head_dim": c, "short_conv_kernel_size": 4,
            "gate_lower_bound": -5.0, "kda_layers": linear, "full_attn_layers": sparse,
        },
        "num_attention_heads": a, "num_key_value_heads": a, "q_lora_rank": q, "kv_lora_rank": k,
        "qk_nope_head_dim": u, "qk_head_dim": u, "v_head_dim": w,
        "qk_rope_head_dim": 0, "head_dim": 0, "mla_use_nope": true,
        "index_n_heads": j, "index_head_dim": i, "index_topk": 2048, "index_kpool": 4,
        "index_kpool_compress": true, "index_kpool_always_select_tail": true, "index_share_for_mtp_iteration": true,
        "mhc": true, "hc_mult": 4, "hc_sinkhorn_iters": 20, "hc_eps": 1e-6, "rms_norm_eps": 1e-5,
        "intermediate_size": sizes.dense, "moe_intermediate_size": sizes.expert, "n_routed_experts": sizes.rows, "n_shared_experts": 1,
        "num_experts_per_tok": 8, "n_group": 1, "topk_group": 1, "norm_topk_prob": true, "routed_scaling_factor": 2.5,
        "scoring_func": "sigmoid", "topk_method": "noaux_tc", "moe_router_dtype": "float32", "hidden_act": "silu", "swiglu_limit": 10.0,
        "tie_word_embeddings": false, "attention_bias": false, "attention_dropout": 0.0,
        "pad_token_id": 154820, "eos_token_id": [154820, 154827, 154829],
        "indexer_rope_interleave": true, "initializer_range": 0.02, "output_router_logits": false,
        "router_aux_loss_coef": 0.001, "use_cache": true,
    });
    if config.manifest_format() == 2 {
        value["nacre_adapter"] = json!({
            "version": 2,
            "manifest": "manifest.nbe",
            "weight_shapes": "block_local",
            "rms_divisors": {
                "residual": config.initial_h(), "mhc": 4 * config.initial_h(),
                "kda": config.c, "query_rank": config.q, "kv_rank": config.k,
            },
            "inverse_root_indices": {
                "kda_query": config.c, "mla_dot": config.u,
                "index_dot": config.i, "index_weight": config.j,
            },
            "index_layernorm_group": config.i,
        });
    }
    if codec == Codec::Fp8 {
        value["quantization_config"] = json!({
            "activation_scheme": "dynamic", "fmt": "e4m3", "quant_method": "fp8",
            "weight_block_size": [128, 128], "modules_to_not_convert": exclusions(config),
        });
    }
    value.sort_all_objects();
    Ok(value)
}
