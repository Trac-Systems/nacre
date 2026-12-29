use std::{fs, path::Path};

use nacre_model::{
    AttentionKind, Block, Config, Error, FeedForward, ParameterCounts, Weights, export_name,
};

fn assert_parameter_table(config: Config, expected: ParameterCounts) {
    assert_eq!(config.parameter_counts().unwrap(), expected);
    let table = config.tensor_table().unwrap();
    let count = |prefix: &str| {
        table
            .iter()
            .filter(|spec| spec.name.starts_with(prefix))
            .map(|spec| spec.count)
            .sum::<u128>()
    };
    assert_eq!(
        table.iter().map(|spec| spec.count).sum::<u128>(),
        expected.total
    );
    assert_eq!(count("embed_tokens.weight"), expected.vocabulary_matrix);
    assert_eq!(count("lm_head.weight"), expected.vocabulary_matrix);
    assert_eq!(
        count("layers.") + count("norm.weight"),
        expected.main_and_norm
    );
    assert_eq!(count("mtp."), expected.mtp);
    for (index, layer) in config.layers.iter().enumerate() {
        let prefix = format!("layers.{index}.");
        let common = table
            .iter()
            .filter(|spec| {
                spec.name.starts_with(&prefix)
                    && !spec.name.starts_with(&format!("{prefix}self_attn."))
                    && !spec.name.starts_with(&format!("{prefix}mlp."))
            })
            .map(|spec| spec.count)
            .sum::<u128>();
        assert_eq!(common, expected.common);
        assert_eq!(
            count(&format!("{prefix}self_attn.")),
            match layer.attention {
                AttentionKind::Linear => expected.linear,
                AttentionKind::Sparse => expected.sparse,
            }
        );
        let ff = count(&format!("{prefix}mlp."));
        match &layer.feed_forward {
            FeedForward::Dense { width } => {
                assert_eq!(*width, config.d);
                assert_eq!(ff, expected.dense);
            }
            FeedForward::Moe { width, slots } => {
                assert_eq!(*width, config.f);
                assert_eq!(slots.len(), config.e);
                assert_eq!(ff, expected.moe);
                assert_eq!(
                    count(&format!("{prefix}mlp.shared_experts.")),
                    expected.expert
                );
                for (id, slot) in slots.iter().enumerate() {
                    assert_eq!(slot.id as usize, id);
                    assert!(slot.enabled);
                    assert_eq!(
                        count(&format!("{prefix}mlp.experts.{id}.")),
                        expected.expert
                    );
                }
            }
        }
        assert!(!layer.bypass);
    }
    let inactive = table
        .iter()
        .filter(|spec| {
            spec.name.starts_with("layers.")
                && spec
                    .name
                    .split(".mlp.experts.")
                    .nth(1)
                    .and_then(|suffix| suffix.split('.').next())
                    .and_then(|id| id.parse::<usize>().ok())
                    .is_some_and(|id| id >= 8)
        })
        .map(|spec| spec.count)
        .sum::<u128>();
    assert_eq!(
        expected.total - count("mtp.") - expected.vocabulary_matrix + config.h as u128 - inactive,
        expected.active
    );
}

#[test]
fn nacre_parameter_arithmetic() {
    assert_parameter_table(
        Config::nacre(),
        ParameterCounts {
            vocabulary_matrix: 79_298_560,
            common: 99_382,
            linear: 1_190_472,
            sparse: 854_784,
            dense: 2_359_296,
            expert: 786_432,
            moe: 25_968_672,
            main_and_norm: 363_966_048,
            mtp: 27_350_304,
            total: 549_913_472,
            active: 197_898_336,
            bytes: 2_199_653_888,
        },
    );
}

#[test]
fn tiny_parameter_arithmetic() {
    assert_parameter_table(
        Config::nacre_tiny(),
        ParameterCounts {
            vocabulary_matrix: 2_478_080,
            common: 3_158,
            linear: 1_786,
            sparse: 1_376,
            dense: 2_304,
            expert: 768,
            moe: 10_188,
            main_and_norm: 52_250,
            mtp: 12_156,
            total: 5_020_566,
            active: 2_521_130,
            bytes: 20_082_264,
        },
    );
}

#[test]
fn worst_panel_capacity_prices_the_full_layout() {
    // 05 Verification budget, including the canonical manifest load.
    let nacre = Config::nacre();
    assert_eq!(nacre.worst_panel_work().unwrap(), 131_437_182_843_904);

    let mut tiny = Config::nacre_tiny();
    let before = tiny.worst_panel_work().unwrap();
    let before_stats = tiny.layout_stats().unwrap();
    // MTP changes the stored size and manifest, but it does not participate
    // in the paid panel's active projections.
    let FeedForward::Moe { slots, .. } = &mut tiny.mtp.feed_forward else {
        panic!()
    };
    slots.push(nacre_model::ExpertSlot {
        id: u32::MAX,
        enabled: false,
    });
    let after_stats = tiny.layout_stats().unwrap();
    assert_eq!(
        tiny.worst_panel_work().unwrap() - before,
        16384 * (after_stats.parameters - before_stats.parameters)
            + 4096 * (after_stats.encoded_bytes - before_stats.encoded_bytes)
    );
    tiny.layers.push(tiny.layers[1].clone());
    tiny.n += 1;
    let active = tiny.worst_panel_work().unwrap();
    tiny.layers[4].bypass = true;
    assert_eq!(tiny.worst_panel_work().unwrap(), active);
}

#[test]
fn profile_layer_kinds_and_validation() {
    let nacre = Config::nacre();
    let tiny = Config::nacre_tiny();
    let sparse_indices = |config: &Config| {
        config
            .layers
            .iter()
            .enumerate()
            .filter(|(_, l)| l.attention == AttentionKind::Sparse)
            .map(|(i, _)| i)
            .collect::<Vec<_>>()
    };
    assert_eq!(sparse_indices(&nacre), [3, 7, 11, 15]);
    assert_eq!(sparse_indices(&tiny), [3]);
    for config in [nacre, tiny.clone()] {
        assert_eq!(
            config
                .layers
                .iter()
                .take_while(|l| matches!(l.feed_forward, FeedForward::Dense { .. }))
                .count(),
            config.z
        );
        assert!(
            config.layers[config.z..]
                .iter()
                .all(|l| matches!(l.feed_forward, FeedForward::Moe { .. }))
        );
        assert_eq!(config.mtp.attention, AttentionKind::Sparse);
        assert!(matches!(config.mtp.feed_forward, FeedForward::Moe { .. }));
        config.validate().unwrap();
    }
    let mut invalid = tiny.clone();
    invalid.h = usize::MAX;
    assert!(invalid.validate().is_err());
    let mut invalid = tiny.clone();
    invalid.r += 1;
    assert!(invalid.validate().is_err());
    let mut invalid = tiny.clone();
    invalid.layers[0].feed_forward = FeedForward::Dense { width: 49 };
    assert!(invalid.validate().is_err());
    let mut invalid = tiny.clone();
    invalid.layers[0].attention = AttentionKind::Sparse;
    assert!(invalid.validate().is_err());
    let mut invalid = tiny.clone();
    invalid.n += 1;
    assert!(invalid.validate().is_err());
    let mut invalid = tiny.clone();
    invalid.mtp.bypass = true;
    assert!(invalid.validate().is_err());
    let mut invalid = tiny.clone();
    if let FeedForward::Moe { slots, .. } = &mut invalid.layers[1].feed_forward {
        slots[1].id = slots[0].id;
    }
    assert!(invalid.validate().is_err());
    let mut invalid = tiny;
    if let FeedForward::Moe { slots, .. } = &mut invalid.layers[1].feed_forward {
        for slot in &mut slots[7..] {
            slot.enabled = false;
        }
    }
    assert!(invalid.validate().is_err());
}

#[test]
fn canonical_layout_rejects_wire_overflow_before_table_or_weights() {
    let mut config = Config::nacre();
    config.h = 1_073_741_568;
    config.layers[3].h = config.h;
    let FeedForward::Moe { width, slots } = &mut config.layers[3].feed_forward else {
        panic!()
    };
    *width = 4_294_967_280;
    *slots = (0..3000)
        .map(|id| nacre_model::ExpertSlot { id, enabled: true })
        .collect();
    // Individual tensor axes fit, but the digest references alone
    // exceed the complete manifest's u64 byte domain.
    let bytes = 3 * 3001 * (config.h as u128 * *width as u128).div_ceil(65_536) * 32;
    assert!(bytes > nacre_model::MAX_MANIFEST_BYTES);
    assert!(config.validate().is_err());
    assert!(config.parameter_counts().is_err());
    assert!(config.layout_stats().is_err());
    assert!(config.tensor_table().is_err());
    assert!(Weights::zero(config.clone()).is_err());
    assert!(Weights::from_tensors(config.clone(), vec![]).is_err());
    assert!(matches!(
        Weights::load_safetensors(config, "no-such-checkpoint.safetensors"),
        Err(nacre_model::Error::Capacity(_))
    ));

    for mut config in [Config::nacre(), Config::nacre_tiny()] {
        config.layers[config.n - 1].bypass = true;
        assert!(config.validate().is_err());
        assert!(config.tensor_table().is_err());
    }
    let mut weights = Weights::zero(Config::nacre_tiny()).unwrap();
    weights.tensor_mut("embed_tokens.weight").unwrap()[0] = 1.0;
    assert!(
        weights
            .grow_intermediate(Block::Main(1), 1_048_593)
            .is_err()
    );
    assert_eq!(weights.config(), &Config::nacre_tiny());
    assert_eq!(weights.tensor("embed_tokens.weight").unwrap()[0], 1.0);
}

#[test]
fn shape_caps_are_wire_extents_and_stride() {
    use nacre_model::GrowthAxis::{BlockWidth, KdaChannels, KdaHeads, Residual};
    let mut config = Config::nacre();
    for (owner, axis, target) in [
        (None, Residual, 12_288),
        (Some(Block::Main(0)), BlockWidth, 10_240),
        (Some(Block::Main(0)), KdaHeads, 257),
        (Some(Block::Main(0)), KdaChannels, 1088),
    ] {
        config.grow_in_place(owner, axis, target).unwrap();
    }
    let before = config.clone();
    assert!(
        config
            .grow_in_place(Some(Block::Main(0)), KdaHeads, u32::MAX as usize)
            .is_err()
    );
    assert_eq!(config, before);
    assert!(config.grow_in_place(None, Residual, 12_289).is_err());
    assert_eq!(config, before);
    assert!(Config::nacre_tiny().grown(None, Residual, 512).is_err());
}

#[test]
fn tiny_order_shapes_and_axes() {
    let config = Config::nacre_tiny();
    let table = config.tensor_table().unwrap();
    let mut expected = vec!["embed_tokens.weight".to_string()];
    let common = [
        "input_layernorm.weight",
        "post_attention_layernorm.weight",
        "hc_attn_fn",
        "hc_attn_base",
        "hc_attn_scale",
        "hc_ffn_fn",
        "hc_ffn_base",
        "hc_ffn_scale",
    ];
    let linear = [
        "q_proj.weight",
        "k_proj.weight",
        "v_proj.weight",
        "q_conv1d.weight",
        "k_conv1d.weight",
        "v_conv1d.weight",
        "f_a_proj.weight",
        "f_b_proj.weight",
        "dt_bias",
        "A_log",
        "b_proj.weight",
        "g_a_proj.weight",
        "g_b_proj.weight",
        "o_norm.weight",
        "o_proj.weight",
    ];
    let sparse = [
        "q_a_proj.weight",
        "q_a_layernorm.weight",
        "q_b_proj.weight",
        "kv_a_proj_with_mqa.weight",
        "kv_a_layernorm.weight",
        "kv_b_proj.weight",
        "o_proj.weight",
        "indexer.wq_b.weight",
        "indexer.wk.weight",
        "indexer.k_norm.weight",
        "indexer.k_norm.bias",
        "indexer.weights_proj.weight",
        "indexer.index_kpool_compress_ape",
        "indexer.index_kpool_compress_gate",
    ];
    fn add_network(list: &mut Vec<String>, prefix: &str) {
        for name in ["gate_proj.weight", "up_proj.weight", "down_proj.weight"] {
            list.push(format!("{prefix}.{name}"));
        }
    }
    fn add_moe(list: &mut Vec<String>, prefix: &str) {
        list.push(format!("{prefix}.gate.weight"));
        list.push(format!("{prefix}.gate.e_score_correction_bias"));
        add_network(list, &format!("{prefix}.shared_experts"));
        for e in 0..12 {
            add_network(list, &format!("{prefix}.experts.{e}"));
        }
    }
    for i in 0..4 {
        expected.extend(common.iter().map(|name| format!("layers.{i}.{name}")));
        let attention: &[&str] = if i == 3 { &sparse } else { &linear };
        expected.extend(
            attention
                .iter()
                .map(|name| format!("layers.{i}.self_attn.{name}")),
        );
        if i == 0 {
            add_network(&mut expected, "layers.0.mlp");
        } else {
            add_moe(&mut expected, &format!("layers.{i}.mlp"));
        }
    }
    expected.extend(
        [
            "norm.weight",
            "lm_head.weight",
            "mtp.enorm.weight",
            "mtp.hnorm.weight",
            "mtp.eh_proj.weight",
            "mtp.input_layernorm.weight",
            "mtp.post_attention_layernorm.weight",
        ]
        .map(str::to_string),
    );
    expected.extend(sparse.iter().map(|name| format!("mtp.self_attn.{name}")));
    add_moe(&mut expected, "mtp.mlp");
    expected.push("mtp.shared_head.norm.weight".to_string());
    assert_eq!(
        table.iter().map(|spec| &spec.name).collect::<Vec<_>>(),
        expected.iter().collect::<Vec<_>>()
    );
    for spec in &table {
        let name = &spec.name;
        let axes: &[usize] = if name.contains(".mlp.") {
            if name.ends_with("down_proj.weight") {
                &[1]
            } else {
                &[0]
            }
        } else {
            &[]
        };
        assert_eq!(spec.growable_axes, axes, "{name}");
        assert_eq!(
            spec.count,
            spec.shape.iter().map(|&x| x as u128).product::<u128>()
        );
    }
    let shape = |name| &table.iter().find(|spec| spec.name == name).unwrap().shape;
    assert_eq!(shape("embed_tokens.weight"), &[154880, 16]);
    assert_eq!(shape("layers.0.hc_attn_fn"), &[24, 64]);
    assert_eq!(shape("layers.0.self_attn.q_conv1d.weight"), &[16, 1, 4]);
    assert_eq!(shape("layers.0.mlp.down_proj.weight"), &[16, 48]);
    assert_eq!(shape("layers.3.self_attn.kv_b_proj.weight"), &[32, 8]);
    assert_eq!(
        shape("layers.3.self_attn.indexer.index_kpool_compress_ape"),
        &[4, 8]
    );
    assert_eq!(shape("layers.3.mlp.gate.weight"), &[12, 16]);
    assert_eq!(shape("mtp.eh_proj.weight"), &[16, 32]);
    assert_eq!(shape("mtp.mlp.experts.11.down_proj.weight"), &[16, 16]);
}

fn random_weights(mut config: Config) -> Weights {
    // Give the first MoE a hole in its slot IDs for the insertion test.
    if let FeedForward::Moe { slots, .. } = &mut config.layers[1].feed_forward {
        slots[3..].rotate_left(1);
        slots.last_mut().unwrap().id = 20;
    }
    let mut weights = Weights::zero(config).unwrap();
    let names = weights
        .table()
        .iter()
        .map(|spec| spec.name.clone())
        .collect::<Vec<_>>();
    let mut seed = 41u32;
    for name in names {
        let norm = name.ends_with("norm.weight");
        for value in weights.tensor_mut(&name).unwrap() {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            *value = ((seed >> 8) as f32 / 16_777_216.0 - 0.5) * 0.4 + if norm { 1.0 } else { 0.0 };
        }
    }
    // Exact ties in a different MoE exercise the numeric-ID selection rule.
    weights
        .tensor_mut("layers.2.mlp.gate.weight")
        .unwrap()
        .fill(0.0);
    weights
        .tensor_mut("layers.2.mlp.gate.e_score_correction_bias")
        .unwrap()
        .fill(0.0);
    weights
        .tensor_mut("layers.1.mlp.experts.4.down_proj.weight")
        .unwrap()[0] = -0.0;
    weights
}

fn assert_identical(old: &[f32], new: &[f32]) {
    assert_eq!(old.len(), new.len());
    assert!(
        old.iter()
            .zip(new)
            .all(|(&a, &b)| a.to_bits() == b.to_bits())
    );
}

#[test]
fn structural_growth_and_export_preserve_main_and_draft() {
    let mut weights = random_weights(Config::nacre_tiny());
    let tokens = [0, 1, 2, 3, 4, 5, 6]; // complete pool and incomplete tail
    let baseline = weights.forward(&tokens).unwrap();
    assert!(baseline.logits[0].iter().any(|&value| value != 0.0));
    assert!(baseline.draft_logits[0].iter().any(|&value| value != 0.0));
    let old_gate = weights.tensor("layers.1.mlp.gate.weight").unwrap().to_vec();
    let old_bias = weights
        .tensor("layers.1.mlp.gate.e_score_correction_bias")
        .unwrap()
        .to_vec();
    let old_down = weights
        .tensor("layers.1.mlp.experts.4.down_proj.weight")
        .unwrap()
        .to_vec();
    weights.allocate_slot(Block::Main(1), 3).unwrap();
    let gate = weights.tensor("layers.1.mlp.gate.weight").unwrap();
    let bias = weights
        .tensor("layers.1.mlp.gate.e_score_correction_bias")
        .unwrap();
    assert_identical(&old_gate[..3 * 16], &gate[..3 * 16]);
    assert_identical(&[0.0; 16], &gate[3 * 16..4 * 16]);
    assert_identical(&old_gate[3 * 16..], &gate[4 * 16..]);
    assert_identical(&old_bias[..3], &bias[..3]);
    assert_identical(&[0.0], &bias[3..4]);
    assert_identical(&old_bias[3..], &bias[4..]);
    assert!(
        weights
            .tensor("layers.1.mlp.experts.3.down_proj.weight")
            .unwrap()
            .iter()
            .all(|value| value.to_bits() == 0)
    );
    weights.allocate_slot(Block::Main(1), 288).unwrap();
    assert_eq!(weights.config().layers[1].feed_forward.address_space(), 576);
    if let FeedForward::Moe { slots, .. } = &weights.config().layers[1].feed_forward {
        assert!(!slots.iter().find(|slot| slot.id == 3).unwrap().enabled);
        assert!(!slots.last().unwrap().enabled);
    }
    weights.grow_intermediate(Block::Main(0), 64).unwrap();
    weights.grow_intermediate(Block::Main(1), 32).unwrap();
    weights.grow_intermediate(Block::Mtp, 32).unwrap();
    let down = weights
        .tensor("layers.1.mlp.experts.4.down_proj.weight")
        .unwrap();
    for (old, new) in old_down
        .as_chunks::<16>()
        .0
        .iter()
        .zip(down.as_chunks::<32>().0)
    {
        assert_identical(old, &new[..16]);
        assert_identical(&[0.0; 16], &new[16..]);
    }
    let old_mtp = weights.tensor("mtp.eh_proj.weight").unwrap().to_vec();
    weights.append_bypassed_layers(4).unwrap();
    assert_eq!(weights.config().n, 8);
    assert!(
        weights.config().layers[4..]
            .iter()
            .all(|layer| layer.bypass)
    );
    assert_eq!(weights.config().layers[7].attention, AttentionKind::Sparse);
    assert_identical(&old_mtp, weights.tensor("mtp.eh_proj.weight").unwrap());
    assert_eq!(
        export_name("mtp.eh_proj.weight", 8),
        "model.language_model.layers.8.eh_proj.weight"
    );
    let grown = weights.forward(&tokens).unwrap();
    assert_eq!(grown.logits, baseline.logits);
    assert_eq!(grown.draft_logits, baseline.draft_logits);
    // Check roundtrip even for negative zero and for shifted router rows.
    let local = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local");
    fs::create_dir_all(&local).unwrap();
    let file = local.join(format!("b3-roundtrip-{}.safetensors", std::process::id()));
    weights.save_safetensors(&file).unwrap();
    assert!(Weights::load_safetensors(Config::nacre_tiny(), &file).is_err());
    let restored = Weights::load_safetensors(weights.config().clone(), &file).unwrap();
    fs::remove_file(file).unwrap();
    assert_eq!(restored.table(), weights.table());
    for (old, new) in weights.tensors().iter().zip(restored.tensors()) {
        assert_identical(old, new);
    }
    let restored = restored.forward(&tokens).unwrap();
    assert_eq!(restored.logits, baseline.logits);
    assert_eq!(restored.draft_logits, baseline.draft_logits);
}

#[test]
fn causal_prefix_and_state_reset() {
    let weights = random_weights(Config::nacre_tiny());
    let short = weights.forward_hidden(&[9, 8, 7], true).unwrap();
    let long = weights.forward_hidden(&[9, 8, 7, 6, 5, 4], true).unwrap();
    assert_eq!(short.main, long.main[..3]);
    assert_eq!(short.draft, long.draft[..2]);
    let repeated = weights.forward_hidden(&[9, 8, 7], true).unwrap();
    assert_eq!(short.main, repeated.main);
    assert_eq!(short.draft, repeated.draft);
    assert!(weights.forward_hidden(&[], true).unwrap().main.is_empty());
    assert!(matches!(
        weights.forward_hidden(&[154880], true),
        Err(Error::InvalidInput(_))
    ));
}

#[test]
fn nonfinite_weights_and_intermediates_are_rejected() {
    let mut weights = Weights::zero(Config::nacre_tiny()).unwrap();
    weights.tensor_mut("norm.weight").unwrap()[0] = f32::NAN;
    assert!(matches!(
        weights.forward_hidden(&[0], false),
        Err(Error::NonFinite(_))
    ));
    weights.tensor_mut("norm.weight").unwrap()[0] = 0.0;
    weights.tensor_mut("embed_tokens.weight").unwrap()[0] = f32::MAX;
    assert!(matches!(
        weights.forward_hidden(&[0], false),
        Err(Error::NonFinite(_))
    ));
    weights.tensor_mut("embed_tokens.weight").unwrap()[0] = 0.0;
    weights.tensor_mut("layers.0.self_attn.A_log").unwrap()[0] = 1000.0;
    assert!(matches!(
        weights.forward_hidden(&[0], false),
        Err(Error::NonFinite(_))
    ));
}
