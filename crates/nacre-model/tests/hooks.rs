//! Disposable intermediate observations; no fixture may be a contribution.
use nacre_model::{ActivationValues, Config, Error, FeedForward, Weights};

fn assert_bits_equal_rows(a: &[Vec<f32>], b: &[Vec<f32>]) {
    assert_eq!(a.len(), b.len());
    for (a, b) in a.iter().zip(b) {
        assert_eq!(a.len(), b.len());
        assert!(a.iter().zip(b).all(|(x, y)| x.to_bits() == y.to_bits()));
    }
}

#[test]
fn streamed_hooks_match_unobserved_forward_and_identify_intermediates() {
    let mut config = Config::nacre_tiny();
    let FeedForward::Moe { slots, .. } = &mut config.layers[1].feed_forward else {
        unreachable!()
    };
    slots[0].enabled = false;
    slots[11].id = 900;
    let mut weights = Weights::zero(config).unwrap();
    let h = weights.config().h;
    let c = weights.config().c;
    let channels = weights.config().i;
    let tokens = [4, 5, 6, 7, 8, 9];
    // Small, nonuniform arithmetic fixture. Only the addressed vocabulary
    // rows are populated; all coefficients are finite and in their legal range.
    let names = weights
        .table()
        .iter()
        .filter(|spec| spec.name != "embed_tokens.weight" && spec.name != "lm_head.weight")
        .map(|spec| spec.name.clone())
        .collect::<Vec<_>>();
    for (n, name) in names.iter().enumerate() {
        for (i, value) in weights.tensor_mut(name).unwrap().iter_mut().enumerate() {
            *value = ((i + n) as f32 % 19.0 - 9.0) / 80.0;
        }
    }
    for name in ["embed_tokens.weight", "lm_head.weight"] {
        for (i, value) in weights.tensor_mut(name).unwrap()[..10 * h]
            .iter_mut()
            .enumerate()
        {
            *value = (i as f32 % 13.0 - 6.0) / 16.0;
        }
    }
    weights
        .tensor_mut("layers.1.mlp.gate.weight")
        .unwrap()
        .fill(0.0);
    let bias = weights
        .tensor_mut("layers.1.mlp.gate.e_score_correction_bias")
        .unwrap();
    bias.fill(0.0);
    bias[11] = 1.0;
    let plain = weights.forward(&tokens).unwrap();
    let mut main_logits = 0;
    let mut draft_logits = 0;
    let mut kda_previous = false;
    let mut kda_first_state = Vec::new();
    let mut mhc = false;
    let mut dense = false;
    let mut selected = false;
    let mut selected_tail = false;
    let mut pooled = false;
    let mut attention_probabilities = false;
    let mut routed = false;
    let mut shared = false;
    let mut draft_zero = false;
    let observed = weights
        .forward_with_hook(&tokens, |event| {
            let t = event.position;
            match event.values {
                ActivationValues::Floats(values) => {
                    assert!(values.iter().all(|v| v.is_finite()));
                    match (event.scope, event.name, event.head, t) {
                        ("layers.0.attn", "mix_matrix", None, 0) => {
                            assert_eq!(values.len(), 16);
                            mhc = true;
                        }
                        ("layers.0.self_attn", "state", Some(0), 0) => {
                            assert_eq!(values.len(), c * c);
                            assert!(values.iter().any(|&v| v != 0.0));
                            kda_first_state.extend_from_slice(values);
                        }
                        ("layers.0.self_attn", "previous_state", Some(0), 1) => {
                            assert_eq!(values, kda_first_state);
                            kda_previous = true;
                        }
                        ("layers.0.mlp", "swiglu", None, 0) => {
                            assert_eq!(values.len(), weights.config().d);
                            dense = true;
                        }
                        ("layers.1.mlp.experts.900", "router_coefficient", None, 0) => {
                            assert_eq!(values, [0.3125]);
                            routed = true;
                        }
                        ("layers.1.mlp.shared_experts", "swiglu", None, 0) => {
                            assert_eq!(values.len(), weights.config().f);
                            shared = true;
                        }
                        ("layers.3.self_attn.indexer", "pool_probabilities", None, 3) => {
                            assert_eq!(values.len(), channels * 4);
                            for channel in values.as_chunks::<4>().0 {
                                assert!((channel.iter().sum::<f32>() - 1.0).abs() < 1e-6);
                            }
                            pooled = true;
                        }
                        ("layers.3.self_attn", "attention_probabilities", Some(1), 4) => {
                            assert_eq!(values.len(), 5);
                            assert!((values.iter().sum::<f32>() - 1.0).abs() < 1e-6);
                            attention_probabilities = true;
                        }
                        ("mtp", "embedding", None, 0) => {
                            assert_eq!(values.len(), h);
                            assert!(values.iter().all(|v| v.to_bits() == 0));
                            draft_zero = true;
                        }
                        ("mtp", "main_hidden", None, 0) => assert_eq!(values, plain.hidden.main[0]),
                        ("main", "hidden", None, t) => assert_eq!(values, plain.hidden.main[t]),
                        ("mtp", "hidden", None, t) => assert_eq!(values, plain.hidden.draft[t]),
                        ("main", "logits", None, t) => {
                            assert_eq!(values, plain.logits[t]);
                            main_logits += 1;
                        }
                        ("mtp", "logits", None, t) => {
                            assert_eq!(values, plain.draft_logits[t]);
                            draft_logits += 1;
                        }
                        _ => {}
                    }
                }
                ActivationValues::Indices(values) => match (event.scope, event.name, t) {
                    ("layers.1.mlp", "router_selected_ids", 0) => {
                        assert_eq!(values, [1, 2, 3, 4, 5, 6, 7, 900]);
                        selected = true;
                    }
                    ("layers.3.self_attn.indexer", "selected_positions", 4) => {
                        assert_eq!(values, [0, 1, 2, 3, 4]);
                        selected_tail = true;
                    }
                    _ => {}
                },
            }
            Ok(())
        })
        .unwrap();
    assert!(
        mhc && kda_previous
            && dense
            && selected
            && selected_tail
            && pooled
            && attention_probabilities
            && routed
            && shared
            && draft_zero
    );
    assert_eq!(main_logits, tokens.len());
    assert_eq!(draft_logits, tokens.len() - 1);
    assert_bits_equal_rows(&plain.hidden.main, &observed.hidden.main);
    assert_bits_equal_rows(&plain.hidden.draft, &observed.hidden.draft);
    assert_bits_equal_rows(&plain.logits, &observed.logits);
    assert_bits_equal_rows(&plain.draft_logits, &observed.draft_logits);
    let row = weights.logits_for_with_hook(&observed.hidden.draft[0], 0, true, |event| {
        assert_eq!((event.scope, event.name, event.position), ("mtp", "logits", 0));
        assert!(matches!(event.values, ActivationValues::Floats(values) if values == plain.draft_logits[0]));
        Ok(())
    }).unwrap();
    assert_eq!(row, plain.draft_logits[0]);
}

#[test]
fn abort_empty_no_draft_and_bypass() {
    let mut weights = Weights::zero(Config::nacre_tiny()).unwrap();
    weights.append_bypassed_layers(1).unwrap();
    let empty = weights
        .forward_hidden_with_hook(&[], true, |_| panic!("empty sequence event"))
        .unwrap();
    assert!(empty.main.is_empty() && empty.draft.is_empty());
    let mut seen = 0;
    let error = weights
        .forward_hidden_with_hook(&[1, 2], true, |_| {
            seen += 1;
            Err(Error::Capacity("fixture capture budget"))
        })
        .unwrap_err();
    assert!(matches!(error, Error::Capacity("fixture capture budget")));
    assert_eq!(seen, 1);
    let mut bypasses = 0;
    let captured = weights
        .forward_hidden_with_hook(&[1, 2], false, |event| {
            assert!(!event.scope.starts_with("mtp"));
            if event.scope.starts_with("layers.4") {
                assert_eq!(event.name, "bypassed_streams");
                bypasses += 1;
            }
            Ok(())
        })
        .unwrap();
    assert!(captured.draft.is_empty());
    assert_eq!(bypasses, 2);
    assert_bits_equal_rows(
        &captured.main,
        &weights.forward_hidden(&[1, 2], false).unwrap().main,
    );
}
