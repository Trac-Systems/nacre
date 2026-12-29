use std::{
    hint::black_box,
    time::{Duration, Instant},
};

use nacre_model::{AttentionKind, AttentionShape, Config, FeedForward};
use nacre_scorer::{
    GroupProjector, Projector, QuantizedWeights, SaturationCounter, Scorer, V,
    forward::{ForwardPhase, StageCounters},
    jobs::token_loss,
    kda,
    nonlinear::{
        prepare_activation_exp_cache, prepare_activation_sigmoid_cache, rms_divisor, softmax,
    },
    rn, sat, sparse,
    weights::{DOT_DIVISOR, quantize_activations},
};
use serde_json::{Value, json};

use crate::{Random, Result, digest, measure};

pub(crate) fn stage_counters(
    config: &Config,
    counters: &StageCounters,
    span: Duration,
    basis: &str,
) -> Value {
    let mut mixing = Duration::ZERO;
    let mut kda = Duration::ZERO;
    let mut attention = Duration::ZERO;
    let mut dense = Duration::ZERO;
    let mut routed = Duration::ZERO;
    let layers: Vec<_> = counters
        .layers
        .iter()
        .zip(&config.layers)
        .enumerate()
        .map(|(index, (times, layer))| {
            mixing += times.mixing;
            match layer.attention {
                AttentionKind::Linear => kda += times.attention,
                AttentionKind::Sparse => attention += times.attention,
            }
            let feed_forward_kind = match layer.feed_forward {
                FeedForward::Dense { .. } => {
                    dense += times.feed_forward;
                    "dense"
                }
                FeedForward::Moe { .. } => {
                    routed += times.feed_forward;
                    "routed"
                }
            };
            json!({
                "layer": index, "bypass": layer.bypass,
                "attention_kind": format!("{:?}", layer.attention),
                "feed_forward_kind": feed_forward_kind,
                "mixing_seconds": times.mixing.as_secs_f64(),
                "attention_seconds": times.attention.as_secs_f64(),
                "feed_forward_seconds": times.feed_forward.as_secs_f64(),
                "route_histogram": times.routes,
            })
        })
        .collect();
    let measured = mixing + kda + attention + dense + routed + counters.head + counters.loss;
    // Per-layer detail is already included in the stage totals.
    json!({
        "time_basis": basis,
        "elapsed_seconds": span.as_secs_f64(),
        "seconds": {
            "mixing": mixing.as_secs_f64(), "kda": kda.as_secs_f64(),
            "sparse_attention": attention.as_secs_f64(), "dense_feed_forward": dense.as_secs_f64(),
            "routed_feed_forward": routed.as_secs_f64(), "head": counters.head.as_secs_f64(),
            "softmax_loss": counters.loss.as_secs_f64(), "other": (span - measured).as_secs_f64(),
        },
        "layers": layers,
        "cpu_fallbacks": {
            "embeddings": counters.fallbacks.embeddings, "projections": counters.fallbacks.projections,
            "batches": counters.fallbacks.batches, "batch_rows": counters.fallbacks.batch_rows,
        },
    })
}

pub fn warm_sequence(scorer: &Scorer, collect_stages: bool) -> Result<()> {
    let config = scorer.config();
    let item = crate::sequences(1, config.t.min(251)).remove(0);
    let targets = item.ids.len() - 1;
    let mut inputs = Vec::new();
    let (reference, _) = measure("profile_warm_sequence", || {
        let mut session = scorer.session()?;
        let mut times = vec![[Duration::ZERO; 3]; config.n];
        let mut hidden_time = Duration::ZERO;
        let mut head_time = Duration::ZERO;
        let mut loss_time = Duration::ZERO;
        let mut losses = Vec::with_capacity(targets);
        for pair in item.ids.windows(2) {
            let start = Instant::now();
            let hidden = session.push_hidden_profiled(pair[0], |layer, phase, elapsed| {
                let index = match phase {
                    ForwardPhase::Mixing => 0,
                    ForwardPhase::Attention => 1,
                    ForwardPhase::FeedForward => 2,
                };
                times[layer][index] += elapsed;
            })?;
            hidden_time += start.elapsed();
            let start = Instant::now();
            let logits = session.logits_for(&hidden)?;
            head_time += start.elapsed();
            let start = Instant::now();
            losses.push(token_loss(&logits, pair[1])?);
            loss_time += start.elapsed();
            inputs.push(hidden);
        }
        let layers = times
            .into_iter()
            .zip(&config.layers)
            .enumerate()
            .map(|(index, (times, layer))| {
                let [mixing, attention, feed_forward] = times.map(|t| t.as_secs_f64());
                json!({
                    "layer": index, "attention_kind": format!("{:?}", layer.attention),
                    "feed_forward_kind": match layer.feed_forward {
                        nacre_model::FeedForward::Dense { .. } => "dense",
                        nacre_model::FeedForward::Moe { .. } => "experts",
                    },
                    "mixing_seconds": mixing, "attention_seconds": attention,
                    "feed_forward_seconds": feed_forward,
                })
            })
            .collect::<Vec<_>>();
        let summed_loss = losses.iter().sum::<u64>();
        let token_loss_digest = digest(losses.iter().copied());
        Ok((
            losses,
            json!({
                "targets": targets, "layers": layers, "hidden_seconds": hidden_time.as_secs_f64(),
                "vocabulary_seconds": head_time.as_secs_f64(), "loss_seconds": loss_time.as_secs_f64(),
                "loss": summed_loss, "token_loss_digest": token_loss_digest,
            }),
        ))
    })?;
    measure("profile_warm_prefill", || {
        let start = collect_stages.then(Instant::now);
        let item = std::slice::from_ref(&item);
        let (scores, counters) = if collect_stages {
            let (scores, counters) = scorer.score_prefill_profiled(item, 32)?;
            (scores, Some(counters))
        } else {
            (scorer.score_prefill(item, 32)?, None)
        };
        let loss = scores[0].loss;
        if loss != reference.iter().sum::<u64>() {
            return Err("warm prefill differs from the profiled scalar sequence".into());
        }
        let mut result = json!({"targets": targets, "loss": loss, "digest": digest([0, loss])});
        if let Some((counters, start)) = counters.zip(start) {
            result["stage_counters"] =
                stage_counters(config, &counters, start.elapsed(), "pass_wall");
        }
        Ok(((), result))
    })?;
    let head = scorer.quantized_weights().matrix("lm_head.weight")?;
    let batch = inputs.iter().take(8).map(Vec::as_slice).collect::<Vec<_>>();
    let (outputs, _) = measure("profile_vocabulary_batch", || {
        let outputs = scorer.projector().project_batch(head, &batch)?;
        Ok((outputs, json!({"targets": batch.len()})))
    })?;
    for (row, (output, &loss)) in outputs.iter().zip(&reference).enumerate() {
        if token_loss(&output.values, item.ids[row + 1])? != loss {
            return Err("vocabulary batch differs from the profiled scalar sequence".into());
        }
    }
    crate::emit(&json!({
        "stage": "profile_vocabulary_batch_digest",
        "logits_digest": digest(outputs.iter().flat_map(|out| out.values.iter().map(|&x| x as u64))),
    }))
}

pub fn run(weights: &QuantizedWeights, iterations: usize) -> Result<()> {
    measure("profile_exp_cache_build", || {
        let entries = prepare_activation_exp_cache();
        Ok((
            (),
            json!({"entries": entries, "bytes": entries * size_of::<u32>()}),
        ))
    })?;
    measure("profile_sigmoid_cache_build", || {
        let entries = prepare_activation_sigmoid_cache();
        Ok((
            (),
            json!({"entries": entries, "bytes": entries * size_of::<u32>()}),
        ))
    })?;
    let config = weights.config();
    let mut rng = Random::new(1);
    let matrix = weights.matrix("lm_head.weight")?;
    let width = matrix.group_width();
    let input: Vec<_> = (0..matrix.columns).map(|_| rng.activation()).collect();
    let (a, m) = quantize_activations(&input, width)?;
    let (sums, _) = measure("profile_exact_group_products", || {
        let mut sums = vec![0i128; matrix.rows];
        for _ in 0..iterations {
            for (row, sum) in sums.iter_mut().enumerate() {
                let mut groups = a.chunks_exact(width).zip(&m);
                let mut result = 0i128;
                for segment in matrix.row_segments(row)? {
                    for (codes, &scale) in segment.codes.chunks_exact(width).zip(segment.scales) {
                        let (input, &magnitude) =
                            groups.next().ok_or("projection group mismatch")?;
                        let dot: i32 = codes
                            .iter()
                            .zip(input)
                            .map(|(&w, &a)| i32::from(w) * i32::from(a))
                            .sum();
                        result += i128::from(dot) * i128::from(scale) * i128::from(magnitude);
                    }
                }
                *sum = result;
            }
            black_box(&sums);
        }
        Ok((
            sums,
            json!({"backend": "public CPU primitive composition", "tensor": matrix.name,
            "iterations": iterations, "groups_per_iteration": matrix.rows * matrix.columns / width}),
        ))
    })?;
    let (logits, _) = measure("profile_output_division", || {
        let mut logits = Vec::new();
        for _ in 0..iterations {
            logits = sums
                .iter()
                .map(|&sum| Ok(sat(rn(sum, DOT_DIVISOR)?)))
                .collect::<nacre_scorer::Result<Vec<_>>>()?;
            black_box(&logits);
        }
        let hash = digest(logits.iter().map(|&v| v as u64));
        Ok((
            logits,
            json!({"backend": "CPU", "iterations": iterations,
            "divisions_per_iteration": matrix.rows, "logits_digest": hash}),
        ))
    })?;
    if GroupProjector.project(matrix, &input)?.values != logits {
        return Err("isolated projection split differs from GroupProjector".into());
    }
    let AttentionShape::Linear { c, .. } = config.layers[0].shape else {
        return Err("first block is not linear".into());
    };
    let steps = 250 * iterations;
    let q: Vec<_> = (0..c).map(|_| rng.activation()).collect();
    let k: Vec<_> = (0..c).map(|_| rng.activation()).collect();
    let v: Vec<_> = (0..c).map(|_| rng.activation()).collect();
    let (decays, _) = measure("profile_kda_decay", || {
        let mut decays = Vec::new();
        for _ in 0..iterations {
            decays = (0..250)
                .map(|i| kda::decays((i % 63) - 31, black_box(&k)))
                .collect::<nacre_scorer::Result<Vec<_>>>()?;
            black_box(&decays);
        }
        Ok((
            decays,
            json!({"backend": "CPU", "steps": steps, "channels": c}),
        ))
    })?;
    let normalized = kda::normalize_scaled(&q, &k, config.c)?;
    measure("profile_kda_state", || {
        let mut state = kda::HeadState::new(c)?;
        let mut saturation = SaturationCounter::default();
        for decay in decays.iter().cycle().take(steps) {
            black_box(state.step(&normalized, &v, decay, 1 << 29, &mut saturation)?);
        }
        Ok((
            (),
            json!({"backend": "CPU", "steps": steps, "channels": c,
            "digest": digest(state.cells().iter().map(|&cell| cell as u64))}),
        ))
    })?;
    let norm_input: Vec<_> = (0..config.h).map(|_| rng.activation()).collect();
    let gain: Vec<_> = (0..config.h).map(|_| rng.activation()).collect();
    // Public RMS divisor uses d = len. Production's denominator holds d
    // fixed at the initial H even when the layer widens, so compose it for 10B.
    let denominator = if config.h == config.initial_h() {
        rms_divisor(&norm_input)?
    } else {
        let sum: i128 = norm_input.iter().map(|&x| i128::from(x).pow(2)).sum();
        nacre_scorer::ceilroot(u128::try_from(rn(sum, config.initial_h() as u128)?)? + 42950)
    };
    measure("profile_rms_component_division", || {
        for _ in 0..steps {
            let input = black_box(&norm_input);
            for (&x, &w) in input.iter().zip(&gain) {
                black_box(sat(rn(i128::from(x) * i128::from(w), denominator)?));
            }
        }
        Ok((
            (),
            json!({"backend": "CPU", "steps": steps, "components": config.h}),
        ))
    })?;
    let mass_input: Vec<_> = (0..V).map(|_| rng.activation()).collect();
    let (masses, _) = measure("profile_softmax_masses", || {
        let mut masses = softmax(&mass_input)?;
        for _ in 1..iterations {
            masses = softmax(black_box(&mass_input))?;
        }
        Ok((
            masses,
            json!({"backend": "CPU", "iterations": iterations, "components": V}),
        ))
    })?;
    measure("profile_softmax_component_division", || {
        for _ in 0..iterations {
            black_box(masses.rounded()?);
        }
        Ok((
            (),
            json!({"backend": "CPU", "iterations": iterations, "components": V}),
        ))
    })?;
    let pool_inputs: Vec<_> = (0..sparse::MAX_ATTENDED)
        .map(|_| rng.activation())
        .collect();
    let pool_masses = softmax(&pool_inputs)?;
    measure("profile_softmax_weighted_mean", || {
        let mut saturation = SaturationCounter::default();
        for _ in 0..steps {
            black_box(pool_masses.weighted_mean(black_box(&pool_inputs), &mut saturation)?);
        }
        Ok((
            (),
            json!({"backend": "CPU", "iterations": steps, "components_per_mean": pool_inputs.len()}),
        ))
    })?;
    Ok(())
}

/// Measure a real scan and exact selection on each distinct sparse layer
/// shape at the final visible length, independently of long-context latency.
pub fn indexing(config: &Config, length: usize) -> Result<()> {
    let mut dimensions = std::collections::BTreeMap::new();
    for layer in config.layers.iter().filter(|layer| !layer.bypass) {
        if let AttentionShape::Sparse { j, i, .. } = layer.shape {
            *dimensions.entry((j, i)).or_insert(0usize) += 1;
        }
    }
    for ((j, i), layers) in dimensions {
        let mut rng = Random::new(2);
        let keys: Vec<i32> = (0..length / 4 * i).map(|_| rng.activation()).collect();
        let query: Vec<_> = (0..j * i).map(|_| rng.activation()).collect();
        let projected: Vec<_> = (0..j).map(|_| rng.activation()).collect();
        let mut saturation = SaturationCounter::default();
        let weights = sparse::index_weights_scaled(&projected, config.j, &mut saturation)?;
        let (scores, _) = measure("long_index_scan", || {
            let scores = keys
                .chunks_exact(i)
                .map(|key| {
                    sparse::pool_score_scaled(&query, key, &weights, config.i, &mut saturation)
                })
                .collect::<nacre_scorer::Result<Vec<_>>>()?;
            Ok((
                scores,
                json!({"visible": length, "backend": "CPU", "layers_with_shape": layers,
                "heads": j, "channels": i, "candidate_pools": length / 4, "pool_key_bytes": keys.len() * 4}),
            ))
        })?;
        measure("long_index_selection", || {
            let result = sparse::select_pools(&scores, length)?;
            Ok((
                (),
                json!({"visible": length, "backend": "CPU", "selected_pools": result.pools.len(),
                "attended_positions": result.positions.len(), "digest": digest(result.pools.into_iter().map(|id| id as u64))}),
            ))
        })?;
    }
    Ok(())
}
