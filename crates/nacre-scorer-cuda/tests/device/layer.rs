//! Replay every learned matrix of one initial-profile layer.
//! Each row is an independent ready activation. Attention inputs are a
//! deterministic projection fixture. FF inputs follow the gate/up/SwiGLU
//! chain, and the CPU router supplies stable per-expert ready-row buckets.
//! The same packed tensors and output buffers stay resident across runs.
use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

use nacre_model::{Config, FeedForward, TensorSpec};
use nacre_scorer::{
    GroupProjector, ProjectionOutput, Projector, QuantizedMatrix, SaturationCounter,
};
use nacre_scorer_cuda::benchmark::{
    KernelMode, KernelPath, LayerPayload, LayerProjection, MAX_LAYER_DEVICE_BYTES,
    ResidentLayerBenchmark, ResidentTiming, TransferCounts,
};
use nacre_store::Geometry;

use super::next;
use super::timing::{
    check_outputs, device_json, digest, issued_ops, json_string, logical_weight_passes,
    resource_json, stage_json, transfer_json,
};

struct ReplayProjection {
    matrix: QuantizedMatrix,
    inputs: Arc<[Vec<i32>]>,
    expected: Vec<ProjectionOutput>,
    digest: u64,
}

fn projection_specs(config: &Config, layer: usize) -> Vec<TensorSpec> {
    let prefix = format!("layers.{layer}.");
    let mut specs: Vec<_> = config
        .tensor_table()
        .unwrap()
        .into_iter()
        .filter(|spec| {
            spec.name.starts_with(&prefix)
                && spec.shape.len() == 2
                && !spec.name.ends_with("index_kpool_compress_ape")
        })
        .collect();
    // The two mixing matrices bracket the attention. Preserve the table's
    // order within attention and FF, including numeric expert slot order.
    specs.sort_by_key(|spec| {
        if spec.name.ends_with("hc_attn_fn") {
            0
        } else if spec.name.contains(".self_attn.") {
            1
        } else if spec.name.ends_with("hc_ffn_fn") {
            2
        } else {
            3
        }
    });
    specs
}

fn inputs(state: &mut u32, rows: usize, columns: usize) -> Vec<Vec<i32>> {
    (0..rows)
        .map(|_| (0..columns).map(|_| next(state) as i32 % 65_536).collect())
        .collect()
}

fn expert_slot(config: &Config, layer: usize, name: &str) -> Option<usize> {
    let (_, suffix) = name.split_once(".mlp.experts.")?;
    let id: u32 = suffix.split_once('.').unwrap().0.parse().unwrap();
    let FeedForward::Moe { slots, .. } = &config.layers[layer].feed_forward else {
        unreachable!("expert in dense layer")
    };
    Some(slots.iter().position(|slot| slot.id == id).unwrap())
}

// Equal-sized initial experts each have the same weight and per-row
// input/output payload. A balanced assignment gives the exact aggregate
// allocation size for any eight-winner routing distribution.
fn planned_ready_rows(config: &Config, layer: usize, name: &str, targets: usize) -> Vec<usize> {
    if let Some(slot) = expert_slot(config, layer, name) {
        let FeedForward::Moe { slots, .. } = &config.layers[layer].feed_forward else {
            unreachable!()
        };
        return (0..targets)
            .filter(|&token| {
                (slot + slots.len() - token % slots.len()) % slots.len()
                    < nacre_scorer::routing::WINNERS
            })
            .collect();
    }
    (0..targets).collect()
}

fn route_buckets(
    slots: &[nacre_model::ExpertSlot],
    router: &[ProjectionOutput],
) -> Vec<Vec<usize>> {
    let mut buckets = vec![Vec::new(); slots.len()];
    let correction_bias = vec![0; slots.len()];
    for (token, logits) in router.iter().enumerate() {
        for choice in nacre_scorer::routing::route(&logits.values, &correction_bias, slots).unwrap()
        {
            buckets[choice.row].push(token);
        }
    }
    buckets
}

fn uses_attention_x(name: &str) -> bool {
    name.split_once(".self_attn.").is_some_and(|(_, suffix)| {
        matches!(
            suffix,
            "q_proj.weight"
                | "k_proj.weight"
                | "v_proj.weight"
                | "f_a_proj.weight"
                | "b_proj.weight"
                | "g_a_proj.weight"
                | "q_a_proj.weight"
                | "kv_a_proj_with_mqa.weight"
                | "indexer.wk.weight"
                | "indexer.weights_proj.weight"
                | "indexer.index_kpool_compress_gate"
        )
    })
}

// Size the initial-profile fixture before allocating raw weights, host
// inputs or the CPU reference. prepare also checks the actual view layouts
// and their complete resident device payload before opening CUDA.
fn planned_payload(config: &Config, layer: usize, targets: usize) -> LayerPayload {
    let mut payload = LayerPayload::default();
    let mut shared_inputs = HashSet::new();
    for spec in projection_specs(config, layer) {
        let [rows, columns] = spec.shape[..] else {
            unreachable!()
        };
        let width = if spec.name.ends_with("down_proj.weight") {
            16
        } else {
            columns.min(64)
        };
        let packed_row = columns / width * (width.div_ceil(4) + 1) * 4;
        let tokens = planned_ready_rows(config, layer, &spec.name, targets).len();
        payload.weight_bytes += rows * packed_row;
        let input_key = if uses_attention_x(&spec.name) {
            "attention".to_owned()
        } else if spec.name.contains(".mlp.") && !spec.name.ends_with("down_proj.weight") {
            expert_slot(config, layer, &spec.name).map_or_else(
                || "feed_forward".to_owned(),
                |slot| format!("expert:{slot}"),
            )
        } else {
            spec.name.clone()
        };
        if shared_inputs.insert(input_key) {
            payload.input_bytes += tokens * packed_row;
        }
        payload.output_bytes += rows * tokens * 5;
    }
    payload
}

fn make_replay(config: &Config, layer: usize, targets: usize) -> Vec<ReplayProjection> {
    assert!(!config.layers[layer].bypass);
    let mut state = 0x5ca1_ab1e;
    let ff_inputs: Arc<[Vec<i32>]> = inputs(&mut state, targets, config.h).into();
    let attention_x: Arc<[Vec<i32>]> = inputs(&mut state, targets, config.h).into();
    let mut replay: Vec<ReplayProjection> = Vec::new();
    let all_targets: Vec<_> = (0..targets).collect();
    let mut buckets = Vec::new();
    let mut expert_inputs: Vec<Arc<[Vec<i32>]>> = Vec::new();
    for spec in projection_specs(config, layer) {
        let [rows, columns] = spec.shape[..] else {
            unreachable!()
        };
        let target_rows = if let Some(slot) = expert_slot(config, layer, &spec.name) {
            &buckets[slot]
        } else {
            &all_targets
        };
        let input_rows: Arc<[Vec<i32>]> =
            if let Some(network) = spec.name.strip_suffix("down_proj.weight") {
                let gate = &replay[replay.len() - 2];
                let up = &replay[replay.len() - 1];
                assert_eq!(
                    gate.matrix.view().name,
                    format!("{network}gate_proj.weight")
                );
                assert_eq!(up.matrix.view().name, format!("{network}up_proj.weight"));
                assert_eq!(gate.expected.len(), target_rows.len());
                assert_eq!(up.expected.len(), target_rows.len());
                gate.expected
                    .iter()
                    .zip(&up.expected)
                    .map(|(gate, up)| {
                        nacre_scorer::routing::swiglu(
                            &gate.values,
                            &up.values,
                            &mut SaturationCounter::default(),
                        )
                        .unwrap()
                    })
                    .collect::<Vec<_>>()
                    .into()
            } else if spec.name.contains(".mlp.") {
                if let Some(slot) = expert_slot(config, layer, &spec.name) {
                    expert_inputs[slot].clone()
                } else {
                    ff_inputs.clone()
                }
            } else if uses_attention_x(&spec.name) {
                attention_x.clone()
            } else {
                inputs(&mut state, target_rows.len(), columns).into()
            };
        let weights: Vec<_> = (0..rows * columns)
            .map(|_| f32::from_bits(0x3e00_0000 | (next(&mut state) & 0x807f_ffff)))
            .collect();
        let matrix = QuantizedMatrix::with_profile(
            config.profile,
            &spec.name,
            Geometry::linear(&[rows, columns]).unwrap(),
            &weights,
        )
        .unwrap();
        drop(weights);
        let refs: Vec<_> = input_rows.iter().map(Vec::as_slice).collect();
        let expected = GroupProjector.project_batch(matrix.view(), &refs).unwrap();
        if spec.name.ends_with(".mlp.gate.weight") {
            let FeedForward::Moe { slots, .. } = &config.layers[layer].feed_forward else {
                unreachable!("router in dense layer")
            };
            buckets = route_buckets(slots, &expected);
            expert_inputs = buckets
                .iter()
                .map(|bucket| {
                    bucket
                        .iter()
                        .map(|&row| ff_inputs[row].clone())
                        .collect::<Vec<_>>()
                        .into()
                })
                .collect();
        }
        let digest = digest(&expected);
        replay.push(ReplayProjection {
            matrix,
            inputs: input_rows,
            expected,
            digest,
        });
    }
    replay
}

fn requests(replay: &[ReplayProjection]) -> Vec<LayerProjection<'_>> {
    replay
        .iter()
        .map(|work| LayerProjection {
            weights: work.matrix.view(),
            inputs: &work.inputs,
        })
        .collect()
}

fn check_layer(outputs: &[Vec<ProjectionOutput>], replay: &[ReplayProjection]) -> u64 {
    assert_eq!(outputs.len(), replay.len());
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for (actual, work) in outputs.iter().zip(replay) {
        let digest = check_outputs(actual, &work.expected, work.digest);
        for byte in digest.to_le_bytes() {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
    hash
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Traffic {
    weight_bytes: u64,
    input_bytes: u64,
    output_bytes: u64,
    useful_ops: u64,
    issued_ops: u64,
    terms: u64,
}

fn traffic(replay: &[ReplayProjection], timing: &ResidentTiming, limit: usize) -> Traffic {
    let mut traffic = Traffic::default();
    let mut consumed = vec![0; replay.len()];
    for launch in &timing.launches {
        let work = &replay[launch.projection];
        let view = work.matrix.view();
        let rows = view.rows as u64;
        let columns = view.columns as u64;
        let width = view.group_width() as u64;
        let packed_row = columns / width * (width.div_ceil(4) + 1) * 4;
        let tokens = launch.tokens as u64;
        assert!((1..=limit).contains(&launch.tokens));
        consumed[launch.projection] += launch.tokens;
        let weight_passes = logical_weight_passes(
            launch.tokens,
            launch.path,
            launch.resources.threads_per_block,
        ) as u64;
        let input_passes = if launch.path == KernelPath::Dp4a {
            rows
        } else {
            rows.div_ceil(16)
        };
        traffic.weight_bytes += packed_row * rows * weight_passes;
        traffic.input_bytes += packed_row * tokens * input_passes;
        traffic.output_bytes += rows * tokens * 5;
        traffic.useful_ops += 2 * rows * columns * tokens;
        traffic.issued_ops += issued_ops(rows, columns, width, tokens, launch.path);
        traffic.terms += rows * columns / width * tokens;
    }
    assert_eq!(
        consumed,
        replay.iter().map(|w| w.inputs.len()).collect::<Vec<_>>()
    );
    assert_eq!(
        timing.launches.len(),
        replay
            .iter()
            .map(|w| w.inputs.len().div_ceil(limit))
            .sum::<usize>()
    );
    traffic
}

#[test]
fn layer_replay_fixture_and_routes() {
    let config = Config::nacre();
    for targets in [32, 64, 128, 256, 512] {
        for layer in [0, 3] {
            let payload = planned_payload(&config, layer, targets);
            assert!(payload.total_bytes() <= MAX_LAYER_DEVICE_BYTES);
            println!(
                "layer={layer} targets={targets} projections={} planned_weight_bytes={} planned_input_bytes={} planned_output_bytes={} planned_total_device_bytes={}",
                projection_specs(&config, layer).len(),
                payload.weight_bytes,
                payload.input_bytes,
                payload.output_bytes,
                payload.total_bytes(),
            );
        }
        let specs = projection_specs(&config, 3);
        let gate_specs: Vec<_> = specs
            .iter()
            .filter(|spec| {
                spec.name.contains(".mlp.experts.") && spec.name.ends_with("gate_proj.weight")
            })
            .collect();
        assert_eq!(gate_specs.len(), 32);
        let mut counts = vec![0; targets];
        for spec in gate_specs {
            let bucket = planned_ready_rows(&config, 3, &spec.name, targets);
            assert_eq!(bucket.len(), targets / 4);
            assert!(bucket.windows(2).all(|pair| pair[0] < pair[1]));
            for token in bucket {
                counts[token] += 1;
            }
        }
        assert!(counts.into_iter().all(|count| count == 8));
    }
    // Exercise the real CPU packer/oracle input geometry and SwiGLU
    // dependency without requiring a CUDA device or full-size weights.
    let tiny = Config::nacre_tiny();
    for layer in [0, 3] {
        let replay = make_replay(&tiny, layer, 33);
        assert_eq!(
            ResidentLayerBenchmark::plan(&requests(&replay), MAX_LAYER_DEVICE_BYTES).unwrap(),
            planned_payload(&tiny, layer, 33),
        );
        assert_eq!(replay.len(), projection_specs(&tiny, layer).len());
        for work in &replay {
            assert_eq!(work.inputs.len(), work.expected.len());
            assert_eq!(work.digest, digest(&work.expected));
        }
        if let FeedForward::Moe { slots, .. } = &tiny.layers[layer].feed_forward {
            let gate = replay
                .iter()
                .find(|work| work.matrix.view().name.ends_with(".mlp.gate.weight"))
                .unwrap();
            let buckets = route_buckets(slots, &gate.expected);
            let mut rows = vec![0; 33];
            for bucket in &buckets {
                assert!(bucket.windows(2).all(|pair| pair[0] < pair[1]));
                for &token in bucket {
                    rows[token] += 1;
                }
            }
            assert!(
                rows.into_iter()
                    .all(|count| count == nacre_scorer::routing::WINNERS)
            );
            for work in &replay {
                if let Some(slot) = expert_slot(&tiny, layer, work.matrix.view().name) {
                    assert_eq!(work.inputs.len(), buckets[slot].len());
                }
            }
        }
    }
}

#[test]
#[ignore = "needs a CUDA device"]
fn resident_layer_equality() {
    if !super::cuda_device_or_skip("resident_layer_equality") {
        return;
    }
    let tiny = Config::nacre_tiny();
    for layer in [0, 3] {
        let mut replay = make_replay(&tiny, layer, 129);
        // Explicitly check a resident but inactive matrix as well as the
        // actual routed subsets, including output ordering after it.
        let idle = QuantizedMatrix::new(
            "idle.down_proj.weight",
            Geometry::linear(&[17, 48]).unwrap(),
            &[0.5; 17 * 48],
        )
        .unwrap();
        replay.insert(
            1,
            ReplayProjection {
                matrix: idle,
                inputs: Vec::new().into(),
                expected: Vec::new(),
                digest: digest(&[]),
            },
        );
        let (mut gpu, setup) =
            ResidentLayerBenchmark::prepare(0, &requests(&replay), MAX_LAYER_DEVICE_BYTES).unwrap();
        assert!(setup.device.compute_capability.0 >= 8);
        for limit in [64, 129, 1, 128, 512] {
            let (outputs, timing) = gpu.run(limit, KernelMode::Auto).unwrap();
            let measured = traffic(&replay, &timing, limit);
            assert_eq!(measured.output_bytes, setup.payload.output_bytes as u64);
            check_layer(&outputs, &replay);
        }
    }
    // Exercise the packed shared kernel with nonzero input/output slice
    // offsets on a pair of views sharing an uploaded activation slab.
    // Tiny layer matrices often dispatch the narrower direct kernels.
    let rows = 2049;
    let columns = 512;
    let mut state = 0x7d4a_c093;
    let inputs = inputs(&mut state, 129, columns);
    let weights: Vec<_> = (0..rows * columns)
        .map(|_| f32::from_bits(0x3e00_0000 | (next(&mut state) & 0x807f_ffff)))
        .collect();
    let matrix = QuantizedMatrix::new(
        "resident.down_proj.weight",
        Geometry::linear(&[rows, columns]).unwrap(),
        &weights,
    )
    .unwrap();
    let view = matrix.view();
    let mut subview = view;
    subview.first_row = 1;
    subview.rows -= 1;
    let refs: Vec<_> = inputs.iter().map(Vec::as_slice).collect();
    let expected = [
        GroupProjector.project_batch(view, &refs).unwrap(),
        GroupProjector.project_batch(subview, &refs).unwrap(),
    ];
    let (mut gpu, setup) = ResidentLayerBenchmark::prepare(
        0,
        &[
            LayerProjection {
                weights: view,
                inputs: &inputs,
            },
            LayerProjection {
                weights: subview,
                inputs: &inputs,
            },
        ],
        MAX_LAYER_DEVICE_BYTES,
    )
    .unwrap();
    assert_eq!(setup.payload.input_bytes, inputs.len() * columns / 16 * 20);
    for limit in [64, 129, 17] {
        let (actual, timing) = gpu.run(limit, KernelMode::Auto).unwrap();
        assert_eq!(actual, expected);
        assert_eq!(timing.launches.len(), 2 * inputs.len().div_ceil(limit));
        for launch in timing.launches {
            assert_eq!(
                launch.path,
                if launch.tokens > 8 {
                    KernelPath::Mma16Packed
                } else {
                    KernelPath::Dp4a
                }
            );
        }
    }
    println!(
        r#"
{{"test":"resident_layer_equality","passed":true}}"#
    );
}

#[test]
#[ignore = "needs a CUDA device"]
fn time_resident_layer() {
    if !super::cuda_device_or_skip("time_resident_layer") {
        return;
    }
    let config = Config::nacre();
    let layer = std::env::var("NACRE_CUDA_LAYER_INDEX").map_or(0, |v| v.parse::<usize>().unwrap());
    assert!(
        matches!(layer, 0 | 3),
        "choose dense linear (0) or sparse MoE (3)"
    );
    let targets =
        std::env::var("NACRE_CUDA_LAYER_TARGETS").map_or(128, |v| v.parse::<usize>().unwrap());
    assert!(matches!(targets, 32 | 64 | 128 | 256 | 512));
    let limits = if let Ok(value) = std::env::var("NACRE_CUDA_LAYER_LIMIT") {
        let limit = value.parse::<usize>().unwrap();
        assert!((1..=512).contains(&limit));
        vec![limit]
    } else if targets <= 64 {
        vec![64]
    } else {
        vec![64, targets]
    };
    let mode = match std::env::var("NACRE_CUDA_LAYER_MODE").as_deref() {
        Err(_) | Ok("auto") => KernelMode::Auto,
        Ok("g05p") => KernelMode::G05p,
        Ok("baseline") => KernelMode::Baseline,
        Ok("dp4a") => KernelMode::Dp4a,
        Ok(value) => panic!("unknown layer mode {value}"),
    };
    let budget = std::env::var("NACRE_CUDA_LAYER_DEVICE_BYTES")
        .map_or(MAX_LAYER_DEVICE_BYTES, |v| v.parse::<usize>().unwrap());
    assert!((1..=MAX_LAYER_DEVICE_BYTES).contains(&budget));
    let plan = planned_payload(&config, layer, targets);
    assert!(
        plan.total_bytes() <= budget,
        "resident layer exceeds device payload budget"
    );
    let started = Instant::now();
    let replay = make_replay(&config, layer, targets);
    let reference = started.elapsed();
    let (mut gpu, setup) = ResidentLayerBenchmark::prepare(0, &requests(&replay), budget).unwrap();
    assert_eq!(setup.payload, plan);
    assert_eq!(
        setup.transfers.upload_bytes,
        plan.weight_bytes + plan.input_bytes
    );
    assert_eq!(setup.transfers.downloads, 0);
    let active = replay.iter().filter(|work| !work.inputs.is_empty()).count();
    let routed_gate_batches = replay
        .iter()
        .filter(|work| {
            let name = work.matrix.view().name;
            name.contains(".mlp.experts.") && name.ends_with("gate_proj.weight")
        })
        .map(|work| work.inputs.len())
        .collect::<Vec<_>>();
    let mut passes = Vec::new();
    for limit in limits {
        let (warmup, timing) = gpu.run(limit, mode).unwrap();
        let expected_digest = check_layer(&warmup, &replay);
        drop(warmup);
        let payload = traffic(&replay, &timing, limit);
        assert_eq!(payload.output_bytes, setup.payload.output_bytes as u64);
        assert_eq!(
            timing.transfers,
            TransferCounts {
                downloads: 2 * active,
                download_bytes: setup.payload.output_bytes,
                ..Default::default()
            }
        );
        if mode == KernelMode::Dp4a {
            assert!(
                timing
                    .launches
                    .iter()
                    .all(|launch| launch.path == KernelPath::Dp4a)
            );
        }
        let max_local_bytes = timing
            .launches
            .iter()
            .map(|launch| launch.resources.local_bytes_per_thread)
            .max()
            .unwrap();
        let launches_with_local = timing
            .launches
            .iter()
            .filter(|launch| launch.resources.local_bytes_per_thread > 0)
            .count();
        // One-based launch order matches a profiler trace, including chunks.
        let launches = timing.launches.iter().enumerate().map(|(index, launch)| {
            let view = replay[launch.projection].matrix.view();
            let issued = issued_ops(view.rows as u64, view.columns as u64, view.group_width() as u64, launch.tokens as u64, launch.path);
            let useful_ops = 2 * view.rows as u64 * view.columns as u64 * launch.tokens as u64;
            format!(
                concat!(
                    r#"{{"launch":{},"matrix":{},"rows":{},"columns":{},"group_width":{},"tokens":{},"path":"{:?}","#,
                    r#""useful_terms":{},"useful_ops":{},"issued_ops":{},"padded_ops":{},"resources":{}}}"#,
                ),
                index + 1, json_string(view.name), view.rows, view.columns, view.group_width(), launch.tokens, launch.path,
                useful_ops / 2 / view.group_width() as u64, useful_ops, issued, issued - useful_ops, resource_json(&launch.resources),
            )
        }).collect::<Vec<_>>().join(",");
        let mut samples = Vec::new();
        for _ in 0..3 {
            let started = Instant::now();
            let (outputs, measured) = gpu.run(limit, mode).unwrap();
            let projection_wall = started.elapsed();
            assert_eq!(traffic(&replay, &measured, limit), payload);
            assert_eq!(measured.transfers, timing.transfers);
            let compare_started = Instant::now();
            assert_eq!(check_layer(&outputs, &replay), expected_digest);
            samples.push([
                ("output_reset_wall", measured.reset_wall),
                (
                    "kernel_sum",
                    measured
                        .launches
                        .iter()
                        .map(|launch| launch.kernel)
                        .sum::<Duration>(),
                ),
                ("device_interval", measured.device_interval),
                ("resident_wall", measured.synchronized_wall),
                ("readback_wall", measured.readback_wall),
                ("readback_setup", measured.readback_setup),
                ("download_wall", measured.download_wall),
                ("conversion", measured.conversion),
                ("cpu_compare", compare_started.elapsed()),
                ("projection_wall", projection_wall),
                ("checked_wall", started.elapsed()),
            ]);
        }
        let summaries = samples[0]
            .iter()
            .enumerate()
            .map(|(index, (name, _))| {
                stage_json(name, samples.iter().map(|sample| sample[index].1).collect())
            })
            .collect::<Vec<_>>()
            .join(",");
        let samples = samples
            .into_iter()
            .map(|sample| {
                let stages = sample
                    .map(|(stage, duration)| format!(r#""{stage}_s":{}"#, duration.as_secs_f64()));
                format!("{{{}}}", stages.join(","))
            })
            .collect::<Vec<_>>()
            .join(",");
        passes.push(format!(
            concat!(
                r#"{{"launch_limit":{},"launches_per_pass":{},"useful_ops":{},"useful_terms":{},"issued_ops":{},"padded_ops":{},"#,
                r#""logical_weight_read_bytes":{},"logical_input_read_bytes":{},"logical_output_write_bytes":{},"transfers":{},"#,
                r#""max_local_bytes_per_thread":{},"launches_with_local_allocation":{},"register_spill_instructions":null,"#,
                r#""digest":"{:016x}","cpu_equal":true,"cpu_fallbacks":0,"launches":[{}],"stages":{{{}}},"samples":[{}]}}"#,
            ),
            limit, timing.launches.len(), payload.useful_ops, payload.terms, payload.issued_ops, payload.issued_ops - payload.useful_ops,
            payload.weight_bytes, payload.input_bytes, payload.output_bytes, transfer_json(timing.transfers),
            max_local_bytes, launches_with_local, expected_digest, launches, summaries, samples,
        ));
    }
    println!(
        concat!(
            "\n",
            r#"{{"benchmark":"layer_projection_replay","layer":{},"targets":{},"mode":"{:?}","synthetic_ready_rows":true,"device":{},"#,
            r#""projections":{},"inactive_projections":{},"routed_gate_batches":{:?},"device_payload_budget":{},"resident_weight_bytes":{},"resident_input_bytes":{},"resident_output_bytes":{},"#,
            r#""setup_transfers":{},"cpu_fixture_reference_s":{},"initialize_compile_jit_s":{},"weight_pack_s":{},"activation_quantization_s":{},"activation_pack_s":{},"upload_and_allocate_s":{},"passes":[{}]}}"#,
        ),
        layer,
        targets,
        mode,
        device_json(&setup.device),
        replay.len(),
        replay.len() - active,
        routed_gate_batches,
        budget,
        setup.payload.weight_bytes,
        setup.payload.input_bytes,
        setup.payload.output_bytes,
        transfer_json(setup.transfers),
        reference.as_secs_f64(),
        setup.initialize.as_secs_f64(),
        setup.weight_pack.as_secs_f64(),
        setup.activation_quantization.as_secs_f64(),
        setup.activation_pack.as_secs_f64(),
        setup.upload_and_allocate.as_secs_f64(),
        passes.join(","),
    );
}
