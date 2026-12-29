use std::fmt::Write as _;
use std::time::{Duration, Instant};

use nacre_scorer::{
    A, F, P, V,
    jobs::token_loss_from_denominator,
    nonlinear::{Softmax, prepare_activation_exp_cache, softmax},
    token_loss,
};

use super::*;
use crate::{
    CudaProjector, HeadLoss, HeadMax,
    benchmark::{KernelMode, LaunchTiming, TransferCounts},
    ffi::{HeadTiming, LaunchPolicy},
};

const COLUMNS: usize = 512;
const WIDTH: usize = 64;

fn launch_head(weights: &[f32]) -> QuantizedMatrix {
    let geometry = Geometry::tiled_columns(V / 256, COLUMNS).unwrap();
    let matrix = QuantizedMatrix::new("lm_head.weight", geometry, weights).unwrap();
    assert_eq!(matrix.view().group_width(), WIDTH);
    matrix
}

fn peak(output: &ProjectionOutput, target: u32) -> HeadMax {
    HeadMax {
        max: *output.values.iter().max().unwrap(),
        target: output.values[target as usize],
        clamps: output.saturations,
    }
}

#[test]
#[ignore = "needs a CUDA device"]
fn head_matches_cpu() {
    if !cuda_device_or_skip("head_matches_cpu") {
        return;
    }
    let mut weights = vec![0.0; V * COLUMNS];
    for (row, left, right) in [
        (0, 1.0, 1.0),
        (255, 2.0, 0.0),
        (256, 0.0, 2.0),
        (1024, 1.0, -1.0),
        (V - 2, -1.0, -1.0),
        (V - 1, 1.0, 1.0),
    ] {
        weights[row * COLUMNS] = left;
        weights[row * COLUMNS + 256] = right;
    }
    let matrix = launch_head(&weights);
    drop(weights);
    let view = matrix.view();
    let projector = CudaProjector::from_projections(0, [view]).unwrap();
    let cases = [
        (0, 0, 0),
        (A, A, V as u32 - 1),
        (19 * A, 19 * A, 0),
        (19 * A, 19 * A, 2),
        (ACTIVATION_MAX, ACTIVATION_MAX, V as u32 - 2),
        (3 * A, A, 256),
        (-3 * A, A, 1024),
    ];
    let inputs: Vec<_> = cases
        .iter()
        .map(|&(left, right, _)| {
            let mut input = [0; COLUMNS];
            input[0] = left;
            input[256] = right;
            input
        })
        .collect();
    let refs: Vec<_> = inputs.iter().map(|input| input.as_slice()).collect();
    let targets: Vec<_> = cases.iter().map(|&(_, _, target)| target).collect();
    let cpu = GroupProjector.project_batch(view, &refs).unwrap();
    let distributions: Vec<Softmax> = cpu
        .iter()
        .map(|row| softmax(&row.values).unwrap())
        .collect();
    let maxima: Vec<_> = cpu
        .iter()
        .zip(&targets)
        .map(|(row, &id)| peak(row, id))
        .collect();
    let losses: Vec<_> = cpu
        .iter()
        .zip(&targets)
        .zip(&distributions)
        .zip(&maxima)
        .map(|(((row, &id), mass), &peak)| HeadLoss {
            peak,
            mass_sum: mass.sum(),
            loss: token_loss(&row.values, id).unwrap(),
        })
        .collect();

    assert!(cpu[0].values.iter().all(|&value| value == 0));
    assert_eq!(distributions[0].sum(), V as u64 * P as u64);
    assert_eq!(cpu[1].values[0], maxima[1].max);
    assert_eq!(cpu[1].values[256], maxima[1].max);
    assert_eq!(cpu[1].values[V - 1], maxima[1].max);
    assert_eq!(distributions[2].masses()[2], 0);
    assert_eq!(distributions[2].masses()[0], P as u32);
    assert_eq!(distributions[3].masses()[targets[3] as usize], 0);
    assert!(losses[3].loss > losses[2].loss + F);
    assert_eq!(maxima[4].max, ACTIVATION_MAX);
    assert_eq!(maxima[4].target, -ACTIVATION_MAX);
    assert_eq!(maxima[4].clamps, 5);
    assert_eq!(
        losses[4].loss,
        token_loss_from_denominator(ACTIVATION_MAX, -ACTIVATION_MAX, losses[4].mass_sum).unwrap()
    );

    // The seven original fixtures use DP4A. A repeated partial token tile
    // also exercises the shared MMA projection on the GB10.
    for batch in [refs.len(), 17] {
        let inputs: Vec<_> = refs.iter().copied().cycle().take(batch).collect();
        let ids: Vec<_> = targets.iter().copied().cycle().take(batch).collect();
        let output = projector.head_max_batch(view, &inputs, &ids).unwrap();
        assert!(output.iter().eq(maxima.iter().cycle().take(batch)));
        let (logits, _) = projector
            .lock_device()
            .unwrap()
            .read_head_fixture(batch, false)
            .unwrap();
        assert!(logits.iter().eq(cpu.iter().cycle().take(batch)));

        let output = projector.head_loss_batch(view, &inputs, &ids).unwrap();
        assert!(output.iter().eq(losses.iter().cycle().take(batch)));
        let (logits, masses) = projector
            .lock_device()
            .unwrap()
            .read_head_fixture(batch, true)
            .unwrap();
        assert!(logits.iter().eq(cpu.iter().cycle().take(batch)));
        let (masses, remainder) = masses.as_chunks::<V>();
        assert!(remainder.is_empty());
        assert_eq!(masses.len(), batch);
        for (masses, expected) in masses.iter().zip(distributions.iter().cycle()) {
            assert!(
                masses
                    .iter()
                    .map(|&mass| mass as u32)
                    .eq(expected.masses().iter().copied())
            );
        }
    }
    assert!(
        projector
            .head_loss_batch(view, &[], &[])
            .unwrap()
            .is_empty()
    );
    assert!(
        projector
            .head_max_batch(view, &refs[..1], &[V as u32])
            .is_err()
    );
    assert!(projector.head_max_batch(view, &refs[..1], &[]).is_err());
    projector.lock_device().unwrap().fail_after_next_launch();
    assert!(projector.head_loss_batch(view, &refs, &targets).is_err());
    assert_eq!(
        projector.head_loss_batch(view, &refs, &targets).unwrap(),
        losses
    );
    let mut device = projector.lock_device().unwrap();
    let tiled = device.supports_resident_head_tiles(WIDTH, COLUMNS);
    if tiled {
        let projection = projector.resident_projection(view).unwrap();
        let (left, _) = device
            .body(3, |body| body.rows(&inputs[..3], COLUMNS))
            .unwrap();
        let (right, _) = device
            .body(4, |body| body.rows(&inputs[3..], COLUMNS))
            .unwrap();
        let (left, right) = (left.into_head(), right.into_head());
        let order = [2, 0, 1, 6, 3, 5, 4];
        let split = 129;
        let batch = 259;
        let indices: Vec<_> = order[..3].iter().copied().cycle().take(split).collect();
        let tail: Vec<_> = order[3..]
            .iter()
            .map(|&i| i - 3)
            .cycle()
            .take(batch - split)
            .collect();
        let segments = [
            crate::ffi::HeadSegment {
                rows: &left,
                indices: &indices,
            },
            crate::ffi::HeadSegment {
                rows: &right,
                indices: &tail,
            },
        ];
        let selected = indices.iter().copied().chain(tail.iter().map(|&i| i + 3));
        let ids = selected
            .clone()
            .map(|i| targets[i as usize])
            .collect::<Vec<_>>();
        let head = device.warm_head(projector.matrices.clone(), false).unwrap();
        let mut head = head.lock().unwrap();
        let output = head
            .project_resident_head(projection, &segments, WIDTH, &ids)
            .unwrap();
        assert_eq!(head.take_submission_stats().submission_waits, 1);
        assert_eq!(head.take_pack_stats().head_tile_batches, 1);
        for (result, i) in output.iter().zip(selected) {
            let expected = losses[i as usize];
            assert_eq!(result.peak, expected.peak);
            assert_eq!(result.mass_sum, Some(expected.mass_sum));
            assert_eq!(
                token_loss_from_denominator(result.peak.max, result.peak.target, expected.mass_sum)
                    .unwrap(),
                expected.loss,
            );
        }
    }
    println!(
        r#"{{"test":"head_matches_cpu","cpu_equal":true,"cases":7,"batches":[7,17],"checked_logits_and_masses":true,"resident_tiles_checked":{tiled},"retry_passed":true}}"#
    );
}

#[derive(Default)]
struct Sample {
    wall: Duration,
    projection: Duration,
    reduction: Duration,
    transfers: TransferCounts,
}

fn sample_json(samples: &[Sample]) -> String {
    let mut result = String::new();
    for (i, sample) in samples.iter().enumerate() {
        if i > 0 {
            result.push(',');
        }
        let micros = |time: Duration| time.as_secs_f64() * 1_000_000.0;
        write!(
            result,
            concat!(
                r#"{{"wall_us":{:.3},"projection_us":{:.3},"reduction_us":{:.3},"#,
                r#""kernel_us":{:.3},"uploads":{},"h2d_bytes":{},"downloads":{},"d2h_bytes":{}}}"#,
            ),
            micros(sample.wall),
            micros(sample.projection),
            micros(sample.reduction),
            micros(sample.projection + sample.reduction),
            sample.transfers.uploads,
            sample.transfers.upload_bytes,
            sample.transfers.downloads,
            sample.transfers.download_bytes,
        )
        .unwrap();
    }
    result
}

fn perf_head(test: &str, with_mass: bool) {
    if !cuda_device_or_skip(test) {
        return;
    }
    let mut state = 0x5ca1_ab1e;
    let weights: Vec<_> = (0..V * COLUMNS)
        .map(|_| f32::from_bits(0x3e00_0000 | (next(&mut state) as u32 & 0x807f_ffff)))
        .collect();
    let matrix = launch_head(&weights);
    drop(weights);
    let view = matrix.view();
    let projector = CudaProjector::from_projections(0, [view]).unwrap();
    let projection = projector.resident_projection(view).unwrap();
    let mut device = projector.lock_device().unwrap();
    let mut table_setup = Duration::ZERO;
    let mut table_bytes = 0;
    if with_mass {
        prepare_activation_exp_cache();
        let before = device.transfer_counts();
        let start = Instant::now();
        device.prepare_head_table().unwrap();
        table_setup = start.elapsed();
        table_bytes = device.transfer_counts().since(before).upload_bytes;
        assert_eq!(table_bytes, 8_388_612);
    }
    let inputs: Vec<Vec<i32>> = (0..256)
        .map(|_| (0..COLUMNS).map(|_| next(&mut state) as i32 % A).collect())
        .collect();
    let targets: Vec<_> = (0..256)
        .map(|token| match token {
            0 => 0,
            1 => V as u32 - 1,
            _ => (token * 7919 % V) as u32,
        })
        .collect();
    let refs: Vec<_> = inputs.iter().map(Vec::as_slice).collect();
    let resident = if with_mass && device.supports_resident_head_tiles(WIDTH, COLUMNS) {
        inputs
            .chunks(crate::LAUNCH_TOKENS)
            .map(|rows| {
                device
                    .body(rows.len(), |body| body.rows(rows, COLUMNS))
                    .unwrap()
                    .0
            })
            .collect::<Vec<_>>()
    } else {
        Vec::new()
    };
    let resident = resident
        .into_iter()
        .map(|rows| rows.into_head())
        .collect::<Vec<_>>();
    let head = (!resident.is_empty())
        .then(|| device.warm_head(projector.matrices.clone(), false).unwrap());
    let mut records = Vec::new();
    for batch in [1, 64, 256] {
        let inputs = &refs[..batch];
        let targets = &targets[..batch];
        let pack = || PackedRows::inputs(inputs, COLUMNS, WIDTH).unwrap();
        let mut baseline = Vec::new();
        let mut compact = Vec::new();
        let mut tiled = Vec::new();
        let indices: Vec<u32> = (0..crate::LAUNCH_TOKENS as u32).collect();
        let segments: Vec<_> = resident
            .iter()
            .take(batch.div_ceil(crate::LAUNCH_TOKENS))
            .enumerate()
            .map(|(i, rows)| crate::ffi::HeadSegment {
                rows,
                indices: &indices[..(batch - i * crate::LAUNCH_TOKENS).min(crate::LAUNCH_TOKENS)],
            })
            .collect();
        let mut expected_digest = None;
        for repeat in 0..=3 {
            let before = device.transfer_counts();
            let start = Instant::now();
            let mut timing = LaunchTiming::default();
            let full = device
                .project_with_policy(
                    projection.matrix,
                    projection.first,
                    V,
                    pack(),
                    LaunchPolicy {
                        limit: batch,
                        mode: KernelMode::Auto,
                    },
                    Some(&mut timing),
                )
                .unwrap();
            let cpu_losses: Vec<_> = if with_mass {
                full.iter()
                    .zip(targets)
                    .map(|(row, &id)| token_loss(&row.values, id).unwrap())
                    .collect()
            } else {
                Vec::new()
            };
            let full_maxima: Vec<_> = if with_mass {
                Vec::new()
            } else {
                full.iter()
                    .zip(targets)
                    .map(|(row, &id)| peak(row, id))
                    .collect()
            };
            let full_sample = Sample {
                wall: start.elapsed(),
                projection: timing.kernel,
                transfers: device.transfer_counts().since(before),
                ..Default::default()
            };
            assert_eq!(full_sample.transfers.download_bytes, V * batch * 5);

            let start = Instant::now();
            let mut timing = HeadTiming::default();
            let results = device
                .project_head(
                    projection,
                    crate::ffi::HeadInput::Packed(pack()),
                    targets,
                    with_mass,
                    Some(&mut timing),
                )
                .unwrap();
            let losses: Vec<_> = results
                .iter()
                .filter_map(|row| {
                    row.mass_sum.map(|sum| {
                        token_loss_from_denominator(row.peak.max, row.peak.target, sum).unwrap()
                    })
                })
                .collect();
            let compact_sample = Sample {
                wall: start.elapsed(),
                projection: timing.projection,
                reduction: timing.reduction,
                transfers: timing.transfers,
            };
            assert_eq!(compact_sample.transfers.downloads, 1);
            assert_eq!(
                compact_sample.transfers.download_bytes,
                batch * if with_mass { 24 } else { 16 }
            );
            assert_eq!(
                compact_sample.transfers.upload_bytes,
                full_sample.transfers.upload_bytes + size_of_val(targets)
            );
            assert_eq!(losses, cpu_losses);
            if let Some(head) = &head {
                let mut head = head.lock().unwrap();
                let start = Instant::now();
                let mut timing = HeadTiming::default();
                let fused = head
                    .project_head(
                        projection,
                        crate::ffi::HeadInput::Resident {
                            segments: &segments,
                            group: WIDTH,
                        },
                        targets,
                        true,
                        Some(&mut timing),
                    )
                    .unwrap();
                let sample = Sample {
                    wall: start.elapsed(),
                    projection: timing.projection,
                    reduction: timing.reduction,
                    transfers: timing.transfers,
                };
                assert_eq!(sample.transfers.upload_bytes, 8 * batch);
                assert_eq!(sample.transfers.download_bytes, 24 * batch);
                assert_eq!(sample.transfers.downloads, 1);
                for (after, before) in fused.iter().zip(&results) {
                    assert_eq!(after.peak, before.peak);
                    assert_eq!(after.mass_sum, before.mass_sum);
                }
                if repeat > 0 {
                    tiled.push(sample);
                }
            }

            let mut digest = 0xcbf29ce484222325u64;
            for (token, (result, &target)) in results.iter().zip(targets).enumerate() {
                let expected = if with_mass {
                    peak(&full[token], target)
                } else {
                    full_maxima[token]
                };
                assert_eq!(result.peak, expected);
                for word in [
                    u64::from(result.peak.max as u32),
                    u64::from(result.peak.target as u32),
                    result.peak.clamps,
                    result.mass_sum.unwrap_or(0),
                    losses.get(token).copied().unwrap_or(0),
                ] {
                    for byte in word.to_le_bytes() {
                        digest = (digest ^ u64::from(byte)).wrapping_mul(0x100000001b3);
                    }
                }
            }
            if repeat == 0 {
                expected_digest = Some(digest);
            } else {
                assert_eq!(Some(digest), expected_digest);
                baseline.push(full_sample);
                compact.push(compact_sample);
            }
        }
        records.push(format!(
            concat!(
                r#"{{"batch":{},"logits":{},"group_terms":{},"useful_ops":{},"#,
                r#""digest":"{:016x}","full_readback":[{}],"compact":[{}],"resident_tiles":[{}]}}"#,
            ),
            batch,
            batch * V,
            batch * V * COLUMNS / WIDTH,
            2 * batch * V * COLUMNS,
            expected_digest.unwrap(),
            sample_json(&baseline),
            sample_json(&compact),
            sample_json(&tiled),
        ));
    }
    println!(
        concat!(
            r#"{{"benchmark":"{}","rows":{},"columns":{},"format":2,"group_width":{},"#,
            r#""table_setup_us":{:.3},"table_h2d_bytes":{},"batches":[{}]}}"#,
        ),
        test,
        V,
        COLUMNS,
        WIDTH,
        table_setup.as_secs_f64() * 1_000_000.0,
        table_bytes,
        records.join(","),
    );
}

#[test]
#[ignore = "needs a CUDA device"]
fn perf_head_max() {
    perf_head("perf_head_max", false);
}

#[test]
#[ignore = "needs a CUDA device"]
fn perf_head_loss() {
    perf_head("perf_head_loss", true);
}

fn check_compact_head_fixture(
    matrix: &QuantizedMatrix,
    input: &[i32],
    target: u32,
    batch: usize,
    path: crate::benchmark::KernelPath,
    expected: HeadLoss,
) -> Softmax {
    let weights = matrix.view();
    let cpu = GroupProjector.project(weights, input).unwrap();
    let distribution = softmax(&cpu.values).unwrap();
    assert_eq!(peak(&cpu, target), expected.peak);
    assert_eq!(distribution.sum(), expected.mass_sum);
    assert_eq!(token_loss(&cpu.values, target).unwrap(), expected.loss);

    let projector = CudaProjector::from_projections(0, [weights]).unwrap();
    let projection = projector.resident_projection(weights).unwrap();
    let mut device = projector.lock_device().unwrap();
    let inputs = vec![input; batch];
    let targets = vec![target; batch];
    let mut timing = HeadTiming::default();
    let results = device
        .project_head(
            projection,
            crate::ffi::HeadInput::Raw(
                crate::ffi::RawInput::rows(&inputs, weights.columns, weights.group_width())
                    .unwrap(),
            ),
            &targets,
            true,
            Some(&mut timing),
        )
        .unwrap();
    assert_eq!(timing.path, path);
    assert_eq!(timing.transfers.download_bytes, 24 * batch);
    assert_eq!(results.len(), batch);
    for result in results {
        assert_eq!(result.peak, expected.peak);
        assert_eq!(result.mass_sum, Some(expected.mass_sum));
    }

    let (logits, masses) = device.read_head_fixture(batch, true).unwrap();
    assert_eq!(logits, vec![cpu; batch]);
    assert_eq!(masses.len(), V * batch);
    let (rows, remainder) = masses.as_chunks::<V>();
    assert!(remainder.is_empty());
    for row in rows {
        assert!(
            row.iter()
                .map(|&mass| mass as u32)
                .eq(distribution.masses().iter().copied())
        );
    }
    distribution
}

#[test]
#[ignore = "needs a CUDA device"]
fn head_negative_peak_and_mass_boundaries() {
    const TEST: &str = "head_negative_peak_and_mass_boundaries";
    if !cuda_device_or_skip(TEST) {
        return;
    }
    const COLUMNS: usize = 16;
    let mut weights = vec![0.0; V * COLUMNS];
    for row in 0..V {
        let delta = match row {
            0 => 1_408_208,
            1_023 => 1_408_209,
            1_024 => 2_097_152,
            row if row == V - 1 => 0,
            _ => 2_097_153,
        };
        // Every numerator is exactly representable and the denominator is a power of two.
        weights[row * COLUMNS] = -((delta + 1) as f32) / (4 * A) as f32;
    }
    let matrix = QuantizedMatrix::new(
        "lm_head.weight",
        Geometry::linear(&[V, COLUMNS]).unwrap(),
        &weights,
    )
    .unwrap();
    let mut input = [0; COLUMNS];
    input[0] = 4 * A;
    let distribution = check_compact_head_fixture(
        &matrix,
        &input,
        (V - 2) as u32,
        1,
        crate::benchmark::KernelPath::Dp4a,
        HeadLoss {
            peak: HeadMax {
                max: -1,
                target: -2_097_154,
                clamps: 0,
            },
            mass_sum: P as u64 + 1,
            loss: 137_439_019_012,
        },
    );
    assert_eq!(distribution.masses()[0], 1);
    assert_eq!(distribution.masses()[V - 1], P as u32);
    assert!(
        distribution.masses()[1..V - 1]
            .iter()
            .all(|&mass| mass == 0)
    );
    println!(
        r#"{{"test":"{TEST}","peak":-1,"mass_sum":{}}}"#,
        distribution.sum()
    );
}

#[test]
#[ignore = "needs a CUDA device"]
fn head_grown_column_bands_compact_shared_mma() {
    const TEST: &str = "head_grown_column_bands_compact_shared_mma";
    if !cuda_device_or_skip(TEST) {
        return;
    }
    const COLUMNS: usize = 768;
    let mut weights = vec![0.0; V * COLUMNS];
    let offset = (V - 1) * COLUMNS;
    weights[offset] = 16.0;
    weights[offset + 256] = -8.0;
    weights[offset + 512] = 1.0;
    let matrix = QuantizedMatrix::new(
        "lm_head.weight",
        Geometry::tiled_columns(V / 256, COLUMNS).unwrap(),
        &weights,
    )
    .unwrap();
    drop(weights);
    let mut input = [0; COLUMNS];
    input[0] = 32 * A;
    input[256] = 64 * A;
    input[512] = A;
    let mut expected_logits = vec![0; V];
    expected_logits[V - 1] = A;
    let target = (V - 1) as u32;
    check_compact_head_fixture(
        &matrix,
        &input,
        target,
        9,
        crate::benchmark::KernelPath::MmaShared,
        HeadLoss {
            peak: HeadMax {
                max: A,
                target: A,
                clamps: 0,
            },
            mass_sum: softmax(&expected_logits).unwrap().sum(),
            loss: token_loss(&expected_logits, target).unwrap(),
        },
    );
    println!(r#"{{"test":"{TEST}","columns":{COLUMNS},"batch":9}}"#);
}
