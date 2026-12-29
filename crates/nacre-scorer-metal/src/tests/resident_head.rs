use std::fmt::Write as _;
use std::time::{Duration, Instant};

use nacre_scorer::nonlinear::softmax;
use nacre_scorer::{P, token_loss};

use super::*;
use crate::ffi::head::{COLUMNS, GROUP_WIDTH, Mode};

const BATCHES: [usize; 3] = [1, 64, 256];
const REPEATS: usize = 3;

fn transfers_json(counts: TransferCounts) -> String {
    format!(
        r#"{{"uploads":{},"upload_bytes":{},"readbacks":{},"readback_bytes":{}}}"#,
        counts.uploads, counts.upload_bytes, counts.readbacks, counts.readback_bytes
    )
}

fn ns_json(ns: Option<u64>) -> String {
    ns.map_or_else(|| "null".into(), |ns| ns.to_string())
}

struct Sample {
    wall: Duration,
    gpu_ns: Option<u64>,
    transfers: TransferCounts,
}

impl Sample {
    fn new(wall: Duration, stats: ffi::Submission) -> Self {
        Self {
            wall,
            gpu_ns: stats.gpu_ns,
            transfers: stats.transfers,
        }
    }

    fn json(&self) -> String {
        format!(
            r#"{{"wall_ns":{},"kernel_ns":{},"transfers":{}}}"#,
            self.wall.as_nanos(),
            ns_json(self.gpu_ns),
            transfers_json(self.transfers)
        )
    }
}

fn samples_json(samples: &[Sample]) -> String {
    let mut wall: Vec<_> = samples
        .iter()
        .map(|sample| sample.wall.as_nanos())
        .collect();
    wall.sort_unstable();
    let mut gpu: Vec<_> = samples.iter().filter_map(|sample| sample.gpu_ns).collect();
    gpu.sort_unstable();
    let (gpu_median, gpu_worst) = if gpu.len() == samples.len() {
        (Some(gpu[gpu.len() / 2]), gpu.last().copied())
    } else {
        (None, None)
    };
    let records: Vec<_> = samples.iter().map(Sample::json).collect();
    format!(
        r#"{{"median_wall_ns":{},"worst_wall_ns":{},"median_kernel_ns":{},"worst_kernel_ns":{},"samples":[{}]}}"#,
        wall[wall.len() / 2],
        wall.last().unwrap(),
        ns_json(gpu_median),
        ns_json(gpu_worst),
        records.join(",")
    )
}

fn digest(words: impl IntoIterator<Item = u64>) -> u64 {
    // FNV-1a over the little-endian representation of each word.
    words
        .into_iter()
        .flat_map(u64::to_le_bytes)
        .fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
            (hash ^ u64::from(byte)).wrapping_mul(0x100_0000_01b3)
        })
}

fn peak(output: &ProjectionOutput, id: u32) -> HeadMax {
    HeadMax {
        max: *output.values.iter().max().unwrap(),
        target: output.values[id as usize],
        clamps: output.saturations,
    }
}

fn peak_words(peak: HeadMax) -> [u64; 3] {
    [
        u64::from(peak.max as u32),
        u64::from(peak.target as u32),
        peak.clamps,
    ]
}

fn counts(
    uploads: usize,
    upload_bytes: usize,
    readbacks: usize,
    readback_bytes: usize,
) -> TransferCounts {
    TransferCounts {
        uploads,
        upload_bytes,
        readbacks,
        readback_bytes,
    }
}

fn activations_bytes(batch: usize, columns: usize, width: usize) -> usize {
    batch * (columns + columns / width * size_of::<u32>())
}

#[test]
#[ignore = "needs a Metal device"]
fn perf_resident_pair() {
    if !metal_device_or_skip("perf_resident_pair") {
        return;
    }
    const ROWS: [usize; 2] = [257, 513];
    const NAMES: [&str; 2] = ["embed_tokens.weight", "lm_head.weight"];
    let mut weights = Weights::zero(Config::nacre_tiny()).unwrap();
    let columns = weights.config().h;
    for (index, name) in NAMES.into_iter().enumerate() {
        for (i, value) in weights.tensor_mut(name).unwrap()[..ROWS[index] * columns]
            .iter_mut()
            .enumerate()
        {
            *value = ((i % (13 + index)) as i32 - 6) as f32 * 0.125;
        }
    }

    let snapshot = QuantizedWeights::new(&weights).unwrap();
    let start = Instant::now();
    let projector = MetalProjector::new(&snapshot).unwrap();
    let compile_and_weight_upload_ns = start.elapsed().as_nanos();
    let views = NAMES.map(|name| snapshot.matrix(name).unwrap());
    let [mut first, mut second] = views;
    first.rows = ROWS[0];
    second.first_row = 1;
    second.rows = ROWS[1];
    let width = first.group_width();
    assert_eq!(width, second.group_width());

    // A changed view uses the same tensor name, shape and grouping.
    weights.tensor_mut(NAMES[1]).unwrap()[columns] = 2.0;
    let changed = QuantizedWeights::new(&weights).unwrap();
    let mut stale = changed.matrix(NAMES[1]).unwrap();
    stale.first_row = second.first_row;
    stale.rows = second.rows;

    let mut reports = Vec::new();
    for batch in BATCHES {
        let hidden: Vec<Vec<i32>> = (0..batch)
            .map(|token| {
                (0..columns)
                    .map(|i| ((i * 13 + token * 7) % 17) as i32 * A - 8 * A)
                    .collect()
            })
            .collect();
        let inputs: Vec<_> = hidden.iter().map(Vec::as_slice).collect();
        let expected = [
            GroupProjector.project_batch(first, &inputs).unwrap(),
            GroupProjector.project_batch(second, &inputs).unwrap(),
        ];
        let work = batch * ROWS.iter().sum::<usize>() * columns;
        let upload_bytes = activations_bytes(batch, columns, width);
        let result_bytes = batch * ROWS.iter().sum::<usize>() * size_of::<[i32; 2]>();
        assert!(
            projector
                .prepare_resident_batch([first, stale], &inputs)
                .is_err()
        );
        let start = Instant::now();
        let mut resident = projector
            .prepare_resident_batch([first, second], &inputs)
            .unwrap();
        let setup_ns = start.elapsed().as_nanos();
        let upload = resident.upload_transfers();
        assert_eq!(upload, counts(2, upload_bytes, 0, 0));

        let mut rejected = ffi::Submission::default();
        projector.device.fail_next.set(true);
        assert!(matches!(
            resident.project_pair_measured(first, stale, &mut rejected),
            Err(Error::Projection("Metal snapshot mismatch"))
        ));
        assert_eq!(rejected.transfers, TransferCounts::default());
        assert!(matches!(
            resident.project_pair_measured(first, second, &mut rejected),
            Err(Error::Projection("injected Metal submission failure"))
        ));
        assert_eq!(rejected.transfers, TransferCounts::default());
        let (warm, moved) = resident.project_pair(first, second).unwrap();
        assert_eq!(warm, expected);
        assert_eq!(moved, counts(0, 0, 1, result_bytes));

        let mut pair_samples = Vec::new();
        let mut separate_samples = Vec::new();
        for _ in 0..REPEATS {
            let start = Instant::now();
            let mut stats = ffi::Submission::default();
            let actual = resident
                .project_pair_measured(first, second, &mut stats)
                .unwrap();
            pair_samples.push(Sample::new(start.elapsed(), stats));
            assert_eq!(actual, expected);
            assert_eq!(
                pair_samples.last().unwrap().transfers,
                counts(0, 0, 1, result_bytes)
            );

            let start = Instant::now();
            let mut separate = ffi::Submission::default();
            let left = project_measured(
                &projector.device,
                projector.resident_projection(first).unwrap(),
                &inputs,
                columns,
                width,
                &mut separate,
            )
            .unwrap();
            let first_ns = separate.gpu_ns;
            let right = project_measured(
                &projector.device,
                projector.resident_projection(second).unwrap(),
                &inputs,
                columns,
                width,
                &mut separate,
            )
            .unwrap();
            separate.gpu_ns = first_ns
                .zip(separate.gpu_ns)
                .map(|(left, right)| left + right);
            separate_samples.push(Sample::new(start.elapsed(), separate));
            assert_eq!([left, right], expected);
            assert_eq!(
                separate_samples.last().unwrap().transfers,
                counts(4, 2 * upload_bytes, 2, result_bytes)
            );
        }
        let result_id = digest(expected.iter().flatten().flat_map(|row| {
            row.values
                .iter()
                .map(|&x| u64::from(x as u32))
                .chain([row.saturations])
        }));
        reports.push(format!(
            concat!(
                r#"{{"batch":{},"rows":[{},{}],"columns":{},"group_width":{},"group_terms":{},"int8_ops":{},"digest":"{:016x}","#,
                r#""setup_ns":{},"setup_transfers":{},"pair":{},"separate":{}}}"#
            ),
            batch, ROWS[0], ROWS[1], columns, width, work / width, 2 * work, result_id,
            setup_ns, transfers_json(upload), samples_json(&pair_samples), samples_json(&separate_samples),
        ));
    }
    println!(
        r#"{{"test":"perf_resident_pair","status":"ok","compile_and_weight_upload_ns":{compile_and_weight_upload_ns},"stale_rejected":true,"retry_ok":true,"batches":[{}]}}"#,
        reports.join(",")
    );
}

fn launch_head(values: &[f32]) -> QuantizedMatrix {
    let geometry = Geometry::tiled_columns(V / 256, COLUMNS).unwrap();
    let fixture = QuantizedMatrix::new("lm_head.weight", geometry, values).unwrap();
    assert_eq!(fixture.view().group_width(), GROUP_WIDTH);
    fixture
}

fn full_head<'a>(device: &ffi::Device, matrix: &'a ffi::Matrix) -> ffi::Projection<'a> {
    let view = ffi::Projection {
        matrix,
        first_row: 0,
        rows: V,
    };
    device.check_head(view).unwrap();
    view
}

#[test]
#[ignore = "needs a Metal device"]
fn head_matches_cpu() {
    if !metal_device_or_skip("head_matches_cpu") {
        return;
    }
    let device = ffi::Device::new().unwrap();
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
    let fixture = launch_head(&weights);
    drop(weights);
    let matrix = strict_matrix(&device, fixture.view());
    let view = full_head(&device, &matrix);
    let cases = [
        (0, 0, 0),
        (A, A, V as u32 - 1),
        (19 * A, 19 * A, 0),
        (19 * A, 19 * A, 2),
        (ACTIVATION_MAX, ACTIVATION_MAX, V as u32 - 2),
        (3 * A, A, 256),
        (-3 * A, A, 1024),
        (16 * A, 16 * A, 2),
        (16 * A, 16 * A + 1, 2),
    ];
    let inputs: Vec<_> = cases
        .iter()
        .map(|&(left, right, _)| {
            let mut hidden = [0; COLUMNS];
            hidden[0] = left;
            hidden[256] = right;
            hidden
        })
        .collect();
    let refs: Vec<_> = inputs.iter().map(|input| input.as_slice()).collect();
    let ids: Vec<_> = cases.iter().map(|&(_, _, id)| id).collect();
    let reference = GroupProjector.project_batch(fixture.view(), &refs).unwrap();
    let distributions: Vec<_> = reference
        .iter()
        .map(|row| softmax(&row.values).unwrap())
        .collect();
    let expected: Vec<_> = reference
        .iter()
        .zip(&ids)
        .zip(&distributions)
        .map(|((row, &id), mass)| HeadLoss {
            peak: peak(row, id),
            mass_sum: mass.sum(),
            loss: token_loss(&row.values, id).unwrap(),
        })
        .collect();
    assert!(reference[0].values.iter().all(|&x| x == 0));
    assert_eq!(expected[0].mass_sum, V as u64 * P as u64);
    for id in [0, 255, 256, V - 1] {
        assert_eq!(reference[1].values[id], expected[1].peak.max);
    }
    assert_eq!(distributions[2].masses()[2], 0);
    assert_eq!(distributions[2].masses()[0], P as u32);
    assert_eq!(distributions[3].masses()[ids[3] as usize], 0);
    assert!(expected[3].loss > expected[2].loss);
    assert_eq!(
        expected[4].peak,
        HeadMax {
            max: ACTIVATION_MAX,
            target: -ACTIVATION_MAX,
            clamps: 5
        }
    );
    assert_eq!(expected[7].peak.max - expected[7].peak.target, 32 * A);
    assert!(expected[8].peak.max - expected[8].peak.target > 32 * A);

    device.prepare_exp(&mut TransferCounts::default()).unwrap();
    let mut aborted = ffi::Submission::default();
    device.fail_next.set(true);
    assert!(matches!(
        head_resident(&device, view, &refs, &ids, Mode::Loss, &mut aborted),
        Err(Error::Projection("injected Metal submission failure"))
    ));
    assert_eq!(aborted.transfers.readbacks, 0);

    let batches = [cases.len(), 17];
    for batch in batches {
        let inputs: Vec<_> = refs.iter().copied().cycle().take(batch).collect();
        let targets: Vec<_> = ids.iter().copied().cycle().take(batch).collect();
        for (mode, bytes) in [(Mode::Maximum, 16), (Mode::Loss, 24), (Mode::Audit, 24)] {
            let mut stats = ffi::Submission::default();
            let output = head_resident(&device, view, &inputs, &targets, mode, &mut stats).unwrap();
            assert_eq!(output.reductions.len(), batch);
            for (result, cpu) in output.reductions.into_iter().zip(expected.iter().cycle()) {
                assert_eq!(result.peak, cpu.peak);
                if matches!(mode, Mode::Maximum) {
                    assert!(result.mass_sum.is_none());
                } else {
                    assert_eq!(HeadLoss::from_reduction(result).unwrap(), *cpu);
                }
            }

            let upload_bytes =
                activations_bytes(batch, COLUMNS, GROUP_WIDTH) + batch * size_of::<u32>();
            if let Some((logits, masses)) = output.audit {
                assert_eq!(logits.len(), batch * V);
                assert_eq!(masses.len(), batch * V);
                for (actual, cpu) in logits
                    .as_chunks::<V>()
                    .0
                    .iter()
                    .zip(reference.iter().cycle())
                {
                    assert_eq!(actual.as_slice(), cpu.values);
                }
                for (actual, cpu) in masses
                    .as_chunks::<V>()
                    .0
                    .iter()
                    .zip(distributions.iter().cycle())
                {
                    assert_eq!(actual, cpu.masses());
                }
                assert_eq!(
                    stats.transfers,
                    counts(3, upload_bytes, 3, batch * (bytes + 8 * V))
                );
            } else {
                assert!(!matches!(mode, Mode::Audit));
                assert_eq!(stats.transfers, counts(3, upload_bytes, 1, batch * bytes));
            }
        }
    }
    let result_id = digest(expected.iter().flat_map(|row| {
        peak_words(row.peak)
            .into_iter()
            .chain([row.mass_sum, row.loss])
    }));
    println!(
        r#"{{"test":"head_matches_cpu","status":"ok","fixtures":{},"batches":[{},{}],"digest":"{result_id:016x}","retry_ok":true}}"#,
        cases.len(),
        batches[0],
        batches[1]
    );
}

#[test]
#[ignore = "needs a Metal device"]
fn perf_head_max() {
    perf_head("perf_head_max", false);
}

#[test]
#[ignore = "needs a Metal device"]
fn perf_head_loss() {
    perf_head("perf_head_loss", true);
}

fn perf_head(test: &str, with_mass: bool) {
    if !metal_device_or_skip(test) {
        return;
    }
    let start = Instant::now();
    let device = ffi::Device::new().unwrap();
    let compile_ns = start.elapsed().as_nanos();
    let weights: Vec<f32> = (0..V * COLUMNS)
        .map(|i| ((((i * 43) ^ (i / COLUMNS * 317)) % 127) as i32 - 63) as f32 / 1024.0)
        .collect();
    let fixture = launch_head(&weights);
    drop(weights);
    let start = Instant::now();
    let matrix = strict_matrix(&device, fixture.view());
    let weight_upload_ns = start.elapsed().as_nanos();
    let view = full_head(&device, &matrix);
    let (mode, exp_setup_ns, exp_transfers) = if with_mass {
        let start = Instant::now();
        let mut transfers = TransferCounts::default();
        device.prepare_exp(&mut transfers).unwrap();
        assert_eq!(
            transfers,
            counts(1, (32 * A as usize + 1) * size_of::<u32>(), 0, 0)
        );
        (Mode::Loss, Some(start.elapsed().as_nanos()), transfers)
    } else {
        (Mode::Maximum, None, TransferCounts::default())
    };

    let hidden: [[i32; COLUMNS]; 4] = std::array::from_fn(|token| {
        std::array::from_fn(|i| (((i * 13 + token * 59) % 97) as i32 - 48) * (A / 32))
    });
    let refs = hidden.each_ref().map(|input| input.as_slice());
    let ids = [0, V as u32 - 1, 257, 1024];
    let reference = GroupProjector.project_batch(fixture.view(), &refs).unwrap();
    let expected_peaks: Vec<_> = reference
        .iter()
        .zip(ids)
        .map(|(row, id)| peak(row, id))
        .collect();
    let expected_losses: Vec<_> = if with_mass {
        reference
            .iter()
            .zip(ids)
            .zip(&expected_peaks)
            .map(|((row, id), &peak)| HeadLoss {
                peak,
                mass_sum: softmax(&row.values).unwrap().sum(),
                loss: token_loss(&row.values, id).unwrap(),
            })
            .collect()
    } else {
        Vec::new()
    };

    let mut reports = Vec::new();
    for batch in BATCHES {
        let inputs: Vec<_> = refs.iter().copied().cycle().take(batch).collect();
        let targets: Vec<_> = ids.iter().copied().cycle().take(batch).collect();
        let mut compact_samples = Vec::new();
        let mut full_samples = Vec::new();
        let upload_bytes = activations_bytes(batch, COLUMNS, GROUP_WIDTH);
        for repeat in 0..=REPEATS {
            let start = Instant::now();
            let mut stats = ffi::Submission::default();
            let full =
                project_measured(&device, view, &inputs, COLUMNS, GROUP_WIDTH, &mut stats).unwrap();
            let full_peaks: Vec<_> = full
                .iter()
                .zip(&targets)
                .map(|(row, &id)| peak(row, id))
                .collect();
            let full_losses: Vec<_> = if with_mass {
                full.iter()
                    .zip(&targets)
                    .map(|(row, &id)| token_loss(&row.values, id).unwrap())
                    .collect()
            } else {
                Vec::new()
            };
            let full_sample = Sample::new(start.elapsed(), stats);
            assert!(full.iter().eq(reference.iter().cycle().take(batch)));
            assert!(
                full_peaks
                    .iter()
                    .eq(expected_peaks.iter().cycle().take(batch))
            );
            if with_mass {
                assert!(
                    full_losses.into_iter().eq(expected_losses
                        .iter()
                        .cycle()
                        .take(batch)
                        .map(|x| x.loss))
                );
            }
            assert_eq!(
                full_sample.transfers,
                counts(2, upload_bytes, 1, batch * V * 8)
            );
            drop(full);

            let start = Instant::now();
            let mut stats = ffi::Submission::default();
            let compact =
                head_resident(&device, view, &inputs, &targets, mode, &mut stats).unwrap();
            let compact_peaks: Vec<_> = compact
                .reductions
                .iter()
                .map(|result| result.peak)
                .collect();
            let compact_losses: Vec<_> = if with_mass {
                compact
                    .reductions
                    .into_iter()
                    .map(|row| HeadLoss::from_reduction(row).unwrap())
                    .collect()
            } else {
                Vec::new()
            };
            let compact_sample = Sample::new(start.elapsed(), stats);
            assert!(
                compact_peaks
                    .iter()
                    .eq(expected_peaks.iter().cycle().take(batch))
            );
            if with_mass {
                assert!(
                    compact_losses
                        .iter()
                        .eq(expected_losses.iter().cycle().take(batch))
                );
            }
            let bytes = if with_mass { 24 } else { 16 };
            assert_eq!(
                compact_sample.transfers,
                counts(3, upload_bytes + 4 * batch, 1, bytes * batch)
            );
            if repeat != 0 {
                full_samples.push(full_sample);
                compact_samples.push(compact_sample);
            }
        }
        let words = expected_peaks
            .iter()
            .cycle()
            .take(batch)
            .flat_map(|&p| peak_words(p));
        let result_id = digest(
            words.chain(
                expected_losses
                    .iter()
                    .cycle()
                    .take(batch)
                    .flat_map(|row| [row.mass_sum, row.loss]),
            ),
        );
        reports.push(format!(
            r#"{{"batch":{batch},"group_terms":{},"int8_ops":{},"mass_terms":{},"digest":"{result_id:016x}","full":{},"compact":{}}}"#,
            batch * V * COLUMNS / GROUP_WIDTH,
            batch * V * COLUMNS * 2,
            usize::from(with_mass) * batch * V,
            samples_json(&full_samples),
            samples_json(&compact_samples),
        ));
    }
    let mut setup = String::new();
    match exp_setup_ns {
        Some(ns) => write!(
            setup,
            r#""exp_setup_ns":{ns},"exp_transfers":{},"#,
            transfers_json(exp_transfers)
        )
        .unwrap(),
        None => setup.push_str(r#""exp_setup_ns":null,"#),
    }
    println!(
        concat!(
            r#"{{"test":"{}","status":"ok","rows":{},"columns":{},"format":2,"group_width":{},"#,
            r#""compile_ns":{},"weight_upload_ns":{},"weight_upload_bytes":{},{}"batches":[{}]}}"#
        ),
        test,
        V,
        COLUMNS,
        GROUP_WIDTH,
        compile_ns,
        weight_upload_ns,
        V * COLUMNS + V * COLUMNS / GROUP_WIDTH * size_of::<u32>(),
        setup,
        reports.join(",")
    );
}
