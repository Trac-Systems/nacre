//! Run one bounded resident matrix at a time; the CPU oracle
//! is extended in ready-row order and reused for all repetitions.
use std::fmt::Write;
use std::ops::Range;
use std::time::{Duration, Instant};

use nacre_model::{Block, Profile};
use nacre_scorer::arithmetic::ACTIVATION_MAX;
use nacre_scorer::{
    Error, GroupProjector, ProjectionOutput, ProjectionWeights, Projector, QuantizedMatrix,
    QuantizedWeights, V, jobs::token_loss,
};
use nacre_scorer_cuda::CudaProjector;
use nacre_scorer_cuda::benchmark::{
    DeviceInfo, GroupReuseBenchmark, GroupReuseFault, GroupReuseTiming, KernelMode, KernelPath,
    KernelResources, LaunchTiming, PACKED_K16_GROUP_CUTOFF, ProjectionBenchmark, TransferCounts,
    device_available, group_reuse_local_error, group_reuse_path,
};
use nacre_store::{Geometry, Manifest, Patch, Point, Release, Store, VOCAB_COLUMNS};

use super::next;

const BATCHES: [usize; 11] = [1, 7, 8, 9, 16, 17, 32, 64, 128, 256, 512];
const REPETITIONS: usize = 3;

#[derive(Clone, Copy)]
struct Shape {
    label: &'static str,
    name: &'static str,
    rows: usize,
    columns: usize,
    width: usize,
}

const SHAPES: [Shape; 8] = [
    Shape {
        label: "head",
        name: "lm_head.weight",
        rows: V,
        columns: VOCAB_COLUMNS,
        width: 64,
    },
    Shape {
        label: "mix",
        name: "fixture.mix.weight",
        rows: 2048,
        columns: 8192,
        width: 64,
    },
    Shape {
        label: "expert-up",
        name: "fixture.expert.up_proj.weight",
        rows: 896,
        columns: 2048,
        width: 64,
    },
    Shape {
        label: "expert-down",
        name: "fixture.expert.down_proj.weight",
        rows: 2048,
        columns: 896,
        width: 16,
    },
    Shape {
        label: "dense-up",
        name: "fixture.dense.up_proj.weight",
        rows: 6144,
        columns: 2048,
        width: 64,
    },
    Shape {
        label: "dense-down",
        name: "fixture.dense.down_proj.weight",
        rows: 2048,
        columns: 6144,
        width: 16,
    },
    Shape {
        label: "launch-head",
        name: "lm_head.weight",
        rows: V,
        columns: 512,
        width: 64,
    },
    Shape {
        label: "launch-down",
        name: "fixture.launch.down_proj.weight",
        rows: 512,
        columns: 512,
        width: 16,
    },
];

impl Shape {
    fn work(self, batch: usize) -> (u64, u64) {
        let macs = self.rows as u64 * self.columns as u64 * batch as u64;
        (2 * macs, macs / self.width as u64)
    }

    fn geometry(self) -> Geometry {
        match self.label {
            "head" => Geometry::tiled_bands(self.rows / 256),
            "launch-head" => Geometry::tiled_columns(self.rows / 256, self.columns),
            _ => Geometry::linear(&[self.rows, self.columns]),
        }
        .unwrap()
    }

    fn issued_ops(self, batch: usize, path: KernelPath) -> u64 {
        issued_ops(
            self.rows as u64,
            self.columns as u64,
            self.width as u64,
            batch as u64,
            path,
        )
    }

    fn expected_path(self, major: i32, batch: usize, mode: KernelMode) -> Option<KernelPath> {
        // Auto is measured as dispatched, so a later GB10-tuned policy
        // can change its choice without changing the timing benchmark.
        if mode == KernelMode::Auto {
            return (major < 8).then_some(KernelPath::Dp4a);
        }
        let path = if mode == KernelMode::Dp4a {
            KernelPath::Dp4a
        } else if mode == KernelMode::Mma16 {
            KernelPath::Mma16
        } else if mode == KernelMode::DirectMma32 {
            KernelPath::Mma
        } else if mode == KernelMode::PackedMma16Direct {
            KernelPath::Mma16PackedDirect
        } else if matches!(mode, KernelMode::PackedMma16 { .. }) {
            KernelPath::Mma16Packed
        } else if matches!(mode, KernelMode::PackedMma16Weights { .. }) {
            KernelPath::Mma16PackedWeights
        } else if matches!(mode, KernelMode::SharedMma { .. }) {
            KernelPath::MmaShared
        } else if major < 8 || batch < 8 || (self.width == 16 && mode == KernelMode::Baseline) {
            KernelPath::Dp4a
        } else if batch > 8
            && ((mode == KernelMode::G04p && self.name == "lm_head.weight")
                || (mode == KernelMode::G05p
                    && (self.name == "lm_head.weight"
                        || self.rows.div_ceil(16) * batch.div_ceil(16) >= 128)))
        {
            KernelPath::MmaShared
        } else if self.width == 16 {
            KernelPath::Mma16
        } else {
            KernelPath::Mma
        };
        Some(path)
    }

    fn traffic(self, batch: usize, weight_bytes: usize, timing: &LaunchTiming) -> Traffic {
        // Count each live packed operand once per consuming tile, including
        // the scales, plus one store of each output value and clamp flag.
        // Cache reuse between tiles and duplicated lane reads are hardware
        // effects and are intentionally absent from these logical counts.
        let weight_passes = logical_weight_passes(
            batch,
            timing.kernel_path,
            timing.resources.threads_per_block,
        );
        let input_passes = match timing.kernel_path {
            KernelPath::Dp4a => self.rows,
            _ => self.rows.div_ceil(16),
        };
        Traffic {
            weight_passes,
            weight_read_bytes: weight_bytes as u64 * weight_passes as u64,
            input_read_bytes: timing.upload_bytes as u64 * input_passes as u64,
            output_write_bytes: timing.download_bytes as u64,
        }
    }
}

// DP4A issues full words, including short-group padding. MMA issues
// 16-row, 8-token tiles and skips wholly inactive warps.
pub(super) fn issued_ops(
    rows: u64,
    columns: u64,
    width: u64,
    tokens: u64,
    path: KernelPath,
) -> u64 {
    match path {
        KernelPath::Dp4a => 2 * rows * tokens * (columns / width) * width.next_multiple_of(4),
        _ => 2 * rows.next_multiple_of(16) * tokens.next_multiple_of(8) * columns,
    }
}

pub(super) fn logical_weight_passes(batch: usize, path: KernelPath, threads: u32) -> usize {
    match path {
        KernelPath::Dp4a => batch,
        KernelPath::Mma
        | KernelPath::Mma64DirectScaled
        | KernelPath::Mma16
        | KernelPath::Mma16PackedDirect => batch.div_ceil(8),
        KernelPath::MmaShared
        | KernelPath::Mma64Scaled
        | KernelPath::Mma16Packed
        | KernelPath::Mma16PackedWeights => batch.div_ceil(threads as usize / 4),
    }
}

#[derive(Clone, Copy)]
struct Traffic {
    weight_passes: usize,
    weight_read_bytes: u64,
    input_read_bytes: u64,
    output_write_bytes: u64,
}

impl Traffic {
    fn payload_bytes(self) -> u64 {
        self.weight_read_bytes + self.input_read_bytes + self.output_write_bytes
    }

    fn effective_gb_per_s(self, time: Duration) -> f64 {
        self.payload_bytes() as f64 / time.as_secs_f64() / 1e9
    }

    fn weight_gb_per_s(self, time: Duration) -> f64 {
        self.weight_read_bytes as f64 / time.as_secs_f64() / 1e9
    }
}

// Stable diagnostic FNV-1a digest of lengths, i32 little-endian values and
// u64 per-token saturation counts, in token/row order. Full bit equality
// is checked independently, so a digest collision cannot pass the test.
pub(super) fn digest(outputs: &[ProjectionOutput]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    let mut bytes = |data: &[u8]| {
        for &byte in data {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
    };
    bytes(&(outputs.len() as u64).to_le_bytes());
    for output in outputs {
        bytes(&(output.values.len() as u64).to_le_bytes());
        for &value in &output.values {
            bytes(&value.to_le_bytes());
        }
        bytes(&output.saturations.to_le_bytes());
    }
    hash
}

pub(super) fn check_outputs(
    actual: &[ProjectionOutput],
    expected: &[ProjectionOutput],
    expected_digest: u64,
) -> u64 {
    assert_eq!(actual.len(), expected.len());
    for (token, (actual, expected)) in actual.iter().zip(expected).enumerate() {
        assert_eq!(actual.saturations, expected.saturations, "token {token}");
        assert_eq!(actual.values.len(), expected.values.len(), "token {token}");
        if actual.values != expected.values {
            let row = actual
                .values
                .iter()
                .zip(&expected.values)
                .position(|(a, b)| a != b)
                .unwrap();
            panic!(
                "token {token}, output row {row}: CUDA {}, CPU {}",
                actual.values[row], expected.values[row]
            );
        }
    }
    let actual_digest = digest(actual);
    assert_eq!(actual_digest, expected_digest);
    actual_digest
}

struct Sample {
    timing: LaunchTiming,
    projection_wall: Duration,
    comparison: Duration,
    checked_wall: Duration,
}

impl Sample {
    fn intervals(&self) -> [(&'static str, Duration); 14] {
        [
            ("quantization", self.timing.quantization),
            ("host_pack", self.timing.packing),
            ("setup", self.timing.setup),
            ("upload_event", self.timing.upload),
            ("kernel_event", self.timing.kernel),
            ("download_event", self.timing.download),
            ("upload_host", self.timing.upload_host),
            ("launch_host", self.timing.launch_host),
            ("download_host", self.timing.download_host),
            ("completion_wait", self.timing.completion_wait),
            ("conversion", self.timing.conversion),
            ("cpu_compare_and_digest", self.comparison),
            ("projection_wall", self.projection_wall),
            ("checked_wall", self.checked_wall),
        ]
    }
}

pub(super) fn median_worst(mut times: Vec<Duration>) -> (Duration, Duration) {
    times.sort_unstable();
    (times[times.len() / 2], *times.last().unwrap())
}

pub(super) fn json_string(value: &str) -> String {
    let mut json = String::from("\"");
    for character in value.chars() {
        match character {
            '"' => json.push_str("\\\""),
            '\\' => json.push_str("\\\\"),
            c if c <= '\u{1f}' => write!(json, "\\u{:04x}", u32::from(c)).unwrap(),
            c => json.push(c),
        }
    }
    json.push('"');
    json
}

pub(super) fn device_json(info: &DeviceInfo) -> String {
    format!(
        r#"{{"name":{},"host_arch":"{}","compute_capability":[{},{}],"nvrtc":[{},{}],"driver_api_version":{}}}"#,
        json_string(&info.name),
        std::env::consts::ARCH,
        info.compute_capability.0,
        info.compute_capability.1,
        info.nvrtc_version.0,
        info.nvrtc_version.1,
        info.driver_api_version,
    )
}

pub(super) fn transfer_json(counts: TransferCounts) -> String {
    format!(
        r#"{{"uploads":{},"upload_bytes":{},"downloads":{},"download_bytes":{}}}"#,
        counts.uploads, counts.upload_bytes, counts.downloads, counts.download_bytes
    )
}

pub(super) fn resource_json(resources: &KernelResources) -> String {
    // CUDA reports total local allocation, which can include spills. The
    // driver cannot attribute these bytes to spill loads/stores.
    format!(
        concat!(
            r#"{{"grid_blocks":{},"threads_per_block":{},"registers_per_thread":{},"#,
            r#""static_shared_bytes":{},"dynamic_shared_bytes":{},"local_bytes_per_thread":{},"#,
            r#""register_spill_instructions":null,"max_active_blocks_per_sm":{}}}"#,
        ),
        resources.grid_blocks,
        resources.threads_per_block,
        resources.registers_per_thread,
        resources.static_shared_bytes,
        resources.dynamic_shared_bytes,
        resources.local_bytes_per_thread,
        resources.max_active_blocks_per_sm,
    )
}

pub(super) fn stage_json(name: &str, times: Vec<Duration>) -> String {
    let (median, worst) = median_worst(times);
    format!(
        r#""{name}":{{"median_s":{},"worst_s":{}}}"#,
        median.as_secs_f64(),
        worst.as_secs_f64(),
    )
}

fn sample_json(sample: &Sample) -> String {
    let intervals = sample
        .intervals()
        .map(|(name, duration)| format!(r#""{name}_s":{}"#, duration.as_secs_f64()));
    format!("{{{}}}", intervals.join(","))
}

fn time_shape(shape: Shape, batches: &[usize], modes: &[KernelMode]) -> String {
    let Shape {
        label,
        name,
        rows,
        columns,
        width,
    } = shape;
    let max_batch = *batches.last().unwrap();
    let geometry = shape.geometry();
    let vocabulary_format = geometry
        .vocabulary_format()
        .map_or("null", |format| if format == 1 { "1" } else { "2" });
    // Preserve the deterministic fixture and seed of the original head.
    let mut state = 0x5ca1_ab1e;
    let words: Vec<_> = (0..rows * columns)
        .map(|_| f32::from_bits(0x3e00_0000 | (next(&mut state) & 0x807f_ffff)))
        .collect();
    let started = Instant::now();
    let matrix = QuantizedMatrix::with_profile(Profile::Nacre, name, geometry, &words).unwrap();
    let weight_quantization = started.elapsed();
    drop(words);
    let view = matrix.view();
    assert_eq!(view.group_width(), width);
    let (mut gpu, setup) = ProjectionBenchmark::prepare(0, view).unwrap();
    let (major, _) = setup.device.compute_capability;
    let inputs: Vec<Vec<i32>> = (0..max_batch)
        .map(|_| {
            (0..columns)
                .map(|_| next(&mut state) as i32 % 65_536)
                .collect()
        })
        .collect();
    assert!(inputs.iter().all(|row| {
        row.chunks_exact(width)
            .all(|group| group.iter().any(|&v| v != 0))
    }));
    let refs: Vec<_> = inputs.iter().map(Vec::as_slice).collect();
    let mut expected = Vec::new();
    let mut results = Vec::new();
    for &batch in batches {
        let (ops, terms) = shape.work(batch);
        let new_rows = batch - expected.len();
        let started = Instant::now();
        expected.extend(
            GroupProjector
                .project_batch(view, &refs[expected.len()..batch])
                .unwrap(),
        );
        let reference_time = started.elapsed();
        let started = Instant::now();
        let expected_digest = digest(&expected);
        let digest_time = started.elapsed();
        let mut candidates = Vec::new();
        let mut winner = None::<(KernelMode, KernelPath, Duration)>;
        for &mode in modes {
            let mode_json = json_string(&format!("{mode:?}"));
            let packed = matches!(
                mode,
                KernelMode::PackedMma16 { .. }
                    | KernelMode::PackedMma16Weights { .. }
                    | KernelMode::PackedMma16Direct
            );
            if packed && width != 16 {
                continue;
            }
            if major < 8
                && modes.contains(&KernelMode::Auto)
                && (packed || matches!(mode, KernelMode::SharedMma { .. }))
            {
                candidates.push(format!(
                    r#"{{"mode":{mode_json},"skipped":"requires_sm80"}}"#
                ));
                continue;
            }
            let (warmup, warmup_timing) = gpu
                .project_launch_with_mode(&refs[..batch], max_batch, mode)
                .unwrap();
            let cuda_digest = check_outputs(&warmup, &expected, expected_digest);
            drop(warmup);
            let path = warmup_timing.kernel_path;
            assert_eq!(
                path,
                shape.expected_path(major, batch, mode).unwrap_or(path)
            );
            let issued = shape.issued_ops(batch, path);
            let resources = &warmup_timing.resources;
            if let KernelMode::SharedMma { warps }
            | KernelMode::PackedMma16 { warps }
            | KernelMode::PackedMma16Weights { warps } = mode
            {
                assert_eq!(resources.threads_per_block, 32 * warps);
            }
            assert_eq!(
                warmup_timing.transfers,
                TransferCounts {
                    uploads: 2,
                    upload_bytes: warmup_timing.upload_bytes,
                    downloads: 2,
                    download_bytes: warmup_timing.download_bytes,
                }
            );
            let traffic = shape.traffic(batch, setup.weight_bytes, &warmup_timing);
            let mut samples = Vec::with_capacity(REPETITIONS);
            for _ in 0..REPETITIONS {
                let wall_started = Instant::now();
                let (outputs, timing) = gpu
                    .project_launch_with_mode(&refs[..batch], max_batch, mode)
                    .unwrap();
                let projection_wall = wall_started.elapsed();
                assert_eq!(timing.kernel_path, path);
                assert_eq!(timing.transfers, warmup_timing.transfers);
                assert_eq!(
                    timing.resources.threads_per_block,
                    resources.threads_per_block
                );
                assert_eq!(timing.resources.grid_blocks, resources.grid_blocks);
                let started = Instant::now();
                check_outputs(&outputs, &expected, expected_digest);
                samples.push(Sample {
                    timing,
                    projection_wall,
                    comparison: started.elapsed(),
                    checked_wall: wall_started.elapsed(),
                });
            }
            let (median, _) = median_worst(samples.iter().map(|s| s.timing.kernel).collect());
            assert!(!median.is_zero(), "zero kernel event interval");
            if winner.is_none_or(|(_, _, best)| median < best) {
                winner = Some((mode, path, median));
            }
            let summaries = samples[0]
                .intervals()
                .iter()
                .enumerate()
                .map(|(index, (name, _))| {
                    stage_json(
                        name,
                        samples
                            .iter()
                            .map(|sample| sample.intervals()[index].1)
                            .collect(),
                    )
                })
                .collect::<Vec<_>>()
                .join(",");
            let samples = samples
                .iter()
                .map(sample_json)
                .collect::<Vec<_>>()
                .join(",");
            candidates.push(format!(
                concat!(
                    r#"{{"mode":{},"path":"{:?}","issued_ops":{},"padded_ops":{},"useful_fraction":{},"#,
                    r#""transfers":{},"logical_weight_read_bytes":{},"logical_input_read_bytes":{},"logical_output_write_bytes":{},"weight_passes":{},"#,
                    r#""resources":{},"cpu_equal":true,"cpu_fallbacks":0,"digest":"{:016x}","#,
                    r#""kernel_median_useful_TOP_per_s":{},"kernel_median_issued_TOP_per_s":{},"kernel_median_logical_GB_per_s":{},"kernel_median_logical_weight_GB_per_s":{},"#,
                    r#""stages":{{{}}},"samples":[{}]}}"#,
                ),
                mode_json, path, issued, issued - ops, ops as f64 / issued as f64,
                transfer_json(warmup_timing.transfers),
                traffic.weight_read_bytes, traffic.input_read_bytes, traffic.output_write_bytes, traffic.weight_passes,
                resource_json(resources), cuda_digest,
                ops as f64 / median.as_secs_f64() / 1e12, issued as f64 / median.as_secs_f64() / 1e12,
                traffic.effective_gb_per_s(median), traffic.weight_gb_per_s(median),
                summaries, samples,
            ));
        }
        let (mode, path, median) = winner.unwrap();
        results.push(format!(
            concat!(
                r#"{{"batch":{},"useful_ops":{},"useful_terms":{},"new_cpu_rows":{},"cpu_reference_s":{},"cpu_digest_s":{},"cpu_digest":"{:016x}","#,
                r#""selected_mode":{},"selected_path":"{:?}","selected_kernel_median_s":{},"modes":[{}]}}"#,
            ),
            batch, ops, terms, new_rows, reference_time.as_secs_f64(), digest_time.as_secs_f64(), expected_digest,
            json_string(&format!("{mode:?}")), path, median.as_secs_f64(), candidates.join(","),
        ));
    }
    format!(
        concat!(
            r#"{{"shape":"{}","rows":{},"columns":{},"group_width":{},"vocabulary_format":{},"device":{},"resident_weight_bytes":{},"#,
            r#""weight_quantization_s":{},"initialize_compile_jit_s":{},"weight_pack_s":{},"weight_upload_s":{},"batches":[{}]}}"#,
        ),
        label,
        rows,
        columns,
        width,
        vocabulary_format,
        device_json(&setup.device),
        setup.weight_bytes,
        weight_quantization.as_secs_f64(),
        setup.initialize.as_secs_f64(),
        setup.weight_pack.as_secs_f64(),
        setup.weight_upload.as_secs_f64(),
        results.join(","),
    )
}

#[test]
fn timing_work_counts_and_digest() {
    let launch_head = SHAPES
        .iter()
        .find(|shape| shape.label == "launch-head")
        .unwrap();
    assert_eq!(launch_head.geometry().shape(), [V, 512]);
    assert_eq!(launch_head.geometry().vocabulary_format(), Some(2));
    assert_eq!(launch_head.work(1), (158_597_120, 1_239_040));
    let launch_down = SHAPES
        .iter()
        .find(|shape| shape.label == "launch-down")
        .unwrap();
    assert_eq!(launch_down.geometry().shape(), [512, 512]);
    assert_eq!(launch_down.geometry().vocabulary_format(), None);
    assert_eq!(launch_down.work(1), (524_288, 16_384));
    assert_eq!(
        launch_down.issued_ops(9, KernelPath::Mma16),
        launch_down.work(16).0
    );
    assert_eq!(issued_ops(5, 6, 2, 1, KernelPath::Dp4a), 120);
    assert_eq!(SHAPES[0].work(32), (20_300_431_360, 158_597_120));
    assert_eq!(SHAPES[3].work(8), (29_360_128, 917_504));
    assert_eq!(
        SHAPES[3].issued_ops(9, KernelPath::Mma16),
        SHAPES[3].work(16).0
    );
    assert_eq!(
        SHAPES[0].issued_ops(7, KernelPath::Dp4a),
        SHAPES[0].work(7).0
    );
    for shape in SHAPES {
        let batch = 65;
        let weight_bytes = shape.rows * shape.columns / shape.width * (shape.width + 4);
        let mut timing = LaunchTiming {
            kernel_path: KernelPath::MmaShared,
            upload_bytes: batch * shape.columns / shape.width * (shape.width + 4),
            download_bytes: batch * shape.rows * 5,
            ..Default::default()
        };
        for warps in [1, 2, 4, 8] {
            timing.resources.threads_per_block = 32 * warps;
            let traffic = shape.traffic(batch, weight_bytes, &timing);
            assert_eq!(traffic.weight_passes, batch.div_ceil(warps as usize * 8));
            assert_eq!(
                traffic.weight_read_bytes,
                (weight_bytes * traffic.weight_passes) as u64
            );
            assert_eq!(
                traffic.input_read_bytes,
                (timing.upload_bytes * shape.rows.div_ceil(16)) as u64
            );
            assert_eq!(traffic.output_write_bytes, timing.download_bytes as u64);
        }
        timing.kernel_path = if shape.width == 16 {
            KernelPath::Mma16
        } else {
            KernelPath::Mma
        };
        let traffic = shape.traffic(batch, weight_bytes, &timing);
        assert_eq!(traffic.weight_passes, 9);
        timing.kernel_path = KernelPath::Dp4a;
        let traffic = shape.traffic(batch, weight_bytes, &timing);
        assert_eq!(traffic.weight_passes, batch);
        assert_eq!(
            traffic.input_read_bytes,
            (timing.upload_bytes * shape.rows) as u64
        );
        assert_eq!(
            traffic.effective_gb_per_s(Duration::from_secs(1)),
            traffic.payload_bytes() as f64 / 1e9
        );
        assert_eq!(shape.expected_path(12, 64, KernelMode::Auto), None);
        assert_eq!(
            shape.expected_path(12, 64, KernelMode::G04p),
            Some(match shape.name {
                "lm_head.weight" => KernelPath::MmaShared,
                _ if shape.width == 16 => KernelPath::Mma16,
                _ => KernelPath::Mma,
            })
        );
    }
    let mut outputs = vec![ProjectionOutput {
        values: vec![-1, 2],
        saturations: 0,
    }];
    let original = digest(&outputs);
    outputs[0].values[0] = 1;
    assert_ne!(digest(&outputs), original);
    outputs[0].values[0] = -1;
    outputs[0].saturations = 1;
    assert_ne!(digest(&outputs), original);
}

#[test]
#[ignore = "needs a CUDA device"]
fn time_projection_breakdown() {
    if !super::cuda_device_or_skip("time_projection_breakdown") {
        return;
    }
    // Optional filters allow the designated operator to assess headroom and
    // scale up from small launches, with exactly the same deterministic data.
    let label = std::env::var("NACRE_CUDA_BENCH_SHAPE").ok();
    if let Some(label) = &label {
        assert!(
            SHAPES.iter().any(|shape| shape.label == label),
            "unknown benchmark shape {label}"
        );
    }
    let max_batch = std::env::var("NACRE_CUDA_BENCH_MAX_BATCH")
        .map_or(512, |batch| batch.parse::<usize>().unwrap());
    assert!(
        BATCHES.contains(&max_batch),
        "unknown maximum batch size {max_batch}"
    );
    let batches = if let Ok(value) = std::env::var("NACRE_CUDA_BENCH_BATCH") {
        let batch = value.parse::<usize>().unwrap();
        assert!(
            (1..=max_batch).contains(&batch),
            "batch exceeds launch limit"
        );
        vec![batch]
    } else {
        BATCHES
            .into_iter()
            .take_while(|&batch| batch <= max_batch)
            .collect()
    };
    let modes = match std::env::var("NACRE_CUDA_BENCH_MODE").as_deref() {
        Err(_) | Ok("sweep") => {
            let mut modes = vec![
                KernelMode::G04p,
                KernelMode::Baseline,
                KernelMode::Dp4a,
                KernelMode::G05p,
                KernelMode::Auto,
            ];
            modes.extend([1, 2, 4, 8].map(|warps| KernelMode::SharedMma { warps }));
            modes.extend([1, 2, 4, 8].map(|warps| KernelMode::PackedMma16 { warps }));
            modes.extend([1, 2, 4, 8].map(|warps| KernelMode::PackedMma16Weights { warps }));
            modes.push(KernelMode::PackedMma16Direct);
            modes
        }
        Ok("compare") => vec![
            KernelMode::G04p,
            KernelMode::Baseline,
            KernelMode::G05p,
            KernelMode::Auto,
        ],
        Ok("g05p") => vec![KernelMode::G05p],
        Ok("auto") => vec![KernelMode::Auto],
        Ok("g04p") => vec![KernelMode::G04p],
        Ok("baseline") => vec![KernelMode::Baseline],
        Ok("dp4a") => vec![KernelMode::Dp4a],
        Ok("mma16") => {
            assert!(
                SHAPES
                    .iter()
                    .any(|shape| Some(shape.label) == label.as_deref() && shape.width == 16),
                "select a single g16 shape for forced native MMA"
            );
            vec![KernelMode::Baseline, KernelMode::Mma16]
        }
        Ok(value @ ("shared-1" | "shared-2" | "shared-4" | "shared-8")) => {
            let warps = value["shared-".len()..].parse().unwrap();
            vec![KernelMode::Baseline, KernelMode::SharedMma { warps }]
        }
        Ok(value @ ("packed-1" | "packed-2" | "packed-4" | "packed-8")) => {
            assert!(
                SHAPES
                    .iter()
                    .any(|shape| Some(shape.label) == label.as_deref() && shape.width == 16),
                "select a single g16 shape for packed native MMA"
            );
            let warps = value["packed-".len()..].parse().unwrap();
            vec![
                KernelMode::G05p,
                KernelMode::SharedMma { warps },
                KernelMode::PackedMma16 { warps },
                KernelMode::PackedMma16Weights { warps },
            ]
        }
        Ok("packed-direct") => {
            assert!(
                SHAPES
                    .iter()
                    .any(|shape| Some(shape.label) == label.as_deref() && shape.width == 16),
                "select a single g16 shape for packed native MMA"
            );
            vec![
                KernelMode::G04p,
                KernelMode::G05p,
                KernelMode::PackedMma16Direct,
            ]
        }
        Ok(value) => panic!("unknown benchmark mode {value}"),
    };
    let shapes = SHAPES
        .into_iter()
        .filter(|shape| label.as_deref().is_none_or(|label| label == shape.label))
        .map(|shape| time_shape(shape, &batches, &modes))
        .collect::<Vec<_>>();
    println!(
        r#"
{{"benchmark":"projection_breakdown","shapes":[{}]}}"#,
        shapes.join(",")
    );
}

fn reuse_round(numerator: i128, divisor: i128) -> i128 {
    let magnitude = numerator.abs();
    let quotient = magnitude / divisor;
    let remainder = magnitude % divisor;
    let increment =
        remainder > divisor - remainder || (remainder == divisor - remainder && quotient % 2 == 1);
    numerator.signum() * (quotient + i128::from(increment))
}

struct ReuseReference {
    outputs: [Vec<ProjectionOutput>; 2],
    sums: Vec<i128>,
    flags: Vec<u8>,
    dp4a_issued: [u64; 2],
}

fn reuse_reference(
    weights: ProjectionWeights<'_>,
    bands: &[Range<usize>; 2],
    inputs: &[&[i32]],
) -> ReuseReference {
    let width = weights.group_width();
    let groups = weights.columns / width;
    let packed = inputs
        .iter()
        .map(|input| {
            let peaks: Vec<_> = input
                .chunks_exact(width)
                .map(|group| group.iter().map(|value| value.abs()).max().unwrap())
                .collect();
            let codes: Vec<_> = input
                .iter()
                .enumerate()
                .map(|(index, &value)| {
                    let peak = peaks[index / width];
                    if peak == 0 {
                        0
                    } else {
                        reuse_round(i128::from(value) * 127, i128::from(peak)) as i8
                    }
                })
                .collect();
            (codes, peaks)
        })
        .collect::<Vec<_>>();
    let mut sums = Vec::new();
    let mut flags = Vec::new();
    let mut dp4a_issued = [0; 2];
    let mut projection = 0;
    let outputs = bands.each_ref().map(|band| {
        let start = sums.len();
        sums.resize(start + band.len() * inputs.len(), 0);
        for (index, row) in band.clone().enumerate() {
            let mut group = 0;
            for segment in weights.row_segments(row).unwrap() {
                for (weight_codes, &scale) in segment.codes.chunks_exact(width).zip(segment.scales)
                {
                    let word = group * width;
                    for (token, (codes, peaks)) in packed.iter().enumerate() {
                        if scale != 0 && peaks[group] != 0 {
                            dp4a_issued[projection] += 2 * width.next_multiple_of(4) as u64;
                        }
                        let dot: i32 = weight_codes
                            .iter()
                            .zip(&codes[word..word + width])
                            .map(|(&w, &a)| i32::from(w) * i32::from(a))
                            .sum();
                        // Start a new signed dot for each independently
                        // scaled group, including across physical tile segments.
                        sums[start + token * band.len() + index] +=
                            i128::from(dot) * i128::from(scale) * i128::from(peaks[group]);
                    }
                    group += 1;
                }
            }
            assert_eq!(group, groups, "row {row}: logical group count");
        }
        let limit = i128::from(ACTIVATION_MAX);
        projection += 1;
        sums[start..]
            .chunks_exact(band.len())
            .map(|token| {
                let mut saturations = 0;
                let values = token
                    .iter()
                    .map(|&sum| {
                        let rounded = reuse_round(sum, 270_599_716_864);
                        let clamped = rounded.clamp(-limit, limit);
                        let flag = u8::from(rounded != clamped);
                        flags.push(flag);
                        saturations += u64::from(flag);
                        clamped as i32
                    })
                    .collect();
                ProjectionOutput {
                    values,
                    saturations,
                }
            })
            .collect()
    });
    ReuseReference {
        outputs,
        sums,
        flags,
        dp4a_issued,
    }
}

fn reuse_fixture(shape: Shape, store: Option<&Store>) -> QuantizedMatrix {
    let started = Instant::now();
    let mut state = 0xc98d_f732;
    let mut weights = (0..shape.rows * shape.columns)
        .map(|_| f32::from_bits(0x3e00_0000 | (next(&mut state) & 0x807f_ffff)))
        .collect::<Vec<_>>();
    // The first and last groups cancel before the sole division. Their
    // activation peaks and weight scales differ, across a packing stage
    // for the down projection and across tile columns for the head.
    weights[..shape.columns].fill(0.0);
    weights[..shape.width].fill(16.0);
    weights[shape.columns - shape.width..shape.columns].fill(-8.0);
    weights[shape.columns..2 * shape.columns].fill(16.0);
    weights[2 * shape.columns..3 * shape.columns].fill(-16.0);
    let geometry = shape.geometry();
    if let Some(store) = store {
        let fields = (0..geometry.chunk_count())
            .map(|index| {
                store
                    .put_field(&geometry.gather(index, &weights).unwrap())
                    .unwrap()
            })
            .collect::<Vec<_>>();
        let written = started.elapsed();
        let started = Instant::now();
        weights.fill(f32::NAN);
        for (index, digest) in fields.into_iter().enumerate() {
            let bytes = store
                .read_field(digest, geometry.chunk_elements(index).unwrap())
                .unwrap();
            geometry.scatter(index, &bytes, &mut weights).unwrap();
        }
        println!(
            "P70CG {} fixture_write_ns={} verified_field_read_ns={} fields={} raw_bytes={}",
            shape.label,
            written.as_nanos(),
            started.elapsed().as_nanos(),
            geometry.chunk_count(),
            geometry.elements() * 4
        );
    }
    let started = Instant::now();
    let matrix =
        QuantizedMatrix::with_profile(Profile::Nacre, shape.name, geometry, &weights).unwrap();
    println!(
        "P70CG {} weight_quantize_ns={}",
        shape.label,
        started.elapsed().as_nanos()
    );
    matrix
}

fn reuse_inputs(columns: usize, width: usize, tokens: usize) -> Vec<Vec<i32>> {
    let mut state = 0x67af_d942;
    let mut inputs: Vec<Vec<i32>> = (0..tokens)
        .map(|_| {
            (0..columns)
                .map(|_| next(&mut state) as i32 % 65_536)
                .collect()
        })
        .collect();
    if columns >= 2 * width {
        inputs[0][..width].fill(65_536);
        inputs[0][columns - width..].fill(2 * 65_536);
    }
    if tokens > 1 {
        inputs[1].fill(ACTIVATION_MAX);
    }
    if tokens > 2 {
        inputs[2][..width].fill(0);
    }
    inputs
}

fn reuse_modes(width: usize) -> Vec<(KernelMode, KernelPath)> {
    let mut modes = vec![(KernelMode::Dp4a, KernelPath::Dp4a)];
    match width {
        16 => modes.extend([
            (KernelMode::Mma16, KernelPath::Mma16),
            (KernelMode::PackedMma16Direct, KernelPath::Mma16PackedDirect),
        ]),
        32 | 64 => modes.push((KernelMode::DirectMma32, KernelPath::Mma)),
        _ => return modes,
    }
    for warps in [1, 2, 4, 8] {
        modes.push((KernelMode::SharedMma { warps }, KernelPath::MmaShared));
        if width == 16 {
            modes.extend([
                (KernelMode::PackedMma16 { warps }, KernelPath::Mma16Packed),
                (
                    KernelMode::PackedMma16Weights { warps },
                    KernelPath::Mma16PackedWeights,
                ),
            ]);
        }
    }
    modes
}

fn reuse_host_edges() {
    for groups in [
        PACKED_K16_GROUP_CUTOFF - 1,
        PACKED_K16_GROUP_CUTOFF,
        PACKED_K16_GROUP_CUTOFF + 1,
    ] {
        for (mode, path) in reuse_modes(16) {
            let observed = group_reuse_path(512, groups, 16, 9, mode);
            let packed = matches!(
                path,
                KernelPath::Mma16Packed
                    | KernelPath::Mma16PackedWeights
                    | KernelPath::Mma16PackedDirect
            );
            if packed && groups > PACKED_K16_GROUP_CUTOFF {
                assert_eq!(
                    group_reuse_local_error(&observed.unwrap_err()),
                    &Error::Projection("CUDA packed k16 row exceeds accumulator bound"),
                );
            } else {
                assert_eq!(observed.unwrap(), path);
            }
        }
        let automatic = group_reuse_path(512, groups, 16, 9, KernelMode::Auto).unwrap();
        if groups > PACKED_K16_GROUP_CUTOFF {
            assert!(matches!(
                automatic,
                KernelPath::Mma16 | KernelPath::MmaShared
            ));
        } else {
            assert!(matches!(
                automatic,
                KernelPath::Mma16 | KernelPath::Mma16Packed
            ));
        }
    }
    assert!(group_reuse_path(512, 8, 64, 9, KernelMode::PackedMma16Direct).is_err());
    assert!(group_reuse_path(512, 32, 16, 9, KernelMode::DirectMma32).is_err());
}

fn reuse_payload(
    weights: ProjectionWeights<'_>,
    bands: &[Range<usize>; 2],
    tokens: usize,
    trace: bool,
) -> usize {
    let cells = (bands[0].len() + bands[1].len()) * tokens;
    let packed = (weights.rows + tokens)
        * (weights.columns / weights.group_width())
        * (4 * weights.group_width().div_ceil(4) + 4);
    let demand = packed + cells * if trace { 20 } else { 4 } + cells.next_multiple_of(4);
    for budget in [0, demand - 1, demand, demand + 1] {
        let result = GroupReuseBenchmark::plan(weights, bands, tokens, trace, budget);
        if budget < demand {
            assert_eq!(
                group_reuse_local_error(&result.unwrap_err()),
                &Error::Allocation("CUDA group reuse device budget")
            );
        } else {
            assert_eq!(result.unwrap().total_bytes(), demand);
        }
    }
    demand
}

#[test]
fn cuda_group_reuse_cpu_controls() {
    reuse_host_edges();
    let shape = SHAPES[7];
    let matrix = reuse_fixture(shape, None);
    let view = matrix.view();
    let inputs = reuse_inputs(shape.columns, shape.width, 3);
    let refs = inputs.iter().map(Vec::as_slice).collect::<Vec<_>>();
    let bands = [0..17, 15..32];
    let expected = reuse_reference(view, &bands, &refs);
    assert_eq!(expected.sums[0], 0);
    assert_eq!(&expected.flags[17 + 1..17 + 3], [1, 1]);
    for (band, output) in bands.iter().zip(&expected.outputs) {
        let mut view = view;
        view.first_row = band.start;
        view.rows = band.len();
        for (input, output) in refs.iter().zip(output) {
            assert_eq!(&GroupProjector.project(view, input).unwrap(), output);
        }
    }
    for trace in [false, true] {
        let small = reuse_payload(view, &bands, 1, trace);
        let large = reuse_payload(view, &bands, 3, trace);
        assert!(small < large);
        assert!(GroupReuseBenchmark::plan(view, &bands, usize::MAX, trace, usize::MAX).is_err());
        assert!(GroupReuseBenchmark::plan(view, &bands, 0, trace, usize::MAX).is_err());
    }
    println!("P70CG CPU control actual_device_launches=0 uploads=0 downloads=0");
}

fn verify_reuse(
    actual: &[Vec<ProjectionOutput>; 2],
    timing: &GroupReuseTiming,
    expected: &ReuseReference,
    bands: &[Range<usize>; 2],
    tokens: usize,
    path: KernelPath,
    trace: bool,
) {
    assert_eq!(timing.paths, [path; 2]);
    assert_eq!(timing.attempted_launches, 2);
    assert_eq!(timing.submitted_launches, 2);
    assert_eq!(timing.completed_launches, 2);
    assert_eq!(timing.waits, 1);
    assert_eq!(timing.failed_waits, 0);
    assert_eq!(timing.before_readback, TransferCounts::default());
    let cells = (bands[0].len() + bands[1].len()) * tokens;
    assert_eq!(
        timing.transfers,
        TransferCounts {
            downloads: 1,
            download_bytes: cells * if trace { 20 } else { 4 } + cells.next_multiple_of(4),
            ..Default::default()
        }
    );
    assert_eq!(timing.flags.len(), cells);
    assert_eq!(timing.sums.len(), if trace { cells } else { 0 });
    let mut base = 0;
    for (projection, band) in bands.iter().enumerate() {
        for token in 0..tokens {
            for (relative, row) in band.clone().enumerate() {
                let cell = base + token * band.len() + relative;
                assert_eq!(
                    timing.flags[cell], expected.flags[cell],
                    "projection {projection}, token {token}, row {row}: clamp"
                );
                if trace {
                    assert_eq!(
                        timing.sums[cell], expected.sums[cell],
                        "projection {projection}, token {token}, row {row}: i128 sum"
                    );
                }
            }
        }
        base += tokens * band.len();
    }
    for (actual, expected) in actual.iter().zip(&expected.outputs) {
        check_outputs(actual, expected, digest(expected));
    }
}

fn reuse_loss(
    outputs: &[ProjectionOutput],
    head: Option<ProjectionWeights<'_>>,
    order: Option<&[usize]>,
) -> (Vec<Option<u64>>, [u64; 2]) {
    let mut totals = [0_u64; 2];
    let positions = outputs
        .iter()
        .enumerate()
        .map(|(token, output)| {
            let token = order.map_or(token, |order| order[token]);
            let sequence = token % 2;
            let position = token / 2;
            if position == 0 {
                return None; // unscored context, keep the position in order
            }
            let target = if sequence == 0 { 0 } else { V as u32 - 1 };
            let projected;
            let logits = if let Some(head) = head {
                projected = GroupProjector.project(head, &output.values).unwrap();
                &projected.values
            } else {
                &output.values
            };
            let loss = token_loss(logits, target).unwrap();
            totals[sequence] = totals[sequence].checked_add(loss).unwrap();
            Some(loss)
        })
        .collect();
    (positions, totals)
}

struct ReuseCase<'a> {
    label: &'a str,
    weights: ProjectionWeights<'a>,
    bands: [Range<usize>; 2],
    inputs: &'a [&'a [i32]],
    head: Option<ProjectionWeights<'a>>,
    full_loss: bool,
    order: Option<&'a [usize]>,
}

impl ReuseCase<'_> {
    fn prepare(&self, trace: bool, extra_byte: bool) -> GroupReuseBenchmark {
        let demand = reuse_payload(self.weights, &self.bands, self.inputs.len(), trace);
        let capacity = CudaProjector::device_capacity(0).expect("measure CUDA memory");
        assert!(
            demand + usize::from(extra_byte) <= capacity.free_bytes,
            "{}: demand {demand}, free {}",
            self.label,
            capacity.free_bytes
        );
        let (gpu, setup) = GroupReuseBenchmark::prepare(
            0,
            self.weights,
            self.bands.clone(),
            self.inputs,
            trace,
            demand + usize::from(extra_byte),
        )
        .unwrap_or_else(|error| {
            panic!(
                "P70CG {} prepare trace={trace} tokens={} budget={}: {error}",
                self.label,
                self.inputs.len(),
                demand + usize::from(extra_byte)
            )
        });
        assert!(
            setup.device.name.contains("RTX PRO 6000"),
            "expected RTX PRO 6000 at ordinal 0, found {:?}",
            setup.device.name,
        );
        assert_eq!(setup.device.nvrtc_version.0, 13);
        assert_eq!(setup.device.driver_api_version / 1000, 13);
        assert_eq!(setup.payload.total_bytes(), demand);
        assert_eq!(
            setup.transfers,
            TransferCounts {
                uploads: 4,
                upload_bytes: setup.payload.weight_bytes + setup.payload.input_bytes,
                ..Default::default()
            },
        );
        println!(
            "P70CG {} trace={trace} tokens={} setup={setup:?} free_bytes={} total_bytes={} sm_count={}",
            self.label,
            self.inputs.len(),
            capacity.free_bytes,
            capacity.total_bytes,
            capacity.multiprocessors
        );
        gpu
    }

    fn verify(
        &self,
        output: &[Vec<ProjectionOutput>; 2],
        stats: &GroupReuseTiming,
        expected: &ReuseReference,
        path: KernelPath,
        trace: bool,
    ) {
        verify_reuse(
            output,
            stats,
            expected,
            &self.bands,
            self.inputs.len(),
            path,
            trace,
        );
    }

    fn compare_losses(&self, output: &[ProjectionOutput], expected: &(Vec<Option<u64>>, [u64; 2])) {
        let actual = reuse_loss(output, self.head, self.order);
        for (token, (observed, reference)) in actual.0.iter().zip(&expected.0).enumerate() {
            let token = self.order.map_or(token, |order| order[token]);
            assert_eq!(
                observed,
                reference,
                "sequence {} position {} loss",
                token % 2,
                token / 2
            );
        }
        assert_eq!(actual, *expected, "ordered sequence totals");
    }

    fn failed(&self, stage: &str, mode: KernelMode, error: &dyn std::fmt::Display) -> ! {
        panic!(
            "P70CG {} {stage} mode={mode:?} tokens={} bands={:?}: {error}",
            self.label,
            self.inputs.len(),
            self.bands
        )
    }

    fn check(&self, repeats: usize, faults: bool) {
        let started = Instant::now();
        let expected = reuse_reference(self.weights, &self.bands, self.inputs);
        let reference_wall = started.elapsed();
        let expected_loss = self
            .full_loss
            .then(|| reuse_loss(&expected.outputs[0], self.head, self.order));
        println!(
            "P70CG {} CPU i128 reference_ns={} actual_device_launches=0 host_continuation={} outputs_digest={:016x}",
            self.label,
            reference_wall.as_nanos(),
            self.full_loss,
            digest(&expected.outputs[0])
        );
        let modes = reuse_modes(self.weights.group_width());
        {
            let mut trace = self.prepare(true, false);
            for &(mode, path) in &modes {
                let mut stats = GroupReuseTiming::default();
                let output = trace
                    .run(mode, GroupReuseFault::None, &mut stats)
                    .unwrap_or_else(|error| self.failed("trace run", mode, &error));
                self.verify(&output, &stats, &expected, path, true);
                println!(
                    "P70CG {} trace mode={mode:?} path={path:?} launches={} waits={} readback={:?}",
                    self.label, stats.completed_launches, stats.waits, stats.transfers
                );
            }
        }
        let mut gpu = self.prepare(false, false);
        for &(mode, path) in &modes {
            let unprofiled = gpu
                .run_unprofiled(mode)
                .unwrap_or_else(|error| self.failed("unprofiled run", mode, &error));
            assert_eq!(
                unprofiled, expected.outputs,
                "{mode:?} unprofiled values and saturation counts"
            );
            let mut stats = GroupReuseTiming::default();
            let started = Instant::now();
            let output = gpu
                .run(mode, GroupReuseFault::None, &mut stats)
                .unwrap_or_else(|error| self.failed("warmup run", mode, &error));
            self.verify(&output, &stats, &expected, path, false);
            if repeats == 0
                && let Some(expected_loss) = &expected_loss
            {
                self.compare_losses(&output[0], expected_loss);
            }
            println!(
                "P70CG {} mode={mode:?} warmup_checked_ns={}",
                self.label,
                started.elapsed().as_nanos()
            );
        }

        // Rotate the order across repeats and retain every sample as soon
        // as checked, including samples from candidates that lose.
        let mut samples = vec![Vec::new(); modes.len()];
        for trial in 0..repeats {
            for offset in 0..modes.len() {
                let index = (trial + offset) % modes.len();
                let (mode, path) = modes[index];
                let mut stats = GroupReuseTiming::default();
                let started = Instant::now();
                let output = gpu
                    .run(mode, GroupReuseFault::None, &mut stats)
                    .unwrap_or_else(|error| self.failed("timed run", mode, &error));
                let finished_pair = started.elapsed();
                self.verify(&output, &stats, &expected, path, false);
                let checked_wall = started.elapsed();
                let tokens = self.inputs.len();
                for (projection, band) in self.bands.iter().enumerate() {
                    let useful =
                        2 * band.len() as u64 * tokens as u64 * self.weights.columns as u64;
                    let tile_ops = issued_ops(
                        band.len() as u64,
                        self.weights.columns as u64,
                        self.weights.group_width() as u64,
                        tokens as u64,
                        path,
                    );
                    let issued = if path == KernelPath::Dp4a {
                        expected.dp4a_issued[projection]
                    } else {
                        tile_ops
                    };
                    assert!(issued > 0);
                    assert!(!stats.kernels[projection].is_zero());
                    let resources = &stats.resources[projection];
                    assert!(resources.grid_blocks > 0 && resources.max_active_blocks_per_sm > 0);
                    println!(
                        "P70CG {} worker=0 ordinal=0 trial={trial} mode={mode:?} path={path:?} projection={projection} band={band:?} tokens={tokens} event_ns={} weight_passes={} logical_ops={useful} issued_ops={issued} padded_ops={} zero_skipped_ops={} resources={}",
                        self.label,
                        stats.kernels[projection].as_nanos(),
                        logical_weight_passes(tokens, path, resources.threads_per_block),
                        tile_ops - useful,
                        tile_ops - issued,
                        resource_json(resources),
                    );
                }
                println!(
                    "P70CG {} trial={trial} mode={mode:?} submitted={} completed={} waits={} failed_waits={} wait_ns={} pair_wall_ns={} checked_wall_ns={} transfers={:?} digest={:016x} cpu_retry=0",
                    self.label,
                    stats.submitted_launches,
                    stats.completed_launches,
                    stats.waits,
                    stats.failed_waits,
                    stats.wait_wall.as_nanos(),
                    finished_pair.as_nanos(),
                    checked_wall.as_nanos(),
                    stats.transfers,
                    digest(&output[0]),
                );
                samples[index].push((stats.kernels[0], checked_wall));
            }
        }
        if repeats > 0 {
            for ((mode, path), samples) in modes.iter().zip(&samples) {
                let (median_event, worst_event) =
                    median_worst(samples.iter().map(|s| s.0).collect());
                let (median_wall, worst_wall) = median_worst(samples.iter().map(|s| s.1).collect());
                println!(
                    "P70CG {} mode={mode:?} path={path:?} median_event_ns={} worst_event_ns={} median_checked_ns={} worst_checked_ns={}",
                    self.label,
                    median_event.as_nanos(),
                    worst_event.as_nanos(),
                    median_wall.as_nanos(),
                    worst_wall.as_nanos(),
                );
            }
        }
        if repeats > 0
            && let Some(expected_loss) = &expected_loss
        {
            let mut candidates = modes
                .iter()
                .copied()
                .zip(&samples)
                .map(|(mode, samples)| {
                    let event = median_worst(samples.iter().map(|s| s.0).collect()).0;
                    (event, mode)
                })
                .collect::<Vec<_>>();
            candidates.sort_by_key(|(event, _)| *event);
            let best = candidates[0].1;
            let wide = modes[1];
            let compare = if best == wide {
                [wide, modes[0]]
            } else {
                [wide, best]
            };
            let mut through_losses = [Vec::new(), Vec::new()];
            for trial in 0..repeats {
                for offset in 0..compare.len() {
                    let index = (trial + offset) % compare.len();
                    let (mode, path) = compare[index];
                    let mut stats = GroupReuseTiming::default();
                    let started = Instant::now();
                    let output = gpu
                        .run(mode, GroupReuseFault::None, &mut stats)
                        .unwrap_or_else(|error| self.failed("continuation run", mode, &error));
                    self.verify(&output, &stats, &expected, path, false);
                    let projected = started.elapsed();
                    self.compare_losses(&output[0], expected_loss);
                    let checked = started.elapsed();
                    through_losses[index].push(checked);
                    println!(
                        "P70CG {} continuation mode={mode:?} trial={trial} through_losses_ns={} host_loss_ns={} totals={:?}",
                        self.label,
                        checked.as_nanos(),
                        (checked - projected).as_nanos(),
                        expected_loss.1,
                    );
                }
            }
            for ((mode, _), samples) in compare.into_iter().zip(through_losses) {
                let (median, worst) = median_worst(samples);
                println!(
                    "P70CG {} continuation mode={mode:?} median_through_losses_ns={} worst_through_losses_ns={}",
                    self.label,
                    median.as_nanos(),
                    worst.as_nanos()
                );
            }
        }
        if faults {
            self.check_failure(gpu, &expected, &modes);
        }
    }

    fn check_failure(
        &self,
        mut gpu: GroupReuseBenchmark,
        expected: &ReuseReference,
        modes: &[(KernelMode, KernelPath)],
    ) {
        let (mode, path) = modes[modes.len() - 1];
        let mut stats = GroupReuseTiming::default();
        for (fault, error) in [
            (
                GroupReuseFault::AfterFirstLaunch,
                "injected CUDA pair launch failure",
            ),
            (
                GroupReuseFault::CancelAfterFirstLaunch,
                "CUDA pair cancelled",
            ),
        ] {
            let failed = gpu.run(mode, fault, &mut stats).unwrap_err();
            assert_eq!(group_reuse_local_error(&failed), &Error::Projection(error));
            assert_eq!(
                (
                    stats.attempted_launches,
                    stats.submitted_launches,
                    stats.completed_launches
                ),
                (1, 1, 1)
            );
            assert_eq!((stats.waits, stats.failed_waits), (1, 0));
            assert_eq!(stats.transfers, TransferCounts::default());
            assert!(stats.flags.is_empty() && stats.sums.is_empty());
            println!(
                "P70CG {} {fault:?} local_error={failed} attempted=1 completed=1 committed=0 readbacks=0",
                self.label
            );
            let retry = gpu
                .run(mode, GroupReuseFault::None, &mut stats)
                .unwrap_or_else(|error| self.failed("retry after local failure", mode, &error));
            self.verify(&retry, &stats, expected, path, false);
        }

        let failed = gpu
            .run(mode, GroupReuseFault::Completion, &mut stats)
            .unwrap_err();
        assert_eq!(
            group_reuse_local_error(&failed),
            &Error::Projection("injected CUDA pair completion failure")
        );
        assert_eq!(
            (
                stats.attempted_launches,
                stats.submitted_launches,
                stats.completed_launches
            ),
            (2, 2, 0)
        );
        assert_eq!((stats.waits, stats.failed_waits), (1, 1));
        assert_eq!((stats.transfers.uploads, stats.transfers.downloads), (0, 1));
        assert!(stats.flags.is_empty() && stats.sums.is_empty());
        println!(
            "P70CG {} failed completion attempted=2 confirmed_completed=0 committed=0 attempted_readbacks=1",
            self.label
        );
        assert_eq!(
            group_reuse_local_error(
                &gpu.run(mode, GroupReuseFault::None, &mut stats)
                    .unwrap_err()
            ),
            &Error::Projection("CUDA device quarantined after failed synchronization")
        );
        assert_eq!(stats.attempted_launches, 0);
        drop(gpu);

        // Explicit permissive replay of both projections from the same
        // immutable inputs after the failed device worker is drained.
        let replay = self.bands.each_ref().map(|band| {
            let mut view = self.weights;
            view.first_row += band.start;
            view.rows = band.len();
            self.inputs
                .iter()
                .map(|input| GroupProjector.project(view, input).unwrap())
                .collect::<Vec<_>>()
        });
        assert_eq!(replay, expected.outputs);
        println!(
            "P70CG {} permissive CPU replay projections=2 rows={} actual_device_launches=0",
            self.label,
            2 * self.inputs.len()
        );

        let mut healthy = self.prepare(false, true);
        let output = healthy
            .run(mode, GroupReuseFault::None, &mut stats)
            .unwrap_or_else(|error| self.failed("retry on a fresh device", mode, &error));
        self.verify(&output, &stats, expected, path, false);
    }
}

const TINY_DOWN: &str = "layers.0.mlp.down_proj.weight";

fn reuse_release(manifest: &Manifest, height: u64) -> Release {
    Release::new(
        3,
        0,
        [height as u8; 32],
        Point {
            height,
            model: manifest.model_hash(),
        },
    )
    .unwrap()
}

fn apply_reuse_patch(
    store: &Store,
    snapshot: &QuantizedWeights,
    from: &Manifest,
    to: &Manifest,
    height: u64,
) -> QuantizedWeights {
    let patch = Patch::build(
        reuse_release(from, height),
        reuse_release(to, height + 1),
        from,
        to.clone(),
    )
    .unwrap();
    let verified = patch.verify(from, |_, _| Ok(())).unwrap();
    snapshot.requantize(store, &verified).unwrap()
}

fn tiny_reuse_versions(
    root: &std::path::Path,
    mut check: impl FnMut(&str, &QuantizedWeights, &[Vec<i32>]) -> ReuseReference,
) {
    let store = Store::open(root)
        .unwrap_or_else(|error| panic!("P70CG open tiny store {}: {error}", root.display()));
    let mut tiny = super::dense_tiny();
    tiny.tensor_mut(TINY_DOWN).unwrap()[..16].fill(1.0);
    let genesis = store.ingest(&tiny).unwrap();
    let started = Instant::now();
    let initial = QuantizedWeights::from_store(&store, &genesis).unwrap();
    println!(
        "P70CG tiny verified_load_ns={}",
        started.elapsed().as_nanos()
    );
    let original = initial.matrix(TINY_DOWN).unwrap();
    let inputs = reuse_inputs(original.columns, original.group_width(), 5);
    let before = check("tiny-initial", &initial, &inputs);
    tiny.tensor_mut(TINY_DOWN).unwrap()[0] = 2.0;
    let changed = store.ingest(&tiny).unwrap();
    let patched = apply_reuse_patch(&store, &initial, &genesis, &changed, 0);
    let after = check("tiny-changed-group", &patched, &inputs);
    assert_ne!(before.sums[0], after.sums[0], "changed group had no effect");
    for token in 0..inputs.len() {
        let start = token * original.rows;
        assert_eq!(
            before.sums[start + 1..start + original.rows],
            after.sums[start + 1..start + original.rows],
            "token {token}: a row outside the edited group changed",
        );
    }

    let rollback = apply_reuse_patch(&store, &patched, &changed, &genesis, 1);
    let rolled_back = check("tiny-rollback", &rollback, &inputs);
    assert_eq!(rolled_back.outputs, before.outputs);
    assert_eq!(rolled_back.sums, before.sums);
    drop(store);
    let started = Instant::now();
    let reopened = Store::open(root).unwrap();
    let stored_genesis = reopened.read_manifest(genesis.model_hash()).unwrap();
    let cold = QuantizedWeights::from_store(&reopened, &stored_genesis).unwrap();
    println!(
        "P70CG tiny reopened_verify_ns={}",
        started.elapsed().as_nanos()
    );
    let reopened_result = check("tiny-reopened", &cold, &inputs);
    assert_eq!(reopened_result.sums, before.sums);

    let mut tiny = reopened.materialize(&stored_genesis).unwrap();
    tiny.grow_intermediate(Block::Main(0), original.columns + original.group_width())
        .unwrap();
    let grown = reopened.ingest(&tiny).unwrap();
    let grown = apply_reuse_patch(&reopened, &cold, &stored_genesis, &grown, 2);
    let grown_view = grown.matrix(TINY_DOWN).unwrap();
    for row in 0..original.rows {
        let (old_codes, old_scales) = groups_for_row(original, row);
        let (grown_codes, grown_scales) = groups_for_row(grown_view, row);
        assert_eq!(
            old_codes,
            grown_codes[..old_codes.len()],
            "grown row {row} codes"
        );
        assert_eq!(
            old_scales,
            grown_scales[..old_scales.len()],
            "grown row {row} scales"
        );
    }
    let grown_inputs = inputs
        .iter()
        .cloned()
        .map(|mut input| {
            input.resize(grown_view.columns, 0);
            input
        })
        .collect::<Vec<_>>();
    let grown_result = check("tiny-grown", &grown, &grown_inputs);
    assert_eq!(grown_result.outputs, before.outputs);
    assert_eq!(grown_result.sums, before.sums);
}

fn groups_for_row(weights: ProjectionWeights<'_>, row: usize) -> (Vec<i8>, Vec<u32>) {
    let mut codes = Vec::new();
    let mut scales = Vec::new();
    for segment in weights.row_segments(row).unwrap() {
        codes.extend_from_slice(segment.codes);
        scales.extend_from_slice(segment.scales);
    }
    (codes, scales)
}

fn check_reuse_tile_edges() {
    for (groups, tokens) in [
        (15, 15),
        (16, 16),
        (17, 17),
        (17, 31),
        (17, 32),
        (17, 63),
        (17, 64),
    ] {
        let shape = Shape {
            label: "down-tile-edges",
            name: "fixture.edge.down_proj.weight",
            rows: 33,
            columns: 16 * groups,
            width: 16,
        };
        let matrix = reuse_fixture(shape, None);
        let inputs = reuse_inputs(shape.columns, shape.width, tokens);
        let refs = inputs.iter().map(Vec::as_slice).collect::<Vec<_>>();
        let case = ReuseCase {
            label: shape.label,
            weights: matrix.view(),
            bands: [0..31, 1..33],
            inputs: &refs,
            head: None,
            full_loss: false,
            order: None,
        };
        case.check(0, false);
    }
}

struct ReuseScratch(std::path::PathBuf);

impl ReuseScratch {
    /// A private store directory per test, removed on drop. The CPU control
    /// and the device gate run in parallel threads of one process, so the
    /// process ID alone collides.
    fn new() -> Self {
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::time::{SystemTime, UNIX_EPOCH};

        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "p70g-{}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |since| since.as_nanos()),
        ));
        // create_dir refuses an existing path, so a test never adopts or
        // removes another test's store.
        std::fs::create_dir(&path)
            .unwrap_or_else(|error| panic!("P70CG create store {}: {error}", path.display()));
        Self(path)
    }
}

impl Drop for ReuseScratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn cuda_group_reuse_authenticated_cpu_control() {
    let scratch = ReuseScratch::new();
    tiny_reuse_versions(&scratch.0, |label, snapshot, inputs| {
        let weights = snapshot.matrix(TINY_DOWN).unwrap();
        let bands = [0..weights.rows, 1..weights.rows - 1];
        let refs = inputs.iter().map(Vec::as_slice).collect::<Vec<_>>();
        let reference = reuse_reference(weights, &bands, &refs);
        for (input, expected) in refs.iter().zip(&reference.outputs[0]) {
            assert_eq!(&GroupProjector.project(weights, input).unwrap(), expected);
        }
        let losses = reuse_loss(
            &reference.outputs[0],
            Some(snapshot.matrix("lm_head.weight").unwrap()),
            None,
        );
        assert_eq!(losses.0.iter().flatten().count(), refs.len() - 2);
        println!(
            "P70CG {label} CPU control actual_device_launches=0 uploads=0 downloads=0 totals={:?}",
            losses.1
        );
        reference
    });
}

#[test]
#[ignore = "needs a CUDA device (RTX PRO 6000 at ordinal 0): run with --ignored on the CUDA qualification host"]
fn pilot_cuda_group_reuse() {
    assert!(
        device_available(0).expect("query CUDA ordinal 0"),
        "requires RTX PRO 6000 at CUDA ordinal 0",
    );
    let scratch = ReuseScratch::new();
    let store = Store::open(&scratch.0)
        .unwrap_or_else(|error| panic!("P70CG open store {}: {error}", scratch.0.display()));
    check_reuse_tile_edges();
    let launch_head = reuse_fixture(SHAPES[6], Some(&store));
    let launch_down = reuse_fixture(SHAPES[7], Some(&store));
    for (shape, matrix, continuation) in [
        (SHAPES[6], &launch_head, None),
        (SHAPES[7], &launch_down, Some(launch_head.view())),
    ] {
        let weights = matrix.view();
        let inputs = reuse_inputs(shape.columns, shape.width, 65);
        for (tokens, band_rows) in [(7, 15), (8, 16), (9, 17), (17, 17), (33, 17), (65, 17)] {
            let refs = inputs[..tokens]
                .iter()
                .map(Vec::as_slice)
                .collect::<Vec<_>>();
            let case = ReuseCase {
                label: shape.label,
                weights,
                bands: [0..shape.rows, 255..255 + band_rows],
                inputs: &refs,
                head: continuation,
                full_loss: matches!(tokens, 9 | 33),
                order: None,
            };
            case.check(if matches!(tokens, 9 | 33) { 5 } else { 0 }, tokens == 9);
        }
    }

    tiny_reuse_versions(&scratch.0, |label, snapshot, inputs| {
        let weights = snapshot.matrix(TINY_DOWN).unwrap();
        let head = snapshot.matrix("lm_head.weight").unwrap();
        let ordered = inputs.iter().map(Vec::as_slice).collect::<Vec<_>>();
        let order = [2, 0, 4, 1, 3];
        let reordered = order.map(|index| ordered[index]);
        let bands = [0..weights.rows, 1..weights.rows - 1];
        let case = ReuseCase {
            label,
            weights,
            bands: bands.clone(),
            inputs: &reordered,
            head: Some(head),
            full_loss: true,
            order: Some(&order),
        };
        case.check(0, false);
        if label == "tiny-initial" {
            let mut resumed = [Vec::new(), Vec::new()];
            for inputs in reordered.chunks(2) {
                let part = ReuseCase {
                    inputs,
                    bands: case.bands.clone(),
                    full_loss: false,
                    order: None,
                    ..case
                };
                let expected = reuse_reference(weights, &bands, inputs);
                let mut device = part.prepare(false, false);
                let mut stats = GroupReuseTiming::default();
                let mode = KernelMode::SharedMma { warps: 1 };
                let actual = device
                    .run(mode, GroupReuseFault::None, &mut stats)
                    .unwrap_or_else(|error| part.failed("resumed part", mode, &error));
                part.verify(&actual, &stats, &expected, KernelPath::MmaShared, false);
                for (all, part) in resumed.iter_mut().zip(actual) {
                    all.extend(part);
                }
            }
            let reference = reuse_reference(weights, &bands, &reordered);
            assert_eq!(resumed, reference.outputs);
            case.compare_losses(
                &resumed[0],
                &reuse_loss(&reference.outputs[0], Some(head), Some(&order)),
            );
            let single = ReuseCase {
                inputs: &reordered[..1],
                full_loss: false,
                ..case
            };
            single.check(0, false);
        }
        reuse_reference(weights, &bands, &ordered)
    });
}
