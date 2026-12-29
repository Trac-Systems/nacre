use nacre_scorer::arithmetic::ACTIVATION_MAX;
use nacre_scorer::weights::{DOT_DIVISOR, WEIGHT_MAX};
use nacre_scorer::{
    GroupProjector, ProjectionOutput, Projector, QuantizedMatrix, SaturationCounter, rn,
};
use nacre_store::Geometry;

use super::{CUDA_SOURCE, PackedRows};

mod head;

pub(crate) fn cuda_device_or_skip(test: &str) -> bool {
    let available = super::benchmark::device_available(0).unwrap();
    if !available {
        println!(
            r#"
{{"test":"{test}","skipped":"no_cuda_device"}}"#
        );
    }
    available
}

fn next(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

/// Mirror the final device arithmetic, including the early clamp before
/// narrowing to a single u64 division.
fn finish(sum: i128) -> (i32, u64) {
    const LIMIT: u64 = ACTIVATION_MAX as u64;
    const DIVISOR: u64 = DOT_DIVISOR as u64;
    const CUTOFF: u64 = LIMIT * DIVISOR + DIVISOR / 2;
    let magnitude = sum.unsigned_abs();
    let (rounded, clamped) = if magnitude > u128::from(CUTOFF) {
        (LIMIT, 1)
    } else {
        let magnitude = magnitude as u64;
        let q = magnitude / DIVISOR;
        let r = magnitude % DIVISOR;
        let rounded = q + u64::from(r > DIVISOR - r || (r == DIVISOR - r && q & 1 == 1));
        (rounded, 0)
    };
    let value = rounded as i32;
    (if sum < 0 { -value } else { value }, clamped)
}

fn reference_finish(sum: i128) -> (i32, u64) {
    let mut counter = SaturationCounter::default();
    let value = counter.sat(rn(sum, DOT_DIVISOR).unwrap()).unwrap();
    (value, counter.count().try_into().unwrap())
}

#[test]
fn packed_dimensions_accept_grown_rows_and_groups() {
    let rows = 16_385 * 64;
    assert!(PackedRows::supports_dimensions(rows, 8, 16));
    assert!(PackedRows::supports_dimensions(1, nacre_scorer::T + 1, 4));
    let groups = u32::MAX as usize / 16;
    assert!(PackedRows::supports_dimensions(1, groups, 16));
    assert!(!PackedRows::supports_dimensions(1, groups + 1, 16));
    assert!(!PackedRows::supports_dimensions(u32::MAX as usize, 1, 1));
}

pub(crate) fn two_column_down_projection() -> (QuantizedMatrix, QuantizedMatrix, [i32; 32]) {
    let mut weights = [0.0; 32];
    weights[0] = 1.0;
    weights[16] = 1.0 / 512.0;
    let mut input = [0; 32];
    input[0] = nacre_scorer::A;
    input[16] = nacre_scorer::A;
    let geometry = Geometry::linear(&[1, 32]).unwrap();
    (
        QuantizedMatrix::new("expert.down_proj.weight", geometry.clone(), &weights).unwrap(),
        QuantizedMatrix::new("expert", geometry, &weights).unwrap(),
        input,
    )
}

#[test]
fn down_projection_keeps_the_small_second_group() {
    let (grouped, combined, input) = two_column_down_projection();
    for (matrix, width, expected) in [(grouped, 16, 65_664), (combined, 32, 65_536)] {
        assert_eq!(matrix.view().group_width(), width);
        assert_eq!(
            GroupProjector.project(matrix.view(), &input).unwrap(),
            ProjectionOutput {
                values: vec![expected],
                saturations: 0
            }
        );
    }
}

#[test]
fn packed_dense_row_limit() {
    const CAP: usize = 536_870_896;
    let mut config = nacre_model::Config::nacre_tiny();
    config.layers[0].feed_forward = nacre_model::FeedForward::Dense { width: CAP + 16 };
    config.validate().unwrap();
    assert!(PackedRows::supports_dimensions(CAP, 1, 4));
    assert!(!PackedRows::supports_dimensions(CAP + 16, 1, 4));
}

#[test]
fn second_history_plane_offset_exceeds_u32() {
    let channels = 33_554_433_u32 * 64;
    let channel = channels - 128;
    assert_eq!(u64::from(channels) + u64::from(channel), 1_u64 << 32);
    // Both kernel accesses must widen the addition before indexing.
    assert!(CUDA_SOURCE.contains("taps[1] = past[u64(channels) + channel]"));
    assert!(CUDA_SOURCE.contains("past[u64(channels) + channel] = taps[1]"));
}

// Mirror the native wide-multiply sequence used by the new MMA kernels.
fn mma_term(dot: i32, m: u32, s: u32) -> i128 {
    let dm = i64::from(dot) * i64::from(m);
    let product = u64::from(dm as u32) * u64::from(s);
    let upper = i64::from((dm >> 32) as i32) * i64::from(s) + (product >> 32) as i64;
    let low = (u64::from(upper as u32) << 32) | u64::from(product as u32);
    (i128::from(upper >> 32) << 64) + i128::from(low)
}

#[test]
fn mma_wide_products_preserve_the_signed_group_term() {
    let activation_max = ACTIVATION_MAX as u32;
    let dot_max = 64 * 127 * 127;
    for dot in [-dot_max, -16 * 127 * 127, -1, 0, 1, 16 * 127 * 127, dot_max] {
        for m in [0, 1, 128, activation_max - 1, activation_max] {
            for s in [0, 1, 129, WEIGHT_MAX - 1, WEIGHT_MAX] {
                assert_eq!(
                    mma_term(dot, m, s),
                    i128::from(dot) * i128::from(m) * i128::from(s),
                    "dot={dot}, m={m}, s={s}"
                );
            }
        }
    }
    let mut state = 0x92fa_15ee_faed_e62b;
    let mut sum = 0;
    let mut reference = 0;
    for _ in 0..10_000 {
        let dot = (next(&mut state) % (2 * dot_max as u64 + 1)) as i32 - dot_max;
        let m = next(&mut state) as u32 % (activation_max + 1);
        let s = next(&mut state) as u32 % (WEIGHT_MAX + 1);
        let term = mma_term(dot, m, s);
        let expected = i128::from(dot) * i128::from(m) * i128::from(s);
        assert_eq!(term, expected);
        sum += term;
        reference += expected;
    }
    assert_eq!(sum, reference);
    assert_eq!(finish(sum), reference_finish(reference));
}

// Mirror the packed g16 PTX's two wide MADs and stage normalization.
// Check the intermediate bound too, where a wrap could lose 2^64
// before the final exact i128 reconstruction.
#[test]
fn packed16_deferred_carries_match_wide_sum() {
    let dot_max = 16 * 127 * 127;
    let activation_max = ACTIVATION_MAX as u32;
    let mut state = 0xa39e_78c1_f32d_09b6;
    for (count, pattern) in [
        (17, 0),
        (33, 1),
        (56, 2),
        (384, 3),
        (nacre_scorer::T / 16, 0),
        (nacre_scorer::T / 16, 1),
        (nacre_scorer::T / 16, 2),
        (nacre_scorer::T / 16, 3),
    ] {
        let mut low = 0u64;
        let mut high = 0i64;
        let mut exact = 0i128;
        for g in 0..count {
            let (dot, m, s) = match pattern {
                0 => (-dot_max, activation_max, WEIGHT_MAX),
                1 => (dot_max, activation_max, WEIGHT_MAX),
                2 => (
                    if (g / 16) % 2 == 0 { -dot_max } else { dot_max },
                    activation_max,
                    WEIGHT_MAX,
                ),
                _ => (
                    (next(&mut state) % (2 * dot_max as u64 + 1)) as i32 - dot_max,
                    next(&mut state) as u32 % (activation_max + 1),
                    next(&mut state) as u32 % (WEIGHT_MAX + 1),
                ),
            };
            let dm = i64::from(dot) * i64::from(m);
            low = low
                .checked_add(u64::from(dm as u32) * u64::from(s))
                .unwrap();
            high = high.checked_add((dm >> 32) * i64::from(s)).unwrap();
            exact += i128::from(dot) * i128::from(m) * i128::from(s);
            assert_eq!((i128::from(high) << 32) + i128::from(low), exact);
            if (g + 1) % 16 == 0 || g + 1 == count {
                high = high.checked_add((low >> 32) as i64).unwrap();
                low = u64::from(low as u32);
                assert_eq!((i128::from(high) << 32) + i128::from(low), exact);
            }
        }
        assert_eq!(
            finish((i128::from(high) << 32) + i128::from(low)),
            reference_finish(exact)
        );
    }

    // A previous normalized -1 term leaves all 32 low bits set.
    // Sixteen further negative dot*m=-1 products reach the exact u64
    // accumulator limit under the maximum permitted weight scale.
    let mut low = u64::from(u32::MAX);
    let mut high = -1i64;
    for _ in 0..16 {
        low = low
            .checked_add(u64::from(u32::MAX) * u64::from(WEIGHT_MAX))
            .unwrap();
        high -= i64::from(WEIGHT_MAX);
    }
    assert_eq!(low, u64::MAX);
    assert_eq!(
        (i128::from(high) << 32) + i128::from(low),
        -1 - 16 * i128::from(WEIGHT_MAX)
    );
}

#[test]
fn embedded_source_has_expected_entry_points_and_constants() {
    assert!(CUDA_SOURCE.contains("project_dp4a"));
    assert!(CUDA_SOURCE.contains("project_mma"));
    assert!(CUDA_SOURCE.contains("project_mma16"));
    assert!(CUDA_SOURCE.contains("project_mma16_packed"));
    assert!(CUDA_SOURCE.contains("project_mma_shared"));
    assert!(CUDA_SOURCE.contains("dp4a.s32.s32"));
    assert!(CUDA_SOURCE.contains("mma.sync.aligned.m16n8k16.row.col.s32.s8.s8.s32"));
    assert!(CUDA_SOURCE.contains("mma.sync.aligned.m16n8k32.row.col.s32.s8.s8.s32"));
    assert!(CUDA_SOURCE.contains("__int128"));
    assert!(CUDA_SOURCE.contains(&format!("DIVISOR = {DOT_DIVISOR}ULL")));
    assert!(CUDA_SOURCE.contains(&format!("LIMIT = {ACTIVATION_MAX}ULL")));
}

#[test]
#[cfg(target_os = "macos")]
fn no_cuda_device_returns_error() {
    let error = super::CudaProjector::from_projections(0, []).err().unwrap();
    assert!(error.to_string().contains("CUDA"));
}

#[test]
fn final_wide_rounding_and_saturation_match_reference() {
    let divisor = DOT_DIVISOR as i128;
    for q in [
        0,
        1,
        2,
        3,
        ACTIVATION_MAX - 1,
        ACTIVATION_MAX,
        ACTIVATION_MAX + 1,
    ] {
        for r in [
            0,
            divisor / 2 - 1,
            divisor / 2,
            divisor / 2 + 1,
            divisor - 1,
        ] {
            for sign in [1, -1] {
                let sum = sign * (i128::from(q) * divisor + r);
                assert_eq!(finish(sum), reference_finish(sum), "{sum}");
            }
        }
    }
    let term = i128::from(64 * 127 * 127) * i128::from(ACTIVATION_MAX) * i128::from(WEIGHT_MAX);
    assert_eq!(term, 4_648_867_736_950_958_718_976);
    for sum in [
        term,
        -term,
        term * (1 << 14),
        -term * (1 << 14),
        (1 << 86) - 1,
    ] {
        assert_eq!(finish(sum), reference_finish(sum));
    }
    let mut state = 0x8765_4321_1234_5678;
    for _ in 0..10_000 {
        // Generate values on both sides of the 64-bit boundary, including
        // cancellation of signed wide products before the final division.
        let d = next(&mut state) as i32 % 1_032_257;
        let m = next(&mut state) as u32 % (ACTIVATION_MAX as u32 + 1);
        let s = next(&mut state) as u32 % (WEIGHT_MAX + 1);
        let wide = i128::from(d) * i128::from(u64::from(m) * u64::from(s));
        let reference = i128::from(d) * i128::from(m) * i128::from(s);
        assert_eq!(wide, reference);
        let narrow = i128::from(next(&mut state) as i64);
        assert_eq!(finish(wide + narrow), reference_finish(reference + narrow));
        assert_eq!(finish(wide - reference + narrow), reference_finish(narrow));
    }
}

#[test]
fn packed_inputs_ties_padding_and_zero_groups() {
    let short = PackedRows::inputs(&[&[-254, 254]], 2, 2).unwrap();
    assert_eq!(short.codes, [0x0000_7f81]);
    assert_eq!(short.scales, [254]);
    let batch = PackedRows::inputs(&[&[254, 1, 3, -1, -3, 0, 0, 0], &[0; 8]], 8, 8).unwrap();
    assert_eq!(batch.codes, [0x0002_007f, 0x0000_00fe, 0, 0]);
    assert_eq!(batch.scales, [254, 0]);
    assert!(PackedRows::inputs(&[&[1; 7]], 8, 8).is_err());
    assert!(PackedRows::inputs(&[&[i32::MIN; 8]], 8, 8).is_err());
}

#[test]
fn timed_packing_matches_regular_packing() {
    let inputs: &[&[i32]] = &[&[254, 1, 3, -1, -3, 0, 0, 0], &[0; 8]];
    let regular = PackedRows::inputs(inputs, 8, 8).unwrap();
    let mut quantization = std::time::Duration::ZERO;
    let timed = PackedRows::inputs_with_timing(inputs, 8, 8, Some(&mut quantization)).unwrap();
    assert_eq!(timed.codes, regular.codes);
    assert_eq!(timed.scales, regular.scales);
    assert_eq!(timed.rows, regular.rows);
    assert_eq!(timed.groups, regular.groups);
    assert_eq!(timed.words, regular.words);
}

/// Compute the result using packed signed bytes and the same exact device
/// multiplication and finish steps, without any GPU dependency.
fn packed_project(weights: &PackedRows, inputs: &PackedRows, token: usize) -> ProjectionOutput {
    let mut values = Vec::new();
    let mut saturations = 0;
    for row in 0..weights.rows {
        let mut sum = 0i128;
        for group in 0..weights.groups {
            let w = row * weights.groups + group;
            let a = token * inputs.groups + group;
            let mut dot = 0i32;
            for j in 0..weights.words {
                let q = weights.codes[w * weights.words + j].to_le_bytes();
                let x = inputs.codes[a * inputs.words + j].to_le_bytes();
                dot += q
                    .iter()
                    .zip(x)
                    .map(|(&q, x)| i32::from(q as i8) * i32::from(x as i8))
                    .sum::<i32>();
            }
            sum += i128::from(dot)
                * i128::from(u64::from(weights.scales[w]) * u64::from(inputs.scales[a]));
        }
        let (value, clamped) = finish(sum);
        values.push(value);
        saturations += clamped;
    }
    ProjectionOutput {
        values,
        saturations,
    }
}

#[test]
fn pack_linear_down_projection_across_chunk_boundary() {
    let columns = 48;
    let rows = 1370;
    let mut state = 0x9123_4567_12ab_cdef;
    let values: Vec<_> = (0..rows * columns)
        .map(|_| f32::from_bits(0x3e00_0000 | (next(&mut state) as u32 & 0x807f_ffff)))
        .collect();
    let matrix = QuantizedMatrix::new(
        "mlp.down_proj.weight",
        Geometry::linear(&[rows, columns]).unwrap(),
        &values,
    )
    .unwrap();
    let mut view = matrix.view();
    assert_eq!(view.group_width(), 16);
    view.first_row = 1364;
    view.rows = 5;
    assert_eq!(view.row_segments(1).unwrap().count(), 2);
    let packed = PackedRows::weights(view).unwrap();
    let inputs = [
        vec![65536; columns],
        vec![-12345; columns],
        vec![0; columns],
    ];
    let refs: Vec<_> = inputs.iter().map(Vec::as_slice).collect();
    let activations = PackedRows::inputs(&refs, columns, 16).unwrap();
    for (token, input) in inputs.iter().enumerate() {
        assert_eq!(
            packed_project(&packed, &activations, token),
            GroupProjector.project(view, input).unwrap()
        );
    }
}

#[test]
fn pack_tile_bands_matches_linear_row_order() {
    for geometry in [
        Geometry::tiled_bands(2).unwrap(),
        Geometry::tiled_columns(2, 768).unwrap(),
    ] {
        let rows = 512;
        let columns = geometry.shape()[1];
        let values: Vec<_> = (0..rows * columns)
            .map(|i| {
                let row = i / columns;
                let col = i % columns;
                f32::from_bits(
                    0x3d00_0000
                        | ((i % 3 == 0) as u32) << 31
                        | (((row * 8191 + col * 653) as u32) & 0x7f_ffff),
                )
            })
            .collect();
        let tiled = QuantizedMatrix::new("lm_head.weight", geometry, &values).unwrap();
        let linear = QuantizedMatrix::new(
            "lm_head.weight",
            Geometry::linear(&[rows, columns]).unwrap(),
            &values,
        )
        .unwrap();
        let mut tiled_view = tiled.view();
        let mut linear_view = linear.view();
        tiled_view.first_row = 254;
        tiled_view.rows = 5;
        linear_view.first_row = 254;
        linear_view.rows = 5;
        assert_eq!(tiled_view.row_segments(0).unwrap().count(), columns / 256);
        let tiled_packed = PackedRows::weights(tiled_view).unwrap();
        let linear_packed = PackedRows::weights(linear_view).unwrap();
        assert_eq!(tiled_packed.codes, linear_packed.codes);
        assert_eq!(tiled_packed.scales, linear_packed.scales);
        let input: Vec<_> = (0..columns).map(|i| (i as i32 - 913) * 157).collect();
        let activations = PackedRows::inputs(&[&input], columns, 64).unwrap();
        assert_eq!(
            packed_project(&tiled_packed, &activations, 0),
            GroupProjector.project(tiled_view, &input).unwrap()
        );
    }
}

#[test]
#[ignore = "needs a CUDA device"]
fn perf_resident_pair() {
    use std::time::{Duration, Instant};

    use super::{CudaProjector, benchmark::TransferCounts, ffi::PairTiming};

    const COLUMNS: usize = 512;
    const TOKENS: usize = 33;
    const REPETITIONS: usize = 3;
    let mut state = 0xfe13_8976_5402_187a;
    let mut matrix = |name, rows| {
        let values = (0..rows * COLUMNS)
            .map(|index| match index / COLUMNS {
                1 => 16.0,
                2 => -16.0,
                _ => f32::from_bits(0x3e00_0000 | (next(&mut state) as u32 & 0x807f_ffff)),
            })
            .collect::<Vec<_>>();
        QuantizedMatrix::new(name, Geometry::linear(&[rows, COLUMNS]).unwrap(), &values).unwrap()
    };
    let first = matrix("first.down_proj.weight", 513);
    let second = matrix("second.down_proj.weight", 509);
    let stale = matrix("second.down_proj.weight", 509);
    let mut pair = [first.view(), second.view()];
    for view in &mut pair {
        view.first_row = 1;
        view.rows -= 2;
    }
    let inputs: Vec<Vec<i32>> = (0..TOKENS)
        .map(|token| {
            (0..COLUMNS)
                .map(|_| match token {
                    0 => ACTIVATION_MAX,
                    1 => 0,
                    _ => next(&mut state) as i32 % 65_536,
                })
                .collect()
        })
        .collect();
    let refs: Vec<_> = inputs.iter().map(Vec::as_slice).collect();
    let expected = pair.map(|weights| GroupProjector.project_batch(weights, &refs).unwrap());
    assert_ne!(expected[0][2].values[..64], expected[1][2].values[..64]);
    let saturations = expected
        .each_ref()
        .map(|outputs| outputs.iter().map(|output| output.saturations).sum::<u64>());
    assert!(saturations.iter().all(|&count| count > 0));
    assert!(expected.iter().all(|outputs| outputs[1].saturations == 0));
    if !cuda_device_or_skip("perf_resident_pair") {
        return;
    }

    let started = Instant::now();
    let gpu = CudaProjector::from_projections(0, [first.view(), second.view()]).unwrap();
    let weight_setup = started.elapsed();
    let counts = || gpu.lock_device().unwrap().transfer_counts();
    let before = counts();
    let started = Instant::now();
    let mut batch = gpu.prepare_resident_batch(pair, &refs).unwrap();
    let batch_setup = started.elapsed();
    let setup_copies = counts().since(before);
    let cells = TOKENS * (pair[0].rows + pair[1].rows);
    let input_bytes = TOKENS * COLUMNS / 16 * 20;
    assert_eq!(
        setup_copies,
        TransferCounts {
            uploads: 2,
            upload_bytes: input_bytes,
            ..Default::default()
        }
    );

    let mut stale_view = stale.view();
    stale_view.first_row = pair[1].first_row;
    stale_view.rows = pair[1].rows;
    let before = counts();
    let error = batch.project_pair([pair[0], stale_view]).unwrap_err();
    assert!(matches!(
        error.error,
        nacre_scorer::Error::Projection("CUDA weights are outside the resident snapshot")
    ));
    assert_eq!(counts(), before);
    gpu.lock_device().unwrap().fail_after_next_launch();
    assert!(batch.project_pair(pair).is_err());
    assert_eq!(counts(), before);
    assert_eq!(batch.project_pair(pair).unwrap(), expected);

    let ordinary = || pair.map(|weights| gpu.project_batch(weights, &refs).unwrap());
    assert_eq!(ordinary(), expected);
    let resident_copies = TransferCounts {
        downloads: 1,
        download_bytes: cells * 4 + cells.next_multiple_of(4),
        ..Default::default()
    };
    let ordinary_copies = TransferCounts {
        uploads: 4,
        upload_bytes: input_bytes * 2,
        downloads: 4,
        download_bytes: cells * 5,
    };
    let mut ordinary_times = [Duration::ZERO; REPETITIONS];
    let mut resident_times = [Duration::ZERO; REPETITIONS];
    for (ordinary_time, resident_time) in ordinary_times.iter_mut().zip(&mut resident_times) {
        let before = counts();
        let started = Instant::now();
        let actual = ordinary();
        *ordinary_time = started.elapsed();
        assert_eq!(counts().since(before), ordinary_copies);
        assert_eq!(actual, expected);

        let before = counts();
        let started = Instant::now();
        let actual = batch.project_pair(pair).unwrap();
        *resident_time = started.elapsed();
        assert_eq!(counts().since(before), resident_copies);
        assert_eq!(actual, expected);
    }
    let before = counts();
    let mut timing = PairTiming::default();
    assert_eq!(
        batch.project_pair_impl(pair, Some(&mut timing)).unwrap(),
        expected
    );
    assert_eq!(timing.before_readback, TransferCounts::default());
    assert_eq!(counts().since(before), resident_copies);
    let compute = gpu
        .lock_device()
        .unwrap()
        .benchmark_info()
        .unwrap()
        .compute_capability;
    let expected_path = if compute.0 >= 8 {
        super::benchmark::KernelPath::Mma16
    } else {
        super::benchmark::KernelPath::Dp4a
    };
    assert_eq!(timing.paths, [expected_path; 2]);

    // Stable diagnostic FNV-1a over the two checked result arrays.
    let mut digest = 0xcbf2_9ce4_8422_2325u64;
    let mut mix = |bytes: &[u8]| {
        for &byte in bytes {
            digest ^= u64::from(byte);
            digest = digest.wrapping_mul(0x0000_0100_0000_01b3);
        }
    };
    for outputs in expected {
        mix(&(outputs.len() as u64).to_le_bytes());
        for output in outputs {
            mix(&(output.values.len() as u64).to_le_bytes());
            for value in output.values {
                mix(&value.to_le_bytes());
            }
            mix(&output.saturations.to_le_bytes());
        }
    }
    ordinary_times.sort_unstable();
    resident_times.sort_unstable();
    let [ordinary_best, ordinary_median, ordinary_worst] = ordinary_times.map(|t| t.as_secs_f64());
    let [resident_best, resident_median, resident_worst] = resident_times.map(|t| t.as_secs_f64());
    let [first_kernel, second_kernel] = timing.kernels.map(|t| t.as_secs_f64());
    let useful_ops = 2 * cells * COLUMNS;
    let useful_terms = cells * COLUMNS / 16;
    println!(
        concat!(
            "\n",
            r#"{{"benchmark":"resident_pair","tokens":{},"projection_rows":{:?},"columns":{},"useful_ops":{},"useful_terms":{},"digest":"{:016x}","saturations":{:?},"cpu_equal":true,"cpu_fallbacks":0,"stale_rejected":true,"retry_equal":true,"kernel_path":"{:?}","#,
            r#""weight_setup_s":{},"batch_setup_s":{},"batch_setup_uploads":{},"batch_setup_upload_bytes":{},"resident_intermediate_copies":{},"resident_downloads":{},"resident_download_bytes":{},"ordinary_uploads":{},"ordinary_upload_bytes":{},"ordinary_downloads":{},"ordinary_download_bytes":{},"#,
            r#""resident_kernel_sample_s":[{},{}],"ordinary_wall_s":{{"best":{},"median":{},"worst":{}}},"resident_wall_s":{{"best":{},"median":{},"worst":{}}},"median_wall_speedup":{}}}"#,
        ),
        TOKENS,
        pair.map(|weights| weights.rows),
        COLUMNS,
        useful_ops,
        useful_terms,
        digest,
        saturations,
        expected_path,
        weight_setup.as_secs_f64(),
        batch_setup.as_secs_f64(),
        setup_copies.uploads,
        setup_copies.upload_bytes,
        timing.before_readback.uploads + timing.before_readback.downloads,
        resident_copies.downloads,
        resident_copies.download_bytes,
        ordinary_copies.uploads,
        ordinary_copies.upload_bytes,
        ordinary_copies.downloads,
        ordinary_copies.download_bytes,
        first_kernel,
        second_kernel,
        ordinary_best,
        ordinary_median,
        ordinary_worst,
        resident_best,
        resident_median,
        resident_worst,
        ordinary_median / resident_median,
    );
}
