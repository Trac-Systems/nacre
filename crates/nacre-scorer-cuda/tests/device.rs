//! Device comparisons run explicitly on the GB10. The full CPU prefill
//! comparison runs on every host.
use std::time::Instant;

use nacre_model::{Config, Weights};
use nacre_scorer::arithmetic::ACTIVATION_MAX;
use nacre_scorer::cost::WorkCost;
use nacre_scorer::{
    GroupProjector, M, Projector, QuantizedMatrix, QuantizedWeights, Scorer, Sequence, V,
};
use nacre_scorer_cuda::CudaProjector;
use nacre_scorer_cuda::benchmark::{KernelMode, KernelPath, ProjectionBenchmark};
use nacre_store::{Geometry, Manifest, Patch, Point, Release, Store};

#[path = "device/layer.rs"]
mod layer;
#[path = "device/timing.rs"]
mod timing;

fn cuda_device_or_skip(test: &str) -> bool {
    let available = nacre_scorer_cuda::benchmark::device_available(0).unwrap();
    if !available {
        println!(
            r#"
{{"test":"{test}","skipped":"no_cuda_device"}}"#
        );
    }
    available
}

fn next(state: &mut u32) -> u32 {
    *state ^= *state << 13;
    *state ^= *state >> 17;
    *state ^= *state << 5;
    *state
}

fn dense_tiny() -> Weights {
    // Use the deterministic binary32 weights from the release timing fixture.
    let mut weights = Weights::zero(Config::nacre_tiny()).unwrap();
    let names: Vec<_> = weights
        .table()
        .iter()
        .map(|spec| spec.name.clone())
        .collect();
    let mut state = 0x1234_5678;
    for name in names {
        let values = weights.tensor_mut(&name).unwrap();
        if name.ends_with("norm.weight") {
            values.fill(1.0);
        } else {
            for value in values {
                *value = f32::from_bits(0x3e00_0000 | (next(&mut state) & 0x807f_ffff));
            }
        }
    }
    weights
}

#[test]
fn cpu_prefill_matches_serial_loss_and_counters() {
    let cpu = Scorer::from_weights(&dense_tiny()).unwrap();
    let items = [
        Sequence {
            ids: vec![0, 3, 5, 7, 11, 13, 17, 19, 23],
            first: 3,
        },
        Sequence {
            ids: vec![2, 1, 0],
            first: 1,
        },
    ];
    let expected = cpu.score_with_diagnostics(&items).unwrap();
    for size in [1, 3, 64, usize::MAX] {
        assert_eq!(cpu.score_prefill(&items, size).unwrap(), expected);
    }
    assert!(cpu.score_prefill(&items, 0).is_err());
}

fn random_case(state: &mut u32, columns: usize, down: bool) -> (QuantizedMatrix, Vec<Vec<i32>>) {
    let width = if down { 16 } else { columns.min(64) };
    let rows = 3 + next(state) as usize % 34;
    let name = if down {
        format!("fixture.{columns}.down_proj.weight")
    } else {
        format!("fixture.{columns}.weight")
    };
    let weights: Vec<_> = (0..rows * columns)
        .map(|i| {
            let row = i / columns;
            let group = (i % columns) / width;
            match row {
                0 => 16.0,
                1 => -16.0,
                2 => 0.0,
                _ if (row + group).is_multiple_of(9) => 0.0,
                _ => {
                    // Varied independent group scales, including tiny
                    // weights and signs. Every value is within the bound.
                    let exp = [0x3500_0000, 0x3e00_0000, 0x4080_0000][(row + group) % 3];
                    f32::from_bits(exp | (next(state) & 0x807f_ffff))
                }
            }
        })
        .collect();
    let matrix =
        QuantizedMatrix::new(&name, Geometry::linear(&[rows, columns]).unwrap(), &weights).unwrap();
    assert_eq!(matrix.view().group_width(), width);
    let mut inputs = vec![
        vec![0; columns],
        vec![ACTIVATION_MAX; columns],
        vec![-ACTIVATION_MAX; columns],
        vec![1; columns],
    ];
    for token in 4..17 {
        inputs.push(
            (0..columns)
                .map(|i| {
                    let group = i / width;
                    let scale = [0, 3, 127, 65_536, ACTIVATION_MAX][(token + group) % 5];
                    (next(state) % (2 * scale as u32 + 1)) as i32 - scale
                })
                .collect(),
        );
    }
    (matrix, inputs)
}

fn projection_cases() -> Vec<(QuantizedMatrix, Vec<Vec<i32>>)> {
    let mut state = 0xabc0_1234;
    // Sample profile-supported group-aligned widths: short power-of-two
    // rows, 64-wide groups through 4096 columns, and 16-wide down_proj.
    let mut widths = vec![
        1, 2, 4, 8, 16, 32, 64, 128, 192, 256, 512, 1024, 2048, 4096, 8192,
    ];
    for _ in 0..15 {
        widths.push(64 * (1 + next(&mut state) as usize % 64));
    }
    widths.sort_unstable();
    widths.dedup();
    let mut cases: Vec<_> = widths
        .into_iter()
        .map(|columns| random_case(&mut state, columns, false))
        .collect();
    for columns in [16, 32, 48, 64, 80, 896, 4096, 6144] {
        cases.push(random_case(&mut state, columns, true));
    }

    for width in [16, 32, 64] {
        cases.push(rounding_ties(width));
    }
    for width in [16, 64] {
        cases.push(wide_cancellation(width));
    }

    // Outputs at the activation maximum are not automatically saturations.
    // The first two weights give an exact boundary and the next two give
    // a rounded magnitude strictly above the boundary.
    let mut boundary_weights = vec![0.0; 4 * 64];
    boundary_weights[0] = 1.0;
    boundary_weights[64] = -1.0;
    boundary_weights[128] = f32::from_bits(0x3f80_0001);
    boundary_weights[192] = f32::from_bits(0xbf80_0001);
    let boundary = QuantizedMatrix::new(
        "boundary.weight",
        Geometry::linear(&[4, 64]).unwrap(),
        &boundary_weights,
    )
    .unwrap();
    let mut input = vec![0; 64];
    input[0] = ACTIVATION_MAX;
    let result = GroupProjector.project(boundary.view(), &input).unwrap();
    assert_eq!(
        result.values,
        [
            ACTIVATION_MAX,
            -ACTIVATION_MAX,
            ACTIVATION_MAX,
            -ACTIVATION_MAX
        ]
    );
    assert_eq!(result.saturations, 2);
    cases.push((boundary, vec![input; 9]));
    cases
}

// Two groups (one for g32) with one nonzero coordinate each. The first
// three rows land just below, exactly at, and just above half. The next
// two tie at 1.5 and 2.5. Both signs exercise even rounding.
fn rounding_ties(width: usize) -> (QuantizedMatrix, Vec<Vec<i32>>) {
    let groups = if width == 32 { 1 } else { 2 };
    let columns = groups * width;
    let half = M as usize / (2 * groups);
    let mut weights = vec![0.0; 5 * columns];
    for (row, scale) in [half - 1, half, half + 1, 3 * half, 5 * half]
        .into_iter()
        .enumerate()
    {
        for g in 0..groups {
            weights[row * columns + g * width] = scale as f32 / M as f32;
        }
    }
    let name = if width == 16 {
        "ties.down_proj.weight"
    } else if width == 32 {
        "ties32.weight"
    } else {
        "ties64.weight"
    };
    let matrix =
        QuantizedMatrix::new(name, Geometry::linear(&[5, columns]).unwrap(), &weights).unwrap();
    assert_eq!(matrix.view().group_width(), width);
    let mut positive = vec![0; columns];
    for g in 0..groups {
        positive[g * width] = 1;
    }
    let negative = positive.iter().map(|x| -x).collect::<Vec<_>>();
    let mut cancellation = positive.clone();
    cancellation[columns - width] -= 2;
    if groups == 1 {
        cancellation.fill(0);
    }
    for (input, expected) in [
        (&positive, [0, 0, 1, 2, 2]),
        (&negative, [0, 0, -1, -2, -2]),
        (&cancellation, [0; 5]),
    ] {
        let output = GroupProjector.project(matrix.view(), input).unwrap();
        assert_eq!(output.values, expected);
        assert_eq!(output.saturations, 0);
    }
    (
        matrix,
        (0..67)
            .map(|i| [&positive, &negative, &cancellation][i % 3].clone())
            .collect(),
    )
}

// Two enormous exact group terms cancel, leaving a small third-group
// contribution. The partial sum cannot fit i64 even with width 16.
// Vary row and token scales to exercise all MMA accumulator lanes.
fn wide_cancellation(width: usize) -> (QuantizedMatrix, Vec<Vec<i32>>) {
    let columns = 3 * width;
    let rows = 17;
    let mut weights = vec![0.0; rows * columns];
    for (row, values) in weights.chunks_exact_mut(columns).enumerate() {
        let sign = if row % 2 == 0 { 1.0 } else { -1.0 };
        values[..width].fill(16.0 * sign);
        values[width..2 * width].fill(-16.0 * sign);
        values[2 * width] = (row as f32 + 1.0) / 2.0;
    }
    let name = if width == 16 {
        "wide_cancellation.down_proj.weight"
    } else {
        "wide_cancellation.weight"
    };
    let matrix =
        QuantizedMatrix::new(name, Geometry::linear(&[rows, columns]).unwrap(), &weights).unwrap();
    let inputs: Vec<_> = (0..17)
        .map(|token| {
            let magnitude = ACTIVATION_MAX - 101 * token;
            let mut input = vec![
                if token % 2 == 0 {
                    magnitude
                } else {
                    -magnitude
                };
                columns
            ];
            input[2 * width..].fill(0);
            input[2 * width] = (token + 1) * 2;
            input
        })
        .collect();
    assert_eq!(
        GroupProjector
            .project(matrix.view(), &inputs[0])
            .unwrap()
            .values,
        (1..=17).collect::<Vec<_>>()
    );
    (matrix, inputs)
}

// Cancel 16 maximum-scale positive terms against the next 16 negative
// terms, then leave a small independently scaled tail. The deferred
// carry must survive a complete stage and signed cancellation across it.
fn packed_stage_cancellation() -> (QuantizedMatrix, Vec<Vec<i32>>) {
    let columns = 33 * 16;
    let mut weights = vec![0.0; 17 * columns];
    for (row, values) in weights.chunks_exact_mut(columns).enumerate() {
        let sign = if row % 2 == 0 { 1.0 } else { -1.0 };
        values[..256].fill(16.0 * sign);
        values[256..512].fill(-16.0 * sign);
        values[512] = (row as f32 + 1.0) / 2.0;
    }
    let matrix = QuantizedMatrix::new(
        "packed_stages.down_proj.weight",
        Geometry::linear(&[17, columns]).unwrap(),
        &weights,
    )
    .unwrap();
    let inputs = (0..65)
        .map(|token| {
            let sign = if token % 2 == 0 { 1 } else { -1 };
            let mut input = vec![sign * (ACTIVATION_MAX - token); columns];
            input[512..].fill(0);
            input[512] = sign * 2;
            let expected: Vec<_> = (1..=17).map(|row| sign * row).collect();
            let output = GroupProjector.project(matrix.view(), &input).unwrap();
            assert_eq!(output.values, expected);
            assert_eq!(output.saturations, 0);
            input
        })
        .collect();
    (matrix, inputs)
}

fn packed_max_width_cancellation() -> (QuantizedMatrix, Vec<Vec<i32>>) {
    let columns = nacre_scorer::T;
    let half = columns / 2 - 16;
    let mut weights = vec![0.0; columns];
    weights[..half].fill(16.0);
    weights[half..2 * half].fill(-16.0);
    weights[2 * half] = 0.5;
    let matrix = QuantizedMatrix::new(
        "packed_max_width.down_proj.weight",
        Geometry::linear(&[1, columns]).unwrap(),
        &weights,
    )
    .unwrap();
    let inputs = [1, -1].map(|sign| {
        let mut input = vec![sign * ACTIVATION_MAX; columns];
        input[2 * half..].fill(0);
        input[2 * half] = 2 * sign;
        input
    });
    for (input, expected) in inputs.iter().zip([1, -1]) {
        let output = GroupProjector.project(matrix.view(), input).unwrap();
        assert_eq!(output.values, [expected]);
        assert_eq!(output.saturations, 0);
    }
    (matrix, inputs.into())
}

// Construct the exact cutoff and the two neighboring
// numerator magnitudes using independently scaled groups. A clamp
// at equality would produce the right logit and the wrong counter.
fn saturation_cutoff(width: usize) -> (QuantizedMatrix, Vec<Vec<i32>>) {
    let columns = if width == 32 { 32 } else { 3 * width };
    let mut weights = vec![0.0; columns];
    weights[0] = 1.5;
    if width != 32 {
        weights[width] = 128.0 / M as f32;
        weights[width + 2] = 1.0 / M as f32;
        weights[2 * width] = 129.0 / M as f32;
        weights[2 * width + 2] = 1.0 / M as f32;
    }
    let name = match width {
        16 => "cutoff.down_proj.weight",
        32 => "cutoff32.weight",
        _ => "cutoff64.weight",
    };
    let matrix =
        QuantizedMatrix::new(name, Geometry::linear(&[1, columns]).unwrap(), &weights).unwrap();
    let mut inputs = Vec::new();
    for sign in [1, -1] {
        for delta in if width == 32 { &[0][..] } else { &[-1, 0, 1] } {
            let mut input = vec![0; columns];
            input[0] = sign * 11_184_811;
            if width != 32 {
                input[width + 1] = 128;
                input[width + 2] = sign * delta;
                input[2 * width + 1] = 127;
                input[2 * width + 2] = -sign * delta;
            }
            let expected = GroupProjector.project(matrix.view(), &input).unwrap();
            assert_eq!(expected.values, [sign * ACTIVATION_MAX]);
            assert_eq!(expected.saturations, u64::from(*delta > 0));
            inputs.push(input);
        }
    }
    (matrix, inputs)
}

#[test]
fn cpu_projection_fixtures_are_valid() {
    let cases = projection_cases();
    for (matrix, inputs) in &cases {
        let view = matrix.view();
        let refs: Vec<_> = inputs.iter().map(Vec::as_slice).collect();
        assert_eq!(
            GroupProjector.project_batch(view, &refs).unwrap().len(),
            refs.len()
        );
    }
    for width in [16, 32, 64] {
        saturation_cutoff(width);
    }
    packed_stage_cancellation();
}

#[test]
#[ignore = "needs a CUDA device"]
fn randomized_projection_equality_and_rounding() {
    if !cuda_device_or_skip("randomized_projection_equality_and_rounding") {
        return;
    }
    let cases = projection_cases();
    let gpu =
        CudaProjector::from_projections(0, cases.iter().map(|(matrix, _)| matrix.view())).unwrap();
    for (matrix, inputs) in &cases {
        let mut view = matrix.view();
        assert!(gpu.is_resident(view));
        let refs: Vec<_> = inputs.iter().map(Vec::as_slice).collect();
        let expected = GroupProjector.project_batch(view, &refs).unwrap();
        assert_eq!(
            gpu.project_batch(view, &refs).unwrap(),
            expected,
            "{}",
            view.name
        );
        for (input, expected) in inputs.iter().zip(&expected).take(4) {
            assert_eq!(
                gpu.project(view, input).unwrap(),
                *expected,
                "{}",
                view.name
            );
        }
        if view.name.starts_with("fixture.") {
            assert_eq!(expected[1].values[0], ACTIVATION_MAX);
            assert_eq!(expected[1].values[1], -ACTIVATION_MAX);
            assert_eq!(expected[1].values[2], 0);
            assert!(expected[1].saturations >= 2);
            assert_eq!(expected[0].saturations, 0);
        }
        // A nonzero starting row with a partial 16-row output tile.
        view.first_row = 1;
        view.rows -= 1;
        assert!(gpu.is_resident(view));
        assert_eq!(
            gpu.project_batch(view, &refs[..9]).unwrap(),
            GroupProjector.project_batch(view, &refs[..9]).unwrap()
        );
        assert!(gpu.project(view, &[i32::MIN]).is_err());
        assert!(gpu.project(view, &vec![i32::MIN; view.columns]).is_err());
    }
    println!(
        r#"
{{"test":"randomized_projection_equality_and_rounding","passed":true}}"#
    );
}

#[test]
#[ignore = "needs a CUDA device"]
fn shared_projection_widths_match_cpu() {
    if !cuda_device_or_skip("shared_projection_widths_match_cpu") {
        return;
    }
    // Force the shared path for each real profile geometry, including the
    // small-batch and one-group cases that automatic dispatch may bypass.
    for (matrix, inputs) in projection_cases() {
        let view = matrix.view();
        if !matches!(view.group_width(), 16 | 32 | 64) {
            continue;
        }
        // 16-column ordinary projections and g16 down projections have
        // the same packed geometry. Preserve each fixture's own scale.
        let (mut gpu, setup) = ProjectionBenchmark::prepare(0, view).unwrap();
        assert!(setup.device.compute_capability.0 >= 8);
        let refs: Vec<_> = (0..65)
            .map(|i| inputs[i % inputs.len()].as_slice())
            .collect();
        for batch in [1, 9, 17, 65] {
            let refs = &refs[..batch];
            let expected = GroupProjector.project_batch(view, refs).unwrap();
            for warps in [1, 2, 4, 8] {
                let mut modes = vec![(KernelMode::SharedMma { warps }, KernelPath::MmaShared)];
                if view.group_width() == 16 {
                    modes.extend(packed_modes(warps));
                }
                for (mode, path) in modes {
                    let (actual, timing) = gpu.project_launch_with_mode(refs, 512, mode).unwrap();
                    assert_eq!(timing.kernel_path, path);
                    assert_eq!(timing.resources.threads_per_block, 32 * warps);
                    assert_eq!(
                        actual, expected,
                        "{} batch={batch} mode={mode:?}",
                        view.name
                    );
                }
            }
        }
    }
    println!(
        r#"
{{"test":"shared_projection_widths_match_cpu","passed":true}}"#
    );
}

fn packed_modes(warps: u32) -> Vec<(KernelMode, KernelPath)> {
    let mut modes = vec![
        (KernelMode::PackedMma16 { warps }, KernelPath::Mma16Packed),
        (
            KernelMode::PackedMma16Weights { warps },
            KernelPath::Mma16PackedWeights,
        ),
    ];
    if warps == 1 {
        modes.push((KernelMode::PackedMma16Direct, KernelPath::Mma16PackedDirect));
    }
    modes
}

#[test]
#[ignore = "needs a CUDA device"]
fn packed_carries_across_stages() {
    if !cuda_device_or_skip("packed_carries_across_stages") {
        return;
    }
    let (matrix, inputs) = packed_stage_cancellation();
    let view = matrix.view();
    let refs: Vec<_> = inputs.iter().map(Vec::as_slice).collect();
    let expected = GroupProjector.project_batch(view, &refs).unwrap();
    let (mut gpu, setup) = ProjectionBenchmark::prepare(0, view).unwrap();
    assert!(setup.device.compute_capability.0 >= 8);
    for warps in [1, 2, 4, 8] {
        for (mode, path) in packed_modes(warps) {
            let (actual, timing) = gpu.project_launch_with_mode(&refs, 512, mode).unwrap();
            assert_eq!(timing.kernel_path, path);
            assert_eq!(actual, expected);
        }
    }
    let (matrix, inputs) = packed_max_width_cancellation();
    let view = matrix.view();
    let refs: Vec<_> = inputs.iter().map(Vec::as_slice).collect();
    let expected = GroupProjector.project_batch(view, &refs).unwrap();
    let (mut gpu, _) = ProjectionBenchmark::prepare(0, view).unwrap();
    for (mode, path) in packed_modes(1) {
        let (actual, timing) = gpu.project_launch_with_mode(&refs, 512, mode).unwrap();
        assert_eq!(timing.kernel_path, path);
        assert_eq!(actual, expected);
    }
    println!(
        r#"
{{"test":"packed_carries_across_stages","passed":true}}"#
    );
}

#[test]
#[ignore = "needs a CUDA device"]
fn saturation_cutoff_neighbors_and_shared_rounding() {
    if !cuda_device_or_skip("saturation_cutoff_neighbors_and_shared_rounding") {
        return;
    }
    // Strict measured launches check the actual dispatch on the exact
    // clamp transition and on both kinds of wide arithmetic fixtures.
    let mut cases: Vec<_> = [16, 32, 64].into_iter().map(saturation_cutoff).collect();
    cases.extend([16, 32, 64].into_iter().map(rounding_ties));
    cases.extend([16, 64].into_iter().map(wide_cancellation));
    for (matrix, inputs) in &cases {
        let view = matrix.view();
        let width = view.group_width();
        let (mut gpu, setup) = ProjectionBenchmark::prepare(0, view).unwrap();
        assert!(setup.device.compute_capability.0 >= 8);
        let refs: Vec<_> = (0..65)
            .map(|i| inputs[i % inputs.len()].as_slice())
            .collect();
        for input in inputs {
            let (outputs, timing) = gpu.project_launch(&[input], 64).unwrap();
            assert_eq!(timing.kernel_path, KernelPath::Dp4a);
            assert_eq!(outputs, [GroupProjector.project(view, input).unwrap()]);
        }
        for batch in [12, 17, 65] {
            let refs = &refs[..batch];
            let expected = GroupProjector.project_batch(view, refs).unwrap();
            let (baseline, timing) = gpu
                .project_launch_with_mode(refs, 512, KernelMode::Baseline)
                .unwrap();
            assert_eq!(baseline, expected);
            assert_eq!(
                timing.kernel_path,
                if width == 16 {
                    KernelPath::Dp4a
                } else {
                    KernelPath::Mma
                }
            );
            let (auto, timing) = gpu.project_launch(refs, 512).unwrap();
            assert_eq!(auto, expected);
            assert_eq!(
                timing.kernel_path,
                if width == 16 {
                    KernelPath::Mma16
                } else {
                    KernelPath::Mma
                }
            );
            for warps in [1, 2, 4, 8] {
                let (shared, timing) = gpu
                    .project_launch_with_mode(refs, 512, KernelMode::SharedMma { warps })
                    .unwrap();
                assert_eq!(timing.kernel_path, KernelPath::MmaShared);
                assert_eq!(timing.resources.threads_per_block, 32 * warps);
                assert_eq!(shared, expected, "{} warps={warps}", view.name);
                if width == 16 {
                    for (mode, path) in packed_modes(warps) {
                        let (packed, timing) =
                            gpu.project_launch_with_mode(refs, 512, mode).unwrap();
                        assert_eq!(timing.kernel_path, path);
                        assert_eq!(packed, expected, "{} mode={mode:?}", view.name);
                    }
                }
            }
        }
    }
    println!(
        r#"
{{"test":"saturation_cutoff_neighbors_and_shared_rounding","passed":true}}"#
    );
}

#[test]
#[ignore = "needs a CUDA device"]
fn loader_first_launch_and_reopen() {
    if !cuda_device_or_skip("loader_first_launch_and_reopen") {
        return;
    }
    let (matrix, inputs) = random_case(&mut 0xa82b_0134, 64, false);
    let view = matrix.view();
    let refs = [inputs[1].as_slice()];
    let expected = GroupProjector.project_batch(view, &refs).unwrap();
    // First load, real timed launch (including transfer, timing and
    // diagnostics exports), device teardown, then reuse the library handles
    // in the same process with a fresh device and first launch.
    for _ in 0..2 {
        let (mut gpu, _) = ProjectionBenchmark::prepare(0, view).unwrap();
        let (actual, _) = gpu.project_launch(&refs, 1).unwrap();
        assert_eq!(actual, expected);
        drop(gpu);
    }
    println!(
        r#"
{{"test":"loader_first_launch_and_reopen","passed":true}}"#
    );
}

#[test]
#[ignore = "needs a CUDA device"]
fn repeated_transfer_sizes_match_cpu() {
    if !cuda_device_or_skip("repeated_transfer_sizes_match_cpu") {
        return;
    }
    let (matrix, inputs) = random_case(&mut 0xa82b_0134, 64, false);
    let view = matrix.view();
    let gpu = CudaProjector::from_projections(0, [view]).unwrap();
    assert!(gpu.is_resident(view));
    for (launch, tokens) in [1, 64, 1, 67].into_iter().enumerate() {
        // Change the token sequence each time, including the first token
        // after shrinking from 64, to expose stale readback prefixes.
        let refs: Vec<_> = (0..tokens)
            .map(|token| inputs[(token + launch) % inputs.len()].as_slice())
            .collect();
        let expected = GroupProjector.project_batch(view, &refs).unwrap();
        assert_eq!(
            gpu.project_batch(view, &refs).unwrap(),
            expected,
            "{tokens} tokens"
        );
    }
    println!(
        r#"
{{"test":"repeated_transfer_sizes_match_cpu","passed":true}}"#
    );
}

#[test]
#[ignore = "needs a CUDA device"]
fn tiled_projection_and_snapshot_identity() {
    if !cuda_device_or_skip("tiled_projection_and_snapshot_identity") {
        return;
    }
    for geometry in [
        Geometry::tiled_bands(2).unwrap(),
        Geometry::tiled_columns(2, 768).unwrap(),
    ] {
        let columns = geometry.shape()[1];
        let rows = 512;
        let mut state = 0x3421_3212;
        let values: Vec<_> = (0..rows * columns)
            .map(|_| f32::from_bits(0x3e00_0000 | (next(&mut state) & 0x807f_ffff)))
            .collect();
        let matrix = QuantizedMatrix::new("lm_head.weight", geometry.clone(), &values).unwrap();
        let mut view = matrix.view();
        view.first_row = 249;
        view.rows = 31; // both a tile-band boundary and a partial warp
        let gpu = CudaProjector::from_projections(0, [view]).unwrap();
        let inputs: Vec<Vec<i32>> = (0..67)
            .map(|_| {
                (0..columns)
                    .map(|_| next(&mut state) as i32 % 65_536)
                    .collect()
            })
            .collect();
        let refs: Vec<_> = inputs.iter().map(Vec::as_slice).collect();
        assert!(gpu.is_resident(view));
        assert_eq!(
            gpu.project_batch(view, &refs).unwrap(),
            GroupProjector.project_batch(view, &refs).unwrap()
        );
        let mut subview = view;
        subview.first_row += 1;
        subview.rows -= 2;
        assert!(gpu.is_resident(subview));
        assert_eq!(
            gpu.project_batch(subview, &refs).unwrap(),
            GroupProjector.project_batch(subview, &refs).unwrap()
        );
        assert!(!gpu.is_resident(matrix.view()));
        assert_eq!(
            gpu.project(matrix.view(), refs[0]).unwrap(),
            GroupProjector.project(matrix.view(), refs[0]).unwrap()
        );
        // An identically named new allocation is never mistaken for a prior
        // resident view, including when another field changed in that tensor.
        let mut changed = values;
        changed[249 * columns] = 0.0;
        let updated = QuantizedMatrix::new("lm_head.weight", geometry, &changed).unwrap();
        let mut updated_view = updated.view();
        updated_view.first_row = view.first_row;
        updated_view.rows = view.rows;
        assert!(!gpu.is_resident(updated_view));
        let updated_reference = GroupProjector.project_batch(updated_view, &refs).unwrap();
        assert_ne!(
            updated_reference,
            GroupProjector.project_batch(view, &refs).unwrap()
        );
        assert_eq!(
            gpu.project_batch(updated_view, &refs).unwrap(),
            updated_reference
        );
    }
    println!(
        r#"
{{"test":"tiled_projection_and_snapshot_identity","passed":true}}"#
    );
}

fn compare_forward(cpu: &Scorer, gpu: &Scorer<CudaProjector>, ids: &[u32]) {
    let mut reference = cpu.session().unwrap();
    let mut device = gpu.session().unwrap();
    let mut cpu_draft = cpu.draft_session();
    let mut gpu_draft = gpu.draft_session();
    for (i, &id) in ids.iter().enumerate() {
        let a = reference.push_hidden(id).unwrap();
        let b = device.push_hidden(id).unwrap();
        assert_eq!(b, a, "hidden position {i}");
        assert_eq!(
            device.logits_for(&b).unwrap(),
            reference.logits_for(&a).unwrap()
        );
        assert_eq!(device.diagnostics(), reference.diagnostics());
        if i < 2 && i + 1 < ids.len() {
            assert_eq!(
                gpu_draft.push(&b, ids[i + 1]).unwrap(),
                cpu_draft.push(&a, ids[i + 1]).unwrap()
            );
            assert_eq!(gpu_draft.diagnostics(), cpu_draft.diagnostics());
        }
    }
    let items = [
        Sequence {
            ids: ids.to_vec(),
            first: 1,
        },
        Sequence {
            ids: ids.to_vec(),
            first: 2,
        },
    ];
    let expected = cpu.score_with_diagnostics(&items).unwrap();
    assert_eq!(gpu.score_with_diagnostics(&items).unwrap(), expected);
    assert_eq!(gpu.score_prefill(&items, 9).unwrap(), expected);
}

#[test]
#[ignore = "needs a CUDA device"]
fn tiny_genesis_patch_and_dense_score_equality() {
    if !cuda_device_or_skip("tiny_genesis_patch_and_dense_score_equality") {
        return;
    }
    struct Scratch(std::path::PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let path = std::env::temp_dir().join(format!("nacre-cuda-snapshot-{}", std::process::id()));
    std::fs::create_dir(&path).unwrap();
    let scratch = Scratch(path);
    let store = Store::open(&scratch.0).unwrap();
    let mut weights = Weights::zero(Config::nacre_tiny()).unwrap();
    let genesis = store.ingest(&weights).unwrap();
    let initial = QuantizedWeights::from_store(&store, &genesis).unwrap();
    let cpu = Scorer::from_store(&store, &genesis).unwrap();
    let projector = CudaProjector::new(&initial, 0).unwrap();
    assert!(projector.is_resident(initial.matrix("lm_head.weight").unwrap()));
    assert!(
        !projector.is_resident(
            initial
                .row("layers.0.self_attn.q_conv1d.weight", 0)
                .unwrap()
        )
    );
    let gpu = Scorer::from_quantized_with_projector(initial, projector);
    let ids = [0, 0, 1, 2, 7, 13, 0, 1, 0, 0, 19];
    compare_forward(&cpu, &gpu, &ids);
    let witness = Sequence {
        ids: vec![0, 0],
        first: 1,
    };
    assert_eq!(
        gpu.score(std::slice::from_ref(&witness)).unwrap(),
        [51_326_602_525]
    );

    for name in ["embed_tokens.weight", "norm.weight", "lm_head.weight"] {
        weights.tensor_mut(name).unwrap()[0] = 1.0;
    }
    let target = store.ingest(&weights).unwrap();
    let release = |manifest: &Manifest, height: u64| {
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
    };
    let patch = Patch::build(
        release(&genesis, 0),
        release(&target, 1),
        &genesis,
        target.clone(),
    )
    .unwrap();
    let verified = patch.verify(&genesis, |_, _| Ok(())).unwrap();
    let updated = gpu
        .quantized_weights()
        .requantize(&store, &verified)
        .unwrap();
    let cpu_patched = cpu.requantize(&store, &verified).unwrap();
    let gpu_patched = CudaProjector::scorer(updated, 0).unwrap();
    compare_forward(&cpu_patched, &gpu_patched, &ids);
    assert_eq!(
        gpu_patched.score(std::slice::from_ref(&witness)).unwrap(),
        [34_150_315_928]
    );
    assert_eq!(gpu.score(&[witness]).unwrap(), [51_326_602_525]);

    let dense = dense_tiny();
    let cpu_dense = Scorer::from_weights(&dense).unwrap();
    let gpu_dense = CudaProjector::scorer(QuantizedWeights::new(&dense).unwrap(), 0).unwrap();
    compare_forward(&cpu_dense, &gpu_dense, &ids);
    println!(
        r#"
{{"test":"tiny_genesis_patch_and_dense_score_equality","passed":true}}"#
    );
}

#[test]
#[ignore = "needs a CUDA device"]
fn time_vocabulary_and_tiny_prefill() {
    if !cuda_device_or_skip("time_vocabulary_and_tiny_prefill") {
        return;
    }
    const BATCH: usize = 32;
    // The full launch vocabulary head, with nonzero fields in both column bands.
    let mut state = 0x5ca1_ab1e;
    let columns = Config::nacre().h;
    let geometry = Geometry::tiled_columns(V / 256, columns).unwrap();
    let words: Vec<_> = (0..V * columns)
        .map(|_| f32::from_bits(0x3e00_0000 | (next(&mut state) & 0x807f_ffff)))
        .collect();
    let started = Instant::now();
    let matrix = QuantizedMatrix::new("lm_head.weight", geometry, &words).unwrap();
    let quantize = started.elapsed();
    drop(words);
    let started = Instant::now();
    let gpu = CudaProjector::from_projections(0, [matrix.view()]).unwrap();
    let upload = started.elapsed();
    let inputs: Vec<Vec<i32>> = (0..BATCH)
        .map(|_| {
            (0..columns)
                .map(|_| next(&mut state) as i32 % 65_536)
                .collect()
        })
        .collect();
    let refs: Vec<_> = inputs.iter().map(Vec::as_slice).collect();
    let expected = GroupProjector.project_batch(matrix.view(), &refs).unwrap();
    assert_eq!(gpu.project_batch(matrix.view(), &refs).unwrap(), expected);
    let started = Instant::now();
    let single = gpu.project(matrix.view(), refs[0]).unwrap();
    assert_eq!(single, expected[0]);
    let single_seconds = started.elapsed().as_secs_f64();
    let started = Instant::now();
    let outputs = gpu.project_batch(matrix.view(), &refs).unwrap();
    assert_eq!(outputs, expected);
    let batch_seconds = started.elapsed().as_secs_f64();
    let head = format!(
        r#"{{"rows":{},"columns":{},"quantize_s":{},"upload_and_compile_s":{},"single_tokens_per_s":{},"batch":{},"batch_tokens_per_s":{},"batch_seconds":{},"cpu_equal":true}}"#,
        V,
        columns,
        quantize.as_secs_f64(),
        upload.as_secs_f64(),
        1.0 / single_seconds,
        BATCH,
        BATCH as f64 / batch_seconds,
        batch_seconds,
    );
    drop(gpu);
    drop(matrix);
    drop(outputs);
    drop(expected);

    let weights = dense_tiny();
    let started = Instant::now();
    let quantized = QuantizedWeights::new(&weights).unwrap();
    let tiny_quantize = started.elapsed();
    drop(weights);
    let started = Instant::now();
    let scorer = CudaProjector::scorer(quantized, 0).unwrap();
    let tiny_upload = started.elapsed();
    let ids: Vec<_> = (0..2048).map(|i| (i * 7919 % V) as u32).collect();
    let warmup = Sequence {
        ids: ids[..2].to_vec(),
        first: 1,
    };
    scorer.score_prefill(&[warmup], BATCH).unwrap();
    let item = Sequence { ids, first: 1 };
    let tiny_work = WorkCost::new(scorer.config())
        .unwrap()
        .prefix(item.ids.len())
        .unwrap();
    let large_work = 4000
        * WorkCost::new(&Config::nacre())
            .unwrap()
            .prefix(251)
            .unwrap();
    let targets = item.ids.len() - 1;
    let started = Instant::now();
    let result = scorer.score_prefill(&[item], BATCH).unwrap()[0];
    // Exact loss from the independent release timing fixture.
    assert_eq!(result.loss, 107_517_589_370_443);
    let seconds = started.elapsed().as_secs_f64();
    let projected_nacre_targets_per_second =
        1_000_000.0 * (tiny_work as f64 / seconds) / large_work as f64;
    let counts = result.saturations;
    println!(
        concat!(
            "\n",
            r#"{{"benchmark":"vocabulary_and_tiny_prefill","head":{},"tiny_prefill":{{"quantize_s":{},"upload_and_compile_s":{},"#,
            r#""targets":{},"seconds":{},"targets_per_s":{},"loss":{},"tiny_work":{},"nacre_warm_work":{},"projected_nacre_targets_per_s":{},"#,
            r#""saturations":{{"embedding":{},"mixing":{},"kda":{},"sparse":{},"feed_forward":{},"head":{},"mtp":{}}}}}}}"#,
        ),
        head,
        tiny_quantize.as_secs_f64(),
        tiny_upload.as_secs_f64(),
        targets,
        seconds,
        targets as f64 / seconds,
        result.loss,
        tiny_work,
        large_work,
        projected_nacre_targets_per_second,
        counts.embedding.count(),
        counts.mixing.count(),
        counts.kda.count(),
        counts.sparse.count(),
        counts.feed_forward.count(),
        counts.head.count(),
        counts.mtp.count(),
    );
}

#[cfg(windows)]
#[test]
#[ignore = "needs a CUDA device"]
fn windows_launch_token_and_transfer_boundaries() {
    use nacre_scorer_cuda::benchmark::{MAX_LAUNCH_TOKENS, TransferCounts};

    const TEST: &str = "windows_launch_token_and_transfer_boundaries";
    if !cuda_device_or_skip(TEST) {
        return;
    }
    let (matrix, inputs) = random_case(&mut 0xa82b_0134, 64, true);
    let view = matrix.view();
    let refs = inputs
        .iter()
        .map(Vec::as_slice)
        .cycle()
        .take(MAX_LAUNCH_TOKENS + 1)
        .collect::<Vec<_>>();
    let (mut gpu, _) = ProjectionBenchmark::prepare(0, view).unwrap();
    let expected = GroupProjector.project_batch(view, &refs).unwrap();
    for tokens in [
        0,
        1,
        2,
        MAX_LAUNCH_TOKENS - 1,
        MAX_LAUNCH_TOKENS,
        MAX_LAUNCH_TOKENS + 1,
        1,
    ] {
        let accepted = (1..=MAX_LAUNCH_TOKENS).contains(&tokens);
        let result =
            gpu.project_launch_with_mode(&refs[..tokens], MAX_LAUNCH_TOKENS, KernelMode::Dp4a);
        println!(
            "CUDA launch {tokens} tokens: accept expected={accepted} observed={}",
            result.is_ok()
        );
        if accepted {
            let (actual, timing) = result.unwrap();
            assert_eq!(actual, expected[..tokens], "{tokens} tokens");
            assert_eq!(timing.kernel_path, KernelPath::Dp4a);
            let upload_bytes = tokens * (view.columns / 16) * 5 * size_of::<u32>();
            let download_bytes = tokens * view.rows * (size_of::<i32>() + size_of::<u8>());
            let expected = TransferCounts {
                uploads: 2,
                upload_bytes,
                downloads: 2,
                download_bytes,
            };
            println!(
                "CUDA launch {tokens} tokens: transfers expected={expected:?} observed={:?}",
                timing.transfers
            );
            assert_eq!(timing.transfers, expected);
        } else {
            assert!(
                result
                    .unwrap_err()
                    .to_string()
                    .contains("invalid CUDA benchmark launch limit")
            );
        }
    }
    println!(
        r#"
{{"test":"{TEST}","passed":true}}"#
    );
}
