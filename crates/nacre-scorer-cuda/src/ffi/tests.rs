//! These tests inject errors after real CUDA operations have been submitted.
use std::panic::{AssertUnwindSafe, catch_unwind};

use nacre_scorer::{
    GroupProjector, ProjectionWeights, Projector, QuantizedMatrix, arithmetic::ACTIVATION_MAX,
};
use nacre_store::Geometry;

use super::*;
use crate::CudaProjector;

mod cuda_source;
mod wide;
#[cfg(target_os = "linux")]
mod wide_device;

pub(super) use wide::force_portable_wide;
mod projection_rate;

const PACKED_BOUNDARY_TEST: &str = include_str!("packed_boundary_test.cu");
const PROJECTION_RATE_TEST: &str = include_str!("tests/projection_rate.cu");

fn cuda_source_with_test(appended: &str) -> String {
    format!("{CUDA_SOURCE}\n{appended}")
}

#[test]
fn cuda_compute_capability_minimum() {
    for (capability, accepted) in [((7, 4), false), ((7, 5), true), ((7, 6), true)] {
        let observed = validate_compute_capability(capability).is_ok();
        println!(
            "compute capability {capability:?}: accept expected={accepted} observed={observed}"
        );
        assert_eq!(observed, accepted);
    }
}

#[cfg(windows)]
#[test]
#[ignore = "needs a CUDA device"]
fn nvrtc_compile_compute_75() {
    const TEST: &str = "nvrtc_compile_compute_75";
    if !crate::tests::cuda_device_or_skip(TEST) {
        return;
    }
    // Compile the actual scorer at the minimum supported virtual target.
    // The device suite separately loads and executes PTX for the real GPU.
    let ptx = loader::initialize(|| compile_projection(7, 5))
        .unwrap()
        .to_src();
    assert!(ptx.contains(".target sm_75"));
    assert!(ptx.contains(".entry project_dp4a("));
    println!(
        r#"
{{"test":"{TEST}","target":"compute_75","ptx_bytes":{}}}"#,
        ptx.len()
    );
}

#[test]
fn packed16_dispatch_at_accumulator_bound() {
    let high_per_group = 16 * 127i128.pow(2) * (1 << 20);
    let last_safe = high_per_group * i128::from(PACKED16_MAX_GROUPS);
    assert!(last_safe + i128::from(u32::MAX) <= i128::from(i64::MAX));
    assert!(last_safe + high_per_group > i128::from(i64::MAX));
    for (mode, safe, wide) in [
        (
            KernelMode::Auto,
            KernelPath::Mma16Packed,
            Some(KernelPath::MmaShared),
        ),
        (
            KernelMode::Baseline,
            KernelPath::Dp4a,
            Some(KernelPath::Dp4a),
        ),
        (KernelMode::Dp4a, KernelPath::Dp4a, Some(KernelPath::Dp4a)),
        (KernelMode::G04p, KernelPath::Mma16, Some(KernelPath::Mma16)),
        (
            KernelMode::G05p,
            KernelPath::MmaShared,
            Some(KernelPath::MmaShared),
        ),
        (
            KernelMode::Mma16,
            KernelPath::Mma16,
            Some(KernelPath::Mma16),
        ),
        (
            KernelMode::SharedMma { warps: 2 },
            KernelPath::MmaShared,
            Some(KernelPath::MmaShared),
        ),
        (
            KernelMode::PackedMma16 { warps: 2 },
            KernelPath::Mma16Packed,
            None,
        ),
        (
            KernelMode::PackedMma16Weights { warps: 2 },
            KernelPath::Mma16PackedWeights,
            None,
        ),
        (
            KernelMode::PackedMma16Direct,
            KernelPath::Mma16PackedDirect,
            None,
        ),
    ] {
        let select = |groups| select_launch(512, groups, 4, 49, true, false, mode);
        for groups in [
            PACKED16_MAX_GROUPS - 1,
            PACKED16_MAX_GROUPS,
            PACKED16_MAX_GROUPS + 1,
        ] {
            let expected = if groups <= PACKED16_MAX_GROUPS {
                Some(safe)
            } else {
                wide
            };
            let launch = select(groups);
            let observed = launch.as_ref().map(|(path, _)| *path).ok();
            println!(
                "packed launch {groups} groups, mode {mode:?}: path expected={expected:?} observed={observed:?}"
            );
            assert_eq!(observed, expected);
            if groups > PACKED16_MAX_GROUPS {
                if let Ok((_, config)) = launch {
                    assert_eq!(config.shared_mem_bytes, 0);
                } else {
                    assert!(matches!(launch, Err(error) if matches!(
                        error.error, Error::Projection("CUDA packed k16 row exceeds accumulator bound")
                    )));
                }
            }
        }
    }

    for batch in [1, 8, 48] {
        let (path, cfg) = select_launch(
            512,
            PACKED16_MAX_GROUPS + 1,
            4,
            batch,
            true,
            false,
            KernelMode::Auto,
        )
        .unwrap();
        assert_eq!(path, KernelPath::Mma16);
        assert_eq!(cfg.grid_dim, (32 * batch.div_ceil(8), 1, 1));
        assert_eq!(cfg.block_dim, (32, 1, 1));
    }
}

#[test]
fn packed_buffer_lengths_are_exact() {
    // Two rows with three groups per row and four code words per group.
    for (field, exact) in [("scales", 6), ("codes", 24)] {
        for len in [exact - 1, exact, exact + 1] {
            let packed = PackedRows {
                rows: 2,
                groups: 3,
                words: 4,
                scales: vec![0; if field == "scales" { len } else { 6 }],
                codes: vec![0; if field == "codes" { len } else { 24 }],
            };
            let expected = len == exact;
            let observed = Device::validate(&packed).is_ok();
            println!(
                "packed {field} length {len} u32 words: accept expected={expected} observed={observed}"
            );
            assert_eq!(observed, expected);
        }
    }
}

#[test]
#[ignore = "needs a CUDA device"]
fn packed16_seeded_high_and_carry_match_i128() {
    const TEST: &str = "packed16_seeded_high_and_carry_match_i128";
    if !crate::tests::cuda_device_or_skip(TEST) {
        return;
    }
    let device = Device::new(0).unwrap();
    let stream = &device.stream;
    let (major, minor) = stream.context().compute_capability().unwrap();
    if major < 8 {
        println!(r#"{{"test":"{TEST}","skipped":"no_native_k16_mma"}}"#);
        return;
    }
    let source = cuda_source_with_test(PACKED_BOUNDARY_TEST);
    let module = stream
        .context()
        .load_module(compile_source(&source, major, minor).unwrap())
        .unwrap();
    let kernel = module.load_function("test_packed16_boundary").unwrap();
    let mut limbs = stream.alloc_zeros::<u64>(3).unwrap();
    let mut value = stream.alloc_zeros::<i32>(1).unwrap();
    let mut flag = stream.alloc_zeros::<u8>(1).unwrap();
    let mut boundary = stream.alloc_zeros::<u32>(1).unwrap();
    const HIGH: i64 = 9_223_371_866_129_825_792;
    const GROUP_HIGH: i64 = 270_599_716_864;
    let mut seen_boundaries = [false; 3];
    for sign in [1i32, -1] {
        for scale in [1u32 << 28, 169_369_984] {
            for seed in [HIGH - GROUP_HIGH, HIGH] {
                let high = seed * i64::from(sign);
                let dot = 258_064 * sign;
                let m = 1u32 << 24;
                let dm = i128::from(dot) * i128::from(m);
                let expected = (i128::from(high) << 32) + dm * i128::from(scale);
                let before_carry = i128::from(high) + (dm >> 32) * i128::from(scale);
                let expected_boundary = if i64::try_from(before_carry).is_err() {
                    1
                } else {
                    u32::from(i64::try_from(expected >> 32).is_err()) * 2
                };
                let expected_low = match expected_boundary {
                    0 => u64::try_from(expected & i128::from(u32::MAX)).unwrap(),
                    1 => 0,
                    _ => u64::try_from(dm & i128::from(u32::MAX)).unwrap() * u64::from(scale),
                };
                seen_boundaries[expected_boundary as usize] = true;
                let mut launch = stream.launch_builder(&kernel);
                launch
                    .arg(&high)
                    .arg(&dot)
                    .arg(&m)
                    .arg(&scale)
                    .arg(&mut limbs)
                    .arg(&mut value)
                    .arg(&mut flag)
                    .arg(&mut boundary);
                // SAFETY: Fixed scalar ABI and space for three limb words.
                unsafe {
                    launch.launch(LaunchConfig {
                        grid_dim: (1, 1, 1),
                        block_dim: (32, 1, 1),
                        shared_mem_bytes: 0,
                    })
                }
                .unwrap();
                let limbs = stream.clone_dtoh(&limbs).unwrap();
                assert_eq!(
                    (i128::from(limbs[1]) << 64) | i128::from(limbs[0]),
                    expected
                );
                assert_eq!(stream.clone_dtoh(&boundary).unwrap(), [expected_boundary]);
                assert_eq!(
                    limbs[2], expected_low,
                    "low limb at boundary {expected_boundary}"
                );
                assert_eq!(stream.clone_dtoh(&value).unwrap(), [sign * ACTIVATION_MAX]);
                assert_eq!(stream.clone_dtoh(&flag).unwrap(), [1]);
            }
        }
    }
    assert_eq!(seen_boundaries, [true; 3]);
    println!(r#"{{"test":"{TEST}","cases":8}}"#);
}

#[test]
#[ignore = "needs a CUDA device"]
fn nvrtc_native_mma_ptx() {
    if !crate::tests::cuda_device_or_skip("nvrtc_native_mma_ptx") {
        return;
    }
    // Device construction also loads/JITs the entire module on the real
    // target. Compile again using the identical options to inspect PTX.
    let device = Device::new(0).unwrap();
    let (major, minor) = device.benchmark_info().unwrap().compute_capability;
    assert!(major >= 8);
    let ptx = compile_projection(major, minor).unwrap().to_src();
    for (name, k) in [
        ("project_mma16_shared", "k16"),
        ("project_mma16_packed", "k16"),
        ("project_mma16_packed_weights", "k16"),
        ("project_mma16_packed_direct", "k16"),
        ("project_mma32_shared", "k32"),
        ("project_mma_shared", "k32"),
    ] {
        let (_, entry) = ptx.split_once(&format!(".entry {name}(")).unwrap();
        let entry = entry.split(".entry ").next().unwrap();
        assert!(entry.contains(&format!("mma.sync.aligned.m16n8{k}.row.col.s32.s8.s8.s32")));
        if name != "project_mma16_packed_direct" {
            assert!(entry.contains("bar.sync") || entry.contains("barrier.sync"));
        }
        assert!(entry.contains("mad.wide.s32"));
        if name.starts_with("project_mma16_packed") {
            assert!(entry.contains("mad.wide.u32"));
            if name != "project_mma16_packed_direct" {
                assert!(entry.contains("ld.global.v4.u32"));
                assert!(entry.contains("st.shared.v4.u32"));
            }
            // Four independent dots in the full step, plus a scalar tail.
            assert!(
                entry
                    .matches("mma.sync.aligned.m16n8k16.row.col.s32.s8.s8.s32")
                    .count()
                    >= 5
            );
        }
    }
    if let Some(path) = std::env::var_os("NACRE_CUDA_PTX_OUT") {
        std::fs::write(path, ptx).unwrap();
    }
    println!(
        r#"
{{"test":"nvrtc_native_mma_ptx","target":"compute_{major}{minor}","native_k16":true,"native_k32":true}}"#
    );
}

#[test]
fn launch_paths_and_partial_tile_geometry() {
    // Cover every supported width, both capability classes, direct paths,
    // and both sets of automatic launch rules at the largest row bound.
    for words in [1, 2, 4, 8, 16] {
        for batch in [1, 7, 8, 9, 15, 16, 17, 32, 63, 64, 65, 512] {
            for rows in [1, 15, 16, 17, 896, 2048, 2049, 6144, nacre_scorer::T as u32] {
                for head in [false, true] {
                    for (supports_mma, mode) in [
                        (false, KernelMode::Auto),
                        (true, KernelMode::Baseline),
                        (true, KernelMode::Dp4a),
                        (true, KernelMode::G04p),
                        (true, KernelMode::G05p),
                        (true, KernelMode::Auto),
                        (true, KernelMode::Warm),
                    ] {
                        let (path, cfg) =
                            select_launch(rows, 128, words, batch, supports_mma, head, mode)
                                .unwrap();
                        let has_mma = supports_mma && batch >= 8 && mode != KernelMode::Dp4a;
                        let shared = has_mma
                            && batch > 8
                            && match mode {
                                KernelMode::G04p => head && words == 16,
                                KernelMode::Auto | KernelMode::Warm | KernelMode::G05p => {
                                    matches!(words, 4 | 8 | 16)
                                        && (head || rows.div_ceil(16) * batch.div_ceil(16) >= 128)
                                }
                                _ => false,
                            };
                        let expected = match words {
                            4 if shared && matches!(mode, KernelMode::Auto | KernelMode::Warm) => {
                                KernelPath::Mma16Packed
                            }
                            16 if shared && mode == KernelMode::Warm => KernelPath::Mma64Scaled,
                            _ if shared => KernelPath::MmaShared,
                            4 if has_mma && mode == KernelMode::Warm => {
                                KernelPath::Mma16PackedDirect
                            }
                            4 if has_mma && mode != KernelMode::Baseline => KernelPath::Mma16,
                            16 if has_mma && mode == KernelMode::Warm => {
                                KernelPath::Mma64DirectScaled
                            }
                            8 | 16 if has_mma => KernelPath::Mma,
                            _ => KernelPath::Dp4a,
                        };
                        assert_eq!(path, expected);
                        match path {
                            KernelPath::Dp4a => {
                                assert_eq!(cfg.grid_dim, (rows.div_ceil(128), batch, 1));
                                assert_eq!(cfg.block_dim, (128, 1, 1));
                            }
                            KernelPath::Mma | KernelPath::Mma64DirectScaled => {
                                assert_eq!(cfg.grid_dim, (rows.div_ceil(16), batch.div_ceil(8), 1));
                                assert_eq!(cfg.block_dim, (32, 1, 1));
                            }
                            KernelPath::Mma16 | KernelPath::Mma16PackedDirect => {
                                let tiles = rows.div_ceil(16) * batch.div_ceil(8);
                                let warps = if tiles >= 512 { 4 } else { 1 };
                                assert_eq!(cfg.block_dim, (32 * warps, 1, 1));
                                assert_eq!(cfg.grid_dim, (tiles.div_ceil(warps), 1, 1));
                            }
                            KernelPath::MmaShared
                            | KernelPath::Mma64Scaled
                            | KernelPath::Mma16Packed
                            | KernelPath::Mma16PackedWeights => {
                                let warps = cfg.block_dim.0 / 32;
                                let max_warps = batch.div_ceil(8).next_power_of_two().min(8);
                                assert!(matches!(warps, 2 | 4 | 8));
                                assert!(warps <= max_warps);
                                let blocks = rows.div_ceil(16) * batch.div_ceil(8 * warps);
                                assert_eq!(cfg.grid_dim, (blocks, 1, 1));
                                if head {
                                    assert_eq!(warps, max_warps);
                                } else {
                                    assert!(blocks >= 128);
                                    assert!(
                                        warps == max_warps
                                            || rows.div_ceil(16) * batch.div_ceil(16 * warps) < 128
                                    );
                                }
                            }
                        }
                        assert_eq!(
                            cfg.shared_mem_bytes,
                            if path == KernelPath::Mma16Packed {
                                cfg.block_dim.0 / 4 * 85 * 4
                            } else {
                                0
                            }
                        );
                    }
                }
            }
        }
    }
    // The small expert needs independently scheduled CTAs at low batch;
    // larger row and token dimensions can sustain a wider shared tile.
    for (rows, batch, expected_warps) in [(896, 16, 0), (896, 64, 2), (2048, 64, 8), (6144, 17, 4)]
    {
        let (path, cfg) =
            select_launch(rows, 32, 16, batch, true, false, KernelMode::Auto).unwrap();
        if expected_warps == 0 {
            assert_eq!(path, KernelPath::Mma);
        } else {
            assert_eq!(path, KernelPath::MmaShared);
            assert_eq!(cfg.block_dim, (32 * expected_warps, 1, 1));
        }
    }
    // Auto keeps the direct path for fewer than 128 packed words per
    // row, even when the row and batch counts would permit eight warps.
    for words in [4, 8, 16] {
        for groups in [1, 128 / words - 1, 128 / words] {
            let (path, cfg) =
                select_launch(2048, groups, words, 64, true, false, KernelMode::Auto).unwrap();
            if groups * words == 128 {
                assert_eq!(
                    path,
                    if words == 4 {
                        KernelPath::Mma16Packed
                    } else {
                        KernelPath::MmaShared
                    }
                );
                assert_eq!(cfg.block_dim, (256, 1, 1));
            } else {
                assert_eq!(
                    path,
                    if words == 4 {
                        KernelPath::Mma16
                    } else {
                        KernelPath::Mma
                    }
                );
            }
        }
    }
    for warps in [1, 2, 4, 8] {
        let mode = KernelMode::SharedMma { warps };
        let packed = KernelMode::PackedMma16 { warps };
        let packed_weights = KernelMode::PackedMma16Weights { warps };
        for words in [4, 8, 16] {
            for batch in [1, 7, 8, 9, 31, 32, 33, 63, 64, 65, 512] {
                let (path, cfg) = select_launch(17, 1, words, batch, true, false, mode).unwrap();
                assert_eq!(path, KernelPath::MmaShared);
                assert_eq!(cfg.block_dim, (32 * warps, 1, 1));
                assert_eq!(cfg.grid_dim, (2 * batch.div_ceil(8 * warps), 1, 1));
            }
            assert!(select_launch(17, 1, words, 65, false, false, mode).is_err());
        }
        for batch in [1, 7, 8, 9, 31, 32, 33, 63, 64, 65, 128, 256, 512] {
            let (path, cfg) = select_launch(17, 1, 4, batch, true, false, packed).unwrap();
            assert_eq!(path, KernelPath::Mma16Packed);
            assert_eq!(cfg.block_dim, (32 * warps, 1, 1));
            assert_eq!(cfg.grid_dim, (2 * batch.div_ceil(8 * warps), 1, 1));
            assert_eq!(cfg.shared_mem_bytes, 8 * warps * 85 * 4);
            let (path, cfg) = select_launch(17, 1, 4, batch, true, false, packed_weights).unwrap();
            assert_eq!(path, KernelPath::Mma16PackedWeights);
            assert_eq!(cfg.block_dim, (32 * warps, 1, 1));
            assert_eq!(cfg.grid_dim, (2 * batch.div_ceil(8 * warps), 1, 1));
            assert_eq!(cfg.shared_mem_bytes, 0);
        }
        for words in [1, 2, 3, 5, 8, 16] {
            assert!(select_launch(17, 1, words, 65, true, false, packed).is_err());
            assert!(select_launch(17, 1, words, 65, true, false, packed_weights).is_err());
        }
        assert!(select_launch(17, 1, 4, 65, false, false, packed).is_err());
        assert!(select_launch(17, 1, 4, 65, false, false, packed_weights).is_err());
        for words in [1, 2, 3, 5, 15] {
            assert!(select_launch(17, 1, words, 65, true, false, mode).is_err());
        }
    }
    for warps in [0, 3, 9, u32::MAX] {
        assert!(
            select_launch(17, 1, 16, 65, true, false, KernelMode::SharedMma { warps }).is_err()
        );
        assert!(
            select_launch(17, 1, 4, 65, true, false, KernelMode::PackedMma16 { warps }).is_err()
        );
        assert!(
            select_launch(
                17,
                1,
                4,
                65,
                true,
                false,
                KernelMode::PackedMma16Weights { warps }
            )
            .is_err()
        );
    }
    let (path, cfg) = select_launch(17, 1, 4, 1, true, false, KernelMode::Mma16).unwrap();
    assert_eq!(path, KernelPath::Mma16);
    assert_eq!(cfg.grid_dim, (2, 1, 1));
    assert!(select_launch(17, 1, 4, 1, false, false, KernelMode::Mma16).is_err());
    assert!(select_launch(17, 1, 16, 1, true, false, KernelMode::Mma16).is_err());
    for (rows, batch, warps) in [(17, 1, 1), (2049, 33, 4)] {
        let (path, cfg) = select_launch(
            rows,
            1,
            4,
            batch,
            true,
            false,
            KernelMode::PackedMma16Direct,
        )
        .unwrap();
        assert_eq!(path, KernelPath::Mma16PackedDirect);
        assert_eq!(cfg.block_dim, (32 * warps, 1, 1));
        assert_eq!(
            cfg.grid_dim,
            (
                (rows.div_ceil(16) * batch.div_ceil(8)).div_ceil(warps),
                1,
                1
            )
        );
        assert_eq!(cfg.shared_mem_bytes, 0);
    }
    assert!(select_launch(17, 1, 4, 1, false, false, KernelMode::PackedMma16Direct).is_err());
    assert!(select_launch(17, 1, 16, 1, true, false, KernelMode::PackedMma16Direct).is_err());
}

fn varied_matrix(rows: usize, columns: usize, width: usize) -> QuantizedMatrix {
    let weights: Vec<_> = (0..rows * columns)
        .map(|i| {
            let row = i / columns;
            let group = (i % columns) / width;
            let coordinate = i % width;
            if (row + group).is_multiple_of(9) {
                0.0
            } else {
                let exp = [0x3500_0000, 0x3e00_0000, 0x4080_0000][(row + group) % 3];
                let field = ((row * 8191 + group * 803 + coordinate * 653) as u32) & 0x7f_ffff;
                let sign = u32::from((row + group + coordinate).is_multiple_of(3)) << 31;
                f32::from_bits(exp | field | sign)
            }
        })
        .collect();
    let name = if width == 16 {
        "tiles.down_proj.weight"
    } else {
        "tiles.weight"
    };
    QuantizedMatrix::new(name, Geometry::linear(&[rows, columns]).unwrap(), &weights).unwrap()
}

fn varied_inputs(tokens: usize, columns: usize, width: usize) -> Vec<Vec<i32>> {
    (0..tokens)
        .map(|token| {
            (0..columns)
                .map(|i| {
                    let group = i / width;
                    let magnitude = [0, 3, 127, 65_536, ACTIVATION_MAX][(token + group) % 5];
                    let raw = (token * 8191 + i * 593) as i32;
                    raw % (magnitude * 2 + 1) - magnitude
                })
                .collect()
        })
        .collect()
}

// Use the checked FFI path directly: no fallback on missing residency or
// unsupported device code. Each mode must actually launch the requested CTA.
fn check_shared_tiles(
    device: &mut Device,
    resident: &Matrix,
    first: usize,
    view: ProjectionWeights<'_>,
    refs: &[&[i32]],
) {
    let width = view.group_width();
    let expected = GroupProjector.project_batch(view, refs).unwrap();
    for warps in [1, 2, 4, 8] {
        let mut modes = vec![(KernelMode::SharedMma { warps }, KernelPath::MmaShared)];
        if width == 16 {
            modes.push((KernelMode::PackedMma16 { warps }, KernelPath::Mma16Packed));
            modes.push((
                KernelMode::PackedMma16Weights { warps },
                KernelPath::Mma16PackedWeights,
            ));
            if warps == 1 {
                modes.push((KernelMode::PackedMma16Direct, KernelPath::Mma16PackedDirect));
            }
        }
        for (mode, path) in modes {
            let mut timing = LaunchTiming::default();
            let actual = device
                .project_with_policy(
                    resident,
                    first,
                    view.rows,
                    PackedRows::inputs(refs, view.columns, width).unwrap(),
                    LaunchPolicy { limit: 512, mode },
                    Some(&mut timing),
                )
                .unwrap();
            assert_eq!(timing.kernel_path, path);
            let tiles = view.rows.div_ceil(16) as u32 * (refs.len() as u32).div_ceil(8);
            let expected_warps = if path == KernelPath::Mma16PackedDirect {
                if tiles >= 512 { 4 } else { 1 }
            } else {
                warps
            };
            assert_eq!(timing.resources.threads_per_block, 32 * expected_warps);
            assert_eq!(
                timing.resources.grid_blocks,
                if path == KernelPath::Mma16PackedDirect {
                    tiles.div_ceil(expected_warps)
                } else {
                    view.rows.div_ceil(16) as u32 * (refs.len() as u32).div_ceil(8 * warps)
                }
            );
            assert_eq!(
                actual,
                expected,
                "width={width} columns={} first={} rows={} tokens={} mode={mode:?}",
                view.columns,
                view.first_row,
                view.rows,
                refs.len()
            );
        }
    }
}

#[test]
#[ignore = "needs a CUDA device"]
fn exact_mma_partial_tiles_and_row_ranges() {
    if !crate::tests::cuda_device_or_skip("exact_mma_partial_tiles_and_row_ranges") {
        return;
    }
    let mut device = Device::new(0).unwrap();
    assert!(device.mma.is_some());
    for (width, columns) in [(16, 48), (32, 32), (64, 576)] {
        let matrix = varied_matrix(35, columns, width);
        let mut uploaded = matrix.view();
        assert_eq!(uploaded.group_width(), width);
        uploaded.first_row = 2;
        uploaded.rows -= 2;
        let resident = device
            .upload(PackedRows::weights(uploaded).unwrap(), false)
            .unwrap();
        #[cfg(windows)]
        if width == 16 {
            let (base, _read) = resident.codes.device_ptr(&device.stream);
            let aligned_bytes = (resident.words * size_of::<u32>()) as u64;
            assert_eq!(aligned_bytes, 16);
            assert!(base.is_multiple_of(aligned_bytes));
            for offset in [aligned_bytes - 1, aligned_bytes, aligned_bytes + 1] {
                // Vector loads use whole group starts. Only inspect the
                // neighboring addresses; no kernel sees misaligned data.
                let aligned = (base + offset).is_multiple_of(aligned_bytes);
                println!(
                    "CUDA packed code byte offset {offset}: aligned expected={} observed={aligned}",
                    offset == aligned_bytes
                );
                assert_eq!(aligned, offset == aligned_bytes);
            }
        }
        let inputs = varied_inputs(65, columns, width);
        let refs: Vec<_> = inputs.iter().map(Vec::as_slice).collect();
        // All 16 row × 8 token remainder classes for every warp count.
        // The extra row tile also covers every token-slab remainder for
        // 8/16/32/64-token CTAs, including an extra slab. Start one row
        // into an upload which itself started at a nonzero backing row.
        for rows in 1..=17 {
            let mut view = uploaded;
            view.first_row += 1;
            view.rows = rows;
            for tokens in 1..=if rows == 17 { 65 } else { 17 } {
                check_shared_tiles(&mut device, &resident, 1, view, &refs[..tokens]);
                if width == 16 && tokens <= 17 {
                    let refs = &refs[..tokens];
                    let expected = GroupProjector.project_batch(view, refs).unwrap();
                    let actual = device
                        .project_with_policy(
                            &resident,
                            1,
                            rows,
                            PackedRows::inputs(refs, columns, width).unwrap(),
                            LaunchPolicy {
                                limit: 64,
                                mode: KernelMode::Mma16,
                            },
                            None,
                        )
                        .unwrap();
                    assert_eq!(actual, expected);
                }
            }
        }
    }

    // Exercise every K-stage remainder with real profile widths. Normal
    // g32 projections have one group (32 columns); g16 and g64 can span
    // arbitrarily many complete groups. Include a second K stage and
    // a final partly live slab with a partial 16-row tile.
    for (width, max_groups) in [(16, 33), (32, 1), (64, 9)] {
        for groups in 1..=max_groups {
            let columns = groups * width;
            let matrix = varied_matrix(17, columns, width);
            let view = matrix.view();
            assert_eq!(view.group_width(), width);
            let resident = device
                .upload(PackedRows::weights(view).unwrap(), false)
                .unwrap();
            let inputs = varied_inputs(65, columns, width);
            let refs: Vec<_> = inputs.iter().map(Vec::as_slice).collect();
            check_shared_tiles(&mut device, &resident, 0, view, &refs);
        }
    }

    // Both direct k16 launches support a padded final four-warp CTA.
    // Auto exercises packed/shared dispatch at full stages, and direct
    // dispatch for short g32 rows.
    for (width, columns) in [(16, 512), (32, 32), (64, 512)] {
        let matrix = varied_matrix(2049, columns, width);
        let view = matrix.view();
        let resident = device
            .upload(PackedRows::weights(view).unwrap(), false)
            .unwrap();
        let inputs = varied_inputs(67, columns, width);
        let refs: Vec<_> = inputs.iter().map(Vec::as_slice).collect();
        let expected = GroupProjector.project_batch(view, &refs[..33]).unwrap();
        let mut modes = vec![
            (
                KernelMode::G04p,
                if width == 16 {
                    KernelPath::Mma16
                } else {
                    KernelPath::Mma
                },
                if width == 16 { 128 } else { 32 },
            ),
            (
                KernelMode::Auto,
                if width == 32 {
                    KernelPath::Mma
                } else if width == 16 {
                    KernelPath::Mma16Packed
                } else {
                    KernelPath::MmaShared
                },
                if width == 32 { 32 } else { 256 },
            ),
        ];
        if width == 16 {
            modes.push((
                KernelMode::PackedMma16Direct,
                KernelPath::Mma16PackedDirect,
                128,
            ));
            modes.push((
                KernelMode::PackedMma16Weights { warps: 8 },
                KernelPath::Mma16PackedWeights,
                256,
            ));
        }
        for (mode, path, threads) in modes {
            let mut timing = LaunchTiming::default();
            let actual = device
                .project_with_policy(
                    &resident,
                    0,
                    view.rows,
                    PackedRows::inputs(&refs[..33], columns, width).unwrap(),
                    LaunchPolicy { limit: 64, mode },
                    Some(&mut timing),
                )
                .unwrap();
            assert_eq!(timing.kernel_path, path);
            assert_eq!(timing.resources.threads_per_block, threads);
            assert_eq!(actual, expected);
        }

        // The public projector takes the same width-specific Auto route
        // for full 64-token chunks. Cross its launch limit then shrink and grow
        // the batch again on a contained subview of the same upload.
        let gpu = CudaProjector::from_projections(0, [view]).unwrap();
        let mut subview = view;
        subview.first_row = 1;
        subview.rows -= 1;
        assert!(gpu.is_resident(subview));
        let expected = GroupProjector.project_batch(subview, &refs).unwrap();
        for tokens in [67, 1, 65] {
            assert_eq!(
                gpu.project_batch(subview, &refs[..tokens]).unwrap(),
                expected[..tokens]
            );
        }
    }
    println!(
        r#"
{{"test":"exact_mma_partial_tiles_and_row_ranges","passed":true}}"#
    );
}

#[test]
#[ignore = "needs a CUDA device"]
fn shared_mma_band_subviews() {
    if !crate::tests::cuda_device_or_skip("shared_mma_band_subviews") {
        return;
    }
    let mut device = Device::new(0).unwrap();
    let columns = nacre_store::VOCAB_COLUMNS;
    // Distinct values across the physical tile and band boundaries.
    let weights: Vec<_> = (0..512 * columns)
        .map(|i| {
            let bits = (i as u32).wrapping_mul(0x9e37_79b9);
            f32::from_bits(0x3e00_0000 | (bits & 0x807f_ffff))
        })
        .collect();
    let matrix = QuantizedMatrix::new(
        "lm_head.weight",
        Geometry::tiled_bands(2).unwrap(),
        &weights,
    )
    .unwrap();
    let mut uploaded = matrix.view();
    uploaded.first_row = 239;
    uploaded.rows = 49;
    let resident = device
        .upload(PackedRows::weights(uploaded).unwrap(), true)
        .unwrap();
    let inputs = varied_inputs(65, columns, 64);
    let refs: Vec<_> = inputs.iter().map(Vec::as_slice).collect();
    // Relative offsets 16 and 17 begin immediately before and at the
    // physical band boundary. Offset 1 also tests a misaligned upload
    // subview that straddles the boundary in its last row tile.
    for (first, rows) in [(0, 49), (1, 17), (16, 15), (17, 16), (18, 17)] {
        let mut view = uploaded;
        view.first_row += first;
        view.rows = rows;
        for tokens in [8, 9, 16, 17, 32, 33, 64, 65] {
            check_shared_tiles(&mut device, &resident, first, view, &refs[..tokens]);
        }
    }
    println!(
        r#"
{{"test":"shared_mma_band_subviews","passed":true}}"#
    );
}

fn fixture() -> (QuantizedMatrix, Vec<Vec<i32>>) {
    let mut weights = vec![0.0; 3 * 64];
    weights[0] = 1.0;
    weights[64] = -1.0;
    let matrix = QuantizedMatrix::new(
        "transfer_failures.weight",
        Geometry::linear(&[3, 64]).unwrap(),
        &weights,
    )
    .unwrap();
    let inputs = (0..12)
        .map(|token| {
            let mut input = vec![0; 64];
            input[0] = [ACTIVATION_MAX, -ACTIVATION_MAX, 0, 7][token % 4];
            input
        })
        .collect();
    (matrix, inputs)
}

#[test]
#[ignore = "needs a CUDA device"]
fn device_submission_failures() {
    if !crate::tests::cuda_device_or_skip("device_submission_failures") {
        return;
    }
    let (matrix, inputs) = fixture();
    let view = matrix.view();
    let refs: Vec<_> = inputs.iter().map(Vec::as_slice).collect();
    let expected = GroupProjector.project_batch(view, &refs).unwrap();
    assert_eq!(expected[0].values, [ACTIVATION_MAX, -ACTIVATION_MAX, 0]);
    assert_eq!(expected[0].saturations, 0);

    // Matrix upload fails after the codes copy. The same device must be
    // safe to upload and project again after successful cleanup.
    let mut device = Device::new(0).unwrap();
    device.fault = Some(Fault::MatrixScales);
    let error = device
        .upload(PackedRows::weights(view).unwrap(), false)
        .err()
        .unwrap();
    assert_eq!(error.error, Error::Projection("CUDA matrix scales upload"));
    assert_eq!(error.detail.as_deref(), Some("injected failure"));
    assert!(device.transfers.ready().is_ok());
    let resident = device
        .upload(PackedRows::weights(view).unwrap(), false)
        .unwrap();
    let packed = || PackedRows::inputs(&refs, view.columns, view.group_width()).unwrap();
    assert_eq!(
        device.project(&resident, 0, view.rows, packed()).unwrap(),
        expected
    );

    // Simulate unwinding after both downloads, with their host buffers
    // still owned by the submission. Successful cleanup permits another
    // use of the raw device. The public mutex would be poisoned on unwind.
    device.fault = Some(Fault::Unwind);
    let unwound = catch_unwind(AssertUnwindSafe(|| {
        let _ = device.project(&resident, 0, view.rows, packed());
    }));
    assert!(unwound.is_err());
    assert!(device.transfers.ready().is_ok());
    assert_eq!(
        device.project(&resident, 0, view.rows, packed()).unwrap(),
        expected
    );

    // A real launch followed by a simulated failed event record and a
    // failed cleanup wait must report the original driver's result.
    device.fault = Some(Fault::EventRecord);
    device.transfers.waiter().failures = 1;
    let error = device
        .project(&resident, 0, view.rows, packed())
        .unwrap_err();
    assert_eq!(
        error.error,
        Error::Projection("CUDA kernel launch or event recording")
    );
    assert_eq!(error.detail.as_deref(), Some("CUDA_ERROR_UNKNOWN"));
    assert!(device.transfers.ready().is_err());
    drop(device);
    drop(resident);

    // The public API must return no rows on each failure and a subsequent
    // valid call must produce fresh values and counts, never stale output.
    let gpu = CudaProjector::from_projections(0, [view]).unwrap();
    assert!(gpu.is_resident(view));
    for (fault, stage) in [
        (Fault::InputScales, "CUDA input scales upload"),
        (Fault::AfterLaunch, "CUDA post-launch failure"),
        (Fault::EventRecord, "CUDA kernel launch or event recording"),
        (Fault::FlagsDownload, "CUDA flags download"),
        (Fault::InvalidFlag, "invalid CUDA output"),
    ] {
        gpu.device.lock().unwrap().fault = Some(fault);
        assert_eq!(
            gpu.project_batch(view, &refs).unwrap_err(),
            Error::Projection(stage),
            "{fault:?}"
        );
        assert_eq!(
            gpu.project_batch(view, &refs[1..2]).unwrap(),
            expected[1..2],
            "{fault:?}"
        );
        assert_eq!(
            gpu.project_batch(view, &refs).unwrap(),
            expected,
            "{fault:?}"
        );
    }
    println!(
        r#"
{{"test":"device_submission_failures","passed":true}}"#
    );
}

#[test]
#[ignore = "needs a CUDA device"]
fn device_failed_wait_quarantines() {
    if !crate::tests::cuda_device_or_skip("device_failed_wait_quarantines") {
        return;
    }
    let (matrix, inputs) = fixture();
    let view = matrix.view();
    let refs: Vec<_> = inputs.iter().map(Vec::as_slice).collect();

    // Test the recorded-error path in cudarc's actual bind_to_thread, an
    // injected wait failure before calling the driver, and a second failed
    // wait on teardown. The latter exercises intentional host retention.
    for (fault, failures, stage) in [
        (
            Some(Fault::RecordedWait),
            0,
            "CUDA worker stream synchronization",
        ),
        (None, 1, "injected CUDA synchronization failure"),
        (None, 2, "injected CUDA synchronization failure"),
    ] {
        let gpu = CudaProjector::from_projections(0, [view]).unwrap();
        assert!(gpu.is_resident(view));
        let stream = {
            let mut device = gpu.device.lock().unwrap();
            device.fault = fault;
            device.transfers.waiter().failures = failures;
            device.stream.clone()
        };
        assert_eq!(
            gpu.project_batch(view, &refs).unwrap_err(),
            Error::Projection(stage)
        );
        assert!(gpu.device.lock().unwrap().transfers.ready().is_err());
        assert_eq!(
            gpu.project_batch(view, &refs[..1]).unwrap_err(),
            Error::Projection("CUDA device quarantined after failed synchronization")
        );
        drop(gpu);
        // Drain any work surviving the injected teardown failures on this
        // retained test stream, so the hardware test leaves no pending work.
        stream.synchronize().unwrap();
    }
    println!(
        r#"
{{"test":"device_failed_wait_quarantines","passed":true}}"#
    );
}

#[test]
#[ignore = "needs a CUDA device"]
fn late_projection_and_head_failures_discard_completed_prefixes() {
    const TEST: &str = "late_projection_and_head_failures_discard_completed_prefixes";
    if !crate::tests::cuda_device_or_skip(TEST) {
        return;
    }
    const COLUMNS: usize = 16;
    let projection_matrix = QuantizedMatrix::new(
        "layers.0.mlp.down_proj.weight",
        Geometry::linear(&[1, COLUMNS]).unwrap(),
        &[16.0; COLUMNS],
    )
    .unwrap();
    let mut head_weights = vec![0.0; nacre_scorer::V * COLUMNS];
    head_weights[0] = 16.0;
    let head_matrix = QuantizedMatrix::new(
        "lm_head.weight",
        Geometry::linear(&[nacre_scorer::V, COLUMNS]).unwrap(),
        &head_weights,
    )
    .unwrap();
    let weights = projection_matrix.view();
    let head = head_matrix.view();
    let projector = CudaProjector::from_projections(0, [weights, head]).unwrap();
    assert!(projector.is_resident(weights));
    let positive = [ACTIVATION_MAX; COLUMNS];
    let negative = [-ACTIVATION_MAX; COLUMNS];

    let arm_failure = || {
        let mut device = projector.lock_device().unwrap();
        device.fault = Some(Fault::PostLaunchCountdown(2));
        device.transfer_counts()
    };
    let assert_completed_downloads = |before, downloads, bytes| {
        let device = projector.lock_device().unwrap();
        assert_eq!(device.fault, None);
        let counts = device.transfer_counts().since(before);
        assert_eq!(counts.downloads, downloads);
        assert_eq!(counts.download_bytes, bytes);
    };

    let mut body_inputs = [&positive[..]; LAUNCH_TOKENS + 1];
    let before = arm_failure();
    assert_eq!(
        projector.project_batch(weights, &body_inputs),
        Err(Error::Projection("CUDA post-launch failure")),
    );
    assert_completed_downloads(before, 2, 5 * LAUNCH_TOKENS);
    body_inputs[LAUNCH_TOKENS] = &negative;
    assert_eq!(
        projector.project_batch(weights, &body_inputs).unwrap(),
        GroupProjector.project_batch(weights, &body_inputs).unwrap(),
    );

    let mut head_inputs = [&positive[..]; crate::HEAD_LAUNCH_TOKENS + 1];
    let mut targets = [0; crate::HEAD_LAUNCH_TOKENS + 1];
    let before = arm_failure();
    assert!(matches!(
        projector.head_loss_batch(head, &head_inputs, &targets),
        Err(error) if error.error == Error::Projection("CUDA post-launch failure")
    ));
    assert_completed_downloads(before, 1, 24 * crate::HEAD_LAUNCH_TOKENS);
    head_inputs[crate::HEAD_LAUNCH_TOKENS] = &negative;
    targets[crate::HEAD_LAUNCH_TOKENS] = 1;
    let expected = |input: &[i32], target: u32| {
        let row = GroupProjector.project(head, input).unwrap();
        crate::HeadLoss {
            peak: crate::HeadMax {
                max: *row.values.iter().max().unwrap(),
                target: row.values[target as usize],
                clamps: row.saturations,
            },
            mass_sum: nacre_scorer::nonlinear::softmax(&row.values).unwrap().sum(),
            loss: nacre_scorer::token_loss(&row.values, target).unwrap(),
        }
    };
    let mut outputs = vec![expected(&positive, 0); crate::HEAD_LAUNCH_TOKENS];
    outputs.push(expected(&negative, 1));
    assert_eq!(
        projector
            .head_loss_batch(head, &head_inputs, &targets)
            .unwrap(),
        outputs
    );
    println!(r#"{{"test":"{TEST}","projection_tokens":65,"head_tokens":257}}"#);
}

#[test]
#[ignore = "needs an SM80 or newer CUDA device"]
fn guarded_resident_head_counts_wide_continuation_once() -> Result<()> {
    use nacre_scorer::{P, V};

    let mut device = Device::new_with_finish(0, Some(Finish::Guarded))?;
    assert!(device.supports_resident_head_tiles(64, 64));
    let mut codes = vec![0; V * 16];
    codes[..16].fill(0x7f7f_7f7f);
    let mut scales = vec![0; V];
    scales[0] = 1 << 28;
    let matrix = device.upload(
        PackedRows {
            codes,
            scales,
            rows: V,
            groups: 1,
            words: 16,
        },
        false,
    )?;
    device.prepare_head_table()?;
    let (rows, _) = device.body(1, |body| Ok(body.rows(&[[1 << 24; 64]], 64)?.into_head()))?;
    let mut head = device.fork_head_stream()?;
    head.configure_warm(Arc::new(ResidentMatrices::default()), false);
    let before = device.wide_continuations()?;
    let before_replay = device.wide_head_recomputations()?;
    let results = head.project_resident_head(
        Projection {
            matrix: &matrix,
            first: 0,
            rows: V,
        },
        &[HeadSegment {
            rows: &rows,
            indices: &[0],
        }],
        64,
        &[0],
    )?;
    assert_eq!(results[0].peak.max, ACTIVATION_MAX);
    assert_eq!(results[0].peak.target, ACTIVATION_MAX);
    assert_eq!(results[0].peak.clamps, 1);
    assert_eq!(results[0].mass_sum, Some(P as u64));
    // The first tile contains both the peak and zeros, forcing a mass replay.
    assert_eq!(device.wide_continuations()? - before, 1);
    assert_eq!(device.wide_head_recomputations()? - before_replay, 1);
    Ok(())
}

#[test]
#[ignore = "needs a CUDA device"]
fn scalar_session_rejects_reuse_after_cuda_submission_unwind() {
    const TEST: &str = "scalar_session_rejects_reuse_after_cuda_submission_unwind";
    if !crate::tests::cuda_device_or_skip(TEST) {
        return;
    }
    use nacre_model::{Config, Weights};
    use nacre_scorer::{QuantizedWeights, Scorer, forward::ForwardPhase};

    let weights = Weights::zero(Config::nacre_tiny()).unwrap();
    let snapshot = Arc::new(QuantizedWeights::new(&weights).unwrap());
    let new_cuda_scorer = || {
        let (projector, _) = CudaProjector::for_warm(&snapshot, 0, true).unwrap();
        Scorer::with_shared_quantized(snapshot.clone(), projector)
    };
    let scorer = new_cuda_scorer();
    let mut session = scorer.session().unwrap();
    let result = catch_unwind(AssertUnwindSafe(|| {
        session.push_hidden_profiled(0, |layer, phase, _| {
            if layer == 0 && matches!(phase, ForwardPhase::Attention) {
                scorer.projector().lock_device().unwrap().fault = Some(Fault::Unwind);
            }
        })
    }));
    let payload = result.unwrap_err();
    assert_eq!(
        payload.downcast_ref::<&str>(),
        Some(&"injected CUDA submission unwind")
    );
    assert_eq!(session.position(), 0);
    assert_eq!(
        session.push_hidden(0),
        Err(Error::Projection("invalidated forward cache")),
    );

    let cpu = Scorer::from_weights(&weights).unwrap();
    let expected = cpu.session().unwrap().push(0).unwrap();
    let replay = new_cuda_scorer();
    assert_eq!(replay.session().unwrap().push(0).unwrap(), expected);
    let stats = replay.projector().take_warm_stats().unwrap().head_loss;
    assert_eq!(stats.device_calls, 1);
    assert_eq!(
        stats.fallbacks + stats.rejected_fallbacks + stats.failed_device_calls,
        0
    );
    println!(r#"{{"test":"{TEST}","fresh_replay":true}}"#);
}

#[test]
#[ignore = "requires a CUDA device and NVRTC"]
fn warm_pool_event_quarantine() {
    use nacre_scorer::{QuantizedWeights, Scorer};

    const TEST: &str = "warm_pool_event_quarantine";
    if !crate::tests::cuda_device_or_skip(TEST) {
        return;
    }
    let weights = patterned_warm_weights();
    let cpu = Scorer::from_weights(&weights).unwrap();
    let jobs = (0..4).map(warm_sequence_patterns).collect::<Vec<_>>();
    let oracle = jobs
        .iter()
        .map(|items| {
            items
                .iter()
                .map(|item| cpu.score_prefill(std::slice::from_ref(item), 64).unwrap()[0])
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>();
    assert_ne!(oracle[0], oracle[1]);
    let snapshot = Arc::new(QuantizedWeights::new(&weights).unwrap());
    for workers in [1, 4] {
        for profile in [false, true] {
            let (family, _) =
                CudaProjector::for_warm_workers(&snapshot, 0, workers, true, profile).unwrap();
            let mut streams = std::collections::BTreeSet::new();
            for worker in &family {
                let body = worker.lock_device().unwrap();
                let head = worker.head_device.as_ref().unwrap().lock().unwrap();
                assert!(streams.insert(body.stream.cu_stream() as usize));
                assert!(streams.insert(head.stream.cu_stream() as usize));
                assert!(Arc::ptr_eq(
                    head.head_source.as_ref().unwrap(),
                    &body.stream
                ));
            }
            let scorers = family
                .into_iter()
                .map(|projector| Scorer::with_shared_quantized(snapshot.clone(), projector))
                .collect::<Vec<_>>();
            std::thread::scope(|scope| {
                for (i, scorer) in scorers.iter().enumerate() {
                    let jobs = &jobs[i];
                    let expected = &oracle[i];
                    scope.spawn(move || {
                        let mut events = None;
                        for _ in 0..2 {
                            for (job, expected) in jobs.iter().zip(expected) {
                                let (scores, counters) = scorer
                                    .score_prefill_profiled(std::slice::from_ref(job), 64)
                                    .unwrap();
                                assert_eq!(scores.as_slice(), std::slice::from_ref(expected));
                                assert_eq!(counters.fallbacks, Default::default());
                            }
                            let stats = scorer.projector().take_warm_stats().unwrap();
                            assert_eq!(stats.head_loss.device_calls, 3);
                            assert_eq!(stats.head_loss.download_bytes, 24 * 66);
                            assert!(stats.mixing.body_buffer_reuses > 0);
                            assert!(stats.recurrent_state.body_buffer_reuses > 0);
                            assert_eq!(stats.mixing.failed_device_calls, 0);
                            let ids = body_timing_ids(scorer.projector());
                            assert_eq!(!ids.is_empty(), profile);
                            if let Some(previous) = &events {
                                assert_eq!(
                                    &ids, previous,
                                    "timing event pairs changed across the same pass"
                                );
                            }
                            events = Some(ids);
                        }
                    });
                }
            });
            // Both modes fail the mixing submission wait. The profiled case
            // also fails the completion retry on teardown.
            let failures = if profile { 2 } else { 1 };
            let mut scorers = scorers.into_iter();
            let failed = scorers.next().unwrap();
            let projector = failed.projector();
            let stream = {
                let mut device = projector.device.lock().unwrap();
                device.transfers.waiter().failures = failures;
                device.stream.clone()
            };
            let job = std::slice::from_ref(&jobs[0][1]);
            assert_eq!(
                failed.score_prefill(job, 64).unwrap_err(),
                Error::Projection("injected CUDA synchronization failure")
            );
            let stats = projector.take_warm_stats().unwrap();
            assert_eq!(stats.mixing.failed_device_calls, 1);
            assert_eq!(stats.mixing.submission_waits, 1);
            assert!(stats.mixing.body_kernel_launches > 0);
            let before = projector.device.lock().unwrap().transfer_counts();
            assert!(body_timing_ids(projector).is_empty());
            assert_eq!(
                failed.score_prefill(job, 64).unwrap_err(),
                Error::Projection("CUDA device quarantined after failed synchronization")
            );
            assert_eq!(projector.device.lock().unwrap().transfer_counts(), before);
            let retry = projector.take_warm_stats().unwrap();
            assert_eq!(retry.mixing.body_kernel_launches, 0);
            assert_eq!(retry.mixing.submission_waits, 0);

            for (i, sibling) in scorers.enumerate() {
                let sibling_job = std::slice::from_ref(&jobs[i + 1][2]);
                assert_eq!(
                    sibling.score_prefill(sibling_job, 64).unwrap(),
                    [oracle[i + 1][2]]
                );
            }
            drop(failed);
            // Complete any work left after the second injected wait failure.
            stream.synchronize().unwrap();

            let (mut fresh, _) =
                CudaProjector::for_warm_workers(&snapshot, 0, 1, true, profile).unwrap();
            let fresh = Scorer::with_shared_quantized(snapshot.clone(), fresh.pop().unwrap());
            assert_eq!(fresh.score_prefill(job, 64).unwrap(), [oracle[0][1]]);
            let replay = std::slice::from_ref(&jobs[0][2]);
            assert_eq!(fresh.score_prefill(replay, 64).unwrap(), [oracle[0][2]]);
        }
    }
    println!("\n{{\"test\":\"{TEST}\",\"passed\":true}}");
}

fn body_timing_ids(projector: &CudaProjector) -> std::collections::BTreeSet<(usize, usize)> {
    let device = projector.device.lock().unwrap();
    device
        .body_timing_events
        .iter()
        .map(|events| {
            (
                events.start.cu_event() as usize,
                events.end.cu_event() as usize,
            )
        })
        .collect()
}

fn patterned_warm_weights() -> nacre_model::Weights {
    let mut weights = nacre_model::Weights::zero(nacre_model::Config::nacre_tiny()).unwrap();
    let names = weights
        .table()
        .iter()
        .map(|tensor| tensor.name.clone())
        .collect::<Vec<_>>();
    for (tensor, name) in names.iter().enumerate() {
        let values = weights.tensor_mut(name).unwrap();
        if name.ends_with("norm.weight") {
            values.fill(1.0);
        } else {
            // Different vocabulary rows and signed weights keep stale lanes
            // and head selections observable even on the tiny profile.
            for (cell, value) in values.iter_mut().enumerate() {
                *value = (((cell * 7919 + tensor * 73) % 101) as f32 - 50.0) / 32.0;
            }
        }
    }
    weights
}

fn warm_sequence_patterns(worker: usize) -> [nacre_scorer::Sequence; 3] {
    [(64, 64), (1, 1), (127, 64)].map(|(rows, first)| nacre_scorer::Sequence {
        ids: (0..=rows)
            .map(|pos| ((pos * (7 + worker) + worker * 17 + rows) % 97) as u32)
            .collect(),
        first,
    })
}

const WIDTH_STAGE_GROUPS: usize = 16;
const WIDTH_DIVISOR: i128 = 270_599_716_864;
const WIDTH_WEIGHT_MAX: u32 = 1 << 28;
const WIDTH_SCRATCH: &str = "resident CUDA finish scratch allowance";

#[derive(Clone, Copy, Debug)]
struct WidthShape {
    rows: u32,
    tokens: u32,
    groups: u32,
    group_len: u32,
}

impl WidthShape {
    fn stages(self) -> usize {
        (self.groups as usize).div_ceil(WIDTH_STAGE_GROUPS)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct WidthScratch {
    cells: usize,
    trace_words: usize,
    bytes: usize,
}

impl WidthScratch {
    fn admit(cells: usize, stages: usize, available: usize) -> Result<Self> {
        let calculate = || {
            let trace_words = stages.checked_mul(2)?.checked_add(1)?.checked_mul(cells)?;
            let outputs = cells.checked_mul(size_of::<i32>() + size_of::<u8>())?;
            let bytes = trace_words
                .checked_mul(size_of::<u64>())?
                .checked_add(outputs)?;
            (bytes <= available).then_some(Self {
                cells,
                trace_words,
                bytes,
            })
        };
        calculate().ok_or_else(|| Error::Allocation(WIDTH_SCRATCH).into())
    }
}

struct WidthInput {
    shape: WidthShape,
    dots: Vec<i32>,
    peaks: Vec<u32>,
    scales: Vec<u32>,
}

impl WidthInput {
    fn new(shape: WidthShape) -> Self {
        let rows = shape.rows as usize;
        let tokens = shape.tokens as usize;
        let groups = shape.groups as usize;
        Self {
            shape,
            dots: vec![0; rows * tokens * groups],
            peaks: vec![0; tokens * groups],
            scales: vec![0; rows * groups],
        }
    }

    fn set(&mut self, g: usize, token: usize, row: usize, dot: i32, peak: u32, scale: u32) {
        let rows = self.shape.rows as usize;
        let tokens = self.shape.tokens as usize;
        self.dots[(g * tokens + token) * rows + row] = dot;
        self.peaks[g * tokens + token] = peak;
        self.scales[g * rows + row] = scale;
    }

    fn varied(shape: WidthShape) -> Self {
        let mut input = Self::new(shape);
        for g in 0..shape.groups as usize {
            for token in 0..shape.tokens as usize {
                for row in 0..shape.rows as usize {
                    // Independent row and token codes. The first entry
                    // reaches the peak of each nonzero group.
                    let weight = if (g + row) % 2 == 0 { 127 } else { -127 };
                    let activation = if (g + token) % 3 == 0 { -127 } else { 127 };
                    let tail_weight = ((g * 7 + row * 13) % 255) as i32 - 127;
                    let tail_activation = ((g * 11 + token * 17) % 255) as i32 - 127;
                    let peak = if (g + token) % 11 == 0 {
                        0
                    } else {
                        8192 + token as u32 * 127
                    };
                    let scale = if (g + row) % 13 == 0 {
                        0
                    } else {
                        262_144 + row as u32 * 257
                    };
                    let dot = if peak == 0 || scale == 0 {
                        0
                    } else {
                        weight * activation
                            + (shape.group_len - 1) as i32 * tail_weight * tail_activation
                    };
                    input.set(g, token, row, dot, peak, scale);
                }
            }
        }
        input
    }

    fn boundaries() -> Self {
        let mut cases = vec![(0, false)];
        // Split the high digit in two to exercise add overflow separately
        // from the single-term failure exercised by the unsplit high digit.
        for center in [1_i128 << 32, 1 << 63, 1 << 64] {
            for sign in [-1, 1] {
                for step in -1..=1 {
                    cases.push((sign * center + step, true));
                    cases.push((sign * center + step, false));
                }
            }
        }
        for center in [
            WIDTH_DIVISOR / 2,
            WIDTH_DIVISOR + WIDTH_DIVISOR / 2,
            126 * WIDTH_DIVISOR + WIDTH_DIVISOR / 2,
            127 * WIDTH_DIVISOR + WIDTH_DIVISOR / 2,
            i128::from(ACTIVATION_MAX) * WIDTH_DIVISOR + WIDTH_DIVISOR / 2,
        ] {
            for sign in [-1, 1] {
                for step in -1..=1 {
                    cases.push((sign * center + step, false));
                }
            }
        }
        // Both extreme signed dots from sixteen products of -127 and 127.
        let max_dot = 16 * 127_i32.pow(2);
        for dot in [-max_dot, -max_dot + 127, max_dot - 127, max_dot] {
            cases.push((i128::from(dot) << 52, false));
        }
        let mut input = Self::new(WidthShape {
            rows: cases.len() as u32,
            tokens: 9,
            groups: (2 * WIDTH_STAGE_GROUPS + 6) as u32,
            group_len: 16,
        });
        let peak = ACTIVATION_MAX as u32;
        for (row, (target, split)) in cases.into_iter().enumerate() {
            for token in 0..input.shape.tokens as usize {
                let target = if token % 2 == 0 { target } else { -target };
                for (stage, sum) in [target, -target, target].into_iter().enumerate() {
                    let sign = sum.signum() as i32;
                    let magnitude = sum.abs();
                    let high = (magnitude >> 52) as i32;
                    let first = if split { high / 2 } else { high };
                    let middle = ((magnitude >> 24) & ((1 << 28) - 1)) as u32;
                    let low = (magnitude & ((1 << 24) - 1)) as u32;
                    let base = stage * WIDTH_STAGE_GROUPS;
                    for (g, (dot, m, s)) in [
                        (sign * first, peak, WIDTH_WEIGHT_MAX),
                        (sign * (high - first), peak, WIDTH_WEIGHT_MAX),
                        (sign, peak, middle),
                        (sign, 1, low),
                        (max_dot, 0, WIDTH_WEIGHT_MAX),
                        (-max_dot, peak, 0),
                    ]
                    .into_iter()
                    .enumerate()
                    {
                        input.set(base + g, token, row, dot, m, s);
                    }
                }
            }
        }
        input
    }
}

struct WidthOracle {
    prefixes: Vec<i128>,
    values: Vec<(i32, u8)>,
    recovery: Vec<u64>,
    term_overflows: usize,
    add_overflows: usize,
}

fn width_oracle(input: &WidthInput) -> WidthOracle {
    let shape = input.shape;
    let rows = shape.rows as usize;
    let tokens = shape.tokens as usize;
    let cells = rows * tokens;
    let mut oracle = WidthOracle {
        prefixes: vec![0; cells * shape.stages()],
        values: Vec::with_capacity(cells),
        recovery: Vec::with_capacity(cells),
        term_overflows: 0,
        add_overflows: 0,
    };
    for token in 0..tokens {
        for row in 0..rows {
            let cell = token * rows + row;
            let mut sum = 0_i128;
            let mut recovery = u64::from(shape.groups) + 1;
            for g in 0..shape.groups as usize {
                let d = input.dots[g * cells + cell];
                let m = input.peaks[g * tokens + token];
                let s = input.scales[g * rows + row];
                assert!(d.unsigned_abs() <= shape.group_len * 127 * 127);
                assert!(m <= ACTIVATION_MAX as u32 && s <= WIDTH_WEIGHT_MAX);
                let term = i128::from(d) * i128::from(m) * i128::from(s);
                sum += term;
                if recovery > u64::from(shape.groups) {
                    if i64::try_from(term).is_err() {
                        recovery = g as u64 + 1;
                        oracle.term_overflows += 1;
                    } else if i64::try_from(sum).is_err() {
                        recovery = g as u64 + 1;
                        oracle.add_overflows += 1;
                    }
                }
                if (g + 1) % WIDTH_STAGE_GROUPS == 0 || g + 1 == shape.groups as usize {
                    oracle.prefixes[g / WIDTH_STAGE_GROUPS * cells + cell] = sum;
                }
            }
            oracle.recovery.push(recovery);

            // Round independently using signed division and the absolute remainder.
            let mut rounded = sum / WIDTH_DIVISOR;
            let twice_remainder = (sum % WIDTH_DIVISOR).abs() * 2;
            if twice_remainder > WIDTH_DIVISOR
                || (twice_remainder == WIDTH_DIVISOR && rounded % 2 != 0)
            {
                rounded += sum.signum();
            }
            let limit = i128::from(ACTIVATION_MAX);
            oracle.values.push((
                rounded.clamp(-limit, limit) as i32,
                u8::from(rounded.abs() > limit),
            ));
        }
    }
    oracle
}

fn check_width_scratch(cells: usize, stages: usize) -> WidthScratch {
    let demand =
        cells * (size_of::<i32>() + size_of::<u8>()) + cells * (2 * stages + 1) * size_of::<u64>();
    for available in [demand - 1, demand, demand + 1] {
        let result = WidthScratch::admit(cells, stages, available);
        if available < demand {
            assert_eq!(result.unwrap_err().error, Error::Allocation(WIDTH_SCRATCH));
        } else {
            assert_eq!(result.unwrap().bytes, demand);
        }
    }
    WidthScratch::admit(cells, stages, demand).unwrap()
}

fn width_dispatch_cutoff() {
    // At this synthetic count the dots alone would take several TB
    // for the dispatch shape. Use the actual selection function for the
    // transition. The small g16 launches exercise the real finish kernels.
    for groups in [
        PACKED16_MAX_GROUPS - 1,
        PACKED16_MAX_GROUPS,
        PACKED16_MAX_GROUPS + 1,
    ] {
        let (path, _) = select_launch(512, groups, 4, 49, true, false, KernelMode::Auto).unwrap();
        let forced = select_launch(
            512,
            groups,
            4,
            49,
            true,
            false,
            KernelMode::PackedMma16 { warps: 2 },
        );
        if groups <= PACKED16_MAX_GROUPS {
            assert_eq!(path, KernelPath::Mma16Packed);
            assert_eq!(forced.unwrap().0, path);
        } else {
            assert_eq!(path, KernelPath::MmaShared);
            assert_eq!(
                forced.unwrap_err().error,
                Error::Projection("CUDA packed k16 row exceeds accumulator bound")
            );
        }
    }
}

#[test]
fn resident_width_fixture_checks() {
    width_dispatch_cutoff();
    for code in [-128_i8, -127, -126, 126, 127] {
        let read = nacre_scorer::weights::direct_read(code, 127 * 256);
        if code == -128 {
            assert_eq!(read, Err(Error::InvalidWeight("invalid quantized weight")));
        } else {
            assert_eq!(read, Ok(i32::from(code)));
        }
    }
    assert!(i8::try_from(128).is_err());
    let input = WidthInput::boundaries();
    let oracle = width_oracle(&input);
    assert!(oracle.term_overflows > 0 && oracle.add_overflows > 0);
    let cells = oracle.values.len();
    let (first, rest) = oracle.prefixes.split_at(cells);
    let (second, third) = rest.split_at(cells);
    assert!(second.iter().all(|&sum| sum == 0));
    assert_eq!(first, third);
    assert_eq!(WidthScratch::admit(0, 0, 0).unwrap().bytes, 0);
    for (cells, stages) in [(1, 1), (cells, 3), (2 * cells, 3)] {
        let scratch = check_width_scratch(cells, stages);
        let mut available = scratch.bytes * 2;
        for _ in 0..2 {
            let allocation = WidthScratch::admit(cells, stages, available).unwrap();
            available -= allocation.bytes;
        }
        assert_eq!(
            WidthScratch::admit(cells, stages, available)
                .unwrap_err()
                .error,
            Error::Allocation(WIDTH_SCRATCH)
        );
    }
    for (cells, stages) in [(usize::MAX, 1), (1, usize::MAX)] {
        assert_eq!(
            WidthScratch::admit(cells, stages, usize::MAX)
                .unwrap_err()
                .error,
            Error::Allocation(WIDTH_SCRATCH)
        );
    }
}

struct WidthDeviceInput {
    dots: CudaSlice<i32>,
    peaks: CudaSlice<u32>,
    scales: CudaSlice<u32>,
}

struct WidthDeviceOutput {
    values: CudaSlice<i32>,
    clamped: CudaSlice<u8>,
    trace: CudaSlice<u64>,
}

#[derive(Default)]
struct WidthReadback {
    output: Readback,
    trace: Vec<u64>,
}

struct WidthKernels {
    name: &'static str,
    timed: CudaFunction,
    traced: CudaFunction,
}

fn run_width_shape(
    stream: &Arc<CudaStream>,
    kernels: &[WidthKernels; 3],
    label: &str,
    input: WidthInput,
    exercise_recovery: bool,
) -> Result<()> {
    let shape = input.shape;
    let oracle = width_oracle(&input);
    let cells = oracle.values.len();
    let scratch = check_width_scratch(cells, shape.stages());
    let resident_bytes = size_of_val(input.dots.as_slice())
        + size_of_val(input.peaks.as_slice())
        + size_of_val(input.scales.as_slice());
    let (free, _) = driver("CUDA finish free memory", stream.context().mem_get_info())?;
    WidthScratch::admit(cells, shape.stages(), free.saturating_sub(resident_bytes))?;
    let recovered = oracle.term_overflows + oracle.add_overflows;
    if exercise_recovery {
        assert!(oracle.term_overflows > 0 && oracle.add_overflows > 0);
    } else {
        assert_eq!(
            recovered, 0,
            "{label} guarded recovery would affect this timing"
        );
    }

    let setup_started = Instant::now();
    let mut device_input = WidthDeviceInput {
        dots: stream.alloc_zeros(input.dots.len())?,
        peaks: stream.alloc_zeros(input.peaks.len())?,
        scales: stream.alloc_zeros(input.scales.len())?,
    };
    let mut device_output = WidthDeviceOutput {
        values: stream.alloc_zeros(cells)?,
        clamped: stream.alloc_zeros(cells)?,
        trace: stream.alloc_zeros(scratch.trace_words)?,
    };
    let waiter = || StreamWait {
        stream: stream.clone(),
        failures: 0,
    };
    let mut counts = TransferCounts::default();
    Transfers::new(waiter()).submit(input, |host| {
        counts.upload(
            stream,
            "CUDA finish dots upload",
            &host.dots,
            &mut device_input.dots,
        )?;
        counts.upload(
            stream,
            "CUDA finish peaks upload",
            &host.peaks,
            &mut device_input.peaks,
        )?;
        counts.upload(
            stream,
            "CUDA finish scales upload",
            &host.scales,
            &mut device_input.scales,
        )
    })?;
    let setup_wall = setup_started.elapsed();
    assert_eq!(
        counts,
        TransferCounts {
            uploads: 3,
            upload_bytes: resident_bytes,
            ..Default::default()
        }
    );
    println!(
        "{label} {shape:?} scratch_bytes={} setup_wall_ns={} setup_transfers={counts:?}",
        scratch.bytes,
        setup_wall.as_nanos(),
    );

    let mut transfers = Transfers::new(waiter());
    let mut host = WidthReadback::default();
    let events = CopyInterval::new(stream)?;
    let config = LaunchConfig {
        grid_dim: (shape.rows.div_ceil(16), shape.tokens.div_ceil(8), 1),
        block_dim: (16, 8, 1),
        shared_mem_bytes: 0,
    };
    let mut run = |function: &CudaFunction, trace: bool, host: &mut WidthReadback| -> Result<_> {
        let start_counts = counts;
        host.output.prepare(cells)?;
        if trace {
            transfer::initialize(
                &mut host.trace,
                scratch.trace_words,
                0,
                "CUDA finish trace readback",
            )?;
            stream.memset_zeros(&mut device_output.trace)?;
        }
        invalidate_outputs(
            stream,
            &mut device_output.values,
            &mut device_output.clamped,
            cells,
        )?;
        stream.synchronize()?;

        let wall = Instant::now();
        events.start.record(stream)?;
        let mut launch = stream.launch_builder(function);
        launch
            .arg(&device_input.dots)
            .arg(&device_input.peaks)
            .arg(&device_input.scales)
            .arg(&mut device_output.values)
            .arg(&mut device_output.clamped)
            .arg(&mut device_output.trace)
            .arg(&shape.rows)
            .arg(&shape.tokens)
            .arg(&shape.groups);
        // SAFETY: All buffers belong to this stream and match the six
        // typed entry points. The grid masks partial rows and tokens, and
        // the checked trace layout has two limbs per stage and a final plane.
        driver("CUDA resident finish launch", unsafe {
            launch.launch(config)
        })?;
        events.end.record(stream)?;
        stream.synchronize()?;
        let sync_wall = wall.elapsed();
        assert_eq!(
            counts, start_counts,
            "{label} transfers in resident interval"
        );
        let device = event_duration(&events.start, &events.end)?;

        *host = transfers.submit(std::mem::take(host), |host| {
            counts.download(
                stream,
                "CUDA finish values readback",
                &device_output.values,
                &mut host.output.values,
            )?;
            counts.download(
                stream,
                "CUDA finish flags readback",
                &device_output.clamped,
                &mut host.output.clamped,
            )?;
            if trace {
                counts.download(
                    stream,
                    "CUDA finish trace readback",
                    &device_output.trace,
                    &mut host.trace,
                )?;
            }
            Ok(())
        })?;
        let copies = counts.since(start_counts);
        let expected = if trace {
            scratch.bytes
        } else {
            cells * (size_of::<i32>() + size_of::<u8>())
        };
        assert_eq!(
            copies,
            TransferCounts {
                downloads: 2 + usize::from(trace),
                download_bytes: expected,
                ..Default::default()
            }
        );
        Ok((device, sync_wall, copies))
    };

    for variant in kernels {
        let (_, _, readback_copies) = run(&variant.traced, true, &mut host)?;
        let (prefix_words, recovery_words) = host.trace.split_at(2 * oracle.prefixes.len());
        for (index, (&expected, &[low, high])) in oracle
            .prefixes
            .iter()
            .zip(prefix_words.as_chunks::<2>().0)
            .enumerate()
        {
            let actual = (i128::from(high ^ (1 << 63)) << 64) | i128::from(low);
            assert_eq!(
                actual,
                expected,
                "{label} {} stage {} token {} row {}",
                variant.name,
                index / cells,
                (index % cells) / shape.rows as usize,
                index % shape.rows as usize
            );
        }
        for (index, &expected) in oracle.recovery.iter().enumerate() {
            let expected = if variant.name == "guarded_i64" {
                expected
            } else {
                u64::from(shape.groups) + 1
            };
            assert_eq!(
                recovery_words[index],
                expected,
                "{label} {} recovery token {} row {}",
                variant.name,
                index / shape.rows as usize,
                index % shape.rows as usize
            );
        }
        check_width_outputs(label, shape, variant.name, &oracle, &host.output);
        println!(
            "{label} {} verified_stage_sums={} guarded_term_overflows={} guarded_add_overflows={} verification_transfers={readback_copies:?}",
            variant.name,
            oracle.prefixes.len(),
            oracle.term_overflows,
            oracle.add_overflows
        );
    }

    const REPEATS: usize = 5;
    let mut samples = [[(Duration::ZERO, Duration::ZERO); REPEATS]; 3];
    for round in 0..=REPEATS {
        for offset in 0..kernels.len() {
            let index = (round + offset) % kernels.len();
            let variant = &kernels[index];
            let (device, wall, copies) = run(&variant.timed, false, &mut host)?;
            check_width_outputs(label, shape, variant.name, &oracle, &host.output);
            if round > 0 {
                assert!(
                    !device.is_zero(),
                    "{label} {} zero CUDA event time",
                    variant.name
                );
                samples[index][round - 1] = (device, wall);
                println!(
                    "{label} {} repeat={round} event_ns={} sync_wall_ns={} timed_transfers=0 readback_transfers={copies:?} recovered_cells={}",
                    variant.name,
                    device.as_nanos(),
                    wall.as_nanos(),
                    if index == 1 { recovered } else { 0 },
                );
            }
        }
    }
    for (variant, samples) in kernels.iter().zip(samples) {
        let mut device = samples.map(|(device, _)| device.as_nanos());
        let mut wall = samples.map(|(_, wall)| wall.as_nanos());
        device.sort_unstable();
        wall.sort_unstable();
        println!(
            "{label} {} median_event_ns={} worst_event_ns={} median_sync_wall_ns={} worst_sync_wall_ns={}",
            variant.name,
            device[REPEATS / 2],
            device[REPEATS - 1],
            wall[REPEATS / 2],
            wall[REPEATS - 1]
        );
    }
    Ok(())
}

fn check_width_outputs(
    label: &str,
    shape: WidthShape,
    variant: &str,
    oracle: &WidthOracle,
    host: &Readback,
) {
    for (index, (&expected, (&value, &clamped))) in oracle
        .values
        .iter()
        .zip(host.values.iter().zip(&host.clamped))
        .enumerate()
    {
        assert_eq!(
            (value, clamped),
            expected,
            "{label} {variant} token {} row {} value/clamp",
            index / shape.rows as usize,
            index % shape.rows as usize
        );
    }
}

#[test]
#[ignore = "needs a CUDA device (RTX PRO 6000 at ordinal 0): run with --ignored on the CUDA qualification host"]
fn pilot_resident_cuda_widths() {
    resident_width_fixture_checks();
    assert!(
        device_available(0).expect("B50a CUDA device probe failed"),
        "B50a requires a real CUDA device at ordinal 0 and CUDA 13 NVRTC",
    );
    let started = Instant::now();
    let (context, kernels) = loader::initialize(|| {
        let context = CudaContext::new(0)?;
        let (major, minor) = context.compute_capability()?;
        validate_compute_capability((major, minor))?;
        let source = format!("#define NACRE_TEST_RESIDENT_WIDTHS 1\n{CUDA_SOURCE}");
        let module = context.load_module(compile_source(&source, major, minor)?)?;
        let load = |name, timed, traced| -> Result<_> {
            Ok(WidthKernels {
                name,
                timed: module.load_function(timed)?,
                traced: module.load_function(traced)?,
            })
        };
        let kernels = [
            load("wide", "resident_width_wide", "resident_width_wide_trace")?,
            load(
                "guarded_i64",
                "resident_width_guarded",
                "resident_width_guarded_trace",
            )?,
            load(
                "split_carry",
                "resident_width_split",
                "resident_width_split_trace",
            )?,
        ];
        Ok((context, kernels))
    })
    .expect("B50a CUDA module initialization failed");
    println!(
        "B50a {:?} portable={} cold_setup_ns={}",
        device_info(&context).unwrap(),
        !cfg!(target_os = "linux") || force_portable_wide(),
        started.elapsed().as_nanos()
    );
    let stream = context.new_stream().unwrap();
    run_width_shape(
        &stream,
        &kernels,
        "arithmetic_boundaries",
        WidthInput::boundaries(),
        true,
    )
    .unwrap();

    let run = |label, rows, tokens, groups, group_len| {
        let shape = WidthShape {
            rows,
            tokens,
            groups,
            group_len,
        };
        run_width_shape(&stream, &kernels, label, WidthInput::varied(shape), false)
            .unwrap_or_else(|error| panic!("{label} {shape:?}: {error}"))
    };
    for group_len in [1, 4, 16, 64] {
        for groups in [15, 16, 17] {
            run("group_and_stage_edges", 17, 9, groups, group_len);
        }
    }
    for rows in [15, 16, 17, 31, 32, 33] {
        run("row_tile_edges", rows, 17, 33, 16);
    }
    for edge in [8, 16, 32, LAUNCH_TOKENS as u32, MAX_LAUNCH_TOKENS as u32] {
        for tokens in [edge - 1, edge, edge + 1] {
            run("token_tile_edges", 33, tokens, 33, 16);
        }
    }
    run("dense_up", 1536, 64, 8, 64);
    run("dense_down", 512, 64, 96, 16);
    run("shared_down", 512, 64, 32, 16);
}

fn check_fused_cuda_finishes() {
    fn packed(rows: usize, groups: usize, width: usize, weights: bool) -> PackedRows {
        let words = width.div_ceil(4);
        let mut codes = Vec::new();
        let mut scales = Vec::new();
        for row in 0..rows {
            for group in 0..groups {
                let negative = if weights {
                    (row + group / 16) % 2 == 1
                } else {
                    row % 2 == 1
                };
                let code = if negative { -127_i8 } else { 127_i8 };
                let cap = if weights {
                    WIDTH_WEIGHT_MAX
                } else {
                    ACTIVATION_MAX as u32
                };
                scales.push(if (row + group).is_multiple_of(11) {
                    0
                } else {
                    cap
                });
                for word in 0..words {
                    codes.push(u32::from_le_bytes(std::array::from_fn(|lane| {
                        if word * 4 + lane < width {
                            code as u8
                        } else {
                            0
                        }
                    })));
                }
            }
        }
        PackedRows {
            codes,
            scales,
            rows,
            groups,
            words,
        }
    }

    let mut devices = Finish::ALL.map(|finish| Device::new_with_finish(0, Some(finish)).unwrap());
    for (width, mode, path) in [
        (1, KernelMode::Dp4a, KernelPath::Dp4a),
        (4, KernelMode::Dp4a, KernelPath::Dp4a),
        (
            16,
            KernelMode::PackedMma16 { warps: 2 },
            KernelPath::Mma16Packed,
        ),
        (
            64,
            KernelMode::SharedMma { warps: 2 },
            KernelPath::MmaShared,
        ),
    ] {
        for groups in [15, 16, 17] {
            let (rows, tokens) = (17, 9);
            let weights = packed(rows, groups, width, true);
            let input = packed(tokens, groups, width, false);
            let mut reference = WidthInput::new(WidthShape {
                rows: rows as u32,
                tokens: tokens as u32,
                groups: groups as u32,
                group_len: width as u32,
            });
            for row in 0..rows {
                for token in 0..tokens {
                    for group in 0..groups {
                        let magnitude = (width as i32) * 127 * 127;
                        let dot = if (row + token + group / 16) % 2 == 0 {
                            magnitude
                        } else {
                            -magnitude
                        };
                        reference.set(
                            group,
                            token,
                            row,
                            dot,
                            input.scales[token * groups + group],
                            weights.scales[row * groups + group],
                        );
                    }
                }
            }
            let expected = width_oracle(&reference);
            for (finish, device) in Finish::ALL.into_iter().zip(&mut devices) {
                let setup = Instant::now();
                let matrix = device
                    .upload(packed(rows, groups, width, true), false)
                    .unwrap();
                println!(
                    "CUDA fused {finish:?} width={width} groups={groups} setup={:?}",
                    setup.elapsed(),
                );
                let before_recovery = device.wide_continuations().unwrap();
                let launch = |device: &mut Device, matrix: &Matrix| {
                    let policy = LaunchPolicy {
                        limit: tokens,
                        mode,
                    };
                    let mut timing = LaunchTiming::default();
                    let before = device.transfer_counts();
                    let input = packed(tokens, groups, width, false);
                    let wall = Instant::now();
                    let result = device.project_with_policy(
                        matrix,
                        0,
                        rows,
                        input,
                        policy,
                        Some(&mut timing),
                    )?;
                    let counts = device.transfer_counts().since(before);
                    assert_eq!(timing.kernel_path, path);
                    assert!(timing.kernel > Duration::ZERO);
                    assert_eq!(result.len(), tokens);
                    for (i, &(value, flag)) in expected.values.iter().enumerate() {
                        assert_eq!(result[i / rows].values[i % rows], value, "value {i}");
                        assert_eq!(device.readback.clamped[i], flag, "clamp {i}");
                    }
                    Ok::<_, CudaError>((wall.elapsed(), timing, counts))
                };
                let (wall, timing, copies) = launch(device, &matrix).unwrap();
                println!("CUDA fused {finish:?} {wall:?} {timing:?} {copies:?}");
                let recoveries = device.wide_continuations().unwrap() - before_recovery;
                assert_eq!(
                    recoveries,
                    if finish == Finish::Guarded {
                        expected
                            .recovery
                            .iter()
                            .filter(|&&group| group <= groups as u64)
                            .count() as u64
                    } else {
                        0
                    },
                );
                if width == 16 && groups == 17 {
                    let fail = |device: &mut Device, fault| {
                        device.fault = Some(fault);
                        let before = device.transfer_counts();
                        let error = launch(device, &matrix).unwrap_err();
                        assert!(
                            error.error.is_local_failure(),
                            "{finish:?} {fault:?} {error}"
                        );
                        let attempted = device.transfer_counts().since(before);
                        assert_eq!(attempted.uploads, 2, "{finish:?} {fault:?} {attempted:?}");
                        eprintln!("CUDA fused {finish:?} {fault:?} {attempted:?} {error}");
                    };
                    // The stream synchronizes after this local failure, so the
                    // same device must repeat the exact result.
                    fail(device, Fault::AfterLaunch);
                    launch(device, &matrix).unwrap_or_else(|error| {
                        panic!("{finish:?} retry after AfterLaunch: {error}")
                    });
                    // A failed synchronization leaves completion unproved. The
                    // device stays quarantined, including for new uploads, and
                    // the retry runs on a fresh device from the clean input.
                    fail(device, Fault::RecordedWait);
                    let quarantined =
                        Error::Projection("CUDA device quarantined after failed synchronization");
                    assert_eq!(launch(device, &matrix).unwrap_err().error, quarantined);
                    match device.upload(packed(rows, groups, width, true), false) {
                        Err(error) => assert_eq!(error.error, quarantined),
                        Ok(_) => panic!("{finish:?} quarantined device accepted an upload"),
                    }
                    drop(matrix);
                    *device = Device::new_with_finish(0, Some(finish)).unwrap();
                    let matrix = device
                        .upload(packed(rows, groups, width, true), false)
                        .unwrap();
                    let (wall, timing, copies) = launch(device, &matrix).unwrap_or_else(|error| {
                        panic!("{finish:?} retry on a fresh device after RecordedWait: {error}")
                    });
                    println!("CUDA fused {finish:?} fresh retry {wall:?} {timing:?} {copies:?}");
                }
            }
        }
    }
}

#[test]
#[ignore = "requires a CUDA device and NVRTC"]
fn cuda_finish_counter_wait_failure_quarantines_readback() {
    let mut device = Device::new_with_finish(0, Some(Finish::Guarded)).unwrap();
    let packed = PackedRows {
        rows: 1,
        groups: 1,
        words: 1,
        codes: vec![0],
        scales: vec![0],
    };
    device.transfers.waiter().failures = 1;
    let before = device.transfer_counts();
    assert_eq!(
        device.wide_continuations().unwrap_err().error,
        Error::Projection("injected CUDA synchronization failure")
    );
    let after = device.transfer_counts();
    assert_eq!(after.since(before).downloads, 1);
    assert_eq!(after.since(before).download_bytes, size_of::<u64>());
    let staging = device.transfers.pending().expect("retained CUDA readback");
    assert_eq!(staging.finish_counter.len(), size_of::<u64>());
    assert!(staging._finish_module.is_some());
    assert!(matches!(
        device.upload(packed, false),
        Err(error) if error.error == Error::Projection("CUDA device quarantined after failed synchronization")
    ));
    assert_eq!(device.transfer_counts(), after);
}

#[test]
#[ignore = "requires a CUDA device and NVRTC"]
fn cuda_finish_counter_refuses_quarantined_body() {
    let mut device = Device::new_with_finish(0, Some(Finish::Guarded)).unwrap();
    device.transfers.waiter().failures = 1;
    let failure = device.transfers.submit(HostStaging::default(), |_| Ok(()));
    assert!(matches!(
        failure,
        Err(error) if error.error == Error::Projection("injected CUDA synchronization failure")
    ));
    // The following CUDA synchronization would now succeed. Quarantine
    // still applies because the submission guard never proved completion.
    let before = device.transfer_counts();
    assert_eq!(
        device.wide_continuations().unwrap_err().error,
        Error::Projection("CUDA device quarantined after failed synchronization")
    );
    assert_eq!(device.transfer_counts(), before);
}

#[test]
#[ignore = "needs a CUDA device (RTX PRO 6000 at ordinal 0): run with --ignored on the CUDA qualification host"]
fn pilot_cuda_finish_selector() {
    assert!(
        device_available(0).expect("CUDA ordinal 0 detection"),
        "P70FS requires RTX PRO 6000 at CUDA ordinal 0 (device_available(0) = false)"
    );
    pilot_resident_cuda_widths();
    check_fused_cuda_finishes();
    let (tiny, launch) = causal_stack::qualify_finish();
    causal_stack::qualify(Some(tiny), Some(launch));
}

#[test]
#[ignore = "needs a CUDA device (RTX PRO 6000 at ordinal 0): run with --ignored on the CUDA qualification host"]
fn pilot_cuda_causal_stack() {
    assert!(
        device_available(0).expect("CUDA ordinal 0 detection"),
        "P70CX requires RTX PRO 6000 at CUDA ordinal 0 (device_available(0) = false)"
    );
    causal_stack::qualify(None, None);
}

mod causal_stack {
    use std::{cell::RefCell, collections::BTreeMap, path::PathBuf};

    use nacre_model::{Block, FeedForward};
    use nacre_scorer::{
        Mode, ProjectionOutput, QuantizedWeights, SaturationCounter, Scorer, Sequence, V,
        allowance::{Cancellation, Cause, Phase, Placement, PrefillGrant, strict_attempt},
        forward::{ScoredLoss, StageCounters, device::WarmBody, prefill_memory},
        jobs::token_loss_from_denominator,
        mixing::{self, MIX_ROWS, STREAMS},
        nonlinear::{self, rms_fixed, softmax},
        routing::WINNERS,
        sparse::{POOL_SIZE, SELECTED_POOLS},
        weights::{FallbackCounts, count_fallbacks},
    };
    use nacre_store::{Manifest, Patch, Point, Release, Store};

    use super::*;
    use crate::{HeadMax, StageStats, WarmMixing, WarmStats};

    type ProjectionTrace = BTreeMap<String, (Vec<i32>, Vec<i32>, u64)>;

    #[derive(Default)]
    struct I128 {
        trace: RefCell<Option<ProjectionTrace>>,
    }

    impl Projector for I128 {
        fn project(
            &self,
            weights: ProjectionWeights<'_>,
            input: &[i32],
        ) -> nacre_scorer::Result<ProjectionOutput> {
            let mut clamps = SaturationCounter::default();
            let values = body::expert_projection_oracle(weights, input, &mut clamps);
            let saturations = clamps.count() as u64;
            if let Some(trace) = self.trace.borrow_mut().as_mut() {
                if weights.name.ends_with("_conv1d.weight") {
                    let entry = trace.entry(weights.name.to_owned()).or_default();
                    entry.1.extend_from_slice(&values);
                    entry.2 += saturations;
                } else {
                    trace.insert(
                        weights.name.to_owned(),
                        (input.to_vec(), values.clone(), saturations),
                    );
                }
            }
            Ok(ProjectionOutput {
                values,
                saturations,
            })
        }
    }

    fn items() -> [Sequence; 3] {
        let sequence = |len: u32, first, offset| {
            let mut ids = (0..len)
                .map(|position| (position * 11 + offset) % 97)
                .collect::<Vec<u32>>();
            ids[first as usize] = 0;
            *ids.last_mut().unwrap() = (V - 1) as u32;
            Sequence { ids, first }
        };
        // The middle sequence runs through context-only slabs and crosses
        // several pool boundaries. Its tail shares a head batch with others.
        [sequence(4, 1, 7), sequence(68, 65, 36), sequence(10, 4, 53)]
    }

    /// A private store directory per fixture, removed on drop. Tests share
    /// one process when run in parallel, so the process ID alone collides.
    struct FixtureDirectory(PathBuf);

    impl FixtureDirectory {
        fn new() -> Self {
            use std::sync::atomic::{AtomicU64, Ordering};
            use std::time::{SystemTime, UNIX_EPOCH};

            static NEXT: AtomicU64 = AtomicU64::new(0);
            let path = std::env::temp_dir().join(format!(
                "nacre-cx-{}-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |since| since.as_nanos()),
            ));
            // create_dir refuses an existing path, so a fixture never adopts
            // another test's directory.
            std::fs::create_dir(&path).unwrap_or_else(|error| {
                panic!("create causal-stack fixture {}: {error}", path.display())
            });
            Self(path)
        }
    }

    impl Drop for FixtureDirectory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn edit(
        store: &Store,
        snapshot: &QuantizedWeights,
        from: &Manifest,
        to: &Manifest,
        height: u64,
    ) -> QuantizedWeights {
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
            release(from, height),
            release(to, height + 1),
            from,
            to.clone(),
        )
        .unwrap();
        snapshot
            .requantize(store, &patch.verify(from, |_, _| Ok(())).unwrap())
            .unwrap()
    }

    fn snapshots(mut check: impl FnMut(&str, Arc<QuantizedWeights>)) {
        const HEAD: &str = "lm_head.weight";
        const REUSED: &str = "layers.1.mlp.experts.0.down_proj.weight";
        let directory = FixtureDirectory::new();
        let store = Store::open(&directory.0).unwrap();
        let mut weights = patterned_warm_weights();
        // Nonzero values, with identical sparse logits at every retained
        // position. The original sparse positions still determine the mean.
        weights
            .tensor_mut("layers.3.self_attn.q_b_proj.weight")
            .unwrap()
            .fill(0.0);
        weights.tensor_mut(HEAD).unwrap()[0] = 16.0;
        let active = store.ingest(&weights).unwrap();
        check(
            "active",
            Arc::new(QuantizedWeights::from_store(&store, &active).unwrap()),
        );
        weights.append_bypassed_layers(1).unwrap();
        for name in [
            "layers.4.self_attn.q_proj.weight",
            "layers.4.self_attn.o_proj.weight",
            "layers.4.hc_attn_base",
        ] {
            weights.tensor_mut(name).unwrap().fill(2.0);
        }
        let original = store.ingest(&weights).unwrap();
        let initial = QuantizedWeights::from_store(&store, &original).unwrap();
        weights.tensor_mut(HEAD).unwrap()[0] = -16.0;
        let changed = store.ingest(&weights).unwrap();
        let patched = edit(&store, &initial, &original, &changed, 0);
        let before = initial.row(HEAD, 0).unwrap();
        let after = patched.row(HEAD, 0).unwrap();
        assert_ne!(
            before.row_segments(0).unwrap().next().unwrap().codes[0],
            after.row_segments(0).unwrap().next().unwrap().codes[0]
        );
        let rollback = edit(&store, &patched, &changed, &original, 1);
        check("bypass", Arc::new(initial));
        check("patch", Arc::new(patched));
        check("rollback", Arc::new(rollback));
        drop(store);
        let store = Store::open(&directory.0).unwrap();
        let original = store.read_manifest(original.model_hash()).unwrap();
        let cold = QuantizedWeights::from_store(&store, &original).unwrap();
        let mut weights = store.materialize(&original).unwrap();
        weights.allocate_slot(Block::Main(1), 4096).unwrap();
        let grown = store.ingest(&weights).unwrap();
        let growth = edit(&store, &cold, &original, &grown, 2);
        let before = cold.matrix(REUSED).unwrap().shared_blocks();
        let after = growth.matrix(REUSED).unwrap().shared_blocks();
        assert_eq!(before.len(), after.len());
        for (old, new) in before.iter().zip(after.iter()) {
            assert_eq!(old.key(), new.key());
            assert!(std::ptr::eq(old.codes(), new.codes()));
            assert!(std::ptr::eq(old.scales(), new.scales()));
        }
        check("cold reopen", Arc::new(cold));
        check("growth", Arc::new(growth));
    }

    fn grant(scorer: &Scorer<impl Projector>, items: &[Sequence], rows: usize) -> PrefillGrant {
        let state_ids = items
            .iter()
            .map(|sequence| sequence.ids.len())
            .sum::<usize>();
        let plan = prefill_memory(scorer.config());
        PrefillGrant {
            rows,
            logit_bytes: rows * V * size_of::<i32>(),
            state_ids,
            state_bytes: state_ids as u128 * plan.per_context_id
                + rows.min(items.len()) as u128 * plan.per_sequence,
        }
    }

    struct Reference {
        scores: Vec<ScoredLoss>,
        ticks: Vec<Vec<u64>>,
        routes: Vec<BTreeMap<u32, u64>>,
    }

    fn reference(cpu: &Scorer<I128>, items: &[Sequence]) -> Reference {
        let mut counters = StageCounters::default();
        let scores = cpu
            .score_prefill_admitted(items, grant(cpu, items, 1), true, &mut counters)
            .unwrap();
        assert_eq!(counters.fallbacks, FallbackCounts::default());
        let routes: Vec<_> = counters
            .layers
            .into_iter()
            .map(|layer| layer.routes)
            .collect();
        let positions = items
            .iter()
            .map(|item| item.ids.len() as u64 - 1)
            .sum::<u64>();
        for (index, layer) in cpu.config().layers.iter().enumerate() {
            let expected = if !layer.bypass && matches!(layer.feed_forward, FeedForward::Moe { .. })
            {
                positions * WINNERS as u64
            } else {
                0
            };
            assert_eq!(
                routes[index].values().sum::<u64>(),
                expected,
                "layer {index} routes"
            );
        }
        Reference {
            scores,
            ticks: counters.target_ticks,
            routes,
        }
    }

    fn verify(
        expected: &Reference,
        actual: &[ScoredLoss],
        counters: &StageCounters,
        items: &[Sequence],
    ) {
        assert_eq!(counters.fallbacks, FallbackCounts::default());
        assert_eq!(actual.len(), items.len());
        assert_eq!(counters.target_ticks.len(), items.len());
        for (sequence, item) in items.iter().enumerate() {
            let ticks = &counters.target_ticks[sequence];
            assert_eq!(ticks.len(), item.ids.len() - item.first as usize);
            for (offset, (&observed, &wanted)) in
                ticks.iter().zip(&expected.ticks[sequence]).enumerate()
            {
                assert_eq!(
                    observed,
                    wanted,
                    "sequence {sequence} target position {} ID {}",
                    item.first as usize + offset,
                    item.ids[item.first as usize + offset],
                );
            }
            assert_eq!(
                actual[sequence], expected.scores[sequence],
                "sequence {sequence}"
            );
        }
        assert_eq!(counters.layers.len(), expected.routes.len());
        for (index, (layer, routes)) in counters.layers.iter().zip(&expected.routes).enumerate() {
            assert_eq!(&layer.routes, routes, "layer {index} routes");
        }
    }

    fn select(reference: &Reference, order: &[usize], selected: Reference) -> Reference {
        for (i, &original) in order.iter().enumerate() {
            assert_eq!(selected.scores[i], reference.scores[original]);
            assert_eq!(selected.ticks[i], reference.ticks[original]);
        }
        selected
    }

    #[test]
    fn causal_cpu_reference() {
        let items = items();
        let mut baseline = None;
        snapshots(|label, snapshot| {
            let cpu = Scorer::with_shared_quantized(snapshot, I128::default());
            let expected = reference(&cpu, &items);
            match label {
                "active" => baseline = Some(expected.scores.clone()),
                "patch" => assert_ne!(&expected.scores, baseline.as_ref().unwrap()),
                _ => assert_eq!(&expected.scores, baseline.as_ref().unwrap()),
            }
            assert_eq!(cpu.score_with_diagnostics(&items).unwrap(), expected.scores);
            println!(
                "{label} CPU i128, real_device_work=0, scores={:?}",
                expected.scores
            );
        });
    }

    #[test]
    fn launch_cpu_reference_routes() {
        let directory = FixtureDirectory::new();
        let store = Store::open(&directory.0).unwrap();
        let manifest = Manifest::zero(nacre_model::Config::nacre()).unwrap();
        let snapshot = Arc::new(QuantizedWeights::from_store(&store, &manifest).unwrap());
        let cpu = Scorer::with_shared_quantized(snapshot, I128::default());
        let items = [Sequence {
            ids: vec![0, 1, (V - 1) as u32],
            first: 2,
        }];
        let expected = reference(&cpu, &items);
        assert_eq!(expected.ticks[0].len(), 1);
        assert!(expected.routes[..3].iter().all(BTreeMap::is_empty));
        for routes in &expected.routes[3..] {
            assert_eq!(routes.values().sum::<u64>(), 16);
        }
    }

    fn transfers(projector: &CudaProjector) -> [TransferCounts; 2] {
        [
            projector.lock_device().unwrap().transfer_counts(),
            projector
                .head_device
                .as_ref()
                .unwrap()
                .lock()
                .unwrap()
                .transfer_counts(),
        ]
    }

    fn expect_accounting(
        stats: &WarmStats,
        [body, head]: [TransferCounts; 2],
        scored: usize,
        slabs: usize,
        (needs_sparse_score, needs_sparse_select): (bool, bool),
        profiled: bool,
    ) {
        let mut total = StageStats::default();
        for stage in [
            stats.mixing,
            stats.attention,
            stats.recurrent_state,
            stats.norms,
            stats.depthwise,
            stats.feed_forward,
            stats.other,
        ] {
            assert_eq!(
                stage.failed_device_calls + stage.fallbacks + stage.rejected_fallbacks,
                0
            );
            total += stage;
        }
        let reduction = stats.head_loss;
        assert_eq!(total.uploads, body.uploads);
        assert_eq!(total.upload_bytes, body.upload_bytes);
        assert_eq!(total.downloads, body.downloads);
        assert_eq!(total.download_bytes, body.download_bytes);
        assert_eq!(reduction.uploads, head.uploads);
        assert_eq!(reduction.upload_bytes, head.upload_bytes);
        assert_eq!(reduction.downloads, head.downloads);
        assert_eq!(reduction.download_bytes, head.download_bytes);
        assert_eq!(
            reduction.failed_device_calls + reduction.fallbacks + reduction.rejected_fallbacks,
            0
        );
        assert_eq!(reduction.head_rows, scored);
        assert_eq!(reduction.uploads, 2 * reduction.device_calls);
        assert_eq!(reduction.upload_bytes, 8 * scored);
        assert_eq!(reduction.downloads, reduction.device_calls);
        assert_eq!(reduction.download_bytes, 24 * scored);
        assert_eq!(reduction.submission_waits, reduction.device_calls);
        assert_eq!(reduction.head_kernel_launches, 5 * reduction.device_calls);
        assert_eq!(
            reduction.head_tile_batches, 0,
            "tiny head must use the band reduction"
        );
        assert_eq!(stats.head_projection.device_calls, 0);
        assert_eq!(stats.mixing.device_calls, 8 * slabs);
        assert_eq!(stats.recurrent_state.device_calls, 3 * slabs);
        assert_eq!(stats.sparse_attention.device_calls, slabs);
        assert_eq!(stats.feed_forward.device_calls, 4 * slabs);
        assert_eq!(stats.norms.device_calls, slabs);
        for kernel in [0, 1, 4, 5] {
            assert_eq!(stats.sparse_attention.sparse_kernel_launches[kernel], slabs);
        }
        assert_eq!(
            stats.sparse_attention.sparse_kernel_launches[2] > 0,
            needs_sparse_score,
            "sparse_pool_score"
        );
        assert_eq!(
            stats.sparse_attention.sparse_kernel_launches[3] > 0,
            needs_sparse_select,
            "sparse_select"
        );
        assert_eq!(total.submission_waits, total.device_calls);
        assert!(total.body_kernel_launches > 0);
        assert!(stats.kda_traffic.state_write_bytes > 0);
        if profiled {
            use nacre_scorer::weights::HostStage;
            assert!(stats.host_times[HostStage::Embedding as usize] > Duration::ZERO);
            assert!(stats.host_times[HostStage::HeadLog as usize] > Duration::ZERO);
            assert_eq!(
                stats.host_times[HostStage::Routing as usize],
                Duration::ZERO
            );
            assert_eq!(
                stats.host_times[HostStage::SparseAttention as usize],
                Duration::ZERO
            );
            for stage in [
                body::BodyKernel::Mixing,
                body::BodyKernel::Recurrent,
                body::BodyKernel::SparseAttend,
                body::BodyKernel::RoutedExperts,
            ] {
                assert!(
                    stats.body_kernel_times[stage as usize] > Duration::ZERO,
                    "kernel {}",
                    stage as usize
                );
            }
        }
    }

    fn expected_sparse_dispatch(items: &[Sequence]) -> (bool, bool) {
        // Prefill consumes every ID except the final target, including context-only
        // rows. Pools are completed per sequence. Scoring needs at least one pool
        // (also for saturation counts), and selection needs more than the quota.
        let max_pools = items
            .iter()
            .map(|item| (item.ids.len() - 1) / POOL_SIZE)
            .max()
            .unwrap_or(0);
        (max_pools > 0, max_pools > SELECTED_POOLS)
    }

    #[test]
    fn sparse_dispatch_follows_complete_pools_per_sequence() {
        let sequence = |len| Sequence {
            ids: vec![0; len],
            first: (len - 1) as u32,
        };
        assert_eq!(
            expected_sparse_dispatch(&[sequence(2), sequence(3)]),
            (false, false)
        );
        assert_eq!(
            expected_sparse_dispatch(&[sequence(4), sequence(4)]),
            (false, false)
        );
        for (len, expected) in [
            (5, (true, false)),
            (6, (true, false)),
            (2049, (true, false)),
            (2052, (true, false)),
            (2053, (true, true)),
            (2054, (true, true)),
        ] {
            assert_eq!(
                expected_sparse_dispatch(&[sequence(2), sequence(len)]),
                expected
            );
        }
    }

    fn slab_count(items: &[Sequence], rows: usize) -> usize {
        items
            .chunks(rows)
            .map(|group| {
                let mut left = group
                    .iter()
                    .map(|item| item.ids.len() - 1)
                    .collect::<Vec<_>>();
                let mut slabs = 0;
                loop {
                    let mut live = left.iter().filter(|&&remaining| remaining > 0).count();
                    if live == 0 {
                        return slabs;
                    }
                    let mut space = rows;
                    for remaining in left.iter_mut().filter(|remaining| **remaining > 0) {
                        let advance = (*remaining).min(space.div_ceil(live));
                        *remaining -= advance;
                        space -= advance;
                        live -= 1;
                    }
                    slabs += 1;
                }
            })
            .sum()
    }

    fn fingerprint(ticks: &[Vec<u64>]) -> u64 {
        ticks.iter().fold(0xcbf2_9ce4_8422_2325, |digest, row| {
            std::iter::once(row.len() as u64)
                .chain(row.iter().copied())
                .flat_map(u64::to_le_bytes)
                .fold(digest, |digest, byte| {
                    (digest ^ u64::from(byte)).wrapping_mul(0x100_0000_01b3)
                })
        })
    }

    fn checked_run(
        scorer: &Scorer<CudaProjector>,
        items: &[Sequence],
        expected: &Reference,
        rows: usize,
        profile: bool,
    ) -> u128 {
        let projector = scorer.projector();
        let before = transfers(projector);
        let mut counts = StageCounters::default();
        let started = Instant::now();
        let ((result, head_intervals), body_intervals) = body::layer_intervals(|| {
            head::intervals(|| {
                scorer.score_prefill_admitted(items, grant(scorer, items, rows), true, &mut counts)
            })
        });
        let result = result.unwrap();
        verify(expected, &result, &counts, items);
        let wall = started.elapsed().as_nanos();
        let stats = projector.take_warm_stats().unwrap();
        let after = transfers(projector);
        let copies = [after[0].since(before[0]), after[1].since(before[1])];
        let scored = expected.ticks.iter().map(Vec::len).sum();
        expect_accounting(
            &stats,
            copies,
            scored,
            slab_count(items, rows.min(LAUNCH_TOKENS)),
            expected_sparse_dispatch(items),
            profile,
        );
        let totals = result.iter().map(|item| item.loss).collect::<Vec<_>>();
        println!(
            "rows={rows} profile={profile} wall_ns={wall} totals={totals:?} digest={:016x} copies={copies:?} stats={stats:?}",
            fingerprint(&counts.target_ticks)
        );
        if profile {
            assert_eq!(head_intervals.len(), stats.head_loss.device_calls);
            assert_eq!(
                head_intervals
                    .iter()
                    .map(|sample| sample.rows)
                    .sum::<usize>(),
                scored
            );
            assert!(
                head_intervals
                    .iter()
                    .all(|sample| !sample.projection.is_zero()
                        && !sample.reduction.is_zero()
                        && !sample.packing.is_zero())
            );
        } else {
            assert!(head_intervals.is_empty() && body_intervals.is_empty());
        }
        println!("body_kernel_intervals_ns={body_intervals:?}");
        println!("head_intervals_rows_projection_reduction_packing_ns={head_intervals:?}");
        wall
    }

    fn worker(
        snapshot: &Arc<QuantizedWeights>,
        profile: bool,
        mixing: WarmMixing,
    ) -> Scorer<CudaProjector> {
        prepare_worker(snapshot, profile, mixing, None)
    }

    fn prepare_worker(
        snapshot: &Arc<QuantizedWeights>,
        profile: bool,
        mixing: WarmMixing,
        finish: Option<Finish>,
    ) -> Scorer<CudaProjector> {
        let setup = Instant::now();
        let (mut workers, preparation) =
            CudaProjector::warm_workers(snapshot, 0, 1, true, profile, mixing, finish).unwrap();
        let projector = workers.pop().unwrap();
        println!(
            "CUDA finish={finish:?} cold={:?} mixing={mixing:?} {preparation:?}",
            setup.elapsed()
        );
        assert_eq!(projector.finish_mode().unwrap(), finish);
        Scorer::with_shared_quantized(snapshot.clone(), projector)
    }

    fn compare_cells<T: Copy + Into<i64>>(
        stage: &str,
        position: usize,
        actual: &[i64],
        expected: &[T],
    ) {
        assert_eq!(
            actual.len(),
            expected.len(),
            "{stage} at position {position}"
        );
        for (cell, (&actual, &expected)) in actual.iter().zip(expected).enumerate() {
            assert_eq!(
                actual,
                expected.into(),
                "{stage} at position {position}, cell {cell}"
            );
        }
    }

    fn trace_row<'a>(trace: &'a body::LayerTrace, stage: &str, row: usize) -> &'a [i64] {
        trace
            .iter()
            .filter(|(name, _)| *name == stage)
            .nth(row)
            .unwrap_or_else(|| panic!("missing {stage}, row {row}"))
            .1
            .as_slice()
    }

    fn verify_head(
        actual: &head::HeadCapture,
        row: usize,
        target: u32,
        projection: &ProjectionOutput,
        tick: u64,
    ) {
        let distribution = softmax(&projection.values).unwrap();
        let wanted = HeadMax {
            max: *projection.values.iter().max().unwrap(),
            target: projection.values[target as usize],
            clamps: projection.saturations,
        };
        assert_eq!(actual.targets[row], target, "head target row {row}");
        let (peak, sum) = actual.summaries[row];
        assert_eq!(peak, wanted, "head maximum/target/clamps row {row}");
        assert_eq!(sum, Some(distribution.sum()), "head mass row {row}");
        let loss = token_loss_from_denominator(peak.max, peak.target, sum.unwrap()).unwrap();
        assert_eq!(loss, tick, "exact Log row {row}");
        if let Some((logits, masses)) = &actual.fixture {
            assert_eq!(logits[row].saturations, projection.saturations);
            for (id, ((&got_logit, &want_logit), (&got_mass, &want_mass))) in logits[row]
                .values
                .iter()
                .zip(&projection.values)
                .zip(
                    masses[row * V..(row + 1) * V]
                        .iter()
                        .zip(distribution.masses()),
                )
                .enumerate()
            {
                assert_eq!(got_logit, want_logit, "logit row {row}, token {id}");
                assert_eq!(got_mass as u32, want_mass, "mass row {row}, token {id}");
            }
        }
    }

    fn cpu_ff(snapshot: &QuantizedWeights, trace: &ProjectionTrace, layer: usize) -> Vec<i32> {
        use nacre_scorer::routing::{combine, route};

        let prefix = format!("layers.{layer}.mlp");
        let nacre_model::FeedForward::Moe { slots, .. } =
            &snapshot.config().layers[layer].feed_forward
        else {
            return trace[&format!("{prefix}.down_proj.weight")].1.clone();
        };
        let bias = snapshot
            .direct(&format!("{prefix}.gate.e_score_correction_bias"))
            .unwrap();
        let choices = route(&trace[&format!("{prefix}.gate.weight")].1, &bias, slots).unwrap();
        let routed = choices
            .iter()
            .map(|choice| {
                trace[&format!("{prefix}.experts.{}.down_proj.weight", choice.slot)]
                    .1
                    .clone()
            })
            .collect::<Vec<_>>();
        combine(
            &choices,
            &routed,
            &trace[&format!("{prefix}.shared_experts.down_proj.weight")].1,
            &mut SaturationCounter::default(),
        )
        .unwrap()
    }

    struct LinearAudit {
        heads: Vec<nacre_scorer::kda::HeadState>,
        history: [[Vec<i32>; 3]; 3],
    }

    impl LinearAudit {
        fn new(config: &nacre_model::Config) -> Self {
            Self {
                heads: (0..config.b)
                    .map(|_| nacre_scorer::kda::HeadState::new(config.c).unwrap())
                    .collect(),
                history: std::array::from_fn(|_| std::array::from_fn(|_| vec![0; config.r])),
            }
        }

        fn verify(
            &mut self,
            snapshot: &QuantizedWeights,
            recorded: &body::LayerTrace,
            projections: &ProjectionTrace,
            position: usize,
            layer: usize,
        ) {
            use nacre_scorer::kda::{decays, normalize_scaled};

            let config = snapshot.config();
            let row = position * 3 + layer;
            let compare = |stage, expected: &[i64]| {
                compare_cells(stage, position, trace_row(recorded, stage, row), expected);
            };
            let prefix = format!("layers.{layer}.self_attn");
            let project = |name: &str| &projections[&format!("{prefix}.{name}")];
            let mut count = SaturationCounter::default();
            let [q, k, v] = ["q", "k", "v"].map(|kind| {
                let raw = project(&format!("{kind}_proj.weight"));
                let tap = project(&format!("{kind}_conv1d.weight"));
                count.add(u128::from(raw.2 + tap.2)).unwrap();
                let values = tap
                    .1
                    .iter()
                    .map(|&x| nonlinear::silu(x, &mut count).unwrap())
                    .collect::<Vec<_>>();
                let stage = format!("kda.{kind}_tap");
                compare_cells(&stage, position, trace_row(recorded, &stage, row), &values);
                values
            });
            compare("kda.after_taps", &[count.count() as i64]);

            for name in ["f_a", "f_b", "b", "g_a", "g_b"] {
                count
                    .add(u128::from(project(&format!("{name}_proj.weight")).2))
                    .unwrap();
            }
            let bias = snapshot.direct(&format!("{prefix}.dt_bias")).unwrap();
            let a_log = snapshot.direct(&format!("{prefix}.A_log")).unwrap();
            let f = &project("f_b_proj.weight").1;
            let beta = &project("b_proj.weight").1;
            let mut queries = Vec::new();
            let mut keys = Vec::new();
            let mut decay_values = Vec::new();
            let mut betas = Vec::new();
            let mut reads = Vec::new();
            for (head, state) in self.heads.iter_mut().enumerate() {
                let channels = head * config.c..(head + 1) * config.c;
                let normalized =
                    normalize_scaled(&q[channels.clone()], &k[channels.clone()], config.c).unwrap();
                let biased = f[channels.clone()]
                    .iter()
                    .zip(&bias[channels.clone()])
                    .map(|(&x, &b)| count.sat(i128::from(x) + i128::from(b)).unwrap())
                    .collect::<Vec<_>>();
                let decay = decays(a_log[head], &biased).unwrap();
                let beta = nonlinear::sig_a(beta[head]).unwrap();
                queries.extend_from_slice(&normalized.query);
                keys.extend_from_slice(&normalized.key);
                decay_values.extend_from_slice(&decay);
                betas.push(i64::from(beta));
                reads.push((state, normalized, &v[channels], decay, beta));
            }
            queries.extend(keys);
            compare("kda.normalized", &queries);
            decay_values.extend(betas);
            compare("kda.gates", &decay_values);
            compare("kda.after_gates", &[count.count() as i64]);
            let reads = reads
                .into_iter()
                .flat_map(|(state, norm, v, decay, beta)| {
                    state.step(&norm, v, &decay, beta, &mut count).unwrap()
                })
                .collect::<Vec<_>>();
            compare_cells(
                "kda.read",
                position,
                trace_row(recorded, "kda.read", row),
                &reads,
            );
            compare("kda.after_read", &[count.count() as i64]);

            let state = self
                .heads
                .iter()
                .flat_map(|head| {
                    (0..config.c).flat_map(move |col| {
                        head.cells().chunks_exact(config.c).map(move |row| row[col])
                    })
                })
                .collect::<Vec<_>>();
            compare("kda.state", &state);
            for (kind, history) in ["q_proj.weight", "k_proj.weight", "v_proj.weight"]
                .into_iter()
                .zip(&mut self.history)
            {
                history.rotate_left(1);
                history[2].clone_from(&project(kind).1);
            }
            let history = self
                .history
                .iter()
                .flatten()
                .flatten()
                .copied()
                .collect::<Vec<_>>();
            compare_cells(
                "kda.history",
                position,
                trace_row(recorded, "kda.history", row),
                &history,
            );
        }
    }

    fn verify_position(
        snapshot: &QuantizedWeights,
        recorded: &body::LayerTrace,
        projections: &ProjectionTrace,
        position: usize,
        id: u32,
        hidden: &[i32],
        recurrence: &mut [LinearAudit; 3],
    ) {
        let config = snapshot.config();
        let layers = config.layers.iter().filter(|l| !l.bypass).count();
        let embedding = I128::default()
            .read_embedding(snapshot.row("embed_tokens.weight", id as usize).unwrap())
            .unwrap();
        let mut streams = embedding.values.repeat(STREAMS);
        let mut linear = 0;
        for (layer, descriptor) in config.layers.iter().enumerate() {
            if descriptor.bypass {
                continue;
            }
            let prefix = format!("layers.{layer}");
            let attention = format!("{prefix}.self_attn");
            let project = |name| &projections[&format!("{attention}.{name}")];
            let ff = if layer == 0 {
                "gate_proj.weight"
            } else {
                "gate.weight"
            };
            let ff_input = &projections[&format!("{prefix}.mlp.{ff}")].0;
            let attention_output = &project("o_proj.weight").1;
            let feed_forward_output = cpu_ff(snapshot, projections, layer);
            for (site, gain, sublayer_input, sublayer_output, offset) in [
                (
                    "attn",
                    "input_layernorm.weight",
                    &project(if layer == 3 {
                        "q_a_proj.weight"
                    } else {
                        "q_proj.weight"
                    })
                    .0,
                    attention_output,
                    0,
                ),
                (
                    "ffn",
                    "post_attention_layernorm.weight",
                    ff_input,
                    &feed_forward_output,
                    1,
                ),
            ] {
                let row = (position * layers + layer) * 2 + offset;
                let compare = |stage, expected: &[i32]| {
                    compare_cells(stage, position, trace_row(recorded, stage, row), expected);
                };
                compare("mix.streams", &streams);
                let mut counts = SaturationCounter::default();
                let normalized =
                    rms_fixed(&streams, None, STREAMS * config.initial_h(), &mut counts).unwrap();
                compare("mix.gather_rms", &normalized);
                let projected = &projections[&format!("{prefix}.hc_{site}_fn")].1;
                assert_eq!(projected.len(), MIX_ROWS);
                compare("mix.projected", projected);
                compare("mix.hidden", sublayer_input);
                let read = |name: &str| snapshot.direct(name).unwrap();
                let mix = mixing::mix(
                    projected,
                    &read(&format!("{prefix}.hc_{site}_scale")),
                    &read(&format!("{prefix}.hc_{site}_base")),
                    &mut counts,
                )
                .unwrap();
                let coefficients = [
                    mix.pre.as_slice(),
                    mix.post.as_slice(),
                    mix.matrix.as_flattened(),
                ]
                .concat();
                compare_cells(
                    "mix.coefficients",
                    position,
                    trace_row(recorded, "mix.coefficients", row),
                    &coefficients,
                );
                let collapsed = mix.collapse(&streams, &mut counts).unwrap();
                compare("mix.collapsed", &collapsed);
                let hidden = rms_fixed(
                    &collapsed,
                    Some(&read(&format!("{prefix}.{gain}"))),
                    config.initial_h(),
                    &mut counts,
                )
                .unwrap();
                assert_eq!(&hidden, sublayer_input, "{prefix} {site} continuation");
                streams = mix.update(&streams, sublayer_output, &mut counts).unwrap();
                compare("mix.updated", &streams);
            }
            compare_cells(
                "ff.output",
                position,
                trace_row(recorded, "ff.output", position * layers + layer),
                &feed_forward_output,
            );

            if layer == 3 {
                for (stage, projection, input) in [
                    ("sparse.q", "q_b_proj.weight", false),
                    ("sparse.kv", "kv_b_proj.weight", false),
                    ("sparse.index_query", "indexer.wq_b.weight", false),
                    (
                        "sparse.index_gate",
                        "indexer.index_kpool_compress_gate",
                        false,
                    ),
                    ("sparse.index_weights", "indexer.weights_proj.weight", false),
                    ("sparse.attended", "o_proj.weight", true),
                    ("sparse.output", "o_proj.weight", false),
                ] {
                    let values = project(projection);
                    compare_cells(
                        stage,
                        position,
                        trace_row(recorded, stage, position),
                        if input { &values.0 } else { &values.1 },
                    );
                }
                let index = |name| {
                    snapshot
                        .direct(&format!("{attention}.indexer.{name}"))
                        .unwrap()
                };
                let key = nonlinear::layer_norm(
                    &project("indexer.wk.weight").1,
                    &index("k_norm.weight"),
                    &index("k_norm.bias"),
                    &mut SaturationCounter::default(),
                )
                .unwrap();
                compare_cells(
                    "sparse.index_key",
                    position,
                    trace_row(recorded, "sparse.index_key", position),
                    &key,
                );
                compare_cells(
                    "sparse.plan",
                    position,
                    trace_row(recorded, "sparse.plan", position),
                    &[0, 0, (position + 1) as i32, 0, 0, 1],
                );
                assert!(project("q_b_proj.weight").1.iter().all(|&x| x == 0));
            } else {
                recurrence[linear].verify(snapshot, recorded, projections, position, layer);
                for (stage, projection, input) in [
                    ("kda.q", "q_proj.weight", false),
                    ("kda.k", "k_proj.weight", false),
                    ("kda.v", "v_proj.weight", false),
                    ("kda.f_a", "f_a_proj.weight", false),
                    ("kda.f", "f_b_proj.weight", false),
                    ("kda.beta", "b_proj.weight", false),
                    ("kda.g_a", "g_a_proj.weight", false),
                    ("kda.gate", "g_b_proj.weight", false),
                    ("kda.gated_read", "o_proj.weight", true),
                    ("kda.output", "o_proj.weight", false),
                ] {
                    let values = project(projection);
                    compare_cells(
                        stage,
                        position,
                        trace_row(recorded, stage, position * 3 + linear),
                        if input { &values.0 } else { &values.1 },
                    );
                }
                linear += 1;
            }
        }
        let mean = mixing::head_mean(&streams).unwrap();
        for (stage, expected) in [
            ("head.streams", streams.as_slice()),
            ("head.mean", &mean),
            ("head.normalized", hidden),
        ] {
            compare_cells(
                stage,
                position,
                trace_row(recorded, stage, position),
                expected,
            );
        }
    }

    fn audit(scorer: &Scorer<CudaProjector>, cpu: &Scorer<I128>, item: &Sequence) {
        let items = std::slice::from_ref(item);
        let expected = reference(cpu, items);
        let mut counts = StageCounters::default();
        let before = transfers(scorer.projector());
        let ((actual, heads), capture) = body::trace_layer(|| {
            head::capture(|| {
                scorer.score_prefill_admitted(items, grant(scorer, items, 1), true, &mut counts)
            })
        });
        verify(&expected, &actual.unwrap(), &counts, items);
        let after = transfers(scorer.projector());
        let stats = scorer.projector().take_warm_stats().unwrap();
        let targets = item.ids.len() - item.first as usize;
        assert_eq!(heads.len(), targets);
        assert_eq!(stats.head_loss.head_rows, targets);
        assert_eq!(stats.head_loss.submission_waits, 2 * targets);
        let audit_bytes = (size_of::<i32>() * 2 + size_of::<u8>()) * V * targets;
        assert_eq!(
            after[1].since(before[1]).download_bytes,
            24 * targets + audit_bytes
        );
        assert_eq!(after[1].since(before[1]).downloads, 4 * targets);
        let fixtures = capture.values;
        let mut serial = cpu.session().unwrap();
        let matrix = cpu.quantized_weights().matrix("lm_head.weight").unwrap();
        let mut recurrence = std::array::from_fn(|_| LinearAudit::new(cpu.config()));
        for (position, &id) in item.ids[..item.ids.len() - 1].iter().enumerate() {
            cpu.projector().trace.replace(Some(BTreeMap::new()));
            let hidden = serial.push_hidden(id).unwrap();
            let projections = cpu.projector().trace.take().unwrap();
            verify_position(
                cpu.quantized_weights(),
                &fixtures,
                &projections,
                position,
                id,
                &hidden,
                &mut recurrence,
            );
            if position + 1 >= item.first as usize {
                let target = item.ids[position + 1];
                let batch = position + 1 - item.first as usize;
                let head = &heads[batch];
                assert!(!head.fused);
                assert!(head.fixture.is_some());
                let reference = cpu.projector().project(matrix, &hidden).unwrap();
                verify_head(head, 0, target, &reference, expected.ticks[0][batch]);
            }
        }
        let evaluated = item.ids.len() - 1;
        assert_eq!(
            fixtures
                .iter()
                .filter(|(stage, _)| *stage == "mix.streams")
                .count(),
            8 * evaluated
        );
        for launch in &capture.projections {
            assert!(launch.rows > 0 && launch.groups > 0 && launch.words > 0);
            assert_eq!(launch.tokens, 1);
            assert!(launch.grid.0 > 0 && launch.block.0 > 0);
        }
        assert!(!capture.projections.is_empty());
        println!(
            "audit stages={:?} first_projection={:?} head_path={:?} logit_mass_audit_bytes={audit_bytes} body_copies={:?}",
            fixtures
                .iter()
                .take_while(|(stage, _)| *stage != "head.normalized")
                .map(|(stage, values)| (*stage, values.len()))
                .collect::<Vec<_>>(),
            capture.projections[0],
            heads[0].path,
            after[0].since(before[0]),
        );
    }

    fn check_retry(
        scorer: &Scorer<CudaProjector>,
        cpu: &Scorer<I128>,
        snapshot: &Arc<QuantizedWeights>,
    ) {
        let items = [
            Sequence {
                ids: vec![0, 1],
                first: 1,
            },
            Sequence {
                ids: vec![2, 1, (V - 1) as u32],
                first: 1,
            },
        ];
        let expected = reference(cpu, &items);
        let grant = grant(scorer, &items, 1);
        let projector = scorer.projector();
        let head = projector.head_device.as_ref().unwrap();
        let cancellation = Cancellation::default();
        let placement = Placement::Cuda {
            ordinal: 0,
            stream: 0,
        };
        let execute = |counts: &mut StageCounters| {
            strict_attempt(&cancellation, Phase::Forward, placement, || {
                scorer.score_prefill_admitted(&items, grant, true, counts)
            })
        };
        let before = transfers(projector);
        for (fault, error, done, submitted, downloads) in [
            (
                Fault::PostLaunchCountdown(2),
                Error::Projection("CUDA post-launch failure"),
                1,
                2,
                1,
            ),
            (
                Fault::HeadWaitCountdown(3),
                Error::Projection("injected CUDA synchronization failure"),
                2,
                3,
                3,
            ),
        ] {
            head.lock().unwrap().fault = Some(fault);
            let mut counts = StageCounters::default();
            let failure = execute(&mut counts).unwrap_err();
            assert!(failure.is_local_failure());
            assert_eq!(failure, error);
            assert!(
                counts.target_ticks.is_empty(),
                "a failed request published target ticks"
            );
            assert_eq!(counts.fallbacks, FallbackCounts::default());
            let stats = projector.take_warm_stats().unwrap();
            let reduction = stats.head_loss;
            assert_eq!(reduction.device_calls, done);
            assert_eq!(reduction.head_rows, done);
            assert_eq!(reduction.failed_device_calls, 1);
            assert_eq!(reduction.submission_waits, submitted);
            assert_eq!(reduction.downloads, downloads);
            assert_eq!(reduction.download_bytes, 24 * downloads);
            assert_eq!(reduction.activation_packs, submitted);
            let launches = if downloads == submitted {
                5 * submitted
            } else {
                5 * done + 1
            };
            assert_eq!(reduction.head_kernel_launches, launches);
            assert!(stats.recurrent_state.body_kernel_launches > 0);
            println!("fault={fault:?} error={failure:?} attempted={stats:?}");
            if downloads != submitted {
                let mut replay = StageCounters::default();
                verify(&expected, &execute(&mut replay).unwrap(), &replay, &items);
                projector.take_warm_stats().unwrap();
            }
        }
        let failed_stream = head.lock().unwrap().stream.clone();
        let after = transfers(projector);
        assert!(after[1].since(before[1]).download_bytes > 0);
        let mut denied = StageCounters::default();
        assert_eq!(
            execute(&mut denied).unwrap_err(),
            Error::Projection("CUDA device quarantined after failed synchronization"),
        );
        assert!(denied.target_ticks.is_empty());
        assert_eq!(transfers(projector)[1], after[1]);
        failed_stream.synchronize().unwrap();

        let finish = projector.finish_mode().unwrap();
        let healthy = prepare_worker(snapshot, false, WarmMixing::Upload, finish);
        let fresh = healthy
            .projector()
            .head_device
            .as_ref()
            .unwrap()
            .lock()
            .unwrap()
            .stream
            .clone();
        assert!(!Arc::ptr_eq(&fresh, &failed_stream));
        checked_run(&healthy, &items, &expected, 1, false);

        let mut counts = StageCounters::default();
        let replay = strict_attempt(&cancellation, Phase::Replay, Placement::Cpu, || {
            cpu.score_prefill_admitted(&items, grant, true, &mut counts)
        })
        .unwrap();
        verify(&expected, &replay, &counts, &items);
        println!("explicit CPU replay of complete request, placement=Cpu, real_device_work=0");

        let before = transfers(healthy.projector());
        let demand = grant.state_bytes;
        for available in [0, demand - 1] {
            let insufficient = PrefillGrant {
                state_bytes: available,
                ..grant
            };
            assert_eq!(
                healthy.score_prefill_admitted(&items, insufficient, true, &mut counts),
                Err(Error::Allocation("prefill state byte budget")),
            );
            assert_eq!(transfers(healthy.projector()), before);
        }
        for available in [demand, demand + 1] {
            let output = healthy
                .score_prefill_admitted(
                    &items,
                    PrefillGrant {
                        state_bytes: available,
                        ..grant
                    },
                    true,
                    &mut counts,
                )
                .unwrap();
            verify(&expected, &output, &counts, &items);
        }
        let before_cancel = transfers(healthy.projector());
        cancellation.cancel();
        let error = strict_attempt(&cancellation, Phase::Forward, placement, || {
            healthy.score_prefill_admitted(&items, grant, true, &mut counts)
        })
        .unwrap_err();
        assert!(matches!(error, Error::Resource(resource) if resource.cause == Cause::Cancelled));
        assert!(counts.target_ticks.is_empty());
        assert_eq!(transfers(healthy.projector()), before_cancel);
        println!("state demand={demand} and cancellation checked before transfer");
    }

    fn check_projection_sessions(
        snapshot: &Arc<QuantizedWeights>,
        cpu: &Scorer<I128>,
        finish: Option<Finish>,
    ) {
        let start = Instant::now();
        let (projector, setup) = match finish {
            Some(finish) => {
                CudaProjector::for_strict_projections_with_finish(snapshot, 0, true, finish)
            }
            None => CudaProjector::for_strict_projections(snapshot, 0, true),
        }
        .unwrap();
        println!(
            "projection worker setup_ns={} {setup:?}",
            start.elapsed().as_nanos()
        );
        assert!(projector.warm_body().is_none());
        assert_eq!(projector.compact_prefill_limits(), None);
        let scorer = Scorer::with_shared_quantized(snapshot.clone(), projector);
        let prefix = [7, 9, 2, 0, 1];
        let alternatives = [0, (V - 1) as u32, 99];
        let before = Instant::now();
        let expected = cpu
            .choices_with_diagnostics(&prefix, &alternatives)
            .unwrap();
        let (result, fallbacks) =
            count_fallbacks(|| scorer.choices_with_diagnostics(&prefix, &alternatives));
        assert_eq!(fallbacks, FallbackCounts::default());
        assert_eq!(result.unwrap(), expected);
        let check = |label, heads| {
            let stats = scorer.projector().take_warm_stats().unwrap();
            assert_eq!(stats.head_loss.device_calls, 0);
            assert_eq!(stats.head_projection.device_calls, heads);
            assert_eq!(stats.head_projection.submission_waits, heads);
            assert_eq!(stats.head_projection.download_bytes, heads * V * 5);
            assert_eq!(stats.head_projection.projection_kernel_launches, heads);
            assert!(stats.depthwise.device_calls > 0);
            assert!(stats.feed_forward.device_calls > 0);
            assert!(stats.attention.device_calls > 0);
            for s in [
                stats.head_projection,
                stats.depthwise,
                stats.attention,
                stats.feed_forward,
            ] {
                assert_eq!(
                    s.failed_device_calls + s.fallbacks + s.rejected_fallbacks,
                    0
                );
            }
            println!("{label} full logits projection stats={stats:?}");
        };
        println!(
            "single prefix with ordered alternatives wall_ns={}",
            before.elapsed().as_nanos()
        );
        check("choices", 1);

        let mut device = scorer.session().unwrap();
        let mut local = cpu.session().unwrap();
        let before = Instant::now();
        let (_, fallbacks) = count_fallbacks(|| {
            // Consecutive one-token predictions on the same session, split
            // just before the first complete sparse pool.
            assert_eq!(
                device.prefill_hidden(&prefix[..3]).unwrap(),
                local.prefill_hidden(&prefix[..3]).unwrap()
            );
            for &id in &prefix[3..] {
                assert_eq!(device.push(id).unwrap(), local.push(id).unwrap());
            }
            assert_eq!(device.diagnostics(), local.diagnostics());
        });
        assert_eq!(fallbacks, FallbackCounts::default());
        println!(
            "growing session with every logit verified wall_ns={}",
            before.elapsed().as_nanos()
        );
        check("one-token", 2);

        // A second turn on the same session extends the original prefix.
        // Verify the exact output IDs, stop reason and accumulated diagnostics.
        let (_, fallbacks) = count_fallbacks(|| {
            let mut suffix = vec![17, 91];
            for next_prompt in [4, 87] {
                let mode = Mode::Seeded([29; 32]);
                let expected = local.generate_turn(&suffix, 1, mode).unwrap();
                assert_eq!(device.generate_turn(&suffix, 1, mode).unwrap(), expected,);
                assert_eq!(device.diagnostics(), local.diagnostics());
                suffix = vec![expected.ids[0], next_prompt];
            }
        });
        assert_eq!(fallbacks, FallbackCounts::default());
        check("guard turns", 2);

        scorer.projector().lock_device().unwrap().fault = Some(Fault::AfterLaunch);
        let (result, fallbacks) = count_fallbacks(|| scorer.choices(&prefix, &alternatives));
        assert_eq!(
            result.unwrap_err(),
            Error::Projection("CUDA post-launch failure")
        );
        assert_eq!(fallbacks, FallbackCounts::default());
        let failed = scorer.projector().take_warm_stats().unwrap();
        assert_eq!(failed.mixing.failed_device_calls, 1);
        assert_eq!(failed.mixing.rejected_fallbacks, 1);
        assert_eq!(scorer.choices(&prefix, &alternatives).unwrap(), expected.0);
    }

    fn launch_head_tiles(finish: Option<Finish>) {
        const WIDTH: usize = 512;
        body::with_projection_store(|store| {
            let mut values = vec![0.0; V * WIDTH];
            for (row, sign) in [(0, 1.0), (1, -1.0), (256, 1.0), (V - 1, 1.0)] {
                values[row * WIDTH] = 16.0 * sign;
                values[row * WIDTH + 256] = 16.0 * sign;
            }
            let setup = Instant::now();
            let matrix = body::authenticated_projection_slice(
                store,
                "lm_head.weight",
                Geometry::tiled_columns(V / 256, WIDTH).unwrap(),
                values,
            );
            let weights = matrix.view();
            println!(
                "launch-width authenticated two-column-tile read and quantization_ns={}",
                setup.elapsed().as_nanos()
            );
            assert_eq!(weights.group_width(), 64);
            let gain = vec![nacre_scorer::A; WIDTH];
            let mut inputs = vec![vec![0; WIDTH]; 2];
            for (row, sign) in inputs.iter_mut().zip([1, -1]) {
                row[0] = sign * nacre_scorer::A;
                row[256] = sign * nacre_scorer::A;
            }
            let targets = [0, (V - 1) as u32];
            let oracle = I128::default();
            let normalized = inputs
                .iter()
                .map(|row| {
                    rms_fixed(row, Some(&gain), WIDTH, &mut SaturationCounter::default()).unwrap()
                })
                .collect::<Vec<_>>();
            let expected = normalized
                .iter()
                .map(|row| oracle.project(weights, row).unwrap())
                .collect::<Vec<_>>();
            let ticks = std::array::from_fn::<_, 2, _>(|i| {
                nacre_scorer::token_loss(&expected[i].values, targets[i]).unwrap()
            });
            assert_eq!(expected[0].values[0], expected[0].values[256]);
            assert_eq!(expected[0].values[0], expected[0].values[V - 1]);
            assert!(expected[0].values[0] > expected[0].values[1]);
            assert_eq!(softmax(&expected[1].values).unwrap().masses()[V - 1], 0);
            let setup = Instant::now();
            let mut projector =
                CudaProjector::from_projections_with_finish(0, [weights], finish).unwrap();
            projector.head_device = Some({
                let mut device = projector.lock_device().unwrap();
                device.prepare_body_tables().unwrap();
                device.prepare_head_table().unwrap();
                device.synchronize().unwrap();
                device.configure_warm(projector.matrices.clone(), true);
                device.warm_head(projector.matrices.clone(), true).unwrap()
            });
            println!(
                "launch-width device setup_ns={}",
                setup.elapsed().as_nanos()
            );
            let (resident, _) = projector
                .streams(inputs.iter().map(|row| row.repeat(STREAMS)).collect())
                .unwrap()
                .finish(&gain, WIDTH)
                .unwrap();
            assert_eq!(projector.readback(&*resident.storage).unwrap(), normalized);
            let projection = projector.resident_projection(weights).unwrap();
            let mut device = projector.head_device.as_ref().unwrap().lock().unwrap();
            let rows = resident.storage.downcast_ref::<body::HeadRows>().unwrap();
            let before = device.transfer_counts();
            let ((losses, capture), elapsed) = {
                let start = Instant::now();
                let (losses, capture) = head::capture(|| {
                    device.project_resident_head(
                        projection,
                        &[HeadSegment {
                            rows,
                            indices: &[0, 1],
                        }],
                        64,
                        &targets,
                    )
                });
                ((losses.unwrap(), capture), start.elapsed())
            };
            assert_eq!(losses.len(), 2);
            assert_eq!(capture.len(), 1);
            let fused = &capture[0];
            assert!(fused.fused);
            assert!(fused.fixture.is_none());
            for i in 0..targets.len() {
                verify_head(fused, i, targets[i], &expected[i], ticks[i]);
            }
            let stats = device.take_pack_stats();
            let passed = device.take_submission_stats();
            assert_eq!(passed.submission_waits, 1);
            assert_eq!(stats.head_tile_batches, 1);
            assert_eq!(stats.head_kernel_launches, 4);
            assert_eq!(stats.head_rows, 2);
            assert!(stats.head_tile_kernel_time > Duration::ZERO);
            let copy = device.transfer_counts().since(before);
            assert_eq!((copy.uploads, copy.upload_bytes), (2, 16));
            assert_eq!((copy.downloads, copy.download_bytes), (1, 48));
            println!(
                "launch-width fused kernels=head_project_tile_peak,head_merge_tile_peaks,head_project_tile_mass,head_merge_tile_masses rows=2 columns={WIDTH} wall={elapsed:?} stats={stats:?} copies={copy:?}"
            );

            let demand = targets.len() * (2 * size_of::<u32>() + 3 * size_of::<u64>());
            let before = device.transfer_counts();
            device.pinned = pinned::Copies::allocate(&device.stream, demand - 1).unwrap();
            let segments = [HeadSegment {
                rows,
                indices: &[0, 1],
            }];
            let error = device
                .project_resident_head(projection, &segments, 64, &targets)
                .err()
                .unwrap();
            assert_eq!(error.error, Error::Allocation("CUDA pinned staging extent"));
            assert_eq!(device.transfer_counts(), before);
            for capacity in [demand, demand + 1] {
                device.pinned = pinned::Copies::allocate(&device.stream, capacity).unwrap();
                for (i, reduction) in device
                    .project_resident_head(projection, &segments, 64, &targets)
                    .unwrap()
                    .iter()
                    .enumerate()
                {
                    assert_eq!((reduction.peak, reduction.mass_sum), fused.summaries[i]);
                }
            }
            println!(
                "launch-width pinned demand={demand}, refusal left all transfer counts unchanged"
            );

            let before = device.transfer_counts();
            let ready = normalized.iter().map(Vec::as_slice).collect::<Vec<_>>();
            let (result, capture) = head::capture(|| {
                device.project_head(
                    projection,
                    HeadInput::Raw(RawInput::rows(&ready, WIDTH, 64).unwrap()),
                    &targets,
                    true,
                    None,
                )
            });
            result.unwrap();
            assert!(!capture[0].fused);
            assert!(capture[0].fixture.is_some());
            for i in 0..targets.len() {
                verify_head(&capture[0], i, targets[i], &expected[i], ticks[i]);
            }
            println!(
                "launch-width band path={:?} compact and audit copies={:?}",
                capture[0].path,
                device.transfer_counts().since(before)
            );
        });
    }

    fn multiple_workers(
        snapshot: &Arc<QuantizedWeights>,
        workloads: [(&[Sequence], &Reference); 2],
        finish: Option<Finish>,
    ) {
        let (projectors, setup) = CudaProjector::warm_workers(
            snapshot,
            0,
            workloads.len(),
            true,
            false,
            WarmMixing::Upload,
            finish,
        )
        .unwrap();
        println!("two-worker shared setup {setup:?}");
        let mut stream_ids = std::collections::BTreeSet::new();
        std::thread::scope(|scope| {
            let mut handles = Vec::new();
            let workers = projectors.into_iter().zip(workloads);
            for (index, (projector, (input, expected))) in workers.enumerate() {
                let body = projector.lock_device().unwrap().stream.cu_stream() as usize;
                let head = projector
                    .head_device
                    .as_ref()
                    .unwrap()
                    .lock()
                    .unwrap()
                    .stream
                    .cu_stream() as usize;
                assert!(stream_ids.insert(body));
                assert!(stream_ids.insert(head));
                println!("worker={index} device=0 body_stream={body:#x} head_stream={head:#x}");
                handles.push(scope.spawn(move || {
                    crate::body::with_resident_experts(|| {
                        let scorer = Scorer::with_shared_quantized(snapshot.clone(), projector);
                        checked_run(&scorer, input, expected, 4, false);
                        let (result, fallbacks) =
                            count_fallbacks(|| scorer.score_prefill(input, 4));
                        assert_eq!(result.unwrap(), expected.scores);
                        assert_eq!(fallbacks, FallbackCounts::default());
                        assert!(
                            scorer
                                .projector()
                                .take_warm_stats()
                                .unwrap()
                                .head_loss
                                .head_rows
                                > 0
                        );
                        fallbacks
                    })
                }));
            }
            let mut total = FallbackCounts::default();
            for handle in handles {
                let worker = handle.join().unwrap();
                total.embeddings += worker.embeddings;
                total.projections += worker.projections;
                total.batches += worker.batches;
                total.batch_rows += worker.batch_rows;
            }
            assert_eq!(total, FallbackCounts::default());
            println!("summed two-worker fallback counts={total:?}");
        });
    }

    fn compare_timings(
        upload: &Scorer<CudaProjector>,
        resident: &Scorer<CudaProjector>,
        input: &[Sequence],
        expected: &Reference,
    ) {
        let workers = [upload, resident];
        for scorer in workers {
            println!("warmup mixing={:?}", scorer.projector().warm_mixing());
            checked_run(scorer, input, expected, 4, true);
        }
        for series in 0..2 {
            let mut samples = [Vec::new(), Vec::new()];
            for trial in 0..5 {
                for step in 0..workers.len() {
                    let variant = (series + trial + step) % workers.len();
                    let scorer = workers[variant];
                    println!(
                        "series={series} trial={trial} mixing={:?}",
                        scorer.projector().warm_mixing()
                    );
                    samples[variant].push(checked_run(scorer, input, expected, 4, true));
                }
            }
            for (scorer, raw) in workers.into_iter().zip(samples) {
                let mut sorted = raw.clone();
                sorted.sort_unstable();
                println!(
                    "series={series} mixing={:?} verified_wall_ns={raw:?} median={} worst={}",
                    scorer.projector().warm_mixing(),
                    sorted[sorted.len() / 2],
                    sorted.last().unwrap(),
                );
            }
        }
    }

    fn finish_worker(
        snapshot: &Arc<QuantizedWeights>,
        finish: Finish,
        mixing: WarmMixing,
    ) -> Scorer<CudaProjector> {
        prepare_worker(snapshot, true, mixing, Some(finish))
    }

    fn qualify_finish_snapshot(
        snapshot: Arc<QuantizedWeights>,
        items: &[Sequence],
        batch: usize,
        launch: bool,
    ) -> Finish {
        use nacre_scorer::allowance::{Amounts, Meter, ResourceKind};
        use nacre_scorer::finish::{
            Dispatch, FinishKey, Observation, OrderedResult, Rejection, calibrate_admitted,
            check_eligibility,
        };

        let cpu = Scorer::with_shared_quantized(snapshot.clone(), I128::default());
        let expected = reference(&cpu, items);
        let rows = expected.ticks.iter().map(Vec::len).sum();
        let ordered = OrderedResult {
            digest: fingerprint(&expected.ticks),
            rows,
        };
        let placement = Placement::Cuda {
            ordinal: 0,
            stream: 0,
        };
        let capacity = CudaProjector::device_capacity(0).unwrap();
        // The probe is charged to the same account as trials, setup,
        // recovery and replay. Scale its allowance with measured device
        // capacity and input positions rather than a fixture byte limit.
        let probe_credit = capacity.total_bytes as u128
            * items.iter().map(|job| job.ids.len() as u128).sum::<u128>();
        let host_bytes = nacre_host::available_memory().unwrap() as u128;
        let limits = ResourceKind::ALL
            .into_iter()
            .fold(Amounts::default(), |limits, kind| {
                use ResourceKind::*;
                let supply = match kind {
                    Workers => nacre_host::available_parallelism().unwrap().get() as u128,
                    HostBytes | PinnedBytes => host_bytes,
                    DeviceBytes | ScratchBytes => capacity.free_bytes as u128,
                    StorageBytes => 0,
                    _ => probe_credit,
                };
                limits.with(kind, supply)
            });
        let meter = Meter::new(limits, Cancellation::default());
        let prepare = |finish| {
            budget::measure(&meter, Phase::Setup, placement, || {
                finish_worker(&snapshot, finish, WarmMixing::Upload)
            })
        };
        let mut workers = Finish::ALL.map(prepare);
        let machine = workers[0].projector().finish_device(0).unwrap();
        let info = workers[0]
            .projector()
            .lock_device()
            .unwrap()
            .benchmark_info()
            .unwrap();
        assert!(info.name.contains("RTX PRO 6000"));
        assert_eq!(info.nvrtc_version.0, 13);
        let head = snapshot.matrix("lm_head.weight").unwrap();
        // Each call names the current workers, so a worker that a
        // failed synchronization quarantined can be replaced.
        let run = |workers: &[Scorer<CudaProjector>; 3], finish: Finish, trace: bool| {
            let usage = meter.usage();
            let index = finish.index();
            let worker = &workers[index];
            let projector = worker.projector();
            let before = transfers(projector);
            let mut counters = StageCounters::default();
            let (scored, head_trace) = head::intervals(|| {
                worker.score_prefill_admitted(
                    items,
                    grant(worker, items, batch),
                    true,
                    &mut counters,
                )
            });
            let stats = projector.take_warm_stats()?;
            let finished = meter.usage();
            let after = transfers(projector);
            let copies = [after[0].since(before[0]), after[1].since(before[1])];
            let result = scored.inspect_err(|error| {
                assert!(counters.target_ticks.is_empty());
                assert_eq!(counters.fallbacks, FallbackCounts::default());
                eprintln!(
                    "CUDA {} attempt failed {error:?}, {copies:?}, {stats:?}",
                    finish.name()
                );
            })?;
            let parity = result == expected.scores
                && counters.target_ticks == expected.ticks
                && counters
                    .layers
                    .iter()
                    .map(|layer| &layer.routes)
                    .eq(&expected.routes);
            if parity && !launch {
                expect_accounting(
                    &stats,
                    copies,
                    rows,
                    slab_count(items, batch),
                    expected_sparse_dispatch(items),
                    true,
                );
            } else if !parity {
                eprintln!(
                    "CUDA {} {:?} {:?} expected {:?} {:?}",
                    finish.name(),
                    result,
                    counters.target_ticks,
                    expected.scores,
                    expected.ticks
                );
            }
            let fallback = counters.fallbacks;
            let [body, head] = [
                [
                    stats.mixing,
                    stats.attention,
                    stats.recurrent_state,
                    stats.norms,
                    stats.depthwise,
                    stats.feed_forward,
                    stats.other,
                ]
                .into_iter()
                .fold(StageStats::default(), |mut sum, stage| {
                    sum += stage;
                    sum
                }),
                stats.head_loss,
            ];
            assert_eq!(head_trace.len(), head.device_calls);
            assert!(
                head_trace
                    .iter()
                    .all(|sample| { sample.reduction_kernels.len() + 1 == sample.launches })
            );
            assert_eq!(
                head_trace.iter().map(|sample| sample.rows).sum::<usize>(),
                rows
            );
            assert_eq!(
                head_trace
                    .iter()
                    .map(|sample| sample.launches)
                    .sum::<usize>(),
                head.head_kernel_launches
            );
            let head_time = head_trace
                .iter()
                .map(|sample| sample.projection + sample.reduction + sample.packing)
                .sum::<Duration>();
            assert!(head_time >= head.kernel_time);
            if trace {
                println!(
                    "CUDA {} synchronized head trace={head_trace:?}",
                    finish.name()
                );
            }
            Ok::<_, Error>(Observation {
                result: OrderedResult {
                    digest: if parity {
                        fingerprint(&counters.target_ticks)
                    } else {
                        ordered.digest ^ 1
                    },
                    rows: head.head_rows,
                },
                actual_finish: projector
                    .finish_mode()
                    .map_err(|error| error.error)?
                    .ok_or(Error::Projection("missing CUDA finish"))?,
                placement: machine.placement,
                kernel: head_trace
                    .first()
                    .ok_or(Error::Projection("missing CUDA loss kernel"))?
                    .kernel,
                completed_work: finished.completed.get(ResourceKind::Work)
                    - usage.completed.get(ResourceKind::Work),
                fallback_calls: fallback.embeddings
                    + fallback.projections
                    + fallback.batches
                    + fallback.batch_rows,
                submissions: body.device_calls + head.device_calls,
                completed_waits: body.submission_waits + head.submission_waits,
                failed_waits: body.failed_device_calls + head.failed_device_calls,
                device_time: body.kernel_time + head_time,
                transfers: Amounts::default()
                    .with(
                        ResourceKind::UploadCalls,
                        (body.uploads + head.uploads) as u128,
                    )
                    .with(
                        ResourceKind::UploadBytes,
                        (body.upload_bytes + head.upload_bytes) as u128,
                    )
                    .with(
                        ResourceKind::DownloadCalls,
                        (body.downloads + head.downloads) as u128,
                    )
                    .with(
                        ResourceKind::DownloadBytes,
                        (body.download_bytes + head.download_bytes) as u128,
                    ),
            })
        };
        let mut dispatch = [Dispatch::default(); 3];
        let mut scratch = [0; 3];
        let prefill = grant(&workers[0], items, batch);
        let plan = Amounts::default().with(ResourceKind::Workers, 1).with(
            ResourceKind::HostBytes,
            prefill.state_bytes + prefill.logit_bytes as u128,
        );
        let mut plans = [plan; 3];
        let probe = |workers: &[Scorer<CudaProjector>; 3], finish| {
            budget::measure(&meter, Phase::Forward, placement, || {
                run(workers, finish, true)
            })
        };
        for finish in Finish::ALL {
            let i = finish.index();
            assert_eq!(probe(&workers, finish).unwrap().result, ordered);
            let worker = workers[i].projector();
            let before_scratch = {
                let device = worker.lock_device().unwrap();
                let head = worker.head_device.as_ref().unwrap().lock().unwrap();
                [&*device, &*head].map(|device| {
                    device.body_scratch.begin_peak_sample();
                    device.scratch_bytes() - device.body_scratch.bytes()
                })
            };
            let before = meter.usage();
            let (observation, trace) = body::layer_intervals(|| probe(&workers, finish));
            let observation = observation.unwrap();
            assert_eq!(observation.result, ordered);
            dispatch[i] = observation.dispatch();
            let after = meter.usage();
            for kind in ResourceKind::ALL
                .into_iter()
                .filter(|kind| !kind.reusable())
            {
                let attempted = after.attempted.get(kind) - before.attempted.get(kind);
                assert_eq!(
                    attempted,
                    after.completed.get(kind) - before.completed.get(kind)
                );
                plans[i] = plans[i].with(kind, attempted);
            }
            for kind in [
                ResourceKind::UploadBytes,
                ResourceKind::UploadCalls,
                ResourceKind::DownloadBytes,
                ResourceKind::DownloadCalls,
            ] {
                assert_eq!(
                    after.attempted.get(kind) - before.attempted.get(kind),
                    observation.transfers.get(kind)
                );
            }
            assert_eq!(
                after.attempted.get(ResourceKind::Waits)
                    - before.attempted.get(ResourceKind::Waits),
                observation.completed_waits as u128
            );
            assert!(!trace.is_empty());
            assert!(trace.iter().any(|(stage, _)| *stage
                == body::BODY_KERNEL_NAMES[body::BodyKernel::RoutedExperts as usize]));
            println!(
                "CUDA {} projection={} synchronized body intervals_ns={trace:?}",
                finish.name(),
                observation.kernel
            );
            let device = worker.lock_device().unwrap();
            let head = worker.head_device.as_ref().unwrap().lock().unwrap();
            scratch[i] = [&*device, &*head]
                .into_iter()
                .zip(before_scratch)
                .map(|(device, before)| {
                    let after = device.scratch_bytes() - device.body_scratch.bytes();
                    // Replacement storage can coexist with the old buffers.
                    let resident = if before == after {
                        after
                    } else {
                        before + after
                    };
                    resident as u128 + device.body_scratch.peak_bytes() as u128
                })
                .sum();
            let pinned = device.pinned.capacity() as u128 + head.pinned.capacity() as u128;
            plans[i] = plans[i]
                .with(ResourceKind::PinnedBytes, pinned)
                .with(ResourceKind::ScratchBytes, scratch[i])
                .with(ResourceKind::DeviceBytes, scratch[i]);
        }
        let available = meter
            .remaining(ResourceKind::ScratchBytes)
            .min(CudaProjector::device_capacity(0).unwrap().free_bytes as u128);
        let eligibility = Finish::ALL.map(|finish| {
            check_eligibility(
                head.columns,
                head.group_width(),
                validate_compute_capability(info.compute_capability).is_ok(),
                scratch[finish.index()],
                available,
            )
        });
        assert_eq!(
            check_eligibility(
                head.columns,
                head.group_width(),
                validate_compute_capability((7, 4)).is_ok(),
                0,
                available
            ),
            Err(Rejection::Capability)
        );
        assert_eq!(
            check_eligibility(
                head.columns,
                head.group_width(),
                true,
                scratch[0],
                scratch[0] - 1
            ),
            Err(Rejection::Scratch)
        );
        let key = FinishKey {
            device: machine,
            model: snapshot.model_hash(),
            snapshot: snapshot.binding(),
            definitions: snapshot.definitions(),
            layout: u64::from(head.blocks()[0].key().format),
            workload: fingerprint(&[items
                .iter()
                .flat_map(|job| {
                    [u64::from(job.first), job.ids.len() as u64]
                        .into_iter()
                        .chain(job.ids.iter().map(|&id| u64::from(id)))
                })
                .collect()]),
            rows: head.rows,
            columns: head.columns,
            group_width: head.group_width(),
            batch,
            tail: rows % batch,
            launch_mode: u64::from(launch),
            resources: plans,
            dispatch,
        };
        let denied_meter = Meter::new(
            limits.with(ResourceKind::UploadBytes, 0),
            Cancellation::default(),
        );
        let before_denial = transfers(workers[Finish::Wide.index()].projector());
        let denied = calibrate_admitted(
            key.clone(),
            denied_meter,
            [Ok(()), Err(Rejection::Parity), Err(Rejection::Parity)],
            Finish::Wide,
            ordered,
            |finish, _trial, hold| budget::admitted(hold, || run(&workers, finish, false)),
        );
        assert!(matches!(denied, Err(Error::Resource(resource))
                    if resource.kind == ResourceKind::UploadBytes && resource.cause == Cause::Limit));
        assert_eq!(
            transfers(workers[Finish::Wide.index()].projector()),
            before_denial
        );

        let fail_head = |workers: &[Scorer<CudaProjector>; 3], finish: Finish| {
            workers[finish.index()]
                .projector()
                .head_device
                .as_ref()
                .unwrap()
                .lock()
                .unwrap()
                .fault = Some(Fault::HeadWaitCountdown(1));
        };
        // A failed head wait leaves completion unproved, so the
        // backend quarantines that worker for good. Show that it
        // refuses the next call, then repeat from the unchanged
        // snapshot on a fresh worker of the same finish.
        let attempt = |workers: &[Scorer<CudaProjector>; 3], finish: Finish| {
            let hold = meter.reserve(plans[finish.index()], Phase::Forward, placement)?;
            budget::admitted(hold, || run(workers, finish, false))
        };
        let replace_quarantined = |workers: &mut [Scorer<CudaProjector>; 3], finish: Finish| {
            let denied = attempt(workers, finish);
            assert!(
                matches!(
                    denied,
                    Err(Error::Projection(
                        "CUDA device quarantined after failed synchronization"
                    ))
                ),
                "CUDA {} worker after a failed head wait: {denied:?}",
                finish.name()
            );
            let fresh = prepare(finish);
            let old = std::mem::replace(&mut workers[finish.index()], fresh);
            budget::measure(&meter, Phase::Completion, placement, || drop(old));
            assert_eq!(
                probe(workers, finish).unwrap().dispatch(),
                dispatch[finish.index()]
            );
        };
        fail_head(&workers, Finish::Wide);
        let failed = calibrate_admitted(
            key.clone(),
            meter.clone(),
            [Ok(()), Err(Rejection::Parity), Err(Rejection::Parity)],
            Finish::Wide,
            ordered,
            |finish, _trial, hold| budget::admitted(hold, || run(&workers, finish, false)),
        )
        .unwrap();
        assert_eq!(failed.candidates()[0].rejection, Some(Rejection::Execution));
        assert!(failed.resolve(&key, [Ok(()); 3]).is_err());
        println!("CUDA failed calibration {:?}", failed.candidates()[0]);
        drop(failed);
        replace_quarantined(&mut workers, Finish::Wide);

        workers[Finish::Guarded.index()]
            .projector()
            .lock_device()
            .unwrap()
            .fail_next_body_wait();
        let rejected = calibrate_admitted(
            key.clone(),
            meter.clone(),
            eligibility,
            Finish::Wide,
            ordered,
            |finish, _trial, hold| budget::admitted(hold, || run(&workers, finish, false)),
        )
        .unwrap_or_else(|error| panic!("CUDA calibration after the fresh Wide worker: {error:?}"));
        assert_eq!(
            rejected.candidates()[Finish::Guarded.index()].rejection,
            Some(Rejection::Execution)
        );
        assert!(rejected.resolve(&key, eligibility).is_ok());
        drop(rejected);
        let guard = workers[Finish::Guarded.index()].projector();
        let before = transfers(guard);
        assert_eq!(
            guard.wide_continuations().unwrap_err().error,
            Error::Projection("CUDA device quarantined after failed synchronization")
        );
        assert_eq!(transfers(guard), before);
        replace_quarantined(&mut workers, Finish::Guarded);
        let recovered = attempt(&workers, Finish::Guarded).expect("fresh Guarded worker");
        assert_eq!(recovered.result, ordered);
        assert_eq!(recovered.actual_finish, Finish::Guarded);
        let mut decision = calibrate_admitted(
            key.clone(),
            meter.clone(),
            eligibility,
            Finish::Wide,
            ordered,
            |finish, _trial, hold| budget::admitted(hold, || run(&workers, finish, false)),
        )
        .unwrap();
        println!(
            "CUDA qualification key {key:?} candidate_scratch={scratch:?} device_capacity={capacity:?}"
        );
        for candidate in decision.candidates() {
            println!(
                "{candidate:?} first={:?} second={:?}",
                candidate.summary(0),
                candidate.summary(1)
            );
        }
        let replay = |decision: &mut nacre_scorer::finish::FinishDecision,
                      contested: Option<ResourceKind>| {
            CudaProjector::run_measured(
                workers.each_ref().map(|worker| Some(worker.projector())),
                &snapshot,
                decision,
                &key,
                eligibility,
                |finish, _| {
                    if let Some(kind) = contested {
                        std::thread::scope(|scope| {
                            let contender = scope.spawn(|| {
                                meter.reserve(
                                    Amounts::default().with(kind, 1),
                                    Phase::Forward,
                                    placement,
                                )
                            });
                            assert!(
                                matches!(contender.join().unwrap(), Err(Error::Resource(resource))
                                    if resource.kind == kind && resource.cause == Cause::Limit)
                            );
                        });
                    }
                    let replay = run(&workers, finish, false)?;
                    assert_eq!(replay.result, ordered);
                    assert_eq!(replay.actual_finish, finish);
                    assert_eq!(replay.dispatch(), dispatch[finish.index()]);
                    Ok(finish)
                },
            )
        };
        let selected = replay(&mut decision, None).unwrap();
        for kind in ResourceKind::ALL {
            let demand = plans[selected.index()].get(kind);
            if demand == 0 {
                continue;
            }
            for supply in [demand - 1, demand, demand + 1] {
                let remaining = meter.remaining(kind);
                if supply > remaining {
                    println!(
                        "CUDA {selected:?} quota {kind:?} supply={supply} exceeds node capacity {remaining}"
                    );
                    continue;
                }
                let competitor = meter
                    .reserve(
                        Amounts::default().with(kind, remaining - supply),
                        Phase::Forward,
                        placement,
                    )
                    .unwrap();
                let attempted = meter.usage().attempted;
                if supply < demand {
                    assert!(
                        matches!(decision.resolve(&key, eligibility), Err(Error::Resource(resource))
                                if resource.kind == kind && resource.cause == Cause::Limit)
                    );
                    assert_eq!(meter.usage().attempted, attempted);
                } else {
                    assert_eq!(
                        replay(&mut decision, (supply == demand).then_some(kind)).unwrap(),
                        selected
                    );
                }
                drop(competitor);
                println!(
                    "CUDA {selected:?} selected quota {kind:?} demand={demand} supply={supply}"
                );
            }
        }
        let before_failure = meter.usage();
        fail_head(&workers, selected);
        let failure = CudaProjector::run_measured(
            workers.each_ref().map(|worker| Some(worker.projector())),
            &snapshot,
            &mut decision,
            &key,
            eligibility,
            |finish, _| run(&workers, finish, false),
        );
        assert!(
            matches!(
                failure,
                Err(Error::Projection("injected CUDA synchronization failure"))
            ),
            "CUDA measured route with a failed head wait: {failure:?}"
        );
        assert!(decision.resolve(&key, [Ok(()); 3]).is_err());
        let after_failure = meter.usage();
        assert!(
            after_failure.failed.get(ResourceKind::Waits)
                > before_failure.failed.get(ResourceKind::Waits)
        );
        assert!(
            after_failure.attempted.get(ResourceKind::UploadBytes)
                > before_failure.attempted.get(ResourceKind::UploadBytes)
        );
        replace_quarantined(&mut workers, selected);
        let retry = attempt(&workers, selected).unwrap_or_else(|error| {
            panic!(
                "CUDA {} retry on a fresh worker: {error:?}",
                selected.name()
            )
        });
        assert_eq!(retry.result, ordered);
        assert_eq!(retry.actual_finish, selected);
        let guard = workers[Finish::Guarded.index()].projector();
        let before = transfers(guard);
        let recoveries = budget::measure(&meter, Phase::Completion, placement, || {
            guard.wide_continuations()
        })
        .unwrap();
        let after = transfers(guard);
        println!(
            "CUDA selected {} guarded_continuations={} instrumentation={:?}",
            selected.name(),
            recoveries,
            after[0].since(before[0]),
        );
        selected
    }

    pub(super) fn qualify_finish() -> (Finish, Finish) {
        crate::body::with_resident_experts(|| {
            let mut tiny = None;
            snapshots(|label, snapshot| {
                if label == "active" {
                    tiny = Some(qualify_finish_snapshot(snapshot, &items(), 4, false));
                }
            });
            let directory = FixtureDirectory::new();
            let store = Store::open(&directory.0).unwrap();
            let manifest =
                Manifest::build(nacre_model::Config::nacre(), |spec, geometry, chunk| {
                    let count = geometry.chunk_elements(chunk)?;
                    let active = spec.name.starts_with("layers.0.")
                        || spec.name.starts_with("layers.3.")
                        || matches!(
                            spec.name.as_str(),
                            "embed_tokens.weight" | "lm_head.weight" | "norm.weight"
                        );
                    if !active || chunk >= 2 {
                        return nacre_store::zero_hash(count);
                    }
                    let seed = spec.name.bytes().fold(0usize, |seed, byte| {
                        seed.wrapping_mul(31).wrapping_add(byte as usize)
                    });
                    let data = (0..count)
                        .flat_map(|cell| {
                            let value = if spec.name.ends_with("norm.weight") {
                                1.0
                            } else {
                                ((seed.wrapping_add(cell * 19).wrapping_add(chunk * 37) % 23)
                                    as f32
                                    - 11.0)
                                    / 32.0
                            };
                            value.to_le_bytes()
                        })
                        .collect::<Vec<_>>();
                    store.put_field(&data)
                })
                .unwrap();
            let hash = store.put_manifest(&manifest).unwrap();
            let manifest = store.read_manifest(hash).unwrap();
            let snapshot = Arc::new(QuantizedWeights::from_store(&store, &manifest).unwrap());
            let items = [Sequence {
                ids: vec![0, 1, (V - 1) as u32],
                first: 1,
            }];
            let launch = qualify_finish_snapshot(snapshot, &items, 1, true);
            (
                tiny.expect("CUDA finish calibration requires the active snapshot"),
                launch,
            )
        })
    }

    pub(super) fn qualify(finish: Option<Finish>, launch: Option<Finish>) {
        let setup = Instant::now();
        let device = Device::new(0).unwrap();
        let info = device.benchmark_info().unwrap();
        assert!(info.name.contains("RTX PRO 6000"), "{info:?}");
        assert_eq!(info.nvrtc_version.0, 13, "{info:?}");
        assert!(info.driver_api_version >= 13000, "{info:?}");
        let capacity = CudaProjector::device_capacity(0).unwrap();
        println!(
            "P70CX device={info:?} initialize_ns={} wide={} memory_free={} memory_total={}",
            setup.elapsed().as_nanos(),
            if cfg!(target_os = "linux") && !force_portable_wide() {
                "native"
            } else {
                "portable"
            },
            capacity.free_bytes,
            capacity.total_bytes,
        );
        drop(device);
        let input = items();
        let mut baseline = None;
        crate::body::with_resident_experts(|| {
            snapshots(|label, snapshot| {
                println!("snapshot={label} model={:02x?}", snapshot.model_hash());
                let cpu = Scorer::with_shared_quantized(snapshot.clone(), I128::default());
                let expected = reference(&cpu, &input);
                match label {
                    "active" => baseline = Some(expected.scores.clone()),
                    "patch" => assert_ne!(&expected.scores, baseline.as_ref().unwrap()),
                    _ => assert_eq!(&expected.scores, baseline.as_ref().unwrap()),
                }
                let device = if let Some(finish) = finish {
                    finish_worker(&snapshot, finish, WarmMixing::Upload)
                } else {
                    worker(&snapshot, true, WarmMixing::Upload)
                };
                checked_run(&device, &input, &expected, 4, true);
                if label == "bypass" {
                    let order = [2, 0, 1];
                    let reversed = order.map(|index| input[index].clone());
                    let reversed_expected = select(&expected, &order, reference(&cpu, &reversed));
                    let alone = &input[2..];
                    let alone_expected = select(&expected, &[2], reference(&cpu, alone));
                    checked_run(
                        &device,
                        &reversed,
                        &reversed_expected,
                        LAUNCH_TOKENS - 1,
                        true,
                    );
                    checked_run(&device, &reversed, &reversed_expected, LAUNCH_TOKENS, true);
                    checked_run(
                        &device,
                        &reversed,
                        &reversed_expected,
                        LAUNCH_TOKENS + 1,
                        true,
                    );
                    checked_run(&device, alone, &alone_expected, 1, true);
                    audit(&device, &cpu, &input[2]);
                    let sparse_boundary = [Sequence {
                        ids: (0..2054).map(|pos| (pos * 23 + pos / 4) % 97).collect(),
                        first: 2049,
                    }];
                    let sparse_expected = reference(&cpu, &sparse_boundary);
                    checked_run(
                        &device,
                        &sparse_boundary,
                        &sparse_expected,
                        LAUNCH_TOKENS,
                        true,
                    );
                    multiple_workers(
                        &snapshot,
                        [(&input, &expected), (&reversed, &reversed_expected)],
                        finish,
                    );
                    let resident = if let Some(finish) = finish {
                        finish_worker(&snapshot, finish, WarmMixing::Resident)
                    } else {
                        worker(&snapshot, true, WarmMixing::Resident)
                    };
                    compare_timings(&device, &resident, &input, &expected);
                    check_retry(&device, &cpu, &snapshot);
                    check_projection_sessions(&snapshot, &cpu, finish);
                }
            });
        });
        launch_head_tiles(launch);
        let capacity = CudaProjector::device_capacity(0).unwrap();
        println!(
            "P70CX finished memory_free={} memory_total={}",
            capacity.free_bytes, capacity.total_bytes
        );
    }
}

#[test]
#[ignore = "requires a native CUDA device"]
fn metered_forward_wait_recovery() -> Result<()> {
    use nacre_scorer::{
        QuantizedWeights,
        allowance::{
            Cancellation, Cause,
            ResourceKind::{
                DeviceBytes, DownloadBytes, DownloadCalls, HostBytes, ScratchBytes, SetupCalls,
                Submissions, UploadBytes, UploadCalls, Waits, Work,
            },
        },
        finish::Finish,
    };

    let snapshot = QuantizedWeights::new(
        &nacre_model::Weights::zero(nacre_model::Config::nacre_tiny())
            .map_err(|_| Error::Shape("tiny CUDA test fixture"))?,
    )?;
    let head = snapshot.matrix("lm_head.weight")?;
    let row = vec![nacre_scorer::A; head.columns];
    let placement = Placement::Cuda {
        ordinal: 0,
        stream: 0,
    };
    let limits = [
        DeviceBytes,
        DownloadBytes,
        DownloadCalls,
        HostBytes,
        ScratchBytes,
        SetupCalls,
        Submissions,
        UploadBytes,
        UploadCalls,
        Waits,
        Work,
    ]
    .into_iter()
    .fold(Amounts::default(), |limits, kind| {
        limits.with(kind, u128::MAX)
    });
    let meter = Meter::new(limits, Cancellation::default());
    let (control, setup) = CudaProjector::for_metered_strict_projections_with_finish(
        &snapshot,
        &meter,
        placement,
        false,
        Finish::Wide,
    )?;
    assert_eq!(control.finish_mode()?, Some(Finish::Wide));
    let setup_waits = setup.uploads as u128 / 2 + 1;
    assert_eq!(meter.usage().completed.get(Waits), setup_waits);
    drop(control);

    for recovery in [0, 1] {
        let meter = Meter::new(
            limits.with(Waits, setup_waits + 1 + recovery),
            Cancellation::default(),
        );
        let (projector, _) =
            CudaProjector::for_metered_strict_projections(&snapshot, &meter, placement, false)?;
        projector.lock_device()?.transfers.waiter().failures = 1;
        let result = projector.project(head, &row);
        if recovery == 0 {
            assert!(matches!(result, Err(Error::Resource(r))
                if r.kind == Waits && r.cause == Cause::Limit && r.available == 1));
            assert_eq!(meter.usage().attempted.get(Waits), setup_waits);
            assert_eq!(projector.lock_device()?.transfers.waiter().failures, 1);
            drop(projector);
            assert_eq!(meter.usage().attempted.get(Waits), setup_waits);
        } else {
            assert!(matches!(
                result,
                Err(Error::Projection("injected CUDA synchronization failure"))
            ));
            assert_eq!(meter.usage().failed.get(Waits), 1);
            assert!(meter.usage().quarantined.get(DeviceBytes) > 0);
            assert!(meter.usage().quarantined.get(HostBytes) > 0);
            assert!(projector.complete_attempt().is_err());
            drop(projector);
            assert_eq!(meter.usage().attempted.get(Waits), setup_waits + 2);
            assert_eq!(meter.usage().completed.get(Waits), setup_waits + 1);
        }
        assert_eq!(meter.usage().live, Amounts::default());
        assert_eq!(meter.usage().quarantined, Amounts::default());
        assert_eq!(meter.usage().held, Amounts::default());
    }
    Ok(())
}
