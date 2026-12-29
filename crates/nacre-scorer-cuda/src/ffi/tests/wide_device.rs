use nacre_scorer::{QuantizedWeights, Scorer, Sequence};

use super::{wide::FORCE_PORTABLE_WIDE, *};
use crate::{BODY_KERNEL_NAMES, StageStats, WarmMixing};

fn with_wide<T>(portable: bool, run: impl FnOnce() -> T) -> T {
    struct Restore(Option<bool>);
    impl Drop for Restore {
        fn drop(&mut self) {
            FORCE_PORTABLE_WIDE.set(self.0);
        }
    }

    let _restore = Restore(FORCE_PORTABLE_WIDE.replace(Some(portable)));
    run()
}

#[test]
#[ignore = "requires Linux NVRTC and an SM80 or later CUDA device"]
fn native_and_portable_projection_match() {
    assert!(
        device_available(0).expect("CUDA driver"),
        "CUDA device required"
    );
    let mut native = with_wide(false, || Device::new(0)).unwrap();
    let mut portable = with_wide(true, || Device::new(0)).unwrap();
    assert!(native.mma.is_some(), "SM80 or later required");

    let mut paths = Vec::new();
    let mut clamps = 0;
    for (width, columns) in [(16, 528), (32, 32), (64, 576)] {
        let matrix = varied_matrix(35, columns, width);
        let mut view = matrix.view();
        let inputs = varied_inputs(65, columns, width);
        let refs: Vec<_> = inputs.iter().map(Vec::as_slice).collect();
        let n = native
            .upload(PackedRows::weights(view).unwrap(), true)
            .unwrap();
        let p = portable
            .upload(PackedRows::weights(view).unwrap(), true)
            .unwrap();
        view.first_row = 1;
        view.rows -= 1;
        for tokens in [8, 65] {
            let refs = &refs[..tokens];
            let expected = GroupProjector.project_batch(view, refs).unwrap();
            let mut modes = vec![
                KernelMode::Auto,
                KernelMode::Warm,
                KernelMode::Baseline,
                KernelMode::Dp4a,
                KernelMode::G04p,
                KernelMode::G05p,
            ];
            if width == 16 {
                modes.extend([KernelMode::Mma16, KernelMode::PackedMma16Direct]);
            }
            for warps in [1, 2, 4, 8] {
                modes.push(KernelMode::SharedMma { warps });
                if width == 16 {
                    modes.extend([
                        KernelMode::PackedMma16 { warps },
                        KernelMode::PackedMma16Weights { warps },
                    ]);
                }
            }
            for mode in modes {
                let launch = |device: &mut Device, matrix| {
                    let before = device.transfer_counts();
                    let mut timing = LaunchTiming::default();
                    let output = device
                        .project_with_policy(
                            matrix,
                            1,
                            view.rows,
                            PackedRows::inputs(refs, columns, width).unwrap(),
                            LaunchPolicy { limit: 512, mode },
                            Some(&mut timing),
                        )
                        .unwrap();
                    (output, timing, device.transfer_counts().since(before))
                };
                let (n_out, n_time, n_counts) = launch(&mut native, &n);
                let (p_out, p_time, p_counts) = launch(&mut portable, &p);
                let case = format!("width={width}, tokens={tokens}, mode={mode:?}");
                assert_eq!(n_out, expected, "{case}");
                assert_eq!(p_out, n_out, "{case}");
                assert_eq!(n_counts, p_counts, "{case}");
                assert!(n_counts.uploads > 0 && n_counts.downloads > 0, "{case}");
                assert_eq!(n_time.kernel_path, p_time.kernel_path, "{case}");
                paths.push(n_time.kernel_path);
                let count = n_out.iter().map(|row| row.saturations).sum::<u64>();
                clamps += count;
                println!(
                    "{case}, path={:?}, clamps={count}, CUDA kernel native={:?} portable={:?}",
                    n_time.kernel_path, n_time.kernel, p_time.kernel
                );
            }
        }
    }
    assert!(clamps > 0);
    for path in [
        KernelPath::Dp4a,
        KernelPath::Mma,
        KernelPath::Mma16,
        KernelPath::MmaShared,
        KernelPath::Mma64Scaled,
        KernelPath::Mma64DirectScaled,
        KernelPath::Mma16Packed,
        KernelPath::Mma16PackedWeights,
        KernelPath::Mma16PackedDirect,
    ] {
        assert!(paths.contains(&path), "missing {path:?}");
    }
    drop((native, portable));

    // The seeded fixture checks raw limbs, clamps and the boundary class
    // for the three carry outcomes in each representation.
    with_wide(false, packed16_seeded_high_and_carry_match_i128);
    with_wide(true, packed16_seeded_high_and_carry_match_i128);
}

fn stage_counts(s: StageStats) -> ([usize; 18], [usize; crate::SPARSE_KERNEL_NAMES.len()]) {
    (
        [
            s.device_calls,
            s.failed_device_calls,
            s.fallbacks,
            s.rejected_fallbacks,
            s.upload_bytes,
            s.download_bytes,
            s.uploads,
            s.downloads,
            s.submission_waits,
            s.body_kernel_launches,
            s.head_tile_batches,
            s.body_allocations,
            s.body_allocation_bytes,
            s.body_buffer_reuses,
            s.activation_packs,
            s.fused_activation_packs,
            s.resident_requantizations,
            s.activation_gathers,
        ],
        s.sparse_kernel_launches,
    )
}

#[test]
#[ignore = "requires Linux NVRTC and an SM80 or later CUDA device"]
fn native_and_portable_warm_body_match() {
    assert!(
        device_available(0).expect("CUDA driver"),
        "CUDA device required"
    );
    let weights = patterned_warm_weights();
    let snapshot = Arc::new(QuantizedWeights::new(&weights).unwrap());
    let cpu = Scorer::with_shared_quantized(snapshot.clone(), GroupProjector);
    // The tiny profile has both KDA and sparse attention. Each sequence
    // crosses pooling boundaries and includes multiple scored targets. The
    // last one closes more pools than one row can select, which is what
    // launches the selection kernel.
    let long =
        (nacre_scorer::sparse::POOL_SIZE * (nacre_scorer::sparse::SELECTED_POOLS + 2)) as u32;
    let items = [
        Sequence {
            ids: (0..21).map(|pos| (pos * 17 + 3) % 97).collect(),
            first: 7,
        },
        Sequence {
            ids: (0..17).map(|pos| (pos * 19 + 8) % 97).collect(),
            first: 5,
        },
        Sequence {
            ids: (0..=long).map(|pos| (pos * 23 + 5) % 97).collect(),
            first: long - 6,
        },
    ];
    let oracle = cpu.score_prefill(&items, 16).unwrap();
    for mixing in [WarmMixing::Upload, WarmMixing::Resident] {
        let run = |portable| {
            let (mut workers, preparation) = with_wide(portable, || {
                CudaProjector::for_warm_workers_with_mixing(&snapshot, 0, 1, true, true, mixing)
            })
            .unwrap();
            let gpu = Scorer::with_shared_quantized(snapshot.clone(), workers.pop().unwrap());
            assert!(gpu.projector().lock_device().unwrap().mma.is_some());
            let start = Instant::now();
            let (scores, counters) = gpu.score_prefill_profiled(&items, 16).unwrap();
            let wall = start.elapsed();
            let stats = gpu.projector().take_warm_stats().unwrap();
            (scores, counters, stats, wall, preparation.transfers)
        };
        let (n_out, n_counters, n, n_wall, n_setup) = run(false);
        let (p_out, p_counters, p, p_wall, p_setup) = run(true);
        assert_eq!(n_out, oracle);
        assert_eq!(p_out, n_out);
        assert_eq!(n_setup, p_setup);
        assert_eq!(n_counters.fallbacks, Default::default());
        assert_eq!(p_counters.fallbacks, n_counters.fallbacks);
        assert_eq!(p_counters.layers.len(), n_counters.layers.len());
        for (native, portable) in n_counters.layers.iter().zip(p_counters.layers) {
            assert_eq!(native.routes, portable.routes);
        }
        assert!(n.mixing.body_kernel_launches > 0);
        assert!(n.norms.body_kernel_launches > 0);
        assert!(n.recurrent_state.device_calls > 0);
        assert!(
            n.sparse_attention
                .sparse_kernel_launches
                .iter()
                .all(|&count| count > 0)
        );
        for (name, native, portable) in [
            ("mixing", n.mixing, p.mixing),
            ("norms", n.norms, p.norms),
            ("attention", n.attention, p.attention),
            ("sparse", n.sparse_attention, p.sparse_attention),
            ("KDA", n.recurrent_state, p.recurrent_state),
            ("depthwise", n.depthwise, p.depthwise),
            ("feed forward", n.feed_forward, p.feed_forward),
            ("head", n.head_loss, p.head_loss),
            ("other", n.other, p.other),
        ] {
            assert_eq!(
                stage_counts(native),
                stage_counts(portable),
                "{mixing:?} {name}"
            );
            assert_eq!(native.failed_device_calls, 0, "{mixing:?} {name}");
        }
        for (name, native, portable) in [
            (
                "KDA initialization",
                n.kda_traffic.initialization_bytes,
                p.kda_traffic.initialization_bytes,
            ),
            (
                "KDA state reads",
                n.kda_traffic.state_read_bytes,
                p.kda_traffic.state_read_bytes,
            ),
            (
                "KDA state writes",
                n.kda_traffic.state_write_bytes,
                p.kda_traffic.state_write_bytes,
            ),
        ] {
            assert_eq!(native, portable, "{mixing:?} {name}");
        }
        assert_eq!(n.scratch_bytes, p.scratch_bytes);
        println!("{mixing:?} warm prefill native={n_wall:?} portable={p_wall:?}");
        println!(
            "{mixing:?} KDA kernel native={:?} portable={:?}",
            n.kda_traffic.kernel_time, p.kda_traffic.kernel_time
        );
        for ((name, native), portable) in BODY_KERNEL_NAMES
            .iter()
            .zip(n.body_kernel_times)
            .zip(p.body_kernel_times)
        {
            println!("{mixing:?} {name} CUDA kernel native={native:?} portable={portable:?}");
        }
    }
}
