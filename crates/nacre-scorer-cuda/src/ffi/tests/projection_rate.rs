use super::*;
use cudarc::driver::sys::CUdevice_attribute_enum::CU_DEVICE_ATTRIBUTE_MULTIPROCESSOR_COUNT;

fn measure_peak(device: &Device) -> f64 {
    let stream = &device.stream;
    let context = stream.context();
    let (major, minor) = context.compute_capability().unwrap();
    let source = cuda_source_with_test(PROJECTION_RATE_TEST);
    let module = context
        .load_module(compile_source(&source, major, minor).unwrap())
        .unwrap();
    let kernel = module.load_function("measure_integer_mma").unwrap();
    let sms = context
        .attribute(CU_DEVICE_ATTRIBUTE_MULTIPROCESSOR_COUNT)
        .unwrap() as u32;
    let iterations = 1024u32;
    let timing = CopyInterval::new(stream).unwrap();
    let mut peak: f64 = 0.0;
    for warps in [4, 8] {
        let threads = warps * 32;
        let active = kernel
            .occupancy_max_active_blocks_per_multiprocessor(threads, 0, None)
            .unwrap();
        let blocks = sms * active * 4;
        let mut output = stream
            .alloc_zeros::<i32>((blocks * threads) as usize)
            .unwrap();
        let config = LaunchConfig {
            grid_dim: (blocks, 1, 1),
            block_dim: (threads, 1, 1),
            shared_mem_bytes: 0,
        };
        let mut sample = [Duration::ZERO; 3];
        for result in std::iter::once(None).chain(sample.iter_mut().map(Some)) {
            timing.start.record(stream).unwrap();
            let mut args = stream.launch_builder(&kernel);
            args.arg(&mut output).arg(&iterations);
            // SAFETY: The buffer has one i32 for every thread in the grid.
            unsafe { args.launch(config) }.unwrap();
            timing.end.record(stream).unwrap();
            stream.synchronize().unwrap();
            if let Some(result) = result {
                *result = event_duration(&timing.start, &timing.end).unwrap();
            }
        }
        sample.sort_unstable();
        let macs = u64::from(blocks) * u64::from(warps) * u64::from(iterations) * 8 * 16 * 8 * 32;
        peak = peak.max(macs as f64 / sample[1].as_secs_f64());
    }
    assert!(peak.is_finite() && peak > 0.0);
    peak
}

#[test]
#[ignore = "requires a CUDA device and NVRTC"]
fn projection_integer_mac_rate() {
    const TEST: &str = "projection_integer_mac_rate";
    if !crate::tests::cuda_device_or_skip(TEST) {
        return;
    }
    let mut device = Device::new(0).unwrap();
    if device.mma.is_none() {
        println!(r#"{{"test":"{TEST}","skipped":"no_integer_mma"}}"#);
        return;
    }
    let peak = measure_peak(&device);
    // Launch body matrices. A routed expert consumes its bucket, while
    // dense, shared and KDA projections consume the whole 64-row slab.
    for (shape, rows, columns, group, batches) in [
        ("dense_up", 1536, 512, 64, &[64][..]),
        ("dense_down", 512, 1536, 16, &[64][..]),
        ("routed_up", 512, 512, 64, &[1, 8, 16, 32][..]),
        ("routed_down", 512, 512, 16, &[1, 8, 16, 32][..]),
        ("shared_up", 512, 512, 64, &[64][..]),
        ("shared_down", 512, 512, 16, &[64][..]),
        ("kda_qkv", 512, 512, 64, &[64][..]),
        ("kda_gate", 64, 512, 64, &[64][..]),
    ] {
        let matrix = varied_matrix(rows, columns, group);
        let view = matrix.view();
        let resident = device
            .upload(PackedRows::weights(view).unwrap(), false)
            .unwrap();
        let inputs = varied_inputs(*batches.last().unwrap(), columns, group);
        let refs: Vec<_> = inputs.iter().map(Vec::as_slice).collect();
        for &batch in batches {
            let refs = &refs[..batch];
            let expected = GroupProjector.project_batch(view, refs).unwrap();
            let macs = rows * columns * batch;
            for mode in [KernelMode::Auto, KernelMode::Warm] {
                let mut sample = [Duration::ZERO; 3];
                let mut path = KernelPath::default();
                for result in std::iter::once(None).chain(sample.iter_mut().map(Some)) {
                    let mut timing = LaunchTiming::default();
                    let output = device
                        .project_with_policy(
                            &resident,
                            0,
                            rows,
                            PackedRows::inputs(refs, columns, group).unwrap(),
                            LaunchPolicy { limit: batch, mode },
                            Some(&mut timing),
                        )
                        .unwrap();
                    assert_eq!(output, expected, "{shape}, {batch} rows, {mode:?}");
                    path = timing.kernel_path;
                    if let Some(result) = result {
                        *result = timing.kernel;
                    }
                }
                sample.sort_unstable();
                let seconds = sample[1].as_secs_f64();
                let rate = macs as f64 / seconds;
                println!(
                    concat!(
                        r#"{{"test":"{test}","shape":"{shape}","mode":"{mode:?}","kernel":"{path:?}","#,
                        r#""rows":{rows},"columns":{columns},"group_width":{group},"batch":{batch},"#,
                        r#""integer_macs":{macs},"kernel_seconds":{seconds},"integer_macs_per_second":{rate},"#,
                        r#""measured_peak_macs_per_second":{peak},"fraction_of_measured_peak":{fraction}}}"#
                    ),
                    test = TEST,
                    shape = shape,
                    mode = mode,
                    path = path,
                    rows = rows,
                    columns = columns,
                    group = group,
                    batch = batch,
                    macs = macs,
                    seconds = seconds,
                    rate = rate,
                    peak = peak,
                    fraction = rate / peak,
                );
            }
        }
    }
}
