use nacre_scorer::{GroupProjector, ProjectionWeights, Projector, QuantizedMatrix};
use nacre_store::Geometry;

use super::*;

#[test]
fn depthwise_raw_tap_grid_accepts_review_shape() {
    let channels = 131_072 * 64;
    let tokens = 64;
    let layout = Layout::taps(tokens, channels).unwrap();
    assert!(PackedRows::supports_dimensions(channels, 1, 1));
    assert!(!PackedRows::supports_dimensions(layout.rows, 1, 1));
    assert_eq!(layout.scales(), 536_870_912);
    assert_eq!(layout.pack_blocks(1).unwrap(), 4_194_304);
    let (path, cfg) = select_launch(
        channels as u32,
        1,
        1,
        tokens as u32,
        false,
        false,
        KernelMode::Auto,
    )
    .unwrap();
    assert_eq!(path, KernelPath::Dp4a);
    assert_eq!(cfg.grid_dim, (65_536, 64, 1));
}

#[test]
#[ignore = "needs a CUDA device"]
fn depthwise_subview_clamp_tie() {
    const TEST: &str = "depthwise_subview_clamp_tie";
    if !crate::tests::cuda_device_or_skip(TEST) {
        return;
    }
    let matrix = QuantizedMatrix::new(
        "layers.0.self_attn.q_conv1d.weight",
        Geometry::linear(&[2, 4]).unwrap(),
        &[0.0, 0.0, 0.0, 0.0, 0.0, 1.5, 0.0, 0.0],
    )
    .unwrap();
    let weights = matrix.view();
    let mut subview = weights;
    subview.first_row = 1;
    subview.rows = 1;
    let projector = crate::CudaProjector::from_projections(0, [weights]).unwrap();
    assert_eq!(projector.resident_projection(subview).unwrap().first, 1);
    let inputs =
        [11_184_811, 11_184_812, -11_184_811, -11_184_812].map(|value| vec![[0, value, 0, 0]]);
    let expected = GroupProjector
        .project_depthwise_batch(subview, &inputs)
        .unwrap();
    for (output, (sign, count)) in expected.iter().zip([(1, 0), (1, 1), (-1, 0), (-1, 1)]) {
        assert_eq!(output.values, [sign * ACTIVATION_MAX]);
        assert_eq!(output.saturations, count);
    }
    assert_eq!(
        projector.project_depthwise_batch(subview, &inputs).unwrap(),
        expected
    );
    println!(r#"{{"test":"{TEST}","cases":4}}"#);
}

fn fixture_inputs(rows: usize, columns: usize, width: usize) -> Vec<Vec<i32>> {
    let mut state = 0xb4e3_bbe0u32;
    (0..rows)
        .map(|row| {
            (0..columns)
                .map(|column| {
                    let group = column / width;
                    let lane = column % width;
                    match (row + group) % 7 {
                        0 => 0,
                        // With maximum 254, these are positive and negative
                        // ties to both an even quotient and an odd quotient.
                        1 => [254, 1, -3, -5][lane % 4],
                        2 => [-254, -1, 3, 5][lane % 4],
                        3 => [-ACTIVATION_MAX, ACTIVATION_MAX, 0, -1][lane % 4],
                        4 => [128, 64, -64, 0][lane % 4],
                        _ => {
                            state ^= state << 13;
                            state ^= state >> 17;
                            state ^= state << 5;
                            (state % (2 * ACTIVATION_MAX as u32 + 1)) as i32 - ACTIVATION_MAX
                        }
                    }
                })
                .collect()
        })
        .collect()
}

fn download_packed(device: &mut Device, packed: Arc<PackedInput>) -> PackedRows {
    let layout = packed.layout;
    let staging = device
        .transfers
        .submit(
            HostStaging {
                activation_source: Some(Source::Packed(packed, None)),
                packed: Some(PackedRows {
                    codes: vec![0x8080_8080; layout.codes()],
                    scales: vec![u32::MAX; layout.scales()],
                    rows: layout.rows,
                    groups: layout.groups,
                    words: layout.words(),
                }),
                ..Default::default()
            },
            |host| {
                let Some(Source::Packed(packed, None)) = &host.activation_source else {
                    unreachable!()
                };
                let result = host.packed.as_mut().unwrap();
                device.counts.download(
                    &device.stream,
                    "CUDA activation fixture codes",
                    &packed.codes,
                    &mut result.codes,
                )?;
                device.counts.download(
                    &device.stream,
                    "CUDA activation fixture scales",
                    &packed.scales,
                    &mut result.scales,
                )
            },
        )
        .unwrap();
    staging.packed.unwrap()
}

fn matrix(name: &str, geometry: Geometry) -> QuantizedMatrix {
    let columns = geometry.shape()[1];
    let values: Vec<_> = (0..geometry.elements() as usize)
        .map(|i| match (i / columns) % 5 {
            0 => 16.0,
            1 => -16.0,
            2 => 0.0,
            3 => (i % 37) as f32 / 64.0,
            _ => (i % 59) as f32 / -128.0,
        })
        .collect();
    QuantizedMatrix::new(name, geometry, &values).unwrap()
}

fn project_upload<'a>(matrix: &'a Matrix, view: ProjectionWeights<'_>) -> Projection<'a> {
    Projection {
        matrix,
        first: 0,
        rows: view.rows,
    }
}

#[test]
fn raw_activation_validation_checks_lengths_and_domain() {
    let width = 4;
    assert!(RawInput::rows(&[&[0, 0], &[1, 2]], 2, width).is_err());
    assert!(RawInput::rows(&[&[1, 2, 3], &[0; 4]], 4, width).is_err());
    assert!(RawInput::rows(&[&[i32::MIN, 0, 0, 0]], 4, width).is_err());
    assert!(RawInput::rows(&[&[-ACTIVATION_MAX, 0, 0, ACTIVATION_MAX]], 4, width).is_ok());
    assert!(RawInput::taps(&[vec![[0; 4]; 2]], 1).is_err());
}

#[test]
fn failed_activation_pack_attempts_are_retained() {
    let mut stats = crate::StageStats::default();
    // The failed chain submitted its raw pack before the first projection failed.
    let failed = PackWork {
        launches: 1,
        ..PackWork::default()
    };
    failed.record_attempts(&mut stats);
    let failed_stats = std::mem::take(&mut stats);
    assert_eq!(failed_stats.activation_packs, 1);
    assert_eq!(failed_stats.resident_requantizations, 0);
    assert_eq!(failed_stats.activation_pack_time, Duration::ZERO);

    // The retry submits two raw packs and one resident pack.
    let retry = PackWork {
        launches: 3,
        resident: 1,
        ..PackWork::default()
    };
    retry.record(&mut stats).unwrap();
    assert_eq!(stats.activation_packs, 3);
    assert_eq!(stats.resident_requantizations, 1);
}

#[test]
#[ignore = "needs a CUDA device and NVRTC"]
fn perf_activation_pack() {
    if !crate::tests::cuda_device_or_skip("perf_activation_pack") {
        return;
    }
    let started = Instant::now();
    let mut device = Device::new(0).unwrap();
    let setup = started.elapsed();
    device.host_conversion = Some(Duration::ZERO);
    let mut pack_records = Vec::new();
    // Include partial word and subgroup cases as well as all three model widths.
    for width in [4, 16, 64, 1, 5, 23, 63] {
        let columns = width * 19;
        let rows = fixture_inputs(33, columns, width);
        let inputs: Vec<_> = rows.iter().map(Vec::as_slice).collect();
        let started = Instant::now();
        let cpu = PackedRows::inputs(&inputs, columns, width).unwrap();
        let cpu_seconds = started.elapsed().as_secs_f64();
        let before = device.transfer_counts();
        let started = Instant::now();
        let raw = RawInput::rows(&inputs, columns, width).unwrap();
        let host_staging_seconds = started.elapsed().as_secs_f64();
        let started = Instant::now();
        let packed = device.prepare_activations(raw).unwrap();
        let synchronized_seconds = started.elapsed().as_secs_f64();
        let stats = device.take_pack_stats();
        assert_eq!(stats.activation_packs, 1);
        let actual = download_packed(&mut device, packed);
        let transfers = device.transfer_counts().since(before);
        assert_eq!(transfers.upload_bytes, 33 * columns * 4);
        assert_eq!(
            transfers.download_bytes,
            4 * (cpu.codes.len() + cpu.scales.len())
        );
        assert_eq!(actual.codes, cpu.codes, "codes at width {width}");
        assert_eq!(actual.scales, cpu.scales, "maxima at width {width}");
        pack_records.push(format!(
            r#"{{"width":{width},"groups":{},"cpu_seconds":{cpu_seconds},"host_staging_seconds":{host_staging_seconds},"synchronized_seconds":{synchronized_seconds},"device_seconds":{},"host_to_device_bytes":{},"verification_readback_bytes":{}}}"#,
            actual.scales.len(), stats.activation_pack_time.as_secs_f64(), transfers.upload_bytes, transfers.download_bytes,
        ));
    }

    // A logical row crosses three physical segments. Use a ragged row
    // subrange spanning two storage bands, and a g16 consumer of its g64 output.
    let first = matrix("tiled.weight", Geometry::tiled_columns(2, 768).unwrap());
    let mut first_view = first.view();
    first_view.first_row = 251;
    first_view.rows = 16;
    assert_eq!(first_view.row_segments(0).unwrap().count(), 3);
    let second = matrix(
        "chain.down_proj.weight",
        Geometry::linear(&[7, 16]).unwrap(),
    );
    let second_view = second.view();
    let other = matrix(
        "other.down_proj.weight",
        Geometry::linear(&[13, 768]).unwrap(),
    );
    let other_view = other.view();
    let mut rows = fixture_inputs(9, 768, 64);
    rows[0].fill(ACTIVATION_MAX);
    rows[1].fill(0);
    let inputs: Vec<_> = rows.iter().map(Vec::as_slice).collect();
    let started = Instant::now();
    let expected_first = GroupProjector.project_batch(first_view, &inputs).unwrap();
    let expected_chain: Vec<_> = expected_first
        .iter()
        .map(|output| GroupProjector.project(second_view, &output.values).unwrap())
        .collect();
    let expected_other = GroupProjector.project_batch(other_view, &inputs).unwrap();
    assert!(expected_first.iter().any(|output| output.saturations > 0));
    let cpu_seconds = started.elapsed().as_secs_f64();
    let first = device
        .upload(PackedRows::weights(first_view).unwrap(), false)
        .unwrap();
    let second = device
        .upload(PackedRows::weights(second_view).unwrap(), false)
        .unwrap();
    let other = device
        .upload(PackedRows::weights(other_view).unwrap(), false)
        .unwrap();
    let first = project_upload(&first, first_view);
    let second = project_upload(&second, second_view);
    let other = project_upload(&other, other_view);
    let paths = [
        Path {
            first,
            width: 64,
            next: Some((second, 16)),
        },
        Path {
            first: other,
            width: 16,
            next: None,
        },
        Path {
            first,
            width: 64,
            next: None,
        },
    ];
    let raw = || Source::Raw(RawInput::rows(&inputs, 768, 64).unwrap());
    device.fail_after_next_launch();
    let before = device.transfer_counts();
    let Err(error) = device.project_activations(&paths[..1], raw(), inputs.len(), false) else {
        panic!("the injected post-launch failure must return an error");
    };
    assert_eq!(error.error, Error::Projection("CUDA post-launch failure"));
    let failed_stats = device.take_pack_stats();
    let failed_transfers = device.transfer_counts().since(before);
    assert_eq!(failed_stats.activation_packs, 1);
    assert_eq!(failed_stats.resident_requantizations, 0);
    assert_eq!(failed_stats.projection_kernel_launches, 1);
    assert_eq!(
        failed_transfers,
        TransferCounts {
            uploads: 1,
            upload_bytes: 9 * 768 * 4,
            ..TransferCounts::default()
        }
    );
    let before = device.transfer_counts();
    let started = Instant::now();
    let outputs = device
        .project_activations(&paths, raw(), inputs.len(), false)
        .unwrap();
    let chain_seconds = started.elapsed().as_secs_f64();
    let stats = device.take_pack_stats();
    let transfers = device.transfer_counts().since(before);
    assert_eq!(stats.activation_packs, 3);
    assert_eq!(stats.resident_requantizations, 1);
    assert_eq!(stats.projection_kernel_launches, 4);
    assert_eq!(
        transfers,
        TransferCounts {
            uploads: 1,
            upload_bytes: 9 * 768 * 4,
            downloads: 3,
            download_bytes: 9 * (5 * (7 + 13 + 16) + 4),
        }
    );
    for (token, ((chain, other), direct)) in outputs[0]
        .iter()
        .zip(&outputs[1])
        .zip(&outputs[2])
        .enumerate()
    {
        assert_eq!(chain.output, expected_chain[token]);
        assert_eq!(
            chain.intermediate_saturations,
            expected_first[token].saturations
        );
        assert_eq!(direct.output, expected_first[token]);
        assert_eq!(other.output, expected_other[token]);
    }

    let packed = device
        .prepare_activations(RawInput::rows(&inputs, 768, 64).unwrap())
        .unwrap();
    let tiled_input = download_packed(&mut device, packed.clone());
    let tiled_reference = PackedRows::inputs(&inputs, 768, 64).unwrap();
    assert_eq!(tiled_input.codes, tiled_reference.codes);
    assert_eq!(tiled_input.scales, tiled_reference.scales);
    device.take_pack_stats();
    let rows = [8, 0, 3, 0];
    let before = device.transfer_counts();
    let started = Instant::now();
    let outputs = device
        .project_activations(
            &paths[2..],
            Source::Packed(packed, Some(rows.to_vec())),
            rows.len(),
            false,
        )
        .unwrap();
    let gather_seconds = started.elapsed().as_secs_f64();
    let gathered = device.transfer_counts().since(before);
    let gather_stats = device.take_pack_stats();
    assert_eq!(gather_stats.activation_packs, 0);
    assert_eq!(gather_stats.activation_gathers, 1);
    assert_eq!(gathered.upload_bytes, rows.len() * size_of::<u32>());
    assert_eq!(gathered.download_bytes, rows.len() * first.rows * 5);
    for (result, row) in outputs[0].iter().zip(rows) {
        assert_eq!(result.output, expected_first[row as usize]);
    }

    println!(
        r#"{{"test":"perf_activation_pack","initialize_seconds":{},"pack":[{}],"shared_chain":{{"cpu_seconds":{},"synchronized_seconds":{},"pack_device_seconds":{},"activation_packs":{},"resident_requantizations":{},"host_to_device_bytes":{},"device_to_host_bytes":{}}},"gather":{{"synchronized_seconds":{},"host_to_device_bytes":{},"device_to_host_bytes":{}}}}}"#,
        setup.as_secs_f64(),
        pack_records.join(","),
        cpu_seconds,
        chain_seconds,
        stats.activation_pack_time.as_secs_f64(),
        stats.activation_packs,
        stats.resident_requantizations,
        transfers.upload_bytes,
        transfers.download_bytes,
        gather_seconds,
        gathered.upload_bytes,
        gathered.download_bytes,
    );
}
