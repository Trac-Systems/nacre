use nacre_scorer::{
    A, M, P, SaturationCounter, ceilroot, kda, mixing,
    nonlinear::{LN2, exp, layer_norm, rms_fixed, sig, sig_a, silu, softmax, unit},
    rn, routing,
};

use super::*;

mod convolution;
pub(super) mod recurrence;

pub(super) fn device(name: &str) -> Option<Device> {
    if !device_available(0).expect("CUDA device detection") {
        println!(
            "\n{}",
            format_args!(r#"{{"test":"{name}","skipped":"no_cuda_device"}}"#)
        );
        return None;
    }
    let mut device = Device::new(0).unwrap();
    device.prepare_head_table().unwrap();
    device.host_conversion = Some(Duration::ZERO);
    Some(device)
}

fn report(device: &mut Device, name: &str, started: Instant, before: TransferCounts) {
    let transfers = device.transfer_counts().since(before);
    let elapsed = started.elapsed();
    let [
        norms,
        gates,
        activation,
        mixing,
        packing,
        projection,
        depthwise,
        recurrent,
        ..,
    ] = device.take_body_kernel_times();
    println!(
        concat!(
            r#"{{"test":"{}","status":"passed","host_elapsed_seconds":{},"#,
            r#""host_to_device_bytes":{},"device_to_host_bytes":{},"kernel_seconds":"#,
            r#"{{"norms":{},"gates":{},"activations":{},"stream_mixing":{},"packing":{},"projection":{},"depthwise":{},"recurrent_state":{}}}}}"#,
        ),
        name,
        elapsed.as_secs_f64(),
        transfers.upload_bytes,
        transfers.download_bytes,
        norms.as_secs_f64(),
        gates.as_secs_f64(),
        activation.as_secs_f64(),
        mixing.as_secs_f64(),
        packing.as_secs_f64(),
        projection.as_secs_f64(),
        depthwise.as_secs_f64(),
        recurrent.as_secs_f64(),
    );
}

fn probe(device: &mut Device) {
    let square = u128::from(u64::MAX).pow(2);
    let roots = [
        0,
        1,
        2,
        3,
        4,
        4294,
        4295,
        4296,
        42949,
        42950,
        42951,
        (1 << 64) - 1,
        1 << 64,
        (1 << 64) + 1,
        square - 1,
        square,
        square + 1,
        u128::MAX,
    ];
    let exp_input = [
        -32 * P - 1,
        -32 * P,
        -32 * P + 1,
        -23 * P - 1,
        -23 * P + 1,
        -((LN2 as i64) / 1024) - 1,
        -((LN2 as i64) / 1024),
        -((LN2 as i64) / 1024) + 1,
        -16385,
        -16383,
        -1,
        0,
        1,
        16383,
        16385,
        16 * P - 1,
        16 * P,
    ];
    let sig_input = [
        i64::MIN,
        -32 * P - 1,
        -32 * P,
        -P - 1,
        -P + 1,
        -1,
        0,
        1,
        P - 1,
        P + 1,
        32 * P,
        32 * P + 1,
        i64::MAX,
    ];
    let activation = [
        -M,
        -32 * A - 1,
        -32 * A,
        -23 * A + 1,
        -4 * A - 1,
        -A,
        -1,
        0,
        1,
        A,
        4 * A + 1,
        23 * A - 1,
        32 * A,
        32 * A + 1,
        M,
    ];
    let args = (0..roots.len())
        .map(|j| {
            (
                roots[j],
                exp_input[j % exp_input.len()],
                sig_input[j % sig_input.len()],
                activation[j % activation.len()],
            )
        })
        .collect::<Vec<_>>();
    let (_, mut host) = device
        .body(1, |body| {
            let input = body.upload_wide(
                args.iter()
                    .flat_map(|&(root, ex, sig, a)| {
                        [root as i64, (root >> 64) as i64, ex, sig, i64::from(a)]
                    })
                    .collect(),
            )?;
            let mut output = body.stream.alloc_zeros(input.len())?;
            let rows = args.len() as u32;
            let mut launch = body.stream.launch_builder(&body.kernels.probe);
            launch
                .arg(&input)
                .arg(&body.tables.exponential)
                .arg(&body.tables.sigmoids)
                .arg(&mut output)
                .arg(&rows);
            body.launch(
                launch,
                grid(args.len().div_ceil(BLOCK as usize), BLOCK)?,
                BodyKernel::Gates,
            )?;
            body.download_wide(&output)
        })
        .unwrap();
    let words = host.wide.pop().unwrap();
    for (&(root, ex, sig_x, a), result) in args.iter().zip(words.as_chunks::<5>().0) {
        let root = ceilroot(root);
        assert_eq!(
            *result,
            [
                root as i64,
                (root >> 64) as i64,
                exp(ex).unwrap(),
                i64::from(sig(sig_x).unwrap()),
                i64::from(sig_a(a).unwrap())
            ]
        );
    }
}

fn norm_and_activations(device: &mut Device) {
    let x = [
        [0; 8],
        [M, -M, 1, -1, 2, -2, 0, A],
        [M, M - 1, M - 2, M - 3, M - 4, M - 5, M - 6, M - 7],
        [
            -10 * A - 1,
            -10 * A,
            -10 * A + 1,
            -1,
            0,
            10 * A - 1,
            10 * A,
            10 * A + 1,
        ],
    ];
    let gain = [M, -M, A, -A, 0, 1, -1, 2];
    let bias = [M, -M, 1, -1, M, -M, 0, 0];
    let up = [[
        M,
        -M,
        -10 * A - 1,
        10 * A + 1,
        A,
        -A,
        10 * A - 1,
        -10 * A + 1,
    ]; 4];
    let (_, host) = device
        .body(x.len(), |body| {
            let input = body.rows(&x, 8)?;
            let prefix = body.upload(gain[..5].to_vec())?;
            let gain = body.upload(gain.to_vec())?;
            let bias = body.upload(bias.to_vec())?;
            let up = body.rows(&up, 8)?;
            let rms = body.norm(
                &input,
                Norm::Rms {
                    gain: Some(&prefix),
                    divisor: 3,
                },
            )?;
            let centered = body.norm(
                &input,
                Norm::Centered {
                    gain: &gain,
                    bias: &bias,
                    width: 4,
                },
            )?;
            let silu = body.activate(&input, None)?;
            let clipped = body.activate(&input, Some(&up))?;
            for row in [rms, centered, silu, clipped] {
                body.download(&row)?;
            }
            Ok(())
        })
        .unwrap();
    for (i, row) in x.iter().enumerate() {
        let mut sat = SaturationCounter::default();
        assert_eq!(
            host.values[0].as_chunks::<5>().0[i].as_slice(),
            rms_fixed(row, Some(&gain[..5]), 3, &mut sat).unwrap()
        );
        let centered = row
            .as_chunks::<4>()
            .0
            .iter()
            .zip(gain.as_chunks::<4>().0)
            .zip(bias.as_chunks::<4>().0)
            .flat_map(|((row, gain), bias)| layer_norm(row, gain, bias, &mut sat).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(host.values[1].as_chunks::<8>().0[i].as_slice(), centered);
        let activated = row
            .iter()
            .map(|&x| silu(x, &mut sat).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(host.values[2].as_chunks::<8>().0[i].as_slice(), activated);
        assert_eq!(
            host.values[3].as_chunks::<8>().0[i].as_slice(),
            routing::swiglu(row, &up[i], &mut sat).unwrap()
        );
        assert_eq!(u128::from(host.counts[i]), sat.count());
    }

    // Above the u64 sum bound and with a fixed divisor much smaller than the input.
    let x = [vec![M; 65_540]];
    let (_, host) = device
        .body(1, |body| {
            let input = body.rows(&x, x[0].len())?;
            let gain = body.upload(vec![M, -M, 1])?;
            let result = body.norm(
                &input,
                Norm::Rms {
                    gain: Some(&gain),
                    divisor: 1,
                },
            )?;
            body.download(&result)
        })
        .unwrap();
    assert_eq!(
        host.values[0],
        rms_fixed(
            &x[0],
            Some(&[M, -M, 1]),
            1,
            &mut SaturationCounter::default()
        )
        .unwrap()
    );
}

fn recurrent_inputs(device: &mut Device) {
    let width = 8;
    let rows = [
        [0; 16],
        [
            1,
            -1,
            2,
            -2,
            -A,
            A,
            0,
            A - 1,
            M,
            -M,
            16 * A,
            -16 * A,
            2,
            -3,
            0,
            1,
        ],
    ];
    let a_log = [-16 * A, 16 * A];
    let beta = [[-M, M], [-1, 1]];
    let bias = [1, 0, -A, A, 1, -1, 0, 0, M, -M, 123, 123, 0, -1, 0, 0];
    let inverse = nacre_scorer::nonlinear::inverse_root(width).unwrap();
    let (_, host) = device
        .body(rows.len(), |body| {
            let q = body.rows(&rows, 16)?;
            let k = body.rows(&[rows[1], rows[0]], 16)?;
            let beta = body.rows(&beta, 2)?;
            let bias = body.upload(bias.to_vec())?;
            let a_log = body.upload(a_log.to_vec())?;
            let norm = body.kda_norm(&q, &k, width, inverse)?;
            let gates = body.kda_gates(&q, &beta, &bias, &a_log)?;
            body.download_wide(&norm)?;
            body.download_wide(&gates)
        })
        .unwrap();
    let cells = 32;
    let (query, key) = host.wide[0].split_at(cells);
    let (decay, actual_beta) = host.wide[1].split_at(cells);
    for (i, row) in rows.iter().enumerate() {
        let mut saturation = SaturationCounter::default();
        for head in 0..2 {
            let at = i * 2 + head;
            let range = head * width..(head + 1) * width;
            let x = &row[range.clone()];
            let k = &rows[1 - i][range.clone()];
            assert_eq!(key.chunks_exact(width).nth(at).unwrap(), unit(k).unwrap());
            let normalized = kda::normalize(x, k).unwrap();
            assert_eq!(query.chunks_exact(width).nth(at).unwrap(), normalized.query);
            let f = x
                .iter()
                .zip(&bias[range])
                .map(|(&x, &b)| saturation.sat(i128::from(x) + i128::from(b)).unwrap())
                .collect::<Vec<_>>();
            assert_eq!(
                decay.chunks_exact(width).nth(at).unwrap(),
                kda::decays(a_log[head], &f).unwrap()
            );
            assert_eq!(actual_beta[at], i64::from(sig_a(beta[i][head]).unwrap()));
        }
        assert_eq!(u128::from(host.counts[i]), saturation.count());
    }
}

fn selected_packing(device: &mut Device) {
    // Includes non-word-aligned groups, a repeated source row, zero scales,
    // a signed tie, and a final partially occupied block.
    for width in [1, 4, 5, 16, 33, 64] {
        let input = [
            vec![0; width * 3],
            (0..width * 3).map(|j| [2, -1, 1, -2][j % 4]).collect(),
            (0..width * 3)
                .map(|j| [M, -M + 1, A, -A, 0][j % 5])
                .collect(),
        ];
        let selection = [2u32, 0, 2, 1, 0];
        let expected = PackedRows::inputs(
            &selection.map(|index| input[index as usize].as_slice()),
            width * 3,
            width,
        )
        .unwrap();
        let (_, host) = device
            .body(input.len(), |body| {
                let input = body.rows(&input, width * 3)?;
                let mut selected = body.stream.alloc_zeros(selection.len())?;
                body.host.upload_u32.push(selection.to_vec());
                body.stats.upload(
                    body.stream,
                    "CUDA packing fixture indices",
                    body.host.upload_u32.last().unwrap(),
                    &mut selected,
                )?;
                let mut codes = body.stream.alloc_zeros(expected.codes.len())?;
                let mut scales = body.stream.alloc_zeros(expected.scales.len())?;
                let layout = activation::Layout::new(selection.len(), input.width, width)?;
                body.activation.pack_into(
                    body.stream,
                    (&input.values, Some(selected.slice(..))),
                    (codes.slice_mut(..), scales.slice_mut(..)),
                    layout,
                    body.packing,
                    false,
                )?;
                for result in [codes, scales] {
                    body.host.packed_probe.push(vec![u32::MAX; result.len()]);
                    body.stats.download(
                        body.stream,
                        "CUDA packing fixture words",
                        &result,
                        body.host.packed_probe.last_mut().unwrap(),
                    )?;
                }
                Ok(())
            })
            .unwrap();
        assert_eq!(host.packed_probe[0], expected.codes);
        assert_eq!(host.packed_probe[1], expected.scales);
    }
}

fn resident_recurrence(device: &mut Device) {
    let width = 8;
    let mut device_state = RecurrentState::new(2, 1, width).unwrap();
    let mut oracle = [
        kda::HeadState::new(width).unwrap(),
        kda::HeadState::new(width).unwrap(),
    ];
    for (slab, owners) in [[0, 1, 1].as_slice(), [0, 1].as_slice()]
        .into_iter()
        .enumerate()
    {
        let rows = owners.len();
        let runs = [
            kda::Run {
                sequence: 0,
                rows: 0..1,
            },
            kda::Run {
                sequence: 1,
                rows: 1..rows,
            },
        ];
        let table = device_state.run_table(&runs, rows).unwrap();
        let values = (0..rows)
            .map(|row| {
                [
                    M,
                    -M,
                    1,
                    -1,
                    (row as i32 - 1) * A,
                    (slab as i32 + 1) * A,
                    0,
                    23 * A + 1,
                ]
            })
            .collect::<Vec<_>>();
        let beta = (0..rows).map(|row| [row as i32 - 1]).collect::<Vec<_>>();
        let host = device
            .body_recurrent(rows, runs.len(), &mut device_state, |body| {
                let x = body.rows(&values, width)?;
                let beta = body.rows(&beta, 1)?;
                let bias = body.upload(vec![0; width])?;
                let a_log = body.upload(vec![0])?;
                let table = body.upload_runs(table)?;
                let inverse = nacre_scorer::nonlinear::inverse_root(width)?;
                let normalized = body.kda_norm(&x, &x, width, inverse)?;
                let gates = body.kda_gates(&x, &beta, &bias, &a_log)?;
                let reads = body.recurrent(&table, &normalized, &gates, &x, width)?;
                body.download(&reads)
            })
            .unwrap()
            .1;
        for (row, &sequence) in owners.iter().enumerate() {
            let x = &values[row];
            let mut saturation = SaturationCounter::default();
            let expected = oracle[sequence]
                .step(
                    &kda::normalize(x, x).unwrap(),
                    x,
                    &kda::decays(0, x).unwrap(),
                    sig_a(beta[row][0]).unwrap(),
                    &mut saturation,
                )
                .unwrap();
            assert_eq!(host.values[0].as_chunks::<8>().0[row].as_slice(), expected);
            assert_eq!(u128::from(host.counts[row]), saturation.count());
        }
    }
}

#[test]
#[ignore = "requires a CUDA device and NVRTC"]
fn perf_norms_gates() {
    let Some(mut device) = device("perf_norms_gates") else {
        return;
    };
    let before = device.transfer_counts();
    let started = Instant::now();
    probe(&mut device);
    norm_and_activations(&mut device);
    recurrent_inputs(&mut device);
    selected_packing(&mut device);
    resident_recurrence(&mut device);
    report(&mut device, "perf_norms_gates", started, before);
}

fn mix_trace(logits: &[i32]) -> Vec<i64> {
    let matrix = logits[8..]
        .as_chunks::<4>()
        .0
        .iter()
        .flat_map(|row| softmax(row).unwrap().rounded().unwrap())
        .map(|p| i64::from(p) + 1074)
        .collect::<Vec<_>>();
    let mut matrix: [i64; 16] = matrix.try_into().unwrap();
    let mut trace = Vec::from(matrix);
    for step in 0..20 {
        if step != 0 {
            for row in matrix.as_chunks_mut::<4>().0 {
                let sum = row.iter().sum::<i64>() + 1074;
                for value in row {
                    *value = rn(i128::from(*value) * i128::from(P), sum as u128).unwrap() as i64;
                }
            }
            trace.extend(matrix);
        }
        for j in 0..4 {
            let sum = (0..4).map(|i| matrix[i * 4 + j]).sum::<i64>() + 1074;
            for i in 0..4 {
                let value = &mut matrix[i * 4 + j];
                *value = rn(i128::from(*value) * i128::from(P), sum as u128).unwrap() as i64;
            }
        }
        trace.extend(matrix);
    }
    trace
}

#[test]
#[ignore = "requires a CUDA device and NVRTC"]
fn perf_stream_mix() {
    let Some(mut device) = device("perf_stream_mix") else {
        return;
    };
    let before = device.transfer_counts();
    let started = Instant::now();
    let scale = [2 * A, -A, A];
    let base = std::array::from_fn::<_, 24, _>(|j| (j as i32 - 11) * (A / 2));
    let projected = [
        [0; 24],
        std::array::from_fn(|j| {
            if j % 3 == 0 {
                M
            } else if j % 3 == 1 {
                -M
            } else {
                A
            }
        }),
        std::array::from_fn(|j| (j as i32 * 21379) % (4 * A) - 2 * A),
    ];
    const H: usize = 7;
    const LOCAL: usize = 3;
    let old = std::array::from_fn::<_, 3, _>(|row| {
        std::array::from_fn::<_, { H * 4 }, _>(|j| match (row + j) % 4 {
            0 => M,
            1 => -M,
            2 => j as i32 * 7919,
            _ => -(j as i32) * 9739,
        })
    });
    let y = [[M, M, M], [-M, -M, -M], [12, -32, 1]];
    let (_, host) = device
        .body(projected.len(), |body| {
            let x = body.rows(&projected, 24)?;
            let scale = body.upload(scale.to_vec())?;
            let base = body.upload(base.to_vec())?;
            let mix = body.mix_coeff(&x, &scale, &base, true)?;
            let old = body.rows(&old, 4 * H)?;
            let y = body.rows(&y, LOCAL)?;
            let gathered = body.norm(
                &old,
                Norm::Gather {
                    width: 4 * LOCAL,
                    divisor: 16,
                },
            )?;
            let collapsed = body.mix_collapse(&old, &mix)?;
            let updated = body.mix_update(&old, &mix, &y)?;
            let mean = body.mix_mean(&updated)?;
            for row in [gathered, collapsed, updated, mean] {
                body.download(&row)?;
            }
            Ok(())
        })
        .unwrap();
    for (row, ((x, old), y)) in projected.iter().zip(old).zip(y).enumerate() {
        let mut sat = SaturationCounter::default();
        let mix = mixing::mix(x, &scale, &base, &mut sat).unwrap();
        let coeff = mix
            .pre
            .into_iter()
            .chain(mix.post)
            .chain(mix.matrix.into_iter().flatten())
            .collect::<Vec<_>>();
        assert_eq!(host.wide[0].as_chunks::<24>().0[row].as_slice(), coeff);
        let logits = x
            .iter()
            .zip(base)
            .enumerate()
            .map(|(i, (&x, b))| {
                nacre_scorer::sat(
                    rn(i128::from(x) * i128::from(scale[(i / 4).min(2)]), A as u128).unwrap()
                        + i128::from(b),
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(
            host.wide[1].as_chunks::<{ 40 * 16 }>().0[row].as_slice(),
            mix_trace(&logits)
        );
        let gathered = rms_fixed(&old, None, 16, &mut sat)
            .unwrap()
            .as_chunks::<H>()
            .0
            .iter()
            .flat_map(|stream| stream[..LOCAL].iter().copied())
            .collect::<Vec<_>>();
        assert_eq!(
            host.values[0].as_chunks::<{ 4 * LOCAL }>().0[row].as_slice(),
            gathered
        );
        assert_eq!(
            host.values[1].as_chunks::<H>().0[row].as_slice(),
            mix.collapse(&old, &mut sat).unwrap()
        );
        let updated = mix.update(&old, &y, &mut sat).unwrap();
        assert_eq!(
            host.values[2].as_chunks::<{ 4 * H }>().0[row].as_slice(),
            updated
        );
        assert_eq!(
            host.values[3].as_chunks::<H>().0[row].as_slice(),
            mixing::head_mean(&updated).unwrap()
        );
        assert_eq!(u128::from(host.counts[row]), sat.count());
    }
    report(&mut device, "perf_stream_mix", started, before);
}

#[test]
#[ignore = "requires a CUDA device and NVRTC"]
fn resident_convolution_matches_cpu_across_slabs() {
    use nacre_scorer::{GroupProjector, Projector, QuantizedMatrix};
    use nacre_store::Geometry;

    const TEST: &str = "resident_convolution_matches_cpu_across_slabs";
    let Some(mut device) = device(TEST) else {
        return;
    };
    let heads = 17;
    let width = 8;
    let channels = heads * width;
    let mut state = RecurrentState::new(2, heads, width).unwrap();
    let weights = [0, 1, 2].map(|plane| {
        let values = (0..channels + 1)
            .flat_map(|column| {
                let mut taps = [0.; 4];
                taps[(column + plane) % 4] = if column % 2 == 0 { 1.5 } else { -1.5 };
                taps
            })
            .collect::<Vec<_>>();
        QuantizedMatrix::new(
            "tap",
            Geometry::linear(&[channels + 1, 4]).unwrap(),
            &values,
        )
        .unwrap()
    });
    let views = weights.each_ref().map(|matrix| {
        let mut view = matrix.view();
        view.first_row = 1;
        view.rows = channels;
        view
    });
    let matrices = weights.each_ref().map(|matrix| {
        device
            .upload(PackedRows::weights(matrix.view()).unwrap(), false)
            .unwrap()
    });
    let layers = matrices.each_ref().map(|matrix| Layer {
        projection: Projection {
            matrix,
            first: 1,
            rows: channels,
        },
        group: 4,
    });

    let mut history: [_; 3] = std::array::from_fn(|_| vec![vec![[0; 3]; channels]; 2]);
    for (slab, owners) in [[0, 0, 1].as_slice(), &[1, 1, 1], &[0, 0, 0, 0, 1]]
        .into_iter()
        .enumerate()
    {
        let mut end = 0;
        let runs = owners
            .chunk_by(|a, b| a == b)
            .map(|group| {
                let start = end;
                end += group.len();
                kda::Run {
                    sequence: group[0],
                    rows: start..end,
                }
            })
            .collect::<Vec<_>>();
        let projected = [0, 1, 2].map(|plane| {
            (0..owners.len())
                .map(|row| {
                    (0..channels)
                        .map(|column| {
                            [M, -M, 11_184_811, 11_184_812, 254, -3, 0]
                                [(slab * 3 + plane * 5 + row * 2 + column) % 7]
                        })
                        .collect::<Vec<_>>()
                })
                .collect::<Vec<_>>()
        });
        let table = state.run_table(&runs, owners.len()).unwrap();
        let (_, host) = device
            .body_recurrent(owners.len(), runs.len(), &mut state, |body| {
                let table = body.upload_runs(table)?;
                let q = body.rows(&projected[0], channels)?;
                let k = body.rows(&projected[1], channels)?;
                let v = body.rows(&projected[2], channels)?;
                for output in body.convolve_qkv(&[q, k, v], layers, &table)? {
                    body.download(&output)?;
                }
                Ok(())
            })
            .unwrap();
        let mut expected_counts = vec![SaturationCounter::default(); owners.len()];
        for (plane, projected) in projected.iter().enumerate() {
            let inputs = owners
                .iter()
                .zip(projected)
                .map(|(&sequence, row)| {
                    history[plane][sequence]
                        .iter_mut()
                        .zip(row)
                        .map(|(past, &x)| {
                            let [a, b, c] = *past;
                            *past = [b, c, x];
                            [a, b, c, x]
                        })
                        .collect()
                })
                .collect::<Vec<_>>();
            let outputs = GroupProjector
                .project_depthwise_batch(views[plane], &inputs)
                .unwrap();
            for ((output, actual), count) in outputs
                .into_iter()
                .zip(host.values[plane].chunks_exact(channels))
                .zip(&mut expected_counts)
            {
                count.add(output.saturations.into()).unwrap();
                for (value, &actual) in output.values.into_iter().zip(actual) {
                    assert_eq!(silu(value, count).unwrap(), actual);
                }
            }
        }
        assert!(expected_counts.iter().any(|count| count.count() > 0));
        for (actual, expected) in host.counts.into_iter().zip(expected_counts) {
            assert_eq!(u128::from(actual), expected.count());
        }
    }
    println!("\n{}", format_args!(r#"{{"test":"{TEST}","passed":true}}"#));
}

#[test]
#[ignore = "requires a CUDA device and NVRTC"]
fn batched_expert_outputs_and_counts_match_cpu() {
    use nacre_model::ExpertSlot;
    use nacre_scorer::{GroupProjector, Projector, QuantizedMatrix};
    use nacre_store::Geometry;

    const TEST: &str = "batched_expert_outputs_and_counts_match_cpu";
    let Some(mut device) = device(TEST) else {
        return;
    };
    let matrices = [
        ("expert.gate_proj.weight", 32, 32, 1.5),
        ("expert.up_proj.weight", 32, 32, 1.0),
        ("routed.down_proj.weight", 32, 32, 2.0),
        ("shared.down_proj.weight", 32, 32, -2.0),
    ]
    .map(|(name, rows, columns, weight)| {
        let values = (0..rows * columns)
            .map(|i| {
                let weight = if name.ends_with("down_proj.weight") && i % columns >= 16 {
                    weight / 4.0
                } else {
                    weight
                };
                if i % 7 == 0 { -weight } else { weight }
            })
            .collect::<Vec<_>>();
        QuantizedMatrix::new(name, Geometry::linear(&[rows, columns]).unwrap(), &values).unwrap()
    });
    let views = matrices.each_ref().map(QuantizedMatrix::view);
    for view in &views[2..] {
        assert_eq!(view.group_width(), 16);
        assert!(
            PackedRows::weights(*view)
                .unwrap()
                .scales
                .as_chunks::<2>()
                .0
                .iter()
                .all(|scales| scales[0] != scales[1])
        );
    }
    let device_matrices = views.map(|view| {
        device
            .upload(PackedRows::weights(view).unwrap(), false)
            .unwrap()
    });
    let layers = [0, 1, 2, 3].map(|i| Layer {
        projection: Projection {
            matrix: &device_matrices[i],
            first: 0,
            rows: views[i].rows,
        },
        group: views[i].group_width(),
    });
    let slots = (0..10)
        .map(|id| ExpertSlot { id, enabled: true })
        .collect::<Vec<_>>();
    let patterns = [
        [0, 0, 0, 0, 0, A, A, A, A, A],
        [A, A, A, A, A, 0, 0, 0, 0, 0],
        [-M; 10],
    ]
    .map(|logits| routing::route(&logits, &[0; 10], &slots).unwrap());
    let choices = (0..24).map(|row| &patterns[row % 3]).collect::<Vec<_>>();
    let selections = slots
        .iter()
        .map(|slot| {
            choices
                .iter()
                .enumerate()
                .filter_map(|(row, route)| {
                    route
                        .iter()
                        .find(|choice| choice.slot == slot.id)
                        .map(|choice| (row, choice.weight as u32))
                })
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>();
    let experts = selections
        .iter()
        .enumerate()
        .filter(|(_, rows)| !rows.is_empty())
        .map(|(slot, rows)| RoutedExpert {
            layers: [layers[0], layers[1], layers[2 + slot % 2]],
            rows,
        })
        .collect::<Vec<_>>();
    let input = (0..choices.len())
        .map(|row| {
            std::array::from_fn::<_, 32, _>(|column| {
                if row % 3 == 0 {
                    M
                } else {
                    [M, -M, 0][(row + column) % 3]
                }
            })
        })
        .collect::<Vec<_>>();
    let (_, host) = device
        .body(input.len(), |body| {
            let input = body.rows(&input, 32)?.share_packing();
            let output = body.experts(&input, &experts, [layers[0], layers[1], layers[2]])?;
            body.download(&output)
        })
        .unwrap();
    let network = |input: &[i32], down, count: &mut SaturationCounter| {
        let mut project = |i, values: &[i32]| {
            let result = GroupProjector.project(views[i], values).unwrap();
            count.add(result.saturations.into()).unwrap();
            result.values
        };
        let gate = project(0, input);
        let up = project(1, input);
        let hidden = routing::swiglu(&gate, &up, count).unwrap();
        let output = GroupProjector.project(views[down], &hidden).unwrap();
        count.add(output.saturations.into()).unwrap();
        output.values
    };
    assert!(host.counts.iter().any(|&count| count > 0));
    for (row, (input, choices)) in input.iter().zip(choices).enumerate() {
        let mut count = SaturationCounter::default();
        let routed = choices
            .iter()
            .map(|choice| network(input, 2 + choice.slot as usize % 2, &mut count))
            .collect::<Vec<_>>();
        let shared = network(input, 2, &mut count);
        let expected = routing::combine(choices, &routed, &shared, &mut count).unwrap();
        assert_eq!(host.values[0].as_chunks::<32>().0[row].as_slice(), expected);
        assert_eq!(u128::from(host.counts[row]), count.count());
    }

    let (grouped, combined, taps) = crate::tests::two_column_down_projection();
    for (matrix, expected) in [(grouped, 65_664), (combined, 65_536)] {
        let view = matrix.view();
        let weights = device
            .upload(PackedRows::weights(view).unwrap(), false)
            .unwrap();
        let layer = Layer {
            projection: Projection {
                matrix: &weights,
                first: 0,
                rows: 1,
            },
            group: view.group_width(),
        };
        let (_, host) = device
            .body(8, |body| {
                let input = body.rows(&[taps; 8], taps.len())?;
                let output = body.project_one(&input, layer)?;
                body.download(&output)
            })
            .unwrap();
        assert_eq!(host.values[0], [expected; 8]);
        assert_eq!(host.counts, [0; 8]);
    }
    println!("\n{}", format_args!(r#"{{"test":"{TEST}","passed":true}}"#));
}

#[test]
#[ignore = "requires a CUDA device and NVRTC"]
fn moe_g16_rounding_and_clamps() {
    const TEST: &str = "moe_g16_rounding_and_clamps";
    let Some(mut device) = device(TEST) else {
        return;
    };
    check_moe_g16(Some(&mut device));
    println!("\n{{\"test\":\"{TEST}\",\"passed\":true}}");
}

#[test]
fn moe_g16_cpu_fixtures_hit_rounding_and_clamp_boundaries() {
    check_moe_g16(None);
}

fn check_moe_g16(mut device: Option<&mut Device>) {
    use nacre_model::ExpertSlot;
    use nacre_scorer::{GroupProjector, Projector, QuantizedMatrix};
    use nacre_store::Geometry;

    let slots = (0..10)
        .map(|id| ExpertSlot {
            id,
            enabled: id >= 2,
        })
        .collect::<Vec<_>>();
    let route = |row: usize| {
        let mut logits = if row.is_multiple_of(3) {
            [0; 10]
        } else {
            [-32 * A; 10]
        };
        if row % 3 == 2 {
            logits[2 + row % 8] = 0;
        }
        let choices = routing::route(&logits, &[0; 10], &slots).unwrap();
        assert_eq!(choices.len(), 8);
        assert!(choices.iter().all(|choice| choice.slot >= 2));
        if row % 3 == 2 {
            assert_eq!(choices[0].weight, 5 * P / 2);
            assert!(choices[1..].iter().all(|choice| choice.weight == 0));
        }
        choices
    };
    for (h, f, sizes) in [
        (16, 16, &[2][..]),
        (512, 512, &[1, 7, 8, 49, 63]),
        (512, 528, &[1, 7, 8, 49, 63]),
    ] {
        let clamping = h == 16;
        let matrix = |name, rows, columns, entries: &[(usize, usize, f32)]| {
            let mut values = vec![0.0; rows * columns];
            for &(row, column, value) in entries {
                values[row * columns + column] = value;
            }
            QuantizedMatrix::new(name, Geometry::linear(&[rows, columns]).unwrap(), &values)
                .unwrap()
        };
        let gate_entries = if clamping {
            [(0, 0, 16.0), (0, 1, 16.0)]
        } else {
            [(0, 0, 10.0), (f - 1, 2, 1.0)]
        };
        let gate = matrix("gate_proj.weight", f, h, &gate_entries);
        let up = matrix("up_proj.weight", f, h, &gate_entries);
        let mut input = vec![0; h];
        input[..2].fill(if clamping { 16 * A } else { A });
        let mut counter = SaturationCounter::default();
        let hidden = routing::swiglu(
            &GroupProjector.project(gate.view(), &input).unwrap().values,
            &GroupProjector.project(up.view(), &input).unwrap().values,
            &mut counter,
        )
        .unwrap()[0];
        assert_eq!(hidden, 6_553_300);
        let coefficient = |target| target as f32 / hidden as f32;
        let routed = [
            (0, 0, coefficient(1)),
            (1, 0, coefficient(-1)),
            (2, 0, coefficient(120 * A)),
            (4, 0, 1.0 / 16.0),
            (4, f - 1, 1.0),
        ];
        let entries: &[_] = if clamping { &[(0, 0, 16.0)] } else { &routed };
        let down = matrix("expert.down_proj.weight", h, f, entries);
        let alternate = matrix(
            "alternate.down_proj.weight",
            h,
            f,
            &[
                routed[0],
                routed[1],
                routed[2],
                routed[3],
                routed[4],
                (3, 0, coefficient(2)),
            ],
        );
        let shared_entries = [routed[0], routed[1], (2, 0, coefficient(-64 * A))];
        let shared = matrix(
            "shared.down_proj.weight",
            h,
            f,
            if clamping { entries } else { &shared_entries },
        );
        let views = [
            gate.view(),
            up.view(),
            down.view(),
            alternate.view(),
            shared.view(),
        ];
        assert!(views[2..].iter().all(|view| view.group_width() == 16));
        let network = |input: &[i32], down, count: &mut SaturationCounter| {
            let mut project = |i, values: &[i32]| {
                let output = GroupProjector.project(views[i], values).unwrap();
                count.add(output.saturations.into()).unwrap();
                output.values
            };
            let gate = project(0, input);
            let up = project(1, input);
            let hidden = routing::swiglu(&gate, &up, count).unwrap();
            let output = GroupProjector.project(views[down], &hidden).unwrap();
            count.add(output.saturations.into()).unwrap();
            output.values
        };
        let gpu = device.as_deref_mut().map(|device| {
            views.map(|view| {
                device
                    .upload(PackedRows::weights(view).unwrap(), false)
                    .unwrap()
            })
        });
        let down_index = |slot| if clamping { 2 } else { 2 + slot as usize % 2 };
        for &rows in sizes {
            let routes = (0..rows).map(route).collect::<Vec<_>>();
            let input = (0..rows)
                .map(|row| {
                    let mut values = input.clone();
                    if !clamping {
                        values[2] = ((row % 13 + 1) as i32) * (A / 4);
                    }
                    values
                })
                .collect::<Vec<_>>();
            let oracle = input
                .iter()
                .zip(&routes)
                .map(|(input, choices)| {
                    let mut count = SaturationCounter::default();
                    let routed = choices
                        .iter()
                        .map(|choice| network(input, down_index(choice.slot), &mut count))
                        .collect::<Vec<_>>();
                    let shared = network(input, 4, &mut count);
                    let combined = routing::combine(choices, &routed, &shared, &mut count).unwrap();
                    (combined, count.count())
                })
                .collect::<Vec<_>>();
            if clamping {
                assert_eq!((oracle[0].0[0], oracle[0].1), (M, 28));
                assert_eq!((oracle[1].0[0], oracle[1].1), (M, 27));
            } else {
                let expected_path = match rows {
                    1 | 7 => KernelPath::Dp4a,
                    8 => KernelPath::Mma16,
                    _ => KernelPath::Mma16Packed,
                };
                assert_eq!(
                    select_launch(
                        h as u32,
                        (f / 16) as u32,
                        4,
                        rows as u32,
                        true,
                        false,
                        KernelMode::Auto
                    )
                    .unwrap()
                    .0,
                    expected_path,
                );
                assert_eq!(&oracle[0].0[..4], &[3, -3, 236 * A, 2]);
                assert_eq!(oracle[0].1, 0);
                assert_eq!(
                    rn(i128::from(P) * 5 + i128::from(P) * 2, 2 * P as u128).unwrap(),
                    4
                );
                assert_eq!(8 * rn(i128::from(P) * 5, 16 * P as u128).unwrap() + 1, 1);
            }
            let (Some(device), Some(gpu)) = (device.as_deref_mut(), &gpu) else {
                continue;
            };
            let layers = std::array::from_fn::<_, 5, _>(|i| Layer {
                projection: Projection {
                    matrix: &gpu[i],
                    first: 0,
                    rows: views[i].rows,
                },
                group: views[i].group_width(),
            });
            let selections = slots
                .iter()
                .filter(|slot| slot.enabled)
                .map(|slot| {
                    let selected = routes
                        .iter()
                        .enumerate()
                        .map(|(row, route)| {
                            let weight = route
                                .iter()
                                .find(|choice| choice.slot == slot.id)
                                .unwrap()
                                .weight;
                            (row, weight as u32)
                        })
                        .collect::<Vec<_>>();
                    (slot.id, selected)
                })
                .collect::<Vec<_>>();
            let experts = selections
                .iter()
                .map(|(slot, selected)| RoutedExpert {
                    layers: [layers[0], layers[1], layers[down_index(*slot)]],
                    rows: selected,
                })
                .collect::<Vec<_>>();
            let run = |device: &mut Device| {
                device
                    .body(rows, |body| {
                        let input = body.rows(&input, h)?.share_packing();
                        let output =
                            body.experts(&input, &experts, [layers[0], layers[1], layers[4]])?;
                        body.download(&output)
                    })
                    .unwrap()
                    .1
            };
            let _ = device.take_submission_stats();
            let host = run(device);
            let grouped = device.take_submission_stats();
            if h == 512 && rows == 49 && device.body_kernels.grouped.is_some() {
                let kernels = device.body_kernels.grouped.take();
                let control = run(device);
                let legacy = device.take_submission_stats();
                device.body_kernels.grouped = kernels;
                assert_eq!(host.values, control.values);
                assert_eq!(host.counts, control.counts);
                assert_eq!(grouped.submission_waits, 1);
                assert_eq!(legacy.submission_waits, 1);
                // Two grouped projection launches replace six launches
                // per routed expert. Shared processing is unchanged.
                assert_eq!(
                    grouped.body_kernel_launches + experts.len() * 6 - 2,
                    legacy.body_kernel_launches
                );
            }
            let (_, shared) = device
                .body(rows, |body| {
                    let input = body.rows(&input, h)?;
                    let output = body.network(&input, [layers[0], layers[1], layers[4]])?;
                    body.download(&output)
                })
                .unwrap();
            for ((input, values), count) in input
                .iter()
                .zip(shared.values[0].chunks_exact(h))
                .zip(shared.counts)
            {
                let mut expected = SaturationCounter::default();
                assert_eq!(values, network(input, 4, &mut expected));
                assert_eq!(u128::from(count), expected.count());
            }
            for ((values, count), (expected, clamps)) in
                host.values[0].chunks_exact(h).zip(host.counts).zip(oracle)
            {
                assert_eq!(values, expected, "F={f}, rows={rows}");
                assert_eq!(u128::from(count), clamps, "F={f}, rows={rows}");
            }
        }
    }
}

pub(crate) fn expert_projection_oracle(
    matrix: nacre_scorer::ProjectionWeights<'_>,
    input: &[i32],
    counts: &mut SaturationCounter,
) -> Vec<i32> {
    let width = matrix.group_width();
    let activations = input
        .chunks_exact(width)
        .map(|values| {
            let scale = values
                .iter()
                .map(|value| value.unsigned_abs())
                .max()
                .unwrap();
            let codes = values
                .iter()
                .map(|&value| {
                    if scale == 0 {
                        0
                    } else {
                        rn(127 * i128::from(value), u128::from(scale)).unwrap() as i32
                    }
                })
                .collect::<Vec<_>>();
            (scale, codes)
        })
        .collect::<Vec<_>>();
    (0..matrix.rows)
        .map(|row| {
            let groups = matrix
                .row_segments(row)
                .unwrap()
                .flat_map(|segment| segment.codes.chunks_exact(width).zip(segment.scales));
            let sum: i128 = groups
                .zip(&activations)
                .map(|((weights, &scale), (maximum, codes))| {
                    if scale == 0 || *maximum == 0 {
                        return 0;
                    }
                    let dot: i32 = weights
                        .iter()
                        .zip(codes)
                        .map(|(&w, &a)| i32::from(w) * a)
                        .sum();
                    i128::from(dot) * i128::from(scale) * i128::from(*maximum)
                })
                .sum();
            let rounded = rn(sum, 270_599_716_864).unwrap();
            let output = rounded.clamp(-i128::from(M), i128::from(M));
            counts.add(u128::from(output != rounded)).unwrap();
            output as i32
        })
        .collect()
}

#[test]
fn resident_expert_admission_uses_checked_extents() {
    use experts::{ExpertLayout, ExpertShape};
    use nacre_scorer::allowance::{Cancellation, Cause, Meter, Phase, Placement, ResourceKind};

    let shape = ExpertShape {
        slots: 129,
        enabled: 127,
        input_width: 512,
        gate_rows: 528,
        down_rows: 512,
        input_groups: 8,
        input_group: 64,
        down_groups: 33,
    };
    let placement = Placement::Cuda {
        ordinal: 0,
        stream: 0,
    };
    assert!(ExpertLayout::new(0, shape, false, false, placement).is_err());
    let layout = ExpertLayout::new(17, shape, true, true, placement).unwrap();
    let demand = layout.demand(shape.slots);
    // Two full winner tiles, 127 nonempty slots at most, plus a header.
    let independent_tiles = 128usize;
    assert_eq!(
        layout.projection_grid(528, u32::MAX).unwrap().grid_dim.0,
        (independent_tiles as u32 - 1) * 33
    );
    for limit in [31, 32, 33] {
        assert_eq!(
            layout.projection_grid(528, limit).unwrap().grid_dim.0,
            limit
        );
    }
    let independently_counted =
        (136 * 4 + 2 * 129 + 1 + 136 + 5 * 136 * 33 + 136 * 512 + 136 * 528 * 3) * 4
            + (128 + 136) * 8
            + 8;
    assert_eq!(demand.get(ResourceKind::DeviceBytes), independently_counted);
    for kind in [
        ResourceKind::HostBytes,
        ResourceKind::DeviceBytes,
        ResourceKind::ScratchBytes,
        ResourceKind::Work,
        ResourceKind::DownloadCalls,
        ResourceKind::DownloadBytes,
        ResourceKind::SetupCalls,
        ResourceKind::Submissions,
        ResourceKind::Waits,
    ] {
        let need = demand.get(kind);
        let meter = Meter::new(demand.with(kind, need - 1), Cancellation::default());
        let error = meter
            .reserve(demand, Phase::Forward, placement)
            .err()
            .unwrap();
        assert!(
            matches!(error, Error::Resource(r) if r.kind == kind && r.cause == Cause::Limit && r.requested == need)
        );
        for budget in [need, need + 1] {
            let meter = Meter::new(demand.with(kind, budget), Cancellation::default());
            let first = meter.reserve(demand, Phase::Forward, placement).unwrap();
            assert!(meter.reserve(demand, Phase::Forward, placement).is_err());
            drop(first);
            assert!(meter.reserve(demand, Phase::Forward, placement).is_ok());
        }
    }
    let last = u32::MAX as usize / routing::WINNERS;
    for rows in [last - 1, last] {
        let large = ExpertLayout::new(rows, shape, false, false, placement).unwrap();
        assert!(
            large.demand(shape.slots).get(ResourceKind::DeviceBytes)
                > demand.get(ResourceKind::DeviceBytes)
        );
    }
    assert!(matches!(
        ExpertLayout::new(last + 1, shape, false, false, placement).err().unwrap().error,
        Error::Resource(r) if r.cause == Cause::SizeOverflow
    ));
    println!("CPU expert sizing control, real_device_work=0");
}

#[test]
#[ignore = "needs a CUDA device (RTX PRO 6000 at ordinal 0): run with --ignored on the CUDA qualification host"]
fn pilot_cuda_expert_pair() {
    use nacre_model::ExpertSlot;
    use nacre_scorer::{
        QuantizedMatrix,
        allowance::{Cause, ResourceKind},
        jobs::token_loss,
    };
    use nacre_store::Geometry;

    assert!(
        device_available(0).expect("CUDA ordinal 0 detection"),
        "P70CN requires RTX PRO 6000 at CUDA ordinal 0",
    );
    let started = Instant::now();
    let mut device = Device::new(0).unwrap();
    let info = device.benchmark_info().unwrap();
    assert!(info.name.contains("RTX PRO 6000"), "{info:?}");
    assert_eq!(info.nvrtc_version.0, 13, "{info:?}");
    assert!(info.driver_api_version >= 13000, "{info:?}");
    println!(
        "P70CN device={info:?} initialize_ns={}",
        started.elapsed().as_nanos()
    );
    device.prepare_head_table().unwrap();
    device.prepare_body_tables().unwrap();

    check_authenticated_expert_snapshots(true, false);
    let fixture = ExpertFixtureDirectory::new("launch");
    let store = nacre_store::Store::open(&fixture.0).unwrap();

    for (h, f, shared_f, slot_count, rows) in [
        (16, 16, 32, 33, 1),
        (16, 32, 16, 129, 15),
        (64, 48, 64, 31, 16),
        (64, 64, 48, 32, 17),
        (64, 80, 48, 33, 63),
        (512, 528, 512, 32, 3),
    ] {
        let setup = Instant::now();
        let slots = (0..slot_count)
            .map(|index| ExpertSlot {
                id: index as u32 * 128,
                enabled: index != 2,
            })
            .collect::<Vec<_>>();
        let mut bias = vec![0; slot_count];
        bias[2] = M;
        let matrix = |name, width, columns, entries: &[(usize, usize, f32)]| {
            let mut values = vec![0.0; width * columns];
            for &(row, col, value) in entries {
                values[row * columns + col] = value;
            }
            let geometry = Geometry::linear(&[width, columns]).unwrap();
            authenticated_projection_slice(&store, name, geometry, values)
        };
        let mut router_entries = (0..slot_count)
            .map(|slot| (slot, 0, -1.0))
            .collect::<Vec<_>>();
        router_entries.push((slot_count - 1, 1, 2.0));
        let matrices = [
            matrix("router.weight", slots.len(), h, &router_entries),
            matrix(
                "expert.gate_proj.weight",
                f,
                h,
                &[(0, 2, 16.0), (f - 1, h - 1, -8.0)],
            ),
            matrix(
                "expert.up_proj.weight",
                f,
                h,
                &[(0, 2, 16.0), (f - 1, h - 1, -4.0)],
            ),
            matrix(
                "expert.down_proj.weight",
                h,
                f,
                &[(0, 0, 16.0), (h - 1, f - 1, 8.0)],
            ),
            matrix(
                "alternate.down_proj.weight",
                h,
                f,
                &[(0, 0, -16.0), (h - 1, f - 1, 1.0)],
            ),
            matrix(
                "shared.gate_proj.weight",
                shared_f,
                h,
                &[(0, 2, 16.0), (shared_f - 1, h - 1, 1.0)],
            ),
            matrix(
                "shared.up_proj.weight",
                shared_f,
                h,
                &[(0, 2, 8.0), (shared_f - 1, h - 1, 1.0)],
            ),
            matrix(
                "shared.down_proj.weight",
                h,
                shared_f,
                &[(0, 0, 8.0), (h - 1, shared_f - 1, -1.0)],
            ),
        ];
        let views = matrices.each_ref().map(QuantizedMatrix::view);
        let gpu = views.map(|view| {
            device
                .upload(PackedRows::weights(view).unwrap(), false)
                .unwrap()
        });
        let layers = std::array::from_fn::<_, 8, _>(|i| Layer {
            projection: Projection {
                matrix: &gpu[i],
                first: 0,
                rows: views[i].rows,
            },
            group: views[i].group_width(),
        });
        let shared = [layers[5], layers[6], layers[7]];
        let experts = slots
            .iter()
            .enumerate()
            .map(|(index, slot)| {
                slot.enabled
                    .then_some([layers[1], layers[2], layers[3 + index % 2]])
            })
            .collect::<Vec<_>>();
        let binding = device.bind_experts(&slots, &bias, &experts, h, h).unwrap();
        println!(
            "bound expert snapshot h={h} f={f} shared={shared_f} slots={slot_count} rows={rows} setup_ns={}",
            setup.elapsed().as_nanos()
        );

        let mut input = (0..rows)
            .map(|row| {
                let mut values = vec![0; h];
                if row % 3 != 0 {
                    values[0] = M;
                }
                if row % 3 == 2 {
                    values[1] = M;
                }
                values[2] = (16 + row as i32) * A;
                values[h - 1] = -(A + row as i32);
                values
            })
            .collect::<Vec<_>>();
        let mut samples = Vec::new();
        let mut legacy_samples = Vec::new();
        for trial in 0..5 {
            input.reverse();
            let mut buckets = vec![Vec::new(); slot_count];
            let mut assignments = vec![[0u32; 4]; rows * routing::WINNERS];
            let mut expected = Vec::new();
            let mut sums = vec![0u64; 2];
            let network =
                |input: &[i32], [gate, up, down]: [usize; 3], count: &mut SaturationCounter| {
                    let gate = expert_projection_oracle(views[gate], input, count);
                    let up = expert_projection_oracle(views[up], input, count);
                    let hidden = routing::swiglu(&gate, &up, count).unwrap();
                    let result = expert_projection_oracle(views[down], &hidden, count);
                    (gate, up, hidden, result)
                };
            for (row, input) in input.iter().enumerate() {
                let mut count = SaturationCounter::default();
                let logits = expert_projection_oracle(views[0], input, &mut count);
                let router_clamps = count.count();
                let choices = routing::route(&logits, &bias, &slots).unwrap();
                let routed = choices
                    .iter()
                    .enumerate()
                    .map(|(winner, choice)| {
                        let assignment = row * routing::WINNERS + winner;
                        let bucket = &mut buckets[choice.row];
                        assignments[assignment] = [
                            choice.row as u32,
                            choice.weight as u32,
                            bucket.len() as u32,
                            0,
                        ];
                        let (gate, up, hidden, result) =
                            network(input, [1, 2, 3 + choice.row % 2], &mut count);
                        bucket.push((assignment, gate, up, hidden, result.clone()));
                        result
                    })
                    .collect::<Vec<_>>();
                let shared = network(input, [5, 6, 7], &mut count).3;
                let output = routing::combine(&choices, &routed, &shared, &mut count).unwrap();
                expected.push((output, count.count(), router_clamps));
            }
            let mut offsets = vec![0u32];
            let mut order = Vec::new();
            let mut tiles = Vec::new();
            for (slot, bucket) in buckets.iter().enumerate() {
                tiles.extend(
                    (0..bucket.len())
                        .step_by(16)
                        .map(|first| slot as u64 | (first as u64) << 32),
                );
                offsets.push(offsets.last().unwrap() + bucket.len() as u32);
                for &(assignment, ..) in bucket {
                    assignments[assignment][3] = order.len() as u32;
                    order.push(assignment as u32);
                }
            }
            let histogram = buckets.iter().map(|b| b.len() as u32).collect::<Vec<_>>();
            assert_eq!(histogram[2], 0);
            assert!(histogram.iter().filter(|&&length| length == 0).count() > 0);
            let run = |device: &mut Device, meter: &_, fault, audit| {
                device.expert_body(rows, binding.clone(), meter, audit, audit, |body| {
                    let input = body.rows(&input, h)?;
                    let output = body.resident_experts(&input, layers[0], shared, fault)?;
                    body.download(&output)
                })
            };
            let verify = |host: &Staging| {
                assert_eq!(host.values[0].len(), rows * h);
                assert_eq!(host.counts.len(), rows);
                for (row, (actual, (values, count, _))) in
                    host.values[0].chunks_exact(h).zip(&expected).enumerate()
                {
                    assert_eq!(actual, values, "output row {row} h={h} f={f}");
                    assert_eq!(u128::from(host.counts[row]), *count, "clamps row {row}");
                }
            };
            if trial == 0 {
                let meter = local_expert_meter();
                let error = run(&mut device, &meter, ExpertFault::BeforeDown, true)
                    .err()
                    .unwrap();
                assert!(
                    matches!(error.error, Error::Resource(r) if r.cause == Cause::Device && r.kind == ResourceKind::Submissions)
                );
                let usage = meter.usage();
                assert_eq!(usage.attempted.get(ResourceKind::Submissions), 7);
                assert_eq!(usage.completed.get(ResourceKind::Submissions), 6);
                assert_eq!(usage.failed.get(ResourceKind::Submissions), 1);
                assert_eq!(usage.attempted.get(ResourceKind::DownloadCalls), 0);
                assert_eq!(usage.completed.get(ResourceKind::Waits), 1);
                assert_eq!(usage.held, Default::default());
                assert!(device.transfers.ready().is_ok());
                if rows == 17 {
                    use nacre_scorer::allowance::{Amounts, DeviceCall, Outcome, Phase, Placement};
                    let terms = rows as u128
                        * h as u128
                        * (slot_count as u128 + 3 * (8 * f + shared_f) as u128 + 8);
                    let mut replay = meter
                        .reserve(
                            Amounts::default().with(ResourceKind::Work, terms),
                            Phase::Replay,
                            Placement::Cpu,
                        )
                        .unwrap();
                    let attempt = replay.issue(DeviceCall::Work(terms)).unwrap();
                    for (input, (values, clamps, _)) in input.iter().zip(&expected) {
                        let mut count = SaturationCounter::default();
                        let logits = expert_projection_oracle(views[0], input, &mut count);
                        let choices = routing::route(&logits, &bias, &slots).unwrap();
                        let outputs = choices
                            .iter()
                            .map(|choice| network(input, [1, 2, 3 + choice.row % 2], &mut count).3)
                            .collect::<Vec<_>>();
                        let shared = network(input, [5, 6, 7], &mut count).3;
                        let replay =
                            routing::combine(&choices, &outputs, &shared, &mut count).unwrap();
                        assert_eq!(&replay, values);
                        assert_eq!(count.count(), *clamps);
                    }
                    attempt.finish(Outcome::Completed);
                    println!("permissive CPU block replay after {error}, real_device_work=0");
                }
            }
            let control = |device: &mut Device| {
                let start = Instant::now();
                let (_, logits) = device
                    .body(rows, |body| {
                        let input = body.rows(&input, h)?;
                        let logits = body.project_one(&input, layers[0])?;
                        body.download(&logits)
                    })
                    .unwrap();
                let mut selections = vec![Vec::new(); slot_count];
                for (row, logits) in logits.values[0].chunks_exact(slot_count).enumerate() {
                    let choices = routing::route(logits, &bias, &slots).unwrap();
                    for choice in choices {
                        selections[choice.row].push((row, choice.weight as u32));
                    }
                }
                let legacy = experts
                    .iter()
                    .zip(&selections)
                    .filter_map(|(layers, rows)| {
                        layers
                            .filter(|_| !rows.is_empty())
                            .map(|layers| RoutedExpert { layers, rows })
                    })
                    .collect::<Vec<_>>();
                let (_, host) = device
                    .body(rows, |body| {
                        let input = body.rows(&input, h)?.share_packing();
                        let output = body.experts(&input, &legacy, shared)?;
                        body.download(&output)
                    })
                    .unwrap();
                // The legacy expert control starts a fresh count array. The
                // fixture's router clamp is compared separately by C-M.
                assert_eq!(
                    host.values[0],
                    expected
                        .iter()
                        .flat_map(|(v, _, _)| v.iter().copied())
                        .collect::<Vec<_>>()
                );
                for ((&actual, &routing_clamps), (_, total, router)) in
                    host.counts.iter().zip(&logits.counts).zip(&expected)
                {
                    assert_eq!(u128::from(routing_clamps), *router, "legacy router clamps");
                    assert_eq!(
                        u128::from(actual) + u128::from(routing_clamps),
                        *total,
                        "legacy expert clamps"
                    );
                }
                let elapsed = start.elapsed().as_nanos();
                let kernel = device.take_body_kernel_times()[BodyKernel::RoutedExperts as usize];
                println!(
                    "trial={trial} legacy wall_through_verification_ns={elapsed} device_ns={}",
                    kernel.as_nanos()
                );
                elapsed
            };
            device.host_conversion = Some(Duration::ZERO);
            if trial % 2 != 0 {
                legacy_samples.push(control(&mut device));
            }
            let audit = trial == 0;
            device.take_submission_stats();
            device.take_pack_stats();
            let meter = local_expert_meter();
            let before = device.transfer_counts();
            let start = Instant::now();
            let (_, host) = run(&mut device, &meter, ExpertFault::None, audit).unwrap();
            let wall = start.elapsed();
            let transfers = device.transfer_counts().since(before);
            let usage = meter.usage();
            assert_eq!(usage.completed.get(ResourceKind::Submissions), 8);
            assert_eq!(usage.completed.get(ResourceKind::Waits), 1);
            assert_eq!(usage.attempted.get(ResourceKind::UploadCalls), 0);
            assert_eq!(
                usage.attempted.get(ResourceKind::DownloadCalls),
                if audit { 6 } else { 0 }
            );
            assert_eq!(
                transfers.uploads, 1,
                "raw activations are the only slab upload"
            );
            assert_eq!(transfers.upload_bytes, rows * h * 4);
            assert_eq!(transfers.downloads, if audit { 8 } else { 2 });
            assert_eq!(
                transfers.download_bytes as u128,
                usage.completed.get(ResourceKind::DownloadBytes)
                    + rows as u128 * (h as u128 * 4 + 8)
            );
            let submission = device.take_submission_stats();
            assert_eq!(submission.submission_waits, 1);
            let pack = device.take_pack_stats();
            assert_eq!(
                pack.activation_packs, 3,
                "one input pack and two fused down packs"
            );
            assert_eq!(pack.fused_activation_packs, 2);
            assert_eq!(pack.activation_gathers, 0);
            verify(&host);
            let verified_output_ns = start.elapsed().as_nanos();
            if audit {
                let actual = &host.expert_audit;
                assert_eq!(host.expert_histogram, histogram);
                assert_eq!(actual.buckets[..slots.len()], histogram);
                assert_eq!(actual.buckets[slots.len()..2 * slots.len() + 1], offsets);
                assert_eq!(actual.buckets[2 * slots.len() + 1..], order);
                assert_eq!(actual.assignments.as_chunks::<4>().0, assignments);
                assert_eq!(actual.tiles[0] as usize, tiles.len());
                assert_eq!(&actual.tiles[1..=tiles.len()], tiles);
                for (index, (_, gate, up, hidden, expected_down)) in
                    buckets.iter().flatten().enumerate()
                {
                    let current = &actual.gates[index * 3 * f..][..3 * f];
                    for (channel, &trace) in current.as_chunks::<3>().0.iter().enumerate() {
                        assert_eq!(
                            trace,
                            [gate[channel], up[channel], hidden[channel]],
                            "gate/up/activation assignment {index} channel {channel}"
                        );
                    }
                    assert_eq!(
                        &actual.down[index * h..][..h],
                        expected_down,
                        "g16 down assignment {index}"
                    );
                }
            }
            // Attribute the CPU continuation from the returned activations.
            let mut logits = vec![0; nacre_scorer::V];
            for (row, (actual, (expected, _, _))) in
                host.values[0].chunks_exact(h).zip(&expected).enumerate()
            {
                logits[..h].copy_from_slice(actual);
                let observed = token_loss(&logits, (row % h) as u32).unwrap();
                logits[..h].copy_from_slice(expected);
                let reference = token_loss(&logits, (row % h) as u32).unwrap();
                assert_eq!(observed, reference, "target tick {row}");
                sums[row % 2] += observed;
            }
            let kernel = device.take_body_kernel_times()[BodyKernel::RoutedExperts as usize];
            let digest = host.values[0]
                .iter()
                .flat_map(|x| x.to_le_bytes())
                .chain(host.counts.iter().flat_map(|x| x.to_le_bytes()))
                .fold(0xcbf29ce484222325u64, |digest, byte| {
                    (digest ^ u64::from(byte)).wrapping_mul(0x100000001b3)
                });
            println!(
                "trial={trial} h={h} f={f} rows={rows} bucket_lengths={histogram:?} active_tiles={} gate_up_weight_passes={} down_weight_passes={} launches={} device_ns={} output_wall_ns={} verified_output_ns={verified_output_ns} wall_through_cpu_loss_ns={} cpu_loss_totals={sums:?} digest={digest:016x} transfers={transfers:?}",
                tiles.len(),
                tiles.len() * f.div_ceil(16) * 2,
                tiles.len() * h.div_ceil(16),
                submission.body_kernel_launches,
                kernel.as_nanos(),
                wall.as_nanos(),
                start.elapsed().as_nanos()
            );
            if !audit {
                samples.push(verified_output_ns);
            }

            if trial % 2 == 0 {
                let sample = control(&mut device);
                if !audit {
                    legacy_samples.push(sample);
                }
            }

            if rows == 17 && trial == 2 {
                let mut worker = device.fork_stream().unwrap();
                worker.prepare_head_table().unwrap();
                worker.prepare_body_tables().unwrap();
                worker.transfers.waiter().failures = 1;
                let meter = local_expert_meter();
                let error = run(&mut worker, &meter, ExpertFault::None, true)
                    .err()
                    .unwrap();
                assert!(
                    matches!(error.error, Error::Resource(r) if r.kind == ResourceKind::Waits && r.cause == Cause::Device)
                );
                assert!(worker.transfers.ready().is_err());
                assert_eq!(meter.usage().uncertain.get(ResourceKind::Submissions), 8);
                assert!(meter.usage().quarantined.get(ResourceKind::DeviceBytes) > 0);
                drop(worker);
                assert_eq!(meter.usage().held, Default::default());
                let (_, replay) =
                    run(&mut device, &local_expert_meter(), ExpertFault::None, true).unwrap();
                verify(&replay);
            }
        }
        let summarize = |samples: &[u128]| {
            let mut sorted = samples.to_vec();
            sorted.sort_unstable();
            (sorted[sorted.len() / 2], *sorted.last().unwrap())
        };
        println!(
            "resident raw={samples:?} median_worst={:?} O control raw={legacy_samples:?} median_worst={:?}",
            summarize(&samples),
            summarize(&legacy_samples)
        );
    }
}

pub(crate) fn authenticated_projection_slice(
    store: &nacre_store::Store,
    name: &str,
    geometry: nacre_store::Geometry,
    mut values: Vec<f32>,
) -> nacre_scorer::QuantizedMatrix {
    let digests = (0..geometry.chunk_count())
        .map(|index| {
            store
                .put_field(&geometry.gather(index, &values).unwrap())
                .unwrap()
        })
        .collect::<Vec<_>>();
    values.fill(f32::NAN);
    for (index, digest) in digests.into_iter().enumerate() {
        let bytes = store
            .read_field(digest, geometry.chunk_elements(index).unwrap())
            .unwrap();
        geometry.scatter(index, &bytes, &mut values).unwrap();
    }
    nacre_scorer::QuantizedMatrix::new(name, geometry, &values).unwrap()
}

pub(crate) fn with_projection_store<T>(run: impl FnOnce(&nacre_store::Store) -> T) -> T {
    let root = ExpertFixtureDirectory::new("linear-slice");
    run(&nacre_store::Store::open(&root.0).unwrap())
}

struct ExpertFixtureDirectory(std::path::PathBuf);

impl ExpertFixtureDirectory {
    fn new(name: &str) -> Self {
        use std::sync::atomic::{AtomicUsize, Ordering};

        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("nacre-cuda-{name}-{}-{id}", std::process::id()));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for ExpertFixtureDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn authenticated_expert_snapshots_match_serial_i128() {
    check_authenticated_expert_snapshots(false, false);
}

fn check_authenticated_expert_snapshots(cuda: bool, linear: bool) {
    use nacre_model::{Block, Config, Weights};
    use nacre_scorer::{
        ProjectionOutput, ProjectionWeights, Projector, QuantizedWeights, Scorer, Sequence,
        allowance::PrefillGrant,
        forward::{StageCounters, prefill_memory},
        jobs::token_loss,
        weights::FallbackCounts,
    };
    use nacre_store::{Manifest, Patch, Point, Release, Store};

    struct I128;
    impl Projector for I128 {
        fn project(
            &self,
            weights: ProjectionWeights<'_>,
            input: &[i32],
        ) -> nacre_scorer::Result<ProjectionOutput> {
            let mut count = SaturationCounter::default();
            let values = expert_projection_oracle(weights, input, &mut count);
            Ok(ProjectionOutput {
                values,
                saturations: count.count() as u64,
            })
        }
    }

    fn edited_snapshot(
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

    fn checked<P: Projector>(
        scorer: &Scorer<P>,
        items: &[Sequence],
        rows: usize,
    ) -> (Vec<nacre_scorer::forward::ScoredLoss>, StageCounters) {
        let memory = prefill_memory(scorer.config());
        let state_ids = items.iter().map(|item| item.ids.len()).sum::<usize>();
        let grant = PrefillGrant {
            rows,
            logit_bytes: rows * nacre_scorer::V * size_of::<i32>(),
            state_ids,
            state_bytes: state_ids as u128 * memory.per_context_id
                + rows.min(items.len()) as u128 * memory.per_sequence,
        };
        let mut counters = StageCounters::default();
        let results = scorer
            .score_prefill_admitted(items, grant, true, &mut counters)
            .unwrap();
        (results, counters)
    }

    let root = ExpertFixtureDirectory::new("auth");
    let store = Store::open(&root.0).unwrap();
    let mut weights = Weights::zero(Config::nacre_tiny()).unwrap();
    let width = weights.config().h;
    let embedding = weights.tensor_mut("embed_tokens.weight").unwrap();
    embedding[..2].copy_from_slice(&[1.0, 0.5]);
    embedding[width..width + 2].copy_from_slice(&[0.5, 1.0]);
    weights.tensor_mut("norm.weight").unwrap()[..2].fill(1.0);
    let head = weights.tensor_mut("lm_head.weight").unwrap();
    head[0] = 4.0;
    head[width + 1] = -4.0;
    weights
        .tensor_mut("layers.1.post_attention_layernorm.weight")
        .unwrap()[..2]
        .fill(1.0);
    if linear {
        recurrence::seed_linear_layers(&mut weights);
    }
    let name = "layers.1.mlp.experts.0.down_proj.weight";
    for weight in ["gate_proj", "up_proj"] {
        weights
            .tensor_mut(&format!("layers.1.mlp.experts.0.{weight}.weight"))
            .unwrap()[0] = 1.0;
    }
    weights.tensor_mut(name).unwrap()[0] = 1.0;
    let original = store.ingest(&weights).unwrap();
    let initial = QuantizedWeights::from_store(&store, &original).unwrap();
    weights.tensor_mut(name).unwrap()[0] = -1.0;
    let modified = store.ingest(&weights).unwrap();
    let modified_snapshot = edited_snapshot(&store, &initial, &original, &modified, 0);
    let rollback = edited_snapshot(&store, &modified_snapshot, &modified, &original, 1);
    drop(store);
    let store = Store::open(&root.0).unwrap();
    let reopened = store.read_manifest(original.model_hash()).unwrap();
    let cold = QuantizedWeights::from_store(&store, &reopened).unwrap();
    let mut grown = store.materialize(&reopened).unwrap();
    grown.allocate_slot(Block::Main(1), 4096).unwrap();
    let grown = store.ingest(&grown).unwrap();
    let growth = edited_snapshot(&store, &cold, &original, &grown, 2);
    let old_groups = cold.matrix(name).unwrap().shared_blocks();
    let new_groups = growth.matrix(name).unwrap().shared_blocks();
    assert_eq!(old_groups.len(), new_groups.len());
    for (old, new) in old_groups.iter().zip(new_groups.iter()) {
        assert_eq!(old.key(), new.key());
        assert!(std::ptr::eq(old.codes(), new.codes()));
        assert!(std::ptr::eq(old.scales(), new.scales()));
    }

    let items = [
        Sequence {
            ids: vec![0, 1, 0, 1, 1],
            first: 3,
        },
        Sequence {
            ids: vec![1, 1, 0],
            first: 1,
        },
        Sequence {
            ids: vec![1, 0, 1, 0],
            first: 2,
        },
    ];
    let mut results = Vec::new();
    for (label, snapshot) in [
        ("original", initial),
        ("patch", modified_snapshot),
        ("rollback", rollback),
        ("cold reopen", cold),
        ("sparse slot growth", growth),
    ] {
        let snapshot = Arc::new(snapshot);
        let oracle = Scorer::with_shared_quantized(snapshot.clone(), I128);
        let serial = oracle.score_with_diagnostics(&items).unwrap();
        let ticks = items
            .iter()
            .map(|item| {
                let mut refreshed = oracle.session().unwrap();
                item.ids
                    .windows(2)
                    .enumerate()
                    .filter_map(|(position, pair)| {
                        let hidden = refreshed.push_hidden(pair[0]).unwrap();
                        (position + 1 >= item.first as usize).then(|| {
                            let logits = refreshed.logits_for(&hidden).unwrap();
                            token_loss(&logits, pair[1]).unwrap()
                        })
                    })
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>();
        let cpu = Scorer::with_shared_quantized(snapshot.clone(), nacre_scorer::GroupProjector);
        let (output, cpu_profile) = checked(&cpu, &items, 2);
        assert_eq!(output, serial, "{label}");
        assert_eq!(cpu_profile.target_ticks, ticks, "{label}");
        if cuda && linear && label == "original" {
            crate::body::verify_linear_retry(&snapshot, &oracle, &items, &serial, &ticks);
        }
        if cuda {
            crate::body::with_resident_experts(|| {
                let (workers, preparation) =
                    crate::CudaProjector::for_warm_workers(&snapshot, 0, 1, true, true).unwrap();
                let scorer = Scorer::with_shared_quantized(
                    snapshot.clone(),
                    workers.into_iter().next().unwrap(),
                );
                println!(
                    "{label} immutable snapshot preparation {:?}",
                    preparation.transfers
                );
                let mut times = Vec::new();
                for (indices, slab) in [
                    (&[0, 1, 2][..], 2),
                    (&[2, 0, 1], 3),
                    (&[1], 1),
                    (&[0, 1, 2], 1),
                ] {
                    let sequences = indices
                        .iter()
                        .map(|&index| items[index].clone())
                        .collect::<Vec<_>>();
                    let expected = indices
                        .iter()
                        .map(|&index| serial[index])
                        .collect::<Vec<_>>();
                    let expected_ticks = indices
                        .iter()
                        .map(|&index| ticks[index].clone())
                        .collect::<Vec<_>>();
                    let start = Instant::now();
                    let (actual, profile) = checked(&scorer, &sequences, slab);
                    assert_eq!(actual, expected, "{label} ordered outputs {indices:?}");
                    assert_eq!(
                        profile.target_ticks, expected_ticks,
                        "{label} ordered ticks {indices:?}"
                    );
                    assert_eq!(profile.fallbacks, FallbackCounts::default());
                    assert_eq!(scorer.score_prefill(&sequences, slab).unwrap(), expected);
                    let (_, reference_profile) = checked(&cpu, &sequences, slab);
                    for (actual, expected) in profile.layers.iter().zip(reference_profile.layers) {
                        assert_eq!(actual.routes, expected.routes, "{label}");
                    }
                    let stats = scorer.projector().take_warm_stats().unwrap();
                    let stage = stats.feed_forward;
                    assert!(stage.device_calls > 0 && stage.body_kernel_launches > 0);
                    assert_eq!(stage.failed_device_calls, 0);
                    assert_eq!(stage.fallbacks, 0);
                    assert_eq!(stage.rejected_fallbacks, 0);
                    if linear {
                        for stage in [
                            stats.mixing,
                            stats.recurrent_state,
                            stats.feed_forward,
                            stats.norms,
                        ] {
                            assert!(stage.device_calls > 0 && stage.body_kernel_launches > 0);
                            assert_eq!(stage.submission_waits, stage.device_calls);
                        }
                        for stage in [
                            stats.mixing,
                            stats.recurrent_state,
                            stats.feed_forward,
                            stats.norms,
                            stats.head_loss,
                        ] {
                            assert_eq!(stage.failed_device_calls, 0);
                            assert_eq!(stage.fallbacks, 0);
                            assert_eq!(stage.rejected_fallbacks, 0);
                        }
                        println!(
                            "{label} strict worker stages mixing={:?} recurrent={:?} feed_forward={:?} norms={:?} head={:?}",
                            stats.mixing,
                            stats.recurrent_state,
                            stats.feed_forward,
                            stats.norms,
                            stats.head_loss
                        );
                    }
                    times.push(start.elapsed().as_nanos());
                }
                println!("{label} verified complete passes wall_ns={times:?}");
            });
        }
        results.push(serial);
    }
    assert_ne!(
        results[0], results[1],
        "the changed group must affect the loss or clamps"
    );
    assert_eq!(results[0], results[2]);
    assert_eq!(results[0], results[3]);
    assert_eq!(results[0], results[4]);
    if !cuda {
        println!("authenticated CPU expert oracle, real_device_work=0");
    }
}
