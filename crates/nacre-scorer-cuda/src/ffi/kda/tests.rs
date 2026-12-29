use nacre_scorer::{
    A, P, SaturationCounter,
    kda::{HeadState, Normalized, decays, normalize},
};

use super::*;

fn cpu_step(
    state: &mut HeadState,
    step: &Step<'_>,
    columns: Range<usize>,
) -> (ProjectionOutput, Vec<i64>) {
    let width = step.value.len();
    let mut sat = SaturationCounter::default();
    let read = state
        .step(
            &step.normalized,
            step.value,
            &step.decay,
            step.beta,
            &mut sat,
        )
        .unwrap();
    let trace = columns
        .clone()
        .flat_map(|col| state.cells().chunks_exact(width).map(move |row| row[col]))
        .collect();
    let values = read[columns].to_vec();
    // In the column fixture every other column is zero, so the count
    // also applies to the selected column.
    (
        ProjectionOutput {
            values,
            saturations: sat.count().try_into().unwrap(),
        },
        trace,
    )
}

fn transpose(cells: &[i64], width: usize) -> Vec<i64> {
    (0..width)
        .flat_map(|col| cells.chunks_exact(width).map(move |row| row[col]))
        .collect()
}

fn run_single(end: usize) -> [Run; 1] {
    [Run {
        sequence: 0,
        rows: 0..end,
    }]
}

fn idle(value: &[i32]) -> Step<'_> {
    let width = value.len();
    Step {
        normalized: Normalized {
            key: vec![0; width],
            query: vec![0; width],
        },
        value,
        decay: vec![P; width],
        beta: 0,
    }
}

fn new_device(test: &str) -> Option<Device> {
    if !device_available(0).unwrap() {
        println!(r#"{{"test":"{test}","skipped":"no_cuda_device"}}"#);
        return None;
    }
    Some(Device::new(0).unwrap())
}

#[test]
fn kda_read_words_preserve_exact_limits_and_detect_failed_columns() {
    let max = ACTIVATION_MAX;
    assert_eq!(
        decode(&mut [max, -max, max + 1, -max - 1], 2).unwrap(),
        [
            ProjectionOutput {
                values: vec![max, -max],
                saturations: 0,
            },
            ProjectionOutput {
                values: vec![max, -max],
                saturations: 2,
            }
        ]
    );
    assert!(matches!(
        decode(&mut [UNWRITTEN], 1).unwrap_err().error,
        Error::Projection(_)
    ));
}

#[test]
fn kda_device_overflow_is_a_local_failure() {
    let error = decode(&mut [UNWRITTEN, i32::MIN], 1).unwrap_err().error;
    assert_eq!(error, Error::Projection("CUDA KDA recurrence overflow"));
    assert!(error.is_local_failure());
    assert_eq!(error.vector_failure(), None);
}

#[test]
fn kda_slab_requires_ordered_disjoint_runs_and_valid_steps() {
    let state = State::new(3, 1, 8).unwrap();
    let values = [0; 8];
    let steps = [idle(&values), idle(&values)];
    let mut runs = [
        Run {
            sequence: 0,
            rows: 0..1,
        },
        Run {
            sequence: 2,
            rows: 1..2,
        },
    ];
    let packed = state.pack(&runs, &steps).unwrap();
    assert_eq!(packed[..6], [0, 0, 1, 2, 1, 2]);
    assert_eq!(packed.len(), 6 + 2 * 33);
    runs[1].sequence = 0;
    assert!(state.pack(&runs, &steps).is_err());
    runs[1].sequence = 1;
    runs[1].rows = 0..2;
    assert!(state.pack(&runs, &steps).is_err());
    assert!(state.pack(&run_single(1), &steps).is_err());

    let invalid = Step {
        normalized: Normalized {
            key: vec![P; 8],
            query: vec![0; 8],
        },
        ..idle(&values)
    };
    assert!(matches!(
        state.pack(&run_single(1), &[invalid]).unwrap_err().error,
        Error::Domain(_)
    ));
}

#[test]
#[ignore = "requires a CUDA device and NVRTC"]
fn perf_state_column() {
    let Some(mut device) = new_device("perf_state_column") else {
        return;
    };

    let basis = [A, 0, 0, 0, 0, 0, 0, 0];
    let step = Step {
        normalized: normalize(&basis, &basis).unwrap(),
        value: &basis,
        decay: decays(0, &[0; 8]).unwrap(),
        beta: (P / 2) as u32,
    };
    let mut cpu = HeadState::new(8).unwrap();
    let mut gpu = State::new(1, 1, 8).unwrap();
    for (cell, read) in [(536862720, 11585), (558897580, 12060)] {
        let expected = cpu_step(&mut cpu, &step, 0..1);
        assert_eq!(expected.0.values, [read]);
        assert_eq!(expected.1, [cell, 0, 0, 0, 0, 0, 0, 0]);
        let actual = device
            .advance_kda(
                &mut gpu,
                &run_single(1),
                std::slice::from_ref(&step),
                0..1,
                true,
            )
            .unwrap();
        assert_eq!(actual.rows, [expected.0]);
        assert_eq!(actual.trace, expected.1);
    }
    let zeros = [0; 8];
    let resumed = device
        .advance_kda(&mut gpu, &run_single(1), &[idle(&zeros)], 0..1, true)
        .unwrap();
    assert_eq!(resumed.trace, [558897580, 0, 0, 0, 0, 0, 0, 0]);

    // Check negative and positive half ties through decay, memory, delta,
    // correction and read, including a nonzero column offset.
    for width in [8, 64, 128] {
        let col = 5;
        let zeros = vec![0; width];
        for (sign, last, beta, pair) in [
            (1, 3, P, [3, 2]),
            (-1, 3, P, [-3, -2]),
            (1, 8, P / 2, [7, 3]),
            (-1, 14, P / 2, [-12, -4]),
        ] {
            let mut cells = vec![0; width * width];
            for (row, old) in [1, 3, -1, -3, 24576, last, 2].into_iter().enumerate() {
                cells[row * width + col] = old * sign;
            }
            let mut ties = idle(&zeros);
            ties.decay[..4].fill(P / 2);
            ties.normalized.query[4] = P;
            ties.normalized.key[5] = P / 2;
            ties.normalized.key[6] = -P / 2;
            ties.beta = beta as u32;
            let mut cpu = HeadState::from_cells(width, cells.clone()).unwrap();
            let mut gpu = State::new(1, 1, width).unwrap();
            gpu.initial = transpose(&cells, width);
            let expected = cpu_step(&mut cpu, &ties, col..col + 1);
            assert_eq!(expected.0.values, [2 * sign as i32]);
            assert_eq!(
                &expected.1[..7],
                &[0, 2 * sign, 0, -2 * sign, 24576 * sign, pair[0], pair[1]]
            );
            let actual = device
                .advance_kda(&mut gpu, &run_single(1), &[ties], col..col + 1, true)
                .unwrap();
            assert_eq!(actual.rows, [expected.0]);
            assert_eq!(actual.trace, expected.1);
        }
    }

    // Memory, delta and persisted-cell overflows must be checked before
    // narrowing. Exercise each error and the failed-slab state guard.
    for case in 0..3 {
        let mut cells = vec![0; 64];
        let mut value = [0; 8];
        if case != 0 {
            value[0] = 1;
        }
        let mut step = idle(&value);
        step.beta = P as u32;
        match case {
            0 => {
                step.normalized.key[..4].fill(P / 2);
                for row in 0..4 {
                    cells[row * 8] = i64::MAX;
                }
            }
            1 => {
                step.normalized.key[0] = P;
                cells[0] = i64::MIN;
            }
            _ => {
                step.normalized.key[..2].fill(P / 2);
                cells[0] = i64::MAX;
                cells[8] = i64::MIN;
            }
        }
        let mut cpu = HeadState::from_cells(8, cells.clone()).unwrap();
        assert!(matches!(
            cpu.step(
                &step.normalized,
                &value,
                &step.decay,
                step.beta,
                &mut SaturationCounter::default()
            ),
            Err(Error::Overflow(_))
        ));
        assert_eq!(cpu.cells(), cells);
        let mut gpu = State::new(1, 1, 8).unwrap();
        gpu.initial = transpose(&cells, 8);
        let actual = device.advance_kda(&mut gpu, &run_single(1), &[step], 0..1, true);
        assert!(
            matches!(actual, Err(error) if error.error == Error::Projection("CUDA KDA recurrence overflow"))
        );
        assert!(gpu.poisoned);
    }

    let traffic = device.take_kda_traffic();
    println!(
        r#"{{"test":"perf_state_column","state_initialization_bytes":{},"state_read_bytes":{},"state_write_bytes":{},"kernel_seconds":{}}}"#,
        traffic.initialization_bytes,
        traffic.state_read_bytes,
        traffic.state_write_bytes,
        traffic.kernel_time.as_secs_f64()
    );
}

#[test]
#[ignore = "requires a CUDA device and NVRTC"]
fn perf_state_sequence() {
    let Some(mut device) = new_device("perf_state_sequence") else {
        return;
    };
    const WIDTH: usize = 64;
    const POSITIONS: usize = 250;
    let values: Vec<[i32; WIDTH]> = (0..POSITIONS)
        .map(|pos| std::array::from_fn(|col| A * (((col * 5 + pos * 3) % 17) as i32 - 8)))
        .collect();
    let steps: Vec<_> = values
        .iter()
        .enumerate()
        .map(|(pos, value)| Step {
            normalized: Normalized {
                key: (0..WIDTH)
                    .map(|row| (((row * 3 + pos) % 11) as i64 - 5) * (P / 64))
                    .collect(),
                query: (0..WIDTH)
                    .map(|row| (((row * 7 + pos * 3) % 13) as i64 - 6) * (P / 32))
                    .collect(),
            },
            value,
            decay: (0..WIDTH)
                .map(|row| [0, P / 2, P, P - 1, P / 2 + 1][(pos + row * 3) % 5])
                .collect(),
            beta: [0, (P / 2) as u32, P as u32, P as u32 - 1, 1][pos % 5],
        })
        .collect();
    let cells: Vec<i64> = (0..WIDTH * WIDTH)
        .map(|i| match i % 11 {
            0 => (1 << 60) + 1,
            1 => -(1 << 60) - 3,
            j => 2 * j as i64 - 7,
        })
        .collect();
    let mut cpu = HeadState::from_cells(WIDTH, cells.clone()).unwrap();
    let (reads, traces): (Vec<_>, Vec<_>) = steps
        .iter()
        .map(|step| cpu_step(&mut cpu, step, 0..WIDTH))
        .unzip();
    assert!(reads.iter().any(|row| row.saturations > 0));
    let trace_words = WIDTH * WIDTH;

    let mut whole = State::new(1, 1, WIDTH).unwrap();
    whole.initial = transpose(&cells, WIDTH);
    let before = device.transfer_counts();
    let actual = device
        .advance_kda(&mut whole, &run_single(POSITIONS), &steps, 0..WIDTH, true)
        .unwrap();
    assert_eq!(actual.rows, reads);
    for (pos, actual) in actual.trace.chunks_exact(trace_words).enumerate() {
        assert_eq!(actual, traces[pos], "whole step {pos}");
    }
    let single_transfers = device.transfer_counts().since(before);
    let single = device.take_kda_traffic();
    let state_bytes = (trace_words * size_of::<i64>()) as u128;
    assert_eq!(single.state_read_bytes, state_bytes);
    assert_eq!(single.state_write_bytes, state_bytes);
    assert_eq!(single.initialization_bytes, state_bytes);

    let mut split = State::new(1, 1, WIDTH).unwrap();
    split.initial = transpose(&cells, WIDTH);
    let before = device.transfer_counts();
    for (start, end) in [(0, 63), (63, 128), (128, 191), (191, POSITIONS)] {
        let actual = device
            .advance_kda(
                &mut split,
                &run_single(end - start),
                &steps[start..end],
                0..WIDTH,
                true,
            )
            .unwrap();
        assert_eq!(actual.rows, reads[start..end]);
        for (pos, actual) in actual.trace.chunks_exact(trace_words).enumerate() {
            assert_eq!(actual, traces[start + pos], "split step {}", start + pos);
        }
    }
    let split_transfers = device.transfer_counts().since(before);
    let split_traffic = device.take_kda_traffic();
    assert_eq!(split_traffic.state_read_bytes, 4 * state_bytes);
    assert_eq!(split_traffic.state_write_bytes, 4 * state_bytes);
    assert_eq!(split_traffic.initialization_bytes, state_bytes);

    let zeros = [0; WIDTH];
    for state in [&mut whole, &mut split] {
        let resumed = device
            .advance_kda(state, &run_single(1), &[idle(&zeros)], 0..WIDTH, true)
            .unwrap();
        assert_eq!(resumed.trace, traces[POSITIONS - 1]);
    }

    println!(
        concat!(
            r#"{{"test":"perf_state_sequence","positions":{},"width":{},"#,
            r#""state_initialization_bytes":{},"state_read_bytes":{},"state_write_bytes":{},"#,
            r#""split_state_read_bytes":{},"split_state_write_bytes":{},"#,
            r#""whole_h2d_bytes":{},"whole_d2h_bytes":{},"split_h2d_bytes":{},"split_d2h_bytes":{},"#,
            r#""whole_kernel_seconds":{},"split_kernel_seconds":{}}}"#
        ),
        POSITIONS,
        WIDTH,
        single.initialization_bytes,
        single.state_read_bytes,
        single.state_write_bytes,
        split_traffic.state_read_bytes,
        split_traffic.state_write_bytes,
        single_transfers.upload_bytes,
        single_transfers.download_bytes,
        split_transfers.upload_bytes,
        split_transfers.download_bytes,
        single.kernel_time.as_secs_f64(),
        split_traffic.kernel_time.as_secs_f64()
    );
}

#[test]
#[ignore = "needs a CUDA device"]
fn kda_read_clamp_transition() {
    const TEST: &str = "kda_read_clamp_transition";
    let Some(mut device) = new_device(TEST) else {
        return;
    };
    let value = [0; 8];
    let mut step = idle(&value);
    step.normalized.query[0] = P;
    let mut cells = vec![0; 64];
    let edge = 274_877_915_136;
    cells[..4].copy_from_slice(&[edge, edge + 1, -edge, -edge - 1]);
    let mut cpu = HeadState::from_cells(8, cells.clone()).unwrap();
    let mut gpu = State::new(1, 1, 8).unwrap();
    gpu.initial = transpose(&cells, 8);
    let output = device
        .advance_kda(
            &mut gpu,
            &run_single(1),
            std::slice::from_ref(&step),
            0..4,
            true,
        )
        .unwrap();
    let reads = device.kda_buffers.as_ref().unwrap().reads.slice(..4);
    let encoded = device.stream.clone_dtoh(&reads).unwrap();
    let max = ACTIVATION_MAX;
    assert_eq!(encoded, [max, max + 1, -max, -max - 1]);
    let (row, trace) = cpu_step(&mut cpu, &step, 0..4);
    assert_eq!(row.saturations, 2);
    assert_eq!(output.rows, [row]);
    assert_eq!(output.trace, trace);
    println!(r#"{{"test":"{TEST}","clamps":2}}"#);
}

#[test]
#[ignore = "needs a CUDA device"]
fn kda_failed_slab_requires_fresh_state() {
    const TEST: &str = "kda_failed_slab_requires_fresh_state";
    let Some(mut device) = new_device(TEST) else {
        return;
    };
    let values = [[A, 0, 0, 0, 0, 0, 0, 0], [-A, 0, 0, 0, 0, 0, 0, 0]];
    let steps = values.each_ref().map(|value| {
        let mut step = idle(value);
        step.normalized.key[0] = P / 2;
        step.normalized.query[0] = -P;
        step.beta = (P / 2) as u32;
        step
    });
    let mut cpu = HeadState::from_cells(8, vec![0; 64]).unwrap();
    let (first, first_trace) = cpu_step(&mut cpu, &steps[0], 0..8);
    let (second, second_trace) = cpu_step(&mut cpu, &steps[1], 0..8);
    let expected_rows = [first, second];
    let expected_trace = [first_trace, second_trace].concat();
    for fail_wait in [true, false] {
        let mut state = State::new(1, 1, 8).unwrap();
        let initial = device
            .advance_kda(&mut state, &run_single(1), &steps[..1], 0..8, true)
            .unwrap();
        assert_eq!(initial.rows, expected_rows[..1]);
        let before = device.transfer_counts();
        if fail_wait {
            device.transfers.waiter().failures = 1;
        } else {
            device.fault = Some(Fault::KdaReadOverflow);
        }
        let failure = device.advance_kda(&mut state, &run_single(1), &steps[1..], 0..8, true);
        let Err(error) = failure else {
            panic!("failed slab published output");
        };
        assert_eq!(device.transfer_counts().since(before).downloads, 2);
        let expected = if fail_wait {
            "injected CUDA synchronization failure"
        } else {
            "CUDA KDA recurrence overflow"
        };
        assert_eq!(error.error, Error::Projection(expected));
        assert!(error.error.is_local_failure());
        assert_eq!(error.error.vector_failure(), None);
        assert!(state.poisoned);
        assert_eq!(device.transfers.ready().is_err(), fail_wait);
        if fail_wait {
            assert!(matches!(
                device.advance_kda(&mut state, &run_single(1), &steps[1..], 0..8, true),
                Err(error) if error.error == Error::Projection("CUDA device quarantined after failed synchronization")
            ));
            // Drop drains the quarantined stream. Reuse the poisoned state
            // on a healthy device to check the independent cache guard.
            drop(device);
            device = Device::new(0).unwrap();
        }
        assert!(matches!(
            device.advance_kda(&mut state, &run_single(1), &steps[1..], 0..8, true),
            Err(error) if error.error == Error::Projection("CUDA KDA state after failed slab")
        ));
        let mut state = State::new(1, 1, 8).unwrap();
        let replay = device
            .advance_kda(&mut state, &run_single(2), &steps, 0..8, true)
            .unwrap();
        assert_eq!(replay.rows, expected_rows);
        assert_eq!(replay.trace, expected_trace);
    }
    println!(r#"{{"test":"{TEST}","cases":2}}"#);
}

#[test]
#[ignore = "needs a CUDA device"]
fn kda_generic_width_sequence_head_resume() {
    const TEST: &str = "kda_generic_width_sequence_head_resume";
    let Some(mut device) = new_device(TEST) else {
        return;
    };
    const WIDTH: usize = 128;
    let inputs: [[i32; WIDTH]; 6] = std::array::from_fn(|index| {
        let mut value = [0; WIDTH];
        value[0] = (index as i32 + 1) * A;
        value[WIDTH - 1] = -((index as i32 + 1) * A + 301);
        value
    });
    let steps = std::array::from_fn::<_, 6, _>(|index| {
        let mut step = idle(&inputs[index]);
        step.normalized.key[0] = P / (2 + index as i64);
        step.normalized.key[WIDTH - 1] = -P / 4;
        step.normalized.query[0] = P / 4;
        step.normalized.query[WIDTH - 1] = -P / 2;
        step.decay[0] = P / 2;
        step.beta = (P / 2) as u32;
        step
    });
    let mut states: [_; 4] =
        std::array::from_fn(|_| HeadState::from_cells(WIDTH, vec![0; WIDTH * WIDTH]).unwrap());
    let expected: Vec<_> = steps
        .iter()
        .enumerate()
        .map(|(index, step)| {
            let slot = if index < 4 { index } else { index - 2 };
            cpu_step(&mut states[slot], step, 0..WIDTH)
        })
        .collect();
    let mut gpu = State::new(2, 2, WIDTH).unwrap();
    let runs = [
        Run {
            sequence: 0,
            rows: 0..1,
        },
        Run {
            sequence: 1,
            rows: 1..2,
        },
    ];
    let first = device
        .advance_kda(&mut gpu, &runs, &steps[..4], 0..WIDTH, true)
        .unwrap();
    let resume = [Run {
        sequence: 1,
        rows: 0..1,
    }];
    let second = device
        .advance_kda(&mut gpu, &resume, &steps[4..], 0..WIDTH, true)
        .unwrap();
    let check = |actual: Output, expected: &[(ProjectionOutput, Vec<i64>)]| {
        // The device combines all heads for a position into one row.
        assert_eq!(actual.rows.len() * 2, expected.len());
        let (positions, remainder) = expected.as_chunks::<2>();
        assert!(remainder.is_empty());
        for (row, heads) in actual.rows.iter().zip(positions) {
            assert_eq!(
                row.saturations,
                heads.iter().map(|(row, _)| row.saturations).sum::<u64>()
            );
            assert!(
                row.values
                    .iter()
                    .eq(heads.iter().flat_map(|(row, _)| row.values.iter()))
            );
        }
        assert!(
            actual
                .trace
                .iter()
                .eq(expected.iter().flat_map(|(_, trace)| trace))
        );
    };
    check(first, &expected[..4]);
    check(second, &expected[4..]);
    let mut gpu = State::new(2, 2, WIDTH).unwrap();
    let combined = [Run {
        sequence: 1,
        rows: 0..2,
    }];
    let output = device
        .advance_kda(&mut gpu, &combined, &steps[2..], 0..WIDTH, true)
        .unwrap();
    check(output, &expected[2..]);
    println!(r#"{{"test":"{TEST}","width":{WIDTH},"sequences":2,"heads":2}}"#);
}

#[test]
#[ignore = "needs a CUDA device"]
fn kda_context_endpoint_matches_cpu() {
    const TEST: &str = "kda_context_endpoint_matches_cpu";
    let Some(mut device) = new_device(TEST) else {
        return;
    };
    let values = [A, 0, 0, 0, 0, 0, 0, 0];
    let mut step = idle(&values);
    step.normalized.key[0] = 1 << 20;
    step.normalized.query[0] = -P;
    step.beta = (P / 2) as u32;
    let slab = [(); 64].map(|()| Step {
        normalized: step.normalized.clone(),
        value: step.value,
        decay: step.decay.clone(),
        beta: step.beta,
    });
    let mut gpu = State::new(1, 1, 8).unwrap();
    let positions = nacre_scorer::T - 1;
    let mut final_output = None;
    for start in (0..positions).step_by(slab.len()) {
        let end = (start + slab.len()).min(positions);
        let count = end - start;
        let output = device
            .advance_kda(
                &mut gpu,
                &run_single(count),
                &slab[..count],
                0..1,
                end == positions,
            )
            .unwrap();
        if end == positions {
            final_output = Some(output);
        }
    }
    let mut cpu = HeadState::from_cells(8, vec![0; 64]).unwrap();
    let mut saturation = SaturationCounter::default();
    for _ in 1..positions {
        cpu.step(
            &step.normalized,
            step.value,
            &step.decay,
            step.beta,
            &mut saturation,
        )
        .unwrap();
    }
    let (row, trace) = cpu_step(&mut cpu, &step, 0..1);
    let actual = final_output.unwrap();
    assert_eq!(actual.rows.last(), Some(&row));
    assert_eq!(&actual.trace[actual.trace.len() - 8..], trace);
    println!(r#"{{"test":"{TEST}","positions":{positions}}}"#);
}
