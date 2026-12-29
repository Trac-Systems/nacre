use nacre_scorer::{GroupProjector, Projector, QuantizedMatrix, nonlinear::inverse_root};
use nacre_store::Geometry;

use super::*;

const HEADS: usize = 2;
const TOKENS: usize = 6;
const A_LOG: [i32; HEADS] = [-16 * A, 16 * A];
const TIES: [i32; 4] = [11_184_811, -11_184_811, 11_184_812, -11_184_812];

type RowsByToken = [Vec<i32>; 3];

fn tap_weights(width: usize) -> [QuantizedMatrix; 3] {
    std::array::from_fn(|plane| {
        let weights = (0..HEADS * width)
            .flat_map(|column| match column {
                0..=3 => [0.0, 0.0, 0.0, 1.5],
                4 => [0.0; 4],
                _ => match plane {
                    0 => [254.0 / 16.0, 1.0 / 16.0, -3.0 / 16.0, 5.0 / 16.0],
                    1 => [-0.5, 0.125, 0.75, -1.0],
                    _ => [0.25, -0.5, 1.0, 0.75],
                },
            })
            .collect::<Vec<_>>();
        QuantizedMatrix::new(
            "tap",
            Geometry::linear(&[HEADS * width, 4]).unwrap(),
            &weights,
        )
        .unwrap()
    })
}

fn raw_qkv(width: usize, sequence: usize, token: usize, variant: usize) -> RowsByToken {
    std::array::from_fn(|plane| {
        (0..HEADS * width)
            .map(|column| match column {
                0..=3 if token == 0 => TIES[(column + 2 * sequence + variant) % 4],
                5 => 0,
                _ => {
                    ((column + 13 * plane + 7 * token + 19 * sequence + 23 * variant) % 41) as i32
                        * 613
                        - 12_345
                }
            })
            .collect()
    })
}

struct Token {
    qkv: RowsByToken,
    decays: Vec<i64>,
    read: Vec<i32>,
    count: u64,
}

fn cpu_sequence(weights: &[QuantizedMatrix; 3], raw: &[RowsByToken], width: usize) -> Vec<Token> {
    let mut states = [(); HEADS].map(|()| kda::HeadState::new(width).unwrap());
    raw.iter()
        .enumerate()
        .map(|(pos, _)| {
            let mut count = SaturationCounter::default();
            let qkv = std::array::from_fn(|plane| {
                let history = (0..HEADS * width)
                    .map(|column| {
                        std::array::from_fn(|lag| {
                            (pos + lag)
                                .checked_sub(3)
                                .map_or(0, |time| raw[time][plane][column])
                        })
                    })
                    .collect::<Vec<_>>();
                let projected = GroupProjector
                    .project_depthwise_batch(weights[plane].view(), &[history])
                    .unwrap()
                    .pop()
                    .unwrap();
                if pos == 0 {
                    assert_eq!(projected.saturations, 2);
                    for (column, &value) in projected.values[..4].iter().enumerate() {
                        assert_eq!(value, M * raw[pos][plane][column].signum());
                    }
                }
                assert_eq!(projected.values[4..6], [0, 0]);
                count.add(projected.saturations.into()).unwrap();
                projected
                    .values
                    .iter()
                    .map(|&value| silu(value, &mut count).unwrap())
                    .collect::<Vec<_>>()
            });
            let mut read = Vec::new();
            let mut decays = Vec::new();
            for (head, state) in states.iter_mut().enumerate() {
                let range = head * width..(head + 1) * width;
                let norm = kda::normalize_scaled(
                    &qkv[0][range.clone()],
                    &qkv[1][range.clone()],
                    width.min(64),
                )
                .unwrap();
                let decay = kda::decays(A_LOG[head], &vec![-1; width]).unwrap();
                read.extend(
                    state
                        .step(&norm, &qkv[2][range], &decay, sig_a(A).unwrap(), &mut count)
                        .unwrap(),
                );
                decays.extend(decay);
            }
            Token {
                qkv,
                decays,
                read,
                count: count.count() as u64,
            }
        })
        .collect()
}

#[test]
fn signed_convolution_cpu_fixture_covers_head_widths() {
    for width in [8, 64, 128] {
        let weights = tap_weights(width);
        let raw = (0..TOKENS)
            .map(|pos| raw_qkv(width, 0, pos, 0))
            .collect::<Vec<_>>();
        let output = cpu_sequence(&weights, &raw, width);
        assert!(output[0].count >= 6);
        assert_ne!(output[1].qkv[0], output[1].qkv[1]);
        assert_eq!(output[1].read.len(), HEADS * width);
    }
}

#[test]
#[ignore = "requires a CUDA device and NVRTC"]
fn resident_qkv_signed_ties_and_resume() {
    const TEST: &str = "resident_qkv_signed_ties_and_resume";
    let Some(mut device) = device(TEST) else {
        return;
    };
    for width in [8, 64, 128] {
        let channels = HEADS * width;
        let weights = tap_weights(width);
        let matrices = weights.each_ref().map(|matrix| {
            device
                .upload(PackedRows::weights(matrix.view()).unwrap(), false)
                .unwrap()
        });
        let layers = matrices.each_ref().map(|matrix| Layer {
            projection: Projection {
                matrix,
                first: 0,
                rows: channels,
            },
            group: 4,
        });
        let mut final_states = Vec::new();
        // Compare an uninterrupted group, single-token splits, then a fresh
        // group with the same sequence IDs and different projected rows.
        for (span, variant) in [(TOKENS, 0), (1, 0), (1, 1)] {
            let raw = [0, 1].map(|sequence| {
                (0..TOKENS)
                    .map(|token| raw_qkv(width, sequence, token, variant))
                    .collect::<Vec<_>>()
            });
            let expected = raw.each_ref().map(|raw| cpu_sequence(&weights, raw, width));
            let mut state = RecurrentState::new(2, HEADS, width).unwrap();
            for start in (0..TOKENS).step_by(span) {
                let runs = [
                    kda::Run {
                        sequence: 0,
                        rows: 0..span,
                    },
                    kda::Run {
                        sequence: 1,
                        rows: span..2 * span,
                    },
                ];
                let table = state.run_table(&runs, 2 * span).unwrap();
                let projected = [0, 1, 2].map(|plane| {
                    raw.iter()
                        .flat_map(|rows| {
                            rows[start..start + span]
                                .iter()
                                .map(|row| row[plane].as_slice())
                        })
                        .collect::<Vec<_>>()
                });
                let (_, host) = device
                    .body_recurrent(2 * span, 2, &mut state, |body| {
                        let table = body.upload_runs(table)?;
                        let q = body.rows(&projected[0], channels)?;
                        let k = body.rows(&projected[1], channels)?;
                        let v = body.rows(&projected[2], channels)?;
                        let [q, k, v] = body.convolve_qkv(&[q, k, v], layers, &table)?;
                        let f = body.rows(&vec![vec![-1; channels]; 2 * span], channels)?;
                        let beta = body.rows(&vec![[A; HEADS]; 2 * span], HEADS)?;
                        let bias = body.upload(vec![0; channels])?;
                        let a_log = body.upload(A_LOG.to_vec())?;
                        let norm = body.kda_norm(&q, &k, width, inverse_root(width.min(64))?)?;
                        let gates = body.kda_gates(&f, &beta, &bias, &a_log)?;
                        let read = body.recurrent(&table, &norm, &gates, &v, width)?;
                        for rows in [q, k, v, read] {
                            body.download(&rows)?;
                        }
                        body.download_wide(&gates)
                    })
                    .unwrap();
                for (row, cpu) in expected
                    .iter()
                    .flat_map(|rows| &rows[start..start + span])
                    .enumerate()
                {
                    let range = row * channels..(row + 1) * channels;
                    for (plane, projected) in cpu.qkv.iter().enumerate() {
                        assert_eq!(&host.values[plane][range.clone()], projected);
                    }
                    assert_eq!(&host.wide[0][range.clone()], cpu.decays);
                    assert_eq!(&host.values[3][range], cpu.read);
                    assert_eq!(host.counts[row], cpu.count);
                }
            }
            let storage = state.storage.as_ref().unwrap();
            let history = device
                .stream
                .clone_dtoh(storage.convolution.as_ref().unwrap())
                .unwrap();
            let saved = raw
                .iter()
                .flat_map(|sequence| {
                    (0..3).flat_map(move |plane| {
                        sequence[TOKENS - 3..]
                            .iter()
                            .flat_map(move |rows| rows[plane].iter().copied())
                    })
                })
                .collect::<Vec<_>>();
            assert_eq!(history, saved);
            final_states.push(device.stream.clone_dtoh(&storage.recurrence).unwrap());
        }
        assert_eq!(final_states[0], final_states[1]);
    }
    println!("\n{{\"test\":\"{TEST}\",\"passed\":true}}");
}
