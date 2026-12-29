use nacre_scorer::{
    A, GroupProjector, M, Projector, QuantizedMatrix, SaturationCounter,
    sparse::{
        attend_head_scaled, compress_pool, index_weights_scaled, pool_score_scaled, select_pools,
    },
};
use nacre_store::Geometry;

use super::*;

const TINY: SparseShape = SparseShape {
    heads: 2,
    key_width: 8,
    value_width: 8,
    index_heads: 2,
    index_width: 8,
    initial_key_width: 8,
    initial_index_heads: 2,
    initial_index_width: 8,
};

#[test]
fn sparse_plan_tracks_distinct_cache_extents_and_causal_positions() {
    let mut state = SparseState::new(&[5, 11], TINY).unwrap();
    let runs = [
        Run {
            sequence: 0,
            rows: 0..3,
        },
        Run {
            sequence: 1,
            rows: 3..4,
        },
    ];
    let plan = state.plan(&runs, 4).unwrap();
    assert_eq!(
        plan.words,
        [0, 0, 1, 0, 0, 2, 0, 0, 3, 5, 1, 1, 0, 0, 3, 1, 3, 4],
    );
    assert!(!plan.closes_pool);
    assert_eq!(plan.max_pools, 0);
    assert!(state.plan(&runs, 5).is_err());
    assert!(
        state
            .plan(
                &[Run {
                    sequence: 1,
                    rows: 0..12
                }],
                12
            )
            .is_err()
    );
    assert!(
        state
            .plan(
                &[
                    Run {
                        sequence: 1,
                        rows: 0..1
                    },
                    Run {
                        sequence: 0,
                        rows: 1..4
                    }
                ],
                4
            )
            .is_err()
    );

    state.sequences[0].visible = 3;
    let plan = state
        .plan(
            &[Run {
                sequence: 0,
                rows: 0..2,
            }],
            2,
        )
        .unwrap();
    assert!(plan.closes_pool);
    assert_eq!(plan.max_pools, 1);
    assert_eq!(plan.words, [0, 0, 4, 0, 0, 5, 0, 0, 2]);
}

struct Fixture {
    query: Vec<Vec<i32>>,
    kv: Vec<Vec<i32>>,
    index_query: Vec<Vec<i32>>,
    keys: Vec<Vec<i32>>,
    gates: Vec<Vec<i32>>,
    weights: Vec<Vec<i32>>,
}

impl Fixture {
    fn new(shape: SparseShape, length: usize, sequence: usize, grown: bool) -> Self {
        let mut fixture = Self {
            query: Vec::new(),
            kv: Vec::new(),
            index_query: Vec::new(),
            keys: Vec::new(),
            gates: Vec::new(),
            weights: Vec::new(),
        };
        for position in 0..length {
            let pool = position / POOL_SIZE;
            let order = ((pool + sequence) % 17) as i32;
            let sign = if position % 2 == 0 { 1 } else { -1 };
            let hot = grown && position % 5 != 0;
            let logit = if hot {
                M
            } else if grown {
                13
            } else {
                A / 4
            };
            let query = if !grown && matches!(position % 5, 1 | 2) {
                0
            } else {
                logit
            };
            fixture.query.push(
                (0..shape.heads)
                    .flat_map(|head| {
                        vec![if head % 2 == 0 { query } else { -query }; shape.key_width]
                    })
                    .collect(),
            );
            fixture.kv.push(
                (0..shape.heads)
                    .flat_map(|head| {
                        let key = if grown && position % 4 != 0 {
                            sign * M
                        } else {
                            sign * logit
                        };
                        (0..shape.key_width)
                            .map(move |_| key)
                            .chain(
                                (0..shape.value_width).map(move |channel| match channel % 6 {
                                    0 => M,
                                    1 => -M,
                                    2 => (position % 113 + 9 * sequence + head) as i32 * (A / 32),
                                    3 => (position % 4) as i32,
                                    4 => sign * (A + 1),
                                    _ => -((position + 31 * sequence + head) as i32),
                                }),
                            )
                    })
                    .collect(),
            );
            fixture.index_query.push(
                (0..shape.index_heads)
                    .flat_map(|head| {
                        vec![if head % 2 == 0 { query } else { -query }; shape.index_width]
                    })
                    .collect(),
            );
            fixture.keys.push(vec![
                if grown && hot {
                    M
                } else {
                    (order - 5) * (A / 32)
                };
                shape.index_width
            ]);
            fixture.gates.push(
                (0..shape.index_width)
                    .map(|column| {
                        if grown {
                            sign * M
                        } else {
                            (column % 7) as i32 * sign * 333
                        }
                    })
                    .collect(),
            );
            fixture.weights.push(
                (0..shape.index_heads)
                    .map(|head| {
                        if hot {
                            M
                        } else if head % 2 == 0 {
                            A
                        } else {
                            -A
                        }
                    })
                    .collect(),
            );
        }
        fixture
    }
}

struct Expected {
    scores: Vec<i32>,
    selected: Vec<i32>,
    output: Vec<i32>,
    clamps: u64,
}

fn expected(
    shape: SparseShape,
    fixture: &Fixture,
    ape: &[i32],
    checked: &[usize],
) -> BTreeMap<usize, Expected> {
    let mut result = BTreeMap::new();
    let mut pooled = Vec::new();
    for visible in 1..=*checked.last().unwrap() {
        let pos = visible - 1;
        let mut clamps = SaturationCounter::default();
        if visible.is_multiple_of(POOL_SIZE) {
            pooled.push(
                compress_pool(
                    &fixture.keys[visible - POOL_SIZE..visible],
                    &fixture.gates[visible - POOL_SIZE..visible],
                    ape,
                    &mut clamps,
                )
                .unwrap(),
            );
        }
        if checked.binary_search(&visible).is_err() {
            continue;
        }
        let weights = index_weights_scaled(
            &fixture.weights[pos],
            shape.initial_index_heads,
            &mut clamps,
        )
        .unwrap();
        let scores: Vec<_> = pooled
            .iter()
            .map(|pool| {
                pool_score_scaled(
                    &fixture.index_query[pos],
                    pool,
                    &weights,
                    shape.initial_index_width,
                    &mut clamps,
                )
                .unwrap()
            })
            .collect();
        let selection = select_pools(&scores, visible).unwrap();
        let mut selected: Vec<_> = selection.pools.into_iter().map(|id| id as i32).collect();
        selected.sort_unstable();
        let output = fixture.query[pos]
            .chunks_exact(shape.key_width)
            .enumerate()
            .flat_map(|(head, query)| {
                attend_head_scaled(
                    query,
                    &fixture.kv[..visible],
                    &selection.positions,
                    head,
                    shape.value_width,
                    shape.initial_key_width,
                    &mut clamps,
                )
                .unwrap()
            })
            .collect();
        result.insert(
            visible,
            Expected {
                scores,
                selected,
                output,
                clamps: clamps.count().try_into().unwrap(),
            },
        );
    }
    result
}

fn verify(
    device: &mut Device,
    shape: SparseShape,
    checked: &[&[usize]],
    slab: usize,
    grown: bool,
) -> Vec<BTreeMap<usize, Expected>> {
    let lengths: Vec<_> = checked.iter().map(|rows| *rows.last().unwrap()).collect();
    let fixtures: Vec<_> = lengths
        .iter()
        .enumerate()
        .map(|(sequence, &length)| Fixture::new(shape, length, sequence, grown))
        .collect();
    let ape: Vec<_> = (0..POOL_SIZE * shape.index_width)
        .map(|cell| {
            if grown {
                M
            } else {
                (cell % 7) as i32 * 888 - 1332
            }
        })
        .collect();
    verify_fixtures(device, shape, checked, slab, &fixtures, &ape)
}

fn verify_fixtures(
    device: &mut Device,
    shape: SparseShape,
    checked: &[&[usize]],
    slab: usize,
    fixtures: &[Fixture],
    ape: &[i32],
) -> Vec<BTreeMap<usize, Expected>> {
    let lengths: Vec<_> = fixtures.iter().map(|fixture| fixture.kv.len()).collect();
    let oracle: Vec<_> = fixtures
        .iter()
        .zip(checked)
        .map(|(fixture, &checked)| expected(shape, fixture, ape, checked))
        .collect();
    let mut state = SparseState::new(&lengths, shape).unwrap();
    let dimensions = state.dimensions;
    let columns = dimensions.heads_out;
    let mut weights = vec![0.0; 2 * columns];
    weights[0] = 0.25;
    weights[columns] = -0.5;
    weights[2 * columns - 1] = 0.125;
    let weights = QuantizedMatrix::new(
        "o_proj.weight",
        Geometry::linear(&[2, columns]).unwrap(),
        &weights,
    )
    .unwrap();
    let weights = weights.view();
    let matrix = device
        .upload(PackedRows::weights(weights).unwrap(), false)
        .unwrap();
    let output_projection = Layer {
        projection: Projection {
            matrix: &matrix,
            first: 0,
            rows: weights.rows,
        },
        group: weights.group_width(),
    };
    let mut seen = 0;
    while let Some(first) = state
        .sequences
        .iter()
        .position(|seq| seq.visible < seq.capacity)
    {
        let mut runs = Vec::new();
        let mut map = Vec::new();
        for (sequence, seq) in state.sequences.iter().enumerate().skip(first) {
            // Reserve a row for each of the other fixture sequences so the
            // kernel sees unequal runs while both caches are still active.
            let take =
                (seq.capacity - seq.visible).min(slab - map.len() - (lengths.len() - sequence - 1));
            if take > 0 {
                runs.push(Run {
                    sequence,
                    rows: map.len()..map.len() + take,
                });
                map.extend((seq.visible..seq.visible + take).map(|pos| (sequence, pos)));
            }
        }
        let refs = |field: fn(&Fixture) -> &[Vec<i32>]| {
            map.iter()
                .map(|&(seq, pos)| field(&fixtures[seq])[pos].as_slice())
                .collect::<Vec<_>>()
        };
        let capture_scores = map
            .iter()
            .any(|&(seq, pos)| oracle[seq].contains_key(&(pos + 1)));
        let ((score_width, has_selection), host) = device
            .body_sparse(map.len(), &runs, &mut state, |body, plan| {
                let query = body.rows(&refs(|f| &f.query), dimensions.q)?;
                let kv = body.rows(&refs(|f| &f.kv), dimensions.kv)?;
                let index_query = body.rows(&refs(|f| &f.index_query), dimensions.index_query)?;
                let index_key = body.rows(&refs(|f| &f.keys), shape.index_width)?;
                let index_gate = body.rows(&refs(|f| &f.gates), shape.index_width)?;
                let index_weights = body.rows(&refs(|f| &f.weights), shape.index_heads)?;
                let (out, scores, selected, _) = body.sparse_pipeline(
                    plan,
                    dimensions,
                    SparseInputs {
                        query: &query,
                        kv: &kv,
                        index_query: &index_query,
                        index_key: &index_key,
                        index_gate: &index_gate,
                        index_weights: &index_weights,
                    },
                    ape.to_vec(),
                    capture_scores,
                )?;
                body.download(&out)?;
                if let Some(scores) = &scores {
                    body.download(scores)?;
                }
                if let Some(selected) = &selected {
                    body.download(selected)?;
                }
                let projected = body.project_one(&out, output_projection)?;
                body.download(&projected)?;
                Ok((
                    scores.as_ref().map_or(0, |rows| rows.width),
                    selected.is_some(),
                ))
            })
            .unwrap();
        for (row, &(seq, pos)) in map.iter().enumerate() {
            let Some(expected) = oracle[seq].get(&(pos + 1)) else {
                continue;
            };
            let context = (seq, pos + 1);
            let out_width = dimensions.heads_out;
            assert_eq!(
                host.values[0][row * out_width..][..out_width],
                expected.output,
                "{context:?}"
            );
            let projected = GroupProjector.project(weights, &expected.output).unwrap();
            assert_eq!(
                host.values.last().unwrap()[row * weights.rows..][..weights.rows],
                projected.values,
                "{context:?}",
            );
            assert_eq!(
                host.counts[row],
                expected.clamps + projected.saturations,
                "{context:?}",
            );
            if score_width > 0 {
                assert_eq!(
                    host.values[1][row * score_width..][..expected.scores.len()],
                    expected.scores,
                    "{context:?}",
                );
            } else {
                assert!(expected.scores.is_empty());
            }
            if has_selection {
                assert_eq!(
                    host.values[2][row * SELECTED_POOLS..][..expected.selected.len()],
                    expected.selected,
                    "{context:?}",
                );
            } else {
                assert_eq!(expected.selected.len(), expected.scores.len());
            }
            seen += 1;
        }
    }
    assert_eq!(seen, checked.iter().map(|rows| rows.len()).sum::<usize>());
    oracle
}

#[test]
#[ignore = "requires a CUDA device and NVRTC"]
fn sparse_attention_requested_lengths_and_equal_maximal_logits() {
    let name = "sparse_attention_requested_lengths_and_equal_maximal_logits";
    let Some(mut device) = super::super::tests::device(name) else {
        return;
    };
    let checked = &[
        &[3][..],
        &[3, 4],
        &[247, 248, 249, 250],
        &[2048, 2049, 2050, 2051],
        &[2051, 2052],
    ];
    let fixtures: Vec<_> = checked
        .iter()
        .enumerate()
        .map(|(sequence, prefixes)| {
            let length = *prefixes.last().unwrap();
            let mut fixture = Fixture::new(TINY, length, sequence, false);
            for row in &mut fixture.query {
                row.fill(M);
            }
            for row in &mut fixture.index_query {
                row.fill(0);
            }
            let stride = TINY.key_width + TINY.value_width;
            for (position, row) in fixture.kv.iter_mut().enumerate() {
                for head in row.chunks_exact_mut(stride) {
                    head[..TINY.key_width].fill(M);
                    // Give each incomplete-pool token its own channel so its
                    // inclusion changes the exact output even over 2,051 terms.
                    for tail in 0..3 {
                        head[TINY.key_width + 2 + tail] = if position == length / 4 * 4 + tail {
                            M
                        } else {
                            0
                        };
                    }
                }
            }
            fixture
        })
        .collect();
    let ape = vec![0; POOL_SIZE * TINY.index_width];
    let oracle = verify_fixtures(&mut device, TINY, checked, 33, &fixtures, &ape);
    let wide = &oracle[3][&2051];
    assert_eq!(wide.clamps, (2051 * TINY.heads) as u64);
    assert_eq!(&wide.output[..2], &[M, -M]);
    assert_eq!(&wide.output[2..5], &[8180; 3]);
    assert_eq!(oracle[4][&2052].scores, vec![0; 513]);
    assert_eq!(oracle[4][&2052].selected, (0..512).collect::<Vec<_>>());
    println!(r#"{{"test":"{name}","status":"passed","equal_maximal_terms":2051}}"#);
}

#[test]
#[ignore = "requires a CUDA device and NVRTC"]
fn sparse_attention_ties_tail_and_prefix_boundaries() {
    let name = "sparse_attention_ties_tail_and_prefix_boundaries";
    let Some(mut device) = super::super::tests::device(name) else {
        return;
    };
    let checked = &[
        &[1, 3, 4, 5, 2047, 2048, 2050, 2051, 2052, 2053, 2123, 2125][..],
        &[1, 3, 4, 7][..],
    ];
    let oracle = verify(&mut device, TINY, checked, 33, false);
    assert_eq!(oracle[0][&2052].scores, vec![0; 513]);
    assert_eq!(oracle[0][&2052].selected, (0..512).collect::<Vec<_>>());
    assert!(oracle[0][&2125].selected.contains(&529));
    assert!(oracle[0][&2125].scores.iter().any(|&score| score < 0));
    println!(
        r#"
{{"test":"{name}","status":"passed","checked_prefixes":16}}"#
    );
}

#[test]
#[ignore = "requires a CUDA device and NVRTC"]
fn sparse_attention_grown_widths_and_clamps() {
    let name = "sparse_attention_grown_widths_and_clamps";
    let Some(mut device) = super::super::tests::device(name) else {
        return;
    };
    let shape = SparseShape {
        heads: 3,
        key_width: 128,
        value_width: 192,
        index_heads: 8,
        index_width: 128,
        initial_key_width: 64,
        initial_index_heads: 4,
        initial_index_width: 64,
    };
    let oracle = verify(&mut device, shape, &[&[1, 4, 5, 6, 8, 9, 17, 69]], 7, true);
    assert!(oracle[0][&4].clamps > 0);
    assert!(oracle[0][&5].scores.contains(&M));
    let current_scales = SparseShape {
        initial_key_width: shape.key_width,
        initial_index_heads: shape.index_heads,
        initial_index_width: shape.index_width,
        ..shape
    };
    let fixture = Fixture::new(shape, 6, 0, true);
    let alternative = expected(
        current_scales,
        &fixture,
        &vec![M; 4 * shape.index_width],
        &[6],
    );
    assert_ne!(oracle[0][&6].scores, alternative[&6].scores);
    assert_ne!(oracle[0][&6].output, alternative[&6].output);
    // 32,768 maximal products sum to 2^63 before inverse-root scaling.
    let wide = SparseShape {
        heads: 1,
        key_width: 32_768,
        index_width: 32_768,
        ..TINY
    };
    let oracle = verify(&mut device, wide, &[&[1, 4, 5]], 3, true);
    assert!(oracle[0][&4].clamps > 0);
    println!(
        r#"
{{"test":"{name}","status":"passed","checked_prefixes":11}}"#
    );
}

#[test]
#[ignore = "requires a CUDA device and NVRTC"]
fn sparse_attention_long_context_and_wide_mass_sum() {
    let name = "sparse_attention_long_context_and_wide_mass_sum";
    let Some(mut device) = super::super::tests::device(name) else {
        return;
    };
    let oracle = verify(
        &mut device,
        TINY,
        &[&[513, 2049, 4096, 8192, 8193, 8195]],
        64,
        false,
    );
    assert_eq!(oracle[0][&8193].scores, vec![0; 2048]);
    assert_eq!(oracle[0][&8193].output[..2], [M, -M]);
    assert!(oracle[0][&8195].selected.iter().any(|&id| id > 512));
    println!(
        r#"
{{"test":"{name}","status":"passed","visible":8195,"checked_prefixes":6}}"#
    );
}
