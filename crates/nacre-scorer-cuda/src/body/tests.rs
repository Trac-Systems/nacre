use nacre_scorer::{
    GroupProjector, Projector, QuantizedMatrix, SaturationCounter,
    forward::device::RmsProjection,
    nonlinear::{layer_norm, rms_fixed},
};
use nacre_store::Geometry;

use super::*;

fn body_projector<'a>(weights: impl IntoIterator<Item = ProjectionWeights<'a>>) -> CudaProjector {
    let projector = CudaProjector::from_projections(0, weights).unwrap();
    projector
        .lock_device()
        .unwrap()
        .prepare_head_table()
        .unwrap();
    projector
}

const SPARSE_BRANCHES: [&str; 6] = [
    "q_b_proj.weight",
    "kv_b_proj.weight",
    "indexer.wq_b.weight",
    "indexer.wk.weight",
    "indexer.index_kpool_compress_gate",
    "indexer.weights_proj.weight",
];

struct SparseFixture {
    matrices: [QuantizedMatrix; 9],
    shape: SparseShape,
    q_gain: Vec<i32>,
    kv_gain: Vec<i32>,
    index_gain: Vec<i32>,
    index_bias: Vec<i32>,
    ape: Vec<i32>,
}

impl SparseFixture {
    fn new(grown: bool, hot: Option<usize>) -> Self {
        let (q_rank, kv_rank, index_width) = if grown { (320, 192, 128) } else { (64, 64, 64) };
        let shape = SparseShape {
            heads: 2,
            key_width: 64,
            value_width: 64,
            index_heads: 2,
            index_width,
            initial_key_width: 64,
            initial_index_heads: 2,
            initial_index_width: 64,
        };
        let make = |name, rows, columns, entries: &[(usize, usize, f32)]| {
            let mut weights = vec![0.0; rows * columns];
            for &(row, column, value) in entries {
                weights[row * columns + column] = value;
            }
            QuantizedMatrix::new(name, Geometry::linear(&[rows, columns]).unwrap(), &weights)
                .unwrap()
        };
        let q = make("q_a_proj.weight", q_rank, 32, &[(0, 0, 1.0), (1, 1, 1.0)]);
        let kv = make(
            "kv_a_proj_with_mqa.weight",
            kv_rank,
            32,
            &[(0, 0, 1.0), (1, 1, 1.0)],
        );
        let extents = [
            (128, q_rank),
            (256, kv_rank),
            (2 * index_width, q_rank),
            (index_width, 32),
            (index_width, 32),
            (2, 32),
        ];
        let [q_b, kv_b, index_query, index_key, index_gate, index_weights] =
            std::array::from_fn(|branch| {
                let (rows, columns) = extents[branch];
                let entries = if hot == Some(branch) {
                    vec![(0, 0, 16.0), (0, 1, 16.0)]
                } else if grown && branch == 3 {
                    (0..index_width)
                        .map(|row| (row, 2 + row % 2, (1 + row / 32) as f32 / 4.0))
                        .collect()
                } else if grown && branch == 1 {
                    vec![(0, 0, 0.125), (64, 0, 0.25), (65, 1, -0.5), (192, 1, 0.375)]
                } else if grown && branch != 5 {
                    vec![(0, 0, 0.125), (1, 1, -0.25)]
                } else {
                    Vec::new()
                };
                make(SPARSE_BRANCHES[branch], rows, columns, &entries)
            });
        let output = make(
            "o_proj.weight",
            2,
            128,
            if grown {
                &[(0, 0, 1.0), (1, 64, 1.0)]
            } else {
                &[]
            },
        );
        let index_bias = (0..index_width)
            .map(|i| {
                if grown {
                    (i / 64) as i32 * (A / 4) + (i % 5) as i32 * (A / 32)
                } else {
                    0
                }
            })
            .collect();
        Self {
            matrices: [
                q,
                kv,
                q_b,
                kv_b,
                index_query,
                index_key,
                index_gate,
                index_weights,
                output,
            ],
            shape,
            q_gain: vec![16 * A; q_rank],
            kv_gain: vec![16 * A; kv_rank],
            index_gain: vec![A; index_width],
            index_bias,
            ape: vec![0; 4 * index_width],
        }
    }

    fn views(&self) -> [ProjectionWeights<'_>; 9] {
        self.matrices.each_ref().map(QuantizedMatrix::view)
    }

    fn cpu_branches(&self, x: &[i32]) -> ([Vec<i32>; 6], [u128; 6]) {
        let [q_a, kv_a, q_b, kv_b, query, key, gate, weights, _] = self.views();
        let mut counts = [SaturationCounter::default(); 6];
        let project = |weights, input: &[i32], count: &mut SaturationCounter| {
            let output = GroupProjector.project(weights, input).unwrap();
            count.add(output.saturations.into()).unwrap();
            output.values
        };
        let a = project(q_a, x, &mut counts[0]);
        let z = project(kv_a, x, &mut counts[1]);
        let a = rms_fixed(&a, Some(&self.q_gain), 64, &mut counts[0]).unwrap();
        let z = rms_fixed(&z, Some(&self.kv_gain), 64, &mut counts[1]).unwrap();
        let key = project(key, x, &mut counts[3])
            .as_chunks::<64>()
            .0
            .iter()
            .zip(self.index_gain.as_chunks::<64>().0)
            .zip(self.index_bias.as_chunks::<64>().0)
            .flat_map(|((key, gain), bias)| layer_norm(key, gain, bias, &mut counts[3]).unwrap())
            .collect();
        (
            [
                project(q_b, &a, &mut counts[0]),
                project(kv_b, &z, &mut counts[1]),
                project(query, &a, &mut counts[2]),
                key,
                project(gate, x, &mut counts[4]),
                project(weights, x, &mut counts[5]),
            ],
            counts.map(|count| count.count()),
        )
    }

    fn batch<'a>(
        &'a self,
        query: &'a [ProjectionWeights<'a>],
        kv: &'a [ProjectionWeights<'a>],
    ) -> SparseBatch<'a> {
        let [q_a, kv_a, _, _, _, key, gate, weights, output] = self.views();
        SparseBatch {
            query: RmsProjection {
                projection: q_a,
                next: query,
                gain: &self.q_gain,
                divisor: 64,
            },
            key_value: RmsProjection {
                projection: kv_a,
                next: kv,
                gain: &self.kv_gain,
                divisor: 64,
            },
            index_key: key,
            index_gain: &self.index_gain,
            index_bias: &self.index_bias,
            index_branches: [gate, weights],
            ape: &self.ape,
            output,
        }
    }

    fn run(
        &self,
        rows: &[Vec<i32>],
        slabs: &[std::ops::Range<usize>],
        compact_counts: bool,
        check: impl Fn(usize, &Staging, &[Vec<i32>]),
    ) {
        let projector = body_projector(self.views());
        let mut state = Sparse {
            projector: &projector,
            state: SparseState::new(&[rows.len()], self.shape).unwrap(),
            index_norm_width: self.shape.initial_index_width,
        };
        let [_, _, q, kv, query, ..] = self.views();
        for slab in slabs {
            let runs = [Run {
                sequence: 0,
                rows: 0..slab.len(),
            }];
            let (output, host) = state
                .advance_with(
                    &runs,
                    self.batch(&[q, query], &[kv]),
                    WarmInput::Host(&rows[slab.clone()]),
                    compact_counts,
                    |body, inputs| {
                        for rows in [
                            inputs.query,
                            inputs.kv,
                            inputs.index_query,
                            inputs.index_key,
                            inputs.index_gate,
                            inputs.index_weights,
                        ] {
                            body.download(rows)?;
                        }
                        Ok(())
                    },
                )
                .unwrap();
            let output = projector.readback(&output).unwrap();
            check(slab.start, &host, &output);
        }
    }
}

fn isolated_sparse_input() -> [Vec<i32>; 1] {
    let mut row = vec![0; 32];
    row[..2].fill(16 * A);
    [row]
}

fn isolated_sparse_oracle(fixture: &SparseFixture, row: &[i32], hot: usize) -> [Vec<i32>; 6] {
    let (branches, counts) = fixture.cpu_branches(row);
    assert_eq!(counts, std::array::from_fn(|i| u128::from(i == hot)));
    branches
}

#[test]
fn sparse_isolated_branch_fixtures_count_one_cpu_clamp() {
    let [row] = isolated_sparse_input();
    for hot in 0..SPARSE_BRANCHES.len() {
        isolated_sparse_oracle(&SparseFixture::new(false, Some(hot)), &row, hot);
    }
}

#[test]
#[ignore = "requires a CUDA device and NVRTC"]
fn sparse_isolated_branch_aggregate_matches_cpu() {
    const TEST: &str = "sparse_isolated_branch_aggregate_matches_cpu";
    if !crate::tests::cuda_device_or_skip(TEST) {
        return;
    }
    let input = isolated_sparse_input();
    for (hot, name) in SPARSE_BRANCHES.into_iter().enumerate() {
        let fixture = SparseFixture::new(false, Some(hot));
        let branches = isolated_sparse_oracle(&fixture, &input[0], hot);
        fixture.run(
            &input,
            std::slice::from_ref(&(0..1)),
            false,
            |_, host, output| {
                assert_eq!(host.values, branches, "{name}");
                assert_eq!(host.counts, [1], "{name}");
                assert_eq!(output, [vec![0; 2]], "{name}");
            },
        );
    }
    println!("\n{{\"test\":\"{TEST}\",\"passed\":true}}");
}

#[test]
#[ignore = "requires a CUDA device and NVRTC"]
fn pending_update_finish_counts() {
    use nacre_scorer::{mixing, nonlinear::rms_fixed};

    const TEST: &str = "pending_update_finish_counts";
    const H: usize = 768;
    const LOCAL: usize = 512;
    if !crate::tests::cuda_device_or_skip(TEST) {
        return;
    }
    let projection = QuantizedMatrix::new(
        "layers.0.hc_ffn_fn",
        Geometry::linear(&[24, 4 * LOCAL]).unwrap(),
        &vec![0.0; 24 * 4 * LOCAL],
    )
    .unwrap();
    let projector = body_projector([projection.view()]);
    let mut gain = vec![0; H];
    gain[0] = 16 * A;
    gain[H - 1] = A;
    let collapse_gain = vec![A; LOCAL];
    let mut module = vec![0; LOCAL];
    module[0] = M;
    let scale = [0; 3];
    let base = [0; 24];
    for tail in [0, M / 2] {
        let mut old = vec![0; 4 * H];
        for (stream, values) in old.as_chunks_mut::<H>().0.iter_mut().enumerate() {
            values[0] = M;
            values[H - 1] = tail / (stream as i32 + 1);
        }
        let mut mix_count = SaturationCounter::default();
        let mix = mixing::mix(&[0; 24], &scale, &base, &mut mix_count).unwrap();
        let collapsed = mix.collapse(&old, &mut mix_count).unwrap();
        let hidden = rms_fixed(&collapsed, Some(&collapse_gain), LOCAL, &mut mix_count).unwrap();
        let mut update_count = SaturationCounter::default();
        let updated = mix.update(&old, &module, &mut update_count).unwrap();
        let mut head_count = SaturationCounter::default();
        let mean = mixing::head_mean(&updated).unwrap();
        let expected = rms_fixed(&mean, Some(&gain), LOCAL, &mut head_count).unwrap();
        assert_eq!(update_count.count(), 4);
        assert_eq!(head_count.count(), 1);
        assert_eq!(expected[H - 1] == 0, tail == 0);

        let mut streams = projector.streams(vec![old]).unwrap();
        let gpu = streams
            .collapse(MixCollapse {
                projection: projection.view(),
                scale: &scale,
                base: &base,
                gain: &collapse_gain,
                initial_width: LOCAL,
            })
            .unwrap();
        assert_eq!(projector.readback(&*gpu.storage).unwrap(), [hidden]);
        assert_eq!(&*gpu.saturations, &[mix_count.count() as u64]);
        let module = if tail == 0 {
            WarmSlab::Host(vec![module.clone()])
        } else {
            let (rows, _) = projector
                .body_stage(
                    1,
                    |stats| &mut stats.other,
                    |body| body.rows(std::slice::from_ref(&module), LOCAL),
                )
                .unwrap();
            WarmSlab::Resident(Box::new(rows))
        };
        streams.update(module).unwrap();
        // A bypass makes no stream calls. Finish sees the pending update.
        let (output, mixing) = streams.finish(&gain, LOCAL).unwrap();
        assert_eq!(&*mixing, &[4]);
        assert_eq!(&*output.saturations, &[1]);
        assert_eq!(projector.readback(&*output.storage).unwrap(), [expected]);
    }
    println!("\n{{\"test\":\"{TEST}\",\"update_clamps\":4,\"head_clamps\":1}}");
}

#[test]
#[ignore = "requires a CUDA device and NVRTC"]
fn sparse_grown_groups_and_branch_counts() {
    const TEST: &str = "sparse_grown_groups_and_branch_counts";
    if !crate::tests::cuda_device_or_skip(TEST) {
        return;
    }
    check_grown_sparse(true);
    println!("\n{{\"test\":\"{TEST}\",\"passed\":true}}");
}

#[test]
fn grown_sparse_cpu_fixture_has_tied_pools_and_isolated_clamps() {
    check_grown_sparse(false);
}

fn check_grown_sparse(run_device: bool) {
    use nacre_scorer::sparse::{
        POOL_SIZE, attend_head_scaled, compress_pool, index_weights_scaled, pool_score_scaled,
        select_pools,
    };
    let input = (0..9)
        .map(|pos| {
            let mut row = vec![0; 32];
            row[0] = 16 * A;
            row[1] = (13 + pos % 4) * A;
            row[2] = (2 + pos % 4) * A;
            row[3] = (-4 + pos % 4) * A;
            row
        })
        .collect::<Vec<_>>();
    for (hot, hot_name) in SPARSE_BRANCHES.into_iter().enumerate() {
        let fixture = SparseFixture::new(true, Some(hot));
        let oracle = input
            .iter()
            .map(|row| isolated_sparse_oracle(&fixture, row, hot))
            .collect::<Vec<_>>();
        let key = GroupProjector
            .project(fixture.views()[5], &input[0])
            .unwrap()
            .values;
        let normalized_together = layer_norm(
            &key,
            &fixture.index_gain,
            &fixture.index_bias,
            &mut SaturationCounter::default(),
        )
        .unwrap();
        assert_ne!(oracle[0][3], normalized_together);

        let kv = oracle.iter().map(|row| row[1].clone()).collect::<Vec<_>>();
        let keys = oracle.iter().map(|row| row[3].clone()).collect::<Vec<_>>();
        let gates = oracle.iter().map(|row| row[4].clone()).collect::<Vec<_>>();
        let mut pools = Vec::new();
        let mut counts = Vec::new();
        let mut outputs = Vec::new();
        for (pos, row) in oracle.iter().enumerate() {
            let visible = pos + 1;
            let mut count = SaturationCounter::default();
            count.add(1).unwrap();
            if visible.is_multiple_of(POOL_SIZE) {
                let range = visible - POOL_SIZE..visible;
                pools.push(
                    compress_pool(
                        &keys[range.clone()],
                        &gates[range],
                        &fixture.ape,
                        &mut count,
                    )
                    .unwrap(),
                );
            }
            let weights =
                index_weights_scaled(&row[5], fixture.shape.initial_index_heads, &mut count)
                    .unwrap();
            let scores = pools
                .iter()
                .map(|pool| {
                    pool_score_scaled(
                        &row[2],
                        pool,
                        &weights,
                        fixture.shape.initial_index_width,
                        &mut count,
                    )
                    .unwrap()
                })
                .collect::<Vec<_>>();
            if visible >= 2 * POOL_SIZE {
                assert_eq!(scores[0], scores[1]);
            }
            let selected = select_pools(&scores, visible).unwrap();
            let attended = row[0]
                .chunks_exact(fixture.shape.key_width)
                .enumerate()
                .flat_map(|(head, query)| {
                    attend_head_scaled(
                        query,
                        &kv[..visible],
                        &selected.positions,
                        head,
                        fixture.shape.value_width,
                        fixture.shape.initial_key_width,
                        &mut count,
                    )
                    .unwrap()
                })
                .collect::<Vec<_>>();
            let projected = GroupProjector
                .project(fixture.views()[8], &attended)
                .unwrap();
            count.add(projected.saturations.into()).unwrap();
            outputs.push(projected.values);
            counts.push(count.count() as u64);
        }
        // The clipped KV key remains observable in the branch check even
        // when all its values are zero for that isolated fixture.
        if hot != 1 {
            assert!(outputs.iter().flatten().any(|&value| value != 0));
        }
        if run_device {
            let compact_counts = hot == 0;
            fixture.run(
                &input,
                &[0..3, 3..9],
                compact_counts,
                |start, host, actual| {
                    let end = start + actual.len();
                    for (branch, name) in SPARSE_BRANCHES.into_iter().enumerate() {
                        let expected = oracle[start..end]
                            .iter()
                            .flat_map(|row| row[branch].iter().copied())
                            .collect::<Vec<_>>();
                        assert_eq!(
                            host.values[branch], expected,
                            "branch {name}, hot {hot_name}",
                        );
                    }
                    if compact_counts {
                        assert_eq!(host.counts, [counts[start..end].iter().sum::<u64>()]);
                    } else {
                        assert_eq!(host.counts, counts[start..end]);
                    }
                    assert_eq!(actual, &outputs[start..end]);
                },
            );
        }
    }
}

use nacre_model::ExpertSlot;
use nacre_scorer::{
    forward::device::RoutedSlot,
    jobs::token_loss,
    kda::{self, HeadState},
    mixing::{self, Mix},
    nonlinear::{sig_a, silu},
    routing,
};
use std::time::{Duration, Instant};

use crate::ffi::body::{
    LayerTrace, ProjectionLaunch, authenticated_projection_slice, check_full_linear_snapshots,
    expert_projection_oracle, layer_intervals, trace_layer, with_projection_store,
};

struct LinearSlice {
    residual: usize,
    local: usize,
    base_hidden: usize,
    heads: usize,
    width: usize,
    base_width: usize,
    mix: [QuantizedMatrix; 2],
    mix_scale: [[i32; 3]; 2],
    mix_base: [[i32; 24]; 2],
    hidden_gain: Vec<i32>,
    head_gain: Vec<i32>,
    qkv: [QuantizedMatrix; 3],
    taps: [QuantizedMatrix; 3],
    gates: [QuantizedMatrix; 5],
    decay_bias: Vec<i32>,
    a_log: Vec<i32>,
    kda_gain: Vec<i32>,
    output: QuantizedMatrix,
    networks: [[QuantizedMatrix; 3]; 4],
    router: QuantizedMatrix,
    slots: Vec<ExpertSlot>,
    correction: Vec<i32>,
}

fn slice_projection(
    store: &nacre_store::Store,
    name: &str,
    rows: usize,
    columns: usize,
    phase: usize,
) -> QuantizedMatrix {
    let mut weights = vec![0.0; rows * columns];
    for (row, cells) in weights.chunks_exact_mut(columns).enumerate() {
        let j = (row + phase) % columns;
        cells[(j + 1) % columns] = -0.375;
        cells[j] = [1.25, -0.5, 0.75, 0.25][(row + phase) % 4];
        if columns >= 128 && row.is_multiple_of(9) {
            cells[(j + 64) % columns] = 0.125;
        }
    }
    authenticated_projection_slice(
        store,
        name,
        Geometry::linear(&[rows, columns]).unwrap(),
        weights,
    )
}

impl LinearSlice {
    fn new(shape: &str) -> Self {
        with_projection_store(|store| Self::load_slice(store, shape))
    }

    fn load_slice(store: &nacre_store::Store, shape: &str) -> Self {
        let (residual, local, base_hidden, heads, width, base_width, dense, expert, slots) =
            match shape {
                "tiny" => (16, 16, 16, 2, 8, 8, 48, 16, 12),
                "grown" => (768, 512, 512, 2, 128, 64, 528, 144, 33),
                "launch" => (512, 512, 512, 8, 64, 64, 1536, 512, 32),
                _ => unreachable!(),
            };
        let channels = heads * width;
        let network = |name, inner, phase| {
            ["gate_proj", "up_proj", "down_proj"]
                .into_iter()
                .enumerate()
                .map(|(i, part)| {
                    let (rows, columns) = if i == 2 {
                        (local, inner)
                    } else {
                        (inner, local)
                    };
                    slice_projection(
                        store,
                        &format!("{name}.{part}.weight"),
                        rows,
                        columns,
                        phase + i,
                    )
                })
                .collect::<Vec<_>>()
                .try_into()
                .ok()
                .unwrap()
        };
        Self {
            residual,
            local,
            base_hidden,
            heads,
            width,
            base_width,
            mix: ["attn", "ffn"]
                .map(|site| slice_projection(store, &format!("hc_{site}_fn"), 24, 4 * local, 0)),
            mix_scale: [[A, -A / 2, A / 4], [A / 2, A, -A]],
            mix_base: std::array::from_fn(|site| {
                std::array::from_fn(|i| (i as i32 - 10 + site as i32) * A / 16)
            }),
            hidden_gain: (0..local)
                .map(|i| if i % 2 == 0 { A } else { 2 * A })
                .collect(),
            head_gain: vec![A; residual],
            qkv: ["q", "k", "v"].map(|name| {
                slice_projection(
                    store,
                    &format!("{name}_proj.weight"),
                    channels,
                    local,
                    name.as_bytes()[0] as usize,
                )
            }),
            taps: ["q", "k", "v"].map(|name| {
                let taps = (0..channels)
                    .flat_map(|i| {
                        if i % 2 == 0 {
                            [0.125, -0.25, 0.5, 1.0]
                        } else {
                            [-0.25, 0.5, 0.125, 1.5]
                        }
                    })
                    .collect::<Vec<_>>();
                authenticated_projection_slice(
                    store,
                    &format!("{name}_conv1d.weight"),
                    Geometry::linear(&[channels, 4]).unwrap(),
                    taps,
                )
            }),
            gates: [
                ("f_a", width, local),
                ("f_b", channels, width),
                ("beta", heads, local),
                ("g_a", width, local),
                ("g_b", channels, width),
            ]
            .map(|(name, rows, columns)| {
                slice_projection(store, &format!("{name}_proj.weight"), rows, columns, 2)
            }),
            decay_bias: (0..channels).map(|i| [A / 2, -A, A / 7][i % 3]).collect(),
            a_log: (0..heads).map(|i| [-16 * A, 16 * A, 0][i % 3]).collect(),
            kda_gain: vec![A; width],
            output: slice_projection(store, "o_proj.weight", local, channels, 4),
            networks: [
                network("dense", dense, 1),
                network("shared", expert, 2),
                network("expert_a", expert, 3),
                network("expert_b", expert, 12),
            ],
            router: slice_projection(store, "router.weight", slots, local, 5),
            slots: (0..slots)
                .map(|i| ExpertSlot {
                    id: (i * 16) as u32,
                    enabled: i != 2,
                })
                .collect(),
            correction: (0..slots)
                .map(|i| if i == 2 { M } else { (i % 4) as i32 * A / 16 })
                .collect(),
        }
    }

    fn input(&self, sequence: usize, position: usize) -> Vec<i32> {
        (0..4 * self.residual)
            .map(|index| {
                let stream = index / self.residual;
                let column = index % self.residual;
                if column == self.residual - 1 {
                    M / (1 + stream as i32)
                } else if column.is_multiple_of(7) {
                    [M, -M + 1, 21 * A, -3 * A][(column + sequence + position + stream) % 4]
                } else {
                    ((column + sequence * 17 + position * 13 + stream * 7) % 43) as i32 * 157 - 2000
                }
            })
            .collect()
    }

    fn mix_args(&self, site: usize) -> MixCollapse<'_> {
        MixCollapse {
            projection: self.mix[site].view(),
            scale: &self.mix_scale[site],
            base: &self.mix_base[site],
            gain: &self.hidden_gain,
            initial_width: self.base_hidden,
        }
    }

    fn recurrence_args<'a>(&'a self, hidden: WarmInput<'a>) -> KdaBatch<'a> {
        KdaBatch {
            hidden,
            qkv_weights: self.qkv.each_ref().map(QuantizedMatrix::view),
            tap_weights: self.taps.each_ref().map(QuantizedMatrix::view),
            gate_weights: self.gates.each_ref().map(QuantizedMatrix::view),
            output: self.output.view(),
            bias: &self.decay_bias,
            a_log: &self.a_log,
            gain: &self.kda_gain,
            initial_width: self.base_width,
        }
    }

    fn expert(&self, index: usize) -> [ProjectionWeights<'_>; 3] {
        self.networks[2 + index % 2]
            .each_ref()
            .map(QuantizedMatrix::view)
    }

    fn cuda(&self, routed: bool) -> CudaProjector {
        let weights = self
            .mix
            .iter()
            .chain(&self.qkv)
            .chain(&self.taps)
            .chain(&self.gates)
            .chain([&self.output, &self.router])
            .chain(self.networks.iter().flatten());
        let mut gpu =
            CudaProjector::from_projections(0, weights.map(QuantizedMatrix::view)).unwrap();
        let bind = {
            let mut device = gpu.lock_device().unwrap();
            device.prepare_head_table().unwrap();
            device.prepare_body_tables().unwrap();
            routed.then(|| {
                let experts = self
                    .slots
                    .iter()
                    .enumerate()
                    .map(|(index, slot)| {
                        slot.enabled
                            .then(|| gpu.network_layers(self.expert(index)).unwrap())
                    })
                    .collect::<Vec<_>>();
                device
                    .bind_experts(
                        &self.slots,
                        &self.correction,
                        &experts,
                        self.local,
                        self.local,
                    )
                    .unwrap()
            })
        };
        if let Some(binding) = bind {
            Arc::get_mut(&mut gpu.matrices)
                .unwrap()
                .get_mut(self.router.view().name)
                .unwrap()
                .experts = Some(binding);
        }
        let mut device = gpu.lock_device().unwrap();
        device.configure_warm(gpu.matrices.clone(), true);
        device.take_submission_stats();
        drop(device);
        gpu
    }
}

struct LinearSequence {
    history: [[Vec<i32>; 3]; 3],
    heads: Vec<HeadState>,
}

impl LinearSequence {
    fn new(slice: &LinearSlice) -> Self {
        Self {
            history: std::array::from_fn(|_| {
                std::array::from_fn(|_| vec![0; slice.heads * slice.width])
            }),
            heads: (0..slice.heads)
                .map(|_| HeadState::new(slice.width).unwrap())
                .collect(),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct LinearRow {
    trace: LayerTrace,
    counts: [u64; 6],
    histogram: Vec<u64>,
    hidden: Vec<i32>,
}

fn row_trace<T: Copy + Into<i64>>(trace: &mut LayerTrace, name: &'static str, values: &[T]) {
    trace.push((name, values.iter().copied().map(Into::into).collect()));
}

fn count_trace(trace: &mut LayerTrace, name: &'static str, count: &SaturationCounter) {
    trace.push((name, vec![i64::try_from(count.count()).unwrap()]));
}

fn collapse_reference(
    slice: &LinearSlice,
    trace: &mut LayerTrace,
    site: usize,
    input: &[i32],
    count: &mut SaturationCounter,
) -> (Vec<i32>, Mix) {
    let args = slice.mix_args(site);
    let normalized = rms_fixed(input, None, 4 * args.initial_width, count).unwrap();
    let gathered = normalized
        .chunks_exact(slice.residual)
        .flat_map(|stream| &stream[..slice.local])
        .copied()
        .collect::<Vec<_>>();
    row_trace(trace, "mix.gather_rms", &gathered);
    let logits = expert_projection_oracle(args.projection, &gathered, count);
    row_trace(trace, "mix.projected", &logits);
    let mix = mixing::mix(&logits, args.scale, args.base, count).unwrap();
    let coeff = [
        mix.pre.as_slice(),
        mix.post.as_slice(),
        mix.matrix.as_flattened(),
    ]
    .concat();
    row_trace(trace, "mix.coefficients", &coeff);
    let collapsed = mix.collapse(input, count).unwrap();
    row_trace(trace, "mix.collapsed", &collapsed);
    let hidden = rms_fixed(&collapsed, Some(args.gain), args.initial_width, count).unwrap();
    row_trace(trace, "mix.hidden", &hidden);
    (hidden, mix)
}

fn recurrence_reference(
    slice: &LinearSlice,
    state: &mut LinearSequence,
    hidden: &[i32],
    trace: &mut LayerTrace,
    count: &mut SaturationCounter,
) -> Vec<i32> {
    let raw = slice
        .qkv
        .each_ref()
        .map(|weights| expert_projection_oracle(weights.view(), hidden, count));
    for (name, activation) in ["kda.q", "kda.k", "kda.v"].into_iter().zip(&raw) {
        row_trace(trace, name, activation);
    }
    let [q, k, v]: [Vec<i32>; 3] = raw
        .into_iter()
        .zip(&mut state.history)
        .zip(&slice.taps)
        .map(|((raw, history), weights)| {
            let weights = weights.view();
            let activated = raw
                .iter()
                .enumerate()
                .map(|(channel, &current)| {
                    let taps = [
                        history[0][channel],
                        history[1][channel],
                        history[2][channel],
                        current,
                    ];
                    let mut row = weights;
                    row.first_row += channel;
                    row.rows = 1;
                    let projected = expert_projection_oracle(row, &taps, count);
                    silu(projected[0], count).unwrap()
                })
                .collect::<Vec<_>>();
            history.rotate_left(1);
            history[2] = raw;
            activated
        })
        .collect::<Vec<_>>()
        .try_into()
        .ok()
        .unwrap();
    row_trace(trace, "kda.q_tap", &q);
    row_trace(trace, "kda.k_tap", &k);
    row_trace(trace, "kda.v_tap", &v);
    count_trace(trace, "kda.after_taps", count);

    let project = |i: usize, input: &[i32], count: &mut SaturationCounter| {
        expert_projection_oracle(slice.gates[i].view(), input, count)
    };
    let f_a = project(0, hidden, count);
    let beta = project(2, hidden, count);
    let g_a = project(3, hidden, count);
    let f = project(1, &f_a, count);
    let gate = project(4, &g_a, count);
    for (name, values) in [
        ("kda.f_a", &f_a),
        ("kda.beta", &beta),
        ("kda.g_a", &g_a),
        ("kda.f", &f),
        ("kda.gate", &gate),
    ] {
        row_trace(trace, name, values);
    }

    let mut queries = Vec::new();
    let mut keys = Vec::new();
    let mut decays = Vec::new();
    let mut betas = Vec::new();
    let mut reads = Vec::new();
    let mut gates_and_inputs = Vec::new();
    for head in 0..slice.heads {
        let range = head * slice.width..(head + 1) * slice.width;
        let normalized =
            kda::normalize_scaled(&q[range.clone()], &k[range.clone()], slice.base_width).unwrap();
        let biased = f[range.clone()]
            .iter()
            .zip(&slice.decay_bias[range.clone()])
            .map(|(&x, &bias)| count.sat(i128::from(x) + i128::from(bias)).unwrap())
            .collect::<Vec<_>>();
        let decay = kda::decays(slice.a_log[head], &biased).unwrap();
        let beta = sig_a(beta[head]).unwrap();
        queries.extend_from_slice(&normalized.query);
        keys.extend_from_slice(&normalized.key);
        decays.extend_from_slice(&decay);
        betas.push(i64::from(beta));
        gates_and_inputs.push((normalized, decay, beta, &v[range]));
    }
    row_trace(trace, "kda.normalized", &[queries, keys].concat());
    row_trace(trace, "kda.gates", &[decays, betas].concat());
    count_trace(trace, "kda.after_gates", count);
    for (head, (normalized, decay, beta, value)) in state.heads.iter_mut().zip(gates_and_inputs) {
        reads.extend(head.step(&normalized, value, &decay, beta, count).unwrap());
    }
    row_trace(trace, "kda.read", &reads);
    count_trace(trace, "kda.after_read", count);
    let gated = reads
        .chunks_exact(slice.width)
        .zip(gate.chunks_exact(slice.width))
        .flat_map(|(read, gate)| {
            rms_fixed(read, Some(&slice.kda_gain), slice.base_width, count)
                .unwrap()
                .into_iter()
                .zip(gate)
                .map(|(x, &gate)| count.gate(x, i64::from(sig_a(gate).unwrap())).unwrap())
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>();
    row_trace(trace, "kda.gated_read", &gated);
    let output = expert_projection_oracle(slice.output.view(), &gated, count);
    row_trace(trace, "kda.output", &output);
    output
}

fn reference_network(
    network: &[QuantizedMatrix; 3],
    hidden: &[i32],
    count: &mut SaturationCounter,
    trace: Option<&mut LayerTrace>,
) -> Vec<i32> {
    let [gate, up, down] = network.each_ref().map(QuantizedMatrix::view);
    let gate = expert_projection_oracle(gate, hidden, count);
    let up = expert_projection_oracle(up, hidden, count);
    let activated = routing::swiglu(&gate, &up, count).unwrap();
    if let Some(trace) = trace {
        row_trace(trace, "ff.gate", &gate);
        row_trace(trace, "ff.up", &up);
        let packed =
            crate::packing::PackedRows::inputs(&[&activated], activated.len(), down.group_width())
                .unwrap();
        row_trace(trace, "ff.packed_codes", &packed.codes);
        row_trace(trace, "ff.packed_scales", &packed.scales);
    }
    expert_projection_oracle(down, &activated, count)
}

fn linear_reference(
    slice: &LinearSlice,
    state: &mut LinearSequence,
    input: &[i32],
    routed: bool,
) -> LinearRow {
    let mut trace = LayerTrace::new();
    let mut histogram = vec![0; if routed { slice.slots.len() } else { 0 }];
    let [
        mut mix,
        mut kda,
        mut second_mix,
        mut ff,
        mut last_update,
        mut head,
    ] = [SaturationCounter::default(); 6];

    count_trace(&mut trace, "mix.prior_update", &mix);
    let (hidden, coefficients) = collapse_reference(slice, &mut trace, 0, input, &mut mix);
    let module = recurrence_reference(slice, state, &hidden, &mut trace, &mut kda);
    let updated = coefficients
        .update(input, &module, &mut second_mix)
        .unwrap();
    row_trace(&mut trace, "mix.updated", &updated);
    count_trace(&mut trace, "mix.prior_update", &second_mix);
    let (hidden, coefficients) =
        collapse_reference(slice, &mut trace, 1, &updated, &mut second_mix);
    let module = if routed {
        let logits = expert_projection_oracle(slice.router.view(), &hidden, &mut ff);
        let choices = routing::route(&logits, &slice.correction, &slice.slots).unwrap();
        let mut experts = Vec::new();
        for choice in &choices {
            let index = choice.row;
            histogram[index] += 1;
            experts.push(reference_network(
                &slice.networks[2 + index % 2],
                &hidden,
                &mut ff,
                None,
            ));
        }
        let shared = reference_network(&slice.networks[1], &hidden, &mut ff, Some(&mut trace));
        routing::combine(&choices, &experts, &shared, &mut ff).unwrap()
    } else {
        reference_network(&slice.networks[0], &hidden, &mut ff, Some(&mut trace))
    };
    row_trace(&mut trace, "ff.output", &module);
    let streams = coefficients
        .update(&updated, &module, &mut last_update)
        .unwrap();
    row_trace(&mut trace, "mix.updated", &streams);
    let mean = mixing::head_mean(&streams).unwrap();
    row_trace(&mut trace, "head.mean", &mean);
    let hidden = rms_fixed(&mean, Some(&slice.head_gain), slice.base_hidden, &mut head).unwrap();

    LinearRow {
        trace,
        counts: [mix, kda, second_mix, ff, last_update, head].map(|count| count.count() as u64),
        histogram,
        hidden,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum FeedForwardFailure {
    BeforeResidual,
    Completion,
}

thread_local! {
    static FF_FAILURE: std::cell::Cell<Option<FeedForwardFailure>> = const { std::cell::Cell::new(None) };
}

pub(super) fn take_feed_forward_failure(device: &mut ffi::Device) -> Option<FeedForwardFailure> {
    let failure = FF_FAILURE.take();
    if failure == Some(FeedForwardFailure::Completion) {
        device.fail_next_body_wait();
    }
    failure
}

fn fail_feed_forward<T>(failure: FeedForwardFailure, run: impl FnOnce() -> T) -> T {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            FF_FAILURE.take();
        }
    }

    assert!(FF_FAILURE.replace(Some(failure)).is_none());
    let _reset = Reset;
    let result = run();
    assert!(FF_FAILURE.take().is_none(), "FF fault was not reached");
    result
}

type Position = (usize, usize);

fn slab_positions(lengths: [usize; 2], widths: [usize; 2]) -> Vec<Vec<Position>> {
    let mut next = [0; 2];
    let mut slabs = Vec::new();
    while next != lengths {
        let mut slab = Vec::new();
        for seq in 0..lengths.len() {
            let at = next[seq];
            if at < lengths[seq] {
                next[seq] = lengths[seq].min(at + widths[seq]);
                slab.extend((at..next[seq]).map(|position| (seq, position)));
            }
        }
        slabs.push(slab);
    }
    slabs
}

fn state_trace(slice: &LinearSlice, states: &[LinearSequence]) -> LayerTrace {
    let mut traces = Vec::new();
    let cells = states
        .iter()
        .flat_map(|seq| &seq.heads)
        .flat_map(|head| {
            (0..slice.width).flat_map(move |col| {
                head.cells()
                    .chunks_exact(slice.width)
                    .map(move |row| row[col])
            })
        })
        .collect();
    traces.push(("kda.state", cells));
    let history = states
        .iter()
        .flat_map(|seq| seq.history.iter().flatten())
        .flatten()
        .copied()
        .map(i64::from)
        .collect();
    traces.push(("kda.history", history));
    traces
}

fn slab_trace(slice: &LinearSlice, rows: &[LinearRow], states: &[LinearSequence]) -> LayerTrace {
    let mut trace = LayerTrace::new();
    for (column, (name, _)) in rows[0].trace.iter().enumerate() {
        let values = rows
            .iter()
            .map(|row| row.trace[column].1.as_slice())
            .collect::<Vec<_>>();
        let split = slice.heads * slice.width;
        let values = if matches!(*name, "kda.normalized" | "kda.gates") {
            values
                .iter()
                .flat_map(|values| &values[..split])
                .chain(values.iter().flat_map(|values| &values[split..]))
                .copied()
                .collect()
        } else {
            values.into_iter().flatten().copied().collect()
        };
        trace.push((name, values));
        if *name == "kda.after_read" {
            trace.extend(state_trace(slice, states));
        }
    }
    trace
}

struct SlabOracle {
    positions: Vec<Position>,
    rows: Vec<LinearRow>,
    ticks: Vec<Option<u64>>,
    trace: LayerTrace,
}

fn linear_schedule(
    slice: &LinearSlice,
    order: [usize; 2],
    lengths: [usize; 2],
    widths: [usize; 2],
    routed: bool,
) -> Vec<SlabOracle> {
    let mut states = [(); 2].map(|()| LinearSequence::new(slice));
    slab_positions(order.map(|seq| lengths[seq]), widths)
        .into_iter()
        .map(|positions| {
            let rows = positions
                .iter()
                .map(|&(seq, pos)| {
                    linear_reference(
                        slice,
                        &mut states[seq],
                        &slice.input(order[seq], pos),
                        routed,
                    )
                })
                .collect::<Vec<_>>();
            let trace = slab_trace(slice, &rows, &states);
            let ticks = positions
                .iter()
                .zip(&rows)
                .map(|(&(_, pos), row)| layer_loss(&row.hidden, pos))
                .collect();
            SlabOracle {
                positions,
                rows,
                ticks,
                trace,
            }
        })
        .collect()
}

struct SliceOutput {
    hidden: ResidentOutput,
    saturations: [Vec<u64>; 6],
    histogram: Vec<u64>,
}

fn run_slice(
    gpu: &CudaProjector,
    layer: &mut dyn WarmKda,
    slice: &LinearSlice,
    order: [usize; 2],
    slab: &SlabOracle,
    routed: bool,
    histogram: bool,
) -> Result<SliceOutput> {
    let mut start = 0;
    let runs = slab
        .positions
        .chunk_by(|a, b| a.0 == b.0)
        .map(|rows| {
            let run = Run {
                sequence: rows[0].0,
                rows: start..start + rows.len(),
            };
            start += rows.len();
            run
        })
        .collect::<Vec<_>>();
    let input = slab
        .positions
        .iter()
        .map(|&(seq, pos)| slice.input(order[seq], pos))
        .collect();
    let mut streams = gpu.streams(input)?;
    let first = streams.collapse(slice.mix_args(0))?;
    let read = layer.advance(
        &runs,
        slice.recurrence_args(WarmInput::Resident(&*first.storage)),
    )?;
    streams.update(WarmSlab::Resident(read.storage))?;
    let second = streams.collapse(slice.mix_args(1))?;

    let input = WarmInput::Resident(&*second.storage);
    let (ff, routes) = if routed {
        let slots = slice
            .slots
            .iter()
            .enumerate()
            .map(|(index, &slot)| RoutedSlot {
                slot,
                projections: slot.enabled.then(|| slice.expert(index)),
            })
            .collect::<Vec<_>>();
        let RoutedOutput { output, histogram } = gpu.run(
            input,
            RoutedBlock {
                router: slice.router.view(),
                correction_bias: &slice.correction,
                slots: &slots,
                shared: slice.networks[1].each_ref().map(QuantizedMatrix::view),
            },
            histogram,
        )?;
        (output, histogram.to_vec())
    } else {
        (
            gpu.swiglu_resident(
                slice.networks[0].each_ref().map(QuantizedMatrix::view),
                input,
            )?,
            Vec::new(),
        )
    };
    streams.update(WarmSlab::Resident(ff.storage))?;
    let (mut output, last_update) = streams.finish(&slice.head_gain, slice.base_hidden)?;
    let head = std::mem::take(&mut output.saturations);
    Ok(SliceOutput {
        hidden: output,
        saturations: [
            first.saturations.to_vec(),
            read.saturations.to_vec(),
            second.saturations.to_vec(),
            ff.saturations.to_vec(),
            last_update.to_vec(),
            head.to_vec(),
        ],
        histogram: routes,
    })
}

fn layer_loss(hidden: &[i32], pos: usize) -> Option<u64> {
    if pos == 0 {
        return None;
    }
    // Synthetic head continuation shared by the CPU reference and returned
    // device rows. The scorer's token_loss still sees the full vocabulary.
    let mut logits = vec![0; nacre_scorer::V];
    logits[..hidden.len()].copy_from_slice(hidden);
    Some(token_loss(&logits, (pos % hidden.len()) as u32).unwrap())
}

fn compare_trace(expected: &LayerTrace, actual: &LayerTrace, positions: &[Position]) {
    assert_eq!(actual.len(), expected.len(), "trace stages {positions:?}");
    for ((name, expected), (actual_name, actual)) in expected.iter().zip(actual) {
        assert_eq!(actual_name, name, "{positions:?}");
        assert_eq!(actual.len(), expected.len(), "{name} {positions:?}");
        if let Some((index, (got, want))) = actual
            .iter()
            .zip(expected)
            .enumerate()
            .find(|(_, (got, want))| got != want)
        {
            panic!("{name} {positions:?} at cell {index}: expected {want}, got {got}");
        }
    }
}

fn verify_projection_launches(
    slice: &LinearSlice,
    tokens: usize,
    routed: bool,
    actual: &[ProjectionLaunch],
) {
    use crate::benchmark::KernelMode;

    let mut weights = vec![&slice.mix[0]];
    weights.extend(&slice.qkv);
    weights.extend([
        &slice.gates[0],
        &slice.gates[2],
        &slice.gates[3],
        &slice.gates[1],
        &slice.gates[4],
    ]);
    weights.extend([&slice.output, &slice.mix[1]]);
    if routed {
        weights.push(&slice.router);
    }
    weights.extend(&slice.networks[usize::from(routed)]);
    assert_eq!(actual.len(), weights.len());
    for (launch, matrix) in actual.iter().zip(weights) {
        let weights = matrix.view();
        let groups = weights.columns / weights.group_width();
        let words = weights.group_width().div_ceil(4);
        let (path, config) = ffi::select_launch(
            weights.rows as u32,
            groups as u32,
            words as u32,
            tokens as u32,
            true,
            false,
            KernelMode::Warm,
        )
        .unwrap();
        assert_eq!(
            (
                launch.path,
                launch.rows,
                launch.groups,
                launch.words,
                launch.tokens,
                launch.grid,
                launch.block
            ),
            (
                path,
                weights.rows,
                groups,
                words,
                tokens,
                config.grid_dim,
                config.block_dim
            ),
            "projection {}",
            weights.name
        );
    }
    println!("synchronized projection launches {actual:?}");
}

fn verify_slab(
    gpu: &CudaProjector,
    slab: &SlabOracle,
    output: SliceOutput,
    routed: bool,
    histogram: bool,
) -> Vec<Option<u64>> {
    let hidden = gpu.readback(&*output.hidden.storage).unwrap();
    assert_eq!(hidden.len(), slab.rows.len());
    assert!(
        output
            .saturations
            .iter()
            .all(|counts| counts.len() == slab.rows.len())
    );
    let mut expected_routes = vec![0; slab.rows[0].histogram.len()];
    let mut losses = Vec::new();
    for (row, ((actual, expected), &(seq, pos))) in hidden
        .iter()
        .zip(&slab.rows)
        .zip(&slab.positions)
        .enumerate()
    {
        assert_eq!(actual.len(), expected.hidden.len());
        if let Some((cell, (got, want))) = actual
            .iter()
            .zip(&expected.hidden)
            .enumerate()
            .find(|(_, (got, want))| got != want)
        {
            panic!(
                "hidden sequence {seq}, position {pos}, cell {cell}: expected {want}, got {got}"
            );
        }
        assert_eq!(
            output.saturations.each_ref().map(|values| values[row]),
            expected.counts,
            "counts sequence {seq}, position {pos}"
        );
        for (total, count) in expected_routes.iter_mut().zip(&expected.histogram) {
            *total += count;
        }
        let tick = layer_loss(actual, pos);
        assert_eq!(tick, slab.ticks[row], "loss sequence {seq}, position {pos}");
        losses.push(tick);
    }
    if routed && histogram {
        assert_eq!(output.histogram, expected_routes, "device bucket lengths");
    } else {
        assert!(output.histogram.is_empty());
    }
    losses
}

fn qualify_slice(slice: &LinearSlice, shape: &str, routed: bool) {
    use std::hash::{DefaultHasher, Hash, Hasher};

    let lengths = match shape {
        "tiny" => [5, 3],
        "grown" => [10, 8],
        _ => [35, 34],
    };
    let layouts = match shape {
        "tiny" => [[1, 1], [4, 2], [5, 3]],
        "grown" => [[3, 5], [6, 8], [10, 8]],
        _ => [[31, 32], [32, 32], [33, 31]],
    };
    let oracle_started = Instant::now();
    let schedules = layouts
        .into_iter()
        .enumerate()
        .map(|(index, widths)| {
            let order = if index % 2 == 0 { [0, 1] } else { [1, 0] };
            (
                order,
                linear_schedule(slice, order, lengths, widths, routed),
            )
        })
        .collect::<Vec<_>>();
    let oracle_ns = oracle_started.elapsed().as_nanos();
    let started = Instant::now();
    let gpu = slice.cuda(routed);
    let setup_ns = started.elapsed().as_nanos();
    if shape == "launch" {
        let oversized = slab_positions(lengths, [33, 32]).remove(0);
        let input = oversized
            .iter()
            .map(|&(seq, pos)| slice.input(seq, pos))
            .collect();
        let before = gpu.lock_device().unwrap().transfer_counts();
        assert_eq!(
            gpu.streams(input)
                .unwrap()
                .collapse(slice.mix_args(0))
                .err()
                .unwrap(),
            Error::Projection("CUDA body batch size")
        );
        assert_eq!(gpu.lock_device().unwrap().transfer_counts(), before);
        println!("65-row unsliced body refused before copies; scheduled trials use at most 64");
    }
    let mut samples = [(); 3].map(|()| Vec::new());
    let mut stable = None;
    for (trial, index) in (0..=3)
        .flat_map(|trial| (0..schedules.len()).map(move |offset| (trial, (trial + offset) % 3)))
    {
        let (order, slabs) = &schedules[index];
        // The intermediate pass warms each schedule and checks the actual
        // launches. Measured passes exclude those diagnostic copies.
        let audit = trial == 0;
        let histogram = trial != 4;
        let mut kda = gpu
            .kda_layer(lengths.len(), slice.heads, slice.width)
            .unwrap();
        let before = gpu.lock_device().unwrap().transfer_counts();
        let started = Instant::now();
        let (ordered, intervals) = layer_intervals(|| {
            let mut ordered = [vec![None; lengths[0]], vec![None; lengths[1]]];
            for slab in slabs {
                let mut run =
                    || run_slice(&gpu, &mut *kda, slice, *order, slab, routed, histogram).unwrap();
                let output = if audit {
                    let (result, trace) = trace_layer(run);
                    compare_trace(&slab.trace, &trace.values, &slab.positions);
                    verify_projection_launches(
                        slice,
                        slab.positions.len(),
                        routed,
                        &trace.projections,
                    );
                    result
                } else {
                    run()
                };
                let ticks = verify_slab(&gpu, slab, output, routed, histogram);
                for (&(seq, pos), tick) in slab.positions.iter().zip(ticks) {
                    ordered[order[seq]][pos] = tick;
                }
            }
            for ticks in &ordered {
                assert!(ticks[0].is_none() && ticks[1..].iter().all(Option::is_some));
            }
            ordered
        });
        let checked_wall = started.elapsed();
        if let Some(previous) = &stable {
            assert_eq!(&ordered, previous, "ordered target ticks across layouts");
        } else {
            stable = Some(ordered.clone());
        }
        let mut digest = DefaultHasher::new();
        ordered.hash(&mut digest);
        let totals = ordered
            .each_ref()
            .map(|ticks| ticks.iter().flatten().sum::<u64>());
        let mut device = gpu.lock_device().unwrap();
        let copies = device.transfer_counts().since(before);
        let submission = device.take_submission_stats();
        let kernels = device.take_body_kernel_times();
        for (&name, total) in crate::BODY_KERNEL_NAMES.iter().zip(kernels) {
            let from_intervals: u128 = intervals
                .iter()
                .filter(|(kernel, _)| *kernel == name)
                .map(|(_, ns)| ns)
                .sum();
            assert_eq!(total.as_nanos(), from_intervals, "{name} event accounting");
        }
        let packed = device.take_pack_stats();
        let traffic = device.take_kda_traffic();
        // Five compute submissions and one explicit output read per slab.
        assert_eq!(submission.submission_waits, 6 * slabs.len());
        assert!(submission.body_kernel_launches >= 20 * slabs.len());
        for name in [
            "norms",
            "gates",
            "stream_mixing",
            "projection",
            "depthwise",
            "recurrent_state",
            "swiglu_pack",
        ] {
            let index = crate::BODY_KERNEL_NAMES
                .iter()
                .position(|&item| item == name)
                .unwrap();
            assert!(kernels[index] > Duration::ZERO, "no completed {name} work");
        }
        let grouped = crate::BODY_KERNEL_NAMES
            .iter()
            .position(|&name| name == "routed_experts")
            .unwrap();
        assert_eq!(
            kernels[grouped] > Duration::ZERO,
            routed,
            "resident expert route"
        );
        assert!(traffic.state_read_bytes > 0 && traffic.state_write_bytes > 0);
        assert!(packed.activation_packs > 0 && packed.fused_activation_packs > 0);
        let mut upload_words = 0;
        let mut output_bytes = 0;
        let mut audit_copies = 0;
        let mut audit_bytes = 0;
        let histogram_bytes =
            usize::from(routed && histogram) * slice.slots.len() * size_of::<u32>();
        for slab in slabs {
            let rows = slab.positions.len();
            let runs = slab.positions.chunk_by(|a, b| a.0 == b.0).count();
            upload_words += 4 * slice.residual * rows
                + 2 * (3 + 24 + slice.local)
                + 3 * runs
                + slice.heads * slice.width
                + slice.heads
                + slice.width
                + slice.residual;
            // Per-row counts for each submission, with a second vector for
            // stream finish and a single KDA status word. Plus final hidden and routes.
            output_bytes += (7 * rows + 1) * size_of::<u64>()
                + rows * slice.residual * size_of::<i32>()
                + histogram_bytes;
            if audit {
                audit_copies += slab.trace.len();
                for (name, words) in &slab.trace {
                    let bytes = match *name {
                        "mix.coefficients" | "mix.prior_update" | "kda.state"
                        | "kda.normalized" | "kda.gates" | "kda.after_read" | "kda.after_gates"
                        | "kda.after_taps" => size_of::<i64>(),
                        _ => size_of::<i32>(),
                    };
                    audit_bytes += words.len() * bytes;
                }
            }
        }
        assert_eq!(
            copies.uploads,
            12 * slabs.len(),
            "no host routing or inter-stage activation uploads"
        );
        assert_eq!(copies.upload_bytes, upload_words * size_of::<i32>());
        assert_eq!(
            copies.downloads,
            audit_copies + (7 + usize::from(routed && histogram)) * slabs.len()
        );
        assert_eq!(copies.download_bytes, output_bytes + audit_bytes);
        println!(
            "{shape} routed={routed} trial={trial} layout={index} audit={audit} histogram={histogram} checked_wall_ns={} kernel_ns={:?}              totals={totals:?} digest={:016x} copies={copies:?} submission={submission:?} traffic={traffic:?}",
            checked_wall.as_nanos(),
            kernels.map(|time| time.as_nanos()),
            digest.finish()
        );
        println!(
            "{shape} routed={routed} trial={trial} layout={index} synchronized_kernel_intervals_ns={intervals:?}"
        );
        if !audit && histogram {
            samples[index].push(checked_wall.as_nanos());
        }
    }
    for (index, times) in samples.iter_mut().enumerate() {
        times.sort_unstable();
        println!(
            "{shape} routed={routed} layout={index} cpu_oracle_ns={oracle_ns} device_setup_ns={setup_ns} median_checked_ns={} worst_checked_ns={}",
            times[times.len() / 2],
            times.last().unwrap()
        );
    }
}

#[test]
fn linear_layer_cpu_reference_uses_history_and_routing() {
    check_full_linear_snapshots(false);
    for (shape, routed, lengths) in [
        ("tiny", true, [5, 3]),
        ("grown", false, [2, 1]),
        ("launch", true, [2, 1]),
    ] {
        let slice = LinearSlice::new(shape);
        let single_rows = linear_schedule(&slice, [0, 1], lengths, [1, 1], routed);
        let one_slab = linear_schedule(&slice, [0, 1], lengths, lengths, routed);
        for slab in &single_rows {
            for (position, row) in slab.positions.iter().zip(&slab.rows) {
                let index = one_slab[0]
                    .positions
                    .iter()
                    .position(|p| p == position)
                    .unwrap();
                assert_eq!(row, &one_slab[0].rows[index]);
            }
        }
        if shape == "tiny" {
            assert!(
                one_slab[0]
                    .rows
                    .iter()
                    .any(|row| row.counts.iter().any(|&count| count > 0))
            );
        }
        assert!(
            one_slab[0].trace.iter().any(
                |(name, values)| *name == "kda.state" && values.iter().any(|&value| value != 0)
            )
        );
        assert!(one_slab[0].rows.iter().all(|row| if routed {
            row.histogram.iter().sum::<u64>() == 8 && row.histogram[2] == 0
        } else {
            row.histogram.is_empty()
        }));
    }
    println!("CPU linear reference, real_device_work=0");
}

#[test]
#[ignore = "needs a CUDA device (RTX PRO 6000 at ordinal 0): run with --ignored on the CUDA qualification host"]
fn pilot_cuda_linear_layer() {
    assert!(
        ffi::device_available(0).expect("CUDA ordinal 0 detection"),
        "P70CU requires RTX PRO 6000 at CUDA ordinal 0"
    );
    let started = Instant::now();
    let device = ffi::Device::new(0).unwrap();
    let info = device.benchmark_info().unwrap();
    assert!(info.name.contains("RTX PRO 6000"), "{info:?}");
    assert_eq!(info.nvrtc_version.0, 13, "{info:?}");
    assert!(info.driver_api_version >= 13000, "{info:?}");
    println!(
        "P70CU device={info:?} initialize_ns={}",
        started.elapsed().as_nanos()
    );
    drop(device);
    check_full_linear_snapshots(true);
    for shape in ["tiny", "grown", "launch"] {
        let slice = LinearSlice::new(shape);
        for routed in [false, true] {
            qualify_slice(&slice, shape, routed);
        }
    }
}

pub(crate) fn verify_linear_retry(
    snapshot: &Arc<QuantizedWeights>,
    oracle: &nacre_scorer::Scorer<impl Projector>,
    input: &[nacre_scorer::Sequence],
    expected: &[nacre_scorer::forward::ScoredLoss],
    ticks: &[Vec<u64>],
) {
    use nacre_scorer::{
        Scorer,
        allowance::{Cancellation, Cause, Phase, Placement, PrefillGrant, strict_attempt},
        forward::{StageCounters, prefill_memory},
        weights::FallbackCounts,
    };

    let rows = 2;
    let state_ids = input.iter().map(|item| item.ids.len()).sum::<usize>();
    let memory = prefill_memory(snapshot.config());
    let state_bytes = state_ids as u128 * memory.per_context_id
        + rows.min(input.len()) as u128 * memory.per_sequence;
    let grant = PrefillGrant {
        rows,
        logit_bytes: rows * nacre_scorer::V * size_of::<i32>(),
        state_ids,
        state_bytes,
    };
    let placement = Placement::Cuda {
        ordinal: 0,
        stream: 0,
    };
    with_resident_experts(|| {
        let (workers, _) = CudaProjector::for_warm_workers(snapshot, 0, 3, true, true).unwrap();
        let mut scorers = workers
            .into_iter()
            .map(|p| Scorer::with_shared_quantized(snapshot.clone(), p));
        let healthy = scorers.next().unwrap();
        let cancellation = Cancellation::default();
        for (scorer, fault, message) in [
            (
                scorers.next().unwrap(),
                FeedForwardFailure::BeforeResidual,
                "injected CUDA failure before FF residual",
            ),
            (
                scorers.next().unwrap(),
                FeedForwardFailure::Completion,
                "injected CUDA synchronization failure",
            ),
        ] {
            let mut profile = StageCounters::default();
            let (result, trace) = trace_layer(|| {
                fail_feed_forward(fault, || {
                    strict_attempt(&cancellation, Phase::Forward, placement, || {
                        scorer.score_prefill_admitted(input, grant, true, &mut profile)
                    })
                })
            });
            let error = result.unwrap_err();
            assert_eq!(error, Error::Projection(message));
            assert!(error.is_local_failure() && error.vector_failure().is_none());
            assert!(profile.target_ticks.is_empty());
            assert_eq!(profile.fallbacks, FallbackCounts::default());
            assert!(trace.values.iter().any(|(name, _)| *name == "kda.state"));
            assert!(
                !trace
                    .values
                    .iter()
                    .any(|(name, _)| matches!(*name, "ff.output" | "head.mean"))
            );
            let stats = scorer.projector().take_warm_stats().unwrap();
            assert!(
                stats.recurrent_state.device_calls > 0
                    && stats.recurrent_state.body_kernel_launches > 0
            );
            assert_eq!(stats.feed_forward.failed_device_calls, 1);
            assert_eq!(stats.feed_forward.submission_waits, 1);
            assert!(stats.feed_forward.body_kernel_launches > 0);
            assert_eq!(stats.feed_forward.device_calls, 0);
            assert_eq!(stats.head_loss.device_calls, 0);
            let retry = if fault == FeedForwardFailure::Completion {
                let copies = scorer.projector().lock_device().unwrap().transfer_counts();
                assert_eq!(
                    scorer
                        .score_prefill_admitted(input, grant, true, &mut profile)
                        .unwrap_err(),
                    Error::Projection("CUDA device quarantined after failed synchronization")
                );
                assert_eq!(
                    scorer.projector().lock_device().unwrap().transfer_counts(),
                    copies
                );
                &healthy
            } else {
                &scorer
            };
            let actual = retry
                .score_prefill_admitted(input, grant, true, &mut profile)
                .unwrap();
            assert_eq!(actual, expected);
            assert_eq!(profile.target_ticks, ticks);
            assert_eq!(profile.fallbacks, FallbackCounts::default());
            println!(
                "late failure {message:?}: recurrence={:?} feed_forward={:?}; fresh input retry passed",
                stats.recurrent_state, stats.feed_forward
            );
        }

        cancellation.cancel();
        let before = healthy.projector().lock_device().unwrap().transfer_counts();
        let mut profile = StageCounters::default();
        let stopped = strict_attempt(&cancellation, Phase::Forward, placement, || {
            healthy.score_prefill_admitted(input, grant, true, &mut profile)
        });
        assert!(
            matches!(stopped, Err(Error::Resource(resource)) if resource.cause == Cause::Cancelled)
        );
        assert_eq!(
            healthy.projector().lock_device().unwrap().transfer_counts(),
            before
        );
        assert!(profile.target_ticks.is_empty());
    });

    for allowance in [state_bytes - 1, state_bytes, state_bytes + 1] {
        let mut profile = StageCounters::default();
        let result = oracle.score_prefill_admitted(
            input,
            PrefillGrant {
                state_bytes: allowance,
                ..grant
            },
            true,
            &mut profile,
        );
        if allowance < state_bytes {
            assert_eq!(
                result.unwrap_err(),
                Error::Allocation("prefill state byte budget")
            );
            assert!(profile.target_ticks.is_empty());
        } else {
            assert_eq!(result.unwrap(), expected);
            assert_eq!(profile.target_ticks, ticks);
            assert_eq!(profile.fallbacks, FallbackCounts::default());
        }
    }
    println!("explicit CPU replay of the whole admitted request, real_device_work=0");
}
