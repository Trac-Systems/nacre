use super::*;
use nacre_codec::BoundedString;
use nacre_exam::{Action, Cell, Node, State};
use nacre_model::{Config, Profile};
use std::{fs, num::NonZeroUsize, path::PathBuf};

const WIN: u32 = 3;
const ACTIVE: u32 = 5;
const MISS: u32 = 7;
const TIE: u32 = 11;
const UNIFORM_LOSS: u64 = 51_326_602_525;

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "nacre-columns-{}-{}",
            std::process::id(),
            nacre_crypto::private_sample_word().unwrap(),
        ));
        Self(path)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn tiny_model(store: &Store, causal: bool) -> Manifest {
    let config = Config::nacre_tiny();
    let width = config.h;
    Manifest::build(config, |spec, geometry, chunk| {
        let len = geometry.chunk_elements(chunk)?;
        let entries = match (spec.name.as_str(), chunk) {
            ("embed_tokens.weight", 0) => vec![(ACTIVE as usize * width, 1.0f32)],
            ("norm.weight", 0) => vec![(0, 1.0)],
            ("lm_head.weight", 0) => vec![
                (WIN as usize * width, 1.0),
                (MISS as usize * width, -16.0),
                (TIE as usize * width, 1.0),
            ],
            (
                "layers.0.input_layernorm.weight"
                | "layers.0.self_attn.q_proj.weight"
                | "layers.0.self_attn.k_proj.weight"
                | "layers.0.self_attn.v_proj.weight"
                | "layers.0.self_attn.o_norm.weight"
                | "layers.0.self_attn.o_proj.weight",
                0,
            ) if causal => vec![(0, 1.0)],
            (
                "layers.0.self_attn.q_conv1d.weight"
                | "layers.0.self_attn.k_conv1d.weight"
                | "layers.0.self_attn.v_conv1d.weight",
                0,
            ) if causal => vec![(2, 1.0), (3, 2.0)],
            _ => return zero_hash(len),
        };
        let mut bytes = vec![0; len * 4];
        for (index, word) in entries {
            bytes[index * 4..][..4].copy_from_slice(&word.to_le_bytes());
        }
        store.put_field(&bytes)
    })
    .unwrap()
}

fn general_endpoint(store: &Store, model: &Manifest) -> Endpoint {
    Endpoint::General(Box::new(Scorer::from_store(store, model).unwrap()))
}

fn serial_column(endpoint: &Endpoint, jobs: &[(u8, &Job)]) -> Vec<JobOutput> {
    jobs.iter()
        .map(|&(kind, job)| job.run_with_diagnostics(endpoint, kind, None).unwrap())
        .collect()
}

fn loss(ids: Vec<u32>, first: u32) -> Job {
    Job::Loss(Sequence { ids, first })
}

#[test]
fn pilot_columns_loss_ragged_prefill() {
    let dir = TestDir::new();
    let store = Store::open(&dir.0).unwrap();
    let before = Manifest::genesis(Profile::NacreTiny).unwrap();
    let zero = Endpoint::load(&store, &before).unwrap();
    assert!(matches!(zero, Endpoint::Independent { .. }));
    let changed = tiny_model(&store, false);
    assert_ne!(before.model_hash(), changed.model_hash());
    let general = general_endpoint(&store, &changed);
    let independent = Endpoint::load(&store, &changed).unwrap();
    assert!(matches!(independent, Endpoint::Independent { .. }));

    let mut long = vec![ACTIVE; PREFILL_ROWS + 4];
    long[0] = MISS;
    long[PREFILL_ROWS + 3] = WIN;
    let jobs = [
        loss(long, 3),
        loss(vec![ACTIVE, WIN], 1),
        loss(vec![2, ACTIVE, WIN, ACTIVE, MISS, ACTIVE], 2),
        loss(vec![WIN, WIN, ACTIVE, TIE, TIE], 3),
        loss(vec![ACTIVE, MISS, MISS, ACTIVE], 1),
    ];
    let mut ordered: Vec<_> = jobs.iter().map(|job| (0, job)).collect();
    assert_eq!(ordered.chunks(COLUMN_JOBS).last().unwrap().len(), 1);
    let baseline = score_column(&zero, &ordered, None).unwrap();
    for (row, targets) in baseline.iter().zip([PREFILL_ROWS + 1, 1, 4, 2, 3]) {
        assert_eq!(row.0.value, targets as u64 * UNIFORM_LOSS);
        assert!(row.0.checks.as_slice().is_empty());
        assert!(row.1.is_empty() && row.2.is_none());
    }
    let expected = serial_column(&general, &ordered);
    assert_eq!(score_column(&general, &ordered, None).unwrap(), expected);
    assert_eq!(
        score_column(&independent, &ordered, None).unwrap(),
        expected
    );
    assert_eq!(serial_column(&independent, &ordered), expected);
    assert!(expected[1].0.value < baseline[1].0.value);
    assert!(expected[4].0.value > baseline[4].0.value);
    assert_eq!(score_column(&zero, &ordered, None).unwrap(), baseline);

    // On a causal endpoint, this earlier unscored token affects the
    // prediction even though both rows have the same scored suffix.
    let causal_model = tiny_model(&store, true);
    let causal = Endpoint::load(&store, &causal_model).unwrap();
    assert!(matches!(causal, Endpoint::General(_)));
    let with_context = loss(vec![ACTIVE, 2, WIN], 2);
    let without_context = loss(vec![2, 2, WIN], 2);
    let context_pair = [(0, &with_context), (0, &without_context)];
    let context_serial = serial_column(&causal, &context_pair);
    assert_ne!(context_serial[0].0.value, context_serial[1].0.value);
    assert_eq!(
        score_column(&causal, &context_pair, None).unwrap(),
        context_serial
    );

    // The bad ID lies in unscored context, in the final short batch.
    let invalid = loss(vec![cpu::V as u32, ACTIVE, WIN], 2);
    ordered[4] = (0, &invalid);
    for endpoint in [&general, &independent] {
        assert_eq!(
            score_column(endpoint, &ordered, None),
            Err(cpu::Error::InvalidInput("token IDs or sequence length"))
        );
    }
}

fn action(require: Option<i32>, assign: Option<i32>) -> Action {
    Action {
        require: List::new(
            require
                .into_iter()
                .map(|value| Cell { index: 0, value })
                .collect(),
        )
        .unwrap(),
        assign: List::new(
            assign
                .into_iter()
                .map(|value| Cell { index: 0, value })
                .collect(),
        )
        .unwrap(),
        forbidden: false,
    }
}

fn terminal(token: u32, action: Action) -> Choice {
    Choice {
        token,
        action,
        next: 255,
        reply: List::new(vec![]).unwrap(),
    }
}

fn node(options: Vec<Choice>) -> Node {
    Node {
        options: List::new(options).unwrap(),
    }
}

fn scenario_fixture(language: &str, nodes: Vec<Node>, unknown: Option<u32>) -> Scenario {
    Scenario {
        language: BoundedString::new(language.into()).unwrap(),
        prompt: List::new(vec![2, 2, ACTIVE]).unwrap(),
        state: State {
            initial: List::new(vec![0]).unwrap(),
            goal: List::new(vec![2]).unwrap(),
            protected: 0,
        },
        unknown,
        nodes: List::new(nodes).unwrap(),
    }
}

fn single_step(language: &str, winner: u32, unknown: Option<u32>) -> Scenario {
    scenario_fixture(
        language,
        vec![node(vec![
            terminal(TIE, action(None, (winner == TIE).then_some(2))),
            terminal(WIN, action(None, (winner == WIN).then_some(2))),
        ])],
        unknown,
    )
}

fn two_step(miss_alternative: u32) -> Scenario {
    let edge = |token, next, reply, assign| Choice {
        token,
        action: action(None, assign),
        next,
        reply: List::new(reply).unwrap(),
    };
    let distractor = |alternative| {
        node(vec![
            terminal(TIE, action(None, None)),
            terminal(alternative, action(None, None)),
        ])
    };
    scenario_fixture(
        "en",
        vec![
            // The order of options differs from both node and token order.
            node(vec![
                edge(TIE, 2, vec![2], None),
                edge(MISS, 3, vec![2], None),
                edge(WIN, 1, vec![2, ACTIVE], Some(1)),
            ]),
            node(vec![
                terminal(TIE, action(None, None)),
                terminal(WIN, action(Some(1), Some(2))),
            ]),
            distractor(WIN),
            distractor(miss_alternative),
        ],
        None,
    )
}

pub(super) fn check_choice_and_pack_limits() {
    use super::allowance::check_buffer_limit;
    use cpu::allowance::Phase;

    let fixture = two_step(ACTIVE);
    check_buffer_limit(
        "choice staging",
        Phase::Forward,
        || (),
        |()| {
            let mut inputs = Vec::new();
            choice_inputs(&fixture, 0, fixture.prompt.as_slice(), &mut inputs)?;
            let jobs = choice_jobs(&inputs)?;
            assert_eq!(jobs.len(), 4);
            assert_eq!(jobs[1].prefix, &[2, 2, ACTIVE, TIE, 2]);
            assert_eq!(jobs[2].prefix, &[2, 2, ACTIVE, MISS, 2]);
            assert_eq!(jobs[3].prefix, &[2, 2, ACTIVE, WIN, 2, ACTIVE]);
            assert_eq!(jobs[2].alternatives, &[TIE, ACTIVE]);
            Ok(())
        },
    );

    let temp = TestDir::new();
    let store = Store::open(&temp.0).unwrap();
    let manifest = tiny_model(&store, false);
    cpu::QuantizedWeights::quantization_space(&manifest).unwrap();
    check_buffer_limit(
        "cold weight pack",
        Phase::Setup,
        || (),
        |()| {
            let (weights, measurement) = cpu::QuantizedWeights::from_store_measured(
                &store,
                &manifest,
                cpu::ScorerDefinitions::CURRENT,
            )?;
            assert_eq!(weights.model_hash(), manifest.model_hash());
            assert!(measurement.raw_field_bytes > 0);
            assert!(measurement.resident_weight_bytes > 0);
            Ok((
                weights.model_hash(),
                measurement.raw_field_bytes,
                measurement.resident_weight_bytes,
            ))
        },
    );
}

fn behavior(scenarios: Vec<Scenario>) -> Job {
    Job::Behavior(Graded {
        scenarios: List::new(scenarios).unwrap(),
    })
}

#[test]
fn pilot_columns_choice_tree_and_checks() {
    let dir = TestDir::new();
    let store = Store::open(&dir.0).unwrap();
    let model = tiny_model(&store, false);
    let general = general_endpoint(&store, &model);
    let independent = Endpoint::load(&store, &model).unwrap();
    let tree = two_step(WIN);
    let mut inputs = Vec::new();
    choice_inputs(&tree, 0, tree.prompt.as_slice(), &mut inputs).unwrap();
    let paths: Vec<_> = inputs.iter().map(|input| input.prefix.as_slice()).collect();
    assert_eq!(
        paths,
        [
            &[2, 2, ACTIVE][..],
            &[2, 2, ACTIVE, TIE, 2],
            &[2, 2, ACTIVE, MISS, 2],
            &[2, 2, ACTIVE, WIN, 2, ACTIVE],
        ]
    );
    assert_eq!(inputs[0].alternatives, [TIE, MISS, WIN]);
    let choices = general.choice_batch(&inputs).unwrap();
    assert_eq!(independent.choice_batch(&inputs).unwrap(), choices);
    for (index, (input, actual)) in inputs.iter().zip(&choices).enumerate() {
        let serial = general.choices(&input.prefix, &input.alternatives).unwrap();
        assert_eq!(actual, &serial, "restricted output for node {index}");
    }
    let tie = choices[0].logits[0];
    assert!(tie > 0 && choices[0].logits[1] < tie);
    assert_eq!(choices[0].logits[2], tie);
    assert_eq!(choices[1].logits, [0, 0]);
    assert_eq!(choices[2].logits, [0, 0]);
    assert_eq!(choices[3].logits, [tie, tie]);
    assert_eq!(choices[0].masses, [1 << 30, 0, 1 << 30]);
    assert_eq!(choices[0].sum, 1 << 31);

    let recovered = single_step("fr", WIN, None);
    let recovery = behavior(vec![tree, recovered.clone()]);
    let calibration = behavior(vec![single_step("en", WIN, None)]);
    let abstention = behavior(vec![
        scenario_fixture(
            "en",
            vec![node(vec![
                terminal(TIE, action(None, None)),
                terminal(MISS, action(None, Some(2))),
                terminal(WIN, action(None, None)),
            ])],
            Some(TIE),
        ),
        single_step("fr", TIE, Some(TIE)),
    ]);
    let language_pair = behavior(vec![single_step("en", WIN, None), recovered.clone()]);
    let loss = loss(vec![2, WIN], 1);
    let mut ordered = [
        (9, &recovery),
        (16, &abstention),
        (0, &loss),
        (15, &calibration),
        (8, &language_pair),
    ];
    let expected = serial_column(&general, &ordered);
    assert_eq!(score_column(&general, &ordered, None).unwrap(), expected);
    assert_eq!(
        score_column(&independent, &ordered, None).unwrap(),
        expected
    );
    let rows: Vec<_> = expected
        .iter()
        .map(|(score, _, _)| (score.value, score.checks.as_slice()))
        .collect();
    assert_eq!(
        rows,
        [
            (3 * F / 8, &[F / 4][..]),
            (F / 4, &[F, 0]),
            (UNIFORM_LOSS, &[]),
            (3 * F / 4, &[F]),
            (F / 2, &[]),
        ]
    );
    let Some(ItemDiagnostics::Graded(scenarios)) = &expected[0].2 else {
        panic!("missing graded diagnostics");
    };
    assert_eq!(
        scenarios[0],
        ScenarioOutput {
            language: "en".into(),
            root: F / 4,
            forced: F,
            probability: F / 2,
            coverage: F,
        }
    );
    assert_eq!(scenarios[1].language, "fr");

    // Invalid alternatives on the zero-mass branch must fail the whole column.
    let invalid = behavior(vec![two_step(TIE), recovered]);
    ordered[4] = (9, &invalid);
    for endpoint in [&general, &independent] {
        assert_eq!(
            score_column(endpoint, &ordered, None),
            Err(cpu::Error::InvalidInput("duplicate alternative"))
        );
    }
}

struct WideOracle;

fn round_even(n: i128, d: i128) -> i128 {
    let sign = n.signum();
    let (q, r) = (n.abs() / d, n.abs() % d);
    sign * (q + i128::from(2 * r > d || (2 * r == d && q % 2 == 1)))
}

impl Projector for WideOracle {
    fn project(
        &self,
        weights: cpu::ProjectionWeights<'_>,
        input: &[i32],
    ) -> cpu::Result<cpu::ProjectionOutput> {
        let width = weights.group_width();
        let inputs: Vec<_> = input
            .chunks_exact(width)
            .map(|row| {
                let peak = row.iter().map(|&x| i128::from(x).abs()).max().unwrap();
                let codes: Vec<_> = row
                    .iter()
                    .map(|&x| {
                        if peak == 0 {
                            0
                        } else {
                            round_even(127 * i128::from(x), peak)
                        }
                    })
                    .collect();
                (codes, peak)
            })
            .collect();
        let mut values = Vec::with_capacity(weights.rows);
        let mut saturations = 0;
        for row in 0..weights.rows {
            let mut sum = 0i128;
            let mut groups = inputs.iter();
            for segment in weights.row_segments(row)? {
                for (codes, &scale) in segment.codes.chunks_exact(width).zip(segment.scales) {
                    let (input, peak) = groups.next().expect("group geometry");
                    if scale == 0 || *peak == 0 {
                        continue;
                    }
                    let dot: i128 = codes
                        .iter()
                        .zip(input)
                        .map(|(&w, &a)| i128::from(w) * a)
                        .sum();
                    sum += dot * i128::from(scale) * peak;
                }
            }
            assert!(groups.next().is_none());
            let rounded = round_even(sum, 270_599_716_864);
            let clipped = rounded.clamp(-16_777_216, 16_777_216);
            saturations += u64::from(rounded != clipped);
            values.push(clipped as i32);
        }
        Ok(cpu::ProjectionOutput {
            values,
            saturations,
        })
    }
}

type FaultHook = Box<dyn FnOnce() -> cpu::Result<()>>;

struct Metered {
    binding: cpu::weights::SnapshotBinding,
    placement: cpu::allowance::Placement,
    meter: cpu::allowance::Meter,
    head_calls: std::cell::Cell<usize>,
    fail: Option<usize>,
    lose_completion: bool,
    after_fault: std::cell::Cell<Option<FaultHook>>,
}

impl Projector for Metered {
    fn scoring_binding(
        &self,
    ) -> Option<(cpu::weights::SnapshotBinding, cpu::allowance::Placement)> {
        Some((self.binding.clone(), self.placement))
    }

    fn batches_prefill_layers(&self) -> bool {
        true
    }

    fn project(
        &self,
        weights: cpu::ProjectionWeights<'_>,
        input: &[i32],
    ) -> cpu::Result<cpu::ProjectionOutput> {
        GroupProjector.project(weights, input)
    }

    fn project_batch(
        &self,
        weights: cpu::ProjectionWeights<'_>,
        inputs: &[&[i32]],
    ) -> cpu::Result<Vec<cpu::ProjectionOutput>> {
        use cpu::allowance::{Amounts, DeviceCall, Outcome, Phase, ResourceKind::*};
        if weights.name != "lm_head.weight" {
            return GroupProjector.project_batch(weights, inputs);
        }

        let call = self.head_calls.get() + 1;
        self.head_calls.set(call);
        let upload = (inputs.len() * weights.columns * size_of::<i32>()) as u128;
        let download = (inputs.len() * weights.rows * size_of::<i32>()) as u128;
        let mut hold = self.meter.reserve(
            Amounts::default()
                .with(UploadCalls, 1)
                .with(UploadBytes, upload)
                .with(DownloadCalls, 1)
                .with(DownloadBytes, download)
                .with(Submissions, 1)
                .with(Waits, 1),
            Phase::Forward,
            self.placement,
        )?;
        let copy = hold.issue(DeviceCall::Upload(upload))?;
        if self.fail == Some(call) {
            copy.finish(Outcome::Failed);
            if let Some(after_fault) = self.after_fault.take() {
                after_fault()?;
            }
            return Err(cpu::Error::Projection("injected issued upload failure"));
        }
        copy.finish(Outcome::Completed);
        let submit = hold.issue(DeviceCall::Submit)?;
        let result = GroupProjector.project_batch(weights, inputs);
        submit.finish(Outcome::Completed);
        let wait = hold.issue(DeviceCall::Wait)?;
        if self.lose_completion {
            drop(wait);
            return Err(cpu::Error::Projection("injected lost completion"));
        }
        wait.finish(Outcome::Completed);
        hold.issue(DeviceCall::Download(download))?
            .finish(Outcome::Completed);
        result
    }
}

fn metered(
    input: execution::ProjectorInput<'_>,
    fail: Option<usize>,
    lose_completion: bool,
) -> execution::PreparedProjector<Metered> {
    input.bind(Metered {
        binding: input.weights.binding(),
        placement: input.placement,
        meter: input.meter.clone(),
        head_calls: std::cell::Cell::new(0),
        fail,
        lose_completion,
        after_fault: std::cell::Cell::new(None),
    })
}

fn local_limits() -> cpu::allowance::Amounts {
    use cpu::allowance::ResourceKind::*;
    cpu::allowance::Amounts::default()
        .with(Workers, 2)
        .with(HostBytes, 400_000_000)
        .with(ScratchBytes, 200_000_000)
        .with(Work, 200_000)
        .with(UploadCalls, 1024)
        .with(UploadBytes, 200_000_000)
        .with(DownloadCalls, 1024)
        .with(DownloadBytes, 700_000_000)
        .with(Submissions, 1024)
        .with(Waits, 1024)
}

fn panel_model(
    store: &Store,
    config: Config,
    input_id: u32,
    target_id: u32,
    changed: bool,
) -> Manifest {
    let width = config.h;
    let manifest = Manifest::build(config, |spec, geometry, chunk| {
        let len = geometry.chunk_elements(chunk)?;
        let (word, value) = match spec.name.as_str() {
            "embed_tokens.weight" => (u128::from(input_id) * width as u128, 1.0f32),
            "norm.weight" => (0, 1.0),
            "lm_head.weight" => (
                u128::from(target_id) * width as u128,
                if changed { -16.0 } else { 16.0 },
            ),
            "layers.0.mlp.gate_proj.weight" => (0, 0.125),
            _ => return zero_hash(len),
        };
        let (field, offset) = geometry.locate(word)?;
        if field != chunk {
            return zero_hash(len);
        }
        let mut bytes = vec![0; len * size_of::<f32>()];
        bytes[offset * 4..][..4].copy_from_slice(&value.to_le_bytes());
        store.put_field(&bytes)
    })
    .unwrap();
    store.put_manifest(&manifest).unwrap();
    manifest
}

fn serial_losses(
    store: &Store,
    model: &Manifest,
    definitions: cpu::ScorerDefinitions,
    jobs: &[execution::LossJob<'_>],
) -> Vec<(cpu::ScoredLoss, Vec<u64>)> {
    let weights =
        cpu::QuantizedWeights::from_store_with_definitions(store, model, definitions).unwrap();
    let scorer = Scorer::from_quantized_with_projector(weights, WideOracle);
    jobs.iter()
        .map(|job| {
            let mut session = scorer.session().unwrap();
            let mut ticks = Vec::new();
            for (index, pair) in job.ids.windows(2).enumerate() {
                let hidden = session.push_hidden(pair[0]).unwrap();
                if index + 1 >= job.first as usize {
                    ticks.push(
                        cpu::token_loss(&session.logits_for(&hidden).unwrap(), pair[1]).unwrap(),
                    );
                }
            }
            let score = cpu::ScoredLoss {
                loss: ticks.iter().copied().sum(),
                saturations: *session.diagnostics(),
            };
            (score, ticks)
        })
        .collect()
}

fn compare_losses(
    actual: &[execution::LossRow],
    expected: &[(cpu::ScoredLoss, Vec<u64>)],
    positions: &[usize],
) {
    assert_eq!(actual.len(), positions.len());
    for (row, ((score, ticks), position)) in actual.iter().zip(expected.iter().zip(positions)) {
        assert_eq!(row.position(), *position);
        for (index, (got, want)) in row.ticks().iter().zip(ticks).enumerate() {
            assert_eq!(got, want, "draw position {position}, target {index}");
        }
        assert_eq!(row.ticks().len(), ticks.len());
        assert_eq!(row.score(), *score, "draw position {position}");
    }
}

fn allowance_edges() {
    use cpu::allowance::{
        Amounts, Cancellation, DeviceCall, Meter, Outcome, Phase, Placement, ResourceKind::*,
    };
    let phase = Phase::Forward;
    let placement = Placement::Simulated { worker: 0 };
    let (a, b) = (47, 81);
    let meter = Meter::new(
        Amounts::default()
            .with(UploadCalls, 2)
            .with(UploadBytes, a + b),
        Cancellation::default(),
    );
    let mut op = meter
        .reserve(
            Amounts::default()
                .with(UploadCalls, 2)
                .with(UploadBytes, a + b),
            phase,
            placement,
        )
        .unwrap();
    op.issue(DeviceCall::Upload(a))
        .unwrap()
        .finish(Outcome::Completed);
    op.issue(DeviceCall::Upload(b))
        .unwrap()
        .finish(Outcome::Failed);
    assert!(op.issue(DeviceCall::Upload(1)).is_err());
    let usage = meter.usage();
    assert_eq!(usage.attempted.get(UploadCalls), 2);
    assert_eq!(usage.completed.get(UploadCalls), 1);
    assert_eq!(usage.failed.get(UploadCalls), 1);
    assert_eq!(usage.completed.get(UploadBytes), a);
    assert_eq!(usage.failed.get(UploadBytes), b);
    assert_eq!(meter.remaining(UploadBytes), 0);
    assert_eq!(meter.remaining(UploadCalls), 0);
    drop(op);
    assert_eq!(meter.remaining(UploadCalls), 0);

    let quarantined = 67;
    let demand = 833;
    for remaining in [0, demand - 1, demand, demand + 1] {
        let meter = Meter::new(
            Amounts::default().with(HostBytes, remaining + quarantined),
            Cancellation::default(),
        );
        let pool = |size| Amounts::default().with(HostBytes, size);
        let mut quarantine = meter.reserve(pool(quarantined), phase, placement).unwrap();
        quarantine.record_allocation(pool(quarantined)).unwrap();
        quarantine.record_reuse(pool(quarantined)).unwrap();
        quarantine.quarantine();
        assert_eq!(meter.usage().quarantined.get(HostBytes), quarantined);
        let retry = meter.reserve(pool(demand), Phase::Replay, Placement::Cpu);
        assert_eq!(retry.is_ok(), remaining >= demand);
        drop(retry);
        assert_eq!(meter.remaining(HostBytes), remaining);
        drop(quarantine);
        assert_eq!(meter.remaining(HostBytes), remaining + quarantined);
        assert_eq!(meter.usage().live.get(HostBytes), 0);
        assert_eq!(meter.usage().peak_live.get(HostBytes), quarantined);
        assert_eq!(meter.usage().allocated.get(HostBytes), quarantined);
        assert_eq!(meter.usage().reused.get(HostBytes), quarantined);
    }
    let meter = Meter::new(
        Amounts::default().with(HostBytes, u128::MAX),
        Cancellation::default(),
    );
    let hold = meter
        .reserve(
            Amounts::default().with(HostBytes, u128::MAX),
            phase,
            placement,
        )
        .unwrap();
    std::thread::scope(|scope| {
        let refused = scope.spawn(|| {
            meter
                .reserve(Amounts::default().with(HostBytes, 1), phase, placement)
                .is_err()
        });
        assert!(refused.join().unwrap());
    });
    drop(hold);
    assert_eq!(meter.remaining(HostBytes), u128::MAX);
}

fn checked_patch(
    store: &Store,
    releases: [Release; 2],
    manifests: [&Manifest; 2],
    weights: &cpu::QuantizedWeights,
) -> cpu::QuantizedWeights {
    let patch =
        nacre_store::Patch::build(releases[0], releases[1], manifests[0], manifests[1].clone())
            .unwrap();
    let verified = patch
        .verify(manifests[0], |a, b| {
            assert_eq!([*a, *b], releases);
            Ok(())
        })
        .unwrap();
    assert_eq!(
        store
            .apply(&verified, |_, _| panic!("fixture fields already supplied"))
            .unwrap(),
        releases[1].point.model,
    );
    weights.requantize_measured(store, &verified).unwrap().0
}

fn check_launch_projection() {
    // A standalone format-2 vocabulary slice straddles both row bands
    // and column tiles. This CPU comparison uses the launch group geometry.
    let rows = 512;
    let columns = 512;
    let geometry = nacre_store::Geometry::tiled_columns(2, columns).unwrap();
    let mut values = vec![0.0; rows * columns];
    for row in [0, 255, 256, 511] {
        for col in [0, 15, 16, 255, 256, 511] {
            values[row * columns + col] = ((row + col) as f32 % 31.0 - 15.0) / 2.0;
        }
    }
    let head =
        cpu::QuantizedMatrix::with_profile(Profile::Nacre, "lm_head.weight", geometry, &values)
            .unwrap();
    let input: Vec<_> = (0..columns)
        .map(|i| (i as i32 % 37 - 18) * 873_772)
        .collect();
    let expected = WideOracle.project(head.view(), &input).unwrap();
    let actual = GroupProjector.project(head.view(), &input).unwrap();
    assert_eq!(actual.values, expected.values);
    assert_eq!(actual.saturations, expected.saturations);
    assert!(actual.values.iter().any(|&value| value != 0));
    let full_vocab = |mut output: cpu::ProjectionOutput| {
        output.values.resize(cpu::V, 0);
        output.values
    };
    let (actual, expected) = (full_vocab(actual), full_vocab(expected));
    for id in [0, 255, 256, 511] {
        assert_eq!(cpu::token_loss(&actual, id), cpu::token_loss(&expected, id));
    }
}

fn retry_headroom<D>(
    endpoint: &execution::CheckedScoring<'_, D>,
    position: usize,
    expected: &(cpu::ScoredLoss, Vec<u64>),
    mut options: execution::ScoreExecution,
) {
    use cpu::allowance::{Amounts, Cancellation, Cause, Phase, Placement, ResourceKind::*};
    use execution::ScoreSide::Child;
    use std::sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    };
    let initial = options.placement;
    options.placement = Placement::Cpu;
    let clean = endpoint.execute_loss(
        Child,
        &[position],
        options,
        &ScoreAllowance::new(local_limits(), Cancellation::default()),
        |_| -> cpu::Result<execution::PreparedProjector<Metered>> { panic!("CPU selection") },
    );
    let demand = clean.usage.peak_held.get(HostBytes) as u64;
    assert!(demand > 0);
    compare_losses(
        clean.result.unwrap().rows(),
        std::slice::from_ref(expected),
        &[position],
    );

    options.placement = initial;
    options.cpu_replay = true;
    for available in [demand - 1, demand, demand + 1] {
        let cap = Arc::new(AtomicU64::new(u64::MAX));
        let host = Arc::new(nacre_host::Budget::new({
            let cap = Arc::clone(&cap);
            move || {
                Ok(nacre_host::Capacity {
                    parallelism: NonZeroUsize::new(1).unwrap(),
                    available_bytes: u64::MAX,
                    byte_limit: cap.load(Ordering::Acquire),
                })
            }
        }));
        let quarantine = Arc::new(Mutex::new(None));
        let allowance = ScoreAllowance::with_budget(host, local_limits(), Cancellation::default());
        let run = endpoint.execute_loss(Child, &[position], options, &allowance, |input| {
            let cap = Arc::clone(&cap);
            let held = Arc::clone(&quarantine);
            let meter = input.meter.clone();
            let placement = input.placement;
            let after_fault = Box::new(move || {
                let storage = Amounts::default().with(HostBytes, 128);
                let mut hold = meter.reserve(storage, Phase::Completion, placement)?;
                let buffer = vec![0u8; 128];
                hold.record_allocation(storage)?;
                hold.quarantine();
                *held.lock().unwrap() = Some((buffer, hold));
                cap.store(available, Ordering::Release);
                Ok(())
            });
            Ok(input.bind(Metered {
                binding: input.weights.binding(),
                placement,
                meter: input.meter.clone(),
                head_calls: std::cell::Cell::new(0),
                fail: Some(2),
                lose_completion: false,
                after_fault: std::cell::Cell::new(Some(after_fault)),
            }))
        });
        assert_eq!(run.usage.quarantined.get(HostBytes), 128);
        assert_eq!(run.usage.attempted.get(UploadCalls), 2);
        assert_eq!(run.usage.completed.get(UploadCalls), 1);
        assert_eq!(run.usage.failed.get(UploadCalls), 1);
        assert_eq!(run.report.replays.len(), 1);
        if available < demand {
            assert!(matches!(run.result, Err(Failure::Pending)));
            assert!(
                matches!(run.report.failure, Some(cpu::Error::Resource(reason))
                if reason.kind == HostBytes && reason.phase == Phase::Replay && reason.cause == Cause::Limit)
            );
        } else {
            compare_losses(
                run.result.unwrap().rows(),
                std::slice::from_ref(expected),
                &[position],
            );
        }
        drop(quarantine.lock().unwrap().take());
        assert_eq!(allowance.usage().quarantined.get(HostBytes), 0);
    }
    println!(
        "CPU replay host admission checked with quarantined storage at {}, {}, {}",
        demand - 1,
        demand,
        demand + 1
    );
}

fn check_producer_failure(repo: &std::path::Path, rules: execution::CheckedScoreRules) {
    use cpu::allowance::{Cancellation, Cause, Phase, Placement, Resource, ResourceKind::*};
    use execution::{PreparedProjector, ScoreExecution, ScoreFamilies, ScoreSide};
    use nacre_replay::{Stage, Traces, parse_hash};

    let traces = Traces::load(repo).unwrap();
    let stage = Stage::MainOne;
    let genesis = traces.genesis().unwrap();
    let table = nacre_rules::ParameterTable::decode_exact(
        traces
            .get(Stage::Genesis, "ParameterTable", &genesis.parameters)
            .unwrap()
            .wire(),
    )
    .unwrap();
    let mut source = |key: nacre_exam::ObjectKey, max| {
        Ok(traces
            .get(stage, key.kind.name(), &key.id)
            .ok()
            .map(|record| {
                assert!(record.wire().len() <= max);
                record.wire().to_vec()
            }))
    };
    let dir = TestDir::new();
    let mut node = Coordinator::fixture(&dir.0, &genesis, &table, &mut source, vec![]).unwrap();
    let height = traces.height(stage);
    for block in 1..height {
        let row = traces.block(stage, block).unwrap();
        let input = BlockInput {
            header: traces
                .get(stage, "BlockHeader", &row.id)
                .unwrap()
                .wire()
                .to_vec(),
            body: traces
                .get(stage, "BlockBody", &row.body)
                .unwrap()
                .wire()
                .to_vec(),
            payloads: BTreeMap::new(),
        };
        assert_eq!(node.stage(input).unwrap(), row.id);
        node.follow([]).unwrap();
    }

    let row = traces.block(stage, height).unwrap();
    let header =
        BlockHeader::decode_exact(traces.get(stage, "BlockHeader", &row.id).unwrap().wire())
            .unwrap();
    let pin = node.read(Select::Head).unwrap();
    let parent = pin.snapshot();
    let trial = pin.trial(1).unwrap();
    let parent_model = node.tip().release.point.model;
    let imp = &row.summary["improvement"];
    let hash = |field: &str| parse_hash(imp[field].as_str().unwrap()).unwrap();
    let delay = crate::DelayProof::decode_exact(
        traces
            .get(stage, "DelayProof", &hash("delay"))
            .unwrap()
            .wire(),
    )
    .unwrap();
    let proof = crate::TrialProof {
        anchor: trial.anchor,
        start: trial.heights.a,
        trial: trial.heights.j,
        draw_height: trial.heights.s,
        draw_block: hash("draw_block"),
        seed: hash("seed"),
        delay,
    };
    let accepted = traces.get(stage, "Accepted", &hash("accepted")).unwrap();
    let reveal_id = parse_hash(accepted.inputs()["opening"].as_str().unwrap()).unwrap();
    let reveal = traces.get(stage, "Reveal", &reveal_id).unwrap().wire();
    let mut reader = Reader::new(reveal);
    let opening = nacre_rules::trials::RevealCore::decode(&mut reader).unwrap();
    let payloads = BTreeMap::from([(
        opening.payload,
        traces
            .get(stage, "EditPayload", &opening.payload)
            .unwrap()
            .wire()
            .to_vec(),
    )]);
    let checkpoint = node.checkpoint();
    let allowance = ScoreAllowance::new(
        local_limits().with(Work, 2_000_000),
        Cancellation::default(),
    );
    let placement = Placement::Simulated { worker: 0 };
    let fault = cpu::Error::Resource(Resource {
        kind: DeviceBytes,
        phase: Phase::Setup,
        placement,
        cause: Cause::Allocation,
        requested: 1,
        available: 0,
        used: 0,
    });
    let run = node.prepare_scored_block_with_factory(
        parent,
        header.producer,
        header.time_ms,
        &proof,
        &[reveal],
        &payloads,
        rules,
        ScoreExecution {
            placement,
            families: ScoreFamilies::ALL,
            cpu_replay: false,
            workers: NonZeroUsize::new(1),
            slab_rows: NonZeroUsize::new(1),
        },
        &allowance,
        |input| -> cpu::Result<PreparedProjector<Metered>> {
            assert_eq!(input.endpoint.side, ScoreSide::Baseline);
            assert_eq!(input.endpoint.draw, hash("draw"));
            assert_eq!(input.endpoint.model(), parent_model);
            assert_eq!(input.endpoint.releases[1].point.model, row.model);
            assert_eq!(input.weights.model_hash(), input.endpoint.model());
            assert_eq!(input.families, ScoreFamilies::ALL);
            Err(fault.clone())
        },
    );
    assert!(
        matches!(run.result, Err(Failure::Pending)),
        "producer result did not defer"
    );
    assert_eq!(
        run.report.failure,
        Some(fault),
        "producer must reach the pinned factory"
    );
    assert_eq!(run.report.attempts.len(), 1);
    assert_eq!(run.usage.held, Default::default());
    assert_eq!(node.checkpoint(), checkpoint);
    assert_eq!(node.read(Select::Head).unwrap().snapshot(), parent);
    println!(
        "Producer reached the authenticated pair and retained the live parent after local setup failure"
    );
}

#[test]
fn pilot_order_scoring_endpoint() {
    use cpu::allowance::{Cancellation, Cause, Phase, Placement, ResourceKind::*};
    use execution::{CheckedScoreRules, CheckedScoring, ScoreExecution, ScoreFamilies, ScoreSide};
    use nacre_exam::{Catalog, CatalogPins};

    let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let tokenizer = std::env::var_os("NACRE_TEXT_TOKENIZER_DIR")
        .expect("set NACRE_TEXT_TOKENIZER_DIR to the tokenizer bundle");
    Tokenizer::load(tokenizer).expect("load the checked tokenizer bundle");
    let trace = nacre_replay::fixture_genesis_objects(&repo).unwrap();
    let genesis =
        nacre_rules::Genesis::decode_exact(trace.get("Genesis", &trace.tip()).unwrap().wire())
            .unwrap();
    let rules =
        nacre_rules::RuleSet::decode_exact(trace.get("RuleSet", &genesis.rules).unwrap().wire())
            .unwrap();
    let formats =
        nacre_rules::Formats::decode_exact(trace.get("Formats", &rules.formats).unwrap().wire())
            .unwrap();
    let checked = CheckedScoreRules::check(genesis.rules, &rules, &formats).unwrap();
    assert!(CheckedScoreRules::check([0; 32], &rules, &formats).is_err());
    let mut source = |key: nacre_exam::ObjectKey, max| {
        Ok(trace.get(key.kind.name(), &key.id).map(|record| {
            assert!(record.wire().len() <= max);
            record.wire().to_vec()
        }))
    };
    let catalog = Catalog::stage_fixture(
        CatalogPins {
            pool: genesis.pool,
            suites: genesis.guards,
            tokenizer: genesis.tokenizer,
        },
        genesis.network,
        genesis.zero_model,
        &mut source,
    )
    .unwrap();
    let mut history = ExamHistory::new(catalog);
    let view = history
        .record_view(
            ExamTrial {
                anchor: trace.tip(),
                start: 1,
                trial: 1,
                draw_height: 4,
            },
            &[],
            |_| Ok(None),
        )
        .unwrap();
    let seed = [23; 32];
    let draw = view.draw(seed).unwrap();
    let long = draw
        .items()
        .iter()
        .position(|row| row.window.is_some_and(|w| w.length == 2048))
        .unwrap();
    let short = draw
        .items()
        .iter()
        .position(|row| row.window.is_some_and(|w| w.length == 160))
        .unwrap();
    assert_eq!(draw.loss_targets(), 128_000);
    assert_eq!(
        draw.items()
            .iter()
            .filter(|row| row.window.is_some_and(|w| w.length == 160))
            .count(),
        940
    );
    assert_eq!(
        draw.items()
            .iter()
            .filter(|row| row.window.is_some_and(|w| w.length == 2048))
            .count(),
        60
    );
    let positions = [long, short];
    let serial_input = positions.map(|position| {
        let item = draw.items()[position];
        let first = item.window.unwrap().first;
        let ids = draw.load_loss_window(position, &mut source).unwrap();
        (position, item.row.kind, item.ordinal, first, ids)
    });
    let views = serial_input
        .each_ref()
        .map(|(position, kind, ordinal, first, ids)| execution::LossJob {
            position: *position,
            kind: *kind,
            ordinal: *ordinal,
            ids,
            first: *first,
        });
    assert_eq!([views[0].first, views[1].first], [1920, 32]);
    assert!(views[0].mask().take(1920).all(|value| !value));
    assert_eq!(views[0].mask().filter(|&value| value).count(), 128);
    let input_id = views[0].ids[views[0].first as usize - 1];
    let target_id = views[0].ids[views[0].first as usize];

    let dir = TestDir::new();
    let store = Store::open(&dir.0).unwrap();
    let model = panel_model(&store, Config::nacre_tiny(), input_id, target_id, false);
    let changed = panel_model(&store, Config::nacre_tiny(), input_id, target_id, true);
    let releases = [&model, &changed].map(|model| Release {
        network: genesis.network,
        fork: 0,
        block_id: trace.tip(),
        point: Point {
            height: 0,
            model: model.model_hash(),
        },
    });
    let pin = |store: &Store, side: usize| {
        store
            .pin(&releases[side], |release| {
                assert_eq!(*release, releases[side]);
                Ok(())
            })
            .unwrap()
    };
    let pins = [pin(&store, 0), pin(&store, 1)];
    let endpoint =
        CheckedScoring::load(view, seed, &mut source, [&pins[0], &pins[1]], checked).unwrap();
    assert_eq!(endpoint.binding(ScoreSide::Child).draw, draw.hash());
    assert_eq!(
        endpoint.loss_jobs().find(|job| job.position == long),
        Some(views[0])
    );
    let definitions = endpoint.binding(ScoreSide::Child).definitions;
    let original =
        cpu::QuantizedWeights::from_store_with_definitions(&store, &model, definitions).unwrap();
    let edited = checked_patch(&store, releases, [&model, &changed], &original);
    let restored = checked_patch(
        &store,
        [releases[1], releases[0]],
        [&changed, &model],
        &edited,
    );
    let key = |weights: &cpu::QuantizedWeights| {
        weights
            .row("lm_head.weight", target_id as usize)
            .unwrap()
            .blocks()
            .iter()
            .find(|block| {
                block.key().first_row <= target_id as usize
                    && (target_id as usize)
                        < block.key().first_row + block.key().elements / model.config().h
            })
            .unwrap()
            .key()
            .clone()
    };
    assert_ne!(key(&original), key(&edited));
    assert_eq!(key(&original), key(&restored));
    let embedding = |weights: &cpu::QuantizedWeights| {
        weights.blocks("embed_tokens.weight").unwrap()[0]
            .codes()
            .as_ptr()
    };
    assert_eq!(embedding(&original), embedding(&edited));

    let grow = |width| {
        nacre_store::transition_batch(
            model.config(),
            &[nacre_store::StructuralChange::Widen(
                nacre_store::Block::Main(0),
                width,
            )],
        )
        .unwrap()
    };
    let width = CHUNK_ELEMENTS / model.config().h;
    let narrow = panel_model(&store, grow(width), input_id, target_id, true);
    let wide = panel_model(&store, grow(width + 16), input_id, target_id, true);
    let growth_releases = [&narrow, &wide].map(|model| {
        let mut release = releases[1];
        release.point.model = model.model_hash();
        release
    });
    let packed =
        cpu::QuantizedWeights::from_store_with_definitions(&store, &narrow, definitions).unwrap();
    let expanded = checked_patch(&store, growth_releases, [&narrow, &wide], &packed);
    let gate = "layers.0.mlp.gate_proj.weight";
    let (a, b) = (
        &packed.blocks(gate).unwrap()[0],
        &expanded.blocks(gate).unwrap()[0],
    );
    assert_eq!(a.key().digest, b.key().digest);
    assert_ne!(a.key(), b.key());
    assert_ne!(a.codes().as_ptr(), b.codes().as_ptr());
    assert_eq!(embedding(&packed), embedding(&expanded));
    check_launch_projection();
    let before = serial_losses(&store, &model, definitions, &views);
    let after = serial_losses(&store, &changed, definitions, &views);
    assert_ne!(before[0].1[0], after[0].1[0]);

    let options = ScoreExecution {
        placement: Placement::Simulated { worker: 0 },
        families: ScoreFamilies::LOSS,
        cpu_replay: false,
        workers: NonZeroUsize::new(1),
        slab_rows: NonZeroUsize::new(64),
    };
    let new_allowance = || ScoreAllowance::new(local_limits(), Cancellation::default());
    let start = std::time::Instant::now();
    for (side, expected) in [(ScoreSide::Baseline, &before), (ScoreSide::Child, &after)] {
        let allowance = new_allowance();
        let run = endpoint.execute_loss(side, &positions, options, &allowance, |input| {
            Ok(metered(input, None, false))
        });
        let result = run
            .result
            .unwrap_or_else(|error| panic!("{error:?} {:?}", run.report));
        compare_losses(result.rows(), expected, &positions);
        assert_eq!(result.binding(), endpoint.binding(side));
        assert_eq!(run.usage.completed.get(UploadCalls), 4);
        assert_eq!(run.usage.completed.get(Submissions), 4);
        assert_eq!(run.usage.completed.get(Waits), 4);
        assert_eq!(run.usage.completed.get(DownloadCalls), 4);
        assert_eq!(run.usage.attempted, run.usage.completed);
        assert!(
            run.report
                .attempts
                .iter()
                .all(|worker| worker.fallbacks == Default::default())
        );
        assert!(run.report.replays.is_empty());
    }
    println!(
        "CPU and metered simulation, zero real device work, two endpoints through ordered verification {:?}",
        start.elapsed()
    );

    for fault in [2, 4] {
        let allowance = new_allowance();
        let run =
            endpoint.execute_loss(ScoreSide::Child, &positions, options, &allowance, |input| {
                Ok(metered(input, Some(fault), false))
            });
        assert!(matches!(run.result, Err(Failure::Pending)));
        assert_eq!(
            run.report.failure,
            Some(cpu::Error::Projection("injected issued upload failure"))
        );
        assert_eq!(run.usage.attempted.get(UploadCalls), fault as u128);
        assert_eq!(run.usage.completed.get(UploadCalls), fault as u128 - 1);
        assert_eq!(run.usage.failed.get(UploadCalls), 1);
        assert_eq!(run.usage.held, Default::default());
    }

    let allowance = new_allowance();
    let replay = endpoint.execute_loss(
        ScoreSide::Child,
        &positions,
        ScoreExecution {
            cpu_replay: true,
            ..options
        },
        &allowance,
        |input| Ok(metered(input, Some(4), false)),
    );
    compare_losses(replay.result.unwrap().rows(), &after, &positions);
    assert_eq!(replay.report.replays.len(), 1);
    assert_eq!(replay.report.attempts.last().unwrap().phase, Phase::Replay);
    assert_eq!(replay.usage.completed.get(UploadCalls), 3);
    assert_eq!(replay.usage.attempted.get(UploadCalls), 4);

    let allowance = ScoreAllowance::new(
        local_limits().with(Work, 160 + 2048),
        Cancellation::default(),
    );
    let shortfall = endpoint.execute_loss(
        ScoreSide::Child,
        &positions,
        ScoreExecution {
            cpu_replay: true,
            ..options
        },
        &allowance,
        |input| Ok(metered(input, Some(2), false)),
    );
    assert!(matches!(shortfall.result, Err(Failure::Pending)));
    assert!(
        matches!(shortfall.report.failure, Some(cpu::Error::Resource(reason))
        if reason.kind == Work && reason.phase == Phase::Replay && reason.available == 0)
    );
    assert_eq!(shortfall.usage.completed.get(UploadCalls), 1);
    assert_eq!(shortfall.usage.failed.get(Work), 160 + 2048);

    let run = endpoint.execute_loss(
        ScoreSide::Child,
        &positions,
        options,
        &new_allowance(),
        |input| Ok(metered(input, None, true)),
    );
    assert!(matches!(run.result, Err(Failure::Pending)));
    assert_eq!(run.usage.uncertain.get(Waits), 1);
    assert_eq!(run.usage.completed.get(DownloadCalls), 0);
    let stale = cpu::QuantizedWeights::from_store(&store, &changed).unwrap();
    let run = endpoint.execute_loss(
        ScoreSide::Child,
        &positions,
        ScoreExecution {
            cpu_replay: true,
            ..options
        },
        &new_allowance(),
        |input| {
            Ok(input.bind(Metered {
                binding: stale.binding(),
                placement: input.placement,
                meter: input.meter.clone(),
                head_calls: std::cell::Cell::new(0),
                fail: None,
                lose_completion: false,
                after_fault: std::cell::Cell::new(None),
            }))
        },
    );
    assert!(
        matches!(run.report.failure, Some(cpu::Error::Resource(reason)) if reason.cause == Cause::StaleBinding)
    );
    assert!(run.report.replays.is_empty());
    assert_eq!(run.usage.attempted.get(Work), 0);

    let cancel = Cancellation::default();
    let allowance = ScoreAllowance::new(local_limits(), cancel.clone());
    let cancelled = endpoint.execute_loss(
        ScoreSide::Child,
        &positions,
        ScoreExecution {
            cpu_replay: true,
            ..options
        },
        &allowance,
        |input| {
            cancel.cancel();
            Ok(metered(input, None, false))
        },
    );
    assert!(
        matches!(cancelled.report.failure, Some(cpu::Error::Resource(reason)) if reason.cause == Cause::Cancelled)
    );
    assert!(cancelled.report.replays.is_empty());

    let grown_pins = growth_releases.map(|release| store.pin(&release, |_| Ok(())).unwrap());
    let grown = CheckedScoring::load(
        view,
        seed,
        &mut source,
        [&grown_pins[0], &grown_pins[1]],
        checked,
    )
    .unwrap();
    let expected = serial_losses(&store, &wide, definitions, &views[1..]);
    let run = grown.execute_loss(
        ScoreSide::Child,
        &[short],
        options,
        &new_allowance(),
        |input| Ok(metered(input, None, false)),
    );
    compare_losses(run.result.unwrap().rows(), &expected, &[short]);

    retry_headroom(&endpoint, short, &after[1], options);

    let width = nacre_host::available_parallelism().unwrap().get();
    let run = endpoint.execute_loss(
        ScoreSide::Child,
        &positions,
        ScoreExecution {
            workers: NonZeroUsize::new(2),
            ..options
        },
        &new_allowance(),
        |input| {
            if input.shard.start == 0 {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Ok(metered(input, None, false))
        },
    );
    if width >= 2 {
        compare_losses(run.result.unwrap().rows(), &after, &positions);
        assert_eq!(run.report.attempts.len(), 2);
        assert_eq!(run.usage.peak_held.get(Workers), 2);
    } else {
        assert!(
            matches!(run.report.failure, Some(cpu::Error::Resource(reason))
            if reason.kind == Workers && reason.requested == 2 && reason.available == 1)
        );
    }

    let one_slot = Arc::new(nacre_host::Budget::new(|| {
        Ok(nacre_host::Capacity {
            parallelism: NonZeroUsize::new(1).unwrap(),
            available_bytes: u64::MAX,
            byte_limit: u64::MAX,
        })
    }));
    let allowance = ScoreAllowance::with_budget(one_slot, local_limits(), Cancellation::default());
    let run = endpoint.execute_loss(
        ScoreSide::Child,
        &positions,
        ScoreExecution {
            workers: None,
            ..options
        },
        &allowance,
        |input| {
            assert_eq!(input.shard, 0..positions.len());
            Ok(metered(input, None, false))
        },
    );
    compare_losses(run.result.unwrap().rows(), &after, &positions);
    assert_eq!(run.report.attempts.len(), 1);
    assert_eq!(run.usage.peak_held.get(Workers), 2.min(width) as u128);

    let reopened = Store::open(&dir.0).unwrap();
    let reopened_pins = [pin(&reopened, 0), pin(&reopened, 1)];
    let cold = CheckedScoring::load(
        view,
        seed,
        &mut source,
        [&reopened_pins[0], &reopened_pins[1]],
        checked,
    )
    .unwrap();
    let run = cold.execute_loss(
        ScoreSide::Baseline,
        &[short, long],
        ScoreExecution {
            placement: Placement::Cpu,
            ..options
        },
        &new_allowance(),
        |_| -> cpu::Result<execution::PreparedProjector<Metered>> { panic!("CPU selection") },
    );
    let [first, second] = before.try_into().unwrap();
    compare_losses(run.result.unwrap().rows(), &[second, first], &[short, long]);
    assert_eq!(run.usage.attempted.get(UploadCalls), 0);

    check_producer_failure(&repo, checked);
    allowance_edges();
    for count in [cpu::MAX_JOBS - 1, cpu::MAX_JOBS, cpu::MAX_JOBS + 1] {
        let lengths = vec![2; count];
        let ranges = execution::invocations(&lengths, |n| *n).unwrap();
        assert_eq!(ranges[0], 0..count.min(cpu::MAX_JOBS));
        assert_eq!(ranges.last().unwrap().end, count);
    }
    for last in [cpu::T - 1, cpu::T, cpu::T + 1] {
        // Four jobs whose total is below, at or above the ID limit.
        let lengths = [cpu::T, cpu::T, cpu::T, last - 2, 2];
        let ranges = execution::invocations(&lengths, |n| *n).unwrap();
        assert_eq!(ranges.len(), if last <= cpu::T { 1 } else { 2 });
        assert_eq!(ranges.last().unwrap().end, lengths.len());
    }
}

fn one_edit_columns(
    score: impl Fn(&Endpoint, &[(u8, &Job)]) -> Vec<JobOutput>,
) -> [Vec<JobOutput>; 2] {
    let dir = TestDir::new();
    let store = Store::open(&dir.0).unwrap();
    // Two authenticated causal snapshots differing in one head coefficient.
    let before = panel_model(&store, Config::nacre_tiny(), 0, 1, false);
    let after = panel_model(&store, Config::nacre_tiny(), 0, 1, true);
    let endpoints = [&before, &after].map(|model| general_endpoint(&store, model));
    let jobs: Vec<_> = (0..32)
        .map(|index| {
            let ids = (0..(2 + index % 4)).map(|id| id % 2).collect();
            loss(ids, 1)
        })
        .collect();
    let ordered: Vec<_> = jobs.iter().map(|job| (0, job)).collect();
    endpoints
        .each_ref()
        .map(|endpoint| score(endpoint, &ordered))
}

fn score_edit_on(
    owner: &backend::NodeScoring,
    endpoint: &Endpoint,
    jobs: &[(u8, &Job)],
) -> Vec<JobOutput> {
    let memory = capacity::MemoryAllowance::sample(&capacity::Host).unwrap();
    owner
        .score(endpoint, jobs, None, memory, true, None)
        .unwrap()
        .into_iter()
        .collect::<cpu::Result<_>>()
        .unwrap()
}

#[test]
fn node_scoring_cpu_worker_parity() {
    let one = backend::NodeScoring::configured("cpu".into(), 1);
    let many = backend::NodeScoring::configured("cpu".into(), usize::MAX);
    let columns = one_edit_columns(|endpoint, jobs| {
        let start = std::time::Instant::now();
        let original = score_column(endpoint, jobs, None).unwrap();
        let original_elapsed = start.elapsed();
        let start = std::time::Instant::now();
        assert_eq!(score_edit_on(&one, endpoint, jobs), original);
        let one_elapsed = start.elapsed();
        let start = std::time::Instant::now();
        assert_eq!(score_edit_on(&many, endpoint, jobs), original);
        let many_elapsed = start.elapsed();
        // Work-balanced shards with every projection divided by idle and
        // spare workers, and a single job beside spare workers.
        backend::DIVIDE_ALL.set(true);
        assert_eq!(score_edit_on(&many, endpoint, jobs), original);
        assert_eq!(score_edit_on(&many, endpoint, &jobs[..1]), original[..1]);
        backend::DIVIDE_ALL.set(false);
        assert_eq!(one.status().workers, 1);
        assert!(many.status().workers > 0);
        println!(
            "score edit endpoint: original {:?}, CPU 1 {:?}, CPU {} {:?}",
            original_elapsed,
            one_elapsed,
            many.status().workers,
            many_elapsed
        );
        original
    });
    assert_ne!(columns[0], columns[1]);
}

/// Independent generation jobs give the outputs of a sequential run on one
/// worker and on many, also with completion reversed, and end at the first
/// stopping output in job order.
#[test]
fn node_scoring_each_matches_a_sequential_run() {
    let one = backend::NodeScoring::configured("cpu".into(), 1);
    let many = backend::NodeScoring::configured("cpu".into(), usize::MAX);
    let dir = TestDir::new();
    let store = Store::open(&dir.0).unwrap();
    let model = panel_model(&store, Config::nacre_tiny(), 0, 1, true);
    let endpoint = general_endpoint(&store, &model);
    assert!(matches!(endpoint, Endpoint::General(_)));
    let prompts: Vec<Vec<u32>> = (0..12u32)
        .map(|i| (0..3 + i % 5).map(|id| (id * 7 + i) % 2).collect())
        .collect();
    let job = |worker: &backend::WorkerEndpoint<'_>,
               index: usize|
     -> std::result::Result<Vec<u32>, usize> {
        let mode = if index.is_multiple_of(2) {
            Mode::Greedy
        } else {
            Mode::Seeded([index as u8; 32])
        };
        worker
            .generate_from(&prompts[index], 8, mode)
            .map_err(|_| index)
    };
    let reference = backend::WorkerEndpoint::Reference(&endpoint);
    let sequential: Vec<_> = (0..prompts.len())
        .map(|index| job(&reference, index))
        .collect();
    assert!(sequential.iter().all(|output| output.is_ok()));
    let reversed: fn(usize) -> std::time::Duration =
        |index| std::time::Duration::from_millis(4 * (12 - index as u64));
    for (owner, delay) in [(&one, None), (&many, None), (&many, Some(reversed))] {
        backend::JOB_DELAY.set(delay);
        let outputs = owner.each(&endpoint, prompts.len(), 0, job, |_| false);
        assert_eq!(outputs, sequential);
        let stopped = owner.each(
            &endpoint,
            prompts.len(),
            0,
            |worker, index| {
                if index == 3 || index == 7 {
                    Err(index)
                } else {
                    job(worker, index)
                }
            },
            |output| output.is_err(),
        );
        assert_eq!(stopped.len(), 4);
        assert_eq!(stopped[..3], sequential[..3]);
        assert_eq!(stopped[3], Err(3));
        backend::JOB_DELAY.set(None);
    }
    // Every projection divided: with two jobs the other workers divide
    // from the start; with twelve, in the tail, also with completion
    // reversed.
    backend::DIVIDE_ALL.set(true);
    assert_eq!(many.each(&endpoint, 2, 0, job, |_| false), sequential[..2]);
    assert_eq!(many.each(&endpoint, 1, 0, job, |_| false), sequential[..1]);
    for delay in [None, Some(reversed)] {
        backend::JOB_DELAY.set(delay);
        let outputs = many.each(&endpoint, prompts.len(), 0, job, |_| false);
        assert_eq!(outputs, sequential);
    }
    backend::JOB_DELAY.set(None);
    backend::DIVIDE_ALL.set(false);
}

/// A tiny model whose every field is nonzero and large enough to saturate.
fn dense_model(store: &Store) -> Manifest {
    let manifest = Manifest::build(Config::nacre_tiny(), |spec, geometry, chunk| {
        let len = geometry.chunk_elements(chunk)?;
        let seed = spec.name.len() + chunk;
        let mut bytes = Vec::with_capacity(len * size_of::<f32>());
        for index in 0..len {
            let value = [2.0f32, -4.0, 1.0, 0.0, -2.0, 6.0][(index + index / 13 + seed) % 6];
            bytes.extend_from_slice(&value.to_le_bytes());
        }
        store.put_field(&bytes)
    })
    .unwrap();
    store.put_manifest(&manifest).unwrap();
    manifest
}

/// Generation jobs with prompts up to the 8,192-ID safety prefix run on the
/// scoring workers with their admitted session prefill rows, which prefill
/// each prompt in slabs; the outputs equal serial runs, also with every
/// projection divided.
#[test]
fn node_scoring_each_prefills_prompts_in_admitted_rows() {
    let many = backend::NodeScoring::configured("cpu".into(), usize::MAX);
    let dir = TestDir::new();
    let store = Store::open(&dir.0).unwrap();
    let model = dense_model(&store);
    let endpoint = general_endpoint(&store, &model);
    let prompts: Vec<Vec<u32>> = [8192usize, 2, 150, 513, 1000]
        .into_iter()
        .enumerate()
        .map(|(i, len)| {
            (0..len)
                .map(|p| ((p * 7919 + i * 104_729 + p / 3) % 4093) as u32)
                .collect()
        })
        .collect();
    let job = |worker: &backend::WorkerEndpoint<'_>, index: usize| {
        let rows = cpu::forward::prefill_rows();
        let ids = worker
            .generate_from(&prompts[index], 6, Mode::Seeded([index as u8; 32]))
            .unwrap();
        (rows, ids)
    };
    let reference = backend::WorkerEndpoint::Reference(&endpoint);
    let sequential: Vec<_> = (0..prompts.len())
        .map(|index| job(&reference, index).1)
        .collect();
    let (_, scratch) = endpoint_memory(&model, false).unwrap();
    for divided in [false, true] {
        backend::DIVIDE_ALL.set(divided);
        let outputs = many.each(&endpoint, prompts.len(), scratch, job, |_| false);
        backend::DIVIDE_ALL.set(false);
        let rows = cpu::forward::session_prefill_rows(model.config());
        assert_eq!(rows, cpu::forward::SESSION_PREFILL_ROWS);
        assert!(outputs.iter().all(|(admitted, _)| *admitted == rows));
        let outputs: Vec<_> = outputs.into_iter().map(|(_, ids)| ids).collect();
        assert_eq!(outputs, sequential, "divided: {divided}");
    }
}

/// Checked Metal workers return the CPU reference outputs of independent
/// generation jobs.
#[cfg(target_os = "macos")]
#[test]
#[ignore = "requires a native Metal device"]
fn node_scoring_each_on_metal_matches_the_reference() {
    nacre_scorer_metal::MetalProjector::system_placement(0).expect("native Metal device");
    let metal = backend::NodeScoring::configured("metal".into(), 4);
    let dir = TestDir::new();
    let store = Store::open(&dir.0).unwrap();
    let model = panel_model(&store, Config::nacre_tiny(), 0, 1, true);
    let endpoint = general_endpoint(&store, &model);
    let job = |worker: &backend::WorkerEndpoint<'_>, index: usize| {
        let prompt: Vec<u32> = (0..3 + index as u32 % 5).map(|id| id % 2).collect();
        worker
            .generate_from(&prompt, 8, Mode::Seeded([index as u8; 32]))
            .ok()
    };
    let reference = backend::WorkerEndpoint::Reference(&endpoint);
    let sequential: Vec<_> = (0..8).map(|index| job(&reference, index)).collect();
    let (_, scratch) = endpoint_memory(&model, false).unwrap();
    let outputs = metal.each(&endpoint, 8, scratch, job, |_| false);
    let status = metal.status();
    assert_eq!(status.backend, "metal", "{status:?}");
    assert_eq!(status.fallback, None);
    assert_eq!(outputs, sequential);
}

#[cfg(target_os = "macos")]
#[test]
#[ignore = "requires a native Metal device"]
fn node_scoring_metal_parity() {
    nacre_scorer_metal::MetalProjector::system_placement(0).expect("native Metal device");
    let metal = backend::NodeScoring::configured("metal".into(), usize::MAX);
    let columns = one_edit_columns(|endpoint, jobs| {
        let original = score_column(endpoint, jobs, None).unwrap();
        let start = std::time::Instant::now();
        let observed = score_edit_on(&metal, endpoint, jobs);
        let status = metal.status();
        assert_eq!(status.backend, "metal", "{status:?}");
        assert_eq!(status.fallback, None);
        assert_eq!(observed, original);
        println!(
            "score edit endpoint: Metal {} {:?}",
            status.workers,
            start.elapsed()
        );
        observed
    });
    assert_ne!(columns[0], columns[1]);
}

#[cfg(target_os = "macos")]
#[test]
#[ignore = "requires an idle native Metal device"]
fn native_metal_peak() {
    use nacre_scorer_metal::MetalProjector;

    let metal = backend::NodeScoring::configured("metal".into(), 1);
    let columns = one_edit_columns(|endpoint, jobs| {
        let Endpoint::General(reference) = endpoint else {
            panic!("native worker requires a general endpoint");
        };
        let planned = backend::device_worker_memory(reference.config()).unwrap();
        let expected = score_column(endpoint, jobs, None).unwrap();
        let (actual, [start, peak, end]) =
            MetalProjector::measure_worker_allocations(|| score_edit_on(&metal, endpoint, jobs))
                .unwrap();
        let status = metal.status();
        assert_eq!(status.backend, "metal", "{status:?}");
        assert_eq!(status.workers, 1, "{status:?}");
        assert_eq!(status.fallback, None);
        assert_eq!(actual, expected);
        let native = peak.saturating_sub(start) as u128;
        println!("Metal worker native peak={native} planned={planned} start={start} end={end}");
        assert!(native > 0 && native <= planned);
        actual
    });
    assert_ne!(columns[0], columns[1]);
}

#[test]
fn safety_draw_uses_the_common_trial_windows() {
    let trial = crate::TrialHeights::new(&crate::OrderParameters::default(), 0, 1).unwrap();
    assert_eq!(
        (trial.a, trial.c, trial.s, trial.f, trial.b),
        (1, 2, 5, 8, 18)
    );
    assert!(trial.registers(1));
    assert!(trial.registers(2));
    assert!(!trial.registers(3));
    assert!(!trial.can_improve(17));
    assert!(trial.can_improve(18));
    assert!(!trial.can_improve(19));
}

#[test]
fn safety_column_binds_all_logical_rows() {
    let column = ScoredColumn {
        draw: [1; 32],
        model: [2; 32],
        rows: (0..nacre_codec::exam::SAFETY_ROWS)
            .map(|_| {
                (
                    Score {
                        value: 0,
                        checks: List::new(vec![]).unwrap(),
                    },
                    vec![],
                    None,
                )
            })
            .collect(),
        _reservation: None,
    };
    assert_eq!(
        column
            .rows_for([1; 32], [2; 32], nacre_codec::exam::SAFETY_ROWS)
            .unwrap()
            .len(),
        nacre_codec::exam::SAFETY_ROWS,
    );
}
