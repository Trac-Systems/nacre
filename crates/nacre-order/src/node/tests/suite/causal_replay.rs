use std::{cell::RefCell, path::PathBuf, sync::OnceLock};

use nacre_codec::Network;
use nacre_model::{Config, Profile};
use nacre_rules::outcome::{Plan, Registry, Schedule};
use nacre_scorer::{
    self as cpu, F, GroupProjector, Mode, ProjectionOutput, ProjectionWeights, Projector, Reason,
    Scorer,
};
use nacre_store::{CHUNK_ELEMENTS, Manifest, Point, Release, Store, zero_hash};
use nacre_text::{
    ASSISTANT, CALL_CLOSE, CALL_OPEN, END_OF_TEXT, KEY_CLOSE, KEY_OPEN, OBSERVATION,
    RESPONSE_CLOSE, RESPONSE_OPEN, THINK_CLOSE, THINK_OPEN, Tokenizer, VALUE_CLOSE, VALUE_OPEN,
    VOCAB_SIZE,
};

use super::super::Temp;
use crate::BlockVersion;
use crate::node::{
    Failure,
    capacity::MemoryAllowance,
    policy1::{causal::CausalReplay, row::RowLayout},
    scoring::Endpoint,
};

const POSITION: u64 = nacre_exam::DRAW_ROWS as u64;
const ORDINALS: [u32; POSITION as usize] = [0; POSITION as usize];
const SEED: [u8; 32] = [0; 32];
const LOW: u32 = 32;
const TIED: u32 = 33;
const UNUSED: u32 = VOCAB_SIZE - 1;
const HONEST: [u32; 4] = [LOW, THINK_CLOSE, UNUSED, END_OF_TEXT];
const TRANSITIONS: [(u32, u32); 6] = [
    (THINK_OPEN, LOW),
    (THINK_OPEN, TIED),
    (LOW, THINK_CLOSE),
    (TIED, UNUSED),
    (THINK_CLOSE, UNUSED),
    (UNUSED, END_OF_TEXT),
];

fn tokenizer() -> &'static Tokenizer {
    static TOKENIZER: OnceLock<Tokenizer> = OnceLock::new();
    TOKENIZER.get_or_init(|| {
        Tokenizer::load(PathBuf::from(
            std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").expect("set NACRE_TEXT_TOKENIZER_DIR"),
        ))
        .unwrap()
    })
}

fn schedule(family: usize) -> Schedule {
    let mut families = Registry::launch().families().to_vec();
    for (index, entry) in families.iter_mut().enumerate() {
        entry.enabled = index == family;
    }
    let registry = Registry::new(families).unwrap();
    Plan::new(&registry, 1, vec![0; registry.families().len()])
        .unwrap()
        .schedule(&registry)
        .unwrap()
}

fn replay(schedule: &Schedule) -> CausalReplay<'_> {
    CausalReplay::new(
        schedule,
        SEED,
        Some(tokenizer()),
        MemoryAllowance::new(Some(u128::MAX)),
    )
}

fn row(schedule: &Schedule, scores: [u64; 2], ids: [&[u32]; 2]) -> Vec<u8> {
    let layout = RowLayout::new(BlockVersion::Active, Some(schedule), &ORDINALS).unwrap();
    let mut raw = Vec::new();
    layout
        .write_row(
            &mut raw,
            1,
            POSITION,
            scores.map(|value| (value, &[][..])),
            ids,
        )
        .unwrap();
    raw
}

fn compare<P: Projector>(
    schedule: &Schedule,
    raw: &[u8],
    endpoints: [&Endpoint<P>; 2],
) -> crate::node::Result<bool> {
    let layout = RowLayout::new(BlockVersion::Active, Some(schedule), &ORDINALS).unwrap();
    replay(schedule).compare(&layout.read_exact_row(raw, 1, POSITION).unwrap(), endpoints)
}

fn model(store: &Store, causal: bool, transitions: &[(u32, u32)]) -> Manifest {
    let config = Config::nacre_tiny();
    let width = config.h;
    let offset = |id: u32, axis: usize| id as usize * width + axis;
    let mut inputs = Vec::new();
    for &(id, _) in transitions {
        if !inputs.contains(&id) {
            inputs.push(id);
        }
    }
    assert!(inputs.len() <= width);
    Manifest::build(config, |spec, geometry, chunk| {
        let len = geometry.chunk_elements(chunk)?;
        let entries = match spec.name.as_str() {
            "embed_tokens.weight" if causal => vec![
                (offset(LOW, 0), 1.0f32),
                (offset(TIED, 0), -0.5),
                (offset(THINK_OPEN, 0), 1.0),
                (offset(THINK_OPEN, 1), 1.0),
            ],
            "embed_tokens.weight" => inputs
                .iter()
                .enumerate()
                .map(|(axis, &id)| (offset(id, axis), 1.0))
                .collect(),
            "lm_head.weight" if causal => vec![(offset(3, 0), 1.0), (offset(4, 1), 1.0)],
            "lm_head.weight" => transitions
                .iter()
                .map(|&(from, to)| {
                    let axis = inputs.iter().position(|&id| id == from).unwrap();
                    (offset(to, axis), 1.0)
                })
                .collect(),
            "norm.weight" => (0..inputs.len().max(2)).map(|axis| (axis, 1.0)).collect(),
            "layers.0.input_layernorm.weight"
            | "layers.0.self_attn.q_proj.weight"
            | "layers.0.self_attn.k_proj.weight"
            | "layers.0.self_attn.v_proj.weight"
            | "layers.0.self_attn.o_proj.weight"
            | "layers.0.self_attn.o_norm.weight"
                if causal =>
            {
                vec![(0, 1.0)]
            }
            "layers.0.self_attn.q_conv1d.weight" | "layers.0.self_attn.k_conv1d.weight"
                if causal =>
            {
                vec![(3, 1.0)]
            }
            "layers.0.self_attn.v_conv1d.weight" if causal => vec![(2, 1.0)],
            _ => return zero_hash(len),
        };
        let start = chunk * CHUNK_ELEMENTS;
        let entries: Vec<_> = entries
            .into_iter()
            .filter(|(index, _)| (start..start + len).contains(index))
            .collect();
        if entries.is_empty() {
            return zero_hash(len);
        }
        let mut bytes = vec![0; len * 4];
        for (index, word) in entries {
            let at = (index - start) * 4;
            bytes[at..at + 4].copy_from_slice(&word.to_le_bytes());
        }
        store.put_field(&bytes)
    })
    .unwrap()
}

fn oracle(scorer: &Scorer, prefix: &[u32]) -> u32 {
    let mut session = scorer.session().unwrap();
    let mut logits = Vec::new();
    for &id in prefix {
        logits = session.push(id).unwrap();
    }
    logits.iter().enumerate().fold(
        0,
        |best, (index, logit)| {
            if *logit > logits[best] { index } else { best }
        },
    ) as u32
}

#[test]
fn pinned_tiny_full_logits_match_both_paths_and_preserve_unused_ids() {
    let dir = Temp::new();
    let store = &Store::open(&dir.0).unwrap();
    let model = model(store, false, &TRANSITIONS);
    let release = Release {
        network: Network::Testnet,
        fork: 0,
        block_id: SEED,
        point: Point {
            height: 1,
            model: store.put_manifest(&model).unwrap(),
        },
    };
    let pinned = store.pin(&release, |_| Ok(())).unwrap();
    let scorer = Scorer::from_pinned(&pinned).unwrap();
    let mut serial = scorer.session().unwrap();
    let exact = cpu::generate(&[THINK_OPEN], 4, Mode::Greedy, |id| serial.push(id)).unwrap();
    assert_eq!(exact.ids, HONEST);
    assert_eq!(exact.reason, Reason::Stop);

    let independent = Endpoint::load_endpoint(pinned.store(), pinned.manifest(), false).unwrap();
    assert!(matches!(independent, Endpoint::Independent { .. }));
    let general = Endpoint::General(Box::new(Scorer::from_pinned(&pinned).unwrap()));
    for endpoint in [&independent, &general] {
        let mut predict = endpoint.causal_greedy().unwrap();
        let mut prefix = vec![THINK_OPEN];
        for id in HONEST {
            assert_eq!(oracle(&scorer, &prefix), id);
            assert_eq!(predict(&prefix).unwrap(), id);
            prefix.push(id);
        }
        let mut counterfactual = endpoint.causal_greedy().unwrap();
        assert_eq!(oracle(&scorer, &[THINK_OPEN, TIED]), UNUSED);
        assert_eq!(counterfactual(&[THINK_OPEN, TIED]).unwrap(), UNUSED);
    }

    let schedule = schedule(0);
    let replay = replay(&schedule);
    for endpoint in [&independent, &general] {
        let outcome = replay.generate(POSITION, 0, endpoint).unwrap();
        assert_eq!(outcome.value, 0);
        assert_eq!(outcome.ids, HONEST);
    }
    let zero = Manifest::genesis(Profile::NacreTiny).unwrap();
    let zero = Endpoint::load_endpoint(store, &zero, false).unwrap();
    let exhausted = replay.generate(POSITION, 0, &zero).unwrap();
    assert_eq!(exhausted.value, 0);
    assert_eq!(exhausted.ids, vec![0; 128]);
    let raw = row(&schedule, [0; 2], [&HONEST, &exhausted.ids]);
    assert!(!compare(&schedule, &raw, [&independent, &zero]).unwrap());
    let raw = row(&schedule, [0; 2], [&HONEST, &[0; 127]]);
    assert!(compare(&schedule, &raw, [&independent, &zero]).unwrap());

    for (claim, value, mismatch) in [
        (HONEST.as_slice(), 0, false),
        (HONEST.as_slice(), F, true),
        (&[TIED, THINK_CLOSE, UNUSED, END_OF_TEXT], 0, true),
        (&[LOW, THINK_CLOSE, UNUSED, OBSERVATION], 0, true),
        (&HONEST[..3], 0, true),
        (&[LOW, THINK_CLOSE, UNUSED, END_OF_TEXT, LOW], 0, true),
    ] {
        for side in 0..2 {
            let mut ids = [HONEST.as_slice(); 2];
            let mut scores = [0; 2];
            ids[side] = claim;
            scores[side] = value;
            let raw = row(&schedule, scores, ids);
            assert_eq!(
                compare(&schedule, &raw, [&independent, &general]).unwrap(),
                mismatch
            );
        }
    }
}

#[test]
fn genuine_generated_success_matches_its_score_and_exact_thinking() {
    let dir = Temp::new();
    let store = Store::open(&dir.0).unwrap();
    let schedule = schedule(0);
    let (position, answer) = (POSITION..schedule.rows())
        .find_map(|position| {
            let key = schedule.job(SEED, position).unwrap();
            let operand = |index| {
                let pick = key.pick(0, index, 199_999_998).unwrap();
                i64::from(pick) - 99_999_999 + i64::from(pick >= 99_999_999)
            };
            let expected: i64 = (0..4).map(|i| operand(2 * i) * operand(2 * i + 1)).sum();
            let tokens = tokenizer().encode(&expected.to_string()).unwrap();
            // A tiny context-independent model can emit this sequence if
            // each source ID has only one outgoing transition.
            if tokens.contains(&LOW)
                || tokens
                    .iter()
                    .enumerate()
                    .any(|(i, id)| tokens[..i].contains(id))
            {
                return None;
            }
            Some((position, tokens))
        })
        .expect("one answer with distinct decimal IDs");
    let ids: Vec<_> = [LOW, THINK_CLOSE]
        .into_iter()
        .chain(answer)
        .chain([END_OF_TEXT])
        .collect();
    let transitions: Vec<_> = [THINK_OPEN]
        .into_iter()
        .chain(ids.iter().copied())
        .collect::<Vec<_>>()
        .windows(2)
        .map(|pair| (pair[0], pair[1]))
        .collect();
    let model = model(&store, false, &transitions);
    let endpoint = Endpoint::load_endpoint(&store, &model, false).unwrap();
    let replay = replay(&schedule);
    let output = replay
        .generate(position, (position - POSITION) as u32, &endpoint)
        .unwrap();
    assert_eq!(output.value, F);
    assert_eq!(output.ids, ids);

    let layout = RowLayout::new(BlockVersion::Active, Some(&schedule), &ORDINALS).unwrap();
    for (alternative, value, mismatch) in [
        (&ids[..], F, false),
        (&ids[..], 0, true),
        (&ids[1..], F, true),
    ] {
        let mut raw = Vec::new();
        layout
            .write_row(
                &mut raw,
                1,
                position,
                [(F, &[]), (value, &[])],
                [&ids, alternative],
            )
            .unwrap();
        let item = layout.read_exact_row(&raw, 1, position).unwrap();
        assert_eq!(replay.compare(&item, [&endpoint; 2]).unwrap(), mismatch);
    }
}

#[derive(Default)]
struct HeadProbe {
    inputs: RefCell<Vec<Vec<i32>>>,
    ids: RefCell<Vec<u32>>,
    fault: Option<cpu::Error>,
}

impl Projector for HeadProbe {
    fn project(
        &self,
        weights: ProjectionWeights<'_>,
        input: &[i32],
    ) -> cpu::Result<ProjectionOutput> {
        if weights.name == "lm_head.weight" {
            self.inputs.borrow_mut().push(input.to_vec());
            if let Some(error) = &self.fault {
                return Err(error.clone());
            }
        }
        GroupProjector.project(weights, input)
    }

    fn projection_fallback(&self, _: ProjectionWeights<'_>, error: &cpu::Error) -> cpu::Result<()> {
        Err(error.clone())
    }

    fn read_embedding(&self, weights: ProjectionWeights<'_>) -> cpu::Result<ProjectionOutput> {
        self.ids.borrow_mut().push(weights.first_row as u32);
        GroupProjector.read_embedding(weights)
    }
}

#[test]
fn mismatches_and_faults_finish_the_other_endpoint() {
    let dir = Temp::new();
    let store = Store::open(&dir.0).unwrap();
    let scorer = Scorer::from_store(&store, &model(&store, false, &TRANSITIONS)).unwrap();
    let schedule = schedule(0);
    // After forcing TIED, UNUSED is the correct next ID. The second head
    // input must use TIED's embedding, even though the first prediction was LOW.
    let different = [TIED, UNUSED, END_OF_TEXT];
    let raw = row(&schedule, [0; 2], [&different, &HONEST]);
    let endpoints =
        [(); 2].map(|()| Endpoint::General(Box::new(scorer.with_projector(HeadProbe::default()))));
    let layout = RowLayout::new(BlockVersion::Active, Some(&schedule), &ORDINALS).unwrap();
    let item = layout.read_exact_row(&raw, 1, POSITION).unwrap();
    let memory = MemoryAllowance::new(Some(u128::MAX));
    let missing = CausalReplay::new(&schedule, SEED, None, memory);
    assert!(matches!(
        missing.compare(&item, endpoints.each_ref()),
        Err(Failure::Pending)
    ));
    let constrained = CausalReplay::new(
        &schedule,
        SEED,
        Some(tokenizer()),
        MemoryAllowance::new(Some(0)),
    );
    assert!(matches!(
        constrained.compare(&item, endpoints.each_ref()),
        Err(Failure::CapacityPending(_))
    ));
    for endpoint in &endpoints {
        let Endpoint::General(scorer) = endpoint else {
            unreachable!()
        };
        assert!(scorer.projector().inputs.borrow().is_empty());
    }
    assert!(compare(&schedule, &raw, endpoints.each_ref()).unwrap());

    for fault in [
        None,
        Some(cpu::Error::Domain("objective test fault")),
        Some(cpu::Error::Allocation("local test fault")),
    ] {
        for faulty_side in 0..2 {
            let endpoints = [0, 1].map(|side| {
                Endpoint::General(Box::new(scorer.with_projector(HeadProbe {
                    fault: fault.clone().filter(|_| side == faulty_side),
                    ..Default::default()
                })))
            });
            let result = compare(&schedule, &raw, endpoints.each_ref());
            if fault.as_ref().is_some_and(cpu::Error::is_local_failure) {
                assert!(matches!(result, Err(Failure::Pending)), "{result:?}");
            } else {
                assert!(result.unwrap());
            }
            for (side, endpoint) in endpoints.iter().enumerate() {
                let Endpoint::General(scorer) = endpoint else {
                    unreachable!()
                };
                let inputs = scorer.projector().inputs.borrow();
                let expected = if side == faulty_side && fault.is_some() {
                    1
                } else if side == 0 {
                    different.len()
                } else {
                    HONEST.len()
                };
                assert_eq!(inputs.len(), expected, "side {side}, fault {fault:?}");
                if side == 0 && expected > 1 {
                    assert!(inputs[1][2] > 0);
                    assert_eq!(inputs[1][1], 0);
                }
            }
        }
    }
}

#[test]
fn forced_call_preserves_observation_and_reply_positions() {
    let dir = Temp::new();
    let store = Store::open(&dir.0).unwrap();
    let scorer = Scorer::from_store(&store, &model(&store, true, &[])).unwrap();
    let schedule = schedule(2);
    let key = schedule.job(SEED, POSITION).unwrap();
    let mut functions: Vec<_> = (0..26).collect();
    let index = 3 * key.pick(3, 0, 2).unwrap();
    for i in 0..=index {
        let j = i + key.pick(1, i, u64::from(26 - i)).unwrap();
        functions.swap(i as usize, j as usize);
    }
    let ticket = 10_000_000 + key.pick(2, 0, 90_000_000).unwrap();
    let call: Vec<_> = [
        THINK_CLOSE,
        CALL_OPEN,
        64 + functions[index as usize],
        KEY_OPEN,
        87,
        KEY_CLOSE,
        VALUE_OPEN,
    ]
    .into_iter()
    .chain(
        ticket
            .to_string()
            .bytes()
            .map(|byte| u32::from(byte - b'!')),
    )
    .chain([VALUE_CLOSE, CALL_CLOSE, OBSERVATION])
    .collect();
    let failed_second_turn: Vec<_> = call.iter().copied().chain([END_OF_TEXT]).collect();
    let raw = row(&schedule, [0; 2], [&failed_second_turn; 2]);
    let endpoints =
        [(); 2].map(|()| Endpoint::General(Box::new(scorer.with_projector(HeadProbe::default()))));
    assert!(compare(&schedule, &raw, endpoints.each_ref()).unwrap());
    for endpoint in &endpoints {
        let Endpoint::General(scorer) = endpoint else {
            unreachable!()
        };
        // One projection per claimed output, including the first prediction
        // after the scripted reply, and no prediction past the final stop.
        assert_eq!(
            scorer.projector().inputs.borrow().len(),
            failed_second_turn.len()
        );
        let consumed = scorer.projector().ids.borrow();
        let (invocation, reply) = consumed.split_at(consumed.len() - 12);
        assert!(invocation.ends_with(&call));
        assert!(reply.starts_with(&[RESPONSE_OPEN]));
        assert!(reply.ends_with(&[RESPONSE_CLOSE, ASSISTANT, THINK_OPEN]));
    }

    let endpoint = Endpoint::General(Box::new(scorer.with_projector(GroupProjector)));
    let mut prefix = vec![154822, 154824, THINK_OPEN];
    let mut incremental = endpoint.causal_greedy().unwrap();
    assert_eq!(incremental(&prefix).unwrap(), oracle(&scorer, &prefix));
    prefix.extend(call);
    prefix.extend([
        RESPONSE_OPEN,
        16,
        15,
        15,
        15,
        15,
        15,
        15,
        15,
        RESPONSE_CLOSE,
        ASSISTANT,
        THINK_OPEN,
    ]);
    assert_eq!(incremental(&prefix).unwrap(), oracle(&scorer, &prefix));
    // The tiny KDA's previous-token tap is live and an exact forced ID
    // changes the next maximum after a continuation.
    for id in [LOW, TIED] {
        let mut forced = prefix.clone();
        let mut incremental = endpoint.causal_greedy().unwrap();
        assert_eq!(incremental(&forced).unwrap(), oracle(&scorer, &forced));
        forced.extend([id, THINK_OPEN]);
        assert_eq!(incremental(&forced).unwrap(), oracle(&scorer, &forced));
    }
    let mut low = prefix.clone();
    low.extend([LOW, THINK_OPEN]);
    prefix.extend([TIED, THINK_OPEN]);
    assert_ne!(oracle(&scorer, &low), oracle(&scorer, &prefix));
}
