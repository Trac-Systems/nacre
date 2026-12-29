#[path = "support/guard_allocations.rs"]
mod guard_allocations;
mod support;

use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
    num::NonZeroUsize,
    path::Path,
    sync::Arc,
};

use nacre_bench::{
    Result,
    scoring::backend::{GuardColumn, GuardJob, GuardJobs, GuardRow, GuardTurn},
};
use nacre_codec::{
    BoundedString, Decode, Encode, Hash, HashContext, List, SortedSet, h, merkle_root,
};
use nacre_exam::{
    Action, Body, Bucket, Call, Catalog, CatalogPins, Cell as StateCell, Check, Draw, Entry,
    ExamHistory, ExamTrial, Field, GenerationFailure, Guard, GuardDiagnostics, ItemDiagnostics,
    ObjectKey, ObjectKind, Pool, Problem, QUOTAS, Reference, Shard, State, Suites, Target,
    ToolChecks, ToolTask, Transition, TurnNode, Value,
};
use nacre_model::Config;
use nacre_order::node::{
    CheckedScoreRules, CheckedScoring, PreparedProjector, ProjectorInput, ScoreAllowance,
    ScoreExecution, ScoreFamilies, ScoreRow, ScoreSide, ScoredColumn,
};
use nacre_scorer::{
    Error, F, GroupProjector, Mode, ProjectionOutput, ProjectionWeights, Projector,
    QuantizedWeights, Reason, Scorer, ScorerDefinitions, T, V,
    allowance::{
        Amounts, Cancellation, Cause, DeviceCall, Meter, Outcome, Phase, Placement, ResourceKind,
        ResourceKind::*, capacity_bytes,
    },
    jobs::sample,
    weights::SnapshotBinding,
};
use nacre_store::{CHUNK_ELEMENTS, Manifest, Patch, Point, Release, Store, zero_hash};
use nacre_text::{
    CALL_CLOSE, CALL_OPEN, DECODED_VOCAB_SIZE, END_OF_TEXT, GUARD_SUFFIX, OBSERVATION,
    RESPONSE_CLOSE, RESPONSE_OPEN, THINK_CLOSE, Tokenizer, USER,
};

const HEAD: &str = "lm_head.weight";
const A: u32 = (b'A' - 33) as u32;
const B: u32 = (b'B' - 33) as u32;
const C: u32 = (b'C' - 33) as u32;
const D: u32 = (b'D' - 33) as u32;
const SEED: Hash = [55; 32];
const PLACE: Placement = Placement::Simulated { worker: 0 };
const MISS: Error = Error::Projection("injected final guard turn failure");
const TERMINAL: u8 = 255;

fn list<T, const MAX: usize>(items: Vec<T>) -> List<T, MAX> {
    List::new(items).unwrap()
}

fn prompt(length: usize) -> Vec<u32> {
    let mut ids = vec![A; length - GUARD_SUFFIX.len()];
    ids.extend(GUARD_SUFFIX);
    ids
}

fn exact(length: usize, minimum: u8, ids: Vec<u32>) -> Guard {
    Guard {
        prompt: list(prompt(length)),
        minimum,
        check: Check::Exact(SortedSet::new(vec![list(ids)]).unwrap()),
    }
}

fn object(tokenizer: &Tokenizer) -> Result<Guard> {
    let mut ids = tokenizer.encode(r#"{"x":1}"#)?;
    ids.push(USER);
    Ok(Guard {
        prompt: list(prompt(3)),
        minimum: 1,
        check: Check::Target(Target {
            object: list(vec![Field {
                key: BoundedString::new("x".into())?,
                value: Value::Integer(1),
            }]),
            reference: Reference { output: list(ids) },
        }),
    })
}

fn reply(length: usize) -> Vec<u32> {
    let mut ids = vec![RESPONSE_OPEN];
    ids.extend(std::iter::repeat_n(A, length - 5));
    ids.push(RESPONSE_CLOSE);
    ids.extend(GUARD_SUFFIX);
    ids
}

fn call(letter: u8, width: usize, from: i32, to: i32, next: u8, reply: Vec<u32>) -> Transition {
    let mut output = vec![CALL_OPEN];
    output.extend(std::iter::repeat_n(u32::from(letter - 33), width));
    output.extend([CALL_CLOSE, OBSERVATION]);
    Transition {
        call: Call {
            name: BoundedString::new(char::from(letter).to_string().repeat(width)).unwrap(),
            args: list(vec![]),
        },
        action: Action {
            require: list(vec![StateCell {
                index: 0,
                value: from,
            }]),
            assign: list(vec![StateCell {
                index: 0,
                value: to,
            }]),
            forbidden: false,
        },
        next,
        reply: list(reply),
        reference: Reference {
            output: list(output),
        },
    }
}

fn tool(widths: &[usize], length: usize, replies: &[usize], losing: bool) -> Guard {
    assert_eq!(widths.len(), replies.len() + 1);
    let count = widths.len();
    let mut turns = Vec::new();
    for (i, &width) in widths.iter().enumerate() {
        let next = replies.get(i).map_or(TERMINAL, |_| i as u8 + 1);
        let mut edges = vec![call(
            b'C' + i as u8,
            width,
            i as i32,
            i as i32 + 1,
            next,
            replies
                .get(i)
                .map_or_else(Vec::new, |&length| reply(length)),
        )];
        if next == TERMINAL && losing {
            edges.push(call(b'Z', width, i as i32, -1, TERMINAL, vec![]));
        }
        edges.sort_by_cached_key(|edge| edge.call.encode_to_vec());
        turns.push(TurnNode { edges: list(edges) });
    }
    Guard {
        prompt: list(prompt(length)),
        minimum: 1,
        check: Check::Tool(ToolTask {
            state: State {
                initial: list(vec![0, 7]),
                goal: list(vec![count as i32, 7]),
                protected: 2,
            },
            turns: list(turns),
        }),
    }
}

fn repeated_tool(count: usize, child_path: bool) -> Guard {
    let mut guard = tool(&vec![1; count], 4, &vec![6; count - 1], false);
    let Check::Tool(task) = &mut guard.check else {
        unreachable!()
    };
    let mut turns = task.turns.clone().into_inner();
    for (i, turn) in turns.iter_mut().enumerate() {
        let edge = &turn.edges.as_slice()[0];
        turn.edges = list(vec![call(
            b'C',
            1,
            i as i32,
            i as i32 + 1,
            edge.next,
            edge.reply.as_slice().to_vec(),
        )]);
    }
    if child_path {
        turns[0].edges = list(vec![
            turns[0].edges.as_slice()[0].clone(),
            call(b'D', 1, 0, 1, count as u8, reply(6)),
        ]);
        for i in 1..count {
            let last = i + 1 == count;
            let (to, next, response) = if last {
                (-1, TERMINAL, vec![])
            } else {
                (i as i32 + 1, (count + i) as u8, reply(6))
            };
            turns.push(TurnNode {
                edges: list(vec![call(b'D', 1, i as i32, to, next, response)]),
            });
        }
    }
    task.turns = list(turns);
    guard
}

fn successful_turns(guard: &Guard) -> Vec<Vec<u32>> {
    match &guard.check {
        Check::Exact(answers) => {
            let mut ids = answers.as_slice()[0].as_slice().to_vec();
            ids.push(END_OF_TEXT);
            vec![ids]
        }
        Check::Target(target) => vec![target.reference.output.as_slice().to_vec()],
        Check::Tool(task) => task
            .turns
            .as_slice()
            .iter()
            .map(|turn| {
                turn.edges
                    .as_slice()
                    .iter()
                    .find(|edge| !edge.call.name.as_str().starts_with('Z'))
                    .unwrap()
                    .reference
                    .output
                    .as_slice()
                    .to_vec()
            })
            .collect(),
    }
}

fn guard_suite(tokenizer: &Tokenizer) -> Result<[Guard; 8]> {
    Ok([
        exact(3, 1, vec![A]),
        object(tokenizer)?,
        tool(&[2], 3, &[], true),
        tool(&[18, 18, 19], 244, &[6, 6], true),
        exact(256, 1, vec![A]),
        exact(3, 1, vec![A]),
        exact(3, 1, vec![A]),
        exact(8192, 1, vec![A]),
    ])
}

type Records = BTreeMap<ObjectKey, Vec<u8>>;

fn put(records: &mut Records, kind: ObjectKind, value: &impl Encode) -> Hash {
    let wire = value.encode_to_vec();
    let key = ObjectKey::from_wire(kind, &wire);
    records.insert(key, wire);
    key.id
}

fn roster(records: &mut Records, mut buckets: Vec<Bucket>) -> CatalogPins {
    let suites = put(
        records,
        ObjectKind::Suites,
        &Suites {
            buckets: list(buckets.split_off(7)),
        },
    );
    let pool = put(
        records,
        ObjectKind::Pool,
        &Pool {
            tokenizer: 0,
            policy: 0,
            loss: list(buckets),
            suites,
        },
    );
    CatalogPins {
        pool,
        suites,
        tokenizer: nacre_text::TOKENIZER_ID,
    }
}

fn stage_problem(tokenizer: &Tokenizer, kind: u8, guard: &Guard) -> nacre_exam::Result<()> {
    stage_candidate(
        tokenizer,
        &Problem {
            family: [0; 32],
            sources: SortedSet::new(vec![[1; 32]]).unwrap(),
            kind,
            body: Body::Guard(guard.clone()),
        },
    )
}

fn stage_candidate(tokenizer: &Tokenizer, problem: &Problem) -> nacre_exam::Result<()> {
    // All shard rosters are complete. Supply the guard Problem and stop
    // staging on the first subsequent Problem, before source traversal.
    let mut records = Records::new();
    let id = put(&mut records, ObjectKind::Problem, problem);
    let mut index = 0u16;
    let buckets = QUOTAS
        .into_iter()
        .enumerate()
        .map(|(k, count)| {
            let entries = (0..count)
                .map(|row| {
                    if k == usize::from(problem.kind) && row == 0 {
                        return Entry {
                            family: problem.family,
                            problem: id,
                        };
                    }
                    index += 1;
                    let mut family = [1; 32];
                    family[30..].copy_from_slice(&index.to_be_bytes());
                    let mut other = [255; 32];
                    other[30..].copy_from_slice(&index.to_be_bytes());
                    Entry {
                        family,
                        problem: other,
                    }
                })
                .collect();
            let kind = k as u8;
            let shard = put(
                &mut records,
                ObjectKind::Shard,
                &Shard {
                    kind,
                    entries: list(entries),
                },
            );
            Bucket {
                kind,
                count,
                shards: list(vec![shard]),
            }
        })
        .collect();
    let pins = roster(&mut records, buckets);
    let mut next = [255; 32];
    next[30..].copy_from_slice(&1u16.to_be_bytes());
    assert!(id < next);
    match Catalog::stage(pins, tokenizer, &mut |key, _| {
        if key == ObjectKey::new(ObjectKind::Problem, next) {
            return Err(nacre_exam::Error::Limit("after target Problem"));
        }
        Ok(records.get(&key).cloned())
    }) {
        Err(nacre_exam::Error::Limit("after target Problem")) => Ok(()),
        Err(error) => Err(error),
        Ok(_) => panic!("staging passed the supplied Problem boundary"),
    }
}

struct Fixture {
    _temp: support::TestDirectory,
    store: Store,
    manifests: [Manifest; 2],
}

impl Fixture {
    fn new() -> Result<Self> {
        Self::build([A, B], false)
    }

    fn tools() -> Result<Self> {
        Self::build([C, D], true)
    }

    fn build(winners: [u32; 2], tools: bool) -> Result<Self> {
        let temp = support::TestDirectory::new("guard-histories")?;
        let store = Store::open(temp.path())?;
        let manifests = [
            manifest(&store, winners[0], tools)?,
            manifest(&store, winners[1], tools)?,
        ];
        Ok(Self {
            _temp: temp,
            store,
            manifests,
        })
    }

    fn reopen(&self, side: usize, definitions: ScorerDefinitions) -> Result<Arc<QuantizedWeights>> {
        let manifest = self
            .store
            .read_manifest(self.manifests[side].model_hash())?;
        Ok(Arc::new(QuantizedWeights::from_store_with_definitions(
            &self.store,
            &manifest,
            definitions,
        )?))
    }

    fn releases(&self) -> Result<[Release; 2]> {
        let release = |side: usize| {
            Release::new(
                4,
                0,
                SEED,
                Point {
                    height: 0,
                    model: self.manifests[side].model_hash(),
                },
            )
        };
        Ok([release(0)?, release(1)?])
    }

    fn patch(&self, source: usize, weights: &QuantizedWeights) -> Result<Arc<QuantizedWeights>> {
        let releases = self.releases()?;
        let target = 1 - source;
        let before = &self.manifests[source];
        let patch = Patch::build(
            releases[source],
            releases[target],
            before,
            self.manifests[target].clone(),
        )?;
        let verified = patch.verify(before, |a, b| {
            assert_eq!((*a, *b), (releases[source], releases[target]));
            Ok(())
        })?;
        Ok(Arc::new(weights.requantize(&self.store, &verified)?))
    }
}

fn manifest(store: &Store, winner: u32, tools: bool) -> Result<Manifest> {
    let config = Config::nacre_tiny();
    let width = config.h;
    let manifest = Manifest::build(config, |spec, geometry, chunk| {
        let n = geometry.chunk_elements(chunk)?;
        let mut updates = Vec::new();
        match spec.name.as_str() {
            "embed_tokens.weight" if tools => {
                for (id, column) in [
                    (A, 0),
                    (THINK_CLOSE, 1),
                    (CALL_OPEN, 2),
                    (C, 3),
                    (D, 3),
                    (CALL_CLOSE, 4),
                ] {
                    updates.push((id as usize * width + column, 1.0));
                }
            }
            "embed_tokens.weight" => {
                for (id, value) in [(A, -1.0), (B, -1.0), (THINK_CLOSE, 1.0)] {
                    updates.push((id as usize * width, value));
                }
            }
            HEAD if tools => updates.extend([
                (CALL_OPEN as usize * width + 1, 16.0),
                (winner as usize * width + 2, 16.0),
                (CALL_CLOSE as usize * width + 3, 16.0),
                (OBSERVATION as usize * width + 4, 16.0),
            ]),
            HEAD => updates.extend([
                (winner as usize * width, 16.0),
                (END_OF_TEXT as usize * width, -16.0),
            ]),
            "norm.weight" => updates.extend((0..if tools { 5 } else { 1 }).map(|i| (i, 16.0))),
            "layers.0.input_layernorm.weight"
            | "layers.0.self_attn.q_proj.weight"
            | "layers.0.self_attn.k_proj.weight"
            | "layers.0.self_attn.v_proj.weight"
            | "layers.0.self_attn.o_norm.weight"
            | "layers.0.self_attn.o_proj.weight" => updates.push((0, 1.0)),
            "layers.0.self_attn.q_conv1d.weight"
            | "layers.0.self_attn.k_conv1d.weight"
            | "layers.0.self_attn.v_conv1d.weight" => updates.extend([(2, 0.125), (3, 1.0)]),
            _ => {}
        }
        let start = chunk * CHUNK_ELEMENTS;
        updates.retain(|(offset, _)| (start..start + n).contains(offset));
        if updates.is_empty() {
            return zero_hash(n);
        }
        let mut bytes = vec![0; n * 4];
        for (offset, value) in updates {
            let i = (offset - start) * 4;
            bytes[i..i + 4].copy_from_slice(&f32::to_le_bytes(value));
        }
        store.put_field(&bytes)
    })?;
    store.put_manifest(&manifest)?;
    Ok(manifest)
}

fn limits() -> Amounts {
    [
        Workers,
        HostBytes,
        DeviceBytes,
        PinnedBytes,
        ScratchBytes,
        Work,
        UploadCalls,
        UploadBytes,
        DownloadCalls,
        DownloadBytes,
        DeviceCopyCalls,
        DeviceCopyBytes,
        SetupCalls,
        Submissions,
        Waits,
    ]
    .into_iter()
    .fold(Amounts::default(), |limits, kind| {
        limits.with(kind, u128::MAX)
    })
}

fn meter() -> Meter {
    Meter::new(limits(), Cancellation::default())
}

fn job(kind: u8, guard: &Guard) -> GuardJob<'_> {
    GuardJob {
        kind,
        guard,
        modes: [Mode::Greedy; 4],
    }
}

struct BoundCpu(SnapshotBinding);

impl Projector for BoundCpu {
    fn scoring_binding(&self) -> Option<(SnapshotBinding, Placement)> {
        Some((self.0.clone(), PLACE))
    }

    fn project(
        &self,
        weights: ProjectionWeights<'_>,
        row: &[i32],
    ) -> nacre_scorer::Result<ProjectionOutput> {
        GroupProjector.project(weights, row)
    }
}

fn serial<P: Projector>(
    scorer: &Scorer<P>,
    tokenizer: &Tokenizer,
    job: GuardJob<'_>,
) -> nacre_scorer::Result<GuardRow> {
    let mut history = Vec::new();
    let mut turns = Vec::new();
    let diagnostics =
        job.guard
            .evaluate_diagnostics(job.kind, tokenizer, |prefix, limit, turn| {
                let answer = scorer.generate(prefix, limit, job.modes[usize::from(turn)])?;
                history.extend_from_slice(&answer.ids);
                turns.push(GuardTurn {
                    prefix_ids: prefix.len(),
                    allowance: limit,
                    output_end: history.len(),
                    reason: answer.reason,
                });
                Ok::<_, Error>(answer.ids)
            })?;
    Ok(GuardRow {
        history,
        turns,
        diagnostics,
    })
}

fn serial_versions(
    tokenizer: &Tokenizer,
    fixture: &Fixture,
    jobs: &[GuardJob<'_>],
) -> Result<[Vec<GuardRow>; 2]> {
    let definitions = ScorerDefinitions::CURRENT;
    let reference = [
        fixture.reopen(0, definitions)?,
        fixture.reopen(1, definitions)?,
    ]
    .map(|weights| {
        let scorer = Scorer::with_shared_quantized(weights, GroupProjector);
        jobs.iter()
            .copied()
            .map(|job| serial(&scorer, tokenizer, job))
            .collect::<nacre_scorer::Result<Vec<_>>>()
    });
    let [left, right] = reference;
    Ok([left?, right?])
}

fn compare_versions(
    tokenizer: &Tokenizer,
    fixture: &Fixture,
    jobs: &[GuardJob<'_>],
) -> Result<[Vec<GuardRow>; 2]> {
    let plan = GuardJobs::panel(jobs)?;
    let definitions = ScorerDefinitions::CURRENT;
    let before = fixture.reopen(0, definitions)?;
    let after = fixture.patch(0, &before)?;
    let reversed = fixture.patch(1, &after)?;
    let cold_before = fixture.reopen(0, definitions)?;
    let cold_after = fixture.reopen(1, definitions)?;
    let expected = serial_versions(tokenizer, fixture, jobs)?;
    for (weights, side) in [
        (before, 0),
        (after, 1),
        (reversed, 0),
        (cold_before, 0),
        (cold_after, 1),
    ] {
        assert_eq!(weights.model_hash(), fixture.manifests[side].model_hash());
        let meter = meter();
        let checked = plan.score_with_projector(
            weights,
            tokenizer,
            PLACE,
            &meter,
            |weights, _| Ok(BoundCpu(weights.binding())),
            false,
        )?;
        assert_eq!(checked.cpu_retry(), None);
        assert_eq!(checked.rows(), expected[side]);
        assert_eq!(meter.usage().failed, Amounts::default());
        drop(checked);
        assert_eq!(meter.usage().held, Amounts::default());
    }
    Ok(expected)
}

#[derive(Default)]
struct Observed {
    ids: RefCell<Vec<u32>>,
    head_inputs: RefCell<Vec<Vec<i32>>>,
    completions: Cell<usize>,
}

struct Script<'a> {
    binding: SnapshotBinding,
    tokens: &'a [u32],
    observed: &'a Observed,
    interrupt: Option<(usize, &'a Cancellation)>,
    fault: Option<(usize, Error)>,
    tie: Option<(usize, u32)>,
    transfers: Option<&'a Meter>,
}

impl Projector for Script<'_> {
    fn scoring_binding(&self) -> Option<(SnapshotBinding, Placement)> {
        Some((self.binding.clone(), PLACE))
    }

    fn complete_attempt(&self) -> nacre_scorer::Result<()> {
        self.observed
            .completions
            .set(self.observed.completions.get() + 1);
        Ok(())
    }

    fn read_embedding(
        &self,
        weights: ProjectionWeights<'_>,
    ) -> nacre_scorer::Result<ProjectionOutput> {
        self.observed
            .ids
            .borrow_mut()
            .push(weights.first_row as u32);
        GroupProjector.read_embedding(weights)
    }

    fn project(
        &self,
        weights: ProjectionWeights<'_>,
        row: &[i32],
    ) -> nacre_scorer::Result<ProjectionOutput> {
        if weights.name != HEAD {
            return GroupProjector.project(weights, row);
        }
        let mut heads = self.observed.head_inputs.borrow_mut();
        let index = heads.len();
        if let Some((at, error)) = &self.fault
            && index == *at
        {
            return Err(error.clone());
        }
        let mut transfers = self
            .transfers
            .map(|meter| {
                let up = capacity_bytes::<i32>(row.len());
                let down = capacity_bytes::<i32>(weights.rows);
                let mut hold = meter.reserve(
                    Amounts::default()
                        .with(DeviceBytes, down)
                        .with(UploadCalls, 1)
                        .with(UploadBytes, up)
                        .with(DownloadCalls, 1)
                        .with(DownloadBytes, down),
                    Phase::Forward,
                    PLACE,
                )?;
                hold.record_allocation(Amounts::default().with(DeviceBytes, down))?;
                hold.issue(DeviceCall::Upload(up))?
                    .finish(Outcome::Completed);
                Ok::<_, Error>((hold, down))
            })
            .transpose()?;
        heads.push(row.to_vec());
        let target = self.tokens[index];
        let alternate = self.tie.filter(|(at, _)| *at == index).map(|(_, id)| id);
        let values = forced_logits(target, alternate);
        if let Some((hold, down)) = &mut transfers {
            hold.issue(DeviceCall::Download(*down))?
                .finish(Outcome::Completed);
        }
        if let Some((at, cancel)) = self.interrupt
            && index == at
        {
            cancel.cancel();
        }
        Ok(ProjectionOutput {
            values,
            saturations: 0,
        })
    }
}

fn forced_logits(target: u32, alternate: Option<u32>) -> Vec<i32> {
    let mut values = vec![-nacre_scorer::arithmetic::ACTIVATION_MAX; V];
    values[target as usize] = nacre_scorer::arithmetic::ACTIVATION_MAX;
    if let Some(alternate) = alternate {
        values[alternate as usize] = nacre_scorer::arithmetic::ACTIVATION_MAX;
    }
    values
}

fn script<'a>(weights: &QuantizedWeights, tokens: &'a [u32], observed: &'a Observed) -> Script<'a> {
    Script {
        binding: weights.binding(),
        tokens,
        observed,
        interrupt: None,
        fault: None,
        tie: None,
        transfers: None,
    }
}

fn expected_positions(guard: &Guard, turns: &[Vec<u32>]) -> (Vec<u32>, Vec<u32>) {
    let mut prefix = guard.prompt.as_slice().to_vec();
    let mut fresh = Vec::new();
    for (i, ids) in turns.iter().enumerate() {
        fresh.extend_from_slice(&prefix);
        fresh.extend_from_slice(&ids[..ids.len() - 1]);
        prefix.extend_from_slice(ids);
        if i + 1 < turns.len() {
            let Check::Tool(task) = &guard.check else {
                panic!("continuation requires a tool")
            };
            let edge = task.turns.as_slice()[i]
                .edges
                .as_slice()
                .iter()
                .find(|edge| !edge.call.name.as_str().starts_with('Z'))
                .unwrap();
            prefix.extend_from_slice(edge.reply.as_slice());
        }
    }
    prefix.pop().expect("unconsumed final generated token");
    (prefix, fresh)
}

fn scripts(
    tokenizer: &Tokenizer,
    weights: &Arc<QuantizedWeights>,
    suite: &[Guard; 8],
) -> Result<()> {
    for (i, guard) in suite.iter().enumerate() {
        let kind = 17 + i as u8;
        let mut input = job(kind, guard);
        let turns = successful_turns(guard);
        let tokens = turns.concat();
        let (prefix, fresh) = expected_positions(guard, &turns);
        let serial_log = Observed::default();
        let cached_log = Observed::default();

        // At the start of the final multi-turn call, choose a seed for
        // which sampling at the global generated index would give a
        // different ID. The cached path must sample at turn position zero.
        let tie = if kind == 20 {
            let at = turns[0].len() + turns[1].len();
            let logits = forced_logits(CALL_OPEN, Some(A));
            let seed = (0..=u8::MAX)
                .map(|b| [b; 32])
                .find(|&seed| {
                    sample(&logits, Mode::Seeded(seed), 0).unwrap() == CALL_OPEN
                        && sample(&logits, Mode::Seeded(seed), at as u32).unwrap() == A
                })
                .expect("seed discriminates between turn and history position");
            input.modes[2] = Mode::Seeded(seed);
            Some((at, A))
        } else {
            None
        };
        let plan_items = [input];
        let mut scripted = script(weights, &tokens, &serial_log);
        scripted.tie = tie;
        let scorer = Scorer::with_shared_quantized(Arc::clone(weights), scripted);
        let expected = serial(&scorer, tokenizer, input)?;
        let meter = meter();
        let checked = GuardJobs::new(&plan_items)?.score_with_projector(
            Arc::clone(weights),
            tokenizer,
            PLACE,
            &meter,
            |snapshot, _| {
                let mut projector = script(snapshot, &tokens, &cached_log);
                projector.tie = tie;
                Ok(projector)
            },
            false,
        )?;
        let actual = &checked.rows()[0];
        assert_eq!(actual, &expected, "kind {kind}");
        assert_eq!(actual.history, tokens);
        assert!(actual.turns.iter().all(|turn| turn.reason == Reason::Stop));
        assert_eq!(actual.value(), F);
        if kind == 20 {
            assert_eq!(actual.diagnostics.tools, vec![successful_check(); 3]);
            assert_eq!(
                actual
                    .turns
                    .iter()
                    .map(|t| t.prefix_ids)
                    .collect::<Vec<_>>(),
                [244, 271, 298]
            );
            assert_eq!(
                actual.turns.iter().map(|t| t.allowance).collect::<Vec<_>>(),
                [64, 43, 22]
            );
        }
        assert_eq!(*cached_log.ids.borrow(), prefix);
        assert_eq!(*serial_log.ids.borrow(), fresh);
        assert_eq!(
            *cached_log.head_inputs.borrow(),
            *serial_log.head_inputs.borrow()
        );
        assert_eq!(cached_log.completions.get(), 1);
        assert_eq!(meter.usage().completed.get(Work), prefix.len() as u128);
    }
    Ok(())
}

fn successful_check() -> ToolChecks {
    ToolChecks {
        syntax: true,
        function: true,
        schema: true,
        arguments: true,
        action: Some(true),
    }
}

fn scripted_attempt<'probe>(
    tokenizer: &Tokenizer,
    weights: &Arc<QuantizedWeights>,
    guard: &Guard,
    meter: &Meter,
    replay: bool,
    prepare: impl FnOnce(&QuantizedWeights) -> Script<'probe>,
) -> nacre_scorer::Result<GuardColumn> {
    GuardJobs::new(&[job(20, guard)])?.score_with_projector(
        Arc::clone(weights),
        tokenizer,
        PLACE,
        meter,
        |snapshot, _| Ok(prepare(snapshot)),
        replay,
    )
}

fn retry_and_limits(tokenizer: &Tokenizer, weights: &[Arc<QuantizedWeights>; 2]) -> Result<()> {
    let [before, after] = weights;
    let guard = tool(&[1, 1, 1], 3, &[6, 6], false);
    let turns = successful_turns(&guard);
    let tokens = turns.concat();
    let final_turn = turns[0].len() + turns[1].len();
    let (prefix, _) = expected_positions(&guard, &turns);
    let next_prefix = guard.prompt.as_slice().len() + final_turn + 12;
    let cancellation = Cancellation::default();
    let cancelled = Meter::new(limits(), cancellation.clone());
    let observed = Observed::default();
    let result = scripted_attempt(tokenizer, before, &guard, &cancelled, true, |snapshot| {
        let mut projector = script(snapshot, &tokens, &observed);
        projector.interrupt = Some((final_turn - 1, &cancellation));
        projector
    });
    assert!(matches!(result, Err(Error::Resource(r)) if r.cause == Cause::Cancelled));
    assert_eq!(observed.completions.get(), 1);
    assert_eq!(*observed.ids.borrow(), prefix[..next_prefix - 7]);
    assert_eq!(
        cancelled.usage().attempted.get(Work),
        (next_prefix - 7) as u128
    );
    assert_eq!(cancelled.usage().held, Amounts::default());

    let observed = Observed::default();
    let stale = meter();
    let result = scripted_attempt(tokenizer, after, &guard, &stale, true, |_| {
        script(before, &tokens, &observed)
    });
    assert!(
        matches!(result, Err(Error::Resource(r)) if r.cause == Cause::StaleBinding && r.phase == Phase::Bind)
    );
    assert!(observed.ids.borrow().is_empty());
    assert_eq!(observed.completions.get(), 1);
    assert_eq!(stale.usage().attempted.get(Work), 0);
    assert_eq!(stale.usage().held, Amounts::default());

    let reference = serial(
        &Scorer::with_shared_quantized(Arc::clone(after), GroupProjector),
        tokenizer,
        job(20, &guard),
    )?;
    for (error, replay) in [
        (MISS, false),
        (MISS, true),
        (Error::Domain("injected arithmetic failure"), true),
    ] {
        let main = meter();
        let observed = Observed::default();
        let result = scripted_attempt(tokenizer, after, &guard, &main, replay, |snapshot| {
            let mut projector = script(snapshot, &tokens, &observed);
            projector.fault = Some((final_turn, error.clone()));
            projector
        });
        if replay && error == MISS {
            let result = result?;
            assert_eq!(result.cpu_retry(), Some(&error));
            assert_eq!(result.rows(), std::slice::from_ref(&reference));
        } else {
            assert_eq!(result.err(), Some(error));
        }
        assert_eq!(*observed.ids.borrow(), prefix[..next_prefix]);
        assert_eq!(observed.completions.get(), 1);
        assert_eq!(main.usage().failed.get(Work), 1);
        assert_eq!(main.usage().held, Amounts::default());
    }

    let run = |account: &Meter| -> nacre_scorer::Result<GuardColumn> {
        let observed = Observed::default();
        let result = scripted_attempt(tokenizer, after, &guard, account, false, |snapshot| {
            let mut projector = script(snapshot, &tokens, &observed);
            projector.transfers = Some(account);
            projector
        });
        if result.is_ok() {
            assert_eq!(*observed.ids.borrow(), prefix);
            assert_eq!(observed.completions.get(), 1);
        }
        result
    };
    let measured = meter();
    let expected = run(&measured)?;
    assert_eq!(expected.rows()[0].history, tokens);
    let usage = measured.usage();
    for kind in [
        Work,
        HostBytes,
        ScratchBytes,
        Workers,
        DeviceBytes,
        UploadCalls,
        UploadBytes,
        DownloadCalls,
        DownloadBytes,
    ] {
        let need = usage.peak_demand.get(kind);
        assert!(need > 0, "missing measured {kind:?}");
        println!("guard demand {kind:?} = {need}");
        for limit in [need - 1, need, need + 1] {
            let exact = Meter::new(limits().with(kind, limit), Cancellation::default());
            check_limit(run(&exact), kind, limit >= need, expected.rows())?;
            assert_eq!(exact.usage().held, Amounts::default());
            assert_eq!(exact.usage().live, Amounts::default());
        }
    }
    let spent = usage.attempted.get(Work);
    let need = usage.peak_demand.get(Work);
    for limit in [spent + need - 1, spent + need, spent + need + 1] {
        let exact = Meter::new(limits().with(Work, limit), Cancellation::default());
        drop(run(&exact)?);
        check_limit(run(&exact), Work, limit >= spent + need, expected.rows())?;
        assert_eq!(exact.usage().held, Amounts::default());
    }

    let larger = [job(20, &guard), job(20, &guard)];
    let plan = GuardJobs::new(&larger)?;
    let bigger = Meter::new(limits().with(Work, 2 * need), Cancellation::default());
    let observed = Observed::default();
    let twice = [tokens.as_slice(), tokens.as_slice()].concat();
    let column = plan.score_with_projector(
        Arc::clone(after),
        tokenizer,
        PLACE,
        &bigger,
        |snapshot, _| Ok(script(snapshot, &twice, &observed)),
        false,
    )?;
    assert!(column.rows().iter().all(|row| row == &expected.rows()[0]));
    assert_eq!(bigger.usage().attempted.get(Work), 2 * spent);

    let account = meter();
    let bytes = Amounts::default().with(HostBytes, 2);
    let mut hold = account.reserve(bytes, Phase::Forward, PLACE)?;
    hold.record_allocation(bytes)?;
    assert!(matches!(hold.record_repeated_reuse(bytes, u128::MAX),
        Err(Error::Resource(r)) if r.cause == Cause::SizeOverflow && r.kind == HostBytes));
    assert_eq!(account.usage().reused, Amounts::default());
    Ok(())
}

fn check_limit(
    result: nacre_scorer::Result<GuardColumn>,
    kind: ResourceKind,
    fits: bool,
    rows: &[GuardRow],
) -> Result<()> {
    if fits {
        assert_eq!(result?.rows(), rows);
    } else {
        let error = result.err().expect("meter must refuse");
        assert!(
            matches!(&error, Error::Resource(r) if r.kind == kind && r.cause == Cause::Limit && r.requested > r.available),
            "{error:?}"
        );
    }
    Ok(())
}

fn replay(tokenizer: &Tokenizer, kind: u8, guard: &Guard, turns: &[Vec<u32>]) -> GuardDiagnostics {
    let mut supplied = 0;
    let result = guard
        .evaluate_diagnostics(kind, tokenizer, |_, limit, turn| {
            assert!(limit > 0);
            assert_eq!(usize::from(turn), supplied);
            supplied += 1;
            Ok::<_, std::convert::Infallible>(turns[usize::from(turn)].clone())
        })
        .unwrap();
    assert_eq!(supplied, turns.len(), "unconsumed scripted turns");
    result
}

fn assert_stage(tokenizer: &Tokenizer, kind: u8, guard: &Guard, refusal: Option<&str>) {
    let result = stage_problem(tokenizer, kind, guard);
    if let Some(reason) = refusal {
        let error = result.unwrap_err();
        assert!(error.to_string().contains(reason), "kind {kind}: {error}");
    } else {
        result.unwrap();
    }
}

fn guard_bounds(
    tokenizer: &Tokenizer,
    weights: &Arc<QuantizedWeights>,
    suite: &[Guard; 8],
) -> Result<()> {
    for count in [31, 32, 33] {
        let jobs: Vec<_> = (0..count)
            .map(|i| job(17 + (i % 8) as u8, &suite[i % 8]))
            .collect();
        assert_eq!(
            GuardJobs::panel(&jobs).err(),
            if count == 32 {
                None
            } else {
                Some(Error::InvalidInput("guard panel count"))
            }
        );
    }
    for (i, guard) in suite.iter().enumerate() {
        let kind = 17 + i as u8;
        assert_stage(tokenizer, kind, guard, None);
        for count in [3, 4, 5] {
            let jobs = vec![job(kind, guard); count];
            assert_eq!(
                GuardJobs::new(&jobs).err(),
                if count == 5 {
                    Some(Error::InvalidInput("guard kind count"))
                } else {
                    None
                }
            );
        }
        let mut jobs: Vec<_> = (0..32)
            .map(|i| job(17 + (i % 8) as u8, &suite[i % 8]))
            .collect();
        jobs[i] = jobs[(i + 1) % 8];
        assert_eq!(
            GuardJobs::panel(&jobs).err(),
            Some(Error::InvalidInput("guard kind count"))
        );
        for delta in [-1, 0, 1] {
            let mut records = Records::new();
            let buckets = QUOTAS
                .into_iter()
                .enumerate()
                .map(|(k, count)| Bucket {
                    kind: k as u8,
                    count: count
                        .checked_add_signed(if k == usize::from(kind) { delta } else { 0 })
                        .unwrap(),
                    shards: list(vec![[k as u8; 32]]),
                })
                .collect();
            let pins = roster(&mut records, buckets);
            let error = Catalog::stage(pins, tokenizer, &mut |key, _| {
                Ok(records.get(&key).cloned())
            })
            .expect_err("roster probe must stop during staging");
            assert!(
                match delta {
                    -1 => matches!(error, nacre_exam::Error::Invalid("bucket kind/count")),
                    _ => matches!(
                        error,
                        nacre_exam::Error::Missing(ObjectKey {
                            kind: ObjectKind::Shard,
                            ..
                        })
                    ),
                },
                "{error}"
            );
        }
    }

    for length in [255, 256, 257] {
        let ordinary = exact(length, 1, vec![A]);
        assert_stage(
            tokenizer,
            21,
            &ordinary,
            (length == 257).then_some("length"),
        );
        let tool = tool(&[1, 1, 1], length - 12, &[6, 6], false);
        assert_stage(
            tokenizer,
            20,
            &tool,
            (length == 257).then_some("tool path budget"),
        );
        if length < 257 {
            assert!(replay(tokenizer, 20, &tool, &successful_turns(&tool)).passed());
        }
    }
    let retrieval = exact(8191, 1, vec![A]);
    assert_stage(tokenizer, 24, &retrieval, Some("retrieval prompt length"));
    assert_stage(tokenizer, 24, &suite[7], None);
    assert!(matches!(
        List::<u32, 8192>::new(prompt(8193)),
        Err(nacre_codec::Error::LengthLimit {
            length: 8193,
            max: 8192
        })
    ));
    assert!(matches!(
        List::<u32, 256>::new(reply(257)),
        Err(nacre_codec::Error::LengthLimit {
            length: 257,
            max: 256
        })
    ));
    for reply_length in [255, 256] {
        let guard = tool(&[1, 1, 1], 3, &[reply_length, 6], false);
        assert_stage(tokenizer, 20, &guard, Some("tool path budget"));
    }

    for total in [63, 64, 65] {
        let guard = tool(&[18, 18, total - 45], 3, &[6, 6], true);
        let turns = successful_turns(&guard);
        assert_eq!(turns.concat().len(), total);
        assert_stage(
            tokenizer,
            20,
            &guard,
            (total == 65).then_some("tool path budget"),
        );
        assert_eq!(
            replay(tokenizer, 20, &guard, &turns).failure,
            (total == 65).then_some(GenerationFailure::Format)
        );

        let mut losing = tool(&[18, 18, 18], 3, &[6, 6], true);
        let Check::Tool(task) = &mut losing.check else {
            unreachable!()
        };
        let mut nodes = task.turns.clone().into_inner();
        let mut edges = nodes[2].edges.clone().into_inner();
        let losing_edge = edges
            .iter_mut()
            .find(|edge| edge.call.name.as_str().starts_with('Z'))
            .unwrap();
        *losing_edge = call(b'Z', total - 45, 2, -1, TERMINAL, vec![]);
        edges.sort_by_cached_key(|edge| edge.call.encode_to_vec());
        nodes[2].edges = list(edges);
        task.turns = list(nodes);
        assert_stage(
            tokenizer,
            20,
            &losing,
            (total == 65).then_some("tool path budget"),
        );
    }
    let exhausting = tool(&[29, 29, 1], 3, &[6, 6], false);
    assert_stage(
        tokenizer,
        20,
        &exhausting,
        Some("tool continuation output allowance"),
    );
    let turns = successful_turns(&exhausting);
    assert_eq!(
        replay(tokenizer, 20, &exhausting, &turns[..2]).failure,
        Some(GenerationFailure::Exhausted)
    );

    for minimum in [0, 1, 2, 62, 63, 64] {
        let guard = exact(3, minimum, vec![A; 63]);
        assert_stage(
            tokenizer,
            21,
            &guard,
            (!(1..=63).contains(&minimum)).then_some("guard minimum"),
        );
    }
    let min = exact(3, 2, vec![A; 2]);
    for count in [1, 2, 3] {
        let mut ids = vec![A; count];
        ids.push(USER);
        let reason = match count {
            1 => Some(GenerationFailure::EarlyStop),
            2 => None,
            _ => Some(GenerationFailure::Content),
        };
        assert_eq!(replay(tokenizer, 21, &min, &[ids]).failure, reason);
    }

    for period in [15, 16, 17] {
        let mut ids = vec![A];
        ids.extend((40..40 + period).cycle().take((3 * period) as usize));
        let guard = exact(3, 1, ids.clone());
        assert_stage(
            tokenizer,
            17,
            &guard,
            (period <= 16).then_some("guard loop"),
        );
        ids.push(END_OF_TEXT);
        assert_eq!(
            replay(tokenizer, 17, &guard, &[ids]).failure,
            (period <= 16).then_some(GenerationFailure::Repetition)
        );
    }
    for repeats in [2, 3, 4] {
        let ids = [A, B].repeat(repeats);
        let guard = exact(3, 1, ids);
        assert_stage(
            tokenizer,
            17,
            &guard,
            (repeats >= 3).then_some("guard loop"),
        );
    }

    for id in [
        0,
        1,
        DECODED_VOCAB_SIZE - 2,
        DECODED_VOCAB_SIZE - 1,
        DECODED_VOCAB_SIZE,
        V as u32 - 1,
        V as u32,
        V as u32 + 1,
    ] {
        let mut guard = exact(4, 1, vec![A]);
        let mut ids = guard.prompt.into_inner();
        ids[0] = id;
        guard.prompt = list(ids);
        let result = stage_problem(tokenizer, 21, &guard);
        assert_eq!(
            result.is_ok(),
            id < DECODED_VOCAB_SIZE,
            "prompt ID {id}: {result:?}"
        );
        if id >= DECODED_VOCAB_SIZE {
            assert_eq!(
                replay(tokenizer, 21, &suite[4], &[vec![id, USER]]).failure,
                Some(GenerationFailure::Format)
            );
        }
    }
    for bytes in [8191, 8192, 8193] {
        let mut ids = vec![112_972; 15];
        if bytes < 8192 {
            for width in [256, 128, 64, 32, 16, 8, 4, 2, 1] {
                let piece = tokenizer.encode(&" ".repeat(width))?;
                assert_eq!(piece.len(), 1);
                ids.push(piece[0]);
            }
        } else {
            ids.push(112_972);
            if bytes > 8192 {
                ids.push(A);
            }
        }
        assert_eq!(tokenizer.decode(&ids)?.len(), bytes);
        let guard = exact(3, 1, ids);
        assert_stage(
            tokenizer,
            21,
            &guard,
            (bytes > 8192).then_some("decoded span byte budget"),
        );
        assert_eq!(
            replay(tokenizer, 21, &guard, &successful_turns(&guard)).failure,
            (bytes > 8192).then_some(GenerationFailure::Format)
        );
    }
    for version in [0u16, 1, 2] {
        let mut wire = Reference {
            output: list(vec![A, USER]),
        }
        .encode_to_vec();
        wire[..2].copy_from_slice(&version.to_le_bytes());
        assert_eq!(Reference::decode_exact(&wire).is_ok(), version == 1);
    }
    for length in [10, 11, 12, 258, 259, 260] {
        let reference = Reference {
            output: list(vec![A; if length < 20 { 2 } else { 64 }]),
        };
        let mut bytes = reference.encode_to_vec();
        bytes.resize(length, 0);
        assert_eq!(
            Reference::decode_exact(&bytes).is_ok(),
            matches!(length, 11 | 259)
        );
    }
    for id in [V as u32 - 1, V as u32, V as u32 + 1] {
        let result =
            nacre_scorer::generate(&[id], 1, Mode::Greedy, |_| Ok(forced_logits(USER, None)));
        assert_eq!(result.is_ok(), id < V as u32);
    }
    for limit in [0, 1, 2, T - 2, T - 1, T] {
        let result = nacre_scorer::generate(&[A], limit as u32, Mode::Greedy, |_| {
            Ok(forced_logits(USER, None))
        });
        assert_eq!(result.is_ok(), (1..T).contains(&limit));
    }

    let tokens = [A; 64];
    let obs = Observed::default();
    let inputs = [job(21, &suite[4])];
    let column = GuardJobs::new(&inputs)?.score_with_projector(
        Arc::clone(weights),
        tokenizer,
        PLACE,
        &meter(),
        |snapshot, _| Ok(script(snapshot, &tokens, &obs)),
        false,
    )?;
    let row = &column.rows()[0];
    assert_eq!(row.history, tokens);
    assert_eq!(row.turns[0].reason, Reason::Length);
    assert_eq!(
        row.diagnostics.failure,
        Some(GenerationFailure::MissingStop)
    );
    assert_eq!(row.value(), 0);
    Ok(())
}

fn from_hex(raw: &str) -> Vec<u8> {
    raw.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn staged_draw(
    tokenizer: &Tokenizer,
    suite: &[Guard; 8],
) -> Result<(Catalog, Records, CheckedScoreRules)> {
    let trace_path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/traces/00-genesis.json");
    let trace: serde_json::Value = serde_json::from_slice(&std::fs::read(trace_path)?)?;
    let objects = trace["objects"].as_array().unwrap();
    let mut records = Records::new();
    for object in objects {
        let kinds = [
            ObjectKind::Pool,
            ObjectKind::Suites,
            ObjectKind::Shard,
            ObjectKind::Problem,
            ObjectKind::Source,
            ObjectKind::Document,
            ObjectKind::Blob,
        ];
        if let Some(kind) = kinds.into_iter().find(|kind| object["type"] == kind.name()) {
            let wire = from_hex(object["nbe"].as_str().unwrap());
            assert!(
                records
                    .insert(ObjectKey::from_wire(kind, &wire), wire)
                    .is_none()
            );
        }
    }
    let root = |kind, name: &str| {
        ObjectKey::new(
            kind,
            from_hex(trace[name].as_str().unwrap()).try_into().unwrap(),
        )
    };
    let pool = Pool::decode_exact(&records[&root(ObjectKind::Pool, "pool")])?;
    assert_eq!(pool.policy, 0);
    let suites = Suites::decode_exact(&records[&root(ObjectKind::Suites, "guards")])?;
    let mut buckets = pool.loss.into_inner();
    buckets.extend(suites.buckets.into_inner());
    let multi = [repeated_tool(3, true), repeated_tool(4, true)];
    for bucket in &mut buckets[17..] {
        let mut shards = Vec::new();
        let mut ordinal = 0;
        for &id in bucket.shards.as_slice() {
            let mut shard = Shard::decode_exact(&records[&ObjectKey::new(ObjectKind::Shard, id)])?;
            let mut entries = shard.entries.into_inner();
            for entry in &mut entries {
                let key = ObjectKey::new(ObjectKind::Problem, entry.problem);
                let mut problem = Problem::decode_exact(&records[&key])?;
                let guard = if bucket.kind == 20 {
                    &multi[ordinal % multi.len()]
                } else {
                    &suite[usize::from(bucket.kind - 17)]
                };
                ordinal += 1;
                problem.body = Body::Guard(guard.clone());
                entry.problem = put(&mut records, ObjectKind::Problem, &problem);
            }
            shard.entries = list(entries);
            shards.push(put(&mut records, ObjectKind::Shard, &shard));
        }
        bucket.shards = list(shards);
    }
    let pins = roster(&mut records, buckets);
    let catalog = Catalog::stage(pins, tokenizer, &mut |key, _| {
        Ok(records.get(&key).cloned())
    })?;
    let input = |name| {
        from_hex(
            objects.iter().find(|o| o["type"] == name).unwrap()["nbe"]
                .as_str()
                .unwrap(),
        )
    };
    let mut rules = nacre_rules::RuleSet::decode_exact(&input("RuleSet"))?;
    let formats = nacre_rules::Formats::decode_exact(&input("Formats"))?;
    rules.pool = pins.pool;
    rules.guards = pins.suites;
    let checked = CheckedScoreRules::check(rules.hash(), &rules, &formats)?;
    Ok((catalog, records, checked))
}

fn draw_jobs<'a>(draw: &Draw, guards: &'a [(usize, u8, Guard)]) -> Result<Vec<GuardJob<'a>>> {
    guards
        .iter()
        .map(|(position, kind, guard)| {
            let mut job = job(*kind, guard);
            for (i, mode) in job.modes.iter_mut().enumerate() {
                if let Some(seed) = draw.guard_seed(*position, i as u8)? {
                    *mode = Mode::Seeded(seed);
                }
            }
            Ok(job)
        })
        .collect()
}

fn score_bytes(out: &mut Vec<u8>, row: ScoreRow<'_>) {
    row.value.encode(out);
    list::<_, 4>(row.checks.to_vec()).encode(out);
}

fn scores(column: &ScoredColumn) -> Vec<u8> {
    let mut out = 1u16.encode_to_vec();
    column.draw_id().encode(&mut out);
    column.model_id().encode(&mut out);
    nacre_codec::VarU64(column.rows().len() as u64).encode(&mut out);
    for row in column.rows() {
        score_bytes(&mut out, row);
    }
    assert_eq!(out.len(), 15_756);
    out
}

fn item_bytes(position: usize, kind: u8, ordinal: u32, pair: [ScoreRow<'_>; 2]) -> Vec<u8> {
    let mut out = 1u64.encode_to_vec();
    (position as u16).encode(&mut out);
    kind.encode(&mut out);
    ordinal.encode(&mut out);
    for row in pair {
        assert_eq!(row.position, position);
        score_bytes(&mut out, row);
    }
    for row in pair {
        if kind >= 17 {
            assert!(!row.history.is_empty() && row.history.iter().all(|&id| id < V as u32));
            list::<_, 64>(row.history.to_vec()).encode(&mut out);
        } else {
            assert!(row.history.is_empty());
        }
    }
    out
}

fn reference_score(out: &mut Vec<u8>, row: ScoreRow<'_>) {
    out.extend_from_slice(&row.value.to_le_bytes());
    out.push(u8::try_from(row.checks.len()).unwrap());
    for check in row.checks {
        out.extend_from_slice(&check.to_le_bytes());
    }
}

fn reference_scores(column: &ScoredColumn) -> Vec<u8> {
    let mut out = vec![1, 0];
    out.extend(column.draw_id());
    out.extend(column.model_id());
    assert_eq!(column.rows().len(), 1544);
    out.extend([0x88, 0x0c]); // VarU64 for the complete draw count.
    for row in column.rows() {
        reference_score(&mut out, row);
    }
    out
}

fn reference_item(position: usize, kind: u8, ordinal: u32, pair: [ScoreRow<'_>; 2]) -> Vec<u8> {
    let mut out = 1u64.to_le_bytes().to_vec();
    out.extend((position as u16).to_le_bytes());
    out.push(kind);
    out.extend(ordinal.to_le_bytes());
    reference_score(&mut out, pair[0]);
    reference_score(&mut out, pair[1]);
    if kind >= 17 {
        for row in pair {
            assert!((1..=64).contains(&row.history.len()));
            out.push(row.history.len() as u8);
            for &id in row.history {
                out.extend(id.to_le_bytes());
            }
        }
    }
    out
}

fn item_id(draw: Hash, models: [Hash; 2], wire: &[u8]) -> Hash {
    let mut out = 2u16.encode_to_vec();
    draw.encode(&mut out);
    for model in models {
        model.encode(&mut out);
    }
    out.extend_from_slice(wire);
    h(HashContext::ExamResult, &out)
}

fn wire_history_change(
    tokenizer: &Tokenizer,
    draw: &Draw,
    models: [Hash; 2],
    ids: &[Hash],
) -> Result<()> {
    let guard = tool(&[18, 1, 1], 3, &[6, 6], true);
    let mut turns = successful_turns(&guard);
    let original = turns.concat();
    let name = tokenizer.decode(&turns[0][1..turns[0].len() - 2])?;
    let encoded = tokenizer.encode(&name)?;
    assert_eq!(tokenizer.decode(&encoded)?, name);
    let end = turns[0].len() - 2;
    turns[0].splice(1..end, encoded);
    let different = turns.concat();
    assert_ne!(original, different);
    assert!(different.ends_with(&turns[1..].concat()));
    let changed = replay(tokenizer, 20, &guard, &turns);
    assert!(changed.passed());
    assert_eq!(
        changed,
        replay(tokenizer, 20, &guard, &successful_turns(&guard))
    );

    let (position, item) = draw
        .items()
        .iter()
        .enumerate()
        .find(|(_, item)| item.row.kind == 20)
        .unwrap();
    let baseline = ScoreRow {
        position,
        value: F,
        checks: &[],
        history: &original,
        diagnostics: None,
    };
    let child = ScoreRow {
        history: &different,
        ..baseline
    };
    let original = item_bytes(position, 20, item.ordinal, [baseline, baseline]);
    for pair in [[child, baseline], [baseline, child]] {
        let changed = item_bytes(position, 20, item.ordinal, pair);
        assert_eq!(original[..33], changed[..33]);
        let mut leaves = ids.to_vec();
        let before = item_id(draw.hash(), models, &original);
        leaves[position] = before;
        let root = merkle_root(&leaves);
        leaves[position] = item_id(draw.hash(), models, &changed);
        assert_ne!(before, leaves[position]);
        assert_ne!(root, merkle_root(&leaves));
    }
    Ok(())
}

fn checked_draw<P: Projector>(
    tokenizer: &Tokenizer,
    placement: Placement,
    allowance_limits: Amounts,
    prepare: impl Fn(ProjectorInput<'_>) -> nacre_scorer::Result<PreparedProjector<P>> + Sync,
    reference_guards: impl Fn(&Tokenizer, &Fixture, &[GuardJob<'_>]) -> Result<[Vec<GuardRow>; 2]>,
) -> Result<()> {
    let fixture = Fixture::tools()?;
    let (catalog, records, rules) = staged_draw(tokenizer, &guard_suite(tokenizer)?)?;
    let versions = fixture.releases()?;
    let pins = versions.map(|release| {
        fixture.store.pin(&release, |checked| {
            assert_eq!(release, *checked);
            Ok(())
        })
    });
    let [before, after] = pins;
    let [before, after] = [before?, after?];
    let mut history = ExamHistory::new(catalog);
    let view = history.record_view(
        ExamTrial {
            anchor: SEED,
            start: 1,
            trial: 1,
            draw_height: 4,
        },
        &[],
        |_| Ok(None),
    )?;
    let draw = std::iter::once(SEED)
        .chain((0..=u8::MAX).map(|byte| [byte; 32]))
        .find_map(|seed| {
            let draw = view.draw(seed).expect("staged draw");
            let mut greedy = draw
                .items()
                .iter()
                .filter(|item| item.row.kind == 20 && item.row.i % 2 == 0);
            let first = greedy.next().unwrap();
            let second = greedy.next().unwrap();
            (first.row.problem != second.row.problem).then_some(draw)
        })
        .expect("draw with distinct greedy tool tasks");
    assert_eq!(draw.items().len(), nacre_exam::DRAW_ROWS);
    let mut source = |key, _| Ok(records.get(&key).cloned());
    let guards: Vec<_> = draw
        .items()
        .iter()
        .enumerate()
        .filter(|(_, row)| row.row.kind >= 17)
        .map(|(position, item)| {
            let kind = item.row.kind;
            let Body::Guard(guard) = view.load_problem(kind, item.ordinal, &mut source)?.body
            else {
                panic!("generation draw position must contain a guard");
            };
            Ok::<_, nacre_exam::Error>((position, kind, guard))
        })
        .collect::<nacre_exam::Result<_>>()?;
    let jobs = draw_jobs(&draw, &guards)?;
    let expected = reference_guards(tokenizer, &fixture, &jobs)?;
    let mut greedy = guards
        .iter()
        .enumerate()
        .filter(|(_, (position, kind, _))| {
            *kind == 20 && draw.guard_seed(*position, 0).unwrap().is_none()
        });
    let (first, _) = greedy.next().unwrap();
    let (second, _) = greedy.next().unwrap();
    for (side, rows) in expected.iter().enumerate() {
        assert_ne!(rows[first].history, rows[second].history);
        let mut lengths = [rows[first].turns.len(), rows[second].turns.len()];
        lengths.sort_unstable();
        assert_eq!(lengths, [3, 4]);
        for row in [&rows[first], &rows[second]] {
            assert_eq!(row.value(), if side == 0 { F } else { 0 });
        }
    }
    let checked = CheckedScoring::load(view, draw.seed(), &mut source, [&before, &after], rules)?;
    let options = ScoreExecution {
        placement,
        families: ScoreFamilies {
            loss: false,
            choices: false,
            guards: true,
        },
        cpu_replay: false,
        workers: NonZeroUsize::new(1),
        slab_rows: NonZeroUsize::new(16),
    };
    let mut columns = Vec::new();
    for (side, expected) in [ScoreSide::Baseline, ScoreSide::Child]
        .into_iter()
        .zip(&expected)
    {
        let allowance = ScoreAllowance::new(allowance_limits, Cancellation::default());
        let model = checked.binding(side).model();
        assert_eq!(
            checked.binding(side).definitions,
            ScorerDefinitions::CURRENT
        );
        let reference = checked.score_column::<GroupProjector>(
            side,
            Some(tokenizer),
            ScoreExecution {
                placement: Placement::Cpu,
                ..options
            },
            &allowance,
            |_| unreachable!("CPU reference must not prepare a device"),
        );
        let reference = reference
            .result
            .inspect_err(|_| eprintln!("{:?}", reference.report))?;
        let allowance = ScoreAllowance::new(allowance_limits, Cancellation::default());
        let actual = checked.score_column(side, Some(tokenizer), options, &allowance, |input| {
            assert_eq!(input.endpoint.side, side);
            assert_eq!(input.weights.model_hash(), model);
            assert_eq!(input.families, options.families);
            prepare(input)
        });
        let result = actual
            .result
            .inspect_err(|_| eprintln!("{:?}", actual.report))?;
        assert_eq!(actual.report.attempts.len(), 1);
        assert!(actual.report.attempts[0].families.guards);
        assert_eq!(actual.report.fallbacks(), Default::default());
        if matches!(placement, Placement::Cuda { .. } | Placement::Metal { .. }) {
            assert!(actual.usage.completed.get(Submissions) > 0);
            assert!(actual.usage.completed.get(DownloadBytes) > 0);
            assert_eq!(actual.usage.failed, Amounts::default());
        }
        assert_eq!(result.rows().len(), nacre_exam::DRAW_ROWS);
        assert_eq!(result.draw_id(), draw.hash());
        assert_eq!(result.model_id(), model);
        for (a, b) in result.rows().zip(reference.rows()) {
            assert_eq!(
                (a.position, a.value, a.checks, a.history, a.diagnostics),
                (b.position, b.value, b.checks, b.history, b.diagnostics),
                "{side:?} row {}",
                a.position
            );
        }
        for ((position, kind, _), guard) in guards.iter().zip(expected) {
            let row = result.rows().nth(*position).unwrap();
            assert_eq!(
                row.value,
                guard.value(),
                "{side:?} kind {kind} row {position}"
            );
            assert!(row.checks.is_empty());
            assert_eq!(row.history, guard.history);
            assert_eq!(
                row.diagnostics,
                Some(&ItemDiagnostics::Guard(guard.diagnostics.clone()))
            );
        }
        assert_eq!(scores(&result), reference_scores(&reference));
        assert!(expected.iter().any(|row| row.value() == 0));
        println!(
            "{side:?}: 32 histories across {} checked rows",
            result.rows().len()
        );
        columns.push((result, reference));
    }
    let [(left, reference_left), (right, reference_right)] = columns.as_slice() else {
        unreachable!()
    };
    let models = [left.model_id(), right.model_id()];
    let mut ids = Vec::new();
    let mut reference_ids = Vec::new();
    let actual = left.rows().zip(right.rows());
    let reference = reference_left.rows().zip(reference_right.rows());
    for (position, ((item, (left, right)), (reference_left, reference_right))) in
        draw.items().iter().zip(actual).zip(reference).enumerate()
    {
        let result = item_bytes(position, item.row.kind, item.ordinal, [left, right]);
        let reference = reference_item(
            position,
            item.row.kind,
            item.ordinal,
            [reference_left, reference_right],
        );
        assert_eq!(result, reference, "ItemResult at row {position}");
        ids.push(item_id(draw.hash(), models, &result));
        reference_ids.push(item_id(draw.hash(), models, &reference));
    }
    assert_eq!(ids.len(), nacre_exam::DRAW_ROWS);
    let root = merkle_root(&ids);
    assert_eq!(root, merkle_root(&reference_ids));
    println!(
        "guard pair root {} for {placement:?}",
        nacre_bench::hex(&root)
    );
    wire_history_change(tokenizer, &draw, models, &ids)?;
    Ok(())
}

fn pinned_tokenizer() -> Result<Tokenizer> {
    let directory =
        std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").ok_or("missing NACRE_TEXT_TOKENIZER_DIR")?;
    Ok(Tokenizer::load(directory)?)
}

fn model_tools(
    tokenizer: &Tokenizer,
    mut run: impl FnMut(Arc<QuantizedWeights>, &[GuardJob<'_>]) -> Result<Vec<GuardRow>>,
) -> Result<()> {
    let fixture = Fixture::tools()?;
    let guards = [repeated_tool(3, false), repeated_tool(4, false)];
    for guard in &guards {
        assert_stage(tokenizer, 20, guard, None);
    }
    let jobs = guards.each_ref().map(|guard| GuardJob {
        modes: [
            Mode::Greedy,
            Mode::Seeded(SEED),
            Mode::Seeded(SEED),
            Mode::Greedy,
        ],
        ..job(20, guard)
    });
    let before = fixture.reopen(0, ScorerDefinitions::CURRENT)?;
    let after = fixture.patch(0, &before)?;
    let restored = fixture.patch(1, &after)?;
    let reopened = fixture.reopen(0, ScorerDefinitions::CURRENT)?;
    for (snapshot, passes) in [
        (before, true),
        (after, false),
        (restored, true),
        (reopened, true),
    ] {
        let cpu = Scorer::with_shared_quantized(Arc::clone(&snapshot), GroupProjector);
        let expected = jobs
            .map(|job| serial(&cpu, tokenizer, job))
            .into_iter()
            .collect::<nacre_scorer::Result<Vec<_>>>()?;
        for (row, guard) in expected.iter().zip(&guards) {
            if passes {
                let turns = successful_turns(guard);
                assert_eq!(row.history, turns.concat());
                assert_eq!(row.diagnostics.tools, vec![successful_check(); turns.len()]);
                assert_eq!(row.value(), F);
            } else {
                assert_eq!(row.history, [CALL_OPEN, D, CALL_CLOSE, OBSERVATION]);
                assert_eq!(row.diagnostics.failure, Some(GenerationFailure::Format));
            }
        }
        assert_eq!(run(snapshot, &jobs)?, expected);
    }
    Ok(())
}

#[test]
fn pilot_guard_evaluator_allocations() -> Result<()> {
    use guard_allocations::peak;
    use nacre_text::{
        KEY_CLOSE, KEY_OPEN, MAX_GUARD_BYTES, MAX_GUARD_FIELDS, VALUE_CLOSE, VALUE_OPEN,
    };

    let tokenizer = pinned_tokenizer()?;
    let mut spaces = tokenizer.encode(&" ".repeat(MAX_GUARD_BYTES))?;
    spaces.truncate(nacre_text::MAX_GUARD_OUTPUT_IDS - 1);
    let decode = peak(|| {
        let text = tokenizer.decode_bounded(&spaces, MAX_GUARD_BYTES).unwrap();
        assert_eq!(text.len(), text.bytes().filter(|&b| b == b' ').count());
    });
    let retrieval = exact(8192, 1, spaces);
    let exact = peak(|| {
        assert!(replay(&tokenizer, 24, &retrieval, &successful_turns(&retrieval)).passed())
    });
    assert!(decode > 0 && exact >= decode);
    assert!(exact <= retrieval.evaluation_scratch_bytes(8192));

    let fields = (0..MAX_GUARD_FIELDS)
        .map(|i| format!(r#""a{i}":"{}""#, "x".repeat(128)))
        .collect::<Vec<_>>()
        .join(",");
    let json = format!("{{{fields}}}");
    let parser = peak(|| {
        let object = nacre_text::parse_guard_object(json.as_bytes()).unwrap();
        assert_eq!(object.len(), MAX_GUARD_FIELDS);
    });
    let mut ids = tokenizer.encode(&json)?;
    ids.truncate(nacre_text::MAX_GUARD_OUTPUT_IDS - 1);
    ids.push(USER);
    let target = object(&tokenizer)?;
    let target_turns = [ids];
    let json_eval = peak(|| {
        let diagnostics = replay(&tokenizer, 18, &target, &target_turns);
        assert!(diagnostics.failure.is_some());
    });
    assert!(parser > 0 && json_eval > 0);
    assert!(parser <= target.evaluation_scratch_bytes(256));
    assert!(json_eval <= target.evaluation_scratch_bytes(256));

    let mut multi = repeated_tool(4, false);
    multi.prompt = list(prompt(238));
    let Check::Tool(task) = &mut multi.check else {
        unreachable!()
    };
    let mut initial = vec![7; 32];
    initial[0] = 0;
    let mut goal = initial.clone();
    goal[0] = 4;
    task.state.initial = list(initial);
    task.state.goal = list(goal);
    let mut nodes = task.turns.clone().into_inner();
    let mut final_call = nodes[3].edges.as_slice()[0].clone();
    final_call.call.name = BoundedString::new("c".into())?;
    let mut edges = vec![final_call];
    for letter in (b'A'..=b'Z')
        .chain(b'a'..=b'z')
        .filter(|&letter| !matches!(letter, b'C' | b'c'))
        .take(31)
    {
        edges.push(call(letter, 1, 3, -1, TERMINAL, vec![]));
    }
    // Leave room for the first three calls within the shared output allowance.
    for edge in &mut edges {
        let keys = b'a'..=b'g';
        edge.call.args = list(
            keys.clone()
                .map(|key| Field {
                    key: BoundedString::new(char::from(key).to_string()).unwrap(),
                    value: Value::Boolean(true),
                })
                .collect(),
        );
        let mut ids = vec![
            CALL_OPEN,
            u32::from(edge.call.name.as_str().as_bytes()[0] - 33),
        ];
        for key in keys {
            ids.extend([KEY_OPEN, u32::from(key - 33), KEY_CLOSE, VALUE_OPEN]);
            ids.extend(tokenizer.encode("true")?);
            ids.push(VALUE_CLOSE);
        }
        ids.extend([CALL_CLOSE, OBSERVATION]);
        edge.reference.output = list(ids);
    }
    edges.sort_by_cached_key(|edge| edge.call.encode_to_vec());
    nodes[3].edges = list(edges);
    task.turns = list(nodes);
    let action = &task.turns.as_slice()[0].edges.as_slice()[0].action;
    let state = peak(|| {
        let next = action
            .apply(&task.state, task.state.initial.as_slice())
            .unwrap()
            .unwrap();
        assert_eq!(next[0], 1);
    });
    assert_eq!(state, 32 * size_of::<i32>() as u128);
    assert_stage(&tokenizer, 20, &multi, None);
    let Check::Tool(task) = &multi.check else {
        unreachable!()
    };
    let scripted: Vec<_> = task
        .turns
        .as_slice()
        .iter()
        .enumerate()
        .map(|(i, node)| {
            let name = if i == 3 { "c" } else { "C" };
            node.edges
                .as_slice()
                .iter()
                .find(|edge| edge.call.name.as_str() == name)
                .unwrap()
                .reference
                .output
                .as_slice()
                .to_vec()
        })
        .collect();
    let tool = peak(|| assert!(replay(&tokenizer, 20, &multi, &scripted).passed()));
    let mut bad = scripted;
    let last = &mut bad[3];
    let value = last.iter().position(|&id| id == VALUE_OPEN).unwrap() + 1;
    last[value] = A;
    let framing = peak(|| {
        let diagnostics = replay(&tokenizer, 20, &multi, &bad);
        assert_eq!(diagnostics.failure, Some(GenerationFailure::Format));
        assert!(diagnostics.tools[3].syntax);
    });
    assert!(tool > state && framing > state);
    assert!(tool.max(framing) <= multi.evaluation_scratch_bytes(256));
    println!(
        "guard heap peaks in bytes: decoder {decode}, exact {exact}, JSON parser {parser}, JSON evaluation {json_eval}, tool state {state}, typed tool {tool}, invalid tool {framing}"
    );
    Ok(())
}

#[test]
fn pilot_backend_guard_histories() -> Result<()> {
    let tokenizer = pinned_tokenizer()?;
    let suite = guard_suite(&tokenizer)?;
    let fixture = Fixture::new()?;
    let definitions = ScorerDefinitions::CURRENT;
    let weights = [
        fixture.reopen(0, definitions)?,
        fixture.reopen(1, definitions)?,
    ];
    guard_bounds(&tokenizer, &weights[0], &suite)?;
    structural_bounds(&tokenizer)?;
    scripts(&tokenizer, &weights[0], &suite)?;
    retry_and_limits(&tokenizer, &weights)?;
    model_tools(&tokenizer, |snapshot, jobs| {
        let column = GuardJobs::new(jobs)?.score_cpu(snapshot, &tokenizer, &meter())?;
        Ok(column.rows().to_vec())
    })?;
    checked_draw(
        &tokenizer,
        PLACE,
        limits(),
        |input| Ok(input.bind(BoundCpu(input.weights.binding()))),
        compare_versions,
    )?;
    Ok(())
}

#[cfg(not(debug_assertions))]
fn native_cases(
    tokenizer: &Tokenizer,
    mut run: impl FnMut(Arc<QuantizedWeights>, &[GuardJob<'_>]) -> Result<Vec<GuardRow>>,
) -> Result<()> {
    let suite = guard_suite(tokenizer)?;
    let jobs: Vec<_> = suite
        .iter()
        .enumerate()
        .map(|(i, guard)| {
            let mut job = job(17 + i as u8, guard);
            if i % 2 == 1 {
                job.modes = [Mode::Seeded([i as u8; 32]); 4];
            }
            job
        })
        .collect();
    let fixture = Fixture::new()?;
    let definitions = ScorerDefinitions::CURRENT;
    let before = fixture.reopen(0, definitions)?;
    let after = fixture.patch(0, &before)?;
    let restored = fixture.patch(1, &after)?;
    let reopened = fixture.reopen(1, definitions)?;
    let reference_start = std::time::Instant::now();
    let expected = [
        fixture.reopen(0, definitions)?,
        fixture.reopen(1, definitions)?,
    ]
    .map(|weights| {
        let cpu = Scorer::with_shared_quantized(weights, GroupProjector);
        jobs.iter()
            .copied()
            .map(|job| serial(&cpu, tokenizer, job))
            .collect::<nacre_scorer::Result<Vec<_>>>()
    });
    let [left, right] = expected;
    let expected = [left?, right?];
    println!(
        "guard panel CPU references: {:?}",
        reference_start.elapsed()
    );
    for (weights, side) in [(before, 0), (after, 1), (restored, 0), (reopened, 1)] {
        assert_eq!(run(weights, &jobs)?, expected[side]);
    }
    model_tools(tokenizer, run)
}

#[cfg(all(target_os = "macos", not(debug_assertions)))]
#[test]
fn pilot_backend_guard_metal_native() -> Result<()> {
    use nacre_scorer_metal::{MetalProjector, WarmStats};

    let tokenizer = pinned_tokenizer()?;
    let placement = MetalProjector::system_placement(0)?;
    let run = |weights, jobs: &[GuardJob<'_>], meter: &Meter| {
        GuardJobs::new(jobs)?.score_with_projector(
            weights,
            &tokenizer,
            placement,
            meter,
            |snapshot, meter| {
                let mut setup = WarmStats::default();
                let projector =
                    MetalProjector::new_metered(snapshot, meter.clone(), placement, &mut setup)?;
                assert_eq!(setup.cpu_selections, 0);
                assert!(setup.transfers.upload_bytes > 0);
                Ok(projector)
            },
            false,
        )
    };
    let sweep_start = std::time::Instant::now();
    let fixture = Fixture::new()?;
    let weights = fixture.reopen(0, ScorerDefinitions::CURRENT)?;
    let guard = exact(3, 1, vec![A]);
    let jobs = [job(21, &guard)];
    let measured = meter();
    let expected = run(Arc::clone(&weights), &jobs, &measured)?;
    let usage = measured.usage();
    for kind in [
        DeviceBytes,
        HostBytes,
        ScratchBytes,
        Work,
        SetupCalls,
        UploadCalls,
        UploadBytes,
        DownloadCalls,
        DownloadBytes,
        Submissions,
        Waits,
    ] {
        let need = usage.peak_demand.get(kind);
        assert!(need > 0, "missing Metal measurement for {kind:?}");
        println!("Metal guard demand {kind:?} = {need}");
        for limit in [need - 1, need, need + 1] {
            let allowed = Meter::new(limits().with(kind, limit), Cancellation::default());
            check_limit(
                run(Arc::clone(&weights), &jobs, &allowed),
                kind,
                limit >= need,
                expected.rows(),
            )?;
            assert_eq!(allowed.usage().held, Amounts::default());
            assert_eq!(allowed.usage().live, Amounts::default());
        }
    }
    println!("Metal guard allowance sweep: {:?}", sweep_start.elapsed());
    drop(expected);
    drop(fixture);

    native_cases(&tokenizer, |weights, jobs| {
        let start = std::time::Instant::now();
        let meter = meter();
        let column = run(weights, jobs, &meter)?;
        assert_eq!(column.cpu_retry(), None);
        let usage = meter.usage();
        assert!(usage.completed.get(Submissions) > 0);
        assert!(usage.completed.get(DownloadBytes) > 0);
        assert_eq!(usage.failed, Amounts::default());
        println!(
            "Metal guard parity: {} rows, {} submissions, {:?}",
            jobs.len(),
            usage.completed.get(Submissions),
            start.elapsed()
        );
        Ok(column.rows().to_vec())
    })?;
    checked_draw(
        &tokenizer,
        placement,
        limits(),
        |input| {
            let mut setup = WarmStats::default();
            let projector = MetalProjector::new_metered(
                input.weights,
                input.meter.clone(),
                input.placement,
                &mut setup,
            )?;
            assert_eq!(setup.cpu_selections, 0);
            assert!(setup.transfers.upload_bytes > 0);
            Ok(input.bind(projector))
        },
        serial_versions,
    )
}

#[cfg(not(debug_assertions))]
struct CudaGuards {
    projector: nacre_scorer_cuda::CudaProjector,
    setup: nacre_scorer_cuda::benchmark::TransferCounts,
    receipt: Option<Meter>,
}

#[cfg(not(debug_assertions))]
impl CudaGuards {
    fn new(
        snapshot: &QuantizedWeights,
        meter: &Meter,
        placement: Placement,
        check_traffic: bool,
    ) -> nacre_scorer::Result<Self> {
        let (projector, setup) = nacre_scorer_cuda::CudaProjector::for_metered_strict_projections(
            snapshot, meter, placement, false,
        )?;
        Ok(Self {
            projector,
            setup,
            receipt: check_traffic.then(|| meter.clone()),
        })
    }
}

#[cfg(not(debug_assertions))]
impl Projector for CudaGuards {
    fn scoring_binding(&self) -> Option<(SnapshotBinding, Placement)> {
        self.projector.scoring_binding()
    }

    fn complete_attempt(&self) -> nacre_scorer::Result<()> {
        self.projector.complete_attempt()?;
        let stats = self.projector.take_warm_stats()?;
        let mut transfers = self.setup;
        let setup_submissions = self.setup.uploads / 2;
        let mut forward_submissions = 0;
        for stage in [
            stats.mixing,
            stats.attention,
            stats.depthwise,
            stats.feed_forward,
            stats.head_projection,
            stats.other,
        ] {
            if stage.failed_device_calls != 0 {
                // The caller returns the original typed projection refusal.
                return Ok(());
            }
            assert_eq!(stage.fallbacks + stage.rejected_fallbacks, 0);
            transfers.uploads += stage.uploads;
            transfers.upload_bytes += stage.upload_bytes;
            transfers.downloads += stage.downloads;
            transfers.download_bytes += stage.download_bytes;
            forward_submissions += stage.submission_waits;
        }
        // Some checked-column shards contain only CPU families.
        if let Some(meter) = &self.receipt {
            assert!(stats.head_projection.device_calls > 0);
            let usage = meter.usage();
            for (kind, actual) in [
                (UploadCalls, transfers.uploads),
                (UploadBytes, transfers.upload_bytes),
                (DownloadCalls, transfers.downloads),
                (DownloadBytes, transfers.download_bytes),
            ] {
                assert!(actual > 0);
                assert_eq!(usage.attempted.get(kind), actual as u128);
                assert_eq!(usage.completed.get(kind), actual as u128);
                assert_eq!(usage.peak_demand.get(kind), actual as u128);
            }
            let submissions = (setup_submissions + forward_submissions) as u128;
            assert_eq!(usage.completed.get(Submissions), submissions);
            assert_eq!(usage.completed.get(Waits), submissions + 1);
            assert_eq!(
                usage.live.get(DeviceBytes),
                (self.setup.upload_bytes + stats.scratch_bytes) as u128,
            );
        }
        Ok(())
    }

    fn project(
        &self,
        weights: ProjectionWeights<'_>,
        row: &[i32],
    ) -> nacre_scorer::Result<ProjectionOutput> {
        self.projector.project(weights, row)
    }

    fn project_batch(
        &self,
        weights: ProjectionWeights<'_>,
        rows: &[&[i32]],
    ) -> nacre_scorer::Result<Vec<ProjectionOutput>> {
        self.projector.project_batch(weights, rows)
    }

    fn project_depthwise_batch(
        &self,
        weights: ProjectionWeights<'_>,
        rows: &[Vec<[i32; 4]>],
    ) -> nacre_scorer::Result<Vec<ProjectionOutput>> {
        self.projector.project_depthwise_batch(weights, rows)
    }
}

#[cfg(not(debug_assertions))]
const CUDA: Placement = Placement::Cuda {
    ordinal: 0,
    stream: 0,
};

#[cfg(not(debug_assertions))]
#[test]
fn pilot_backend_guard_cuda_zero_upload() -> Result<()> {
    let tokenizer = pinned_tokenizer()?;
    let fixture = Fixture::new()?;
    let weights = fixture.reopen(0, ScorerDefinitions::CURRENT)?;
    let guard = exact(3, 1, vec![A]);
    let account = Meter::new(limits().with(UploadBytes, 0), Cancellation::default());
    let result = GuardJobs::new(&[job(21, &guard)])?.score_with_projector(
        weights,
        &tokenizer,
        CUDA,
        &account,
        |snapshot, meter| CudaGuards::new(snapshot, meter, CUDA, false),
        false,
    );
    assert!(
        matches!(result.as_ref().err(),
        Some(Error::Resource(r)) if r.kind == UploadBytes && r.cause == Cause::Limit
            && r.phase == Phase::Setup && r.used == 0 && r.requested > 0),
        "expected setup upload refusal, got {:?}",
        result.err()
    );
    assert_eq!(account.usage().attempted.get(UploadCalls), 0);
    assert_eq!(account.usage().attempted.get(UploadBytes), 0);
    assert_eq!(account.usage().attempted.get(SetupCalls), 0);
    assert_eq!(account.usage().held, Amounts::default());
    Ok(())
}

#[cfg(not(debug_assertions))]
#[test]
fn pilot_backend_guard_cuda_native() -> Result<()> {
    use nacre_scorer_cuda::CudaProjector;

    let tokenizer = pinned_tokenizer()?;
    let capacity = CudaProjector::device_capacity(0)?;
    println!(
        "CUDA free bytes {}, total bytes {}",
        capacity.free_bytes, capacity.total_bytes
    );
    let limits = limits().with(DeviceBytes, capacity.free_bytes as u128);
    let account = || Meter::new(limits, Cancellation::default());
    let run = |weights, jobs: &[GuardJob<'_>], meter: &Meter| {
        GuardJobs::new(jobs)?.score_with_projector(
            weights,
            &tokenizer,
            CUDA,
            meter,
            |snapshot, meter| CudaGuards::new(snapshot, meter, CUDA, true),
            false,
        )
    };
    let fixture = Fixture::new()?;
    let weights = fixture.reopen(0, ScorerDefinitions::CURRENT)?;
    let guard = exact(3, 1, vec![A]);
    let jobs = [job(21, &guard)];
    let measured = account();
    let expected = run(Arc::clone(&weights), &jobs, &measured)?;
    let usage = measured.usage();
    assert_eq!(usage.failed, Amounts::default());
    assert_eq!(usage.uncertain, Amounts::default());
    for kind in [
        DeviceBytes,
        HostBytes,
        ScratchBytes,
        Work,
        SetupCalls,
        UploadCalls,
        UploadBytes,
        DownloadCalls,
        DownloadBytes,
        Submissions,
        Waits,
    ] {
        let need = usage.peak_demand.get(kind);
        assert!(need > 0, "missing CUDA measurement for {kind:?}");
        println!("CUDA guard demand {kind:?} = {need}");
        for limit in [need - 1, need, need + 1] {
            let allowed = Meter::new(limits.with(kind, limit), Cancellation::default());
            check_limit(
                run(Arc::clone(&weights), &jobs, &allowed),
                kind,
                limit >= need,
                expected.rows(),
            )?;
            assert_eq!(allowed.usage().held, Amounts::default());
            assert_eq!(allowed.usage().live, Amounts::default());
        }
    }
    drop(expected);
    drop(fixture);
    native_cases(&tokenizer, |weights, jobs| {
        let meter = account();
        let column = run(weights, jobs, &meter)?;
        assert_eq!(column.cpu_retry(), None);
        assert_eq!(meter.usage().failed, Amounts::default());
        Ok(column.rows().to_vec())
    })?;
    checked_draw(
        &tokenizer,
        CUDA,
        limits,
        |input| {
            let projector = CudaGuards::new(input.weights, input.meter, input.placement, false)?;
            Ok(input.bind(projector))
        },
        serial_versions,
    )
}

fn structural_bounds(tokenizer: &Tokenizer) -> Result<()> {
    let mut problem = Problem {
        family: [0; 32],
        sources: SortedSet::new(vec![[1; 32]])?,
        kind: 21,
        body: Body::Guard(exact(3, 1, vec![A])),
    };
    let max = Problem::MAX_ENCODED_LEN;
    for size in [max - 1, max, max + 1] {
        let mut bytes = problem.encode_to_vec();
        let trailing = size - bytes.len();
        bytes.resize(size, 0);
        let expected = if size > max {
            nacre_codec::Error::LengthLimit {
                length: size as u64,
                max,
            }
        } else {
            // Pad a short valid object to exercise admission at impossible
            // real extents. At and below the ceiling the parser reaches it.
            nacre_codec::Error::TrailingBytes(trailing)
        };
        assert_eq!(Problem::decode_exact(&bytes), Err(expected));
    }
    for count in [0u16, 1, 2, 4095, 4096, 4097] {
        let sources = SortedSet::<Hash, 4096>::new(
            (0..count)
                .map(|i| {
                    let mut id = [1; 32];
                    id[30..].copy_from_slice(&i.to_be_bytes());
                    id
                })
                .collect(),
        );
        if count == 4097 {
            assert!(matches!(
                sources,
                Err(nacre_codec::Error::LengthLimit {
                    length: 4097,
                    max: 4096
                })
            ));
        } else {
            problem.sources = sources?;
            let result = stage_candidate(tokenizer, &problem);
            if count == 0 {
                assert!(matches!(
                    result,
                    Err(nacre_exam::Error::Invalid("problem sources"))
                ));
            } else {
                result?;
            }
        }
    }

    for count in [0, 1, 2, 31, 32, 33] {
        let alternatives =
            SortedSet::<List<u32, 63>, 32>::new((0..count).map(|id| list(vec![id])).collect());
        if count == 33 {
            assert!(matches!(
                alternatives,
                Err(nacre_codec::Error::LengthLimit {
                    length: 33,
                    max: 32
                })
            ));
        } else {
            let guard = Guard {
                check: Check::Exact(alternatives?),
                ..exact(3, 1, vec![A])
            };
            assert_stage(
                tokenizer,
                21,
                &guard,
                (count == 0).then_some("empty exact answer set"),
            );
        }
    }
    for count in [0, 1, 2, 62, 63, 64] {
        let candidate = List::<u32, 63>::new(vec![A; count]);
        if count == 64 {
            assert!(matches!(
                candidate,
                Err(nacre_codec::Error::LengthLimit {
                    length: 64,
                    max: 63
                })
            ));
        } else {
            let guard = Guard {
                check: Check::Exact(SortedSet::new(vec![candidate?])?),
                ..exact(3, 1, vec![A])
            };
            assert_eq!(stage_problem(tokenizer, 21, &guard).is_ok(), count > 0);
        }
    }

    for depth in 1..=5 {
        let guard = tool(&vec![1; depth], 3, &vec![6; depth - 1], false);
        assert_stage(
            tokenizer,
            19,
            &guard,
            (depth > 1).then_some("tool tree shape/depth"),
        );
        let refusal = match depth {
            1 | 2 => Some("tool success depth"),
            5 => Some("tool tree shape/depth"),
            _ => None,
        };
        assert_stage(tokenizer, 20, &guard, refusal);
    }

    let letters = (b'A'..=b'Z').chain(b'a'..=b'z');
    for count in [0, 1, 2, 31, 32, 33] {
        let mut edges = letters
            .clone()
            .take(count)
            .enumerate()
            .map(|(i, letter)| call(letter, 1, 0, i32::from(i == 0), TERMINAL, vec![]))
            .collect::<Vec<_>>();
        edges.sort_by_cached_key(|edge| edge.call.encode_to_vec());
        let mut guard = tool(&[1], 3, &[], false);
        let Check::Tool(task) = &mut guard.check else {
            unreachable!()
        };
        let edges = List::<_, 32>::new(edges);
        if count == 33 {
            assert!(matches!(
                edges,
                Err(nacre_codec::Error::LengthLimit {
                    length: 33,
                    max: 32
                })
            ));
        } else {
            task.turns = list(vec![TurnNode { edges: edges? }]);
            assert_stage(
                tokenizer,
                19,
                &guard,
                (count == 0).then_some("tool edge count"),
            );
        }
    }

    for count in [0, 1, 2, 31, 32, 33] {
        let mut guard = tool(&[1, 1, 1], 3, &[6, 6], false);
        let Check::Tool(task) = &mut guard.check else {
            unreachable!()
        };
        let mut nodes = task.turns.clone().into_inner();
        if count <= 2 {
            nodes.truncate(count);
        } else {
            let mut edges = nodes[0].edges.clone().into_inner();
            for letter in letters
                .clone()
                .filter(|l| !matches!(l, b'C'..=b'E'))
                .take(count - 3)
            {
                edges.push(call(letter, 1, 0, 1, nodes.len() as u8, reply(6)));
                nodes.push(TurnNode {
                    edges: list(vec![call(b'X', 1, 1, -1, TERMINAL, vec![])]),
                });
            }
            edges.sort_by_cached_key(|edge| edge.call.encode_to_vec());
            nodes[0].edges = list(edges);
        }
        let nodes = List::<_, 32>::new(nodes);
        if count == 33 {
            assert!(matches!(
                nodes,
                Err(nacre_codec::Error::LengthLimit {
                    length: 33,
                    max: 32
                })
            ));
        } else {
            task.turns = nodes?;
            let refusal = match count {
                0 => Some("tool turn count"),
                1 | 2 => Some("tool child index"),
                _ => None,
            };
            assert_stage(tokenizer, 20, &guard, refusal);
        }
    }
    for count in [0, 1, 2, 15, 16, 17] {
        let fields = (b'a'..)
            .take(count)
            .map(|letter| Field {
                key: BoundedString::new(char::from(letter).to_string()).unwrap(),
                value: Value::String(BoundedString::new(String::new()).unwrap()),
            })
            .collect::<Vec<_>>();
        let rendered = fields
            .iter()
            .map(|field| format!("\"{}\":\"\"", field.key.as_str()))
            .collect::<Vec<_>>()
            .join(",");
        let object = List::<_, 16>::new(fields);
        if count == 17 {
            assert!(matches!(
                object,
                Err(nacre_codec::Error::LengthLimit {
                    length: 17,
                    max: 16
                })
            ));
        } else {
            let mut ids = tokenizer.encode(&format!("{{{rendered}}}"))?;
            ids.push(USER);
            let guard = Guard {
                check: Check::Target(Target {
                    object: object?,
                    reference: Reference { output: list(ids) },
                }),
                ..exact(3, 1, vec![A])
            };
            assert_stage(tokenizer, 18, &guard, None);
            assert!(replay(tokenizer, 18, &guard, &successful_turns(&guard)).passed());
        }
    }
    for count in [0, 1, 2, 31, 32, 33] {
        let name = BoundedString::<32>::new("C".repeat(count));
        if count == 33 {
            assert!(matches!(
                name,
                Err(nacre_codec::Error::LengthLimit {
                    length: 33,
                    max: 32
                })
            ));
        } else {
            let guard = tool(&[count], 3, &[], false);
            assert_eq!(stage_problem(tokenizer, 19, &guard).is_ok(), count > 0);
        }
    }
    for count in [0, 1, 127, 128, 129] {
        let text = "x".repeat(count);
        let value = BoundedString::<128>::new(text.clone());
        if count == 129 {
            assert!(matches!(
                value,
                Err(nacre_codec::Error::LengthLimit {
                    length: 129,
                    max: 128
                })
            ));
        } else {
            let mut output = tokenizer.encode(&format!(r#"{{"x":"{text}"}}"#))?;
            output.push(END_OF_TEXT);
            let guard = Guard {
                check: Check::Target(Target {
                    object: list(vec![Field {
                        key: BoundedString::new("x".into())?,
                        value: Value::String(value?),
                    }]),
                    reference: Reference {
                        output: list(output),
                    },
                }),
                ..exact(3, 1, vec![A])
            };
            assert_stage(tokenizer, 18, &guard, None);
        }
    }

    let mut guard = tool(&[1, 1, 1], 3, &[6, 6], true);
    let mut turns = successful_turns(&guard);
    let Check::Tool(task) = &mut guard.check else {
        unreachable!()
    };
    let mut nodes = task.turns.clone().into_inner();
    let failure = nodes[2]
        .edges
        .as_slice()
        .iter()
        .find(|edge| edge.call.name.as_str() == "Z")
        .unwrap();
    turns[2] = failure.reference.output.as_slice().to_vec();
    let failed = replay(tokenizer, 20, &guard, &turns);
    assert_eq!(failed.failure, Some(GenerationFailure::Goal));
    assert_eq!(failed.tools, vec![successful_check(); 3]);
    turns[2].pop();
    assert_eq!(
        replay(tokenizer, 20, &guard, &turns).failure,
        Some(GenerationFailure::MissingStop)
    );
    turns[2].push(USER);
    assert_eq!(
        replay(tokenizer, 20, &guard, &turns).failure,
        Some(GenerationFailure::WrongStop)
    );
    let Check::Tool(task) = &mut guard.check else {
        unreachable!()
    };
    let mut edges = nodes[0].edges.clone().into_inner();
    let mut broken = edges[0].reply.clone().into_inner();
    *broken.last_mut().unwrap() = A;
    edges[0].reply = list(broken);
    nodes[0].edges = list(edges);
    task.turns = list(nodes);
    assert_stage(tokenizer, 20, &guard, Some("guard response framing"));
    Ok(())
}
