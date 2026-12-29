mod support;

// Order scoring admits buffers through live heap accounting, which refuses
// with a typed measurement error without the counting global allocator.
#[global_allocator]
static ALLOCATOR: nacre_host::alloc::CountingAllocator = nacre_host::alloc::CountingAllocator;

use std::{cell::Cell, collections::BTreeMap, num::NonZeroUsize, sync::Arc};

use nacre_bench::{
    Result,
    scoring::backend::{ChoiceInput, ChoiceJobs, graded_choice_inputs},
};
use nacre_codec::{BoundedString, Decode, Encode, Hash, List};
use nacre_exam::{
    Action, Body, Bucket, Catalog, CatalogPins, Cell as StateCell, Choice, Graded, Node, ObjectKey,
    ObjectKind, Pool, Problem, QUOTAS, Scenario, ScenarioOutput, Shard, State, Suites,
};
use nacre_model::Config;
#[cfg(not(debug_assertions))]
use nacre_order::node::{
    CheckedScoreRules, CheckedScoring, ScoreAllowance, ScoreExecution, ScoreFamilies, ScoreSide,
};
use nacre_scorer::{
    ChoiceJob, Choices, Error, F, GroupProjector, MAX_INPUT_IDS, MAX_JOBS, ProjectionOutput,
    ProjectionWeights, Projector, QuantizedWeights, Scorer, ScorerDefinitions, T, V,
    allowance::{
        Amounts, Cancellation, Cause, Meter, Placement,
        ResourceKind::{self, *},
    },
    nonlinear::softmax,
    rn, validate_choice_batch,
    weights::SnapshotBinding,
};
use nacre_store::{Manifest, Patch, Point, Release, Store, zero_hash};
use nacre_text::Tokenizer;

const HEAD: &str = "lm_head.weight";
const VERSION: ScorerDefinitions = ScorerDefinitions::FILES_3_4_4;
const PLACEMENT: Placement = Placement::Simulated { worker: 0 };
const MISS: Error = Error::Projection("injected final choice projection failure");
const ARITHMETIC: Error = Error::Domain("injected unsupported choice arithmetic");
const TERMINAL: u8 = 255;

fn list<T, const MAX: usize>(words: Vec<T>) -> List<T, MAX> {
    List::new(words).unwrap()
}

fn nonzero(n: usize) -> NonZeroUsize {
    NonZeroUsize::new(n).unwrap()
}

fn manifest(store: &Store, patched: bool) -> Result<Manifest> {
    let config = Config::nacre_tiny();
    let width = config.h;
    let manifest = Manifest::build(config, |spec, geometry, chunk| {
        let n = geometry.chunk_elements(chunk)?;
        if chunk != 0 {
            return zero_hash(n);
        }
        let sparse: &[(usize, f32)] = match spec.name.as_str() {
            "layers.0.input_layernorm.weight"
            | "layers.0.self_attn.q_proj.weight"
            | "layers.0.self_attn.k_proj.weight"
            | "layers.0.self_attn.v_proj.weight"
            | "layers.0.self_attn.o_norm.weight"
            | "layers.0.self_attn.o_proj.weight" => &[(0, 1.0)],
            "layers.0.self_attn.q_conv1d.weight"
            | "layers.0.self_attn.k_conv1d.weight"
            | "layers.0.self_attn.v_conv1d.weight" => &[(2, 1.0), (3, 2.0)],
            HEAD | "embed_tokens.weight" | "norm.weight" => &[],
            _ => return zero_hash(n),
        };
        let mut bytes = vec![0; n * 4];
        if !sparse.is_empty() {
            for &(i, value) in sparse {
                bytes.as_chunks_mut::<4>().0[i] = value.to_le_bytes();
            }
            return store.put_field(&bytes);
        }
        for (i, word) in bytes
            .as_chunks_mut::<4>()
            .0
            .iter_mut()
            .take(4 * width)
            .enumerate()
        {
            let value: f32 = match (spec.name.as_str(), i / width) {
                ("embed_tokens.weight", 1) => 1.0,
                ("embed_tokens.weight", 3) => -1.0,
                ("norm.weight", _) => 16.0,
                (HEAD, 0) if patched => 0.0,
                (HEAD, 0) => 8.0,
                (HEAD, 2) => -8.0,
                _ => 0.0,
            };
            word.copy_from_slice(&value.to_le_bytes());
        }
        store.put_field(&bytes)
    })?;
    store.put_manifest(&manifest)?;
    Ok(manifest)
}

fn reopen(store: &Store, manifest: &Manifest) -> Result<Arc<QuantizedWeights>> {
    let opened = store.read_manifest(manifest.model_hash())?;
    Ok(Arc::new(QuantizedWeights::from_store_with_definitions(
        store, &opened, VERSION,
    )?))
}

fn patch(
    store: &Store,
    before: &Manifest,
    after: &Manifest,
    weights: &QuantizedWeights,
) -> Result<Arc<QuantizedWeights>> {
    let release = |manifest: &Manifest| {
        Release::new(
            4,
            0,
            [7; 32],
            Point {
                height: 7,
                model: manifest.model_hash(),
            },
        )
    };
    let pair = (release(before)?, release(after)?);
    let patch = Patch::build(pair.0, pair.1, before, after.clone())?;
    let verified = patch.verify(before, |a, b| {
        assert_eq!((*a, *b), pair);
        Ok(())
    })?;
    Ok(Arc::new(weights.requantize(store, &verified)?))
}

fn step(token: u32, next: u8, change: Option<(i32, i32)>, reply: Vec<u32>) -> Choice {
    let (require, assign) = change.map_or((vec![], vec![]), |(from, to)| {
        (
            vec![StateCell {
                index: 0,
                value: from,
            }],
            vec![StateCell {
                index: 0,
                value: to,
            }],
        )
    });
    Choice {
        token,
        action: Action {
            require: list(require),
            assign: list(assign),
            forbidden: false,
        },
        next,
        reply: list(reply),
    }
}

fn scenario(tag: &str, prefix: Vec<u32>, goal: i32, nodes: Vec<Node>) -> Scenario {
    Scenario {
        language: BoundedString::new(tag.to_owned()).unwrap(),
        prompt: list(prefix),
        state: State {
            initial: list(vec![0, 7]),
            goal: list(vec![goal, 7]),
            protected: 2,
        },
        unknown: None,
        nodes: list(nodes),
    }
}

fn leaf(tag: &str, prefix: Vec<u32>, tokens: &[u32], champion: u32) -> Scenario {
    scenario(
        tag,
        prefix,
        1,
        vec![Node {
            options: list(
                tokens
                    .iter()
                    .map(|&token| {
                        step(
                            token,
                            TERMINAL,
                            (token == champion).then_some((0, 1)),
                            vec![],
                        )
                    })
                    .collect(),
            ),
        }],
    )
}

fn chain(depth: usize, prefix: Vec<u32>) -> Scenario {
    let nodes = (0..depth)
        .map(|from| {
            let next = if from + 1 == depth {
                TERMINAL
            } else {
                (from + 1) as u8
            };
            Node {
                options: list(vec![
                    step(2, TERMINAL, None, vec![]),
                    step(0, next, Some((from as i32, from as i32 + 1)), vec![]),
                ]),
            }
        })
        .collect();
    scenario("en", prefix, depth as i32, nodes)
}

fn recovery(prefix: Vec<u32>) -> Scenario {
    let terminus = leaf("en", vec![1], &[4, 3], 3).nodes.as_slice()[0].clone();
    scenario(
        "en",
        prefix,
        1,
        vec![
            Node {
                options: list(vec![
                    step(2, 2, None, vec![1]),
                    step(0, 1, None, vec![3]),
                    step(4, TERMINAL, None, vec![]),
                ]),
            },
            terminus.clone(),
            terminus,
        ],
    )
}

fn panel() -> Vec<(u8, Graded)> {
    let scenario_counts = [1, 2, 2, 3, 2, 2, 2, 4, 1, 2];
    let mut panel = Vec::new();
    for (i, count) in scenario_counts.into_iter().enumerate() {
        let kind = (i + 7) as u8;
        for ordinal in 0..QUOTAS[usize::from(kind)] {
            let prompt = [vec![1], vec![7, 3], vec![1, 7, 1]][ordinal as usize % 3].clone();
            let scenarios = (0..count)
                .map(|s| {
                    let tag = if kind == 14 {
                        ["de", "en", "es", "fr"][s]
                    } else {
                        "en"
                    };
                    if kind == 7 {
                        return chain(3 + ordinal as usize % 2, prompt.clone());
                    }
                    if kind == 9 && s == 1 {
                        return recovery(prompt.clone());
                    }
                    let mut options = vec![2, 0];
                    if ordinal % 2 == 0 {
                        options.push(V as u32 - 1);
                    }
                    if s % 2 == 1 || ordinal % 2 == 1 {
                        options.reverse();
                    }
                    let answer = match kind {
                        9 | 10 if s < 2 => 0,
                        10 => 2,
                        16 if s == 0 => 0,
                        16 => 2,
                        _ => [0, 2][(s + ordinal as usize) % 2],
                    };
                    let mut leaf = leaf(tag, prompt.clone(), &options, answer);
                    if kind == 16 {
                        leaf.unknown = Some(2);
                    }
                    leaf
                })
                .collect();
            panel.push((
                kind,
                Graded {
                    scenarios: list(scenarios),
                },
            ));
        }
    }
    assert_eq!(panel.len(), 512);
    panel
}

/// Keep the scenario/node coordinate even when the caller reshuffles jobs.
#[derive(Debug)]
struct Input {
    row: usize,
    scenario: usize,
    node: usize,
    prefix: Vec<u32>,
    alternatives: Vec<u32>,
}

impl Input {
    fn job(&self) -> ChoiceJob<'_> {
        ChoiceJob {
            prefix: &self.prefix,
            alternatives: &self.alternatives,
        }
    }
}

fn inputs(panel: &[(u8, Graded)]) -> Vec<Input> {
    fn walk(
        s: &Scenario,
        rows: &mut Vec<Input>,
        row: usize,
        scenario: usize,
        node: usize,
        prefix: Vec<u32>,
    ) {
        let options = s.nodes.as_slice()[node].options.as_slice();
        let alternatives = options.iter().map(|o| o.token).collect();
        rows.push(Input {
            row,
            scenario,
            node,
            prefix: prefix.clone(),
            alternatives,
        });
        for option in options.iter().filter(|o| o.next != TERMINAL) {
            let mut child = prefix.clone();
            child.push(option.token);
            child.extend_from_slice(option.reply.as_slice());
            walk(s, rows, row, scenario, option.next as usize, child);
        }
    }
    let mut rows = Vec::new();
    for (r, (_, graded)) in panel.iter().enumerate() {
        let start = rows.len();
        for (s, scenario) in graded.scenarios.as_slice().iter().enumerate() {
            walk(
                scenario,
                &mut rows,
                r,
                s,
                0,
                scenario.prompt.as_slice().to_vec(),
            );
        }
        assert!(
            rows[start..]
                .iter()
                .map(|node| node.prefix.len())
                .sum::<usize>()
                <= 256
        );
    }
    rows
}

/// Derive restricted logits and masses from a fresh serial session for every
/// node, projecting each alternative directly for the oracle.
fn serial(weights: Arc<QuantizedWeights>, inputs: &[Input]) -> Result<Vec<Choices>> {
    let scorer = Scorer::with_shared_quantized(Arc::clone(&weights), GroupProjector);
    inputs
        .iter()
        .map(|input| {
            let mut session = scorer.session()?;
            let mut hidden = vec![];
            for &id in &input.prefix {
                hidden = session.push_hidden(id)?;
            }
            let logits = input
                .alternatives
                .iter()
                .map(|&id| {
                    let row = weights.row(HEAD, id as usize)?;
                    Ok(GroupProjector.project(row, &hidden)?.values[0])
                })
                .collect::<nacre_scorer::Result<Vec<_>>>()?;
            let masses = softmax(&logits)?;
            Ok(Choices {
                logits,
                masses: masses.masses().to_vec(),
                sum: masses.sum(),
            })
        })
        .collect()
}

fn forced(ids: &[u32], logits: &[i32]) -> usize {
    (0..ids.len())
        .min_by_key(|&i| (std::cmp::Reverse(logits[i]), ids[i]))
        .unwrap()
}

fn reduce(
    scenario: &Scenario,
    index: usize,
    answers: &[(usize, &Choices)],
    state: &[i32],
    postorder: &mut Vec<(usize, ScenarioOutput)>,
) -> ScenarioOutput {
    let answer = answers.iter().find(|row| row.0 == index).unwrap().1;
    let options = scenario.nodes.as_slice()[index].options.as_slice();
    let ids = options.iter().map(|o| o.token).collect::<Vec<_>>();
    let best = forced(&ids, &answer.logits);
    let values = options
        .iter()
        .map(|o| {
            let Some(next) = o.action.apply(&scenario.state, state).unwrap() else {
                return (0, 0);
            };
            if o.next == TERMINAL {
                let success = F * u64::from(next == scenario.state.goal.as_slice());
                return (success, success);
            }
            let child = reduce(scenario, o.next as usize, answers, &next, postorder);
            (child.root, child.forced)
        })
        .collect::<Vec<_>>();
    let weighted: i128 = answer
        .masses
        .iter()
        .zip(values.iter())
        .map(|(&mass, &(value, _))| i128::from(mass) * i128::from(value))
        .sum();
    let node = ScenarioOutput {
        language: scenario.language.as_str().to_owned(),
        root: rn(weighted, u128::from(answer.sum)).unwrap() as u64,
        forced: values[best].1,
        probability: rn(
            i128::from(F) * i128::from(answer.masses[best]),
            u128::from(answer.sum),
        )
        .unwrap() as u64,
        coverage: F * u64::from(Some(ids[best]) != scenario.unknown),
    };
    postorder.push((index, node.clone()));
    node
}

#[derive(Debug, PartialEq, Eq)]
struct Grade {
    scenarios: Vec<ScenarioOutput>,
    nodes: Vec<Vec<(usize, ScenarioOutput)>>,
    value: u64,
    checks: Vec<u64>,
}

fn grades(panel: &[(u8, Graded)], inputs: &[Input], answers: &[Choices]) -> Vec<Grade> {
    let mut offset = 0;
    let grades = panel
        .iter()
        .enumerate()
        .map(|(row, (kind, graded))| {
            let mut nodes = Vec::new();
            let scenarios: Vec<_> = graded
                .scenarios
                .as_slice()
                .iter()
                .enumerate()
                .map(|(s, scenario)| {
                    let end = offset + scenario.nodes.as_slice().len();
                    let answers: Vec<_> = inputs[offset..end]
                        .iter()
                        .zip(&answers[offset..end])
                        .map(|(input, answer)| {
                            assert_eq!((input.row, input.scenario), (row, s));
                            (input.node, answer)
                        })
                        .collect();
                    offset = end;
                    let mut postorder = Vec::new();
                    let root = reduce(
                        scenario,
                        0,
                        &answers,
                        scenario.state.initial.as_slice(),
                        &mut postorder,
                    );
                    assert_eq!(postorder.len(), scenario.nodes.as_slice().len());
                    assert_eq!(postorder.last().map(|(node, _)| *node), Some(0));
                    nodes.push(postorder);
                    root
                })
                .collect();
            let first = &scenarios[0];
            let value = if *kind == 15 {
                F - rn(
                    (i128::from(first.probability) - i128::from(first.forced)).pow(2),
                    u128::from(F),
                )
                .unwrap() as u64
            } else {
                rn(
                    scenarios.iter().map(|s| i128::from(s.root)).sum(),
                    scenarios.len() as u128,
                )
                .unwrap() as u64
            };
            let checks = match kind {
                9 => vec![first.root],
                15 => vec![first.forced],
                16 => vec![first.coverage, first.forced],
                _ => vec![],
            };
            Grade {
                scenarios,
                nodes,
                value,
                checks,
            }
        })
        .collect();
    assert_eq!(offset, inputs.len());
    grades
}

fn ample() -> Amounts {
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

struct Probe<'a> {
    binding: SnapshotBinding,
    heads: &'a Cell<usize>,
    completions: &'a Cell<usize>,
    final_head: usize,
    fault: Option<Error>,
    cancel: Option<Cancellation>,
}

impl Projector for Probe<'_> {
    fn scoring_binding(&self) -> Option<(SnapshotBinding, Placement)> {
        Some((self.binding.clone(), PLACEMENT))
    }

    fn complete_attempt(&self) -> nacre_scorer::Result<()> {
        self.completions.set(self.completions.get() + 1);
        Ok(())
    }

    fn project(
        &self,
        weights: ProjectionWeights<'_>,
        row: &[i32],
    ) -> nacre_scorer::Result<ProjectionOutput> {
        if weights.name == HEAD {
            self.heads.set(self.heads.get() + 1);
            if self.heads.get() == self.final_head {
                if let Some(cancel) = &self.cancel {
                    cancel.cancel();
                }
                if let Some(fault) = &self.fault {
                    return Err(fault.clone());
                }
            }
        }
        GroupProjector.project(weights, row)
    }
}

fn unhex(raw: &str) -> Vec<u8> {
    raw.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|digits| u8::from_str_radix(std::str::from_utf8(digits).unwrap(), 16).unwrap())
        .collect()
}

fn put_wire<T: Encode>(
    records: &mut BTreeMap<ObjectKey, Vec<u8>>,
    kind: ObjectKind,
    value: &T,
) -> Hash {
    let wire = value.encode_to_vec();
    let key = ObjectKey::from_wire(kind, &wire);
    records.insert(key, wire);
    key.id
}

fn roster(records: &mut BTreeMap<ObjectKey, Vec<u8>>, mut buckets: Vec<Bucket>) -> CatalogPins {
    let suites = put_wire(
        records,
        ObjectKind::Suites,
        &Suites {
            buckets: list(buckets.split_off(7)),
        },
    );
    let pool = put_wire(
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

fn quota_limits(tokenizer: &Tokenizer) {
    for kind in 7..=16 {
        for delta in [-1, 0, 1] {
            let mut records = BTreeMap::new();
            let buckets = QUOTAS
                .iter()
                .enumerate()
                .map(|(i, &count)| Bucket {
                    kind: i as u8,
                    count: count
                        .checked_add_signed(if i == kind { delta } else { 0 })
                        .unwrap(),
                    shards: list(vec![[i as u8; 32]]),
                })
                .collect();
            let pins = roster(&mut records, buckets);
            let result = Catalog::stage(pins, tokenizer, &mut |key, _| {
                Ok(records.get(&key).cloned())
            });
            match delta {
                -1 => assert!(matches!(
                    result,
                    Err(nacre_exam::Error::Invalid("bucket kind/count"))
                )),
                0 | 1 => assert!(matches!(
                    result,
                    Err(nacre_exam::Error::Missing(ObjectKey {
                        kind: ObjectKind::Shard,
                        ..
                    }))
                )),
                _ => unreachable!(),
            }
        }
    }
}

struct StagedPanel {
    records: BTreeMap<ObjectKey, Vec<u8>>,
    catalog: Catalog,
    #[cfg(not(debug_assertions))]
    rules: CheckedScoreRules,
}

const SEED: Hash = [55; 32];

fn staged_panel(tokenizer: &Tokenizer, panel: &[(u8, Graded)]) -> Result<StagedPanel> {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/traces/00-genesis.json");
    let trace: serde_json::Value = serde_json::from_slice(&std::fs::read(path)?)?;
    let kinds = [
        ObjectKind::Pool,
        ObjectKind::Suites,
        ObjectKind::Shard,
        ObjectKind::Problem,
        ObjectKind::Source,
        ObjectKind::Document,
        ObjectKind::Blob,
    ];
    #[cfg(not(debug_assertions))]
    let rule_inputs = |name| {
        let object = trace["objects"]
            .as_array()
            .unwrap()
            .iter()
            .find(|object| object["type"] == name)
            .unwrap();
        unhex(object["nbe"].as_str().unwrap())
    };
    let mut records = BTreeMap::new();
    for object in trace["objects"].as_array().unwrap() {
        let Some(kind) = kinds.into_iter().find(|kind| object["type"] == kind.name()) else {
            continue;
        };
        let wire = unhex(object["nbe"].as_str().unwrap());
        let key = ObjectKey::from_wire(kind, &wire);
        assert!(records.insert(key, wire).is_none());
    }
    let root = |kind, name: &str| {
        ObjectKey::new(
            kind,
            unhex(trace[name].as_str().unwrap()).try_into().unwrap(),
        )
    };
    let pool = Pool::decode_exact(&records[&root(ObjectKind::Pool, "pool")])?;
    let suites = Suites::decode_exact(&records[&root(ObjectKind::Suites, "guards")])?;
    let mut buckets = pool.loss.into_inner();
    buckets.extend(suites.buckets.into_inner());
    for bucket in &mut buckets[7..=16] {
        let variants: Vec<_> = panel
            .iter()
            .filter(|(kind, _)| *kind == bucket.kind)
            .map(|(_, graded)| graded)
            .collect();
        let quota = QUOTAS[bucket.kind as usize] as usize;
        assert_eq!(quota, variants.len());
        let mut shard_ids = Vec::new();
        let mut ordinal = 0;
        for &id in bucket.shards.as_slice() {
            let mut shard = Shard::decode_exact(&records[&ObjectKey::new(ObjectKind::Shard, id)])?;
            let mut entries = shard.entries.into_inner();
            for entry in &mut entries {
                let key = ObjectKey::new(ObjectKind::Problem, entry.problem);
                let mut problem = Problem::decode_exact(&records[&key])?;
                problem.body = Body::Graded(variants[ordinal % variants.len()].clone());
                entry.problem = put_wire(&mut records, ObjectKind::Problem, &problem);
                ordinal += 1;
            }
            shard.entries = list(entries);
            shard_ids.push(put_wire(&mut records, ObjectKind::Shard, &shard));
        }
        bucket.shards = list(shard_ids);
    }
    let pins = roster(&mut records, buckets);
    let mut source = |key, _| Ok(records.get(&key).cloned());
    let catalog = Catalog::stage(pins, tokenizer, &mut source)?;
    #[cfg(not(debug_assertions))]
    let rules = {
        let mut rules = nacre_rules::RuleSet::decode_exact(&rule_inputs("RuleSet"))?;
        let formats = nacre_rules::Formats::decode_exact(&rule_inputs("Formats"))?;
        rules.pool = pins.pool;
        rules.guards = pins.suites;
        CheckedScoreRules::check(rules.hash(), &rules, &formats)?
    };
    Ok(StagedPanel {
        records,
        catalog,
        #[cfg(not(debug_assertions))]
        rules,
    })
}

impl StagedPanel {
    fn graded_draw(&self) -> Result<Vec<(u8, Graded)>> {
        let draw = self.catalog.draw(SEED)?;
        assert_eq!(draw.items().len(), nacre_exam::DRAW_ROWS);
        let mut source = |key, _| Ok(self.records.get(&key).cloned());
        let mut panel = Vec::new();
        for item in draw
            .items()
            .iter()
            .filter(|item| (7..=16).contains(&item.row.kind))
        {
            let kind = item.row.kind;
            let problem = self.catalog.load_problem(kind, item.ordinal, &mut source)?;
            let Body::Graded(graded) = problem.body else {
                panic!("non-graded draw item")
            };
            panel.push((kind, graded));
        }
        assert_eq!(panel.len(), 512);
        Ok(panel)
    }

    #[cfg(not(debug_assertions))]
    fn checked_columns<P: Projector>(
        self,
        fixture: &Fixture,
        tokenizer: &Tokenizer,
        placement: Placement,
        limits: Amounts,
        prepare: impl Fn(&QuantizedWeights, &Meter) -> nacre_scorer::Result<P> + Sync,
    ) -> Result<()> {
        use nacre_exam::{ExamHistory, ExamTrial, ItemDiagnostics};
        use nacre_store::PinnedVersion;

        let store = Store::open(fixture._temp.path())?;
        let block = [55; 32];
        let release = |side: usize| {
            Release::new(
                4,
                0,
                block,
                Point {
                    height: 0,
                    model: fixture.versions[side].model_hash(),
                },
            )
        };
        let release = [release(0)?, release(1)?];
        let pin = |i: usize| -> nacre_store::Result<PinnedVersion> {
            store.pin(&release[i], |r| {
                assert_eq!(*r, release[i]);
                Ok(())
            })
        };
        let pins = [pin(0)?, pin(1)?];
        let draw_id = self.catalog.draw(SEED)?.hash();
        let mut history = ExamHistory::new(self.catalog);
        let mut source = |key, _| Ok(self.records.get(&key).cloned());
        let view = history.record_view(
            ExamTrial {
                anchor: block,
                start: 1,
                trial: 1,
                draw_height: 4,
            },
            &[],
            |_| Ok(None),
        )?;
        let draw = view.draw(SEED)?;
        assert_eq!(draw.hash(), draw_id);
        let endpoint =
            CheckedScoring::load(view, SEED, &mut source, [&pins[0], &pins[1]], self.rules)?;
        let execution = ScoreExecution {
            placement,
            families: ScoreFamilies {
                loss: false,
                choices: true,
                guards: false,
            },
            cpu_replay: false,
            workers: Some(nonzero(1)),
            slab_rows: Some(nonzero(16)),
        };
        for (i, side) in [ScoreSide::Baseline, ScoreSide::Child]
            .into_iter()
            .enumerate()
        {
            let allowance = ScoreAllowance::new(limits, Cancellation::default());
            let definitions = endpoint.binding(side).definitions;
            assert_eq!(definitions, ScorerDefinitions::CURRENT);
            let reference = QuantizedWeights::from_store_with_definitions(
                &store,
                pins[i].manifest(),
                definitions,
            )?;
            let reference = serial(Arc::new(reference), &fixture.inputs)?;
            let checked =
                endpoint.score_column(side, Some(tokenizer), execution, &allowance, |input| {
                    assert_eq!(input.endpoint.side, side);
                    assert_eq!(input.weights.model_hash(), release[i].point.model);
                    assert_eq!(input.families, execution.families);
                    Ok(input.bind(prepare(input.weights, input.meter)?))
                });
            let column = checked
                .result
                .inspect_err(|_| eprintln!("{:?}", checked.report))?;
            assert_eq!(checked.report.attempts.len(), 1);
            assert!(checked.report.attempts[0].families.choices);
            assert_eq!(checked.report.fallbacks(), Default::default());
            assert_eq!(
                (column.draw_id(), column.model_id()),
                (draw.hash(), release[i].point.model)
            );
            if matches!(placement, Placement::Metal { .. } | Placement::Cuda { .. }) {
                let usage = allowance.usage();
                assert!(usage.completed.get(UploadBytes) > 0);
                assert!(usage.completed.get(DownloadBytes) > 0);
                assert!(usage.completed.get(Submissions) > 0);
                let cpu = ScoreAllowance::new(ample(), Cancellation::default());
                let cpu_column = endpoint
                    .score_column::<GroupProjector>(
                        side,
                        Some(tokenizer),
                        ScoreExecution {
                            placement: Placement::Cpu,
                            ..execution
                        },
                        &cpu,
                        |_| unreachable!("CPU column does not prepare a device projector"),
                    )
                    .result?;
                assert_eq!(column.rows().len(), cpu_column.rows().len());
                for (native, cpu) in column.rows().zip(cpu_column.rows()) {
                    assert_eq!(
                        (
                            native.position,
                            native.value,
                            native.checks,
                            native.history,
                            native.diagnostics
                        ),
                        (
                            cpu.position,
                            cpu.value,
                            cpu.checks,
                            cpu.history,
                            cpu.diagnostics
                        ),
                        "{placement:?} {side:?} draw position {}",
                        cpu.position,
                    );
                }
            }
            let expected = grades(&fixture.panel, &fixture.inputs, &reference);
            assert_eq!(column.rows().len(), nacre_exam::DRAW_ROWS);
            let mut rows = column
                .rows()
                .filter(|row| matches!(row.diagnostics, Some(ItemDiagnostics::Graded(_))));
            for (index, grade) in expected.iter().enumerate() {
                let row = rows.next().expect("checked graded row");
                assert_eq!(row.position, index + 1000);
                assert_eq!(
                    row.value, grade.value,
                    "paid row {index}, endpoint {side:?}"
                );
                assert_eq!(row.checks, grade.checks);
                assert_eq!(
                    row.diagnostics,
                    Some(&ItemDiagnostics::Graded(grade.scenarios.clone()))
                );
            }
            assert!(rows.next().is_none());
            println!(
                "checked {placement:?} {side:?} endpoint: 512 graded rows in {} draw positions",
                column.rows().len()
            );
        }
        Ok(())
    }
}

#[cfg(not(debug_assertions))]
struct BoundCpu(SnapshotBinding);

#[cfg(not(debug_assertions))]
impl Projector for BoundCpu {
    fn scoring_binding(&self) -> Option<(SnapshotBinding, Placement)> {
        Some((self.0.clone(), PLACEMENT))
    }

    fn project(
        &self,
        weights: ProjectionWeights<'_>,
        row: &[i32],
    ) -> nacre_scorer::Result<ProjectionOutput> {
        GroupProjector.project(weights, row)
    }
}

fn limits() {
    let ids = (0..33).rev().collect::<Vec<_>>();
    for count in [1, 2, 3, 31, 32, 33] {
        let job = ChoiceJob {
            prefix: &[1],
            alternatives: &ids[..count],
        };
        let jobs = [job];
        let result = ChoiceJobs::new(&jobs, nonzero(1));
        if (2..=32).contains(&count) {
            assert!(result.is_ok());
        } else {
            assert!(
                matches!(
                    result,
                    Err(Error::InvalidInput("token IDs or sequence length"))
                ),
                "{count}: {:?}",
                job.validate()
            );
        }
    }
    let valid = ChoiceJob {
        prefix: &[1],
        alternatives: &[2, 0],
    };
    for (job, reason) in [
        (
            ChoiceJob {
                alternatives: &[1, 1],
                ..valid
            },
            "duplicate alternative",
        ),
        (
            ChoiceJob {
                alternatives: &[V as u32, 0],
                ..valid
            },
            "token IDs or sequence length",
        ),
        (
            ChoiceJob {
                prefix: &[V as u32],
                ..valid
            },
            "token IDs or sequence length",
        ),
        (
            ChoiceJob {
                prefix: &[],
                ..valid
            },
            "token IDs or sequence length",
        ),
    ] {
        assert!(
            matches!(ChoiceJobs::new(&[valid, job], nonzero(2)), Err(Error::InvalidInput(s)) if s == reason),
            "last invalid node: {:?}",
            job.validate()
        );
    }
    for id in [V as u32 - 1, V as u32, V as u32 + 1] {
        assert_eq!(
            ChoiceJob {
                alternatives: &[id, 0],
                ..valid
            }
            .validate()
            .is_ok(),
            id < V as u32
        );
        assert_eq!(
            ChoiceJob {
                prefix: &[id],
                ..valid
            }
            .validate()
            .is_ok(),
            id < V as u32
        );
    }
    let longest = vec![0; T + 1];
    let last = ChoiceJob {
        prefix: &longest[..T],
        ..valid
    };
    assert!(matches!(
        ChoiceJobs::new(&[valid, last], nonzero(2)),
        Err(Error::InvalidInput("token IDs or sequence length"))
    ));
    for size in [T - 2, T - 1, T, T + 1] {
        assert_eq!(
            ChoiceJob {
                prefix: &longest[..size],
                ..valid
            }
            .validate()
            .is_ok(),
            size < T
        );
    }
    assert!(matches!(
        ChoiceJobs::new(&[], nonzero(1)),
        Err(Error::InvalidInput("number of choice jobs"))
    ));
    for len in [MAX_JOBS - 1, MAX_JOBS, MAX_JOBS + 1] {
        let batch = vec![valid; len];
        let checked = ChoiceJobs::new(&batch, nonzero(MAX_JOBS + 1)).unwrap();
        assert_eq!(validate_choice_batch(&batch).is_ok(), len <= MAX_JOBS);
        assert_eq!(checked.slabs().map(<[_]>::len).sum::<usize>(), len);
        assert_eq!(checked.slabs().count(), len.div_ceil(MAX_JOBS));
    }
    // Keep the job limit slack and charge prefix IDs only.
    let length = T - 1;
    let full = ChoiceJob {
        prefix: &longest[..length],
        alternatives: &ids[..32],
    };
    for total in [MAX_INPUT_IDS - 1, MAX_INPUT_IDS, MAX_INPUT_IDS + 1] {
        let mut batch = vec![full; total / length];
        batch.push(ChoiceJob {
            prefix: &longest[..total % length],
            ..full
        });
        let checked = ChoiceJobs::new(&batch, nonzero(MAX_JOBS)).unwrap();
        assert_eq!(
            validate_choice_batch(&batch).is_ok(),
            total <= MAX_INPUT_IDS
        );
        assert_eq!(checked.slabs().count(), total.div_ceil(MAX_INPUT_IDS));
        for slab in checked.slabs() {
            validate_choice_batch(slab).unwrap();
        }
    }

    for depth in 0..=5 {
        let family = Graded {
            scenarios: list(vec![chain(depth, vec![1])]),
        };
        let result = graded_choice_inputs(&family);
        match depth {
            0 => assert!(matches!(
                result,
                Err(Error::InvalidInput("graded node count"))
            )),
            1..=4 => assert_eq!(result.unwrap().len(), depth),
            _ => assert!(matches!(
                result,
                Err(Error::InvalidInput("graded tree shape/depth"))
            )),
        }
    }
    for count in 0..=5 {
        let scenarios = vec![leaf("en", vec![1], &[2, 0], 0); count];
        match List::new(scenarios) {
            Ok(scenarios) if count == 0 => assert!(matches!(
                graded_choice_inputs(&Graded { scenarios }),
                Err(Error::InvalidInput("graded scenario count"))
            )),
            Ok(scenarios) => assert_eq!(
                graded_choice_inputs(&Graded { scenarios }).unwrap().len(),
                count
            ),
            Err(error) => {
                assert_eq!(count, 5);
                assert!(
                    matches!(error, nacre_codec::Error::LengthLimit { .. }),
                    "{error:?}"
                );
            }
        }
    }
    for count in 1..=33 {
        let root = Node {
            options: list(
                (0..count.min(32))
                    .map(|n| {
                        let child = if n == 0 { TERMINAL } else { n as u8 };
                        step(n as u32, child, Some((0, 1)), vec![])
                    })
                    .chain((count == 1).then(|| step(1, TERMINAL, None, vec![])))
                    .collect(),
            ),
        };
        let mut nodes = vec![root];
        nodes.extend(
            (1..count).map(|_| leaf("en", vec![1], &[2, 0], 0).nodes.as_slice()[0].clone()),
        );
        match List::new(nodes) {
            Ok(nodes) => {
                let mut tree = leaf("en", vec![1], &[2, 0], 0);
                tree.nodes = nodes;
                let inputs = graded_choice_inputs(&Graded {
                    scenarios: list(vec![tree]),
                })
                .unwrap();
                assert_eq!(inputs.len(), count);
            }
            Err(error) => {
                assert_eq!(count, 33);
                assert!(
                    matches!(error, nacre_codec::Error::LengthLimit { .. }),
                    "{error:?}"
                );
            }
        }
    }
    for count in 0..=33 {
        let cells = List::<i32, 32>::new(vec![0; count]);
        if count > 32 {
            assert!(matches!(cells, Err(nacre_codec::Error::LengthLimit { .. })));
            continue;
        }
        let cells = cells.unwrap();
        let state = State {
            initial: cells.clone(),
            goal: cells,
            protected: 0,
        };
        let action = step(0, TERMINAL, Some((0, 1)), vec![]).action;
        let result = action.apply(&state, state.initial.as_slice());
        if count == 0 {
            assert!(matches!(
                result,
                Err(nacre_exam::Error::Invalid("state cell count"))
            ));
        } else {
            assert_eq!(result.unwrap().unwrap().len(), count);
        }
    }
    for sum in [255, 256, 257] {
        // Root length 2, child length sum-2. The last prefix is
        // individually valid in 03 in all three cases.
        let mut tree = chain(2, vec![1, 3]);
        let mut nodes = tree.nodes.into_inner();
        let mut root = nodes[0].options.clone().into_inner();
        root[1].reply = list(vec![1; sum - 5]);
        nodes[0].options = list(root);
        tree.nodes = list(nodes);
        let result = graded_choice_inputs(&Graded {
            scenarios: list(vec![tree]),
        });
        if sum <= 256 {
            assert_eq!(
                result
                    .unwrap()
                    .iter()
                    .map(|input| input.job().prefix.len())
                    .sum::<usize>(),
                sum
            );
        } else {
            assert!(matches!(
                result,
                Err(Error::InvalidInput("graded aggregate prefix IDs"))
            ));
        }
    }
    assert_eq!(rn(1, 2).unwrap(), 0);
    assert_eq!(rn(3, 2).unwrap(), 2);
    assert_eq!(rn(5, 2).unwrap(), 2);
    assert_eq!(rn(7, 2).unwrap(), 4);
}

fn planned_panel(panel: &[(u8, Graded)], oracle: &[Input]) -> Vec<ChoiceInput> {
    let mut planned = Vec::new();
    for (_, graded) in panel {
        for node in graded_choice_inputs(graded).unwrap() {
            let input = &oracle[planned.len()];
            assert_eq!(
                (node.scenario, node.node, node.job()),
                (input.scenario, input.node, input.job())
            );
            planned.push(node);
        }
    }
    assert_eq!(planned.len(), oracle.len());
    planned
}

fn compare_nodes(inputs: &[Input], actual: &[Choices], expected: &[Choices]) {
    assert_eq!(actual.len(), expected.len());
    for (i, ((a, e), input)) in actual.iter().zip(expected).zip(inputs).enumerate() {
        assert_eq!(
            a, e,
            "node {i} (row {}, scenario {}, node {})",
            input.row, input.scenario, input.node
        );
        let best = forced(&input.alternatives, &a.logits);
        assert_eq!(Some(&a.logits[best]), a.logits.iter().max());
        for (j, &logit) in a.logits.iter().enumerate() {
            if logit == a.logits[best] {
                assert!(input.alternatives[best] <= input.alternatives[j]);
            }
        }
    }
}

fn probe_check(
    jobs: &[ChoiceJob<'_>],
    weights: Arc<QuantizedWeights>,
    expected: &[Choices],
    stale: SnapshotBinding,
) -> Result<()> {
    let checked = ChoiceJobs::new(jobs, nonzero(2))?;
    let heads = Cell::new(0);
    let completions = Cell::new(0);
    let cancellation = Cancellation::default();
    let run = |last, fault, cancel, replay, binding: SnapshotBinding, meter: &Meter| {
        heads.set(0);
        completions.set(0);
        checked.score_with_projector(
            Arc::clone(&weights),
            PLACEMENT,
            meter,
            |_, _| {
                Ok(Probe {
                    binding,
                    heads: &heads,
                    completions: &completions,
                    final_head: last,
                    fault,
                    cancel,
                })
            },
            replay,
        )
    };
    let work: u128 = jobs.iter().map(|job| job.prefix.len() as u128).sum();
    let meter = Meter::new(ample(), Cancellation::default());
    let bound = weights.binding();
    let error = run(jobs.len(), Some(MISS), None, false, bound.clone(), &meter)
        .err()
        .unwrap();
    assert_eq!(error, MISS);
    assert_eq!((heads.get(), completions.get()), (jobs.len(), 1));
    let usage = meter.usage();
    let final_work = jobs.last().unwrap().prefix.len() as u128;
    assert_eq!(usage.attempted.get(Work), work);
    assert_eq!(usage.failed.get(Work), final_work);
    assert_eq!(usage.completed.get(Work), work - final_work);
    assert_eq!(usage.held, Amounts::default());
    assert_eq!(usage.live, Amounts::default());

    for limit in [2 * work - 1, 2 * work, 2 * work + 1] {
        let meter = Meter::new(ample().with(Work, limit), Cancellation::default());
        let result = run(jobs.len(), Some(MISS), None, true, bound.clone(), &meter);
        if limit < 2 * work {
            assert!(matches!(result, Err(Error::Resource(r))
                if r.phase == nacre_scorer::allowance::Phase::Replay && r.kind == Work
                && r.requested == work && r.available == work - 1 && r.used == work));
            assert_eq!(meter.usage().attempted.get(Work), work);
        } else {
            let column = result?;
            assert_eq!(column.rows(), expected);
            assert_eq!(column.cpu_retry(), Some(&MISS));
            assert_eq!(meter.usage().attempted.get(Work), 2 * work);
            assert_eq!(meter.usage().failed.get(Work), final_work);
        }
        assert_eq!(meter.usage().live, Amounts::default());
    }
    let cancelled = Meter::new(ample(), cancellation.clone());
    assert!(
        matches!(run(jobs.len(), None, Some(cancellation), true, bound.clone(), &cancelled),
        Err(Error::Resource(r)) if r.cause == Cause::Cancelled)
    );
    assert_eq!((heads.get(), completions.get()), (jobs.len(), 1));
    assert_eq!(cancelled.usage().held, Amounts::default());

    let meter = Meter::new(ample(), Cancellation::default());
    assert!(
        matches!(run(1, None, None, true, stale, &meter), Err(Error::Resource(r))
        if r.cause == Cause::StaleBinding)
    );
    assert_eq!((heads.get(), completions.get()), (0, 1));
    assert_eq!(meter.usage().attempted.get(Work), 0);
    assert_eq!(
        run(
            jobs.len(),
            Some(ARITHMETIC),
            None,
            true,
            bound.clone(),
            &meter
        )
        .err(),
        Some(ARITHMETIC)
    );
    assert_eq!((heads.get(), completions.get()), (jobs.len(), 1));

    let clean = run(0, None, None, false, bound, &meter)?;
    assert_eq!(clean.rows(), expected);
    assert!(clean.cpu_retry().is_none());
    Ok(())
}

fn resource_check(
    jobs: &[ChoiceJob<'_>],
    weights: &Arc<QuantizedWeights>,
    expected: &[Choices],
) -> Result<()> {
    let checked = ChoiceJobs::new(jobs, nonzero(2))?;
    let meter = Meter::new(ample(), Cancellation::default());
    let column = checked.score_cpu(Arc::clone(weights), &meter)?;
    let demand = meter.usage();
    assert_eq!(column.rows(), expected);
    assert!(demand.live.get(HostBytes) > 0);
    assert_eq!(
        demand.live.get(HostBytes) + demand.peak_held.get(ScratchBytes),
        demand.peak_held.get(HostBytes)
    );
    drop(column);
    assert_eq!(meter.usage().held, Amounts::default());
    for (kind, need) in [
        (Work, demand.attempted.get(Work)),
        (HostBytes, demand.peak_held.get(HostBytes)),
        (ScratchBytes, demand.peak_held.get(ScratchBytes)),
        (Workers, demand.peak_held.get(Workers)),
    ] {
        for limit in [need - 1, need, need + 1] {
            let meter = Meter::new(ample().with(kind, limit), Cancellation::default());
            let result = checked.score_cpu(Arc::clone(weights), &meter);
            if limit < need {
                let error = result.err().expect("allowance refusal");
                assert!(
                    matches!(error, Error::Resource(r) if r.kind == kind && r.cause == Cause::Limit
                    && r.requested + r.used == need && r.available + r.used == limit),
                    "{error:?}"
                );
                assert_eq!(meter.usage().attempted.get(Work), 0);
                assert_eq!(meter.usage().allocated.get(HostBytes), 0);
            } else {
                assert_eq!(result?.rows(), expected);
            }
            assert_eq!(meter.usage().held, Amounts::default());
        }
    }
    // Smaller calls charge cumulatively and can use the same meter on retry.
    let meter = Meter::new(
        ample().with(Work, demand.attempted.get(Work)),
        Cancellation::default(),
    );
    for (i, job) in jobs.iter().enumerate() {
        let checked = ChoiceJobs::new(std::slice::from_ref(job), nonzero(1))?;
        assert_eq!(
            checked.score_cpu(Arc::clone(weights), &meter)?.rows(),
            &expected[i..=i]
        );
    }
    let short = ChoiceJobs::new(&jobs[..1], nonzero(1))?;
    assert_limit(
        short.score_cpu(Arc::clone(weights), &meter),
        Work,
        jobs[0].prefix.len() as u128,
        0,
    );
    use nacre_scorer::allowance::{DeviceCall, Outcome, Phase};
    let extreme = Meter::new(ample(), Cancellation::default());
    let mut work = extreme.reserve(
        Amounts::default().with(Work, u128::MAX),
        Phase::Forward,
        Placement::Cpu,
    )?;
    work.issue(DeviceCall::Work(u128::MAX))?
        .finish(Outcome::Completed);
    drop(work);
    assert_limit(
        short.score_cpu(Arc::clone(weights), &extreme),
        Work,
        jobs[0].prefix.len() as u128,
        0,
    );
    assert_eq!(extreme.usage().completed.get(Work), u128::MAX);
    let mut storage = extreme.reserve(
        Amounts::default().with(HostBytes, 2),
        Phase::Forward,
        Placement::Cpu,
    )?;
    let bytes = Amounts::default().with(HostBytes, 2);
    storage.record_allocation(bytes)?;
    assert!(
        matches!(storage.record_repeated_reuse(bytes, u128::MAX), Err(Error::Resource(r))
        if r.kind == HostBytes && r.cause == Cause::SizeOverflow)
    );
    drop(storage);
    assert_eq!(extreme.usage().held, Amounts::default());
    println!(
        "choice job demand: work={}, retained host bytes={}, scratch reservation={}, workers={}",
        demand.attempted.get(Work),
        demand.live.get(HostBytes),
        demand.peak_held.get(ScratchBytes),
        demand.peak_held.get(Workers)
    );
    Ok(())
}

fn assert_limit<T>(
    result: nacre_scorer::Result<T>,
    kind: ResourceKind,
    need: u128,
    available: u128,
) {
    let error = result.err().expect("allowance refusal");
    assert!(
        matches!(error, Error::Resource(r) if r.kind == kind && r.cause == Cause::Limit
        && r.requested == need && r.available == available),
        "{error:?}"
    );
}

fn arithmetic_examples(weights: &Arc<QuantizedWeights>) -> Result<()> {
    let scorer = Scorer::with_shared_quantized(Arc::clone(weights), GroupProjector);
    assert_ne!(
        scorer.choices(&[1, 7], &[2, 0])?.logits,
        scorer.choices(&[7], &[2, 0])?.logits,
        "preceding ID must affect the node's logits"
    );
    let ids = (4..36).rev().collect::<Vec<_>>();
    for count in [2, 3, 31, 32] {
        let job = [ChoiceJob {
            prefix: &[7],
            alternatives: &ids[..count],
        }];
        let meter = Meter::new(ample(), Cancellation::default());
        let column = ChoiceJobs::new(&job, nonzero(1))?.score_cpu(Arc::clone(weights), &meter)?;
        let answer = &column.rows()[0];
        assert_eq!(answer.logits, vec![0; count]);
        assert_eq!(answer.masses, vec![1 << 30; count]);
        assert_eq!(answer.sum, (count as u64) << 30);
        assert_eq!(forced(job[0].alternatives, &answer.logits), count - 1);
    }

    // The child's two possible success totals round to odd UQ32.32 values.
    // The equal root branches divide those values by two and round to even.
    for (second_win, exact_root) in [(false, 715_827_882), (true, 1_431_655_766)] {
        let tree = scenario(
            "en",
            vec![7],
            1,
            vec![
                Node {
                    options: list(vec![
                        step(6, 1, None, vec![7]),
                        step(5, TERMINAL, None, vec![]),
                    ]),
                },
                Node {
                    options: list(vec![
                        step(6, TERMINAL, Some((0, 1)), vec![]),
                        step(5, TERMINAL, second_win.then_some((0, 1)), vec![]),
                        step(4, TERMINAL, None, vec![]),
                    ]),
                },
            ],
        );
        let panel = vec![(
            9,
            Graded {
                scenarios: list(vec![tree]),
            },
        )];
        let oracle = inputs(&panel);
        let planned = planned_panel(&panel, &oracle);
        let jobs = planned.iter().map(ChoiceInput::job).collect::<Vec<_>>();
        let meter = Meter::new(ample(), Cancellation::default());
        let answers = ChoiceJobs::new(&jobs, nonzero(2))?.score_cpu(Arc::clone(weights), &meter)?;
        let result = grades(&panel, &oracle, answers.rows());
        assert_eq!(result[0].scenarios[0].root, exact_root);
        assert_eq!(result[0].scenarios[0].forced, 0);
        assert_eq!(result[0].nodes[0][0].0, 1);
    }
    Ok(())
}

struct Fixture {
    _temp: support::TestDirectory,
    versions: [Arc<QuantizedWeights>; 5],
    panel: Vec<(u8, Graded)>,
    inputs: Vec<Input>,
}

fn fixture() -> Result<Fixture> {
    let temp = support::TestDirectory::new("choice-patch")?;
    let store = Store::open(temp.path())?;
    let a = manifest(&store, false)?;
    let b = manifest(&store, true)?;
    assert_ne!(a.model_hash(), b.model_hash());
    let base = reopen(&store, &a)?;
    let patched = patch(&store, &a, &b, &base)?;
    let reversed = patch(&store, &b, &a, &patched)?;
    drop(store);
    let store = Store::open(temp.path())?;
    let cold_a = reopen(&store, &a)?;
    let cold_b = reopen(&store, &b)?;
    let panel = panel();
    let inputs = inputs(&panel);
    assert!(inputs.windows(2).any(|w| w[0].prefix == w[1].prefix));
    assert!(
        inputs
            .windows(3)
            .any(|w| w[0].node == 0 && w[1].node == 2 && w[2].node == 1)
    );
    Ok(Fixture {
        _temp: temp,
        versions: [base, patched, reversed, cold_a, cold_b],
        panel,
        inputs,
    })
}

fn permutation(len: usize) -> Vec<usize> {
    let mut indices: Vec<_> = (0..len).collect();
    indices.reverse();
    for piece in indices.chunks_mut(7) {
        piece.rotate_left(1);
    }
    indices
}

type Score<'a> =
    dyn FnMut(Arc<QuantizedWeights>, &[ChoiceJob<'_>], NonZeroUsize) -> Result<Vec<Choices>> + 'a;

fn compare_versions(fixture: &Fixture, score: &mut Score<'_>) -> Result<[Vec<Choices>; 2]> {
    let Fixture {
        versions,
        panel,
        inputs,
        ..
    } = fixture;
    println!(
        "graded fixture: {} rows, {} nodes, {} prefix IDs",
        panel.len(),
        inputs.len(),
        inputs.iter().map(|input| input.prefix.len()).sum::<usize>()
    );
    let planned = planned_panel(panel, inputs);
    let ordered: Vec<_> = planned.iter().map(ChoiceInput::job).collect();
    let permutation = permutation(ordered.len());
    let reordered = permutation.iter().map(|&i| ordered[i]).collect::<Vec<_>>();
    use nacre_scorer::allowance::capacity_bytes;
    let input_bytes = capacity_bytes::<ChoiceInput>(planned.capacity())
        + planned
            .iter()
            .map(ChoiceInput::token_storage_bytes)
            .sum::<u128>();
    let job_bytes = capacity_bytes::<ChoiceJob<'_>>(ordered.capacity())
        + capacity_bytes::<ChoiceJob<'_>>(reordered.capacity());
    println!("retained choice input bytes {input_bytes}, retained job vector bytes {job_bytes}");
    let expected = [
        serial(Arc::clone(&versions[0]), inputs)?,
        serial(Arc::clone(&versions[1]), inputs)?,
    ];
    let expected_grades = expected
        .each_ref()
        .map(|answers| grades(panel, inputs, answers));
    assert_ne!(expected_grades[0], expected_grades[1]);
    assert!(expected[0].iter().any(|answer| answer.masses.contains(&0)));
    assert!(
        expected[0]
            .iter()
            .any(|answer| answer.logits.windows(2).any(|pair| pair[0] == pair[1]))
    );
    let zero_branch = inputs
        .iter()
        .zip(&expected[0])
        .position(|(input, answer)| {
            input.node == 0 && input.alternatives == [2, 0, 4] && answer.masses[0] == 0
        })
        .expect("zero-mass root branch");
    assert_eq!(inputs[zero_branch + 1].node, 2);
    assert_eq!(expected[0][zero_branch + 1].logits.len(), 2);
    for try_rows in &expected_grades {
        assert!(
            try_rows
                .iter()
                .flat_map(|row| &row.scenarios)
                .any(|scenario| scenario.root == 0)
        );
        assert!(
            try_rows
                .iter()
                .flat_map(|row| &row.scenarios)
                .any(|scenario| scenario.root == F)
        );
    }
    for (i, (weights, endpoint)) in versions.iter().zip([0, 1, 0, 0, 1]).enumerate() {
        let (jobs, batch) = if i < 2 {
            (&ordered, 8)
        } else {
            (&reordered, 33)
        };
        let mut rows = score(Arc::clone(weights), jobs, nonzero(batch))?;
        assert_eq!(rows.len(), inputs.len());
        if i >= 2 {
            let mut placed = permutation.iter().copied().zip(rows).collect::<Vec<_>>();
            placed.sort_unstable_by_key(|(i, _)| *i);
            rows = placed.into_iter().map(|(_, row)| row).collect();
        }
        compare_nodes(inputs, &rows, &expected[endpoint]);
        assert_eq!(
            grades(panel, inputs, &rows),
            expected_grades[endpoint],
            "graded endpoint {i}"
        );
    }
    Ok(expected)
}

fn pilot_tokenizer() -> Result<Tokenizer> {
    Ok(Tokenizer::load(
        std::env::var_os("NACRE_TEXT_TOKENIZER_DIR")
            .expect("set NACRE_TEXT_TOKENIZER_DIR to the tokenizer artifact directory"),
    )?)
}

fn staged_fixture(tokenizer: &Tokenizer) -> Result<(Fixture, StagedPanel)> {
    let mut fixture = fixture()?;
    let staged = staged_panel(tokenizer, &fixture.panel)?;
    fixture.panel = staged.graded_draw()?;
    fixture.inputs = inputs(&fixture.panel);
    Ok((fixture, staged))
}

#[test]
fn pilot_backend_choice_patch() -> Result<()> {
    limits();
    let tokenizer = pilot_tokenizer()?;
    quota_limits(&tokenizer);
    let (fixture, _staged) = staged_fixture(&tokenizer)?;
    arithmetic_examples(&fixture.versions[0])?;
    let expected = compare_versions(&fixture, &mut |weights, jobs, batch| {
        let meter = Meter::new(ample(), Cancellation::default());
        let column = ChoiceJobs::new(jobs, batch)?.score_cpu(weights, &meter)?;
        assert!(column.cpu_retry().is_none());
        Ok(column.rows().to_vec())
    })?;
    let planned = planned_panel(&fixture.panel, &fixture.inputs);
    let jobs: Vec<_> = planned.iter().map(ChoiceInput::job).collect();
    let tail = jobs.len() - 3;
    resource_check(&jobs[tail..], &fixture.versions[0], &expected[0][tail..])?;
    // Cancel on the final node of the complete graded workload. Exercise
    // replay allowances on a representative ragged slice.
    let meter = Meter::new(ample(), Cancellation::default());
    let heads = Cell::new(0);
    let completions = Cell::new(0);
    let cancelled = ChoiceJobs::new(&jobs, nonzero(32))?.score_with_projector(
        Arc::clone(&fixture.versions[1]),
        PLACEMENT,
        &meter,
        |weights, meter| {
            Ok(Probe {
                binding: weights.binding(),
                heads: &heads,
                completions: &completions,
                final_head: jobs.len(),
                fault: None,
                cancel: Some(meter.cancellation().clone()),
            })
        },
        true,
    );
    assert!(matches!(cancelled, Err(Error::Resource(r)) if r.cause == Cause::Cancelled));
    assert_eq!((heads.get(), completions.get()), (jobs.len(), 1));
    assert_eq!(
        meter.usage().attempted.get(Work),
        jobs.iter()
            .map(|job| job.prefix.len() as u128)
            .sum::<u128>()
    );
    assert_eq!(meter.usage().held, Amounts::default());
    probe_check(
        &jobs[tail..],
        Arc::clone(&fixture.versions[1]),
        &expected[1][tail..],
        fixture.versions[4].binding(),
    )?;
    #[cfg(not(debug_assertions))]
    _staged.checked_columns(&fixture, &tokenizer, PLACEMENT, ample(), |weights, _| {
        Ok(BoundCpu(weights.binding()))
    })?;
    Ok(())
}

#[cfg(all(target_os = "macos", not(debug_assertions)))]
#[test]
fn pilot_backend_choice_metal_native() -> Result<()> {
    use nacre_scorer_metal::{MetalProjector, WarmStats};

    let tokenizer = pilot_tokenizer()?;
    let (fixture, staged) = staged_fixture(&tokenizer)?;
    let placement = MetalProjector::system_placement(0)?;
    fn prepare(
        weights: &QuantizedWeights,
        meter: &Meter,
        placement: Placement,
    ) -> nacre_scorer::Result<MetalProjector> {
        let mut setup = WarmStats::default();
        let projector = MetalProjector::new_metered(weights, meter.clone(), placement, &mut setup)?;
        assert_eq!(setup.cpu_selections, 0);
        assert!(setup.transfers.upload_bytes > 0);
        Ok(projector)
    }
    fn run(
        weights: Arc<QuantizedWeights>,
        jobs: &[ChoiceJob<'_>],
        batch: NonZeroUsize,
        meter: &Meter,
        placement: Placement,
    ) -> nacre_scorer::Result<nacre_bench::scoring::backend::ChoiceColumn> {
        ChoiceJobs::new(jobs, batch)?.score_with_projector(
            weights,
            placement,
            meter,
            |weights, meter| prepare(weights, meter, placement),
            false,
        )
    }
    let expected = compare_versions(&fixture, &mut |weights, jobs, batch| {
        let meter = Meter::new(ample(), Cancellation::default());
        let column = run(weights, jobs, batch, &meter, placement)?;
        assert!(column.cpu_retry().is_none());
        let usage = meter.usage();
        assert!(usage.completed.get(Submissions) > 0);
        assert!(usage.completed.get(DownloadBytes) > 0);
        assert_eq!(usage.failed, Amounts::default());
        Ok(column.rows().to_vec())
    })?;

    let planned = planned_panel(&fixture.panel, &fixture.inputs);
    let jobs: Vec<_> = planned.iter().map(ChoiceInput::job).collect();
    let tail = jobs.len() - 3;
    let score = |meter: &Meter| {
        run(
            Arc::clone(&fixture.versions[0]),
            &jobs[tail..],
            nonzero(2),
            meter,
            placement,
        )
    };
    native_demand_neighbors("Metal", ample(), &expected[0][tail..], 0, score)?;
    staged.checked_columns(
        &fixture,
        &tokenizer,
        placement,
        ample(),
        |weights, meter| prepare(weights, meter, placement),
    )
}

#[cfg(not(debug_assertions))]
fn native_demand_neighbors(
    backend: &str,
    limits: Amounts,
    expected: &[Choices],
    recovery_waits: u128,
    score: impl Fn(&Meter) -> nacre_scorer::Result<nacre_bench::scoring::backend::ChoiceColumn>,
) -> Result<nacre_scorer::allowance::Usage> {
    let meter = Meter::new(limits, Cancellation::default());
    assert_eq!(score(&meter)?.rows(), expected);
    let measured = meter.usage();
    for (kind, need) in [
        (DeviceBytes, measured.peak_held.get(DeviceBytes)),
        (HostBytes, measured.peak_held.get(HostBytes)),
        (ScratchBytes, measured.peak_held.get(ScratchBytes)),
        (Work, measured.attempted.get(Work)),
        (SetupCalls, measured.attempted.get(SetupCalls)),
        (UploadCalls, measured.attempted.get(UploadCalls)),
        (UploadBytes, measured.attempted.get(UploadBytes)),
        (DownloadCalls, measured.attempted.get(DownloadCalls)),
        (DownloadBytes, measured.attempted.get(DownloadBytes)),
        (Submissions, measured.attempted.get(Submissions)),
        (Waits, measured.attempted.get(Waits) + recovery_waits),
    ] {
        assert!(need > 0, "missing {backend} measurement for {kind:?}");
        println!("{backend} choice demand {kind:?} = {need}");
        for limit in [need - 1, need, need + 1] {
            let meter = Meter::new(limits.with(kind, limit), Cancellation::default());
            let result = score(&meter);
            if limit < need {
                let error = result.err().expect("native allowance refusal");
                assert!(
                    matches!(error, Error::Resource(r) if r.kind == kind
                    && r.cause == Cause::Limit && r.requested > r.available),
                    "{error:?}"
                );
            } else {
                assert_eq!(result?.rows(), expected);
            }
            assert_eq!(meter.usage().held, Amounts::default());
            assert_eq!(meter.usage().live, Amounts::default());
        }
    }
    Ok(measured)
}

#[cfg(not(debug_assertions))]
struct CudaChoices(nacre_scorer_cuda::CudaProjector);

#[cfg(not(debug_assertions))]
impl Projector for CudaChoices {
    fn scoring_binding(&self) -> Option<(SnapshotBinding, Placement)> {
        self.0.scoring_binding()
    }

    fn complete_attempt(&self) -> nacre_scorer::Result<()> {
        self.0.complete_attempt()?;
        let stats = self.0.take_warm_stats()?;
        for stage in [
            stats.mixing,
            stats.attention,
            stats.depthwise,
            stats.feed_forward,
            stats.head_projection,
            stats.other,
        ] {
            if stage.fallbacks != 0
                || stage.rejected_fallbacks != 0
                || stage.failed_device_calls != 0
            {
                return Err(Error::Projection(
                    "CUDA choice worker reported a device failure",
                ));
            }
        }
        println!(
            "CUDA choice head: {:?}, device scratch bytes: {}",
            stats.head_projection, stats.scratch_bytes
        );
        if stats.head_projection.head_kernel_launches == 0
            && stats.head_projection.device_calls == 0
        {
            return Err(Error::Projection(
                "CUDA choice worker had no device head projections",
            ));
        }
        Ok(())
    }

    fn project(
        &self,
        weights: ProjectionWeights<'_>,
        row: &[i32],
    ) -> nacre_scorer::Result<ProjectionOutput> {
        self.0.project(weights, row)
    }

    fn project_batch(
        &self,
        weights: ProjectionWeights<'_>,
        rows: &[&[i32]],
    ) -> nacre_scorer::Result<Vec<ProjectionOutput>> {
        self.0.project_batch(weights, rows)
    }

    fn project_depthwise_batch(
        &self,
        weights: ProjectionWeights<'_>,
        inputs: &[Vec<[i32; 4]>],
    ) -> nacre_scorer::Result<Vec<ProjectionOutput>> {
        self.0.project_depthwise_batch(weights, inputs)
    }
}

#[cfg(not(debug_assertions))]
#[test]
fn pilot_backend_choice_cuda_native() -> Result<()> {
    let capacity = nacre_scorer_cuda::CudaProjector::device_capacity(0)?;
    println!(
        "CUDA choice device bytes: free={}, total={}",
        capacity.free_bytes, capacity.total_bytes
    );
    let tokenizer = pilot_tokenizer()?;
    let (fixture, staged) = staged_fixture(&tokenizer)?;
    let limits = ample().with(DeviceBytes, capacity.free_bytes as u128);
    let expected = compare_versions(&fixture, &mut |weights, jobs, batch| {
        let meter = Meter::new(limits, Cancellation::default());
        let column = ChoiceJobs::new(jobs, batch)?.score_with_projector(
            weights,
            CUDA_PLACEMENT,
            &meter,
            cuda_choices,
            false,
        )?;
        assert!(column.cpu_retry().is_none());
        let usage = meter.usage();
        assert_eq!(usage.failed, Amounts::default());
        assert_eq!(usage.uncertain, Amounts::default());
        assert!(usage.completed.get(DownloadBytes) > 0);
        Ok(column.rows().to_vec())
    })?;

    let planned = planned_panel(&fixture.panel, &fixture.inputs);
    let jobs: Vec<_> = planned.iter().map(ChoiceInput::job).collect();
    let tail = jobs.len() - 3;
    let jobs = ChoiceJobs::new(&jobs[tail..], nonzero(2))?;
    let score = |meter: &Meter| {
        jobs.score_with_projector(
            Arc::clone(&fixture.versions[0]),
            CUDA_PLACEMENT,
            meter,
            cuda_choices,
            false,
        )
    };
    let expected = &expected[0][tail..];
    let measured = native_demand_neighbors("CUDA", limits, expected, 1, score)?;

    // A live CUDA snapshot leaves one byte too little for a second upload.
    // Once the first worker drops, the same meter can admit another worker.
    let device = measured.peak_held.get(DeviceBytes);
    let upload = measured.attempted.get(UploadBytes);
    let resident = measured
        .allocations(nacre_scorer::allowance::Phase::Setup)
        .peak_live
        .get(DeviceBytes);
    assert!(resident > 0);
    let meter = Meter::new(
        limits.with(DeviceBytes, 2 * resident - 1),
        Cancellation::default(),
    );
    let snapshot = &fixture.versions[0];
    let first = cuda_choices(snapshot, &meter)?;
    assert_eq!(meter.usage().live.get(DeviceBytes), resident);
    assert_limit(
        cuda_choices(snapshot, &meter),
        DeviceBytes,
        resident,
        resident - 1,
    );
    assert_eq!(meter.usage().attempted.get(SetupCalls), 1);
    drop(first);
    drop(cuda_choices(snapshot, &meter)?);
    assert_eq!(meter.usage().held, Amounts::default());
    assert_eq!(meter.usage().live, Amounts::default());

    // A new attempt can reuse device storage but cannot reuse spent uploads.
    for limit in [2 * upload - 1, 2 * upload, 2 * upload + 1] {
        let meter = Meter::new(
            limits.with(DeviceBytes, device).with(UploadBytes, limit),
            Cancellation::default(),
        );
        assert_eq!(score(&meter)?.rows(), expected);
        let second = score(&meter);
        if limit < 2 * upload {
            let error = second
                .err()
                .expect("cumulative CUDA upload allowance refusal");
            assert!(matches!(error, Error::Resource(r) if r.kind == UploadBytes
                && r.cause == Cause::Limit && r.used >= upload && r.requested > r.available));
        } else {
            assert_eq!(second?.rows(), expected);
            assert_eq!(meter.usage().completed.get(UploadBytes), 2 * upload);
        }
        assert_eq!(meter.usage().held, Amounts::default());
        assert_eq!(meter.usage().live, Amounts::default());
    }
    staged.checked_columns(&fixture, &tokenizer, CUDA_PLACEMENT, limits, cuda_choices)
}

#[cfg(not(debug_assertions))]
fn cuda_choices(snapshot: &QuantizedWeights, meter: &Meter) -> nacre_scorer::Result<CudaChoices> {
    let (projector, setup) = nacre_scorer_cuda::CudaProjector::for_metered_strict_projections(
        snapshot,
        meter,
        CUDA_PLACEMENT,
        true,
    )
    .inspect_err(|error| eprintln!("{error}"))?;
    assert!(setup.upload_bytes > 0);
    Ok(CudaChoices(projector))
}

#[cfg(not(debug_assertions))]
const CUDA_PLACEMENT: Placement = Placement::Cuda {
    ordinal: 0,
    stream: 0,
};

#[cfg(not(debug_assertions))]
#[test]
fn pilot_cuda_choice_zero_allowance() -> Result<()> {
    let mut weights = nacre_model::Weights::zero(Config::nacre_tiny())?;
    for name in ["embed_tokens.weight", "norm.weight", HEAD] {
        weights.tensor_mut(name).unwrap()[0] = 1.0;
    }
    let snapshot = Arc::new(QuantizedWeights::new(&weights)?);
    let jobs = [ChoiceJob {
        prefix: &[0],
        alternatives: &[2, 0],
    }];
    let jobs = ChoiceJobs::new(&jobs, nonzero(1))?;
    for (limits, kind) in [
        (
            ample().with(DeviceBytes, 0).with(UploadBytes, 0),
            DeviceBytes,
        ),
        (ample().with(UploadBytes, 0), UploadBytes),
    ] {
        let meter = Meter::new(limits, Cancellation::default());
        let result = jobs.score_with_projector(
            Arc::clone(&snapshot),
            CUDA_PLACEMENT,
            &meter,
            cuda_choices,
            false,
        );
        let error = result
            .err()
            .expect("zero CUDA allowance must refuse the column");
        assert!(
            matches!(error, Error::Resource(r) if r.kind == kind
                && r.cause == Cause::Limit && r.available == 0 && r.requested > 0),
            "{error:?}"
        );
        assert_eq!(meter.usage().allocated.get(DeviceBytes), 0);
        assert_eq!(meter.usage().attempted, Amounts::default());
        assert_eq!(meter.usage().held, Amounts::default());
        assert_eq!(meter.usage().live, Amounts::default());
    }
    Ok(())
}
