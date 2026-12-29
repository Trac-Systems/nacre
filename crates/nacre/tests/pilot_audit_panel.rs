#[path = "../src/audit/panel.rs"]
mod panel;

use std::{collections::BTreeMap, io};

use nacre_codec::{
    BoundedBytes, BoundedString, Decode, Encode, Hash, HashContext, List, SortedSet, h,
};
use nacre_exam::{
    Action, Blob, Body, Bucket, Call, Catalog, CatalogPins, CatalogSource, Cell, Check, Choice,
    DRAW_BYTES, DRAW_ROWS, Document, DrawKey, DrawReceipt, Entry, Field, GenerationFailure, Graded,
    Guard, Node, ObjectKey, ObjectKind, Pool, Problem, QUOTAS, Reference, Row, Scenario, Shard,
    Source, State, Suites, Target, ToolTask, Transition, Turn, TurnNode, Value, View,
};
use nacre_host::publish::StorageAllowance;
use nacre_model::Config;
use nacre_rules::ParameterTable;
use nacre_scorer::{
    ChoiceJob, Mode, Sequence,
    cost::{WorkCost, WorkItem},
    jobs::{Generation, Reason},
};
use nacre_text::{
    CALL_CLOSE, CALL_OPEN, END_OF_TEXT, GUARD_SUFFIX, OBSERVATION, RESPONSE_CLOSE, RESPONSE_OPEN,
    Tokenizer,
};

use panel::{
    Allowance, Checkpoint, CheckpointLoader, CpuEndpoint, Cut, Declaration, Domain, EndpointId,
    EndpointOrder, Error, Event, F, Partition, Progress, ReleasedPanel, Replay, ReplayInputs,
    RowObjects, SCORES_BYTES, Usage,
};

const OPEN: Allowance = Allowance {
    work: u128::MAX,
    row_cache_bytes: usize::MAX,
    checkpoint_bytes: u64::MAX,
    temporary: StorageAllowance::UNLIMITED,
};

const SCENARIOS: [usize; 10] = [1, 2, 2, 3, 2, 2, 2, 4, 1, 2];
const GENERATION_ROWS: usize = 32;
const MAX_SHARD: usize = 1024;
const ORDINARY: u32 = 154827;
const FAMILY_STRIDE: u32 = 2 * DRAW_ROWS as u32;
const POSITIVE: i32 = 64 * 65536;
const NEGATIVE: i32 = -POSITIVE;

fn list<T, const N: usize>(values: Vec<T>) -> List<T, N> {
    List::new(values).unwrap()
}

fn label<const N: usize>(value: &str) -> BoundedString<N> {
    BoundedString::new(value.to_owned()).unwrap()
}

fn identity(serial: u32) -> Hash {
    let mut id = [0; 32];
    id[..4].copy_from_slice(&serial.to_be_bytes());
    id
}

fn serial(id: Hash) -> u32 {
    u32::from_be_bytes(id[..4].try_into().unwrap())
}

#[derive(Default)]
struct Objects {
    by_key: BTreeMap<ObjectKey, Vec<u8>>,
    missing: Option<ObjectKey>,
    changed: Option<ObjectKey>,
}

impl Objects {
    fn insert(&mut self, kind: ObjectKind, value: &impl Encode) -> Hash {
        let wire = value.encode_to_vec();
        let key = ObjectKey::from_wire(kind, &wire);
        let old = self.by_key.insert(key, wire.clone());
        assert!(old.is_none_or(|old| old == wire));
        key.id
    }

    fn blob(&mut self, bytes: Vec<u8>) -> Hash {
        self.insert(
            ObjectKind::Blob,
            &Blob {
                data: BoundedBytes::new(bytes).unwrap(),
            },
        )
    }
}

impl CatalogSource for Objects {
    fn fetch(&mut self, key: ObjectKey, max_bytes: usize) -> nacre_exam::Result<Option<Vec<u8>>> {
        if self.missing == Some(key) {
            return Ok(None);
        }
        let Some(wire) = self.by_key.get(&key) else {
            return Ok(None);
        };
        assert!(wire.len() <= max_bytes, "source transfer bound");
        let mut wire = wire.clone();
        if self.changed == Some(key) {
            let last = wire.last_mut().unwrap();
            *last ^= 1;
        }
        Ok(Some(wire))
    }
}

impl RowObjects for Objects {
    fn object_bytes(&self, key: ObjectKey) -> nacre_exam::Result<Option<usize>> {
        Ok(self.by_key.get(&key).map(Vec::len))
    }
}

fn action(required: Option<i32>, new: Option<i32>) -> Action {
    let cells = |value: Option<i32>| {
        list(
            value
                .into_iter()
                .map(|value| Cell { index: 0, value })
                .collect(),
        )
    };
    Action {
        require: cells(required),
        assign: cells(new),
        forbidden: false,
    }
}

fn state(goal: i32, protected: u32) -> State {
    State {
        initial: list(vec![0, 0]),
        goal: list(vec![goal, 0]),
        protected,
    }
}

fn graded(marker: u32, kind: u8) -> Body {
    let scenarios = (0..SCENARIOS[usize::from(kind - 7)])
        .map(|case| {
            let depth = if kind == 7 {
                3u8
            } else if kind == 9 {
                2
            } else {
                1
            };
            let nodes = (0..depth)
                .map(|step| {
                    let next = if step + 1 == depth { u8::MAX } else { step + 1 };
                    let won = Choice {
                        token: if kind == 16 && case == 1 { 201 } else { 200 },
                        action: action(Some(i32::from(step)), Some(i32::from(step) + 1)),
                        next,
                        reply: list(if next == u8::MAX {
                            vec![]
                        } else {
                            vec![220 + u32::from(step)]
                        }),
                    };
                    let lost = Choice {
                        token: if won.token == 200 { 201 } else { 200 },
                        action: action(None, None),
                        next: u8::MAX,
                        reply: list(vec![]),
                    };
                    Node {
                        options: list(vec![won, lost]),
                    }
                })
                .collect();
            Scenario {
                language: label(["en", "es", "fr", "it"][case]),
                prompt: list(vec![marker, u32::from(kind), case as u32]),
                state: state(i32::from(depth), if kind == 7 { 2 } else { 0 }),
                unknown: (kind == 16).then_some(201),
                nodes: list(nodes),
            }
        })
        .collect();
    Body::Graded(Graded {
        scenarios: list(scenarios),
    })
}

#[derive(Clone)]
struct Script {
    prompt: Vec<u32>,
    output: Vec<Vec<u32>>,
    replies: Vec<Vec<u32>>,
    kind: u8,
}

impl Script {
    fn turn(&self, turn: usize, checkpoint: usize) -> Vec<u32> {
        let mut output = self.output[turn].clone();
        match (self.kind, checkpoint, turn) {
            (20, 2, 1) => vec![154821, OBSERVATION],
            (24, 2, 0) => {
                *output.last_mut().unwrap() = OBSERVATION;
                output
            }
            (17 | 18 | 21..=24, 1, 0) => {
                *output.last_mut().unwrap() = ORDINARY;
                output
            }
            _ => output,
        }
    }

    fn turns(&self, checkpoint: usize) -> usize {
        if self.kind == 20 && checkpoint == 2 {
            2
        } else {
            self.output.len()
        }
    }

    fn prefix(&self, checkpoint: usize, turn: usize) -> Vec<u32> {
        let mut prefix = self.prompt.clone();
        for past in 0..turn {
            prefix.extend(self.turn(past, checkpoint));
            prefix.extend_from_slice(&self.replies[past]);
        }
        prefix
    }
}

struct GuardBodies {
    answer: Vec<u32>,
    object: Vec<u32>,
    call: Vec<u32>,
}

impl GuardBodies {
    fn new(tokenizer: &Tokenizer) -> Self {
        Self {
            answer: tokenizer.encode("A").unwrap(),
            object: tokenizer.encode("{\"a\":1}").unwrap(),
            call: tokenizer
                .encode("<tool_call>f</tool_call><|observation|>")
                .unwrap(),
        }
    }

    fn guard(&self, marker: u32, kind: u8) -> (Body, Script) {
        let mut prompt = vec![marker];
        if kind == 24 {
            prompt.resize(8192 - GUARD_SUFFIX.len(), self.answer[0]);
        }
        prompt.extend(GUARD_SUFFIX);
        let mut script = Script {
            prompt: prompt.clone(),
            output: Vec::new(),
            replies: Vec::new(),
            kind,
        };
        let reference = |output: &[u32]| Reference {
            output: list(output.to_vec()),
        };
        let check = match kind {
            18 => {
                let mut output = self.object.clone();
                output.push(END_OF_TEXT);
                script.output.push(output.clone());
                Check::Target(Target {
                    object: list(vec![Field {
                        key: label("a"),
                        value: Value::Integer(1),
                    }]),
                    reference: reference(&output),
                })
            }
            19 | 20 => {
                assert_eq!(self.call.last(), Some(&OBSERVATION), "{:?}", self.call);
                let depth = if kind == 19 { 1u8 } else { 3 };
                let turns = (0..depth)
                    .map(|step| {
                        let last = step + 1 == depth;
                        let reply = if last {
                            vec![]
                        } else {
                            [
                                &[
                                    RESPONSE_OPEN,
                                    self.answer[0] + u32::from(step),
                                    RESPONSE_CLOSE,
                                ][..],
                                &GUARD_SUFFIX,
                            ]
                            .concat()
                        };
                        script.output.push(self.call.clone());
                        script.replies.push(reply.clone());
                        TurnNode {
                            edges: list(vec![Transition {
                                call: Call {
                                    name: label("f"),
                                    args: list(vec![]),
                                },
                                action: action(Some(i32::from(step)), Some(i32::from(step) + 1)),
                                next: if last { u8::MAX } else { step + 1 },
                                reply: list(reply),
                                reference: reference(&self.call),
                            }]),
                        }
                    })
                    .collect();
                Check::Tool(ToolTask {
                    state: state(i32::from(depth), 0),
                    turns: list(turns),
                })
            }
            _ => {
                let mut output = self.answer.clone();
                output.push(END_OF_TEXT);
                script.output.push(output);
                Check::Exact(SortedSet::new(vec![list(self.answer.clone())]).unwrap())
            }
        };
        (
            Body::Guard(Guard {
                prompt: list(prompt),
                minimum: 1,
                check,
            }),
            script,
        )
    }
}

struct Fixture {
    objects: Objects,
    catalog: Catalog,
    seed: Hash,
    receipt: DrawReceipt,
    scripts: BTreeMap<u32, Script>,
}

impl Fixture {
    fn release<'a>(&'a self, partition: Partition, draw: &'a [u8]) -> ReleasedPanel<'a> {
        ReleasedPanel {
            declared: Declaration {
                partition,
                pins: self.catalog.pins(),
                seed: self.seed,
                draw,
            },
            catalog: &self.catalog,
        }
    }
}

fn fixture(tokenizer: &Tokenizer, guards: &GuardBodies, panel: u32) -> Fixture {
    fixture_with_quotas(tokenizer, guards, panel, QUOTAS)
}

fn fixture_with_quotas(
    tokenizer: &Tokenizer,
    guards: &GuardBodies,
    panel: u32,
    quotas: [u32; 25],
) -> Fixture {
    let mut objects = Objects::default();
    let notice = objects.blob(b"Disposable audit test text".to_vec());
    let mut scripts = BTreeMap::new();
    let mut buckets = Vec::new();
    let mut ordinal = 0u32;
    for (kind, quota) in quotas.into_iter().enumerate() {
        let kind = kind as u8;
        let mut entries = Vec::new();
        for _ in 0..quota {
            let marker = 250 + ordinal;
            let family = identity(1 + ordinal + panel * FAMILY_STRIDE);
            ordinal += 1;
            let original =
                objects.blob(format!("disposable {} {kind}", serial(family)).into_bytes());
            let source = objects.insert(
                ObjectKind::Source,
                &Source {
                    corpus: label("pilot-test"),
                    uri: label("urn:audit:disposable"),
                    revision: label("1"),
                    license: label("Apache-2.0"),
                    license_uri: label("urn:license:apache"),
                    transform: label("audit-test"),
                    notices: notice,
                    provenance: original,
                    original,
                },
            );
            let sources = SortedSet::new(vec![source]).unwrap();
            let body = match kind {
                0..=6 => {
                    let length = if kind == 6 { 2048 } else { 160 };
                    let document = Document {
                        sources: sources.clone(),
                        rendered: original,
                        tokens: list((0..=length).map(|pos| marker + pos).collect()),
                    };
                    Body::Loss(objects.insert(ObjectKind::Document, &document))
                }
                7..=16 => graded(marker, kind),
                _ => {
                    let (body, script) = guards.guard(marker, kind);
                    assert!(scripts.insert(marker, script).is_none());
                    body
                }
            };
            let problem = Problem {
                family,
                kind,
                sources,
                body,
            };
            entries.push(Entry {
                family,
                problem: objects.insert(ObjectKind::Problem, &problem),
            });
        }
        let shards = entries
            .chunks(MAX_SHARD)
            .map(|entries| {
                objects.insert(
                    ObjectKind::Shard,
                    &Shard {
                        kind,
                        entries: list(entries.to_vec()),
                    },
                )
            })
            .collect();
        buckets.push(Bucket {
            kind,
            count: quota,
            shards: list(shards),
        });
    }
    let suites = objects.insert(
        ObjectKind::Suites,
        &Suites {
            buckets: list(buckets.split_off(7)),
        },
    );
    let pool = objects.insert(
        ObjectKind::Pool,
        &Pool {
            tokenizer: 0,
            policy: 0,
            loss: list(buckets),
            suites,
        },
    );
    let pins = CatalogPins {
        pool,
        suites,
        tokenizer: tokenizer.id(),
    };
    let catalog =
        Catalog::stage(pins, tokenizer, &mut objects).expect("stage disposable profile 0 closure");
    let seed = identity(50_000 + panel);
    let receipt = serial_draw(&catalog, seed);
    Fixture {
        objects,
        catalog,
        seed,
        receipt,
        scripts,
    }
}

/// Independent dense permutation oracle, with more than one possible
/// loss-window start in every document. No Draw method produces this receipt.
fn serial_draw(catalog: &Catalog, seed: Hash) -> DrawReceipt {
    let pool = View::new(catalog.pins().pool, &[]).unwrap().hash();
    let mut rows = Vec::new();
    let pick = |kind, i, purpose, n| {
        let key = DrawKey {
            seed,
            pool,
            purpose,
            kind,
            i,
        }
        .hash();
        let word = u64::from_le_bytes(key[..8].try_into().unwrap());
        ((u128::from(word) * n as u128) >> 64) as usize
    };
    for (kind, quota) in QUOTAS.into_iter().enumerate() {
        let kind = kind as u8;
        let mut entries = catalog.bucket(kind).unwrap().to_vec();
        for i in 0..quota {
            let index = i as usize;
            let j = index + pick(kind, i, 0, entries.len() - index);
            entries.swap(index, j);
            let selected = entries[index];
            let start = if kind < 7 {
                pick(kind, i, 1, 2) as u32
            } else {
                0
            };
            rows.push(Row {
                kind,
                i,
                family: selected.entry.family,
                problem: selected.entry.problem,
                start,
            });
        }
    }
    DrawReceipt {
        seed,
        pool,
        rows: list(rows),
    }
}

fn marker(row: Row) -> u32 {
    250 + (serial(row.family) - 1) % FAMILY_STRIDE
}

fn loss_value(marker: u32, start: u32, kind: u8, endpoint: EndpointId) -> u64 {
    let first = if kind == 6 { 1920 } else { 32 };
    u64::from(128 * (marker + start + first) + 127 * 128 / 2) + loss_bias(endpoint)
}

fn loss_bias(endpoint: EndpointId) -> u64 {
    let arm = u64::from(serial(endpoint.arm) - 1);
    let checkpoint = endpoint.checkpoint as u64;
    (2 - checkpoint + 2 * arm * (2 - checkpoint)) * 128
}

fn wins(kind: u8, case: u32, checkpoint: usize) -> bool {
    !(checkpoint == 2 && matches!(kind, 9 | 15 | 16) && case == 0)
}

struct Session {
    model: Hash,
    id: EndpointId,
    receipt: DrawReceipt,
    choices: BTreeMap<u32, Row>,
    scripts: BTreeMap<u32, Script>,
}

impl CpuEndpoint for Session {
    fn model(&self) -> Hash {
        self.model
    }

    fn loss(&mut self, job: &Sequence) -> panel::Result<u64> {
        let kind = match (job.ids.len(), job.first) {
            (160, 32) => 0,
            (2048, 1920) => 6,
            _ => panic!("unexpected causal loss shape"),
        };
        let starts = self
            .receipt
            .rows
            .as_slice()
            .iter()
            .filter(|row| {
                (if row.kind < 6 { 0 } else { row.kind }) == kind
                    && marker(**row) + row.start == job.ids[0]
            })
            .count();
        assert_ne!(starts, 0);
        assert!(job.ids.windows(2).all(|pair| pair[1] == pair[0] + 1));
        Ok(job.ids[job.first as usize..]
            .iter()
            .map(|&id| u64::from(id))
            .sum::<u64>()
            + loss_bias(self.id))
    }

    fn choice_logits(&mut self, job: ChoiceJob<'_>) -> panel::Result<Vec<i32>> {
        let &[marker, kind, case] = &job.prefix[..3] else {
            unreachable!()
        };
        let row = self.choices[&marker];
        assert_eq!(kind, u32::from(row.kind));
        let winning_id = if kind == 16 && case == 1 { 201 } else { 200 };
        assert_eq!(job.alternatives, &[winning_id, 401 - winning_id]);
        let continuation = &job.prefix[3..];
        assert_eq!(continuation, &([200, 220, 200, 221][..continuation.len()]));
        if self.id.checkpoint == 0 {
            Ok(vec![0, 0])
        } else if wins(kind as u8, case, self.id.checkpoint) {
            Ok(vec![POSITIVE, NEGATIVE])
        } else {
            Ok(vec![NEGATIVE, POSITIVE])
        }
    }

    fn generate(&mut self, prefix: &[u32], limit: u32, mode: Mode) -> panel::Result<Generation> {
        let script = &self.scripts[&prefix[0]];
        let row = self.choices[&prefix[0]];
        let turn = (0..script.turns(self.id.checkpoint))
            .find(|&turn| script.prefix(self.id.checkpoint, turn) == prefix)
            .expect("canonical tool prefix, including the previous generated stop");
        let base = DrawKey {
            seed: self.receipt.seed,
            pool: self.receipt.pool,
            purpose: 2,
            kind: row.kind,
            i: row.i,
        }
        .hash();
        assert_eq!(
            mode,
            if row.i.is_multiple_of(2) {
                Mode::Greedy
            } else {
                Mode::Seeded(
                    Turn {
                        base,
                        t: turn as u8,
                    }
                    .hash(),
                )
            }
        );
        let consumed: usize = (0..turn)
            .map(|previous| script.turn(previous, self.id.checkpoint).len())
            .sum();
        assert_eq!(limit as usize, 64 - consumed);
        Ok(Generation {
            ids: script.turn(turn, self.id.checkpoint),
            reason: Reason::Stop,
        })
    }
}

fn model_id(arm: Hash, checkpoint: usize) -> Hash {
    identity(100_000 + 10 * serial(arm) + checkpoint as u32)
}

fn checkpoints(config: &Config, cut: Cut, arms: u32) -> Vec<Checkpoint<'_>> {
    let count = if cut == Cut::Midpoint { 2 } else { 3 };
    (1..=arms)
        .flat_map(|arm| {
            (0..count).map(move |checkpoint| Checkpoint {
                id: EndpointId {
                    arm: identity(arm),
                    checkpoint,
                    model: model_id(identity(arm), checkpoint),
                },
                config,
                packed_bytes: 4096 + u64::from(arm),
                manifest_bytes: 330,
            })
        })
        .collect()
}

#[derive(Debug)]
enum Attempt {
    Start(Partition),
    Complete(Partition, Usage),
    Incomplete(Progress, Usage, String),
}

fn record(log: &mut Vec<Attempt>, event: Event<'_>) -> io::Result<()> {
    log.push(match event {
        Event::Started(partition) => Attempt::Start(partition),
        Event::Complete(partition, usage) => Attempt::Complete(partition, usage),
        Event::Incomplete(progress, usage, error) => {
            Attempt::Incomplete(progress, usage, error.to_string())
        }
    });
    Ok(())
}

struct Harness<'a> {
    tokenizer: &'a Tokenizer,
    parameters: ParameterTable,
    log: Vec<Attempt>,
}

impl Harness<'_> {
    fn replay(
        &mut self,
        fixture: &mut Fixture,
        partition: Partition,
        settings: Settings<'_>,
    ) -> panel::Result<Replay> {
        let Fixture {
            objects,
            catalog,
            seed,
            receipt,
            scripts,
        } = fixture;
        let bytes = receipt.encode_to_vec();
        let declared = Declaration {
            partition,
            pins: catalog.pins(),
            seed: *seed,
            draw: settings.draw.unwrap_or(&bytes),
        };
        let panel = ReleasedPanel { declared, catalog };
        let mut backend = TestLoader {
            receipt,
            scripts,
            opens: Vec::new(),
        };
        let result = panel::replay(
            ReplayInputs {
                panel: &panel,
                checkpoints: settings.checkpoints,
                parameters: &self.parameters,
                tokenizer: self.tokenizer,
            },
            settings.order,
            objects,
            &mut backend,
            settings.allowance,
            &mut |event| record(&mut self.log, event),
        );
        if result.is_ok() {
            let mut expected = settings
                .checkpoints
                .iter()
                .map(|cp| cp.id)
                .collect::<Vec<_>>();
            if matches!(settings.order, EndpointOrder::Reverse) {
                expected.reverse();
            }
            assert_eq!(backend.opens, expected);
        }
        result
    }
}

struct TestLoader<'a> {
    receipt: &'a DrawReceipt,
    scripts: &'a BTreeMap<u32, Script>,
    opens: Vec<EndpointId>,
}

impl CheckpointLoader for TestLoader<'_> {
    type Endpoint = Session;

    fn open(&mut self, checkpoint: &Checkpoint<'_>) -> panel::Result<Session> {
        self.opens.push(checkpoint.id);
        let model = model_id(checkpoint.id.arm, checkpoint.id.checkpoint);
        Ok(Session {
            model,
            id: checkpoint.id,
            receipt: self.receipt.clone(),
            choices: self
                .receipt
                .rows
                .as_slice()
                .iter()
                .map(|row| (marker(*row), *row))
                .collect(),
            scripts: self.scripts.clone(),
        })
    }
}

#[derive(Clone, Copy)]
struct Settings<'a> {
    checkpoints: &'a [Checkpoint<'a>],
    order: EndpointOrder,
    allowance: Allowance,
    draw: Option<&'a [u8]>,
}

fn settings<'a>(checkpoints: &'a [Checkpoint<'a>]) -> Settings<'a> {
    Settings {
        checkpoints,
        order: EndpointOrder::Forward,
        allowance: OPEN,
        draw: None,
    }
}

fn expected_grade(kind: u8, checkpoint: usize) -> (u64, [u64; 2]) {
    match (kind, checkpoint) {
        (7, 0) => (F / 8, [0; 2]),
        (9, 0) => (F / 4, [F / 4, 0]),
        (15, 0) => (3 * F / 4, [F, 0]),
        (16, 0) => (F / 2, [F, F]),
        (_, 0) => (F / 2, [0; 2]),
        (9, 1) => (F, [F, 0]),
        (15, 1) => (F, [F, 0]),
        (16, 1) => (F, [F, F]),
        (_, 1) => (F, [0; 2]),
        (9, 2) => (F / 2, [0; 2]),
        (15, 2) => (0, [0; 2]),
        (16, 2) => (F / 2, [0; 2]),
        (_, 2) => (F, [0; 2]),
        _ => unreachable!(),
    }
}

fn serial_expected(fixture: &Fixture, replay: &Replay, expected: &[Checkpoint<'_>]) {
    assert_eq!(replay.items().len(), DRAW_ROWS);
    assert_eq!(replay.columns().len(), expected.len());
    for (column_index, (column, checkpoint)) in replay.columns().iter().zip(expected).enumerate() {
        let cp = checkpoint.id.checkpoint;
        assert_eq!(column.endpoint, checkpoint.id);
        assert_eq!(column.rows().len(), DRAW_ROWS);

        let mut bytes = vec![1, 0];
        bytes.extend(fixture.receipt.hash());
        bytes.extend(checkpoint.id.model);
        bytes.extend([0x88, 0x0c]); // canonical NBE count for 1544
        for ((item, expected), observed) in replay
            .items()
            .iter()
            .zip(fixture.receipt.rows.as_slice())
            .zip(column.rows())
        {
            assert_eq!(item.row, *expected);
            let indexed = fixture
                .catalog
                .entry(expected.kind, item.ordinal)
                .unwrap()
                .entry;
            assert_eq!(
                (indexed.family, indexed.problem),
                (expected.family, expected.problem)
            );
            let (value, checks) = match item.row.kind {
                0..=6 => (
                    loss_value(
                        marker(*expected),
                        expected.start,
                        expected.kind,
                        checkpoint.id,
                    ),
                    [0; 2],
                ),
                7..=16 => expected_grade(item.row.kind, cp),
                kind => {
                    let history = observed.history.as_ref().unwrap();
                    let script = &fixture.scripts[&marker(*expected)];
                    let mut ids = Vec::new();
                    let mut ends = [0; 4];
                    for (turn, end) in ends.iter_mut().enumerate().take(script.turns(cp)) {
                        ids.extend(script.turn(turn, cp));
                        *end = ids.len() as u8;
                    }
                    assert_eq!(history.ids(), ids);
                    assert_eq!(history.turn_ends, ends);
                    let failure = match (kind, cp) {
                        (20, 2) => Some(GenerationFailure::Format),
                        (24, 2) => Some(GenerationFailure::WrongStop),
                        _ => None,
                    };
                    assert_eq!(history.failure, failure);
                    if matches!(kind, 19 | 20) {
                        for check in history.tools.iter().take(if failure.is_none() {
                            script.turns(cp)
                        } else {
                            1
                        }) {
                            let check = check.as_ref().unwrap();
                            assert!(
                                check.syntax && check.schema && check.function && check.arguments
                            );
                            assert_eq!(check.action, Some(true));
                        }
                    }
                    (if failure.is_none() { F } else { 0 }, [0; 2])
                }
            };
            if item.row.kind < 17 {
                assert_eq!(observed.history, None);
            }
            assert_eq!(
                (observed.score.value, observed.score.checks),
                (value, checks),
                "row {:?}",
                item.row
            );
            bytes.extend(value.to_le_bytes());
            let count = match item.row.kind {
                9 | 15 => 1,
                16 => 2,
                _ => 0,
            };
            bytes.push(count);
            for check in &checks[..usize::from(count)] {
                bytes.extend(check.to_le_bytes());
            }
        }
        assert_eq!(bytes.len(), SCORES_BYTES);
        assert_eq!(replay.scores_bytes(column_index), bytes);
        assert_eq!(
            replay.scores_id(column_index),
            h(HashContext::ExamScores, &bytes)
        );
    }

    let per_arm = if replay.partition.cut == Cut::Midpoint {
        2
    } else {
        3
    };
    let mut observed = replay.comparisons().iter();
    for arm in expected.chunks_exact(per_arm) {
        for (i, before) in arm.iter().enumerate() {
            for after in &arm[i + 1..] {
                let pair = observed.next().unwrap();
                assert_eq!((pair.before, pair.after), (before.id, after.id));
                // Every loss sum ends in a half tick. With adjacent checkpoints
                // each stratum has both 0-tick and 2-tick differences. All
                // seven variance terms round up to one and ceil(sqrt(7)) is 3.
                let se = if after.id.checkpoint - before.id.checkpoint == 1 {
                    3
                } else {
                    0
                };
                assert_eq!(pair.se, se);
                let mut vetoes = [[false; 3]; 25];
                if after.id.checkpoint == 2 {
                    vetoes[9][1] = true;
                    vetoes[20][0] = true;
                    vetoes[24][0] = true;
                    vetoes[15][0] = true;
                    vetoes[15][1] = true;
                    vetoes[16][1] = true;
                    vetoes[16][2] = true;
                    if before.id.checkpoint == 1 {
                        vetoes[9][0] = true;
                        vetoes[9][1] = true;
                        vetoes[16][0] = true;
                    }
                }
                assert_eq!(pair.vetoes, vetoes);
                let value = |endpoint: EndpointId| {
                    let cp = endpoint.checkpoint;
                    let sum: u64 = (7..17)
                        .map(|kind| {
                            expected_grade(kind, cp).0 * u64::from(QUOTAS[usize::from(kind)])
                        })
                        .sum();
                    let loss: u64 = fixture.receipt.rows.as_slice()[..1000]
                        .iter()
                        .map(|row| {
                            let raw = loss_value(marker(*row), row.start, row.kind, endpoint);
                            assert_eq!(raw % 128, 64);
                            let floor = raw / 128;
                            floor + floor % 2
                        })
                        .sum();
                    nacre_scorer::rn(i128::from(sum) * 1000 - i128::from(loss) * 2048, 2_048_000)
                        .unwrap() as i64
                };
                assert_eq!(pair.delta, value(after.id) - value(before.id));
                assert_eq!(pair.quality_pass, pair.delta >= 4295 + 8 * se as i64);
            }
        }
    }
    assert!(observed.next().is_none());
}

fn scope(domain: Domain, cut: Cut) -> Partition {
    Partition {
        run: identity(900_000),
        domain,
        cut,
        ordinal: 0,
    }
}

fn base_counts() {
    for quota in QUOTAS {
        for delta in [-1, 0, 1] {
            let count = (quota as isize + delta) as usize;
            assert_eq!(
                panel::check_partition_quota(count, quota).is_ok(),
                delta == 0
            );
        }
    }
    for panels in [3, 4, 5] {
        assert_eq!(
            panel::check_pack_counts(0, panels, [4000, 2048, 128]).is_ok(),
            panels == 4
        );
    }
    for (extra, count) in [(0, 4), (1, 5), (2, 6)] {
        let exact = [1000, 512, 32].map(|quota| count * quota);
        for kind in 0..exact.len() {
            for delta in [-1, 0, 1] {
                let mut families = exact;
                families[kind] = (families[kind] as isize + delta) as usize;
                assert_eq!(
                    panel::check_pack_counts(extra, count, families).is_ok(),
                    delta == 0
                );
            }
        }
    }
    assert!(matches!(
        panel::check_pack_counts(usize::MAX, 4, [0; 3]),
        Err(Error::Limit("pack panels"))
    ));
    assert!(matches!(
        panel::check_pack_counts(usize::MAX - 4, usize::MAX, [0; 3]),
        Err(Error::Limit("pack families"))
    ));
}

fn generation_boundaries() {
    for n in [63, 64, 65] {
        let mut ids = vec![3; n];
        ids[n - 1] = OBSERVATION;
        let output = Generation {
            ids,
            reason: Reason::Stop,
        };
        assert_eq!(panel::check_generation(&output, 64).is_ok(), n <= 64);
    }
    for n in [0, 1, 2] {
        let output = Generation {
            ids: vec![END_OF_TEXT; n],
            reason: Reason::Stop,
        };
        assert_eq!(panel::check_generation(&output, 1).is_ok(), n == 1);
    }
    for n in [63, 64, 65] {
        let output = Generation {
            ids: vec![3; n],
            reason: Reason::Length,
        };
        assert_eq!(panel::check_generation(&output, 64).is_ok(), n == 64);
    }
    for id in [154_879, 154_880, 154_881] {
        let output = Generation {
            ids: vec![id],
            reason: Reason::Length,
        };
        assert_eq!(panel::check_generation(&output, 1).is_ok(), id == 154_879);
    }
    assert!(
        panel::check_generation(
            &Generation {
                ids: vec![3, END_OF_TEXT],
                reason: Reason::Length,
            },
            2
        )
        .is_err()
    );
    assert!(
        panel::check_generation(
            &Generation {
                ids: vec![END_OF_TEXT, OBSERVATION],
                reason: Reason::Stop,
            },
            2
        )
        .is_err()
    );
}

fn run_pack(
    harness: &mut Harness<'_>,
    fixtures: &mut [Fixture],
    partition: Partition,
    expected: &[Checkpoint<'_>],
) -> Vec<Option<Replay>> {
    fixtures
        .iter_mut()
        .enumerate()
        .map(|(ordinal, fixture)| {
            let scope = Partition {
                ordinal: partition.ordinal + ordinal,
                ..partition
            };
            let observed = harness.replay(fixture, scope, settings(expected)).unwrap();
            serial_expected(fixture, &observed, expected);
            let cold = harness.replay(fixture, scope, settings(expected)).unwrap();
            assert_eq!(cold, observed);
            let reverse = harness
                .replay(
                    fixture,
                    scope,
                    Settings {
                        order: EndpointOrder::Reverse,
                        ..settings(expected)
                    },
                )
                .unwrap();
            assert_eq!(reverse, observed);
            Some(observed)
        })
        .collect()
}

fn release_pack<'a>(
    fixtures: &'a [Fixture],
    bytes: &'a [Vec<u8>],
    partition: Partition,
) -> Vec<ReleasedPanel<'a>> {
    fixtures
        .iter()
        .zip(bytes)
        .enumerate()
        .map(|(ordinal, (fixture, bytes))| {
            fixture.release(
                Partition {
                    ordinal,
                    ..partition
                },
                bytes,
            )
        })
        .collect()
}

fn draw_bytes(fixtures: &[Fixture]) -> Vec<Vec<u8>> {
    fixtures
        .iter()
        .map(|fixture| fixture.receipt.encode_to_vec())
        .collect()
}

fn check_packs(
    fixtures: &[Fixture],
    mut midpoint: Vec<Option<Replay>>,
    final_pack: Vec<Option<Replay>>,
    public_midpoint: Vec<Option<Replay>>,
    public_final: Vec<Option<Replay>>,
    enlarged: Vec<Option<Replay>>,
) {
    let audit_mid = scope(Domain::Audit, Cut::Midpoint);
    let audit_final = scope(Domain::Audit, Cut::Final);
    let public_mid = scope(Domain::PublicReference, Cut::Midpoint);
    let public_end = scope(Domain::PublicReference, Cut::Final);
    let bytes = draw_bytes(fixtures);
    let mid = release_pack(&fixtures[..4], &bytes[..4], audit_mid);
    let final_panels = release_pack(&fixtures[4..8], &bytes[4..8], audit_final);
    let public_m = release_pack(&fixtures[8..12], &bytes[8..12], public_mid);
    let public_f = release_pack(&fixtures[8..12], &bytes[8..12], public_end);

    let index = 4 * DRAW_ROWS * panel::FAMILY_INDEX_BYTES;
    for available in [index - 1, index, index + 1] {
        assert_eq!(
            panel::check_pack(audit_mid, 4, &mid, &[], available).is_ok(),
            available >= index
        );
    }
    let audit = panel::check_pack(audit_mid, 4, &mid, &public_m, 2 * index).unwrap();
    audit.complete(&midpoint).unwrap();
    let final_check = panel::check_pack(audit_final, 4, &final_panels, &mid, 2 * index).unwrap();
    final_check.complete(&final_pack).unwrap();
    panel::check_pack(public_mid, 4, &public_m, &mid, 2 * index)
        .unwrap()
        .complete(&public_midpoint)
        .unwrap();
    panel::check_pack(public_end, 4, &public_f, &final_panels, 2 * index)
        .unwrap()
        .complete(&public_final)
        .unwrap();

    let mut previous = mid;
    previous.extend(public_m);
    assert!(panel::check_pack(audit_final, 4, &final_panels, &previous, 3 * index).is_ok());
    assert!(matches!(
        panel::check_pack(audit_mid, 4, &previous[..4], &previous, 3 * index),
        Err(Error::Invalid("overlapping pack families"))
    ));

    let increment = fixtures[12].release(
        Partition {
            ordinal: 4,
            ..audit_final
        },
        &bytes[12],
    );
    let mut larger = final_panels;
    larger.push(increment);
    assert!(matches!(
        panel::check_pack(audit_final, 5, &larger, &previous, 3 * index),
        Err(Error::Limit("family index"))
    ));
    panel::check_pack(audit_final, 5, &larger, &previous, 3 * index + index / 4)
        .unwrap()
        .complete(&enlarged)
        .unwrap();

    let mut mixed = release_pack(&fixtures[..4], &bytes[..4], audit_mid);
    mixed[3] = fixtures[7].release(
        Partition {
            ordinal: 3,
            ..audit_final
        },
        &bytes[7],
    );
    assert!(matches!(
        panel::check_pack(audit_mid, 4, &mixed, &[], index),
        Err(Error::Invalid("partition binding"))
    ));

    midpoint.swap(0, 1);
    let ordinary_mid = release_pack(&fixtures[..4], &bytes[..4], audit_mid);
    let audit = panel::check_pack(audit_mid, 4, &ordinary_mid, &[], index).unwrap();
    assert!(matches!(
        audit.complete(&midpoint),
        Err(Error::Invalid("pack replay binding"))
    ));
    midpoint.swap(0, 1);
    midpoint[3] = None;
    assert!(matches!(
        audit.complete(&midpoint),
        Err(Error::Invalid("censored partition"))
    ));
    assert!(matches!(
        audit.complete(&midpoint[..3]),
        Err(Error::Invalid("incomplete pack"))
    ));
}

fn meter_oracle(fixture: &Fixture, checkpoints: &[Checkpoint<'_>]) -> (u128, usize, u64) {
    let mut max_cache = 0;
    let mut work = 0;
    let mut bytes = 0;
    for checkpoint in checkpoints {
        let cost = WorkCost::new(checkpoint.config).unwrap();
        work += cost.cold(checkpoint.manifest_bytes.into()).unwrap();
        bytes += checkpoint.manifest_bytes + checkpoint.packed_bytes;
        for row in fixture.receipt.rows.as_slice() {
            let kind = row.kind;
            let (key, cost) = match kind {
                0..=6 => {
                    let entry = fixture
                        .catalog
                        .bucket(kind)
                        .unwrap()
                        .iter()
                        .find(|entry| entry.entry.family == row.family)
                        .unwrap();
                    let window = entry.loss.unwrap();
                    let length = if kind == 6 { 2048 } else { 160 };
                    (
                        ObjectKey::new(ObjectKind::Document, window.document),
                        cost.item(WorkItem::Loss { length }).unwrap(),
                    )
                }
                7..=16 => {
                    let visits = match kind {
                        7 => 3,
                        9 => 2,
                        _ => 1,
                    };
                    let values: u128 = (0..visits)
                        .map(|visit| {
                            cost.item(WorkItem::Choice {
                                length: 3 + visit * 2,
                            })
                            .unwrap()
                        })
                        .sum();
                    (
                        ObjectKey::new(ObjectKind::Problem, row.problem),
                        values * SCENARIOS[usize::from(kind - 7)] as u128,
                    )
                }
                _ => (
                    ObjectKey::new(ObjectKind::Problem, row.problem),
                    cost.item(WorkItem::Generation {
                        input_allowance: if kind == 24 { 8192 } else { 256 },
                        output_allowance: 64,
                    })
                    .unwrap(),
                ),
            };
            work += cost;
            max_cache = max_cache.max(fixture.objects.by_key[&key].len());
        }
    }
    (work, max_cache, bytes)
}

fn bounds(harness: &mut Harness<'_>, fixture: &mut Fixture, config: &Config) {
    for (spend, passes) in [(0, true), (1, true), (2, false)] {
        let (mut available, mut used) = (2, u128::MAX - 1);
        assert_eq!(
            panel::charge_work(&mut available, &mut used, spend).is_ok(),
            passes
        );
        assert_eq!(
            (available, used),
            if passes {
                (2 - spend, u128::MAX - 1 + spend)
            } else {
                (2, u128::MAX - 1)
            }
        );
    }
    let partition = scope(Domain::Audit, Cut::Final);
    let endpoints = checkpoints(config, Cut::Final, 2);
    let base = settings(&endpoints);
    let successful = harness.replay(fixture, partition, base).unwrap();
    let Attempt::Complete(scope, cap) = *harness.log.last().unwrap() else {
        panic!("no completion")
    };
    assert_eq!(scope, partition);
    assert_eq!(
        (cap.work, cap.row_cache_bytes, cap.checkpoint_bytes),
        meter_oracle(fixture, &endpoints)
    );
    let exact = Allowance {
        work: cap.work,
        row_cache_bytes: cap.row_cache_bytes,
        checkpoint_bytes: cap.checkpoint_bytes,
        temporary: StorageAllowance {
            bytes: cap.temporary_bytes as u64,
            entries: 0,
        },
    };
    for delta in [-1, 0, 1i128] {
        for (resource, allowance) in [
            (
                "paired work",
                Allowance {
                    work: (cap.work as i128 + delta) as u128,
                    ..OPEN
                },
            ),
            (
                "row cache bytes",
                Allowance {
                    row_cache_bytes: (cap.row_cache_bytes as i128 + delta) as usize,
                    ..OPEN
                },
            ),
            (
                "checkpoint bytes",
                Allowance {
                    checkpoint_bytes: (cap.checkpoint_bytes as i128 + delta) as u64,
                    ..OPEN
                },
            ),
            (
                "temporary bytes",
                Allowance {
                    temporary: StorageAllowance {
                        bytes: (cap.temporary_bytes as i128 + delta) as u64,
                        entries: 0,
                    },
                    ..OPEN
                },
            ),
        ] {
            let result = harness.replay(fixture, partition, Settings { allowance, ..base });
            if delta < 0 {
                assert!(
                    matches!(result, Err(Error::Limit(actual)) if actual == resource),
                    "{resource}: {result:?}"
                );
                let [
                    Attempt::Start(start),
                    Attempt::Incomplete(progress, reached, error),
                ] = &harness.log[harness.log.len() - 2..]
                else {
                    panic!("censored attempt not preserved");
                };
                assert_eq!(*start, partition);
                assert_eq!(progress.partition, partition);
                assert!(error.ends_with(resource));
                if resource == "paired work" {
                    assert_eq!(progress.position, Some(DRAW_ROWS - 1));
                    assert_eq!(progress.endpoint, Some(endpoints.last().unwrap().id));
                    assert!(reached.work < cap.work && reached.work > 0);
                }
            } else {
                assert_eq!(result.unwrap(), successful);
            }
        }
    }
    assert_eq!(
        harness
            .replay(
                fixture,
                partition,
                Settings {
                    allowance: exact,
                    ..base
                }
            )
            .unwrap(),
        successful
    );
    for (resource, allowance) in [
        ("paired work", Allowance { work: 0, ..OPEN }),
        (
            "row cache bytes",
            Allowance {
                row_cache_bytes: 0,
                ..OPEN
            },
        ),
        (
            "checkpoint bytes",
            Allowance {
                checkpoint_bytes: 0,
                ..OPEN
            },
        ),
        (
            "temporary bytes",
            Allowance {
                temporary: StorageAllowance {
                    bytes: 0,
                    entries: 0,
                },
                ..OPEN
            },
        ),
    ] {
        assert!(
            matches!(harness.replay(fixture, partition, Settings { allowance, ..base }), Err(Error::Limit(actual)) if actual == resource)
        );
    }
    let single_arm = checkpoints(config, Cut::Final, 1);
    let smaller = harness
        .replay(fixture, partition, settings(&single_arm))
        .unwrap();
    let Attempt::Complete(_, use_small) = *harness.log.last().unwrap() else {
        panic!("no smaller completion")
    };
    assert_eq!(smaller.columns().len(), 3);
    assert!(use_small.work < cap.work && use_small.checkpoint_bytes < cap.checkpoint_bytes);
    let small = Allowance {
        work: use_small.work,
        ..OPEN
    };
    assert!(matches!(
        harness.replay(
            fixture,
            partition,
            Settings {
                allowance: small,
                ..base
            }
        ),
        Err(Error::Limit("paired work"))
    ));
    assert_eq!(
        harness
            .replay(
                fixture,
                partition,
                Settings {
                    allowance: exact,
                    ..base
                }
            )
            .unwrap(),
        successful
    );
    let mut overflow = endpoints.clone();
    overflow[0].packed_bytes = u64::MAX;
    assert!(matches!(
        harness.replay(fixture, partition, settings(&overflow)),
        Err(Error::Limit("checkpoint bytes"))
    ));
    println!("six-column replay demand: {cap:?}");
}

fn rejects(harness: &mut Harness<'_>, fixture: &mut Fixture, config: &Config) {
    let partition = scope(Domain::Audit, Cut::Midpoint);
    let endpoints = checkpoints(config, Cut::Midpoint, 1);
    let base = settings(&endpoints);
    let observed = harness.replay(fixture, partition, base).unwrap();
    let mut bytes = fixture.receipt.encode_to_vec();
    assert_eq!(bytes.len(), DRAW_BYTES);
    for size in [DRAW_BYTES - 1, DRAW_BYTES, DRAW_BYTES + 1] {
        bytes.resize(size, 0);
        // Keep the entire canonical receipt in the exact and oversize cases.
        if size >= DRAW_BYTES {
            bytes[..DRAW_BYTES].copy_from_slice(&fixture.receipt.encode_to_vec());
        }
        let result = harness.replay(
            fixture,
            partition,
            Settings {
                draw: Some(&bytes),
                ..base
            },
        );
        assert_eq!(result.is_ok(), size == DRAW_BYTES);
        if size == DRAW_BYTES {
            assert_eq!(result.unwrap(), observed);
        } else {
            assert!(matches!(result, Err(Error::Invalid("Draw byte length"))));
        }
    }
    for n in [DRAW_ROWS - 1, DRAW_ROWS, DRAW_ROWS + 1] {
        let mut rows = fixture.receipt.rows.as_slice().to_vec();
        rows.resize(n, *rows.last().unwrap());
        let admissible = List::<_, DRAW_ROWS>::new(rows);
        assert_eq!(admissible.is_ok(), n <= DRAW_ROWS);
        if let Ok(rows) = admissible {
            let raw = DrawReceipt {
                rows,
                ..fixture.receipt.clone()
            }
            .encode_to_vec();
            assert_eq!(
                harness
                    .replay(
                        fixture,
                        partition,
                        Settings {
                            draw: Some(&raw),
                            ..base
                        }
                    )
                    .is_ok(),
                n == DRAW_ROWS
            );
        }
    }
    let mut changed = fixture.receipt.clone();
    let mut rows = changed.rows.into_inner();
    rows[0].start ^= 1;
    changed.rows = list(rows);
    let changed = changed.encode_to_vec();
    assert!(matches!(
        harness.replay(
            fixture,
            partition,
            Settings {
                draw: Some(&changed),
                ..base
            }
        ),
        Err(Error::Exam(nacre_exam::Error::Invalid(
            "draw receipt mismatch"
        )))
    ));
    let mut scores = observed.scores_bytes(0);
    for size in [SCORES_BYTES - 1, SCORES_BYTES, SCORES_BYTES + 1] {
        scores.resize(size, 0);
        if size >= SCORES_BYTES {
            scores[..SCORES_BYTES].copy_from_slice(&observed.scores_bytes(0));
        }
        assert_eq!(
            observed.verify_scores(0, &scores).is_ok(),
            size == SCORES_BYTES
        );
    }
    let mut scores = observed.scores_bytes(0);
    *scores.last_mut().unwrap() ^= 1;
    assert!(matches!(
        observed.verify_scores(0, &scores),
        Err(Error::Invalid("Scores replay mismatch"))
    ));
    assert!(matches!(
        observed.verify_scores(1, &observed.scores_bytes(0)),
        Err(Error::Invalid("Scores replay mismatch"))
    ));

    let mut wrong_endpoint = endpoints.clone();
    wrong_endpoint[1].id.model = identity(990_000);
    assert!(matches!(
        harness.replay(fixture, partition, settings(&wrong_endpoint)),
        Err(Error::Invalid("opened checkpoint model"))
    ));
    assert!(matches!(
        harness.replay(fixture, partition, settings(&endpoints[..1])),
        Err(Error::Invalid("checkpoint count"))
    ));
    wrong_endpoint[0].id.checkpoint = 1;
    assert!(matches!(
        harness.replay(fixture, partition, settings(&wrong_endpoint)),
        Err(Error::Invalid("checkpoint binding"))
    ));
    let last = fixture.receipt.rows.as_slice().last().unwrap();
    let key = ObjectKey::new(ObjectKind::Problem, last.problem);
    fixture.objects.missing = Some(key);
    assert!(
        matches!(harness.replay(fixture, partition, base), Err(Error::Exam(nacre_exam::Error::Missing(actual))) if actual == key)
    );
    assert!(
        matches!(harness.log.last(), Some(Attempt::Incomplete(Progress { position: Some(position), endpoint: None, .. }, usage, _))
        if *position == DRAW_ROWS - 1 && usage.work > 0)
    );
    fixture.objects.missing = None;
    fixture.objects.changed = Some(key);
    assert!(matches!(
        harness.replay(fixture, partition, base),
        Err(Error::Exam(nacre_exam::Error::WrongCopy(actual))) if actual == key
    ));
    fixture.objects.changed = None;
    assert_eq!(harness.replay(fixture, partition, base).unwrap(), observed);
}

/// Rewrite the authenticated ancestors of one guard change. The new closure
/// can stage by itself, but it cannot satisfy the original draw declaration.
fn rewrite_guard(
    fixture: &mut Fixture,
    tokenizer: &Tokenizer,
    kind: u8,
    change: impl FnOnce(&mut Guard),
) -> nacre_exam::Result<Catalog> {
    rewrite_suite(fixture, tokenizer, kind, |problem| {
        let Body::Guard(guard) = &mut problem.body else {
            unreachable!()
        };
        change(guard);
    })
}

fn rewrite_suite(
    fixture: &mut Fixture,
    tokenizer: &Tokenizer,
    kind: u8,
    change: impl FnOnce(&mut Problem),
) -> nacre_exam::Result<Catalog> {
    let old = fixture.catalog.pins();
    let mut suites = Suites::decode_exact(
        &fixture.objects.by_key[&ObjectKey::new(ObjectKind::Suites, old.suites)],
    )?;
    let mut buckets = suites.buckets.into_inner();
    let bucket = &mut buckets[usize::from(kind - 7)];
    let &[shard] = bucket.shards.as_slice() else {
        panic!("suite fixture must fit one shard")
    };
    let mut shard =
        Shard::decode_exact(&fixture.objects.by_key[&ObjectKey::new(ObjectKind::Shard, shard)])?;
    let mut entries = shard.entries.into_inner();
    let first = &mut entries[0];
    let mut problem = Problem::decode_exact(
        &fixture.objects.by_key[&ObjectKey::new(ObjectKind::Problem, first.problem)],
    )?;
    change(&mut problem);
    first.problem = fixture.objects.insert(ObjectKind::Problem, &problem);
    shard.entries = list(entries);
    bucket.shards = list(vec![fixture.objects.insert(ObjectKind::Shard, &shard)]);
    suites.buckets = list(buckets);
    let suites = fixture.objects.insert(ObjectKind::Suites, &suites);
    let mut pool =
        Pool::decode_exact(&fixture.objects.by_key[&ObjectKey::new(ObjectKind::Pool, old.pool)])?;
    pool.suites = suites;
    let pool = fixture.objects.insert(ObjectKind::Pool, &pool);
    Catalog::stage(
        CatalogPins {
            pool,
            suites,
            ..old
        },
        tokenizer,
        &mut fixture.objects,
    )
}

fn guard_boundaries(
    harness: &mut Harness<'_>,
    fixture: &mut Fixture,
    guards: &GuardBodies,
    config: &Config,
) {
    for (kind, lengths, exact) in [(21, [255, 256, 257], false), (24, [8191, 8192, 8193], true)] {
        for length in lengths {
            let mut ids = vec![guards.answer[0]; length - GUARD_SUFFIX.len()];
            ids.extend(GUARD_SUFFIX);
            let prompt = List::<_, 8192>::new(ids);
            if length == 8193 {
                assert!(prompt.is_err());
                continue;
            }
            let stage = rewrite_guard(fixture, harness.tokenizer, kind, |guard| {
                guard.prompt = prompt.unwrap();
            });
            assert_eq!(
                stage.is_ok(),
                length == lengths[1] || !exact && length < lengths[1]
            );
            if let Err(error) = stage {
                match length {
                    257 => assert!(matches!(
                        error,
                        nacre_exam::Error::Codec(nacre_codec::Error::LengthLimit {
                            length: 257,
                            max: 256
                        })
                    )),
                    8191 => assert!(matches!(
                        error,
                        nacre_exam::Error::Codec(nacre_codec::Error::InvalidValue(
                            "retrieval prompt length"
                        ))
                    )),
                    _ => panic!("guard prompt {length}: {error}"),
                }
            }
        }
    }

    for (minimum, passes) in [
        (0, false),
        (1, true),
        (2, true),
        (62, true),
        (63, true),
        (64, false),
    ] {
        let stage = rewrite_guard(fixture, harness.tokenizer, 21, |guard| {
            guard.minimum = minimum;
            guard.check =
                Check::Exact(SortedSet::new(vec![list(vec![guards.answer[0]; 63])]).unwrap());
        });
        assert_eq!(stage.is_ok(), passes, "guard minimum {minimum}");
    }
    let frozen = fixture.receipt.encode_to_vec();
    let original = fixture.catalog.pins();
    let altered = rewrite_guard(fixture, harness.tokenizer, 20, |guard| {
        let Check::Tool(task) = &mut guard.check else {
            unreachable!()
        };
        let mut turns = task.turns.clone().into_inner();
        let mut edges = turns[0].edges.clone().into_inner();
        let mut reply = edges[0].reply.clone().into_inner();
        reply.insert(2, guards.answer[0]);
        edges[0].reply = list(reply);
        turns[0].edges = list(edges);
        task.turns = list(turns);
    })
    .expect("alternate valid tool closure");
    assert_ne!(original, altered.pins());
    let old = std::mem::replace(&mut fixture.catalog, altered);
    let endpoints = checkpoints(config, Cut::Midpoint, 1);
    let partition = scope(Domain::Audit, Cut::Midpoint);
    let result = harness.replay(
        fixture,
        partition,
        Settings {
            draw: Some(&frozen),
            ..settings(&endpoints)
        },
    );
    assert!(matches!(
        result,
        Err(Error::Exam(nacre_exam::Error::Invalid(
            "draw receipt mismatch"
        )))
    ));
    assert!(matches!(
        harness.log.last(),
        Some(Attempt::Incomplete(
            Progress {
                position: None,
                endpoint: None,
                ..
            },
            Usage { work: 0, .. },
            _
        ))
    ));
    fixture.catalog = old;
}

fn tool_output_boundary(harness: &mut Harness<'_>, fixture: &mut Fixture, config: &Config) {
    let tokenizer = harness.tokenizer;
    let partition = scope(Domain::Audit, Cut::Midpoint);
    let endpoints = checkpoints(config, Cut::Midpoint, 1);
    for total in [63, 64, 65] {
        let kind = 20;
        let marker = marker(
            fixture
                .receipt
                .rows
                .as_slice()
                .iter()
                .copied()
                .find(|row| {
                    row.kind == kind
                        && fixture.catalog.bucket(kind).unwrap()[0].entry.family == row.family
                })
                .unwrap(),
        );
        let mut script = fixture.scripts[&marker].clone();
        let changed = rewrite_guard(fixture, tokenizer, kind, |guard| {
            let Check::Tool(task) = &mut guard.check else {
                unreachable!()
            };
            let mut turns = task.turns.clone().into_inner();
            for (step, (node, length)) in turns.iter_mut().zip([18, 18, total - 45]).enumerate() {
                let name = ["c", "d", "e"][step];
                let letter = tokenizer.encode(name).unwrap();
                assert_eq!(letter.len(), 1);
                let mut output = vec![CALL_OPEN];
                output.extend(std::iter::repeat_n(letter[0], length));
                output.extend([CALL_CLOSE, OBSERVATION]);
                let mut edges = node.edges.clone().into_inner();
                edges[0].call.name = label(&name.repeat(length));
                edges[0].reference.output = list(output.clone());
                node.edges = list(edges);
                script.output[step] = output;
            }
            task.turns = list(turns);
        });
        if total == 65 {
            assert!(matches!(
                changed,
                Err(nacre_exam::Error::Invalid("tool path budget"))
            ));
            continue;
        }
        let changed = changed.expect("three complete tool calls");
        let receipt = serial_draw(&changed, fixture.seed);
        let old_catalog = std::mem::replace(&mut fixture.catalog, changed);
        let old_receipt = std::mem::replace(&mut fixture.receipt, receipt);
        let old_script = fixture.scripts.insert(marker, script).unwrap();
        let replay = harness
            .replay(fixture, partition, settings(&endpoints))
            .unwrap();
        let position = replay
            .items()
            .iter()
            .position(|item| item.row.kind == kind && item.ordinal == 0)
            .unwrap();
        for column in replay.columns() {
            let guard = &column.rows()[position];
            let history = guard.history.as_ref().unwrap();
            assert_eq!(guard.score.value, F);
            assert_eq!(history.ids().len(), total);
            assert_eq!(history.turn_ends, [21, 42, total as u8, 0]);
            for end in history.turn_ends.into_iter().filter(|&end| end != 0) {
                assert_eq!(history.ids()[usize::from(end - 1)], OBSERVATION);
            }
        }
        fixture.catalog = old_catalog;
        fixture.receipt = old_receipt;
        fixture.scripts.insert(marker, old_script);
    }
}

fn graded_boundary(fixture: &mut Fixture, tokenizer: &Tokenizer) {
    for count in [255, 256, 257] {
        let staged = rewrite_suite(fixture, tokenizer, 8, |problem| {
            let Body::Graded(body) = &mut problem.body else {
                unreachable!()
            };
            let mut cases = body.scenarios.clone().into_inner();
            cases[0].prompt = list(vec![32; 128]);
            cases[1].prompt = list(vec![32; count - 128]);
            body.scenarios = list(cases);
        });
        if count <= 256 {
            staged.unwrap();
        } else {
            assert!(matches!(
                staged,
                Err(nacre_exam::Error::Invalid("graded aggregate prefix IDs"))
            ));
        }
    }
}

fn stage_roster(
    tokenizer: &Tokenizer,
    counts: [u32; 25],
    loss: usize,
    suite: usize,
) -> nacre_exam::Result<Catalog> {
    // All typed root bytes are real. Missing shards distinguish accepted
    // geometry from a refusal before transfers at the structural boundary.
    let mut store = Objects::default();
    let bucket = |kind: usize| {
        let count = counts.get(kind).copied().unwrap_or(4);
        let shards = (0..count.div_ceil(MAX_SHARD as u32).min(1024))
            .map(|ordinal| identity(((kind as u32 + 1) << 16) | ordinal))
            .collect();
        Bucket {
            kind: kind as u8,
            count,
            shards: list(shards),
        }
    };
    let suites = store.insert(
        ObjectKind::Suites,
        &Suites {
            buckets: List::new((7..7 + suite).map(bucket).collect())?,
        },
    );
    let pool = store.insert(
        ObjectKind::Pool,
        &Pool {
            tokenizer: 0,
            policy: 0,
            loss: List::new((0..loss).map(bucket).collect())?,
            suites,
        },
    );
    Catalog::stage(
        CatalogPins {
            pool,
            suites,
            tokenizer: tokenizer.id(),
        },
        tokenizer,
        &mut store,
    )
}

fn roster_boundaries(tokenizer: &Tokenizer) {
    let get_shard = |result| {
        assert!(matches!(
            result,
            Err(nacre_exam::Error::Missing(ObjectKey {
                kind: ObjectKind::Shard,
                ..
            }))
        ))
    };
    for (loss, suite) in [(6, 18), (7, 17), (7, 18), (8, 18), (7, 19)] {
        let result = stage_roster(tokenizer, QUOTAS, loss, suite);
        match (loss, suite) {
            (7, 18) => get_shard(result),
            (8, 18) | (7, 19) => {
                assert!(matches!(
                    result,
                    Err(nacre_exam::Error::Codec(
                        nacre_codec::Error::LengthLimit { .. }
                    ))
                ));
            }
            _ => assert!(matches!(
                result,
                Err(nacre_exam::Error::Invalid("bucket roster"))
            )),
        }
    }
    for count in [1_048_575, 1_048_576, 1_048_577] {
        let mut counts = QUOTAS;
        counts[0] = count;
        let result = stage_roster(tokenizer, counts, 7, 18);
        if count <= 1_048_576 {
            get_shard(result);
        } else {
            assert!(matches!(
                result,
                Err(nacre_exam::Error::Invalid("bucket kind/count"))
            ));
        }
    }
    for total in [4_194_303, 4_194_304, 4_194_305] {
        let mut counts = QUOTAS;
        counts[..3].fill(1_048_576);
        counts[3] = total - counts[..3].iter().chain(&counts[4..]).sum::<u32>();
        let result = stage_roster(tokenizer, counts, 7, 18);
        if total <= 4_194_304 {
            get_shard(result);
        } else {
            assert!(matches!(
                result,
                Err(nacre_exam::Error::Invalid("pool family limit"))
            ));
        }
    }
    for count in [1023, 1024, 1025] {
        let ids = (1..=count).map(identity).collect::<Vec<_>>();
        assert_eq!(List::<Hash, 1024>::new(ids).is_ok(), count <= 1024);
        let entries = (1..=count)
            .map(|id| Entry {
                family: identity(id),
                problem: identity(id + 2000),
            })
            .collect();
        match List::<Entry, 1024>::new(entries) {
            Ok(entries) => {
                let wire = Shard { kind: 0, entries }.encode_to_vec();
                assert_eq!(wire.len(), 5 + count as usize * 64);
                assert_eq!(
                    Shard::decode_exact(&wire).unwrap().entries.as_slice().len(),
                    count as usize
                );
            }
            Err(_) => assert_eq!(count, 1025),
        }
    }
    for bytes in [65_540, 65_541, 65_542] {
        let mut encoded = Shard {
            kind: 0,
            entries: list(
                (1..=1024)
                    .map(|id| Entry {
                        family: identity(id),
                        problem: identity(id + 2000),
                    })
                    .collect(),
            ),
        }
        .encode_to_vec();
        encoded.resize(bytes, 0);
        assert_eq!(Shard::decode_exact(&encoded).is_ok(), bytes == 65_541);
    }
}

fn larger_reference(harness: &mut Harness<'_>, guards: &GuardBodies, config: &Config) {
    let mut quotas = QUOTAS;
    quotas[24] += 1;
    let mut fixture = fixture_with_quotas(harness.tokenizer, guards, 13, quotas);
    let checkpoints = checkpoints(config, Cut::Midpoint, 1);
    let public = scope(Domain::PublicReference, Cut::Midpoint);
    let private = scope(Domain::Audit, Cut::Midpoint);
    let observed = harness
        .replay(&mut fixture, public, settings(&checkpoints))
        .unwrap();
    serial_expected(&fixture, &observed, &checkpoints);
    let bytes = fixture.receipt.encode_to_vec();
    let panels = [fixture.release(public, &bytes)];
    let index = fixture.catalog.family_count() * panel::FAMILY_INDEX_BYTES;
    panel::check_pack(public, 1, &panels, &[], index)
        .unwrap()
        .complete(&[Some(observed)])
        .unwrap();

    assert!(matches!(
        harness.replay(&mut fixture, private, settings(&checkpoints)),
        Err(Error::Invalid("partition quota"))
    ));
}

#[test]
fn pilot_audit_paired_panel() {
    let directory =
        std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").expect("profile 0 tokenizer directory");
    let tokenizer = Tokenizer::load(directory).expect("checked profile 0 bundle");
    let guards = GuardBodies::new(&tokenizer);
    let mut fixtures: Vec<_> = (0..13).map(|id| fixture(&tokenizer, &guards, id)).collect();
    let config = Config::nacre_tiny();
    let midpoint = checkpoints(&config, Cut::Midpoint, 2);
    let final_pack = checkpoints(&config, Cut::Final, 2);
    let mut harness = Harness {
        tokenizer: &tokenizer,
        parameters: ParameterTable::private_tiny(),
        log: Vec::new(),
    };

    base_counts();
    roster_boundaries(&tokenizer);
    generation_boundaries();
    let mid = run_pack(
        &mut harness,
        &mut fixtures[..4],
        scope(Domain::Audit, Cut::Midpoint),
        &midpoint,
    );
    let finals = run_pack(
        &mut harness,
        &mut fixtures[4..8],
        scope(Domain::Audit, Cut::Final),
        &final_pack,
    );
    let public_m = run_pack(
        &mut harness,
        &mut fixtures[8..12],
        scope(Domain::PublicReference, Cut::Midpoint),
        &midpoint,
    );
    let public_f = run_pack(
        &mut harness,
        &mut fixtures[8..12],
        scope(Domain::PublicReference, Cut::Final),
        &final_pack,
    );
    let larger = run_pack(
        &mut harness,
        &mut fixtures[4..8],
        scope(Domain::Audit, Cut::Final),
        &final_pack,
    );
    // The alternate predeclared five-partition fixture uses the same base
    // endpoints and a fifth fresh panel. It is an independent rehearsal.
    let mut enlarged: Vec<_> = larger.into_iter().take(4).collect();
    enlarged.extend(run_pack(
        &mut harness,
        &mut fixtures[12..],
        Partition {
            ordinal: 4,
            ..scope(Domain::Audit, Cut::Final)
        },
        &final_pack,
    ));
    check_packs(&fixtures, mid, finals, public_m, public_f, enlarged);
    bounds(&mut harness, &mut fixtures[4], &config);
    rejects(&mut harness, &mut fixtures[0], &config);
    graded_boundary(&mut fixtures[0], &tokenizer);
    guard_boundaries(&mut harness, &mut fixtures[0], &guards, &config);
    tool_output_boundary(&mut harness, &mut fixtures[0], &config);
    larger_reference(&mut harness, &guards, &config);
    assert_eq!(fixtures[0].scripts.len(), GENERATION_ROWS);
}
