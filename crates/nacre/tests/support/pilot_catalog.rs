//! Disposable public-format catalog inputs encoded through pinned profile 0.

use std::ops::Range;

use super::{
    build::{self, BuiltCatalog, CatalogLimits, Preimages},
    catalog,
    prefixes::{self, Render, Site},
};
use nacre_codec::{BoundedBytes, BoundedString, Decode, Encode, Hash, List, SortedSet, VarU64};
use nacre_exam::{
    Action, Blob, Body, Call, Cell, Check, Choice, Document, Field, Graded, Guard, Node, ObjectKey,
    ObjectKind, Problem, QUOTAS, Reference, Scenario, Source, StagedObject, State, Target,
    ToolTask, Transition, TurnNode, Value,
};
use nacre_text::{END_OF_TEXT, GUARD_SUFFIX, RESPONSE_CLOSE, RESPONSE_OPEN, Tokenizer};

pub(crate) const LIMITS: CatalogLimits = CatalogLimits {
    rows: usize::MAX,
    source_visits: usize::MAX,
    bytes: usize::MAX,
    tokenization_bytes: usize::MAX,
    retained_bytes: usize::MAX,
    output_bytes: usize::MAX,
};

pub(crate) fn list<T, const N: usize>(values: Vec<T>) -> List<T, N> {
    List::new(values).unwrap()
}

pub(crate) fn label(index: usize) -> Hash {
    let mut label = [0; 32];
    label[..8].copy_from_slice(&(index as u64).to_be_bytes());
    label
}

pub(crate) fn put(objects: &mut Preimages, kind: ObjectKind, record: &impl Encode) -> Hash {
    let wire = record.encode_to_vec();
    let key = ObjectKey::from_wire(kind, &wire);
    objects.insert(key, wire);
    key.id
}

pub(crate) fn get<D: Decode>(objects: &Preimages, kind: ObjectKind, id: Hash) -> D {
    D::decode_exact(&objects[&ObjectKey::new(kind, id)]).unwrap()
}

pub(crate) fn blob(objects: &mut Preimages, data: &[u8]) -> Hash {
    put(
        objects,
        ObjectKind::Blob,
        &Blob {
            data: BoundedBytes::new(data.to_vec()).unwrap(),
        },
    )
}

fn field(wire: &mut Vec<u8>, value: &[u8]) {
    VarU64(value.len() as u64).encode(wire);
    wire.extend_from_slice(value);
}

fn source(
    objects: &mut Preimages,
    uri: String,
    original: &[u8],
    extract: Option<usize>,
) -> (Hash, Hash) {
    let mut notices = b"CC0-1.0 disposable test material and notices".to_vec();
    if extract.is_some() {
        notices.resize(1_048_576, b' ');
    }
    let notices = blob(objects, &notices);
    let (transform, evidence) = if let Some(end) = extract {
        let mut evidence = vec![2, 0, 0, 0, 0]; // version, kind, ordinal, human origin
        for item in [
            "1.0",
            "Test attribution",
            "Select the initial span",
            "Test lineage",
            "Test clearance",
            "Test content grant",
        ] {
            field(&mut evidence, item.as_bytes());
        }
        false.encode(&mut evidence);
        VarU64(1).encode(&mut evidence);
        for value in [0, 0, end] {
            VarU64(value as u64).encode(&mut evidence);
        }
        field(&mut evidence, b"");
        (catalog::forms::EXTRACT, evidence)
    } else {
        let mut evidence = 1u16.encode_to_vec();
        0u8.encode(&mut evidence);
        for one in [
            b"Recorded test origin".as_slice(),
            b"Reviewed public test clearance",
        ] {
            field(&mut evidence, one);
        }
        ("verbatim-v1", evidence)
    };
    let provenance = blob(objects, &evidence);
    let original = blob(objects, original);
    let source = put(
        objects,
        ObjectKind::Source,
        &Source {
            corpus: BoundedString::new("B23b disposable input".into()).unwrap(),
            uri: BoundedString::new(uri).unwrap(),
            revision: BoundedString::new("test-revision-1".into()).unwrap(),
            license: BoundedString::new("CC0-1.0".into()).unwrap(),
            license_uri: BoundedString::new("urn:spdx:CC0-1.0".into()).unwrap(),
            notices,
            provenance,
            original,
            transform: BoundedString::new(transform.into()).unwrap(),
        },
    );
    (source, original)
}

fn distinct_ids(index: usize, count: usize) -> Vec<u32> {
    let mut state = index as u64 + 1;
    (0..count)
        .map(|_| {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            154821 + ((state >> 60) as u32)
        })
        .collect()
}

#[derive(Default)]
pub(crate) struct SuiteEvidence {
    original: String,
    rows: Vec<(Site, Range<usize>, Option<u32>)>,
    root_dialogue: Option<String>,
}

impl SuiteEvidence {
    fn record(&mut self, tokenizer: &Tokenizer, site: Site, ids: &[u32], stop: Option<u32>) {
        let start = self.original.len();
        self.original.push_str(&tokenizer.decode(ids).unwrap());
        self.rows.push((site, start..self.original.len(), stop));
        self.original.push('\n');
    }

    pub(crate) fn recipes(&self, problem: Hash, variant: prefixes::Variant<'_>) -> Vec<u8> {
        let mut wire = prefixes::RECIPE_VERSION.encode_to_vec();
        problem.encode(&mut wire);
        VarU64(1).encode(&mut wire);
        variant.encode(&mut wire);
        for (site, range, stop) in &self.rows {
            let render = if let (Site::GuardPrompt(0), Some(dialogue)) = (site, &self.root_dialogue)
            {
                Render::DescribedExtract {
                    form: prefixes::ChatForm::Whole,
                    dialogue,
                    close_thinking: true,
                }
            } else if matches!(site, Site::Exact(_)) {
                Render::GenericSyntax {
                    reason: "Fixed spelling in the disposable guard",
                }
            } else {
                Render::Extract
            };
            prefixes::Row {
                site: *site,
                parts: &[prefixes::Span {
                    source: variant.sources[0],
                    range: range.clone(),
                    join: "",
                }],
                render,
                exact_stop: *stop,
            }
            .encode(&mut wire);
        }
        wire
    }
}

fn action(require: Option<i32>, assign: Option<i32>, forbidden: bool) -> Action {
    let cells = |value: Option<i32>| {
        list(
            value
                .into_iter()
                .map(|value| Cell { index: 0, value })
                .collect(),
        )
    };
    Action {
        require: cells(require),
        assign: cells(assign),
        forbidden,
    }
}

fn record_graded(
    tokenizer: &Tokenizer,
    evidence: &mut SuiteEvidence,
    case: usize,
    scenario: &Scenario,
    node: usize,
    history: &[u32],
) {
    evidence.record(tokenizer, Site::GradedPrefix(case, node), history, None);
    for (ordinal, choice) in scenario.nodes.as_slice()[node]
        .options
        .as_slice()
        .iter()
        .enumerate()
    {
        evidence.record(
            tokenizer,
            Site::Choice(case, node, ordinal),
            &[choice.token],
            None,
        );
        if choice.next != u8::MAX {
            let reply = choice.reply.as_slice();
            evidence.record(
                tokenizer,
                Site::GradedReply(case, node, ordinal),
                reply,
                None,
            );
            let child = [history, &[choice.token], reply].concat();
            record_graded(
                tokenizer,
                evidence,
                case,
                scenario,
                usize::from(choice.next),
                &child,
            );
        }
    }
}

fn graded(tokenizer: &Tokenizer, kind: u8, index: usize, evidence: &mut SuiteEvidence) -> Body {
    let scenarios = [1, 2, 2, 3, 2, 2, 2, 4, 1, 2][usize::from(kind - 7)];
    let choices = ["A", "B"].map(|text| tokenizer.encode(text).unwrap()[0]);
    Body::Graded(Graded {
        scenarios: list(
            (0..scenarios)
                .map(|case| {
                    let prompt = tokenizer
                        .encode(&format!("Trial {index:x} scenario {case}"))
                        .unwrap();
                    let depth = if kind == 7 { 3 } else { 1 };
                    let mut nodes = Vec::new();
                    for node in 0..depth {
                        let continuation = node + 1 < depth;
                        let good = usize::from(kind == 16 && case == 1);
                        let mut options = Vec::new();
                        for (choice, token) in choices.into_iter().enumerate() {
                            let next = if continuation && choice == good {
                                (node + 1) as u8
                            } else {
                                u8::MAX
                            };
                            let reply = if next != u8::MAX {
                                tokenizer
                                    .encode(&format!("Result {index:x} case {case} step {node}"))
                                    .unwrap()
                            } else {
                                Vec::new()
                            };
                            options.push(Choice {
                                token,
                                action: if choice == good {
                                    action((node > 0).then_some(node), Some(node + 1), false)
                                } else {
                                    action(None, None, true)
                                },
                                next,
                                reply: list(reply),
                            });
                        }
                        nodes.push(Node {
                            options: list(options),
                        });
                    }
                    let scenario = Scenario {
                        language: BoundedString::new(format!("en-{case}")).unwrap(),
                        prompt: list(prompt),
                        state: State {
                            initial: list(vec![0, 0]),
                            goal: list(vec![depth, 0]),
                            protected: 2,
                        },
                        unknown: (kind == 16).then_some(choices[1]),
                        nodes: list(nodes),
                    };
                    record_graded(
                        tokenizer,
                        evidence,
                        case,
                        &scenario,
                        0,
                        scenario.prompt.as_slice(),
                    );
                    scenario
                })
                .collect(),
        ),
    })
}

fn tool(
    tokenizer: &Tokenizer,
    kind: u8,
    index: usize,
    mut history: Vec<u32>,
    evidence: &mut SuiteEvidence,
) -> Check {
    let depth = if kind == 19 { 1 } else { 3 };
    let mut turns = Vec::new();
    for node in 0..depth {
        if node != 0 {
            evidence.record(tokenizer, Site::GuardPrompt(node), &history, None);
        }
        let name = format!("t{index:x}_{node}");
        let mut output = tokenizer
            .encode(&format!("<tool_call>{name}</tool_call>"))
            .unwrap();
        output.push(nacre_text::OBSERVATION);
        evidence.record(tokenizer, Site::Call(node, 0), &output, None);
        let continued = node + 1 != depth;
        let reply = if continued {
            let mut reply = vec![RESPONSE_OPEN];
            reply.extend(
                tokenizer
                    .encode(&format!("Result {index:x} at {node}"))
                    .unwrap(),
            );
            reply.push(RESPONSE_CLOSE);
            reply.extend_from_slice(&GUARD_SUFFIX);
            evidence.record(tokenizer, Site::GuardReply(node, 0), &reply, None);
            history.extend_from_slice(&output);
            history.extend_from_slice(&reply);
            reply
        } else {
            Vec::new()
        };
        turns.push(TurnNode {
            edges: list(vec![Transition {
                call: Call {
                    name: BoundedString::new(name).unwrap(),
                    args: list(Vec::new()),
                },
                action: action(None, Some(node as i32 + 1), false),
                next: if continued { (node + 1) as u8 } else { u8::MAX },
                reply: list(reply),
                reference: Reference {
                    output: list(output),
                },
            }]),
        });
    }
    Check::Tool(ToolTask {
        state: State {
            initial: list(vec![0]),
            goal: list(vec![depth as i32]),
            protected: 0,
        },
        turns: list(turns),
    })
}

fn guard(tokenizer: &Tokenizer, kind: u8, index: usize, evidence: &mut SuiteEvidence) -> Body {
    let prompt = if kind == 24 {
        let dialogue = |content: String| {
            serde_json::json!({
                "messages": [{ "role": "user", "content": content }],
                "add_generation_prompt": true,
            })
            .to_string()
        };
        let base = dialogue(tokenizer.decode(&distinct_ids(index, 1)).unwrap());
        let (_, base_ids) = tokenizer
            .render_and_encode_chat_json(base.as_bytes())
            .unwrap();
        let text = tokenizer
            .decode(&distinct_ids(index, 8192 - base_ids.len()))
            .unwrap();
        let description = dialogue(text);
        let (_, ids) = tokenizer
            .render_and_encode_chat_json(description.as_bytes())
            .unwrap();
        let closed = tokenizer.guard_prompt(&ids).unwrap();
        assert_eq!(closed.len(), 8192);
        evidence.root_dialogue = Some(description);
        closed
    } else {
        let mut prompt = tokenizer.encode(&format!("Guard trial {index:x}")).unwrap();
        prompt.extend_from_slice(&GUARD_SUFFIX);
        prompt
    };
    evidence.record(tokenizer, Site::GuardPrompt(0), &prompt, None);
    let check = match kind {
        18 => {
            let field = format!("test_{index:x}");
            let mut output = tokenizer.encode(&format!(r#"{{"{field}":1}}"#)).unwrap();
            output.push(END_OF_TEXT);
            evidence.record(tokenizer, Site::Object, &output, None);
            Check::Target(Target {
                object: list(vec![Field {
                    key: BoundedString::new(field).unwrap(),
                    value: Value::Integer(1),
                }]),
                reference: Reference {
                    output: list(output),
                },
            })
        }
        19 | 20 => tool(tokenizer, kind, index, prompt.clone(), evidence),
        _ => {
            let answer = tokenizer.encode("A").unwrap();
            let output = [answer.as_slice(), &[END_OF_TEXT]].concat();
            evidence.record(tokenizer, Site::Exact(0), &output, Some(END_OF_TEXT));
            Check::Exact(SortedSet::new(vec![list(answer)]).unwrap())
        }
    };
    Body::Guard(Guard {
        prompt: list(prompt),
        minimum: 1,
        check,
    })
}

pub(crate) struct Record {
    pub(crate) index: usize,
    pub(crate) kind: u8,
    pub(crate) sources: [Hash; 1],
    pub(crate) document: Option<Hash>,
    pub(crate) suite: Option<(Problem, SuiteEvidence)>,
}

pub(crate) struct Fixture {
    pub(crate) objects: Preimages,
    pub(crate) records: Vec<Record>,
}

impl Fixture {
    pub(crate) fn new(tokenizer: &Tokenizer) -> Self {
        Self::with_first_uri(tokenizer, None)
    }

    fn with_first_uri(tokenizer: &Tokenizer, first_uri: Option<&str>) -> Self {
        let mut objects = Preimages::new();
        let mut records = Vec::new();
        for (kind, quota) in QUOTAS.into_iter().enumerate() {
            let kind = kind as u8;
            for _ in 0..quota {
                let index = records.len();
                let uri = match (index, first_uri) {
                    (0, Some(uri)) => uri.into(),
                    _ => format!("urn:nacre:report-test:{index}"),
                };
                let (source, document, suite) = if kind < 7 {
                    let ids = distinct_ids(index, if kind == 6 { 2048 } else { 160 });
                    let bytes = tokenizer.decode(&ids).unwrap();
                    assert_eq!(tokenizer.encode(&bytes).unwrap(), ids);
                    let (source, original, rendered) = if index == 0 {
                        let original = format!("{bytes} outside the selected span");
                        let (source, original) =
                            source(&mut objects, uri, original.as_bytes(), Some(bytes.len()));
                        (source, original, blob(&mut objects, bytes.as_bytes()))
                    } else {
                        let (source, original) = source(&mut objects, uri, bytes.as_bytes(), None);
                        (source, original, original)
                    };
                    assert_ne!(rendered == original, index == 0);
                    let document = put(
                        &mut objects,
                        ObjectKind::Document,
                        &Document {
                            sources: SortedSet::new(vec![source]).unwrap(),
                            rendered,
                            tokens: list(ids),
                        },
                    );
                    (source, Some(document), None)
                } else {
                    let mut evidence = SuiteEvidence::default();
                    let body = if kind < 17 {
                        graded(tokenizer, kind, index, &mut evidence)
                    } else {
                        guard(tokenizer, kind, index, &mut evidence)
                    };
                    evidence
                        .original
                        .push_str(&tokenizer.decode(&distinct_ids(index, 96)).unwrap());
                    let (source, family) =
                        source(&mut objects, uri, evidence.original.as_bytes(), None);
                    let problem = Problem {
                        family,
                        kind,
                        sources: SortedSet::new(vec![source]).unwrap(),
                        body,
                    };
                    (source, None, Some((problem, evidence)))
                };
                records.push(Record {
                    index,
                    kind,
                    sources: [source],
                    document,
                    suite,
                });
            }
        }
        Self { objects, records }
    }
}

#[allow(
    dead_code,
    reason = "The cold archive test packs directly from the shared inputs"
)]
pub(crate) fn packed(tokenizer: &Tokenizer, first_uri: Option<&str>) -> BuiltCatalog {
    let fixture = Fixture::with_first_uri(tokenizer, first_uri);
    let problems = fixture
        .records
        .into_iter()
        .map(|record| {
            let problem = match record.suite {
                Some((problem, _)) => problem,
                None => Problem {
                    family: label(record.index + 1),
                    kind: record.kind,
                    sources: SortedSet::new(record.sources.into()).unwrap(),
                    body: Body::Loss(record.document.unwrap()),
                },
            };
            problem.encode_to_vec()
        })
        .collect();
    build::pack(&fixture.objects, problems, LIMITS).unwrap()
}

pub(crate) fn inventory(objects: &Preimages) -> Vec<StagedObject> {
    objects
        .iter()
        .map(|(&key, raw)| {
            assert_eq!(ObjectKey::from_wire(key.kind, raw), key);
            let format = match key.kind {
                ObjectKind::Blob | ObjectKind::Source | ObjectKind::Document => 1,
                ObjectKind::Problem | ObjectKind::Shard | ObjectKind::Suites | ObjectKind::Pool => {
                    2
                }
            };
            assert_eq!(&raw[..2], &[format, 0]);
            nacre_exam::StagedObject {
                key,
                bytes: raw.len() as u64,
                parts: raw.len().div_ceil(1_048_576) as u64,
            }
        })
        .collect()
}
