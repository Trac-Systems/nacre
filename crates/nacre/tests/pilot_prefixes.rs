#[allow(
    dead_code,
    reason = "The sibling test uses shared admission and length checks"
)]
#[path = "../src/catalog.rs"]
mod catalog;
#[path = "../src/catalog/prefixes.rs"]
mod prefixes;

use std::{collections::BTreeMap, ops::Range, path::PathBuf};

use nacre_codec::{BoundedBytes, BoundedString, Decode, Encode, Hash, List, SortedSet};
use nacre_exam::{
    Action, Blob, Body, Call, Cell, Check, Choice, Error, Field, Graded, Guard, Node, ObjectKey,
    ObjectKind, Problem, Reference, Scenario, Source, State, Target, ToolTask, Transition,
    TurnNode, Value,
};
use nacre_text::{
    CALL_CLOSE, CALL_OPEN, DECODED_VOCAB_SIZE, END_OF_TEXT, GUARD_SUFFIX, OBSERVATION,
    RESPONSE_CLOSE, RESPONSE_OPEN, Tokenizer, USER, VOCAB_SIZE,
};
use prefixes::{Budget, Failure, RECIPE_VERSION, Render, Review, Row, Site, Span, Variant, verify};

const TERMINAL: u8 = 255;
const PADDING: u32 = 154821;
const A: u32 = 32;
const B: u32 = 33;
const UNLIMITED: Budget = Budget {
    visits: usize::MAX,
    bytes: usize::MAX,
    ids: usize::MAX,
    retained: usize::MAX,
};

type Archive = BTreeMap<ObjectKey, Vec<u8>>;

fn list<T, const N: usize>(items: impl Into<Vec<T>>) -> List<T, N> {
    List::new(items.into()).unwrap()
}

fn string<const N: usize>(text: &str) -> BoundedString<N> {
    BoundedString::new(text.to_owned()).unwrap()
}

fn put(archive: &mut Archive, kind: ObjectKind, value: &impl Encode) -> Hash {
    let wire = value.encode_to_vec();
    let key = ObjectKey::from_wire(kind, &wire);
    archive.insert(key, wire);
    key.id
}

fn blob(archive: &mut Archive, data: &[u8]) -> Hash {
    put(
        archive,
        ObjectKind::Blob,
        &Blob {
            data: BoundedBytes::new(data.to_vec()).unwrap(),
        },
    )
}

fn source(archive: &mut Archive, original: &[u8], revision: usize) -> Hash {
    let original = blob(archive, original);
    let notices = blob(archive, b"Synthetic fixture notice");
    let provenance = blob(archive, b"Synthetic operator-reviewed fixture");
    put(
        archive,
        ObjectKind::Source,
        &Source {
            corpus: string("pilot-prefix-fixture"),
            uri: string("urn:fixture:prefix"),
            revision: string(&format!("fixture-{revision}")),
            license: string("CC0-1.0"),
            license_uri: string("urn:fixture:cc0-1.0"),
            notices,
            provenance,
            original,
            transform: string("fixture-reviewed-spans-v1"),
        },
    )
}

struct Record {
    site: Site,
    range: Range<usize>,
    stop: Option<u32>,
    render: Render<'static>,
}

#[derive(Default)]
struct Evidence {
    original: String,
    records: Vec<Record>,
}

impl Evidence {
    fn push(&mut self, site: Site, text: &str, stop: Option<u32>) {
        let start = self.original.len();
        self.original.push_str(text);
        self.records.push(Record {
            site,
            range: start..self.original.len(),
            stop,
            render: Render::Extract,
        });
    }

    fn ids(&mut self, tokenizer: &Tokenizer, site: Site, ids: &[u32], stop: Option<u32>) {
        self.push(site, &tokenizer.decode(ids).unwrap(), stop);
    }

    fn graded(
        &mut self,
        tokenizer: &Tokenizer,
        scenario: &Scenario,
        index: usize,
        node: usize,
        history: &str,
    ) {
        self.push(Site::GradedPrefix(index, node), history, None);
        for (ordinal, choice) in scenario.nodes.as_slice()[node]
            .options
            .as_slice()
            .iter()
            .enumerate()
        {
            let symbolic = choice.token >= DECODED_VOCAB_SIZE;
            let label = if symbolic {
                "reviewed non-text choice".to_owned()
            } else {
                tokenizer.decode(&[choice.token]).unwrap()
            };
            self.push(Site::Choice(index, node, ordinal), &label, None);
            if symbolic {
                self.records.last_mut().unwrap().render = Render::ChoiceLabel;
            }
            if choice.next != TERMINAL {
                let reply = tokenizer.decode(choice.reply.as_slice()).unwrap();
                self.push(Site::GradedReply(index, node, ordinal), &reply, None);
                let child = format!("{history}{label}{reply}");
                self.graded(tokenizer, scenario, index, usize::from(choice.next), &child);
            }
        }
    }

    fn tool(&mut self, tokenizer: &Tokenizer, task: &ToolTask, node: usize, history: &[u32]) {
        self.ids(tokenizer, Site::GuardPrompt(node), history, None);
        for (ordinal, edge) in task.turns.as_slice()[node]
            .edges
            .as_slice()
            .iter()
            .enumerate()
        {
            let ids = edge.reference.output.as_slice();
            self.ids(tokenizer, Site::Call(node, ordinal), ids, None);
            if edge.next != TERMINAL {
                self.ids(
                    tokenizer,
                    Site::GuardReply(node, ordinal),
                    edge.reply.as_slice(),
                    None,
                );
                let mut child = history.to_vec();
                child.extend_from_slice(ids);
                child.extend_from_slice(edge.reply.as_slice());
                self.tool(tokenizer, task, usize::from(edge.next), &child);
            }
        }
    }

    fn from_problem(tokenizer: &Tokenizer, problem: &Problem, exact_stop: u32) -> Self {
        let mut out = Self::default();
        match &problem.body {
            Body::Graded(body) => {
                for (index, scenario) in body.scenarios.as_slice().iter().enumerate() {
                    let prompt = tokenizer.decode(scenario.prompt.as_slice()).unwrap();
                    out.graded(tokenizer, scenario, index, 0, &prompt);
                }
            }
            Body::Guard(guard) => match &guard.check {
                Check::Exact(answers) => {
                    out.ids(
                        tokenizer,
                        Site::GuardPrompt(0),
                        guard.prompt.as_slice(),
                        None,
                    );
                    for (index, answer) in answers.as_slice().iter().enumerate() {
                        let mut witness = answer.as_slice().to_vec();
                        witness.push(exact_stop);
                        out.ids(tokenizer, Site::Exact(index), &witness, Some(exact_stop));
                    }
                }
                Check::Target(target) => {
                    out.ids(
                        tokenizer,
                        Site::GuardPrompt(0),
                        guard.prompt.as_slice(),
                        None,
                    );
                    out.ids(
                        tokenizer,
                        Site::Object,
                        target.reference.output.as_slice(),
                        None,
                    );
                }
                Check::Tool(task) => out.tool(tokenizer, task, 0, guard.prompt.as_slice()),
            },
            Body::Loss(_) => unreachable!(),
        }
        out
    }

    fn fixture(self, mut problem: Problem, sources: usize) -> Fixture {
        let mut archive = Archive::new();
        let focal = source(&mut archive, self.original.as_bytes(), 0);
        let mut ids = vec![focal];
        for index in 1..sources {
            ids.push(source(
                &mut archive,
                format!("reviewed variant {index}").as_bytes(),
                index,
            ));
        }
        ids.sort_unstable();
        problem.sources = SortedSet::new(ids.clone()).unwrap();
        let parts = self
            .records
            .iter()
            .map(|record| Span {
                source: focal,
                range: record.range.clone(),
                join: "",
            })
            .collect();
        Fixture {
            problem,
            archive,
            sources: ids,
            records: self.records,
            parts,
        }
    }
}

struct Fixture {
    problem: Problem,
    archive: Archive,
    sources: Vec<Hash>,
    records: Vec<Record>,
    parts: Vec<Span<'static>>,
}

impl Fixture {
    fn rows(&self) -> Vec<Row<'_>> {
        self.records
            .iter()
            .zip(&self.parts)
            .map(|(record, part)| Row {
                site: record.site,
                parts: std::slice::from_ref(part),
                render: record.render,
                exact_stop: record.stop,
            })
            .collect()
    }

    fn run(&self, tokenizer: &Tokenizer, budget: &mut Budget) -> Result<ObjectKey, Failure> {
        let wire = self.problem.encode_to_vec();
        let key = ObjectKey::from_wire(ObjectKind::Problem, &wire);
        let verified = self.with_rows(tokenizer, &wire, key, &self.rows(), budget)?;
        assert_eq!(verified, key);
        Ok(verified)
    }

    fn with_rows(
        &self,
        tokenizer: &Tokenizer,
        wire: &[u8],
        key: ObjectKey,
        rows: &[Row<'_>],
        budget: &mut Budget,
    ) -> Result<ObjectKey, Failure> {
        let (variants, recipes) = self.recipe(key, rows);
        verify(
            tokenizer,
            &self.archive,
            wire,
            Review {
                problem: key,
                variants: &variants,
                recipes: &recipes,
            },
            budget,
        )
    }

    fn recipe(&self, key: ObjectKey, rows: &[Row<'_>]) -> ([Variant<'_>; 1], Vec<u8>) {
        let mut recipes = RECIPE_VERSION.encode_to_vec();
        key.id.encode(&mut recipes);
        let variants = [Variant {
            id: [1; 32],
            sources: &self.sources,
        }];
        nacre_codec::VarU64(variants.len() as u64).encode(&mut recipes);
        for variant in &variants {
            variant.encode(&mut recipes);
        }
        for row in rows {
            row.encode(&mut recipes);
        }
        (variants, recipes)
    }
}

fn fixture(tokenizer: &Tokenizer, problem: Problem) -> Fixture {
    Evidence::from_problem(tokenizer, &problem, END_OF_TEXT).fixture(problem, 1)
}

fn problem(kind: u8, body: Body) -> Problem {
    Problem {
        family: [0; 32],
        sources: SortedSet::new(vec![[1; 32]]).unwrap(),
        kind,
        body,
    }
}

fn guard(kind: u8, prompt: Vec<u32>, minimum: u8, check: Check) -> Problem {
    problem(
        kind,
        Body::Guard(Guard {
            prompt: list(prompt),
            minimum,
            check,
        }),
    )
}

fn prompt(count: usize) -> Vec<u32> {
    let mut ids = vec![PADDING; count - GUARD_SUFFIX.len()];
    ids.extend_from_slice(&GUARD_SUFFIX);
    ids
}

fn exact(answers: Vec<Vec<u32>>) -> Check {
    let mut answers: Vec<List<u32, 63>> = answers.into_iter().map(list).collect();
    answers.sort_by_cached_key(Encode::encode_to_vec);
    Check::Exact(SortedSet::new(answers).unwrap())
}

fn state(goal: i32) -> State {
    State {
        initial: list(vec![0, 0]),
        goal: list(vec![goal, 0]),
        protected: 2,
    }
}

fn action(require: Option<i32>, assign: Option<i32>, forbidden: bool) -> Action {
    let cells = |value: Option<i32>| {
        list(
            value
                .into_iter()
                .map(|value| Cell { index: 0, value })
                .collect::<Vec<_>>(),
        )
    };
    Action {
        require: cells(require),
        assign: cells(assign),
        forbidden,
    }
}

fn node(next: u8, current: i32, goal: i32, reply: Vec<u32>) -> Node {
    Node {
        options: list(vec![
            Choice {
                token: A,
                action: action(Some(current), Some(goal), false),
                next,
                reply: list(reply),
            },
            Choice {
                token: B,
                action: action(None, None, true),
                next: TERMINAL,
                reply: list(vec![]),
            },
        ]),
    }
}

fn scenario(tag: &str, count: usize, steps: usize) -> Scenario {
    Scenario {
        language: string(tag),
        prompt: list(vec![PADDING; count]),
        state: state(steps as i32),
        unknown: None,
        nodes: list(
            (0..steps)
                .map(|step| {
                    let terminal = step + 1 == steps;
                    node(
                        if terminal { TERMINAL } else { (step + 1) as u8 },
                        step as i32,
                        step as i32 + 1,
                        if terminal { vec![] } else { vec![PADDING] },
                    )
                })
                .collect::<Vec<_>>(),
        ),
    }
}

fn graded(kind: u8) -> Problem {
    let count = [1, 2, 2, 3, 2, 2, 2, 4, 1, 2][usize::from(kind - 7)];
    let tags = ["en", "es", "fr", "it"];
    let scenarios = (0..count)
        .map(|index| {
            let mut scenario = scenario(tags[index], 1, if kind == 7 { 3 } else { 1 });
            if kind == 16 {
                scenario.unknown = Some(B);
                if index == 1 {
                    let mut options = scenario.nodes.as_slice()[0].options.clone().into_inner();
                    options[0].token = B;
                    options[1].token = A;
                    scenario.nodes = list(vec![Node {
                        options: list(options),
                    }]);
                }
            }
            scenario
        })
        .collect::<Vec<_>>();
    problem(
        kind,
        Body::Graded(Graded {
            scenarios: list(scenarios),
        }),
    )
}

fn object(tokenizer: &Tokenizer, spaced: bool, stop: u32) -> Problem {
    let text = if spaced {
        r#"{ "x" : 1 }"#
    } else {
        r#"{"x":1}"#
    };
    let mut ids = if spaced {
        // Preserve the deliberately split, valid noncanonical witness.
        text.bytes()
            .flat_map(|byte| tokenizer.encode(&char::from(byte).to_string()).unwrap())
            .collect()
    } else {
        tokenizer.encode(text).unwrap()
    };
    ids.push(stop);
    guard(
        18,
        prompt(3),
        1,
        Check::Target(Target {
            object: list(vec![Field {
                key: string("x"),
                value: Value::Integer(1),
            }]),
            reference: Reference { output: list(ids) },
        }),
    )
}

fn reply() -> Vec<u32> {
    [
        vec![RESPONSE_OPEN, 18, RESPONSE_CLOSE],
        GUARD_SUFFIX.to_vec(),
    ]
    .concat()
}

fn call(letter: u8, count: usize, next: u8, step: i32, failed: bool) -> Transition {
    let name = char::from(letter).to_string().repeat(count);
    let ids = [
        vec![CALL_OPEN],
        vec![u32::from(letter - 33); count],
        vec![CALL_CLOSE, OBSERVATION],
    ]
    .concat();
    Transition {
        call: Call {
            name: string(&name),
            args: list(vec![]),
        },
        action: action(Some(step), Some(step + 1), failed),
        next,
        reply: list(if next == TERMINAL { vec![] } else { reply() }),
        reference: Reference { output: list(ids) },
    }
}

fn tool(lengths: [usize; 3], count: usize, late_failure: bool) -> Problem {
    let mut third = vec![call(b'E', lengths[2], TERMINAL, 2, false)];
    if late_failure {
        third.push(call(b'F', lengths[2], TERMINAL, 2, true));
    }
    guard(
        20,
        prompt(count),
        1,
        Check::Tool(ToolTask {
            state: state(3),
            turns: list(vec![
                TurnNode {
                    edges: list(vec![call(b'C', lengths[0], 1, 0, false)]),
                },
                TurnNode {
                    edges: list(vec![call(b'D', lengths[1], 2, 1, false)]),
                },
                TurnNode { edges: list(third) },
            ]),
        }),
    )
}

fn edit_tool(problem: &mut Problem, edit: impl FnOnce(&mut Vec<TurnNode>)) {
    let Body::Guard(Guard {
        check: Check::Tool(task),
        ..
    }) = &mut problem.body
    else {
        unreachable!()
    };
    let mut turns = task.turns.clone().into_inner();
    edit(&mut turns);
    task.turns = list(turns);
}

fn edit_edge(turn: &mut TurnNode, index: usize, edit: impl FnOnce(&mut Transition)) {
    let mut edges = turn.edges.clone().into_inner();
    edit(&mut edges[index]);
    turn.edges = list(edges);
}

fn codec_error<T: Decode>(wire: &[u8]) -> nacre_codec::Error {
    match T::decode_exact(wire) {
        Ok(_) => panic!("unexpected codec acceptance"),
        Err(error) => error,
    }
}

use prefixes::stage_one;

fn assert_import(tokenizer: &Tokenizer, fixture: &Fixture) {
    fixture.run(tokenizer, &mut { UNLIMITED }).unwrap();
}

fn failure(tokenizer: &Tokenizer, fixture: &Fixture, site: Site, message: &str) {
    let error = fixture.run(tokenizer, &mut { UNLIMITED }).unwrap_err();
    assert_eq!(error.site, Some(site), "{error}");
    assert!(error.cause.to_string().contains(message), "{error}");
}

fn check_replay(tokenizer: &Tokenizer) {
    for kind in 7..=16 {
        let problem = graded(kind);
        stage_one(tokenizer, &problem).unwrap();
        assert_import(tokenizer, &fixture(tokenizer, problem));
    }
    let raw = br#"{"messages":[{"role":"user","content":"Cafe\u0301\r\n"}],"add_generation_prompt":true}"#;
    let (rendered, ids) = tokenizer.render_and_encode_chat_json(raw).unwrap();
    let problem = guard(
        17,
        tokenizer.guard_prompt(&ids).unwrap(),
        1,
        exact(vec![vec![A]]),
    );
    let mut reviewed = Evidence::default();
    reviewed.push(
        Site::GuardPrompt(0),
        std::str::from_utf8(raw).unwrap(),
        None,
    );
    reviewed.records[0].render = Render::Dialogue {
        form: prefixes::ChatForm::Whole,
        bytes: rendered.len(),
        close_thinking: true,
    };
    reviewed.push(Site::Exact(0), "A<|endoftext|>", Some(END_OF_TEXT));
    assert_eq!(
        tokenizer.decode(&[A, END_OF_TEXT]).unwrap(),
        "A<|endoftext|>"
    );
    assert_import(tokenizer, &reviewed.fixture(problem, 1));

    for stop in [END_OF_TEXT, USER] {
        let exact_problem = guard(21, prompt(3), 1, exact(vec![vec![A]]));
        assert_import(
            tokenizer,
            &Evidence::from_problem(tokenizer, &exact_problem, stop).fixture(exact_problem, 1),
        );
        for spaced in [false, true] {
            let problem = object(tokenizer, spaced, stop);
            stage_one(tokenizer, &problem).unwrap();
            assert_import(tokenizer, &fixture(tokenizer, problem));
        }
    }
    let problem = tool([18, 18, 18], 3, true);
    stage_one(tokenizer, &problem).unwrap();
    let valid = fixture(tokenizer, problem.clone());
    assert_import(tokenizer, &valid);

    let mut lost_stop = problem.clone();
    edit_tool(&mut lost_stop, |turns| {
        edit_edge(&mut turns[2], 1, |edge| {
            let mut ids = edge.reference.output.clone().into_inner();
            assert_eq!(ids.pop(), Some(OBSERVATION));
            edge.reference.output = list(ids);
        })
    });
    failure(
        tokenizer,
        &fixture(tokenizer, lost_stop),
        Site::Call(2, 1),
        "stop",
    );

    let mut bad_suffix = problem.clone();
    edit_tool(&mut bad_suffix, |turns| {
        edit_edge(&mut turns[1], 0, |edge| {
            let mut ids = edge.reply.clone().into_inner();
            assert_eq!(ids.pop(), Some(GUARD_SUFFIX[2]));
            ids.push(A);
            edge.reply = list(ids);
        })
    });
    failure(
        tokenizer,
        &fixture(tokenizer, bad_suffix),
        Site::GuardReply(1, 0),
        "suffix",
    );

    let mut wrong_value = object(tokenizer, true, USER);
    let Body::Guard(Guard {
        check: Check::Target(target),
        ..
    }) = &mut wrong_value.body
    else {
        unreachable!()
    };
    target.object = list(vec![Field {
        key: string("x"),
        value: Value::Boolean(true),
    }]);
    failure(
        tokenizer,
        &fixture(tokenizer, wrong_value),
        Site::Object,
        "typed witness value",
    );

    let key = ObjectKey::from_wire(ObjectKind::Problem, &valid.problem.encode_to_vec());
    let wire = valid.problem.encode_to_vec();
    let rows = valid.rows();
    let check = |rows: &[Row<'_>]| {
        valid
            .with_rows(tokenizer, &wire, key, rows, &mut { UNLIMITED })
            .unwrap_err()
    };
    assert_eq!(check(&rows[..rows.len() - 1]).site, Some(Site::Call(2, 1)));
    let mut duplicate = rows.clone();
    duplicate.push(*rows.last().unwrap());
    assert!(matches!(
        check(&duplicate).cause,
        Error::Invalid("suite excess coverage")
    ));
    let mut swapped = rows.clone();
    let [a, b] = [Site::Call(2, 0), Site::Call(2, 1)]
        .map(|site| rows.iter().position(|row| row.site == site).unwrap());
    swapped[a].parts = rows[b].parts;
    swapped[b].parts = rows[a].parts;
    assert_eq!(check(&swapped).site, Some(Site::Call(2, 0)));

    // Archive a wrong intermediate prefix while retaining the correct final
    // history. Rebuild the original Blob, Source and Problem commitments.
    let mut evidence = Evidence::from_problem(tokenizer, &problem, END_OF_TEXT);
    let old_len = evidence.original.len();
    evidence.original.push_str("different intermediate prefix");
    let intermediate = evidence
        .records
        .iter_mut()
        .find(|row| row.site == Site::GuardPrompt(1))
        .unwrap();
    intermediate.range = old_len..evidence.original.len();
    let wrong = evidence.fixture(problem, 1);
    assert_ne!(
        ObjectKey::from_wire(ObjectKind::Problem, &wrong.problem.encode_to_vec()),
        key
    );
    failure(tokenizer, &wrong, Site::GuardPrompt(1), "prefix bytes");

    let mut graded = graded(7);
    let mut evidence = Evidence::from_problem(tokenizer, &graded, END_OF_TEXT);
    let old_len = evidence.original.len();
    evidence.original.push_str("different child");
    evidence
        .records
        .iter_mut()
        .find(|row| row.site == Site::GradedPrefix(0, 1))
        .unwrap()
        .range = old_len..evidence.original.len();
    graded.family[0] = 9;
    failure(
        tokenizer,
        &evidence.fixture(graded, 1),
        Site::GradedPrefix(0, 1),
        "prefix bytes",
    );
}

fn check_archived_transforms(tokenizer: &Tokenizer) {
    let head = "Cafe\u{301}";
    let suffix = "<|assistant|><think></think>";
    let bytes = format!("{head}\r\n{suffix}");
    let ids = tokenizer.encode(&bytes).unwrap();
    assert_eq!(&ids[..4], &[34, 5645, 53481, 319]);
    assert!(ids.ends_with(&GUARD_SUFFIX));
    let candidate = guard(21, ids, 1, exact(vec![vec![A]]));
    let mut fixture = fixture(tokenizer, candidate);
    let additional = source(&mut fixture.archive, suffix.as_bytes(), 1);
    fixture.sources.push(additional);
    fixture.sources.sort_unstable();
    fixture.problem.sources = SortedSet::new(fixture.sources.clone()).unwrap();
    let wire = fixture.problem.encode_to_vec();
    let key = ObjectKey::from_wire(ObjectKind::Problem, &wire);
    let mut parts = [
        Span {
            source: fixture.parts[0].source,
            range: 0..head.len(),
            join: "",
        },
        Span {
            source: additional,
            range: 0..suffix.len(),
            join: "\r\n",
        },
    ];
    let run = |parts: &[Span<'_>]| {
        let mut rows = fixture.rows();
        rows[0].parts = parts;
        fixture.with_rows(tokenizer, &wire, key, &rows, &mut { UNLIMITED })
    };
    assert_eq!(run(&parts).unwrap(), key);
    parts[0].range.end -= 1;
    assert!(matches!(
        run(&parts).unwrap_err().cause,
        Error::Invalid("suite UTF-8 span")
    ));
    parts[0].range.end += 1;
    parts[1].join = "\n";
    assert!(run(&parts).is_err());

    let mut recipes = 0u16.encode_to_vec();
    key.id.encode(&mut recipes);
    let run = |recipes: &[u8]| {
        verify(
            tokenizer,
            &fixture.archive,
            &wire,
            Review {
                problem: key,
                variants: &[],
                recipes,
            },
            &mut { UNLIMITED },
        )
    };
    for version in [0u16, 1, 2, 3, 5] {
        recipes[..2].copy_from_slice(&version.to_le_bytes());
        let error = run(&recipes).unwrap_err().cause;
        assert!(matches!(error, Error::UnsupportedSuiteRecipe { actual } if actual == version));
        assert!(error.to_string().contains("Prepare the catalog again"));
    }
    recipes[..2].copy_from_slice(&RECIPE_VERSION.to_le_bytes());
    recipes[2] ^= 1;
    assert!(matches!(
        run(&recipes).unwrap_err().cause,
        Error::Invalid("suite recipe Problem ID")
    ));
}

fn check_variant_roster(tokenizer: &Tokenizer) {
    let candidate = graded(15);
    let evidence = Evidence::from_problem(tokenizer, &candidate, END_OF_TEXT);
    let fixture = evidence.fixture(candidate, 2);
    let wire = fixture.problem.encode_to_vec();
    let key = ObjectKey::from_wire(ObjectKind::Problem, &wire);
    let run = |expected: &[Variant<'_>], archived: &[Variant<'_>]| {
        let mut recipes = RECIPE_VERSION.encode_to_vec();
        key.id.encode(&mut recipes);
        nacre_codec::VarU64(archived.len() as u64).encode(&mut recipes);
        for variant in archived {
            variant.encode(&mut recipes);
        }
        for row in fixture.rows() {
            row.encode(&mut recipes);
        }
        verify(
            tokenizer,
            &fixture.archive,
            &wire,
            Review {
                problem: key,
                variants: expected,
                recipes: &recipes,
            },
            &mut { UNLIMITED },
        )
    };
    let variants = [
        Variant {
            id: [1; 32],
            sources: &fixture.sources,
        },
        Variant {
            id: [2; 32],
            sources: &fixture.sources[1..],
        },
    ];
    assert_eq!(run(&variants, &variants).unwrap(), key);
    assert!(matches!(
        run(&variants, &variants[..1]).unwrap_err().cause,
        Error::Invalid("suite variant count")
    ));
    let mut swapped = variants;
    swapped[1].sources = &fixture.sources[..1];
    // These different rosters still have the same union of Sources.
    assert!(matches!(
        run(&variants, &swapped).unwrap_err().cause,
        Error::Invalid("suite variant Source ID/order")
    ));
    let duplicate = [variants[0], variants[0]];
    assert!(matches!(
        run(&duplicate, &duplicate).unwrap_err().cause,
        Error::Invalid("suite variant ID/order")
    ));
    let incomplete = [variants[1]];
    assert!(matches!(
        run(&incomplete, &incomplete).unwrap_err().cause,
        Error::Invalid("suite uncovered Source")
    ));
}

fn check_typed_calls(tokenizer: &Tokenizer) {
    let request =
        nacre_text::parse_json(br#"{"name":"C","arguments":{"count":1,"ok":true,"text":""}}"#)
            .unwrap();
    let mut ids = tokenizer.encode_tool_call(&request).unwrap();
    ids.push(OBSERVATION);
    for value in [Value::Integer(1), Value::Boolean(true)] {
        let accepted = value == Value::Integer(1);
        let edge = Transition {
            call: Call {
                name: string("C"),
                args: list(vec![
                    Field {
                        key: string("count"),
                        value,
                    },
                    Field {
                        key: string("ok"),
                        value: Value::Boolean(true),
                    },
                    Field {
                        key: string("text"),
                        value: Value::String(string("")),
                    },
                ]),
            },
            action: action(None, Some(1), false),
            next: TERMINAL,
            reply: list(vec![]),
            reference: Reference {
                output: list(ids.clone()),
            },
        };
        let candidate = guard(
            19,
            prompt(3),
            1,
            Check::Tool(ToolTask {
                state: state(1),
                turns: list(vec![TurnNode {
                    edges: list(vec![edge]),
                }]),
            }),
        );
        assert_eq!(stage_one(tokenizer, &candidate).is_ok(), accepted);
        assert_eq!(
            fixture(tokenizer, candidate)
                .run(tokenizer, &mut { UNLIMITED })
                .is_ok(),
            accepted
        );
    }
}

fn check_envelopes(tokenizer: &Tokenizer) {
    for length in [1_048_575, 1_048_576, 1_048_577] {
        assert_eq!(
            catalog::forms::checked_wire_len(ObjectKind::Problem, length).is_ok(),
            length <= 1_048_576,
        );
        let mut wire = graded(15).encode_to_vec();
        wire.resize(length, 0);
        let error = codec_error::<Problem>(&wire);
        assert_eq!(
            matches!(error, nacre_codec::Error::TrailingBytes(_)),
            length <= 1_048_576
        );
    }

    // Adjacent kinds on both ends of each format range.
    for (kind, accepted) in [
        (6, false),
        (7, true),
        (8, true),
        (15, true),
        (16, true),
        (17, false),
    ] {
        let baseline = if (7..=16).contains(&kind) { kind } else { 15 };
        let mut candidate = graded(baseline);
        candidate.kind = kind;
        let mut wire = candidate.encode_to_vec();
        if kind == 6 {
            candidate.body = Body::Loss([0; 32]);
            wire = candidate.encode_to_vec();
        }
        let evidence = Evidence::from_problem(tokenizer, &graded(baseline), END_OF_TEXT);
        let fixture = evidence.fixture(candidate, 1);
        // Include the actual roster when re-encoding the Problem.
        if accepted {
            assert_import(tokenizer, &fixture);
        } else {
            assert!(
                fixture.run(tokenizer, &mut { UNLIMITED }).is_err(),
                "{kind} {wire:?}"
            );
        }
    }

    for (kind, accepted) in [
        (16, false),
        (17, true),
        (18, true),
        (22, true),
        (23, true),
        (24, false),
        (25, false),
    ] {
        let candidate = if kind == 18 {
            object(tokenizer, false, END_OF_TEXT)
        } else {
            guard(kind, prompt(3), 1, exact(vec![vec![A]]))
        };
        let fixture = fixture(tokenizer, candidate);
        assert_eq!(
            fixture.run(tokenizer, &mut { UNLIMITED }).is_ok(),
            accepted,
            "kind {kind}"
        );
    }

    for count in [0, 1, 2, 4095, 4096] {
        let mut candidate = graded(15);
        let mut evidence = Evidence::from_problem(tokenizer, &candidate, END_OF_TEXT);
        evidence.original.push_str("extra archived evidence");
        let mut fixture = evidence.fixture(candidate.clone(), count.max(1));
        if count == 0 {
            candidate.sources = SortedSet::new(vec![]).unwrap();
            fixture.problem = candidate;
            fixture.sources.clear();
        }
        assert_eq!(
            fixture.run(tokenizer, &mut { UNLIMITED }).is_ok(),
            count > 0,
            "Source count {count}"
        );
    }
    let mut wire = Vec::new();
    2u16.encode(&mut wire);
    [0u8; 32].encode(&mut wire);
    nacre_codec::VarU64(4097).encode(&mut wire);
    assert!(matches!(
        codec_error::<Problem>(&wire),
        nacre_codec::Error::LengthLimit {
            length: 4097,
            max: 4096
        }
    ));

    let valid = fixture(tokenizer, graded(15));
    let mut altered = valid.problem.clone();
    altered.family[0] ^= 1;
    let key = ObjectKey::from_wire(ObjectKind::Problem, &valid.problem.encode_to_vec());
    let error = valid
        .with_rows(
            tokenizer,
            &altered.encode_to_vec(),
            key,
            &valid.rows(),
            &mut { UNLIMITED },
        )
        .unwrap_err();
    assert!(matches!(error.cause, Error::WrongCopy(found) if found == key));
    let mut absent = fixture(tokenizer, graded(15));
    let source_key = ObjectKey::new(ObjectKind::Source, absent.sources[0]);
    absent.archive.remove(&source_key).unwrap();
    assert!(
        matches!(absent.run(tokenizer, &mut { UNLIMITED }).unwrap_err().cause, Error::Missing(found) if found == source_key)
    );
}

fn check_graded_bounds(tokenizer: &Tokenizer) {
    for count in [0, 1, 2, 255, 256, 257] {
        let mut wire = Vec::new();
        string::<32>("en").encode(&mut wire);
        nacre_codec::VarU64(count as u64).encode(&mut wire);
        if count > 256 {
            assert!(matches!(
                codec_error::<Scenario>(&wire),
                nacre_codec::Error::LengthLimit {
                    length: 257,
                    max: 256
                }
            ));
        } else {
            let candidate = problem(
                15,
                Body::Graded(Graded {
                    scenarios: list(vec![scenario("en", count, 1)]),
                }),
            );
            assert_eq!(
                stage_one(tokenizer, &candidate).is_ok(),
                count > 0,
                "graded prompt {count}"
            );
            assert_eq!(
                fixture(tokenizer, candidate)
                    .run(tokenizer, &mut { UNLIMITED })
                    .is_ok(),
                count > 0
            );
        }
    }
    // A nonterminal reply contributes to both the child and the family's
    // aggregate prefix length. Even 255 reply IDs cannot stage.
    for count in [255, 256, 257] {
        let mut wire = Vec::new();
        A.encode(&mut wire);
        action(None, None, false).encode(&mut wire);
        TERMINAL.encode(&mut wire);
        nacre_codec::VarU64(count as u64).encode(&mut wire);
        for _ in 0..count {
            B.encode(&mut wire);
        }
        assert_eq!(
            Choice::decode_exact(&wire).is_ok(),
            count <= 256,
            "graded reply {count}"
        );
    }

    for total in [255, 256, 257] {
        let count = total - 2 * 125 - 2;
        let mut first = scenario("en", 125, 2);
        // Both recovery scenarios have the same committed goal.
        first.state = state(2);
        let mut second = scenario("en", count, 1);
        second.state = state(2);
        second.nodes = list(vec![node(TERMINAL, 0, 2, vec![])]);
        let candidate = problem(
            9,
            Body::Graded(Graded {
                scenarios: list(vec![first, second]),
            }),
        );
        assert_eq!(stage_one(tokenizer, &candidate).is_ok(), total <= 256);
        assert_eq!(
            fixture(tokenizer, candidate)
                .run(tokenizer, &mut { UNLIMITED })
                .is_ok(),
            total <= 256
        );
    }
    for token in [
        DECODED_VOCAB_SIZE - 1,
        DECODED_VOCAB_SIZE,
        VOCAB_SIZE - 1,
        VOCAB_SIZE,
        VOCAB_SIZE + 1,
    ] {
        let mut scenario = scenario("en", 1, 1);
        let mut options = scenario.nodes.as_slice()[0].options.clone().into_inner();
        options[1].token = token;
        scenario.nodes = list(vec![Node {
            options: list(options),
        }]);
        let candidate = problem(
            15,
            Body::Graded(Graded {
                scenarios: list(vec![scenario]),
            }),
        );
        assert_eq!(stage_one(tokenizer, &candidate).is_ok(), token < VOCAB_SIZE);
        assert_eq!(
            fixture(tokenizer, candidate)
                .run(tokenizer, &mut { UNLIMITED })
                .is_ok(),
            token < VOCAB_SIZE
        );
    }
}

fn check_choice_labels(tokenizer: &Tokenizer) {
    let reviewed = fixture(tokenizer, graded(15));
    let wire = reviewed.problem.encode_to_vec();
    let key = ObjectKey::from_wire(ObjectKind::Problem, &wire);
    let mut rows = reviewed.rows();
    let [first, second] = [Site::Choice(0, 0, 0), Site::Choice(0, 0, 1)]
        .map(|site| rows.iter().position(|row| row.site == site).unwrap());
    let run =
        |rows: &[Row<'_>]| reviewed.with_rows(tokenizer, &wire, key, rows, &mut { UNLIMITED });
    run(&rows).unwrap();
    let first_parts = rows[first].parts;
    rows[first].parts = rows[second].parts;
    rows[second].parts = first_parts;
    assert!(matches!(
        run(&rows),
        Err(Failure {
            site: Some(Site::Choice(0, 0, 0)),
            cause: Error::Invalid("suite prefix bytes"),
        })
    ));
    rows[first].render = Render::ChoiceLabel;
    rows[second].render = Render::ChoiceLabel;
    assert!(matches!(
        run(&rows),
        Err(Failure {
            site: Some(Site::Choice(0, 0, 0)),
            cause: Error::Invalid("suite choice label"),
        })
    ));

    let mut symbolic = scenario("en", 1, 1);
    let mut options = symbolic.nodes.as_slice()[0].options.clone().into_inner();
    options[1].token = DECODED_VOCAB_SIZE;
    symbolic.nodes = list(vec![Node {
        options: list(options),
    }]);
    let candidate = calibration(symbolic);
    stage_one(tokenizer, &candidate).unwrap();
    let reviewed = fixture(tokenizer, candidate);
    assert!(matches!(
        reviewed.rows()[second].render,
        Render::ChoiceLabel
    ));
    assert_import(tokenizer, &reviewed);
    let mut rows = reviewed.rows();
    rows[second].render = Render::Extract;
    let wire = reviewed.problem.encode_to_vec();
    let key = ObjectKey::from_wire(ObjectKind::Problem, &wire);
    assert!(matches!(
        reviewed.with_rows(tokenizer, &wire, key, &rows, &mut { UNLIMITED }),
        Err(Failure {
            site: Some(Site::Choice(0, 0, 1)),
            cause: Error::Invalid("suite choice render"),
        })
    ));
}

fn check_guard_bounds(tokenizer: &Tokenizer) {
    for (id, accepted) in [
        (0, true),
        (1, true),
        (154854, true),
        (154855, true),
        (154856, false),
        (VOCAB_SIZE - 1, false),
        (VOCAB_SIZE, false),
    ] {
        let mut ids = vec![id];
        ids.extend_from_slice(&GUARD_SUFFIX);
        let candidate = guard(21, ids, 1, exact(vec![vec![A]]));
        assert_eq!(
            stage_one(tokenizer, &candidate).is_ok(),
            accepted,
            "guard ID {id}"
        );
        let fixture = if accepted {
            fixture(tokenizer, candidate)
        } else {
            let mut evidence = Evidence::default();
            evidence.ids(tokenizer, Site::GuardPrompt(0), &GUARD_SUFFIX, None);
            evidence.ids(tokenizer, Site::Exact(0), &[A, USER], Some(USER));
            evidence.fixture(candidate, 1)
        };
        assert_eq!(
            fixture.run(tokenizer, &mut { UNLIMITED }).is_ok(),
            accepted,
            "guard ID {id}"
        );
    }
    for count in [255, 256, 257, 8191, 8192, 8193] {
        let retrieval = count > 256 + 1;
        let kind = if retrieval { 24 } else { 21 };
        let accepted = if retrieval {
            count == 8192
        } else {
            count <= 256
        };
        if count <= 8192 {
            for padding in [PADDING, nacre_text::GMASK] {
                let ids = [
                    vec![padding; count - GUARD_SUFFIX.len()],
                    GUARD_SUFFIX.to_vec(),
                ]
                .concat();
                let candidate = guard(kind, ids, 1, exact(vec![vec![A]]));
                assert_eq!(stage_one(tokenizer, &candidate).is_ok(), accepted);
                assert_eq!(
                    fixture(tokenizer, candidate)
                        .run(tokenizer, &mut { UNLIMITED })
                        .is_ok(),
                    accepted,
                    "guard count {count} with padding ID {padding}"
                );
            }
        } else {
            let mut wire = vec![];
            2u16.encode(&mut wire);
            [0u8; 32].encode(&mut wire);
            SortedSet::<Hash, 4096>::new(vec![[1; 32]])
                .unwrap()
                .encode(&mut wire);
            kind.encode(&mut wire);
            nacre_codec::VarU64(count as u64).encode(&mut wire);
            assert!(matches!(
                codec_error::<Problem>(&wire),
                nacre_codec::Error::LengthLimit {
                    length: 8193,
                    max: 8192
                }
            ));
        }
    }

    for input in [255, 256, 257] {
        let candidate = tool([1, 1, 1], input - 2 * reply().len(), false);
        assert_eq!(stage_one(tokenizer, &candidate).is_ok(), input <= 256);
        assert_eq!(
            fixture(tokenizer, candidate)
                .run(tokenizer, &mut { UNLIMITED })
                .is_ok(),
            input <= 256
        );
    }
    for output in [63, 64, 65] {
        let candidate = tool([18, 18, 18 + output - 63], 3, false);
        assert_eq!(stage_one(tokenizer, &candidate).is_ok(), output <= 64);
        assert_eq!(
            fixture(tokenizer, candidate)
                .run(tokenizer, &mut { UNLIMITED })
                .is_ok(),
            output <= 64
        );

        // Also put the extra ID on the losing terminal, after a valid success.
        let mut candidate = tool([18, 18, 18], 3, true);
        edit_tool(&mut candidate, |turns| {
            edit_edge(&mut turns[2], 1, |edge| {
                *edge = call(b'F', 18 + output - 63, TERMINAL, 2, true);
            })
        });
        assert_eq!(stage_one(tokenizer, &candidate).is_ok(), output <= 64);
        let fixture = fixture(tokenizer, candidate);
        if output <= 64 {
            assert_import(tokenizer, &fixture);
        } else {
            failure(tokenizer, &fixture, Site::Call(2, 1), "output allowance");
        }
    }
    for output in [63, 64, 65] {
        let candidate = tool([29, output - 35, 1], 3, false);
        let expected = [
            "reference output allowance",
            "continuation output allowance",
            "reference output allowance",
        ][output - 63];
        let reviewed = fixture(tokenizer, candidate);
        let error = reviewed.run(tokenizer, &mut { UNLIMITED }).unwrap_err();
        assert!(
            error.cause.to_string().contains(expected),
            "{output}: {error}"
        );
        assert_eq!(
            error.site,
            Some([Site::Call(2, 0), Site::GuardReply(1, 0), Site::Call(1, 0)][output - 63])
        );
    }

    for minimum in [0, 1, 2, 62, 63, 64] {
        let candidate = guard(21, prompt(3), minimum, exact(vec![vec![A; 63]]));
        let accepted = (1..=63).contains(&minimum);
        assert_eq!(stage_one(tokenizer, &candidate).is_ok(), accepted);
        assert_eq!(
            fixture(tokenizer, candidate)
                .run(tokenizer, &mut { UNLIMITED })
                .is_ok(),
            accepted
        );
    }
    for count in [62, 63] {
        let candidate = guard(21, prompt(3), 63, exact(vec![vec![A; count]]));
        assert_eq!(
            fixture(tokenizer, candidate)
                .run(tokenizer, &mut { UNLIMITED })
                .is_ok(),
            count == 63
        );
    }

    for bytes in [8191, 8192, 8193] {
        let mut ids = vec![112_972; 15];
        if bytes < 8192 {
            // 256+128+64+32+16+8+4+2+1 spaces, in profile 0 tokens.
            for width in [256, 128, 64, 32, 16, 8, 4, 2, 1] {
                let piece = tokenizer.encode(&" ".repeat(width)).unwrap();
                assert_eq!(piece.len(), 1);
                ids.push(piece[0]);
            }
        } else {
            ids.push(112_972);
            if bytes > 8192 {
                ids.push(A);
            }
        }
        assert_eq!(tokenizer.decode(&ids).unwrap().len(), bytes);
        let candidate = guard(21, prompt(3), 1, exact(vec![ids]));
        assert_eq!(stage_one(tokenizer, &candidate).is_ok(), bytes <= 8192);
        assert_eq!(
            fixture(tokenizer, candidate)
                .run(tokenizer, &mut { UNLIMITED })
                .is_ok(),
            bytes <= 8192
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
    for bytes in [10, 11, 12, 258, 259, 260] {
        let reference = Reference {
            output: list(vec![A; if bytes < 20 { 2 } else { 64 }]),
        };
        let mut wire = reference.encode_to_vec();
        wire.resize(bytes, 0);
        assert_eq!(
            Reference::decode_exact(&wire).is_ok(),
            matches!(bytes, 11 | 259),
            "wire bytes {bytes}"
        );
        assert_eq!(
            matches!(
                Reference::decode_exact(&wire),
                Err(nacre_codec::Error::LengthLimit { .. })
            ),
            bytes == 260
        );
    }

    let object = tokenizer.encode("{}").unwrap();
    assert_eq!(object.len(), 1);
    let space = tokenizer.encode(" ").unwrap();
    assert_eq!(space.len(), 1);
    for (count, bytes) in [
        (1usize, 7),
        (2, 11),
        (3, 15),
        (63, 255),
        (64, 259),
        (65, 263),
    ] {
        let mut ids = vec![space[0]; count.saturating_sub(2)];
        ids.extend_from_slice(&object[..usize::from(count >= 2)]);
        ids.push(USER);
        let wire = [1u16.encode_to_vec(), list_wire(&ids)].concat();
        assert_eq!(wire.len(), bytes);
        match Reference::decode_exact(&wire) {
            Ok(reference) => {
                let candidate = guard(
                    18,
                    prompt(3),
                    1,
                    Check::Target(Target {
                        object: list(vec![]),
                        reference,
                    }),
                );
                stage_and_replay(tokenizer, candidate);
                assert!((2..=64).contains(&count));
            }
            Err(error) => {
                assert!(matches!(count, 1 | 65), "{count}: {error}");
            }
        }
    }
}

fn at_limit<T: Decode>(wire: &[u8], count: usize, limit: usize) -> Option<T> {
    if count <= limit {
        Some(T::decode_exact(wire).unwrap())
    } else {
        assert!(matches!(
            codec_error::<T>(wire),
            nacre_codec::Error::LengthLimit { length, max } if length == count as u64 && max == limit
        ));
        None
    }
}

fn list_wire<T: Encode>(items: &[T]) -> Vec<u8> {
    let mut wire = nacre_codec::VarU64(items.len() as u64).encode_to_vec();
    for item in items {
        item.encode(&mut wire);
    }
    wire
}

fn string_wire(text: &str) -> Vec<u8> {
    let mut wire = nacre_codec::VarU64(text.len() as u64).encode_to_vec();
    wire.extend_from_slice(text.as_bytes());
    wire
}

fn calibration(scenario: Scenario) -> Problem {
    problem(
        15,
        Body::Graded(Graded {
            scenarios: list(vec![scenario]),
        }),
    )
}

fn target(tokenizer: &Tokenizer, fields: List<Field, 16>, text: &str) -> Problem {
    let mut ids = tokenizer.encode(text).unwrap();
    ids.push(USER);
    guard(
        18,
        prompt(3),
        1,
        Check::Target(Target {
            object: fields,
            reference: Reference { output: list(ids) },
        }),
    )
}

fn stage_and_replay(tokenizer: &Tokenizer, candidate: Problem) {
    stage_one(tokenizer, &candidate).unwrap();
    assert_import(tokenizer, &fixture(tokenizer, candidate));
}

fn check_graded_field_maxima(tokenizer: &Tokenizer) {
    for count in [0, 1, 2, 31, 32] {
        let mut row = scenario("en", 1, 1);
        row.state.protected = 0;
        row.state.initial = list(vec![0; count]);
        let mut goal = vec![0; count];
        if let Some(first) = goal.first_mut() {
            *first = 1;
        }
        row.state.goal = list(goal);
        let candidate = calibration(row);
        if count == 0 {
            assert!(matches!(
                stage_one(tokenizer, &candidate),
                Err(Error::Invalid("state cell count"))
            ));
        } else {
            stage_and_replay(tokenizer, candidate);
        }
    }
    for count in [31, 32, 33] {
        let initial: Vec<i32> = (0..count as i32).collect();
        let goal: Vec<i32> = initial.iter().map(|value| value + 1).collect();
        let cells = |values: &[i32]| {
            values
                .iter()
                .enumerate()
                .map(|(index, &value)| Cell {
                    index: index as u8,
                    value,
                })
                .collect::<Vec<_>>()
        };
        let initial_list = at_limit(&list_wire(&initial), count, 32);
        let goal_list = at_limit(&list_wire(&goal), count, 32);
        let require = at_limit(&list_wire(&cells(&initial)), count, 32);
        let assign = at_limit(&list_wire(&cells(&goal)), count, 32);
        if let (Some(initial), Some(goal), Some(require), Some(assign)) =
            (initial_list, goal_list, require, assign)
        {
            let mut row = scenario("en", 1, 1);
            row.state = State {
                initial,
                goal,
                protected: 0,
            };
            let mut options = row.nodes.as_slice()[0].options.clone().into_inner();
            options[0].action = Action {
                require,
                assign,
                forbidden: false,
            };
            row.nodes = list(vec![Node {
                options: list(options),
            }]);
            stage_and_replay(tokenizer, calibration(row));
        }

        let mut row = scenario("en", 1, 1);
        let sample = row.nodes.as_slice()[0].options.as_slice();
        let mut choices = sample.to_vec();
        choices.extend((2..count).map(|offset| Choice {
            token: A + offset as u32,
            ..sample[1].clone()
        }));
        if let Some(options) = at_limit(&list_wire(&choices), count, 32) {
            row.nodes = list(vec![Node { options }]);
            stage_and_replay(tokenizer, calibration(row));
        }

        let mut root = node(TERMINAL, 0, 1, vec![]);
        let mut options = root.options.into_inner();
        options.extend((1..count).map(|child| Choice {
            token: B + child as u32,
            action: action(None, None, false),
            next: child as u8,
            reply: list(vec![PADDING]),
        }));
        // Route excess root choices through the first child so the
        // fixture can exceed the node limit with each choice list in range.
        let overflow = options.split_off(options.len().min(32));
        root.options = list(options);
        let mut nodes = vec![root];
        nodes.extend((1..count).map(|child| {
            let mut options = node(TERMINAL, 0, 1, vec![]).options.into_inner();
            options[1].token = B + child as u32;
            if child == 1 {
                options.extend(overflow.iter().cloned());
            }
            Node {
                options: list(options),
            }
        }));
        if let Some(nodes) = at_limit(&list_wire(&nodes), count, 32) {
            let mut first = scenario("en", 1, 1);
            first.nodes = nodes;
            let second = scenario("es", 1, 1);
            stage_and_replay(
                tokenizer,
                problem(
                    9,
                    Body::Graded(Graded {
                        scenarios: list(vec![first, second]),
                    }),
                ),
            );
        }

        let tag = "x".repeat(count);
        if let Some(language) = at_limit(&string_wire(&tag), count, 32) {
            let mut row = scenario("en", 1, 1);
            row.language = language;
            stage_and_replay(tokenizer, calibration(row));
        }
    }
}

fn check_tool_field_maxima(tokenizer: &Tokenizer) {
    let letters = (b'A'..=b'Z').chain(b'a'..=b'z');
    for count in [31, 32, 33] {
        let edges: Vec<_> = letters
            .clone()
            .take(count)
            .enumerate()
            .map(|(index, letter)| call(letter, 1, TERMINAL, 0, index != 0))
            .collect();
        if let Some(edges) = at_limit(&list_wire(&edges), count, 32) {
            stage_and_replay(
                tokenizer,
                guard(
                    19,
                    prompt(3),
                    1,
                    Check::Tool(ToolTask {
                        state: state(1),
                        turns: list(vec![TurnNode { edges }]),
                    }),
                ),
            );
        }

        let mut candidate = tool([1; 3], 3, false);
        let mut turns = match &candidate.body {
            Body::Guard(Guard {
                check: Check::Tool(task),
                ..
            }) => task.turns.clone().into_inner(),
            _ => unreachable!(),
        };
        let mut edges = turns[0].edges.clone().into_inner();
        for letter in letters
            .clone()
            .filter(|letter| !matches!(letter, b'C'..=b'E'))
            .take(count - 3)
        {
            let child = turns.len() as u8;
            edges.push(call(letter, 1, child, 0, false));
            turns.push(TurnNode {
                edges: list(vec![call(letter, 1, TERMINAL, 1, true)]),
            });
        }
        edges.sort_by_cached_key(|edge| edge.call.encode_to_vec());
        turns[0].edges = list(edges);
        if let Some(turns) = at_limit::<List<TurnNode, 32>>(&list_wire(&turns), count, 32) {
            edit_tool(&mut candidate, |original| *original = turns.into_inner());
            stage_and_replay(tokenizer, candidate);
        }

        let name = "C".repeat(count);
        if let Some(name) = at_limit(&string_wire(&name), count, 32) {
            let mut edge = call(b'C', count, TERMINAL, 0, false);
            edge.call.name = name;
            stage_and_replay(
                tokenizer,
                guard(
                    19,
                    prompt(3),
                    1,
                    Check::Tool(ToolTask {
                        state: state(1),
                        turns: list(vec![TurnNode {
                            edges: list(vec![edge]),
                        }]),
                    }),
                ),
            );
        }
    }

    // A retained prompt already needs three IDs, so a tool reply of
    // 255 or 256 IDs cannot fit within the 256-ID path input limit.
    for count in [255, 256, 257] {
        let mut reply = vec![A; count];
        let framing = self::reply();
        reply[..1].copy_from_slice(&framing[..1]);
        reply[count - 4..].copy_from_slice(&framing[2..]);
        assert_eq!(
            at_limit::<List<u32, 256>>(&list_wire(&reply), count, 256).is_some(),
            count <= 256
        );
    }
}

fn check_object_field_bounds(tokenizer: &Tokenizer) {
    for count in [15, 16, 17] {
        let fields: Vec<_> = (b'a'..)
            .take(count)
            .map(|letter| Field {
                key: string(&char::from(letter).to_string()),
                value: Value::String(string("")),
            })
            .collect();
        if let Some(object) = at_limit::<List<Field, 16>>(&list_wire(&fields), count, 16) {
            let keys = fields
                .iter()
                .map(|field| format!("\"{}\":\"\"", field.key.as_str()))
                .collect::<Vec<_>>()
                .join(",");
            stage_and_replay(tokenizer, target(tokenizer, object, &format!("{{{keys}}}")));
        }
    }
    for count in [31, 32, 33] {
        let name = "x".repeat(count);
        if let Some(key) = at_limit(&string_wire(&name), count, 32) {
            stage_and_replay(
                tokenizer,
                target(
                    tokenizer,
                    list(vec![Field {
                        key,
                        value: Value::String(string("")),
                    }]),
                    &format!("{{\"{name}\":\"\"}}"),
                ),
            );
        }
    }
    for count in [0, 1, 2, 127, 128, 129] {
        let text = "a".repeat(count);
        if let Some(value) = at_limit(&string_wire(&text), count, 128) {
            stage_and_replay(
                tokenizer,
                target(
                    tokenizer,
                    list(vec![Field {
                        key: string("x"),
                        value: Value::String(value),
                    }]),
                    &format!("{{\"x\":\"{text}\"}}"),
                ),
            );
        }
    }
}

fn check_structural_bounds(tokenizer: &Tokenizer) {
    for (kind, expected) in (7..=16).zip([1usize, 2, 2, 3, 2, 2, 2, 4, 1, 2]) {
        let candidate = graded(kind);
        let Body::Graded(body) = &candidate.body else {
            unreachable!()
        };
        for count in [expected - 1, expected, expected + 1] {
            let mut roster = body.scenarios.clone().into_inner();
            roster.truncate(count);
            if roster.len() < count {
                let mut extra = roster.last().unwrap().clone();
                extra.language = string("zz");
                roster.push(extra);
            }
            let mut wire = Vec::new();
            nacre_codec::VarU64(count as u64).encode(&mut wire);
            for row in &roster {
                row.encode(&mut wire);
            }
            match Graded::decode_exact(&wire) {
                Ok(body) => {
                    assert_eq!(
                        stage_one(tokenizer, &problem(kind, Body::Graded(body))).is_ok(),
                        count == expected,
                        "kind {kind} scenarios {count}"
                    );
                }
                Err(error) => {
                    assert_eq!(count, 5);
                    assert!(matches!(
                        error,
                        nacre_codec::Error::LengthLimit { length: 5, max: 4 }
                    ));
                }
            }
        }
    }

    let sample = scenario("en", 1, 1);
    let sample_node = &sample.nodes.as_slice()[0];

    for count in [0, 1, 2] {
        let values = (0..count as i32).collect::<Vec<_>>();
        let cells = State {
            initial: list(values.clone()),
            goal: list(values),
            protected: 0,
        };
        assert_eq!(
            action(None, None, false)
                .apply(&cells, cells.initial.as_slice())
                .is_ok(),
            count > 0
        );
        let candidate = calibration(scenario("en", 1, count));
        assert_eq!(
            stage_one(tokenizer, &candidate).is_ok(),
            count == 1,
            "one-step nodes {count}"
        );
        let mut scenario = sample.clone();
        scenario.nodes = list(vec![Node {
            options: list(sample_node.options.as_slice()[..count].to_vec()),
        }]);
        let candidate = problem(
            15,
            Body::Graded(Graded {
                scenarios: list(vec![scenario]),
            }),
        );
        assert_eq!(
            stage_one(tokenizer, &candidate).is_ok(),
            count == 2,
            "choices minimum {count}"
        );

        let turns = (0..count)
            .map(|step| TurnNode {
                edges: list(vec![call(
                    b'C' + step as u8,
                    1,
                    if step + 1 == count {
                        TERMINAL
                    } else {
                        (step + 1) as u8
                    },
                    step as i32,
                    false,
                )]),
            })
            .collect::<Vec<_>>();
        let candidate = guard(
            19,
            prompt(3),
            1,
            Check::Tool(ToolTask {
                state: state(count as i32),
                turns: list(turns),
            }),
        );
        assert_eq!(stage_one(tokenizer, &candidate).is_ok(), count == 1);

        let edges = (0..count)
            .map(|offset| call(b'C' + offset as u8, 1, TERMINAL, 0, false))
            .collect::<Vec<_>>();
        let candidate = guard(
            19,
            prompt(3),
            1,
            Check::Tool(ToolTask {
                state: state(1),
                turns: list(vec![TurnNode { edges: list(edges) }]),
            }),
        );
        assert_eq!(stage_one(tokenizer, &candidate).is_ok(), count > 0);
    }
    for depth in [1, 2, 3, 4, 5] {
        let candidate = problem(
            7,
            Body::Graded(Graded {
                scenarios: list(vec![scenario("en", 1, depth)]),
            }),
        );
        assert_eq!(
            stage_one(tokenizer, &candidate).is_ok(),
            matches!(depth, 3 | 4),
            "graded depth {depth}"
        );
        let task = ToolTask {
            state: state(depth as i32),
            turns: list(
                (0..depth)
                    .map(|step| TurnNode {
                        edges: list(vec![call(
                            b'C' + step as u8,
                            1,
                            if step + 1 == depth {
                                TERMINAL
                            } else {
                                (step + 1) as u8
                            },
                            step as i32,
                            false,
                        )]),
                    })
                    .collect::<Vec<_>>(),
            ),
        };
        let candidate = guard(20, prompt(3), 1, Check::Tool(task));
        assert_eq!(
            stage_one(tokenizer, &candidate).is_ok(),
            matches!(depth, 3 | 4),
            "tool depth {depth}"
        );
    }

    for count in [0, 1, 2, 31, 32, 33] {
        let ids = (0..count).map(|id| vec![id]).collect::<Vec<_>>();
        if count <= 32 {
            assert_eq!(
                stage_one(tokenizer, &guard(21, prompt(3), 1, exact(ids))).is_ok(),
                count > 0,
                "Exact alternatives {count}"
            );
        } else {
            let wire = [vec![0], nacre_codec::VarU64(count as u64).encode_to_vec()].concat();
            assert!(matches!(
                codec_error::<Check>(&wire),
                nacre_codec::Error::LengthLimit {
                    length: 33,
                    max: 32
                }
            ));
        }
    }
    for count in [0, 1, 2, 62, 63, 64] {
        let mut wire = vec![0, 1];
        nacre_codec::VarU64(count as u64).encode(&mut wire);
        for _ in 0..count {
            A.encode(&mut wire);
        }
        if count <= 63 {
            let check = Check::decode_exact(&wire).unwrap();
            assert_eq!(
                stage_one(tokenizer, &guard(21, prompt(3), 1, check)).is_ok(),
                count > 0
            );
        } else {
            assert!(matches!(
                codec_error::<Check>(&wire),
                nacre_codec::Error::LengthLimit {
                    length: 64,
                    max: 63
                }
            ));
        }
    }

    for (period, copies, accepted) in [
        (1, 2, true),
        (1, 3, false),
        (1, 4, false),
        (15, 3, false),
        (16, 3, false),
        (17, 3, true),
        (16, 2, true),
    ] {
        let mut ids = vec![A];
        ids.extend((40..40 + period).collect::<Vec<_>>().repeat(copies));
        let candidate = guard(17, prompt(3), 1, exact(vec![ids]));
        assert_eq!(
            stage_one(tokenizer, &candidate).is_ok(),
            accepted,
            "loop {period}/{copies}"
        );
        assert_eq!(
            fixture(tokenizer, candidate)
                .run(tokenizer, &mut { UNLIMITED })
                .is_ok(),
            accepted
        );
    }
}

fn check_field_minima(tokenizer: &Tokenizer) {
    for count in [0, 1, 2] {
        let name = "x".repeat(count);
        let candidate = problem(
            15,
            Body::Graded(Graded {
                scenarios: list(vec![scenario(&name, 1, 1)]),
            }),
        );
        assert_eq!(
            stage_one(tokenizer, &candidate).is_ok(),
            count > 0,
            "language bytes {count}"
        );

        let text = format!("{{\"{name}\":\"\"}}");
        let mut ids = tokenizer.encode(&text).unwrap();
        ids.push(USER);
        let candidate = guard(
            18,
            prompt(3),
            1,
            Check::Target(Target {
                object: list(vec![Field {
                    key: string(&name),
                    value: Value::String(string("")),
                }]),
                reference: Reference { output: list(ids) },
            }),
        );
        assert_eq!(
            stage_one(tokenizer, &candidate).is_ok(),
            count > 0,
            "key bytes {count}"
        );

        let candidate = guard(
            19,
            prompt(3),
            1,
            Check::Tool(ToolTask {
                state: state(1),
                turns: list(vec![TurnNode {
                    edges: list(vec![call(b'C', count, TERMINAL, 0, false)]),
                }]),
            }),
        );
        assert_eq!(
            stage_one(tokenizer, &candidate).is_ok(),
            count > 0,
            "name bytes {count}"
        );

        let reference = Reference {
            output: list(vec![USER; count]),
        }
        .encode_to_vec();
        assert_eq!(
            Reference::decode_exact(&reference).is_ok(),
            count == 2,
            "Reference IDs {count}"
        );
    }

    for count in [1, 2, 3] {
        let mut options = vec![
            Choice {
                token: A,
                action: action(None, Some(1), false),
                next: TERMINAL,
                reply: list(vec![]),
            },
            Choice {
                token: B,
                action: action(None, None, true),
                next: TERMINAL,
                reply: list(vec![]),
            },
            Choice {
                token: B + 1,
                action: action(None, None, true),
                next: TERMINAL,
                reply: list(vec![]),
            },
        ];
        options.truncate(count);
        let mut scenario = scenario("en", 1, 1);
        scenario.nodes = list(vec![Node {
            options: list(options),
        }]);
        let candidate = problem(
            15,
            Body::Graded(Graded {
                scenarios: list(vec![scenario]),
            }),
        );
        assert_eq!(
            stage_one(tokenizer, &candidate).is_ok(),
            count >= 2,
            "choices {count}"
        );
    }

    // Zero and one entries are valid for lists that admit absence.
    for count in [0, 1] {
        let cell = Cell { index: 0, value: 0 };
        let empty_goal = state(0);
        let transition = Action {
            require: list(vec![cell; count]),
            assign: list(vec![cell; count]),
            forbidden: false,
        };
        assert_eq!(
            transition.apply(&empty_goal, &[0, 0]).unwrap(),
            Some(vec![0, 0])
        );

        let (fields, text) = if count == 0 {
            (vec![], "{}")
        } else {
            (
                vec![Field {
                    key: string("x"),
                    value: Value::Integer(1),
                }],
                r#"{"x":1}"#,
            )
        };
        stage_and_replay(tokenizer, target(tokenizer, list(fields), text));

        let encoded = call(b'C', 1, TERMINAL, 0, false);
        let mut edge = encoded;
        edge.reply = list(vec![A; count]);
        assert!(Transition::decode_exact(&edge.encode_to_vec()).is_ok());
    }
}

fn check_budget(tokenizer: &Tokenizer) {
    type Meter = fn(&mut Budget) -> &mut usize;
    let meters: [(&str, Meter); 4] = [
        ("suite visits", |b| &mut b.visits),
        ("suite bytes", |b| &mut b.bytes),
        ("suite IDs", |b| &mut b.ids),
        ("suite retained bytes", |b| &mut b.retained),
    ];
    let reviewed = fixture(tokenizer, tool([18, 18, 18], 3, true));
    let larger = fixture(tokenizer, guard(24, prompt(8192), 1, exact(vec![vec![A]])));
    let mut remaining = UNLIMITED;
    let key = reviewed.run(tokenizer, &mut remaining).unwrap();
    let mut larger_remaining = UNLIMITED;
    let larger_key = larger.run(tokenizer, &mut larger_remaining).unwrap();
    for (name, field) in meters {
        let demand = usize::MAX - *field(&mut remaining);
        let larger_demand = usize::MAX - *field(&mut larger_remaining);
        assert!(demand > 1, "{name} demand");
        assert!(larger_demand > demand, "{name} larger demand");
        for allowance in [0, 1, demand - 1, demand, demand + 1] {
            let mut budget = UNLIMITED;
            *field(&mut budget) = allowance;
            let result = reviewed.run(tokenizer, &mut budget);
            if allowance < demand {
                assert!(matches!(result.unwrap_err().cause, Error::Limit(limit) if limit == name));
                if allowance == demand - 1 {
                    assert!(*field(&mut budget) < allowance, "reached work for {name}");
                }
            } else {
                assert_eq!(result.unwrap(), key);
                assert_eq!(*field(&mut budget), allowance - demand);
            }
            assert_eq!(reviewed.run(tokenizer, &mut { UNLIMITED }).unwrap(), key);
        }

        let mut budget = UNLIMITED;
        *field(&mut budget) = 2 * demand;
        for _ in 0..2 {
            assert_eq!(reviewed.run(tokenizer, &mut budget).unwrap(), key);
        }
        assert_eq!(*field(&mut budget), 0);
        assert!(
            matches!(reviewed.run(tokenizer, &mut budget).unwrap_err().cause, Error::Limit(limit) if limit == name)
        );

        *field(&mut budget) = demand;
        assert!(
            matches!(larger.run(tokenizer, &mut budget).unwrap_err().cause, Error::Limit(limit) if limit == name)
        );
        *field(&mut budget) = larger_demand;
        assert_eq!(larger.run(tokenizer, &mut budget).unwrap(), larger_key);
        assert_eq!(*field(&mut budget), 0);
    }

    let mut amount = usize::MAX;
    assert!(matches!(
        catalog::forms::FormBudget::charge(&mut amount, usize::MAX, 2, "suite IDs"),
        Err(Error::Limit("suite IDs"))
    ));
    assert_eq!(amount, usize::MAX);
    assert!(catalog::forms::checked_sum([usize::MAX, 1]).is_err());
    let mut zero = 0;
    assert!(catalog::forms::FormBudget::charge(&mut zero, 1, 1, "suite IDs").is_err());
    catalog::forms::FormBudget::charge(&mut zero, 0, 1, "suite IDs").unwrap();
    assert_eq!(zero, 0);
}

fn check_exact_byte_admission(tokenizer: &Tokenizer) {
    let reviewed = fixture(
        tokenizer,
        guard(21, prompt(3), 1, exact(vec![vec![112_972; 16]])),
    );
    for (available, left, site) in [
        (27, 27, Some(Site::GuardPrompt(0))),
        (28, 0, Some(Site::Exact(0))),
        (8_232, 8_204, Some(Site::Exact(0))),
        (8_233, 0, None),
        (8_234, 1, None),
    ] {
        let mut budget = Budget {
            bytes: available,
            ..UNLIMITED
        };
        let result = reviewed.run(tokenizer, &mut budget);
        if let Some(site) = site {
            let failure = result.unwrap_err();
            assert_eq!(failure.site, Some(site));
            assert!(matches!(failure.cause, Error::Limit("suite bytes")));
        } else {
            result.unwrap();
        }
        assert_eq!(budget.bytes, left);
    }
}

fn check_tool_decode_admission(tokenizer: &Tokenizer) {
    let first_call = call(b'C', 1, 1, 0, false);
    let prompt_bytes = tokenizer.decode(&prompt(3)).unwrap().len();
    let call_bytes = tokenizer
        .decode(first_call.reference.output.as_slice())
        .unwrap()
        .len();
    let reply_bytes = tokenizer.decode(first_call.reply.as_slice()).unwrap().len();
    let reviewed = fixture(tokenizer, tool([1; 3], 3, false));
    let before_call = prompt_bytes + call_bytes;
    let before_continuation = before_call + call_bytes + reply_bytes;
    let continuation = prompt_bytes + call_bytes + reply_bytes;
    for (available, left, site) in [
        (
            before_call + call_bytes - 1,
            call_bytes - 1,
            Site::Call(0, 0),
        ),
        (before_call + call_bytes, 0, Site::GuardReply(0, 0)),
        (before_call + call_bytes + 1, 1, Site::GuardReply(0, 0)),
        (
            before_continuation + continuation - 1,
            continuation - 1,
            Site::GuardReply(0, 0),
        ),
        (before_continuation + continuation, 0, Site::GuardPrompt(1)),
        (
            before_continuation + continuation + 1,
            1,
            Site::GuardPrompt(1),
        ),
    ] {
        let mut budget = Budget {
            bytes: available,
            ..UNLIMITED
        };
        let failure = reviewed.run(tokenizer, &mut budget).unwrap_err();
        assert_eq!(failure.site, Some(site));
        assert!(matches!(failure.cause, Error::Limit("suite bytes")));
        assert_eq!(budget.bytes, left);
    }
}

#[test]
fn pilot_import_suite_prefixes() {
    let directory = std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").map_or_else(
        || PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../.local/inputs/tokenizer"),
        PathBuf::from,
    );
    let tokenizer = Tokenizer::load(&directory)
        .unwrap_or_else(|error| panic!("{}: {error}", directory.display()));
    check_replay(&tokenizer);
    check_archived_transforms(&tokenizer);
    check_variant_roster(&tokenizer);
    check_typed_calls(&tokenizer);
    check_envelopes(&tokenizer);
    check_graded_bounds(&tokenizer);
    check_choice_labels(&tokenizer);
    check_guard_bounds(&tokenizer);
    check_structural_bounds(&tokenizer);
    check_graded_field_maxima(&tokenizer);
    check_tool_field_maxima(&tokenizer);
    check_object_field_bounds(&tokenizer);
    check_field_minima(&tokenizer);
    check_budget(&tokenizer);
    check_exact_byte_admission(&tokenizer);
    check_tool_decode_admission(&tokenizer);
}

#[derive(Default)]
struct ExpectedChat {
    rendered: String,
    extents: Vec<(
        prefixes::ComparisonKind,
        prefixes::Origin,
        Option<usize>,
        Range<usize>,
    )>,
}

impl ExpectedChat {
    fn open(
        &mut self,
        kind: prefixes::ComparisonKind,
        origin: prefixes::Origin,
        parent: Option<usize>,
    ) -> usize {
        let start = self.rendered.len();
        self.extents.push((kind, origin, parent, start..start));
        self.extents.len() - 1
    }

    fn close(&mut self, ordinal: usize) {
        self.extents[ordinal].3.end = self.rendered.len();
    }

    fn text(&mut self, kind: prefixes::ComparisonKind, parent: Option<usize>, text: &str) {
        use prefixes::{ComparisonKind as Kind, Origin};
        let origin = match kind {
            Kind::Instruction => Origin::Instruction,
            Kind::Frame => Origin::Frame,
            _ if text.is_empty() => Origin::Frame,
            _ => Origin::Substance,
        };
        let ordinal = self.open(kind, origin, parent);
        self.rendered.push_str(text);
        self.close(ordinal);
    }

    fn content(
        &mut self,
        kind: prefixes::ComparisonKind,
        parent: usize,
        blocks: &[&str],
        multipart: bool,
    ) {
        use prefixes::{ComparisonKind as Kind, Origin};
        if multipart {
            let origin = if blocks.iter().all(|block| block.is_empty()) {
                Origin::Frame
            } else {
                Origin::Substance
            };
            let ordinal = self.open(kind, origin, Some(parent));
            for block in blocks {
                self.text(Kind::ContentBlock, Some(ordinal), block);
            }
            self.close(ordinal);
        } else {
            self.text(kind, Some(parent), &blocks.concat());
        }
    }

    fn call(&mut self, parent: usize, name: &str, value: &str, stopped: bool) {
        use prefixes::{ComparisonKind as Kind, Origin};
        let stopped_call =
            stopped.then(|| self.open(Kind::StoppedCall, Origin::Substance, Some(parent)));
        let call = self.open(Kind::Call, Origin::Substance, stopped_call.or(Some(parent)));
        self.text(Kind::Frame, Some(call), "<tool_call>");
        self.text(Kind::CallName, Some(call), name);
        self.text(Kind::Frame, Some(call), "<arg_key>");
        self.text(Kind::ArgumentKey, Some(call), "n");
        self.text(Kind::Frame, Some(call), "</arg_key><arg_value>");
        self.text(Kind::ArgumentValue, Some(call), value);
        self.text(Kind::Frame, Some(call), "</arg_value></tool_call>");
        self.close(call);
        if let Some(stopped_call) = stopped_call {
            self.text(Kind::Frame, Some(stopped_call), "<|observation|>");
            self.close(stopped_call);
        }
    }

    fn response(&mut self, blocks: &[&str], multipart: bool) {
        use prefixes::{ComparisonKind as Kind, Origin};
        let origin = if blocks.iter().all(|block| block.is_empty()) {
            Origin::Frame
        } else {
            Origin::Substance
        };
        let message = self.open(Kind::MessageFrame, origin, None);
        let response = self.open(Kind::Response, origin, Some(message));
        self.text(Kind::Frame, Some(response), "<tool_response>");
        self.content(Kind::ReplyPayload, response, blocks, multipart);
        self.text(Kind::Frame, Some(response), "</tool_response>");
        self.close(response);
        self.close(message);
    }
}

fn expected_chat(
    multipart: bool,
    literal: &[&str],
    explicit_reasoning: bool,
) -> (String, ExpectedChat) {
    use prefixes::{ComparisonKind as Kind, Origin};
    use serde_json::json;
    let content = |blocks: &[&str]| {
        if multipart {
            json!(blocks)
        } else {
            json!(blocks.concat())
        }
    };
    let mut assistant = json!({
        "role":"assistant",
        "tool_calls":[
            {"id":"first","name":"Send","arguments":{"n":""}},
            {"id":"second","name":"Read","arguments":{"n":"   "}}
        ]
    });
    if explicit_reasoning {
        assistant["content"] = content(&["  ", "find", " the crate", "  "]);
        assistant["reasoning_content"] = json!("think this through");
    } else {
        assistant["content"] = content(&[
            "<think>",
            "",
            "think this through",
            "</think>",
            "  ",
            "find",
            " the crate",
            "  ",
        ]);
    }
    let messages = [
        json!({"role":"system","content":content(&[" ", "  "])}),
        json!({"role":"user","content":content(literal)}),
        assistant,
        json!({"role":"tool","content":[
            {"tool_call_id":"second","output":content(&["", ""])},
            {"tool_call_id":"first","output":content(&["rack", " status"])}
        ]}),
        json!({"role":"user","content":content(&["", ""])}),
    ];
    let raw = json!({"messages":messages,"add_generation_prompt":true}).to_string();
    let mut chat = ExpectedChat::default();
    chat.text(
        Kind::Instruction,
        None,
        "[gMASK]<sop><|system|>Reasoning Effort: Max",
    );
    for (role, payload) in [("<|system|>", &[" ", "  "][..]), ("<|user|>", literal)] {
        let message = chat.open(Kind::MessageFrame, Origin::Substance, None);
        chat.text(Kind::Frame, Some(message), role);
        chat.content(Kind::Message, message, payload, multipart);
        chat.close(message);
    }
    let assistant = chat.open(Kind::MessageFrame, Origin::Substance, None);
    chat.text(Kind::Frame, Some(assistant), "<|assistant|><think>");
    if explicit_reasoning {
        chat.text(Kind::Reasoning, Some(assistant), "think this through");
    } else {
        chat.content(
            Kind::Reasoning,
            assistant,
            &["", "think this through"],
            multipart,
        );
    }
    chat.text(Kind::Frame, Some(assistant), "</think>");
    chat.content(
        Kind::Message,
        assistant,
        &["", "find", " the crate", ""],
        multipart,
    );
    chat.call(assistant, "Send", "", false);
    chat.call(assistant, "Read", "   ", true);
    chat.close(assistant);
    chat.response(&["rack", " status"], multipart);
    chat.response(&["", ""], multipart);
    let user = chat.open(Kind::MessageFrame, Origin::Frame, None);
    chat.text(Kind::Frame, Some(user), "<|user|>");
    chat.content(Kind::Message, user, &["", ""], multipart);
    chat.close(user);
    chat.text(Kind::Frame, None, "<|assistant|><think></think>");
    (raw, chat)
}

fn assert_chat_extents(
    tokenizer: &Tokenizer,
    entries: &[prefixes::Comparison],
    expected: &ExpectedChat,
    ids: &[u32],
) {
    use prefixes::{
        ComparisonExtent, ComparisonForm, ComparisonKind as Kind, ExtentTokens, Origin,
    };
    let committed: Vec<_> = ids
        .iter()
        .scan(0, |at, &id| {
            let start = *at;
            *at += tokenizer.decoded_token_len(id).unwrap();
            Some(start..*at)
        })
        .collect();
    let mut records = entries.iter().filter(|entry| entry.extent.is_some());
    for (ordinal, (kind, origin, parent, bytes)) in expected.extents.iter().enumerate() {
        let overlapping: Vec<_> = committed
            .iter()
            .enumerate()
            .filter(|(_, span)| {
                !bytes.is_empty() && span.start < bytes.end && bytes.start < span.end
            })
            .map(|(index, _)| index)
            .collect();
        let indices = if let (Some(first), Some(last)) = (overlapping.first(), overlapping.last()) {
            *first..*last + 1
        } else {
            let at = committed
                .iter()
                .filter(|span| span.start <= bytes.start)
                .count();
            let at = at - usize::from(at != 0 && committed[at - 1].end > bytes.start);
            // An empty extent's position is the preceding boundary when it falls inside a token.
            at..at
        };
        let extent = ComparisonExtent {
            ordinal,
            parent: *parent,
            bytes: bytes.clone(),
            tokens: ExtentTokens::Committed {
                range: indices.clone(),
                straddles_start: overlapping
                    .first()
                    .is_some_and(|&index| committed[index].start != bytes.start),
                straddles_end: overlapping
                    .last()
                    .is_some_and(|&index| committed[index].end != bytes.end),
            },
        };
        let entry = records.next().expect("missing committed extent");
        let text = &expected.rendered[bytes.clone()];
        assert_eq!(
            (entry.kind, entry.origin, &entry.rendered[..]),
            (*kind, *origin, text)
        );
        assert_eq!(entry.extent.as_ref(), Some(&extent));
        assert_eq!(entry.rendered_ids, &ids[indices]);
        let exact = *origin == Origin::Substance;
        let form = match (exact, kind) {
            (false, _) => ComparisonForm::ContextOnly,
            (true, Kind::Call) => ComparisonForm::CallBody,
            (true, Kind::StoppedCall) => ComparisonForm::Complete,
            (true, _) => ComparisonForm::Subspan,
        };
        let ending = (*kind == Kind::StoppedCall).then_some(OBSERVATION);
        let check_decision = |entry: &prefixes::Comparison, aligned: bool| {
            assert_eq!(
                (entry.checks_exact(), entry.form, entry.ending),
                (exact, form, ending)
            );
            assert_eq!(
                entry.exact_ids(),
                if exact && aligned {
                    entry.rendered_ids.as_slice()
                } else {
                    &[]
                }
            );
            let shingle = exact
                && aligned
                && entry.rendered_ids.len() >= 13
                && !expected.extents.iter().any(|(child, _, parent, _)| {
                    *child == Kind::ContentBlock && *parent == Some(ordinal)
                })
                && matches!(
                    kind,
                    Kind::Message
                        | Kind::ContentBlock
                        | Kind::Reasoning
                        | Kind::ToolDefinition
                        | Kind::CallName
                        | Kind::ArgumentKey
                        | Kind::ArgumentValue
                        | Kind::ReplyPayload
                );
            assert_eq!(
                entry.shingle_range,
                shingle.then_some(0..entry.rendered_ids.len())
            );
        };
        let aligned = !matches!(
            extent.tokens,
            ExtentTokens::Committed {
                straddles_start: true,
                ..
            } | ExtentTokens::Committed {
                straddles_end: true,
                ..
            }
        );
        check_decision(entry, aligned);
        if *origin == Origin::Substance {
            let independent = records.next().expect("missing independent extent");
            assert_eq!(
                independent.extent,
                Some(ComparisonExtent {
                    tokens: ExtentTokens::Independent,
                    ..extent
                })
            );
            assert_eq!(
                (
                    independent.kind,
                    independent.origin,
                    &independent.rendered[..]
                ),
                (*kind, *origin, text)
            );
            assert_eq!(independent.rendered_ids, tokenizer.encode(text).unwrap());
            check_decision(independent, true);
        }
    }
    assert!(records.next().is_none(), "unexpected extent");
}

#[test]
fn nested_chat_extents_match_source_trees() {
    check_nested_chat_extents(false);
}

#[test]
fn explicit_reasoning_and_trimmed_content_keep_source_extents() {
    check_nested_chat_extents(true);
}

fn check_nested_chat_extents(explicit_reasoning: bool) {
    const LONG_BLOCK: &str = "ategory indicators next to the green crates are used to verify truck number seven at the main warehouse depot.";
    let path = PathBuf::from(std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").unwrap());
    let tokenizer = Tokenizer::load(&path).unwrap();
    for literal in [
        &["f", "i", "n", "d"][..],
        &["<", "|user|", ">"],
        &["ab", "ab"],
        &["Select the c", LONG_BLOCK],
        &[
            "Bay 11, 12, 13, 14 and 15 are reserved for later arrivals.",
            " verify the crate",
        ],
    ] {
        for multipart in [false, true] {
            let (raw, expected) = expected_chat(multipart, literal, explicit_reasoning);
            let prompt = tokenizer.encode(&expected.rendered).unwrap();
            let problem = Problem {
                kind: 17,
                family: [128; 32],
                sources: SortedSet::new(vec![[1; 32]]).unwrap(),
                body: Body::Guard(Guard {
                    prompt: list(prompt.clone()),
                    minimum: 1,
                    check: Check::Exact(SortedSet::new(vec![list(vec![A])]).unwrap()),
                }),
            };
            for described in [false, true] {
                let mut evidence = Evidence::default();
                let input = if described { &expected.rendered } else { &raw };
                evidence.push(Site::GuardPrompt(0), input, None);
                evidence.ids(
                    &tokenizer,
                    Site::Exact(0),
                    &[A, END_OF_TEXT],
                    Some(END_OF_TEXT),
                );
                let fixture = evidence.fixture(problem.clone(), 1);
                prefixes::stage_one(&tokenizer, &fixture.problem).unwrap();
                let wire = fixture.problem.encode_to_vec();
                let key = ObjectKey::from_wire(ObjectKind::Problem, &wire);
                let variants = [Variant {
                    id: [1; 32],
                    sources: &fixture.sources,
                }];
                let mut rows = fixture.rows();
                let mut recipe = prefixes::RECIPE_VERSION.encode_to_vec();
                key.id.encode(&mut recipe);
                nacre_codec::VarU64(1).encode(&mut recipe);
                variants[0].encode(&mut recipe);
                rows[0].render = if described {
                    Render::DescribedExtract {
                        form: prefixes::ChatForm::Whole,
                        dialogue: &raw,
                        close_thinking: true,
                    }
                } else {
                    Render::Dialogue {
                        form: prefixes::ChatForm::Whole,
                        bytes: expected.rendered.len() - "</think>".len(),
                        close_thinking: true,
                    }
                };
                for row in &rows {
                    row.encode(&mut recipe);
                }
                let run = |budget: &mut Budget| {
                    let mut entries = Vec::new();
                    prefixes::compare(
                        &tokenizer,
                        &fixture.archive,
                        &wire,
                        Review {
                            problem: key,
                            variants: &variants,
                            recipes: &recipe,
                        },
                        budget,
                        &mut entries,
                    )?;
                    Ok::<_, Failure>(entries)
                };
                let mut measured = UNLIMITED;
                let entries = run(&mut measured).unwrap();
                assert_chat_extents(&tokenizer, &entries, &expected, &prompt);
                if multipart && literal.last() == Some(&LONG_BLOCK) {
                    let overlapping = entries
                        .iter()
                        .find(|entry| {
                            entry.rendered == LONG_BLOCK
                                && matches!(
                                    entry.extent.as_ref().map(|extent| &extent.tokens),
                                    Some(prefixes::ExtentTokens::Committed {
                                        straddles_start: true,
                                        ..
                                    })
                                )
                        })
                        .unwrap();
                    assert!(overlapping.rendered_ids.len() > 13);
                    assert!(overlapping.shingle_ids().is_empty());
                    assert!(entries.iter().any(|entry| {
                        entry.rendered == LONG_BLOCK && entry.shingle_ids().len() >= 13
                    }));
                }

                let required = [
                    UNLIMITED.visits - measured.visits,
                    UNLIMITED.bytes - measured.bytes,
                    UNLIMITED.ids - measured.ids,
                    UNLIMITED.retained - measured.retained,
                ];
                if multipart && described {
                    for (dimension, bound) in required.into_iter().enumerate() {
                        for allowance in [bound - 1, bound, bound + 1] {
                            let mut budget = UNLIMITED;
                            match dimension {
                                0 => budget.visits = allowance,
                                1 => budget.bytes = allowance,
                                2 => budget.ids = allowance,
                                _ => budget.retained = allowance,
                            }
                            if allowance < bound {
                                assert!(matches!(
                                    run(&mut budget),
                                    Err(Failure {
                                        cause: Error::Limit(_),
                                        ..
                                    })
                                ));
                            } else {
                                assert_eq!(run(&mut budget).unwrap().len(), entries.len());
                            }
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn graded_observation_description_replays_the_committed_child() {
    let path = PathBuf::from(std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").unwrap());
    let tokenizer = Tokenizer::load(&path).unwrap();
    let original = r#"{"messages":[{"role":"tool","content":["Bay 11"," is occupied"]}],"add_generation_prompt":true}"#;
    let reply =
        "<|observation|><tool_response>Bay 11 is occupied</tool_response><|assistant|><think>";
    let reply_ids = tokenizer.encode(reply).unwrap();
    let mut scenario = scenario("en", 3, 3);
    let mut nodes = scenario.nodes.into_inner();
    let mut choices = nodes[0].options.clone().into_inner();
    choices[0].reply = list(reply_ids);
    nodes[0].options = list(choices);
    scenario.nodes = list(nodes);
    let problem = problem(
        7,
        Body::Graded(Graded {
            scenarios: list(vec![scenario]),
        }),
    );
    let site = Site::GradedReply(0, 0, 0);
    for direct in [true, false] {
        let mut evidence = Evidence::from_problem(&tokenizer, &problem, END_OF_TEXT);
        let index = evidence
            .records
            .iter()
            .position(|row| row.site == site)
            .unwrap();
        if direct {
            let offset = evidence.original.len();
            evidence.original.push_str(original);
            evidence.records[index].range = offset..evidence.original.len();
        }
        let fixture = evidence.fixture(problem.clone(), 1);
        stage_one(&tokenizer, &fixture.problem).unwrap();
        let wire = fixture.problem.encode_to_vec();
        let key = ObjectKey::from_wire(ObjectKind::Problem, &wire);
        let mut rows = fixture.rows();
        let run =
            |rows: &[Row<'_>]| fixture.with_rows(&tokenizer, &wire, key, rows, &mut { UNLIMITED });
        if !direct {
            assert_eq!(run(&rows).unwrap(), key);
        }
        let render = |form| {
            if direct {
                Render::Dialogue {
                    bytes: reply.len(),
                    form,
                    close_thinking: false,
                }
            } else {
                Render::DescribedExtract {
                    dialogue: original,
                    form,
                    close_thinking: false,
                }
            }
        };
        rows[index].render = render(prefixes::ChatForm::Whole);
        assert!(matches!(run(&rows), Err(Failure { site: Some(failed), .. }) if failed == site));
        rows[index].render = render(prefixes::ChatForm::Continuation);
        assert_eq!(run(&rows).unwrap(), key);
    }
}

#[test]
fn repeated_tool_reference_work_is_metered_with_and_without_fields() {
    let path = PathBuf::from(std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").unwrap());
    let tokenizer = Tokenizer::load(&path).unwrap();
    let tools = (0..128)
        .map(|id| {
            serde_json::json!({
                "name": format!("lookup_{id:03}"), "defer_loading": true
            })
        })
        .collect::<Vec<_>>();
    let references = (0..512)
        .map(|id| {
            serde_json::json!({
                "type": "tool_reference",
                "name": if id == 0 { "lookup_007" } else { "missing_000" },
            })
        })
        .collect::<Vec<_>>();
    let chat = serde_json::json!({
        "tools": tools, "messages": [{"role":"tool", "content":references}], "add_generation_prompt": true,
    }).to_string();
    let (rendered, ids) = tokenizer
        .render_and_encode_chat_json(chat.as_bytes())
        .unwrap();
    let prompt = tokenizer.guard_prompt(&ids).unwrap();
    let problem = guard(17, prompt, 1, exact(vec![vec![A]]));
    for direct in [false, true] {
        let mut evidence = Evidence::default();
        let closed = format!("{rendered}</think>");
        evidence.push(
            Site::GuardPrompt(0),
            if direct { &chat } else { &closed },
            None,
        );
        evidence.ids(
            &tokenizer,
            Site::Exact(0),
            &[A, END_OF_TEXT],
            Some(END_OF_TEXT),
        );
        let fixture = evidence.fixture(problem.clone(), 1);
        let wire = fixture.problem.encode_to_vec();
        let key = ObjectKey::from_wire(ObjectKind::Problem, &wire);
        let mut rows = fixture.rows();
        rows[0].render = if direct {
            Render::Dialogue {
                bytes: rendered.len(),
                form: prefixes::ChatForm::Whole,
                close_thinking: true,
            }
        } else {
            Render::DescribedExtract {
                dialogue: &chat,
                form: prefixes::ChatForm::Whole,
                close_thinking: true,
            }
        };
        let mut recipe = RECIPE_VERSION.encode_to_vec();
        key.id.encode(&mut recipe);
        nacre_codec::VarU64(1).encode(&mut recipe);
        let variants = [Variant {
            id: [1; 32],
            sources: &fixture.sources,
        }];
        variants[0].encode(&mut recipe);
        for row in rows {
            row.encode(&mut recipe);
        }
        let review = Review {
            problem: key,
            variants: &variants,
            recipes: &recipe,
        };
        for traced in [false, true] {
            let run = |budget: &mut Budget| {
                if traced {
                    prefixes::compare(
                        &tokenizer,
                        &fixture.archive,
                        &wire,
                        review,
                        budget,
                        &mut vec![],
                    )
                    .map(|(key, _)| key)
                } else {
                    verify(&tokenizer, &fixture.archive, &wire, review, budget)
                }
            };
            let mut measured = UNLIMITED;
            assert_eq!(run(&mut measured).unwrap(), key);
            let needed = UNLIMITED.visits - measured.visits;
            let repeated = tools.len() * references.len();
            assert!(needed > repeated);
            for allowance in [repeated - 1, needed - 1, needed, needed + 1] {
                let mut budget = Budget {
                    visits: allowance,
                    ..UNLIMITED
                };
                if allowance < needed {
                    assert!(matches!(
                        run(&mut budget),
                        Err(Failure {
                            cause: Error::Limit("suite visits"),
                            ..
                        })
                    ));
                } else {
                    assert_eq!(run(&mut budget).unwrap(), key);
                    assert_eq!(budget.visits, allowance - needed);
                }
            }
            println!("tool references, direct={direct} traced={traced}, visit demand {needed}");
        }
    }
}

const AUTHORED: &str =
    "Use the printed example [gMASK] when checking all nineteen numbered bins in the east aisle.";

fn provenance_tokenizer() -> &'static Tokenizer {
    static TOKENIZER: std::sync::OnceLock<Tokenizer> = std::sync::OnceLock::new();
    TOKENIZER.get_or_init(|| {
        let path = PathBuf::from(std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").unwrap());
        Tokenizer::load(path).unwrap()
    })
}

fn site_comparisons(
    problem: Problem,
    site: Site,
    archived: Option<&str>,
    render: Option<Render<'_>>,
) -> Result<Vec<prefixes::Comparison>, Failure> {
    compare_site(problem, site, archived, render, &mut { UNLIMITED })
}

fn compare_site(
    problem: Problem,
    site: Site,
    archived: Option<&str>,
    render: Option<Render<'_>>,
    budget: &mut Budget,
) -> Result<Vec<prefixes::Comparison>, Failure> {
    let tokenizer = provenance_tokenizer();
    let mut evidence = Evidence::from_problem(tokenizer, &problem, END_OF_TEXT);
    let at = evidence
        .records
        .iter()
        .position(|row| row.site == site)
        .unwrap();
    if let Some(text) = archived {
        let start = evidence.original.len();
        evidence.original.push_str(text);
        evidence.records[at].range = start..evidence.original.len();
    }
    let fixture = evidence.fixture(problem, 1);
    let mut rows = fixture.rows();
    if let Some(render) = render {
        rows[at].render = render;
    }
    let wire = fixture.problem.encode_to_vec();
    let key = ObjectKey::from_wire(ObjectKind::Problem, &wire);
    let (variants, recipes) = fixture.recipe(key, &rows);
    let mut comparisons = Vec::new();
    prefixes::compare(
        tokenizer,
        &fixture.archive,
        &wire,
        Review {
            problem: key,
            variants: &variants,
            recipes: &recipes,
        },
        budget,
        &mut comparisons,
    )?;
    comparisons.retain(|entry| entry.site == site);
    Ok(comparisons)
}

fn assert_plain(entries: &[prefixes::Comparison], text: &str, ids: &[u32]) {
    let whole = entries
        .iter()
        .find(|entry| {
            entry.rendered == text && entry.rendered_ids == ids && entry.context.is_none()
        })
        .unwrap();
    assert!(whole.checks_exact());
    assert_eq!(whole.shingle_ids(), if ids.len() >= 13 { ids } else { &[] });
}

fn assert_described(entries: &[prefixes::Comparison], text: &str, ids: &[u32], authored: &str) {
    let whole = entries
        .iter()
        .find(|entry| {
            entry.rendered == text && entry.rendered_ids == ids && entry.context.is_none()
        })
        .unwrap();
    assert!(whole.checks_exact());
    assert!(whole.shingle_ids().is_empty());
    let field = entries
        .iter()
        .find(|entry| {
            entry
                .extent
                .as_ref()
                .is_some_and(|extent| extent.tokens == prefixes::ExtentTokens::Independent)
                && entry.rendered == authored
        })
        .unwrap();
    assert_plain(std::slice::from_ref(field), authored, &field.rendered_ids);
}

fn graded_text(prompt: Vec<u32>, reply: Vec<u32>, token: u32) -> Problem {
    let mut scenario = scenario("en", 3, 2);
    scenario.prompt = list(prompt);
    let mut nodes = scenario.nodes.into_inner();
    let mut choices = nodes[0].options.clone().into_inner();
    choices[0].reply = list(reply);
    choices[1].token = token;
    nodes[0].options = list(choices);
    scenario.nodes = list(nodes);
    problem(
        7,
        Body::Graded(Graded {
            scenarios: list(vec![scenario]),
        }),
    )
}

fn described_text(source: &str, form: prefixes::ChatForm, close_thinking: bool) -> Render<'_> {
    Render::DescribedExtract {
        dialogue: source,
        form,
        close_thinking,
    }
}

#[test]
fn graded_prefix_plain_compares_the_whole_literal() {
    let t = provenance_tokenizer();
    let ids = t.encode(AUTHORED).unwrap();
    let problem = graded_text(ids.clone(), vec![A], B);
    let entries = site_comparisons(problem, Site::GradedPrefix(0, 0), None, None).unwrap();
    assert_plain(&entries, AUTHORED, &ids);
}

#[test]
fn graded_prefix_described_indexes_the_authored_message() {
    let t = provenance_tokenizer();
    let json = serde_json::json!({"messages":[{"role":"user","content":AUTHORED}]}).to_string();
    let (text, ids) = t.render_and_encode_chat_json(json.as_bytes()).unwrap();
    let problem = graded_text(ids.clone(), vec![A], B);
    let entries = site_comparisons(
        problem,
        Site::GradedPrefix(0, 0),
        None,
        Some(described_text(&json, prefixes::ChatForm::Whole, false)),
    )
    .unwrap();
    assert_described(&entries, &text, &ids, AUTHORED);
}

#[test]
fn symbolic_label_plain_compares_the_whole_archive_label() {
    let t = provenance_tokenizer();
    let problem = graded_text(vec![A], vec![B], DECODED_VOCAB_SIZE);
    let entries = site_comparisons(problem, Site::Choice(0, 0, 1), Some(AUTHORED), None).unwrap();
    assert_plain(&entries, AUTHORED, &t.encode(AUTHORED).unwrap());
    assert!(
        entries
            .iter()
            .any(|entry| entry.rendered_ids == [DECODED_VOCAB_SIZE])
    );
}

#[test]
fn symbolic_label_described_replays_the_archived_label_and_keeps_the_option_id() {
    let t = provenance_tokenizer();
    let json = serde_json::json!({"messages":[{"role":"user","content":AUTHORED}]}).to_string();
    let (text, ids) = t.render_and_encode_chat_json(json.as_bytes()).unwrap();
    let site = Site::Choice(0, 0, 1);
    let problem = graded_text(vec![A], vec![B], DECODED_VOCAB_SIZE);
    let embedded = described_text(&json, prefixes::ChatForm::Whole, false);
    let direct = Render::Dialogue {
        bytes: text.len(),
        form: prefixes::ChatForm::Whole,
        close_thinking: false,
    };
    for (archived, render) in [(&*text, embedded), (&*json, direct)] {
        let entries =
            site_comparisons(problem.clone(), site, Some(archived), Some(render)).unwrap();
        assert_described(&entries, &text, &ids, AUTHORED);
        assert!(entries.iter().any(|entry| entry.context.is_some()
            && entry.rendered_ids.last() == Some(&DECODED_VOCAB_SIZE)));
    }
    let mut measured = UNLIMITED;
    let run = |budget: &mut Budget| {
        compare_site(problem.clone(), site, Some(&text), Some(embedded), budget)
    };
    run(&mut measured).unwrap();
    type Meter = fn(&mut Budget) -> &mut usize;
    let meters: [(&str, Meter); 4] = [
        ("suite visits", |b| &mut b.visits),
        ("suite bytes", |b| &mut b.bytes),
        ("suite IDs", |b| &mut b.ids),
        ("suite retained bytes", |b| &mut b.retained),
    ];
    for (resource, meter) in meters {
        let demand = usize::MAX - *meter(&mut measured);
        for allowance in [demand - 1, demand, demand + 1] {
            let mut budget = UNLIMITED;
            *meter(&mut budget) = allowance;
            let result = run(&mut budget);
            if allowance < demand {
                assert!(
                    matches!(result, Err(Failure { cause: Error::Limit(name), .. }) if name == resource)
                );
            } else {
                result.unwrap();
            }
        }
        println!("described label {resource} {demand}: refusal, pass, pass");
    }
    let wrong = site_comparisons(problem, site, Some(AUTHORED), Some(embedded)).unwrap_err();
    assert_eq!(wrong.site, Some(site));
    assert!(matches!(wrong.cause, Error::Invalid(_)));
}

#[test]
fn symbolic_label_has_reviewed_text_on_leaf_and_continuing_edges() {
    let t = provenance_tokenizer();
    let json = serde_json::json!({"messages":[{"role":"system","content":AUTHORED}]}).to_string();
    let (rendered, _) = t.render_and_encode_chat_json(json.as_bytes()).unwrap();
    let symbol = DECODED_VOCAB_SIZE;
    for node in [0, 3] {
        let mut scenario = scenario("en", 1, 4);
        let mut nodes = scenario.nodes.into_inner();
        let mut choices = nodes[node].options.clone().into_inner();
        choices[0].token = symbol;
        nodes[node].options = list(choices);
        scenario.nodes = list(nodes);
        let expected_ids = (0..3).fold(scenario.prompt.as_slice().to_vec(), |mut ids, at| {
            let edge = &scenario.nodes.as_slice()[at].options.as_slice()[0];
            ids.push(edge.token);
            ids.extend_from_slice(edge.reply.as_slice());
            ids
        });
        let problem = problem(
            7,
            Body::Graded(Graded {
                scenarios: list(vec![scenario]),
            }),
        );
        for (label, archived, render) in [
            (AUTHORED, AUTHORED, Render::ChoiceLabel),
            (
                &*rendered,
                &*rendered,
                described_text(&json, prefixes::ChatForm::Whole, false),
            ),
            (
                &*rendered,
                &*json,
                Render::Dialogue {
                    bytes: rendered.len(),
                    form: prefixes::ChatForm::Whole,
                    close_thinking: false,
                },
            ),
        ] {
            let prior = Evidence::from_problem(t, &problem, END_OF_TEXT);
            for corrupt in [false, true] {
                if corrupt && node != 0 {
                    continue;
                }
                let mut evidence = Evidence::default();
                for record in &prior.records {
                    let text = &prior.original[record.range.clone()];
                    let text = if record.site == Site::Choice(0, node, 0) {
                        archived.to_owned()
                    } else {
                        text.replace(
                            "reviewed non-text choice",
                            if corrupt && record.site == Site::GradedPrefix(0, 3) {
                                "different archived option"
                            } else {
                                label
                            },
                        )
                    };
                    evidence.push(record.site, &text, record.stop);
                }
                let fixture = evidence.fixture(problem.clone(), 1);
                let mut rows = fixture.rows();
                rows.iter_mut()
                    .find(|row| row.site == Site::Choice(0, node, 0))
                    .unwrap()
                    .render = render;
                let wire = fixture.problem.encode_to_vec();
                let key = ObjectKey::from_wire(ObjectKind::Problem, &wire);
                let (variants, recipes) = fixture.recipe(key, &rows);
                let mut comparisons = Vec::new();
                let result = prefixes::compare(
                    t,
                    &fixture.archive,
                    &wire,
                    Review {
                        problem: key,
                        variants: &variants,
                        recipes: &recipes,
                    },
                    &mut { UNLIMITED },
                    &mut comparisons,
                );
                if corrupt {
                    assert!(matches!(
                        result,
                        Err(Failure {
                            site: Some(Site::GradedPrefix(0, 3)),
                            cause: Error::Invalid("suite prefix bytes"),
                        })
                    ));
                    continue;
                }
                result.unwrap();
                fixture
                    .with_rows(t, &wire, key, &rows, &mut { UNLIMITED })
                    .unwrap();
                assert!(
                    comparisons
                        .iter()
                        .any(|entry| entry.site == Site::Choice(0, node, 0)
                            && entry.rendered == label
                            && entry.rendered_ids == [symbol])
                );
                let child = comparisons
                    .iter()
                    .find(|entry| entry.child == Some(Site::GradedPrefix(0, 3)))
                    .unwrap();
                assert_eq!(child.rendered_ids, expected_ids);
                if node == 0 {
                    assert!(child.rendered.contains(label));
                }
            }
        }
    }
}

#[test]
fn graded_reply_plain_keeps_literal_markers_and_child_context() {
    let t = provenance_tokenizer();
    let ids = t.encode(AUTHORED).unwrap();
    let problem = graded_text(vec![A], ids.clone(), B);
    let entries = site_comparisons(problem, Site::GradedReply(0, 0, 0), None, None).unwrap();
    assert_plain(&entries, AUTHORED, &ids);
    assert!(
        entries
            .iter()
            .any(|entry| entry.child == Some(Site::GradedPrefix(0, 1))
                && entry.rendered_ids == [&[A, A][..], &ids].concat())
    );
}

#[test]
fn graded_reply_described_replays_whole_scalar_chats_at_depth() {
    let t = provenance_tokenizer();
    let json = serde_json::json!({"messages":[{"role":"user","content":AUTHORED}]}).to_string();
    let (text, ids) = t.render_and_encode_chat_json(json.as_bytes()).unwrap();
    let mut problem = graded_text(vec![A], ids.clone(), B);
    for kind in [7, 9] {
        problem.kind = kind;
        let entries = site_comparisons(
            problem.clone(),
            Site::GradedReply(0, 0, 0),
            None,
            Some(described_text(&json, prefixes::ChatForm::Whole, false)),
        )
        .unwrap();
        assert_described(&entries, &text, &ids, AUTHORED);
        assert!(
            entries
                .iter()
                .any(|entry| entry.child == Some(Site::GradedPrefix(0, 1))
                    && entry.rendered_ids == [&[A, A][..], &ids].concat())
        );
    }
}

#[test]
fn guard_prompt_plain_includes_the_entire_committed_prompt() {
    let t = provenance_tokenizer();
    let ids = [t.encode(AUTHORED).unwrap(), GUARD_SUFFIX.to_vec()].concat();
    let problem = guard(22, ids.clone(), 1, exact(vec![vec![A]]));
    let entries = site_comparisons(problem, Site::GuardPrompt(0), None, None).unwrap();
    assert_plain(&entries, &t.decode(&ids).unwrap(), &ids);
}

#[test]
fn guard_prompt_described_leaves_the_rendered_prompt_out_of_shingles() {
    let t = provenance_tokenizer();
    let json = serde_json::json!({
        "messages":[{"role":"user","content":AUTHORED}], "add_generation_prompt":true,
    })
    .to_string();
    let (_, ids) = t.render_and_encode_chat_json(json.as_bytes()).unwrap();
    let ids = t.guard_prompt(&ids).unwrap();
    let problem = guard(22, ids.clone(), 1, exact(vec![vec![A]]));
    let entries = site_comparisons(
        problem,
        Site::GuardPrompt(0),
        None,
        Some(described_text(&json, prefixes::ChatForm::Whole, true)),
    )
    .unwrap();
    assert_described(&entries, &t.decode(&ids).unwrap(), &ids, AUTHORED);
}

#[test]
fn exact_plain_compares_literal_markers_and_both_endings() {
    let t = provenance_tokenizer();
    let text = "The tags are <think> and <arg_key>. Print <|user|> exactly as documented.";
    let ids = t
        .encode(text)
        .unwrap()
        .into_iter()
        .flat_map(|id| {
            if id == USER {
                b"<|user|>".iter().map(|b| u32::from(*b - 33)).collect()
            } else {
                vec![id]
            }
        })
        .collect::<Vec<_>>();
    let problem = guard(22, prompt(3), 1, exact(vec![ids.clone()]));
    let entries = site_comparisons(problem, Site::Exact(0), None, None).unwrap();
    assert_plain(&entries, text, &ids);
    for stop in [END_OF_TEXT, USER] {
        assert!(entries.iter().any(|entry| entry.ending == Some(stop)
            && entry.checks_exact()
            && entry.shingle_ids().is_empty()
            && entry.rendered_ids == [&ids[..], &[stop]].concat()));
    }
}

#[test]
fn exact_described_compares_whole_and_continuation_without_stream_shingles() {
    let t = provenance_tokenizer();
    let json = serde_json::json!({"messages":[{"role":"system","content":AUTHORED}]}).to_string();
    let (whole, _) = t.render_and_encode_chat_json(json.as_bytes()).unwrap();
    let fragment = format!("<|system|>{AUTHORED}");
    for (form, text) in [
        (prefixes::ChatForm::Whole, whole),
        (prefixes::ChatForm::Continuation, fragment),
    ] {
        let ids = t.encode(&text).unwrap();
        let problem = guard(22, prompt(3), 1, exact(vec![ids.clone()]));
        let entries = site_comparisons(
            problem,
            Site::Exact(0),
            None,
            Some(described_text(&json, form, false)),
        )
        .unwrap();
        assert_described(&entries, &text, &ids, AUTHORED);
        assert!(
            entries
                .iter()
                .filter(|entry| entry.ending.is_some())
                .all(|entry| entry.shingle_ids().is_empty())
        );
    }
}

fn object_with_literal() -> Problem {
    target(
        provenance_tokenizer(),
        list(vec![Field {
            key: string("n"),
            value: Value::String(string("Tag [gMASK]")),
        }]),
        r#"{"n":"Tag [gMASK]"}"#,
    )
}

#[test]
fn object_plain_accepts_a_printable_marker_value() {
    let problem = object_with_literal();
    let entries = site_comparisons(problem, Site::Object, None, None).unwrap();
    let text = r#"{"n":"Tag [gMASK]"}"#;
    assert_plain(
        &entries,
        text,
        &provenance_tokenizer().encode(text).unwrap(),
    );
}

#[test]
fn object_described_is_outside_the_object_grammar() {
    let bad = site_comparisons(
        object_with_literal(),
        Site::Object,
        Some(r#"{"messages":[]}"#),
        Some(Render::Dialogue {
            bytes: 0,
            form: prefixes::ChatForm::Whole,
            close_thinking: false,
        }),
    )
    .unwrap_err();
    assert_eq!(bad.site, Some(Site::Object));
    assert!(matches!(
        bad.cause,
        Error::Invalid("suite dialogue placement")
    ));
}

fn call_with_literal(marker_ids: &[u32]) -> Problem {
    use nacre_text::{KEY_CLOSE, KEY_OPEN, VALUE_CLOSE, VALUE_OPEN};
    let t = provenance_tokenizer();
    let mut problem = tool([1, 1, 1], 3, false);
    edit_tool(&mut problem, |turns| {
        edit_edge(&mut turns[0], 0, |edge| {
            edge.call.args = list(vec![Field {
                key: string("n"),
                value: Value::String(string("[gMASK]")),
            }]);
            edge.reference.output = list(
                [
                    vec![CALL_OPEN],
                    t.encode("C").unwrap(),
                    vec![KEY_OPEN],
                    t.encode("n").unwrap(),
                    vec![KEY_CLOSE, VALUE_OPEN],
                    marker_ids.to_vec(),
                    vec![VALUE_CLOSE, CALL_CLOSE, OBSERVATION],
                ]
                .concat(),
            );
        })
    });
    problem
}

#[test]
fn call_plain_accepts_ordinary_marker_pieces_and_rejects_the_framing_id() {
    let t = provenance_tokenizer();
    let marker: Vec<_> = b"[gMASK]".iter().map(|b| u32::from(*b - 33)).collect();
    let problem = call_with_literal(&marker);
    stage_one(t, &problem).unwrap();
    let entries = site_comparisons(problem, Site::Call(0, 0), None, None).unwrap();
    assert_plain(&entries, "[gMASK]", &marker);
    let bad = call_with_literal(&[nacre_text::GMASK]);
    assert!(stage_one(t, &bad).is_err());
    let bad = site_comparisons(bad, Site::Call(0, 0), None, None).unwrap_err();
    assert_eq!(bad.site, Some(Site::Call(0, 0)));
    assert!(matches!(
        bad.cause,
        Error::Text(nacre_text::Error::Invalid("embedded delimiter"))
    ));
}

#[test]
fn call_described_is_outside_the_call_grammar() {
    let bad = site_comparisons(
        tool([1, 1, 1], 3, false),
        Site::Call(0, 0),
        Some(r#"{"messages":[]}"#),
        Some(Render::Dialogue {
            bytes: 0,
            form: prefixes::ChatForm::Whole,
            close_thinking: false,
        }),
    )
    .unwrap_err();
    assert_eq!(bad.site, Some(Site::Call(0, 0)));
    assert!(matches!(bad.cause, Error::Invalid("suite call render")));
}

fn tool_with_response(payload: &[u32]) -> Problem {
    let mut problem = tool([1, 1, 1], 3, false);
    edit_tool(&mut problem, |turns| {
        edit_edge(&mut turns[0], 0, |edge| {
            edge.reply = list(
                [
                    &[RESPONSE_OPEN][..],
                    payload,
                    &[RESPONSE_CLOSE],
                    &GUARD_SUFFIX,
                ]
                .concat(),
            );
        })
    });
    problem
}

#[test]
fn guard_reply_plain_compares_a_single_payload() {
    let t = provenance_tokenizer();
    let marker: Vec<_> = b"[gMASK]".iter().map(|b| u32::from(*b - 33)).collect();
    let ids = [
        marker,
        t.encode(" is printed beside the cargo manifest for the green freight container.")
            .unwrap(),
    ]
    .concat();
    let problem = tool_with_response(&ids);
    stage_one(t, &problem).unwrap();
    let entries = site_comparisons(problem, Site::GuardReply(0, 0), None, None).unwrap();
    assert_plain(&entries, &t.decode(&ids).unwrap(), &ids);
    assert!(
        entries
            .iter()
            .any(|entry| entry.child == Some(Site::GuardPrompt(1)))
    );
    let bad = tool_with_response(&[nacre_text::GMASK]);
    assert!(stage_one(t, &bad).is_err());
}

#[test]
fn guard_reply_described_indexes_blocks_and_deferred_definitions_separately() {
    let t = provenance_tokenizer();
    let first = "The delivery arrives at nine pm on the second Friday";
    let second = " and the loading crew should check the northeast door.";
    let name = "CheckShipment";
    let definition = r#"{"description": "Review the shipping manifest for all nineteen crates", "name": "CheckShipment"}"#;
    let definitions = format!("<tools>\n{definition}\n</tools>");
    for (payload, json, authored) in [
        (
            format!("{first}{second}"),
            serde_json::json!({
                "messages":[{"role":"tool","content":[first, second]}], "add_generation_prompt":true,
            }),
            vec![first, second],
        ),
        (
            definitions,
            serde_json::json!({
                "messages":[{"role":"tool","content":[{"type":"tool_reference","name":name}]}],
                "tools":[{"name":name,"description":"Review the shipping manifest for all nineteen crates","defer_loading":true}],
                "add_generation_prompt":true,
            }),
            vec![definition],
        ),
    ] {
        let raw = json.to_string();
        let ids = t.encode(&payload).unwrap();
        let problem = tool_with_response(&ids);
        stage_one(t, &problem).unwrap();
        let site = Site::GuardReply(0, 0);
        let entries = site_comparisons(
            problem,
            site,
            None,
            Some(described_text(&raw, prefixes::ChatForm::Continuation, true)),
        )
        .unwrap();
        let full = format!("<tool_response>{payload}</tool_response><|assistant|><think></think>");
        let full_ids = t.encode(&full).unwrap();
        for field in authored {
            assert_described(&entries, &full, &full_ids, field);
        }
        assert!(
            entries
                .iter()
                .all(|entry| entry.rendered != payload || entry.shingle_ids().is_empty())
        );
    }
}
