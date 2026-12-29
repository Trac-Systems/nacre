#[allow(
    dead_code,
    reason = "Other targets exercise the standalone catalog paths"
)]
#[path = "../src/catalog/build.rs"]
mod build;
#[allow(dead_code, reason = "Other targets exercise the standalone importer")]
#[path = "../src/catalog.rs"]
mod catalog;
#[allow(
    dead_code,
    reason = "Other targets exercise historical catalog reviews"
)]
#[path = "../src/catalog/inventory.rs"]
mod inventory;
#[allow(dead_code, reason = "Other targets exercise individual prefix staging")]
#[path = "../src/catalog/prefixes.rs"]
mod prefixes;
#[path = "../src/catalog/records.rs"]
mod records;
#[path = "../src/catalog/report.rs"]
mod report;
#[path = "pilot_search/scratch.rs"]
mod scratch;
use build::{
    CatalogLimits, CatalogRecord, Preimages, ReviewBudget, ReviewError, ReviewInput, SuiteProblem,
};
use inventory::{
    Approval, IndependentReview, InventoryBudget, InventoryInput, InventoryLimits, Lineage,
    OriginEvidence, OriginFinding, Predecessor, ReviewAuthority, ReviewRecord,
    prepare_inventory_review,
};
use nacre_codec::{BoundedBytes, BoundedString, Decode, Encode, Hash, List, SortedSet, VarU64};
use nacre_exam::{
    Action, Blob, Body, Call, Cell, Check, Choice, Document, Entry, Field, Graded, Guard, Node,
    ObjectKey, ObjectKind, Problem, QUOTAS, Reference, Scenario, Shard, Source, State, Target,
    ToolTask, Transition, TurnNode, Value,
    offline::{
        FamilyBudget, FamilyCandidate, FamilyProvenance, FamilyRecord, InventoryEntry,
        InventoryRole,
    },
};
use nacre_host::publish::StorageAllowance;
use nacre_rules::PoolCommitments;
use nacre_text::{END_OF_TEXT, GUARD_SUFFIX, RESPONSE_CLOSE, RESPONSE_OPEN, Tokenizer};
use prefixes::{Render, Site};
use records::{
    Approved, Evidence, EvidenceRef, Limits, OriginRef, Reopened, Replay, Roots, Selection,
    TokenizerBinding,
};
use report::{Observations, Outcome, ReportInput, ReportedCatalog};
use scratch::Scratch;
#[cfg(unix)]
use std::io::Write;
use std::{
    fs,
    path::{Path, PathBuf},
};
use std::{io, ops::Range};

const LIMITS: CatalogLimits = CatalogLimits {
    rows: usize::MAX,
    source_visits: usize::MAX,
    bytes: usize::MAX,
    tokenization_bytes: usize::MAX,
    retained_bytes: usize::MAX,
    output_bytes: usize::MAX,
};

const REVIEW: InventoryBudget = InventoryBudget {
    reconciliation: InventoryLimits {
        rows: usize::MAX,
        content_bytes: usize::MAX,
        evidence_bytes: usize::MAX,
        retained_bytes: usize::MAX,
    },
    catalog: ReviewBudget {
        preparation: LIMITS,
        family: FamilyBudget {
            index_bytes: usize::MAX,
            pair_bytes: usize::MAX,
            workspace_bytes: usize::MAX,
            work: u64::MAX,
        },
    },
    family_disk_bytes: u64::MAX,
    transcript_bytes: u64::MAX,
};

const SPEC: &str = "# Disposable catalog report definition\n";
const PRIVATE: &[u8] = b"private-approval-fixture-9001";

fn list<T, const N: usize>(values: Vec<T>) -> List<T, N> {
    List::new(values).unwrap()
}

fn outcomes() -> [(Hash, Outcome); 3] {
    [
        (label(1), Outcome::Completed),
        (label(2), Outcome::Failed),
        (label(3), Outcome::Discarded),
    ]
}

fn label(index: usize) -> Hash {
    let mut label = [0; 32];
    label[..8].copy_from_slice(&(index as u64).to_be_bytes());
    label
}

fn put(objects: &mut Preimages, kind: ObjectKind, record: &impl Encode) -> Hash {
    let wire = record.encode_to_vec();
    let key = ObjectKey::from_wire(kind, &wire);
    objects.insert(key, wire);
    key.id
}

fn blob(objects: &mut Preimages, data: &[u8]) -> Hash {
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
    index: usize,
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
            corpus: BoundedString::new("B23c disposable input".into()).unwrap(),
            uri: BoundedString::new(format!("urn:nacre:report-test:{index}")).unwrap(),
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
struct SuiteEvidence {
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

    fn recipes(&self, problem: Hash, variant: prefixes::Variant<'_>) -> Vec<u8> {
        let mut wire = prefixes::RECIPE_VERSION.encode_to_vec();
        problem.encode(&mut wire);
        VarU64(1).encode(&mut wire);
        variant.encode(&mut wire);
        for (site, range, stop) in &self.rows {
            let render = if let (Site::GuardPrompt(0), Some(dialogue)) = (site, &self.root_dialogue)
            {
                Render::DescribedExtract {
                    dialogue,
                    form: prefixes::ChatForm::Whole,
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

struct Record {
    index: usize,
    kind: u8,
    sources: [Hash; 1],
    document: Option<Hash>,
    suite: Option<(Problem, SuiteEvidence)>,
}

struct Fixture {
    objects: Preimages,
    records: Vec<Record>,
}

impl Fixture {
    fn new(tokenizer: &Tokenizer) -> Self {
        let mut objects = Preimages::new();
        let mut records = Vec::new();
        for (kind, quota) in QUOTAS.into_iter().enumerate() {
            let kind = kind as u8;
            for _ in 0..quota {
                let index = records.len();
                let (source, document, suite) = if kind < 7 {
                    let ids = distinct_ids(index, if kind == 6 { 2048 } else { 160 });
                    let bytes = tokenizer.decode(&ids).unwrap();
                    assert_eq!(tokenizer.encode(&bytes).unwrap(), ids);
                    let (source, original, rendered) = if index == 0 {
                        let original = format!("{bytes} outside the selected span");
                        let (source, original) =
                            source(&mut objects, index, original.as_bytes(), Some(bytes.len()));
                        (source, original, blob(&mut objects, bytes.as_bytes()))
                    } else {
                        let (source, original) =
                            source(&mut objects, index, bytes.as_bytes(), None);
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
                        source(&mut objects, index, evidence.original.as_bytes(), None);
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

fn catalog_row(record: &Record) -> CatalogRecord<'_> {
    let kind = record.kind;
    CatalogRecord {
        id: label(record.index + 1),
        role: InventoryRole::Proposed,
        provenance: FamilyProvenance::Cleared,
        project: None,
        sources: &record.sources,
        document: record.document,
        candidate: Some(
            record
                .document
                .map_or(FamilyCandidate::Behavior { kind }, |document| {
                    FamilyCandidate::Loss { kind, document }
                }),
        ),
    }
}

const IO: Limits = Limits {
    visits: usize::MAX,
    handles: usize::MAX,
    read: usize::MAX,
    output: usize::MAX,
    retained: usize::MAX,
};
const OPERATOR: &[u8] = b"Private operator selection for the disposable catalog";
const CUSTODIAN: &[u8] = b"Private custodian approval for the disposable catalog";
const RESIDUAL: &[u8] = b"Private residual risks for the disposable catalog";
const AUDIT_BYTES: &[u8] = b"A private audit specimen for the reopen test";

fn private_child(path: &Path, name: &str) -> PathBuf {
    #[cfg(not(windows))]
    {
        let parent = fs::File::open(path).unwrap();
        rustix::fs::mkdirat(&parent, name, rustix::fs::Mode::RWXU).unwrap();
    }
    #[cfg(windows)]
    {
        use nacre_host::windows::files::{Directory, Name};
        Directory::open_private(path)
            .unwrap()
            .create_private_child(&Name::text(name).unwrap())
            .unwrap();
    }
    path.join(name)
}

fn put_file(root: &Path, name: &str, bytes: &[u8]) {
    #[cfg(not(windows))]
    {
        let directory = fs::File::open(root).unwrap();
        let fd = rustix::fs::openat(
            &directory,
            name,
            rustix::fs::OFlags::CREATE | rustix::fs::OFlags::EXCL | rustix::fs::OFlags::WRONLY,
            rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
        )
        .unwrap();
        fs::File::from(fd).write_all(bytes).unwrap();
    }
    #[cfg(windows)]
    {
        use nacre_host::windows::files::{Directory, Name};
        let directory = Directory::open_private(root).unwrap();
        let file = directory.create_file(&Name::text(name).unwrap()).unwrap();
        file.io().write_all_at(0, bytes).unwrap();
    }
}

fn evidence_files(root: &Path) -> Evidence<'static> {
    put_file(root, "operator", OPERATOR);
    put_file(root, "custodian", CUSTODIAN);
    put_file(root, "residual", RESIDUAL);
    put_file(root, "origin", PRIVATE);
    Evidence {
        origins: &[],
        operator: EvidenceRef::new("operator", OPERATOR).unwrap(),
        custodian: EvidenceRef::new("custodian", CUSTODIAN).unwrap(),
        residual: EvidenceRef::new("residual", RESIDUAL).unwrap(),
    }
}

fn origin_ref(role: InventoryRole, member: Hash) -> OriginRef<'static> {
    OriginRef {
        role,
        member,
        finding: OriginFinding::Human,
        evidence: EvidenceRef::new("origin", PRIVATE).unwrap(),
    }
}

fn origin_evidence(origin: &OriginRef<'_>) -> OriginEvidence<'static> {
    OriginEvidence {
        role: origin.role,
        member: origin.member,
        finding: origin.finding,
        record: PRIVATE,
    }
}

fn audit(member: Hash) -> FamilyRecord<'static, Hash> {
    FamilyRecord {
        entry: InventoryEntry {
            id: member,
            role: InventoryRole::Audit,
            original: Some(AUDIT_BYTES),
            rendering: None,
            tokens: None,
        },
        additional_originals: &[],
        source_tokens: &[],
        provenance: FamilyProvenance::Cleared,
        project: None,
        candidate: None,
    }
}

struct ReviewPins {
    revision: Hash,
    manifest: inventory::Manifest,
    authority: ReviewAuthority<'static>,
}

impl ReviewPins {
    fn freeze(input: &InventoryInput<'_>, tokenizer: &Tokenizer) -> Self {
        let lineage = Lineage {
            predecessor: Predecessor::First,
            retained_sources: &[],
        };
        let review = prepare_inventory_review(
            input,
            &lineage,
            tokenizer,
            &mut { REVIEW.reconciliation },
            &mut { LIMITS },
        )
        .unwrap();
        let manifest = *review.manifest();
        let revision = manifest.revision().unwrap();
        let evidence = Self::evidence(revision, manifest.roles[6].unwrap());
        let (operator_reference, custodian_reference) =
            evidence.references(&mut { REVIEW.reconciliation }).unwrap();
        Self {
            revision,
            manifest,
            authority: ReviewAuthority {
                operator: evidence.operator.principal,
                custodian: evidence.custodian.principal,
                operator_reference,
                custodian_reference,
                excluded_roster: evidence.exclusions,
                contributors: &[],
                predecessor: None,
            },
        }
    }

    fn evidence(revision: Hash, exclusions: inventory::Roster) -> IndependentReview<'static> {
        IndependentReview {
            operator: ReviewRecord {
                principal: [41; 32],
                revision,
                record: OPERATOR,
            },
            custodian: ReviewRecord {
                principal: [42; 32],
                revision,
                record: CUSTODIAN,
            },
            exclusions,
            residual_relatedness: RESIDUAL,
        }
    }

    fn approved(&self) -> Approved<'_> {
        Approved {
            revision: self.revision,
            authority: &self.authority,
        }
    }
}

fn object_name(key: ObjectKey) -> String {
    use std::fmt::Write as _;
    let mut name = format!("object-{}-", key.kind as u8);
    for byte in key.id {
        write!(&mut name, "{byte:02x}").unwrap();
    }
    name
}

fn rebuild(
    input: InventoryInput<'_>,
    lineage: &Lineage<'_, '_>,
    approval: Approval<'_>,
    tokenizer: &Tokenizer,
    private: &Path,
    additions: &mut Vec<u8>,
) -> Result<ReportedCatalog, ReviewError> {
    let (built, review) = report::rebuild(
        ReportInput {
            inventory: input,
            lineage,
            approval,
            observations: Observations {
                draws: Some(&outcomes()),
            },
            spec: SPEC,
        },
        tokenizer,
        private,
        REVIEW,
        &mut { LIMITS },
        &mut { LIMITS },
        additions,
    )?;
    drop(review);
    Ok(built)
}

fn replay<'a>(roots: &'a Roots<'a>, approved: &'a Approved<'a>) -> Replay<'a, 'a> {
    Replay {
        roots,
        approved,
        predecessor: Predecessor::First,
        budget: REVIEW,
    }
}

fn in_memory_then_reopen(
    roots: &Roots<'_>,
    objects: &Path,
    evidence: &Evidence<'_>,
    staging: [&Path; 2],
) {
    let (receipt, pins, direct, direct_additions, order, suite_order, last_key) = {
        let tokenizer = Tokenizer::load(roots.tokenizer_dir)
            .expect("validate the three pinned profile 0 files");
        let importer = catalog::Importer::load(roots.tokenizer_dir).unwrap();
        let fixture = Fixture::new(&tokenizer);
        let rows: Vec<_> = fixture.records.iter().rev().map(catalog_row).collect();
        let mut origin_refs: Vec<_> = rows
            .iter()
            .map(|row| origin_ref(row.role, row.id))
            .collect();
        let audit_id = label(9000);
        origin_refs.push(origin_ref(InventoryRole::Audit, audit_id));
        let origins: Vec<_> = origin_refs.iter().map(origin_evidence).collect();
        let first = fixture.records.first().unwrap();
        let form_id = ObjectKey::new(ObjectKind::Document, first.document.unwrap());
        check_form_import(&fixture.objects, &importer, first, form_id);
        let documents = [(
            label(first.index + 1),
            build::FrozenForm {
                document: form_id,
                kind: 0,
            },
        )]
        .into();
        let variants: Vec<_> = fixture
            .records
            .iter()
            .filter(|row| row.document.is_none())
            .map(|row| {
                [prefixes::Variant {
                    id: label(row.index + 1),
                    sources: &row.sources,
                }]
            })
            .collect();
        let archives: Vec<_> = fixture
            .records
            .iter()
            .filter_map(|row| row.suite.as_ref())
            .zip(&variants)
            .map(|((problem, evidence), variant)| {
                let wire = problem.encode_to_vec();
                let key = ObjectKey::from_wire(ObjectKind::Problem, &wire);
                let recipe = evidence.recipes(key.id, variant[0]);
                (key, wire, recipe)
            })
            .collect();
        let suites: Vec<_> = archives
            .iter()
            .zip(&variants)
            .rev()
            .map(|((key, wire, recipe), variants)| SuiteProblem {
                review: prefixes::Review {
                    problem: *key,
                    variants,
                    recipes: recipe,
                },
                wire: wire.clone(),
            })
            .collect();
        let order: Vec<_> = rows.iter().map(|row| row.id).collect();
        let suite_order: Vec<_> = suites.iter().map(|suite| suite.review.problem).collect();
        let input = || ReviewInput {
            preimages: &fixture.objects,
            catalog: &rows,
            other_splits: vec![audit(audit_id)],
            links: &[],
            suites: &suites,
            forms: Some(build::FormReviews {
                importer: &importer,
                documents: &documents,
                approved_generators: &[],
            }),
        };
        for (key, wire) in fixture
            .objects
            .iter()
            .map(|(key, wire)| (*key, wire))
            .chain(archives.iter().map(|(key, wire, _)| (*key, wire)))
        {
            put_file(objects, &object_name(key), wire);
        }
        let pins = ReviewPins::freeze(
            &InventoryInput {
                catalog: input(),
                origins: &origins,
            },
            &tokenizer,
        );
        let approved = pins.approved();
        let independent = ReviewPins::evidence(pins.revision, pins.authority.excluded_roster);
        let d3 = TokenizerBinding::bind(roots.tokenizer_dir, &tokenizer).unwrap();
        let mut additions = Vec::new();
        let direct = rebuild(
            InventoryInput {
                catalog: input(),
                origins: &origins,
            },
            &Lineage {
                predecessor: Predecessor::First,
                retained_sources: &[],
            },
            Approval {
                frozen: &pins.manifest,
                evidence: &independent,
                authority: approved.authority,
            },
            &tokenizer,
            roots.custodian,
            &mut additions,
        )
        .unwrap();
        let selection = Selection {
            manifest: &pins.manifest,
            input: input(),
            retained_sources: &[],
            evidence: Evidence {
                origins: &origin_refs,
                ..*evidence
            },
        };
        let receipt = records::publish(
            &selection,
            d3,
            replay(roots, &approved),
            |key| fs::File::open(objects.join(object_name(key))),
            &mut { IO },
            StorageAllowance::UNLIMITED,
        )
        .unwrap();
        assert_eq!(
            receipt,
            records::receipt(&selection, &approved, d3, usize::MAX).unwrap()
        );
        (
            receipt,
            pins,
            direct,
            additions,
            order,
            suite_order.clone(),
            *suite_order.last().unwrap(),
        )
    };
    // All importer, tokenizer, fixture, preimage and suite handles are gone.
    let approved = pins.approved();
    let mut limits = IO;
    let cold = Reopened::open(roots.generations, receipt, None, &mut limits).unwrap();
    let mut additions = Vec::new();
    cold.replay(
        replay(roots, &approved),
        |key| fs::File::open(objects.join(object_name(key))),
        &mut { IO },
        |input, _, _, _| {
            assert!(
                input
                    .catalog
                    .catalog
                    .iter()
                    .map(|row| row.id)
                    .eq(order.iter().copied())
            );
            assert!(
                input
                    .catalog
                    .suites
                    .iter()
                    .map(|suite| suite.review.problem)
                    .eq(suite_order.iter().copied())
            );
            assert_eq!(
                input.catalog.other_splits[0].entry.original,
                Some(AUDIT_BYTES)
            );
            Ok(())
        },
    )
    .unwrap();
    let cold_build = cold
        .build(
            replay(roots, &approved),
            |key| fs::File::open(objects.join(object_name(key))),
            &mut limits,
            records::Build {
                spec: SPEC,
                observations: Observations {
                    draws: Some(&outcomes()),
                },
                packing: &mut { LIMITS },
                verification: &mut { LIMITS },
            },
            &mut additions,
        )
        .unwrap();
    assert_eq!(direct.built.commitments, cold_build.built.commitments);
    assert_eq!(direct.built.objects, cold_build.built.objects);
    assert_eq!(direct.inventory, cold_build.inventory);
    assert_eq!(direct.document, cold_build.document);
    assert_eq!(direct_additions, additions);
    assert_eq!(cold_build.built.objects.len(), cold_build.inventory.len());
    for (publication, location) in [(&direct, staging[0]), (&cold_build, staging[1])] {
        for private in [PRIVATE, OPERATOR, CUSTODIAN, RESIDUAL, AUDIT_BYTES] {
            assert!(
                !publication
                    .document
                    .as_bytes()
                    .windows(private.len())
                    .any(|window| window == private)
            );
        }
        for (key, wire) in &publication.built.objects {
            for private in [PRIVATE, OPERATOR, CUSTODIAN, RESIDUAL, AUDIT_BYTES] {
                assert!(!wire.windows(private.len()).any(|window| window == private));
            }
            put_file(location, &object_name(*key), wire);
        }
        put_file(location, "report", publication.document.as_bytes());
        let mut bytes = Vec::new();
        for row in &publication.inventory {
            bytes.push(row.key.kind as u8);
            bytes.extend_from_slice(&row.key.id);
            bytes.extend_from_slice(&row.bytes.to_le_bytes());
            bytes.extend_from_slice(&row.parts.to_le_bytes());
        }
        put_file(location, "inventory", &bytes);
        assert_eq!(
            fs::read_dir(location).unwrap().count(),
            publication.inventory.len() + 2
        );
    }
    let mut opened_final = false;
    fs::rename(
        objects.join(object_name(last_key)),
        objects.join("removed-final"),
    )
    .unwrap();
    let error: Result<(), _> = cold.replay(
        replay(roots, &approved),
        |key| {
            if key == last_key {
                opened_final = true;
                return fs::File::open(objects.join(object_name(key))).map_err(|error| {
                    assert_eq!(error.kind(), io::ErrorKind::NotFound);
                    io::Error::new(error.kind(), "missing final typed member")
                });
            }
            fs::File::open(objects.join(object_name(key)))
        },
        &mut { IO },
        |_, _, _, _| panic!("missing member reached build"),
    );
    fails(error, "missing final typed member");
    assert!(opened_final);
}

fn check_form_import(
    objects: &Preimages,
    importer: &catalog::Importer,
    row: &Record,
    key: ObjectKey,
) {
    use catalog::forms::{
        FormBudget, FormInput, FormReview, Part, ReviewedOrigin, ReviewedSource, Rights,
    };
    let source =
        Source::decode_exact(&objects[&ObjectKey::new(ObjectKind::Source, row.sources[0])])
            .unwrap();
    let document = Document::decode_exact(&objects[&key]).unwrap();
    let blob = |id| {
        Blob::decode_exact(&objects[&ObjectKey::new(ObjectKind::Blob, id)])
            .unwrap()
            .data
            .into_inner()
    };
    let original = blob(source.original);
    let notices = blob(source.notices);
    let rendered = blob(document.rendered);
    let imported = importer
        .import_form(
            FormInput {
                kind: 0,
                transform: source.transform.as_str(),
                sources: &[ReviewedSource {
                    corpus: source.corpus.as_str(),
                    uri: source.uri.as_str(),
                    revision: source.revision.as_str(),
                    license: source.license.as_str(),
                    license_uri: source.license_uri.as_str(),
                    license_version: "1.0",
                    attribution: "Test attribution",
                    notices: &notices,
                    original: &original,
                    changes: "Select the initial span",
                    provenance: "Test lineage",
                    clearance: "Test clearance",
                    database_material: false,
                    rights: Some(Rights::ContentOnly {
                        content: "Test content grant",
                    }),
                    origin: Some(ReviewedOrigin::Human),
                }],
                parts: &[Part {
                    source: 0,
                    start: 0,
                    end: rendered.len(),
                    join: "",
                }],
            },
            FormReview {
                document: key,
                rendered: &rendered,
                ids: document.tokens.as_slice(),
                approved_generators: &[],
            },
            &mut FormBudget {
                rows: usize::MAX,
                visits: usize::MAX,
                copied: usize::MAX,
                tokenization: usize::MAX,
                retained: usize::MAX,
                output: usize::MAX,
            },
        )
        .unwrap();
    assert_eq!(imported.document(), key);
    for (key, bytes) in imported.objects() {
        assert_eq!(objects.get(key), Some(bytes));
    }
}

fn fails<T, E: std::fmt::Display>(result: Result<T, E>, message: &str) {
    let error = result
        .err()
        .unwrap_or_else(|| panic!("expected {message}, got success"));
    assert!(
        error.to_string().contains(message),
        "expected {message}, got {error}"
    );
}

impl Scratch {
    fn file(&self, name: &str) -> fs::File {
        fs::OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(self.0.join(name))
            .unwrap()
    }
}

#[test]
fn pilot_inventory_private_reopen() {
    let d3 = PathBuf::from(
        std::env::var_os("NACRE_TEXT_TOKENIZER_DIR")
            .expect("set the profile 0 tokenizer directory"),
    );
    let scratch = Scratch::new();
    let generations = private_child(&scratch.0, "generations");
    let custodian = private_child(&scratch.0, "custodian");
    let objects = private_child(&scratch.0, "objects");
    let first = private_child(&scratch.0, "first-archive");
    let second = private_child(&scratch.0, "second-archive");
    let roots = Roots {
        generations: &generations,
        custodian: &custodian,
        tokenizer_dir: &d3,
    };
    let evidence = evidence_files(&custodian);
    small_rosters(&roots, evidence, &scratch.0);
    typed_claims(&roots, evidence, &scratch.0);
    limits_at_codec_boundaries();
    catalog_count_boundaries();
    in_memory_then_reopen(&roots, &objects, &evidence, [&first, &second]);
}

fn small_rosters(roots: &Roots<'_>, evidence: Evidence<'_>, scratch: &Path) {
    let tokenizer = Tokenizer::load(roots.tokenizer_dir).unwrap();
    let d3 = TokenizerBinding::bind(roots.tokenizer_dir, &tokenizer).unwrap();
    let objects = Preimages::new();
    let audit_origins = [origin_ref(InventoryRole::Audit, label(1))];
    let default_input = || ReviewInput {
        preimages: &objects,
        catalog: &[],
        other_splits: Vec::new(),
        links: &[],
        forms: None,
        suites: &[],
    };
    let empty = InventoryInput {
        catalog: default_input(),
        origins: &[],
    };
    let empty_pins = ReviewPins::freeze(&empty, &tokenizer);
    assert!(
        empty_pins
            .manifest
            .roles
            .iter()
            .all(|role| role.unwrap().count == 0)
    );
    let prior = Selection {
        manifest: &empty_pins.manifest,
        input: default_input(),
        retained_sources: &[],
        evidence,
    };
    let previous = records::publish(
        &prior,
        d3,
        replay(roots, &empty_pins.approved()),
        no_objects,
        &mut { IO },
        StorageAllowance::UNLIMITED,
    )
    .unwrap();
    let empty = Reopened::open(roots.generations, previous, None, &mut { IO }).unwrap();
    empty
        .replay(
            replay(roots, &empty_pins.approved()),
            no_objects,
            &mut { IO },
            |input, _, _, _| {
                assert!(input.catalog.catalog.is_empty());
                assert!(input.catalog.other_splits.is_empty());
                assert!(input.origins.is_empty());
                Ok(())
            },
        )
        .unwrap();
    let mut missing_role = empty_pins.manifest;
    missing_role.roles[6] = None;
    let incomplete = Selection {
        manifest: &missing_role,
        ..prior
    };
    fails(
        records::receipt(&incomplete, &empty_pins.approved(), d3, usize::MAX),
        "missing inventory role roster",
    );

    let input = || ReviewInput {
        other_splits: vec![audit(label(1))],
        ..default_input()
    };
    let origins = audit_origins.map(|origin| origin_evidence(&origin));
    let pins = ReviewPins::freeze(
        &InventoryInput {
            catalog: input(),
            origins: &origins,
        },
        &tokenizer,
    );
    let approved = pins.approved();
    assert_eq!(
        pins.manifest.roles.map(|role| role.unwrap().count),
        [0, 0, 0, 0, 0, 1, 0]
    );
    let selection = Selection {
        manifest: &pins.manifest,
        input: input(),
        retained_sources: &[],
        evidence: Evidence {
            origins: &audit_origins,
            ..evidence
        },
    };
    let next = records::receipt(&selection, &approved, d3, usize::MAX).unwrap();
    assert_ne!(previous, next);
    let open = || Reopened::open(roots.generations, next, Some(previous), &mut { IO }).unwrap();
    assert_eq!(open().receipt, previous);
    let pending = roots
        .generations
        .join(format!("pending-{}", next.directory()));

    let mut writes = 0;
    let mut short = IO;
    let result = records::publish_with(
        &selection,
        d3,
        replay(roots, &approved),
        no_objects,
        &mut short,
        StorageAllowance::UNLIMITED,
        |point| {
            if point != records::Point::Write {
                return Ok(usize::MAX);
            }
            writes += 1;
            Ok(if writes == 1 { 3 } else { 0 })
        },
    );
    fails(result, "failed to write whole buffer");
    assert_eq!(IO.output - short.output, 3);
    assert_eq!(open().receipt, previous);
    assert!(!pending.exists());

    for failure_at in [1, 2] {
        let mut syncs = 0;
        fails(
            records::publish_with(
                &selection,
                d3,
                replay(roots, &approved),
                no_objects,
                &mut { IO },
                StorageAllowance::UNLIMITED,
                |point| {
                    if point == records::Point::FileSync {
                        syncs += 1;
                        if syncs == failure_at {
                            return Err(io::Error::other("injected file sync failure"));
                        }
                    }
                    Ok(usize::MAX)
                },
            ),
            "injected file sync failure",
        );
        assert_eq!(syncs, failure_at);
        assert_eq!(open().receipt, previous);
        assert!(!pending.exists());
    }

    for (point, visible) in [
        (records::Point::BeforePublish, previous),
        (records::Point::AfterPublish, next),
    ] {
        fails(
            records::publish_with(
                &selection,
                d3,
                replay(roots, &approved),
                no_objects,
                &mut { IO },
                StorageAllowance::UNLIMITED,
                |observed| {
                    if point == observed {
                        Err(io::Error::new(
                            io::ErrorKind::Interrupted,
                            "injected publication interruption",
                        ))
                    } else {
                        Ok(usize::MAX)
                    }
                },
            ),
            "injected publication interruption",
        );
        assert_eq!(open().receipt, visible);
        assert_eq!(pending.exists(), point == records::Point::BeforePublish);
    }
    let count = fs::read_dir(roots.generations).unwrap().count();
    assert_eq!(
        records::publish(
            &selection,
            d3,
            replay(roots, &approved),
            no_objects,
            &mut { IO },
            StorageAllowance::UNLIMITED
        )
        .unwrap(),
        next
    );
    assert_eq!(fs::read_dir(roots.generations).unwrap().count(), count);
    assert!(!pending.exists());
    let approved_record = roots.custodian.join("operator");
    let held_record = roots.custodian.join("operator-held");
    fs::rename(&approved_record, &held_record).unwrap();
    fails(
        records::publish(
            &selection,
            d3,
            replay(roots, &approved),
            no_objects,
            &mut { IO },
            StorageAllowance::UNLIMITED,
        ),
        "incomplete catalog review",
    );
    fs::rename(&held_record, &approved_record).unwrap();
    assert_eq!(open().receipt, next);

    let demand = |limits: &mut Limits| -> Result<(), ReviewError> {
        let reopened = Reopened::open(roots.generations, next, None, limits)?;
        reopened.replay(
            replay(roots, &approved),
            no_objects,
            limits,
            |input, _, _, _| {
                assert_eq!(input.catalog.other_splits.len(), 1);
                assert_eq!(
                    input.catalog.other_splits[0].entry.original,
                    Some(AUDIT_BYTES)
                );
                assert_eq!(input.origins[0].record, PRIVATE);
                Ok(())
            },
        )
    };
    let mut remaining = IO;
    demand(&mut remaining).unwrap();
    for (field, name) in [
        (
            (|limits: &mut Limits| &mut limits.visits) as fn(&mut Limits) -> &mut usize,
            "private record visits",
        ),
        (|limits| &mut limits.handles, "private record file handles"),
        (|limits| &mut limits.read, "private record read bytes"),
        (
            |limits| &mut limits.retained,
            "private record retained bytes",
        ),
    ] {
        let required = *field(&mut { IO }) - *field(&mut remaining);
        assert!(required > 0);
        for (supplied, allowed) in [
            (required - 1, false),
            (required, true),
            (required + 1, true),
        ] {
            let mut limits = IO;
            *field(&mut limits) = supplied;
            let result = demand(&mut limits);
            if allowed {
                result.unwrap();
                assert_eq!(*field(&mut limits), supplied - required);
            } else {
                fails(result, name);
            }
        }
        println!("{name} demand: {required}");
    }

    let mut wrong = approved.revision;
    wrong[0] ^= 1;
    let wrong = Approved {
        revision: wrong,
        ..approved
    };
    refused_replay(&open(), roots, &wrong, "private review revision pin");
    let different = private_child(scratch, "different-d3");
    for artifact in nacre_text::ARTIFACTS {
        fs::copy(
            roots.tokenizer_dir.join(artifact.name),
            different.join(artifact.name),
        )
        .unwrap();
    }
    let wrong_root = Roots {
        tokenizer_dir: &different,
        ..*roots
    };
    refused_replay(
        &open(),
        &wrong_root,
        &approved,
        "private tokenizer directory pin",
    );
    let alias = Roots {
        generations: roots.custodian,
        ..*roots
    };
    fails(
        records::publish(
            &selection,
            d3,
            replay(&alias, &approved),
            no_objects,
            &mut { IO },
            StorageAllowance::UNLIMITED,
        ),
        "private storage root alias",
    );

    let raw = fs::read(roots.generations.join(next.directory()).join("records")).unwrap();
    malformed_records(&raw, roots, &approved, scratch);
    publication_allowances(&selection, &approved, d3, roots, scratch);

    let larger = [b'X'; 8192];
    let large_input = || {
        let mut audit = audit(label(1));
        audit.entry.original = Some(&larger);
        ReviewInput {
            other_splits: vec![audit],
            ..default_input()
        }
    };
    let large_pins = ReviewPins::freeze(
        &InventoryInput {
            catalog: large_input(),
            origins: &origins,
        },
        &tokenizer,
    );
    let large_approved = large_pins.approved();
    let large = Selection {
        manifest: &large_pins.manifest,
        input: large_input(),
        ..selection
    };
    let mut limit = Limits {
        output: usize::try_from(next.bytes).unwrap() + 40,
        ..IO
    };
    fails(
        records::publish(
            &large,
            d3,
            replay(roots, &large_approved),
            no_objects,
            &mut limit,
            StorageAllowance::UNLIMITED,
        ),
        "private record output bytes",
    );
    limit.output = usize::try_from(
        records::receipt(&large, &large_approved, d3, usize::MAX)
            .unwrap()
            .bytes,
    )
    .unwrap()
        + 40;
    let receipt = records::receipt(&large, &large_approved, d3, limit.output).unwrap();
    fails(
        records::publish_with(
            &large,
            d3,
            replay(roots, &large_approved),
            no_objects,
            &mut limit,
            StorageAllowance::UNLIMITED,
            |point| {
                if point == records::Point::ParentSync {
                    Err(io::Error::other("injected parent sync failure"))
                } else {
                    Ok(usize::MAX)
                }
            },
        ),
        "injected parent sync failure",
    );
    assert_eq!(limit.output, 0);
    assert_eq!(
        Reopened::open(roots.generations, receipt, Some(next), &mut { IO })
            .unwrap()
            .receipt,
        receipt
    );
    assert_eq!(
        records::publish(
            &large,
            d3,
            replay(roots, &large_approved),
            no_objects,
            &mut { IO },
            StorageAllowance::UNLIMITED
        )
        .unwrap(),
        receipt
    );
    let reopened = Reopened::open(roots.generations, receipt, Some(next), &mut { IO }).unwrap();
    reopened
        .replay(
            replay(roots, &large_approved),
            no_objects,
            &mut { IO },
            |input, _, _, _| {
                assert_eq!(
                    input.catalog.other_splits[0].entry.original,
                    Some(larger.as_slice())
                );
                Ok(())
            },
        )
        .unwrap();
}

fn no_objects(key: ObjectKey) -> io::Result<io::Empty> {
    panic!("unexpected object visit for {key:?}")
}

fn refused_replay(open: &Reopened, roots: &Roots<'_>, approved: &Approved<'_>, reason: &str) {
    let result: Result<(), _> = open.replay(
        replay(roots, approved),
        no_objects,
        &mut { IO },
        |_, _, _, _| panic!("invalid descriptor reached build"),
    );
    fails(result, reason);
}

fn publication_allowances(
    selection: &Selection<'_>,
    approved: &Approved<'_>,
    d3: TokenizerBinding,
    roots: &Roots<'_>,
    scratch: &Path,
) {
    let receipt = records::receipt(selection, approved, d3, usize::MAX).unwrap();
    let required = usize::try_from(receipt.bytes).unwrap() + 40;
    let root = private_child(scratch, "allocation-unit");
    #[cfg(not(windows))]
    let dir = fs::File::open(root).unwrap();
    #[cfg(windows)]
    let dir = nacre_host::windows::files::Directory::open_private(&root).unwrap();
    let unit = nacre_host::publish::allocation_unit(&dir).unwrap().get();
    let budget = StorageAllowance {
        bytes: (receipt.bytes.div_ceil(unit) + 40u64.div_ceil(unit) + 1) * unit,
        entries: 4,
    };
    drop(dir);
    let mut case = 0;
    for what in 0..3 {
        for delta in [-1, 0, 1] {
            case += 1;
            let generation = private_child(scratch, &format!("budget-{case}"));
            let roots = Roots {
                generations: &generation,
                ..*roots
            };
            let mut limits = IO;
            let mut disk = budget;
            let reason = match what {
                0 => {
                    limits.output = required.checked_add_signed(delta).unwrap();
                    "private record output bytes"
                }
                1 => {
                    disk.bytes = disk.bytes.checked_add_signed(delta as i64).unwrap();
                    "private record disk allowance"
                }
                _ => {
                    disk.entries = disk.entries.checked_add_signed(delta as i64).unwrap();
                    "private record disk allowance"
                }
            };
            let result = records::publish(
                selection,
                d3,
                replay(&roots, approved),
                no_objects,
                &mut limits,
                disk,
            );
            if delta < 0 {
                fails(result, reason);
                assert_eq!(fs::read_dir(&generation).unwrap().count(), 0);
            } else {
                assert_eq!(result.unwrap(), receipt);
                if what == 0 {
                    assert_eq!(limits.output, delta as usize);
                }
            }
        }
    }
    println!(
        "private record output demand: {required}; disk demand: {} bytes, {} entries",
        budget.bytes, budget.entries
    );
}

fn forged(root: &Path, wire: &[u8], completion: Option<[u8; 40]>) -> records::Receipt {
    let receipt = records::Receipt {
        digest: *blake3::hash(wire).as_bytes(),
        bytes: wire.len() as u64,
    };
    let generation = private_child(root, &receipt.directory());
    put_file(&generation, "records", wire);
    put_file(
        &generation,
        "complete",
        &completion.unwrap_or_else(|| receipt.completion()),
    );
    receipt
}

fn malformed_records(raw: &[u8], roots: &Roots<'_>, approved: &Approved<'_>, scratch: &Path) {
    const HEADER: usize = 10 + 3 * 32 + 7 * 8;
    let root = private_child(scratch, "malformed");
    let fail = |wire: &[u8], reason| {
        let forged = forged(&root, wire, None);
        let reopened = Reopened::open(&root, forged, None, &mut { IO }).unwrap();
        refused_replay(&reopened, roots, approved, reason);
    };
    let mut wire = raw.to_vec();
    wire.push(0);
    fail(&wire, "trailing private record bytes");
    wire = raw.to_vec();
    wire[8] = 2;
    fail(&wire, "unsupported private record version");
    wire = raw.to_vec();
    wire[HEADER..HEADER + 8].copy_from_slice(&u64::MAX.to_le_bytes());
    fail(&wire, "private record list extent");
    fails(
        records::admitted(usize::MAX, usize::MAX, 2, "private count overflow"),
        "private count overflow",
    );
    assert_eq!(
        records::admitted(usize::MAX, usize::MAX / 2, 2, "private count overflow").unwrap(),
        1
    );
    wire = raw.to_vec();
    wire[10 + 64] ^= 1;
    fail(&wire, "private tokenizer profile pin");
    wire = raw.to_vec();
    wire[HEADER - 8] ^= 1;
    fail(&wire, "private record role count");
    // Only the member name changes. The independently pinned approval still
    // requires the same evidence bytes in the custodian domain.
    let position = raw
        .windows(8)
        .position(|bytes| bytes == b"operator")
        .unwrap();
    for (name, reason) in [
        (b"/outside", "private evidence member name"),
        (b"../other", "private evidence member name"),
        (b"c:\\above", "private evidence member name"),
        (b"Operator", "private evidence member name"),
        (b"no-proof", "No such file"),
    ] {
        wire = raw.to_vec();
        wire[position..position + 8].copy_from_slice(name);
        // Missing-file wording is platform dependent. Use the independent
        // refusal class for the closed reader on Windows.
        fail(
            &wire,
            if cfg!(windows) && reason == "No such file" {
                "incomplete catalog review"
            } else {
                reason
            },
        );
    }
    let evidence_dir = roots.custodian;
    let target = evidence_dir.join("operator");
    let alias = evidence_dir.join("alias-op");
    fs::hard_link(target, alias).unwrap();
    wire = raw.to_vec();
    wire[position..position + 8].copy_from_slice(b"alias-op");
    fail(&wire, "incomplete catalog review");
    fs::remove_file(evidence_dir.join("alias-op")).unwrap();

    wire = raw.to_vec();
    wire.extend_from_slice(b"missing marker");
    let incomplete = records::Receipt {
        digest: *blake3::hash(&wire).as_bytes(),
        bytes: wire.len() as u64,
    };
    let generation = private_child(&root, &incomplete.directory());
    put_file(&generation, "records", &wire);
    let stale = forged(&root, raw, Some([0; 40]));
    assert!(matches!(
        Reopened::open(&root, incomplete, Some(stale), &mut { IO }),
        Err(nacre_exam::Error::Storage(_))
    ));
    fails(
        Reopened::open(&root, stale, Some(stale), &mut { IO }),
        "stale private completion",
    );
    let mut claimed = stale;
    claimed.bytes = u64::MAX;
    fails(
        Reopened::open(&root, claimed, None, &mut { IO }),
        "stale private completion",
    );
}

fn typed_claims(roots: &Roots<'_>, evidence: Evidence<'_>, scratch: &Path) {
    const HEADER: usize = 10 + 3 * 32 + 7 * 8;
    let tokenizer = Tokenizer::load(roots.tokenizer_dir).unwrap();
    let d3 = TokenizerBinding::bind(roots.tokenizer_dir, &tokenizer).unwrap();
    let mut objects = Preimages::new();
    let key = ObjectKey::new(
        ObjectKind::Blob,
        blob(&mut objects, b"A portable typed member."),
    );
    let bytes = &objects[&key];
    let input = || ReviewInput {
        preimages: &objects,
        catalog: &[],
        other_splits: Vec::new(),
        links: &[],
        forms: None,
        suites: &[],
    };
    let pins = ReviewPins::freeze(
        &InventoryInput {
            catalog: input(),
            origins: &[],
        },
        &tokenizer,
    );
    let approved = pins.approved();
    let selection = Selection {
        manifest: &pins.manifest,
        input: input(),
        retained_sources: &[],
        evidence,
    };
    let receipt = records::publish(
        &selection,
        d3,
        replay(roots, &approved),
        |observed| {
            assert_eq!(observed, key);
            Ok(io::Cursor::new(bytes.as_slice()))
        },
        &mut { IO },
        StorageAllowance::UNLIMITED,
    )
    .unwrap();
    let first = HEADER + 8;
    let end = first + 41;
    let raw = fs::read(roots.generations.join(receipt.directory()).join("records")).unwrap();
    let root = private_child(scratch, "typed-claims");
    for (count, has_member) in [(0usize, false), (1, true), (2, true)] {
        let mut wire = raw[..HEADER].to_vec();
        wire.extend_from_slice(&(count as u64).to_le_bytes());
        for _ in 0..count {
            wire.extend_from_slice(&raw[first..end]);
        }
        wire.extend_from_slice(&raw[end..]);
        let receipt = forged(&root, &wire, None);
        let reopened = Reopened::open(&root, receipt, None, &mut { IO }).unwrap();
        let mut visits = 0;
        let result = reopened.replay(
            replay(roots, &approved),
            |observed| {
                assert_eq!(observed, key);
                visits += 1;
                Ok(io::Cursor::new(bytes.as_slice()))
            },
            &mut { IO },
            |input, _, _, _| {
                assert_eq!(input.catalog.preimages, &objects);
                Ok(())
            },
        );
        assert_eq!(visits, usize::from(has_member));
        if has_member {
            result.unwrap();
        } else {
            fails(result, "private reconstructed inventory revision");
        }
    }
    let mut conflict = raw[..end].to_vec();
    conflict[HEADER..first].copy_from_slice(&2u64.to_le_bytes());
    conflict.extend_from_slice(&raw[first..end - 8]);
    conflict.extend_from_slice(&(bytes.len() as u64 + 1).to_le_bytes());
    conflict.extend_from_slice(&raw[end..]);
    let bad = forged(&root, &conflict, None);
    refused_replay(
        &Reopened::open(&root, bad, None, &mut { IO }).unwrap(),
        roots,
        &approved,
        "repeated conflicting private object key",
    );

    for supplied in [
        bytes.len() - 1,
        bytes.len() + 1,
        ObjectKind::Blob.max_bytes() + 1,
    ] {
        let mut wire = raw.clone();
        wire[end - 8..end].copy_from_slice(&(supplied as u64).to_le_bytes());
        let receipt = forged(&root, &wire, None);
        let reopened = Reopened::open(&root, receipt, None, &mut { IO }).unwrap();
        let mut reads = 0;
        let result: Result<(), _> = reopened.replay(
            replay(roots, &approved),
            |observed| {
                assert_eq!(observed, key);
                reads += 1;
                Ok(io::Cursor::new(bytes.as_slice()))
            },
            &mut { IO },
            |_, _, _, _| panic!("wrong object length reached build"),
        );
        match supplied.cmp(&bytes.len()) {
            std::cmp::Ordering::Less => fails(result, "private typed object length"),
            _ if supplied > ObjectKind::Blob.max_bytes() => fails(result, "exceeds"),
            _ => fails(result, "failed to fill whole buffer"),
        }
        assert_eq!(reads, usize::from(supplied <= ObjectKind::Blob.max_bytes()));
    }
    let mut unknown = raw;
    unknown[first] = 255;
    let bad = forged(&root, &unknown, None);
    refused_replay(
        &Reopened::open(&root, bad, None, &mut { IO }).unwrap(),
        roots,
        &approved,
        "unsupported private object kind",
    );
}

fn limits_at_codec_boundaries() {
    use catalog::forms::{blob_wire_len, check_ids, document_wire_len, source_wire_len};
    for kind in [
        ObjectKind::Blob,
        ObjectKind::Source,
        ObjectKind::Document,
        ObjectKind::Problem,
        ObjectKind::Shard,
        ObjectKind::Suites,
        ObjectKind::Pool,
    ] {
        let max = kind.max_bytes();
        for (len, accepted) in [
            (0, false),
            (1, true),
            (max - 1, true),
            (max, true),
            (max + 1, false),
        ] {
            assert_eq!(
                records::object_length(kind, len).is_ok(),
                accepted,
                "{kind:?} length {len}"
            );
        }
    }
    for (field, max) in [128, 2048, 256, 64, 2048, 4096].into_iter().enumerate() {
        for (len, accepted) in [
            (0, false),
            (1, true),
            (2, true),
            (max - 1, true),
            (max, true),
            (max + 1, false),
        ] {
            let mut fields = [1; 6];
            fields[field] = len;
            assert_eq!(
                source_wire_len(fields).is_ok(),
                accepted,
                "source field {field} length {len}"
            );
        }
    }
    for (len, accepted) in [
        (0, false),
        (1, true),
        (2, true),
        (nacre_text::MAX_BYTES - 1, true),
        (nacre_text::MAX_BYTES, true),
        (nacre_text::MAX_BYTES + 1, false),
    ] {
        assert_eq!(
            blob_wire_len(len).is_ok(),
            accepted,
            "Blob data length {len}"
        );
    }
    for (sources, accepted) in [
        (0, false),
        (1, true),
        (2, true),
        (4095, true),
        (4096, true),
        (4097, false),
    ] {
        assert_eq!(document_wire_len(6, sources, 2048).is_ok(), accepted);
    }
    for (kind, min) in [(0, 160), (6, 2048)] {
        for (ids, accepted) in [
            (min - 1, false),
            (min, true),
            (min + 1, true),
            (2_097_151, true),
            (2_097_152, true),
            (2_097_153, false),
        ] {
            assert_eq!(document_wire_len(kind, 1, ids).is_ok(), accepted);
        }
    }
    for (id, accepted) in [(154_879, true), (154_880, false), (154_881, false)] {
        assert_eq!(check_ids(&[id]).is_ok(), accepted);
    }
    for (len, accepted) in [
        (0, false),
        (1, true),
        (2, true),
        (1_048_575, true),
        (1_048_576, true),
        (1_048_577, false),
    ] {
        assert_eq!(report::document_length(len).is_ok(), accepted);
    }
}

fn envelope(counts: &[u32; 25], loss: usize, suite: usize) -> (Vec<u8>, Vec<u8>) {
    let bucket = |kind: usize, raw: &mut Vec<u8>| {
        (kind as u8).encode(raw);
        counts[kind].encode(raw);
        let shards = counts[kind].div_ceil(1024);
        VarU64(u64::from(shards)).encode(raw);
        for shard in 0..shards {
            label(kind * 2048 + shard as usize).encode(raw);
        }
    };
    let mut suites = 2u16.encode_to_vec();
    VarU64(suite as u64).encode(&mut suites);
    for kind in 7..7 + suite {
        bucket(kind.min(24), &mut suites);
    }
    let mut pool = 2u16.encode_to_vec();
    0u8.encode(&mut pool);
    0u16.encode(&mut pool);
    VarU64(loss as u64).encode(&mut pool);
    for kind in 0..loss {
        bucket(kind, &mut pool);
    }
    ObjectKey::from_wire(ObjectKind::Suites, &suites)
        .id
        .encode(&mut pool);
    (pool, suites)
}

fn catalog_count_boundaries() {
    let check = |counts, loss, suite| {
        let (pool, suites) = envelope(&counts, loss, suite);
        PoolCommitments::from_raw(&pool, &suites).is_ok()
    };
    for (kind, quota) in QUOTAS.into_iter().enumerate() {
        for (count, accepted) in [(quota - 1, false), (quota, true), (quota + 1, true)] {
            let mut counts = QUOTAS;
            // Keep the 1544 total slack while checking this individual quota.
            counts[(kind + 1) % counts.len()] += 5;
            counts[kind] = count;
            assert_eq!(check(counts, 7, 18), accepted, "kind {kind} quota {count}");
        }
    }
    for (delta, accepted) in [(-1, false), (0, true), (1, true)] {
        let mut counts = QUOTAS;
        counts[0] = counts[0].checked_add_signed(delta).unwrap();
        assert_eq!(
            counts.iter().sum::<u32>(),
            1544u32.checked_add_signed(delta).unwrap()
        );
        assert_eq!(check(counts, 7, 18), accepted);
    }
    for (loss, suite, accepted) in [
        (6, 18, false),
        (7, 18, true),
        (8, 18, false),
        (7, 17, false),
        (7, 19, false),
    ] {
        assert_eq!(check(QUOTAS, loss, suite), accepted);
    }
    for (count, accepted) in [(1_048_575, true), (1_048_576, true), (1_048_577, false)] {
        let mut counts = QUOTAS;
        counts[0] = count;
        assert_eq!(check(counts, 7, 18), accepted);
    }
    for (shards, accepted) in [(1023, true), (1024, true), (1025, false)] {
        // Use the canonical last partial shard to keep the valid count in range.
        let mut counts = QUOTAS;
        counts[0] = (shards - 1) * 1024 + 1;
        assert_eq!(check(counts, 7, 18), accepted);
        assert_eq!(
            List::<Hash, 1024>::new(vec![[0; 32]; shards as usize]).is_ok(),
            accepted
        );
    }
    for (total, accepted) in [(4_194_303, true), (4_194_304, true), (4_194_305, false)] {
        let mut counts = QUOTAS;
        counts[..3].fill(1_048_576);
        counts[3] += total - counts.iter().sum::<u32>();
        assert_eq!(check(counts, 7, 18), accepted);
    }
    for (count, shards_expected) in [(1023, 1), (1024, 1), (1025, 2)] {
        let mut objects = Preimages::new();
        let entries = (0..count)
            .rev()
            .map(|index| Entry {
                family: label(index),
                problem: label(index + count),
            })
            .collect();
        let bucket = build::shard_bucket(0, entries, &mut objects, &mut { LIMITS }).unwrap();
        assert_eq!(bucket.shards.as_slice().len(), shards_expected);
        let read_shard =
            |id| Shard::decode_exact(&objects[&ObjectKey::new(ObjectKind::Shard, id)]).unwrap();
        let first = read_shard(bucket.shards.as_slice()[0]);
        assert_eq!(first.entries.as_slice().len(), count.min(1024));
        if count >= 1024 {
            assert_eq!(first.encode_to_vec().len(), 65_541);
        }
        if count == 1025 {
            assert_eq!(
                read_shard(bucket.shards.as_slice()[1])
                    .entries
                    .as_slice()
                    .len(),
                1
            );
        }
    }
    for families in [59, 60, 61] {
        assert_eq!(
            report::require_full_context(families).is_ok(),
            families >= 60
        );
    }
    for ids in [
        nacre_text::MAX_TOKENS - 1,
        nacre_text::MAX_TOKENS,
        nacre_text::MAX_TOKENS + 1,
    ] {
        assert_eq!(report::full_context(6, ids), ids >= nacre_text::MAX_TOKENS);
    }
}
