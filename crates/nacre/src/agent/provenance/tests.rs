use serde_json::{Value, json};

use super::*;
use crate::local::agent::{
    BTreeSet, decode,
    policy::{DEFAULT_LIST, Lane},
    scheduler::Outcome,
    tests::{RORO, at, capacity, job},
};

fn encode(text: &str) -> Result<Vec<u32>> {
    Ok(text.bytes().map(u32::from).collect())
}

fn material(text: &str) -> Value {
    json!({ "text": text, "tokens": encode(text).unwrap() })
}

fn candidate(text: &str) -> Candidate {
    serde_json::from_value(json!({
        "review": "owner-review",
        "kind": 0,
        "family": blob_id(text.as_bytes()),
        "sources": [{
            "corpus":"synthetic-fixture", "uri":"https://example.test/record",
            "revision":"immutable-revision", "license":"CC0-1.0", "license_uri":"https://example.test/license",
            "attribution":"Fixture author", "notices":"Fixture notice",
            "changes":"verbatim copy", "transform":"verbatim",
            "original": material(text),
        }],
        "rendered": material(text),
        "branches": [],
        "links": [],
    })).unwrap()
}

fn inventory(candidate: &Candidate, origin: Value) -> Inventory<HistoryIndex> {
    serde_json::from_value(json!({
        "version": 2,
        "scripts": {},
        "reviews": {
            "owner-review": {
                "fingerprint": fingerprint(candidate).unwrap(),
                "rights_evidence": "Fixture rights review",
                "family_evidence": "Fixture family review",
                "audit_evidence": "Fixture audit review",
                "origin_evidence": "Fixture origin review",
                "origin": origin,
            },
        },
        "history": {
            "catalog_revision": ([7u8; 32]), "opening_checkpoint": ([8u8; 32]),
            "active": [], "retired": [], "proposed": [], "openings": [],
            "audit": [], "reserved": [], "excluded": [],
        },
    }))
    .unwrap()
}

fn history(text: &str, family: Hash, links: Vec<Hash>) -> History {
    let stream = || Material {
        text: text.into(),
        tokens: encode(text).unwrap(),
    };
    History {
        original: stream(),
        rendered: stream(),
        family,
        links,
    }
}

fn checkpoint(index: &Inventory<HistoryIndex>) -> HistoryCheckpoint {
    HistoryCheckpoint {
        version: 1,
        catalog_revision: index.history.catalog_revision,
        opening_checkpoint: index.history.opening_checkpoint,
        counts: index.history.coverage(),
        index_digest: index.history.digest().unwrap(),
    }
}

#[cfg(unix)]
pub(in crate::local) fn exam_candidates(
    launcher: &crate::local::launcher::Launcher,
    texts: [&str; 2],
) -> [Hash; 2] {
    use crate::local::{
        agent::{APPROVED_FILE, HISTORY_CHECKPOINT, INVENTORY, hex, tests::put},
        launcher::RootKind,
    };

    let data = launcher.root(RootKind::Data).unwrap();
    let config = launcher.config();
    let tokenizer = nacre_text::Tokenizer::load(launcher.data_path().join("tokenizer")).unwrap();
    put(data, APPROVED_FILE, DEFAULT_LIST);
    crate::local::agent::tests::fixtures(data);
    let mut reviews = BTreeMap::new();
    let ids = texts.map(|text| {
        let mut candidate = candidate(text);
        candidate.review = format!("fixture-{}", hex(&candidate.family));
        let tokens = tokenizer.encode(text).unwrap();
        candidate.rendered.tokens = tokens.clone();
        candidate.sources[0].original.tokens = tokens;
        let id = fingerprint(&candidate).unwrap();
        let mut inventory = inventory(&candidate, json!({"type": "public_human"}));
        let review = inventory.reviews.remove("owner-review").unwrap();
        reviews.insert(candidate.review.clone(), review);
        put(
            config,
            &format!("exam-candidate-{}.json", hex(&id)),
            &serde_json::to_vec(&candidate).unwrap(),
        );
        id
    });
    let mut index = inventory(&candidate(texts[0]), json!({"type": "public_human"}));
    index.reviews = reviews;
    put(config, INVENTORY, &serde_json::to_vec(&index).unwrap());
    put(
        config,
        HISTORY_CHECKPOINT,
        &serde_json::to_vec(&checkpoint(&index)).unwrap(),
    );
    ids
}

fn gate(
    inventory: &Inventory<HistoryIndex>,
    candidate: &Candidate,
    destination: Destination,
    fixtures: BTreeSet<Hash>,
    state: &mut State,
) -> Result<Vec<Report>> {
    let approved = Approved::load(DEFAULT_LIST).unwrap();
    check(
        inventory.verify(&checkpoint(inventory), &encode)?,
        std::slice::from_ref(candidate),
        destination,
        &fixtures,
        &approved,
        state,
        encode,
    )
}

#[test]
fn rejects_excluded_material_in_both_pool_and_post_and_checks_derived_branches() {
    let text = &"a specimen whose future publication requires owner review ".repeat(3);
    let basic = candidate(text);
    let known_good = inventory(&basic, json!({"type": "public_human"}));
    let mut state = State::default();
    for target in [Destination::Pool, Destination::Post] {
        assert!(gate(&known_good, &basic, target, BTreeSet::new(), &mut state).is_ok());
        let excluded = inventory(&basic, json!({"type": "excluded"}));
        assert!(matches!(
            gate(&excluded, &basic, target, BTreeSet::new(), &mut state),
            Err(Error::Contamination)
        ));
        let fixture = BTreeSet::from([normalized_id(text.as_bytes())]);
        assert!(matches!(
            gate(&known_good, &basic, target, fixture, &mut state),
            Err(Error::Contamination)
        ));
    }
    for origin in ["gpt", "claude", "unknown", "mixed", "private"] {
        let wire = format!(r#"{{"type":"{origin}"}}"#);
        assert!(decode::<Origin>(wire.as_bytes()).is_err());
    }
    let mut with_branch = candidate(text);
    let fixture = "private fixture branch";
    with_branch
        .branches
        .push(serde_json::from_value(material(fixture)).unwrap());
    let review = inventory(&with_branch, json!({"type": "public_human"}));
    assert!(matches!(
        gate(
            &review,
            &with_branch,
            Destination::Pool,
            BTreeSet::from([blob_id(fixture.as_bytes())]),
            &mut state
        ),
        Err(Error::Contamination)
    ));
}

#[test]
fn review_binds_rights_source_and_exact_tokens_to_the_candidate() {
    let mut candidate = candidate(&"a human synthetic example ".repeat(7));
    let review = inventory(&candidate, json!({"type":"public_human"}));
    let mut state = State::default();
    candidate.sources[0].revision = "another revision".into();
    assert!(matches!(
        gate(
            &review,
            &candidate,
            Destination::Post,
            BTreeSet::new(),
            &mut state
        ),
        Err(Error::Provenance)
    ));
    candidate.sources[0].license = "Apache-2.0".into();
    let review = inventory(&candidate, json!({"type":"public_human"}));
    assert!(matches!(
        gate(
            &review,
            &candidate,
            Destination::Post,
            BTreeSet::new(),
            &mut state
        ),
        Err(Error::Provenance)
    ));
    candidate.kind = 1;
    candidate.rendered.tokens[0] += 1;
    let review = inventory(&candidate, json!({"type":"public_human"}));
    assert!(matches!(
        gate(
            &review,
            &candidate,
            Destination::Post,
            BTreeSet::new(),
            &mut state
        ),
        Err(Error::Provenance)
    ));
    candidate.rendered.tokens[0] -= 1;
    let mut review = inventory(&candidate, json!({"type":"public_human"}));
    review
        .reviews
        .get_mut("owner-review")
        .unwrap()
        .rights_evidence
        .clear();
    assert!(matches!(
        gate(
            &review,
            &candidate,
            Destination::Post,
            BTreeSet::new(),
            &mut state
        ),
        Err(Error::Provenance)
    ));
}

#[test]
fn exact_normalized_shingle_and_transitive_families_include_retired_and_audit_rows() {
    let text = &"A repeated synthetic specimen for the development exam history. ".repeat(3);
    let mut candidate = candidate(text);
    let mut state = State::default();
    let mut review = inventory(&candidate, json!({"type":"public_human"}));
    let similar = format!("{text} a");
    review
        .history
        .retired
        .push(history(&similar, [1; 32], Vec::new()));
    assert!(matches!(
        gate(
            &review,
            &candidate,
            Destination::Post,
            BTreeSet::new(),
            &mut state
        ),
        Err(Error::Novelty)
    ));

    let related = "short different text";
    let bridge = history(related, [2; 32], vec![blob_id(similar.as_bytes())]);
    review.history.active.push(bridge);
    review
        .history
        .audit
        .push(history("held-out example", [2; 32], Vec::new()));
    candidate.family = [1; 32];
    review.reviews.get_mut("owner-review").unwrap().fingerprint = fingerprint(&candidate).unwrap();
    assert!(matches!(
        gate(
            &review,
            &candidate,
            Destination::Pool,
            BTreeSet::new(),
            &mut state
        ),
        Err(Error::Contamination)
    ));
    review.history.audit.clear();
    assert!(
        gate(
            &review,
            &candidate,
            Destination::Pool,
            BTreeSet::new(),
            &mut state
        )
        .is_ok()
    );

    review.history.retired.clear();
    review
        .history
        .proposed
        .push(history(&text.replace(' ', "\r\n"), [3; 32], Vec::new()));
    assert!(matches!(
        gate(
            &review,
            &candidate,
            Destination::Post,
            BTreeSet::new(),
            &mut state
        ),
        Err(Error::Novelty)
    ));
}

#[test]
fn teacher_publication_uses_exact_finished_receipts_and_public_input_hashes() {
    let text = &"synthetic teacher fixture passage ".repeat(5);
    let candidate = candidate(text);
    let mut state = State::default();
    let mut task = job("teacher-run", RORO, "batch", false);
    let input_records = [
        serde_json::to_string(&task.chat).unwrap(),
        serde_json::to_string(&job("teacher-run", RORO, "batch", true).chat).unwrap(),
    ];
    let inputs = input_records
        .each_ref()
        .map(|input| digest(input.as_bytes()));
    let teacher = |hashes: &[Hash], records: &[String]| {
        inventory(
            &candidate,
            json!({
                "type":"teacher", "run":"teacher-run", "input_hashes": hashes, "inputs": records,
            }),
        )
    };
    let known = teacher(&inputs, &input_records);
    assert!(matches!(
        gate(
            &known,
            &candidate,
            Destination::Post,
            BTreeSet::new(),
            &mut state
        ),
        Err(Error::Provenance)
    ));

    for (step, (input, id)) in inputs.iter().zip(["r1", "r2"]).enumerate() {
        task.step = step;
        let key = state
            .reserve(
                &task,
                Role::Teacher,
                Lane::Rororova,
                &capacity(10, 1, 1),
                10,
                [2; 32],
            )
            .unwrap();
        state
            .finish(
                &task,
                &key,
                Outcome::Completed {
                    id: id.into(),
                    output: Some(blob_id(text.as_bytes())),
                },
                at(10),
                0,
                *input,
            )
            .unwrap();
    }
    assert!(matches!(
        gate(
            &teacher(&[inputs[1], inputs[0]], &input_records),
            &candidate,
            Destination::Post,
            BTreeSet::new(),
            &mut state
        ),
        Err(Error::Provenance)
    ));
    assert!(matches!(
        gate(
            &teacher(&inputs, &[]),
            &candidate,
            Destination::Post,
            BTreeSet::new(),
            &mut state
        ),
        Err(Error::Provenance)
    ));
    assert!(matches!(
        gate(
            &teacher(
                &inputs,
                &[input_records[1].clone(), input_records[0].clone()]
            ),
            &candidate,
            Destination::Post,
            BTreeSet::new(),
            &mut state,
        ),
        Err(Error::Provenance)
    ));
    assert!(matches!(
        gate(
            &known,
            &candidate,
            Destination::Post,
            BTreeSet::from([blob_id(b"synthetic fixture")]),
            &mut state
        ),
        Err(Error::Contamination)
    ));
    let report = gate(
        &known,
        &candidate,
        Destination::Post,
        BTreeSet::new(),
        &mut state,
    )
    .unwrap();
    let teacher = report[0].teacher.as_ref().unwrap();
    assert_eq!(teacher.model, RORO);
    assert_eq!(teacher.request_hashes, [digest(b"r1"), digest(b"r2")]);
    assert_eq!(teacher.input_hashes, inputs);
    assert_eq!(teacher.inputs, input_records);
    assert!(!serde_json::to_string(&report).unwrap().contains("\"r1\""));
}

#[test]
fn private_receipts_never_authorize_public_teacher_material() {
    let mut state = State::default();
    let mut task = job("private-run", RORO, "batch", false);
    task.public_provenance = false;
    let key = state
        .reserve(
            &task,
            Role::Teacher,
            Lane::Rororova,
            &capacity(10, 1, 1),
            10,
            [2; 32],
        )
        .unwrap();
    state
        .finish(
            &task,
            &key,
            Outcome::Completed {
                id: "private-receipt".into(),
                output: Some([3; 32]),
            },
            at(10),
            0,
            [4; 32],
        )
        .unwrap();
    let candidate = candidate(&"private output example ".repeat(8));
    let reviewed = inventory(
        &candidate,
        json!({
            "type": "teacher", "run": "private-run", "input_hashes": ([[4u8; 32]]),
        }),
    );
    assert!(matches!(
        gate(
            &reviewed,
            &candidate,
            Destination::Post,
            BTreeSet::new(),
            &mut state
        ),
        Err(Error::Provenance)
    ));
    assert!(
        !serde_json::to_string(&state)
            .unwrap()
            .contains("private-receipt")
    );
}

#[test]
fn post_gate_enforces_opening_token_and_encoded_source_bounds() {
    for (kind, size, expected) in [
        (0, 159, false),
        (0, 160, true),
        (5, 160, true),
        (6, 2047, false),
        (6, 2048, true),
        (6, 4096, true),
        (6, 4097, false),
    ] {
        let mut post = candidate(&"a".repeat(size));
        post.kind = kind;
        let review = inventory(&post, json!({"type":"public_human"}));
        assert_eq!(
            gate(
                &review,
                &post,
                Destination::Post,
                BTreeSet::new(),
                &mut State::default()
            )
            .is_ok(),
            expected,
            "kind {kind}, token count {size}"
        );
    }
    let mut post = candidate(&"a".repeat(160));
    post.sources[0].uri = format!("https://example.test/{}", "u".repeat(2027));
    post.sources[0].license_uri = format!("https://example.test/{}", "l".repeat(2027));
    let review = inventory(&post, json!({"type":"public_human"}));
    assert!(matches!(
        gate(
            &review,
            &post,
            Destination::Post,
            BTreeSet::new(),
            &mut State::default()
        ),
        Err(Error::Provenance)
    ));
}

#[test]
fn staged_candidates_sharing_historical_ancestry_count_as_one_family() {
    let mut texts = ["x".repeat(160), "y".repeat(160), "z".repeat(160)];
    texts.sort_by_key(|text| blob_id(text.as_bytes()));
    let mut a = candidate(&texts[0]);
    let mut b = candidate(&texts[1]);
    let ancestor = blob_id(texts[2].as_bytes());
    a.links.push(ancestor);
    b.links.push(ancestor);
    b.review = "another-review".into();
    let mut index = inventory(&a, json!({"type":"public_human"}));
    let mut other = inventory(&b, json!({"type":"public_human"}));
    index.reviews.insert(
        b.review.clone(),
        other.reviews.remove("owner-review").unwrap(),
    );
    index
        .history
        .retired
        .push(history(&texts[2], ancestor, Vec::new()));
    let mut batch = [a, b];
    for _ in 0..2 {
        assert!(matches!(
            check(
                index.verify(&checkpoint(&index), &encode).unwrap(),
                &batch,
                Destination::Pool,
                &BTreeSet::new(),
                &Approved::load(DEFAULT_LIST).unwrap(),
                &mut State::default(),
                encode
            ),
            Err(Error::Novelty)
        ));
        batch.reverse();
    }
}

#[test]
fn historical_family_bridge_checks_held_out_shingles() {
    let mut post = candidate(&"x".repeat(160));
    let bridge = "z".repeat(160);
    let ancestor = blob_id(bridge.as_bytes());
    post.links.push(ancestor);
    post.family = post.family.min(ancestor);
    let mut index = inventory(&post, json!({"type":"public_human"}));
    index
        .history
        .retired
        .push(history(&bridge, ancestor, Vec::new()));
    let compare = |index: &Inventory<HistoryIndex>| {
        gate(
            index,
            &post,
            Destination::Pool,
            BTreeSet::new(),
            &mut State::default(),
        )
    };
    assert!(compare(&index).is_ok());
    let held_out = format!("{bridge}q");
    let held_out = history(&held_out, blob_id(held_out.as_bytes()), Vec::new());
    index.history.audit.push(held_out);
    assert!(matches!(compare(&index), Err(Error::Contamination)));
}

#[test]
fn post_check_refuses_retired_history_with_missing_token_evidence() {
    let text = "x".repeat(160);
    let post = candidate(&text);
    let prior = format!("{text}q");
    let mut index = inventory(&post, json!({"type":"public_human"}));
    index
        .history
        .retired
        .push(history(&prior, blob_id(prior.as_bytes()), Vec::new()));
    let compare = |index: &Inventory<HistoryIndex>| {
        gate(
            index,
            &post,
            Destination::Post,
            BTreeSet::new(),
            &mut State::default(),
        )
    };
    assert!(matches!(compare(&index), Err(Error::Novelty)));
    index.history.retired[0].original.tokens.clear();
    assert!(matches!(compare(&index), Err(Error::Provenance)));
}

#[test]
fn catalog_pin_checks_revision_openings_partitions_and_stream_content() {
    let post = candidate(&"a".repeat(160));
    let mut index = inventory(&post, json!({"type":"public_human"}));
    let empty = checkpoint(&index);
    assert!(index.verify(&empty, &encode).is_ok());

    index
        .history
        .openings
        .push(history("previous opening", [1; 32], Vec::new()));
    assert!(matches!(
        index.verify(&empty, &encode),
        Err(Error::Provenance)
    ));
    let expected = checkpoint(&index);
    index.history.catalog_revision = [9; 32];
    assert!(matches!(
        index.verify(&expected, &encode),
        Err(Error::Provenance)
    ));
    index.history.catalog_revision = expected.catalog_revision;
    index.history.opening_checkpoint = [9; 32];
    assert!(matches!(
        index.verify(&expected, &encode),
        Err(Error::Provenance)
    ));
    index.history.opening_checkpoint = expected.opening_checkpoint;
    index.history.openings[0].rendered.text = "different stream".into();
    assert!(matches!(
        index.verify(&expected, &encode),
        Err(Error::Provenance)
    ));
    assert!(matches!(
        index.verify(&checkpoint(&index), &encode),
        Err(Error::Provenance)
    ));
}

#[test]
fn fixture_check_covers_published_source_notices_attribution_and_changes() {
    let fixture = "development-only reference text";
    for field in ["notices", "attribution", "changes"] {
        let mut post = candidate(&"a".repeat(160));
        match field {
            "notices" => post.sources[0].notices = fixture.into(),
            "attribution" => post.sources[0].attribution = fixture.into(),
            _ => post.sources[0].changes = fixture.into(),
        }
        let index = inventory(&post, json!({"type":"public_human"}));
        assert!(
            matches!(
                gate(
                    &index,
                    &post,
                    Destination::Post,
                    BTreeSet::from([blob_id(fixture.as_bytes())]),
                    &mut State::default()
                ),
                Err(Error::Contamination)
            ),
            "{field}"
        );
    }
}

#[test]
fn pool_gate_requires_unique_sources_and_behavior_branch_material() {
    for case in ["repeated source", "missing branch"] {
        let mut item = candidate(&"a".repeat(160));
        if case == "repeated source" {
            let duplicate =
                serde_json::from_value(serde_json::to_value(&item.sources[0]).unwrap()).unwrap();
            item.sources.push(duplicate);
        } else {
            item.kind = 7;
        }
        let index = inventory(&item, json!({"type":"public_human"}));
        assert!(
            matches!(
                gate(
                    &index,
                    &item,
                    Destination::Pool,
                    BTreeSet::new(),
                    &mut State::default()
                ),
                Err(Error::Provenance)
            ),
            "{case}"
        );
    }
}

#[test]
fn publication_handoff_requires_the_owner_checkpoint_even_for_empty_history() {
    use crate::local::agent::tests::TestTree;
    use crate::local::agent::{
        APPROVED_FILE, HISTORY_CHECKPOINT, INVENTORY, Scheduler, check_publication,
        tests::{fixtures, put},
    };

    let tree = TestTree::new();
    let data = tree.root();
    let config = data.create_dir("config").unwrap();
    put(&data, APPROVED_FILE, DEFAULT_LIST);
    fixtures(&data);
    let candidate = candidate(&"a".repeat(160));
    let index = inventory(&candidate, json!({"type":"public_human"}));
    put(&config, INVENTORY, &serde_json::to_vec(&index).unwrap());
    let publish = || {
        check_publication(
            &data,
            Scheduler(&config),
            std::slice::from_ref(&candidate),
            Destination::Post,
            encode,
        )
    };
    assert_eq!(publish(), Err(Error::Provenance));

    let expected = checkpoint(&index);
    put(
        &config,
        HISTORY_CHECKPOINT,
        &serde_json::to_vec(&expected).unwrap(),
    );
    let report: Value = serde_json::from_str(&publish().unwrap()).unwrap();
    assert_eq!(
        report[0]["catalog_revision"],
        json!(expected.catalog_revision)
    );
    assert_eq!(
        report[0]["opening_checkpoint"],
        json!(expected.opening_checkpoint)
    );
}

struct PublicationTree {
    data: crate::local::roots::Root,
    config: crate::local::roots::Root,
    // Windows fixture removal needs both directory handles closed first.
    tree: crate::local::agent::tests::TestTree,
}

#[cfg(windows)]
#[test]
fn win_publication_fixture_releases_root_handles_before_removal() {
    let work = PublicationTree::new();
    let path = work.tree.0.clone();
    drop(work);
    assert!(!path.try_exists().unwrap());
}

impl PublicationTree {
    fn new() -> Self {
        use crate::local::{
            agent::tests::TestTree,
            agent::{
                APPROVED_FILE,
                tests::{fixtures, put},
            },
        };
        let tree = TestTree::new();
        let data = tree.root();
        let config = data.create_dir("config").unwrap();
        put(&data, APPROVED_FILE, DEFAULT_LIST);
        fixtures(&data);
        Self { data, config, tree }
    }

    fn publish(&self, candidate: &Candidate, destination: Destination) -> Result<String> {
        use crate::local::agent::{Scheduler, check_publication};
        check_publication(
            &self.data,
            Scheduler(&self.config),
            std::slice::from_ref(candidate),
            destination,
            encode,
        )
    }

    fn pack(&self, index: &Inventory<HistoryIndex>) -> Value {
        use crate::local::agent::{HISTORY_CHECKPOINT, INVENTORY, tests::put};
        let source = self.config.create_dir("agent-history-input").unwrap();
        let history = &index.history;
        for (partition, rows) in [
            ("active", &history.active),
            ("retired", &history.retired),
            ("proposed", &history.proposed),
            ("openings", &history.openings),
            ("audit", &history.audit),
            ("reserved", &history.reserved),
            ("excluded", &history.excluded),
        ] {
            let name = format!("{partition}.jsonl");
            let mut file = std::io::BufWriter::new(source.create_private(&name).unwrap());
            for row in rows {
                serde_json::to_writer(&mut file, row).unwrap();
                file.write_all(b"\n").unwrap();
            }
            file.flush().unwrap();
        }
        let packed: Value = decode(
            pack_history(
                &self.config,
                serde_json::from_value(json!({
                    "catalog_revision": history.catalog_revision,
                    "opening_checkpoint": history.opening_checkpoint,
                }))
                .unwrap(),
            )
            .unwrap()
            .as_bytes(),
        )
        .unwrap();
        let document = json!({
            "version": 3,
            "scripts": index._scripts,
            "reviews": index.reviews,
            "history": packed["history"],
        });
        put(
            &self.config,
            INVENTORY,
            &serde_json::to_vec(&document).unwrap(),
        );
        put(
            &self.config,
            HISTORY_CHECKPOINT,
            &serde_json::to_vec(&packed["checkpoint"]).unwrap(),
        );
        packed
    }

    fn pages_dir(&self) -> std::path::PathBuf {
        self.tree.0.join("config").join(pages::DIRECTORY)
    }
}

#[test]
fn paged_inventory_over_one_message_compares_and_refuses_missing_or_damaged_pages() {
    let publication = PublicationTree::new();
    let fresh = candidate(&"a".repeat(160));
    let repeated = candidate(&"b".repeat(160));
    let mut index = inventory(&fresh, json!({"type":"public_human"}));
    let mut duplicate_review = inventory(&repeated, json!({"type":"public_human"})).reviews;
    let mut repeated = repeated;
    repeated.review = "duplicate".into();
    let mut review = duplicate_review.remove("owner-review").unwrap();
    review.fingerprint = fingerprint(&repeated).unwrap();
    index.reviews.insert(repeated.review.clone(), review);
    index
        .history
        .active
        .push(history(&repeated.rendered.text, [1; 32], Vec::new()));
    for i in 0..34 {
        let text = format!("{}-{i}", "x".repeat(54_000));
        index
            .history
            .active
            .push(history(&text, [2; 32], Vec::new()));
    }
    let packed = publication.pack(&index);
    let total: u64 = std::fs::read_dir(publication.pages_dir())
        .unwrap()
        .map(|entry| entry.unwrap().metadata().unwrap().len())
        .sum();
    assert!(total > crate::local::agent::MAX_BYTES, "{total}");
    assert!(std::fs::read_dir(publication.pages_dir()).unwrap().count() > 2);
    pages::take_page_counts();
    assert!(publication.publish(&fresh, Destination::Pool).is_ok());
    assert_eq!(pages::take_page_counts(), (0, 1));
    assert_eq!(
        publication.publish(&repeated, Destination::Pool),
        Err(Error::Novelty)
    );
    assert_eq!(pages::take_page_counts(), (0, 1));

    let address: Hash =
        serde_json::from_value(packed["history"]["index"]["active"]["head"].clone()).unwrap();
    let head = publication
        .pages_dir()
        .join(crate::local::agent::hex(&address));
    let page: Value = decode(&std::fs::read(head).unwrap()).unwrap();
    let next: Hash = serde_json::from_value(page["next"].clone()).unwrap();
    let interior = publication
        .pages_dir()
        .join(crate::local::agent::hex(&next));
    let mut bytes = std::fs::read(&interior).unwrap();
    // A valid JSON page with changed stored bytes must still fail its address.
    bytes.push(b' ');
    std::fs::write(&interior, &bytes).unwrap();
    assert_eq!(
        publication.publish(&fresh, Destination::Pool),
        Err(Error::Provenance)
    );
    std::fs::remove_file(interior).unwrap();
    assert_eq!(
        publication.publish(&fresh, Destination::Pool),
        Err(Error::Provenance)
    );
}

#[test]
fn paged_inventory_follows_a_near_copy_across_page_boundaries() {
    let fresh = candidate(&"a".repeat(160));
    let mut index = inventory(&fresh, json!({"type":"public_human"}));
    let left = "historical material in the same edition ".repeat(5);
    let right = format!("{left}with a short addition");
    let left_id = blob_id(left.as_bytes());
    let right_id = blob_id(right.as_bytes());
    index
        .history
        .active
        .push(history(&left, left_id, vec![fresh.family]));
    for i in 0..31 {
        index
            .history
            .active
            .push(history(&format!("filler record {i}"), [9; 32], Vec::new()));
    }
    index
        .history
        .active
        .push(history(&right, right_id, Vec::new()));
    index.history.audit.push(history(
        "independent held-out stream",
        [8; 32],
        vec![right_id],
    ));
    let publication = PublicationTree::new();
    let packed = publication.pack(&index);
    assert_eq!(packed["history"]["index"]["active"]["count"], 33);
    assert!(matches!(
        gate(
            &index,
            &fresh,
            Destination::Pool,
            BTreeSet::new(),
            &mut State::default()
        ),
        Err(Error::Contamination)
    ));
    pages::take_page_counts();
    assert_eq!(
        publication.publish(&fresh, Destination::Pool),
        Err(Error::Contamination)
    );
    assert_eq!(pages::take_page_counts(), (0, 1));
}

#[test]
fn paged_inventory_distinguishes_verified_empty_from_incomplete() {
    use crate::local::agent::{HISTORY_CHECKPOINT, INVENTORY};
    let publication = PublicationTree::new();
    let fresh = candidate(&"a".repeat(160));
    let index = inventory(&fresh, json!({"type":"public_human"}));
    publication.pack(&index);
    assert!(publication.publish(&fresh, Destination::Post).is_ok());
    let root = publication.tree.0.join("config");
    let path = root.join(INVENTORY);
    let mut document: Value = decode(&std::fs::read(&path).unwrap()).unwrap();
    document["history"]["index"]["retired"]["count"] = json!(1);
    std::fs::write(&path, serde_json::to_vec(&document).unwrap()).unwrap();
    assert_eq!(
        publication.publish(&fresh, Destination::Post),
        Err(Error::Provenance)
    );
    let pin = root.join(HISTORY_CHECKPOINT);
    std::fs::remove_file(pin).unwrap();
    assert_eq!(
        publication.publish(&fresh, Destination::Post),
        Err(Error::Provenance)
    );
}

#[test]
fn legacy_inventory_over_one_message_still_uses_its_owner_checkpoint() {
    use crate::local::agent::tests::TestTree;
    use crate::local::agent::{
        APPROVED_FILE, HISTORY_CHECKPOINT, INVENTORY, MAX_BYTES, Scheduler, check_publication,
        tests::{fixtures, put},
    };

    let tree = TestTree::new();
    let data = tree.root();
    let config = data.create_dir("config").unwrap();
    put(&data, APPROVED_FILE, DEFAULT_LIST);
    fixtures(&data);
    let fresh = candidate(&"a".repeat(160));
    let index = inventory(&fresh, json!({"type":"public_human"}));
    let mut document = serde_json::to_vec(&index).unwrap();
    document.resize(MAX_BYTES as usize + 1, b' ');
    put(&config, INVENTORY, &document);
    put(
        &config,
        HISTORY_CHECKPOINT,
        &serde_json::to_vec(&checkpoint(&index)).unwrap(),
    );
    let result = check_publication(
        &data,
        Scheduler(&config),
        std::slice::from_ref(&fresh),
        Destination::Post,
        encode,
    );
    assert!(result.is_ok(), "{result:?}");
}

#[test]
fn inventories_retain_only_reviews_and_scripts_for_the_batch() {
    use crate::local::agent::{HISTORY_CHECKPOINT, INVENTORY, tests::put};
    let post = candidate(&"a".repeat(160));
    let mut doc = inventory(&post, json!({"type":"public_human"}));
    let sample = serde_json::to_vec(&doc.reviews["owner-review"]).unwrap();
    doc._scripts.insert("run".into(), "builder".into());
    for n in 0..2048 {
        doc.reviews.insert(
            format!("unused{n}"),
            serde_json::from_slice(&sample).unwrap(),
        );
        doc._scripts
            .insert(format!("unused{n}"), "different-builder".into());
    }
    let tree = PublicationTree::new();
    tree.pack(&doc);
    let pin = read_inventory(&tree.config, HISTORY_CHECKPOINT).unwrap();
    let keys = BTreeSet::from(["owner-review"]);
    pages::take_page_counts();
    let paged = read_paged(
        crate::local::private::open(&tree.config, INVENTORY).unwrap(),
        &keys,
    )
    .unwrap();
    assert_eq!(paged.reviews.len(), 1);
    assert!(paged._scripts.is_empty());
    assert_eq!(
        paged
            .verify_paged(&tree.config, &pin, &encode)
            .unwrap()
            .reviews
            .len(),
        1
    );
    assert_eq!(pages::take_page_counts(), (0, 0));
    assert!(tree.publish(&post, Destination::Post).is_ok());

    put(
        &tree.config,
        "legacy.json",
        &serde_json::to_vec(&doc).unwrap(),
    );
    let old = LegacyInventory::read(
        &tree.config,
        crate::local::private::open(&tree.config, "legacy.json").unwrap(),
        &keys,
    )
    .unwrap();
    assert_eq!(
        old.verify(&tree.config, &checkpoint(&doc), &encode)
            .unwrap()
            .reviews
            .len(),
        1
    );
    assert_eq!(
        script_builder(&tree.config, "legacy.json", "run").unwrap(),
        "builder"
    );
}

#[test]
fn large_connected_family_skips_unrelated_reached_row_decodes() {
    let mut draft = candidate(&"x".repeat(160));
    let anchor = [0; 32];
    draft.links.push(anchor);
    draft.family = anchor;
    let mut doc = inventory(&draft, json!({"type":"public_human"}));
    // Packing reverses page order. Use full pages so reached rows precede
    // unrelated rows on disk and the old spool would rewind for each query.
    const MEMBERS: usize = 512;
    let unrelated =
        std::env::var("NACRE_TEST_UNRELATED_HISTORY").map_or(512, |count| count.parse().unwrap());
    let long =
        std::env::var("NACRE_TEST_LONG_HISTORY").map_or(0, |count| count.parse::<usize>().unwrap());
    assert!(long <= unrelated);
    let tail = "z".repeat(2048 - "other 000000".len());
    for n in 0..unrelated {
        let suffix = if n < long { tail.as_str() } else { "" };
        let text = format!("other {n:06}{suffix}");
        doc.history
            .active
            .push(history(&text, blob_id(text.as_bytes()), Vec::new()));
    }
    for n in 0..MEMBERS {
        doc.history
            .active
            .push(history(&format!("member {n:06}"), anchor, Vec::new()));
    }
    let work = PublicationTree::new();
    work.pack(&doc);
    pages::REACHED_DECODES.set(0);
    pages::take_page_counts();
    let start = std::time::Instant::now();
    let result = work.publish(&draft, Destination::Pool);
    assert!(result.is_ok(), "{result:?}");
    let decodes = pages::REACHED_DECODES.replace(0);
    let held = pages::take_page_counts();
    assert_eq!(held, (0, 1));
    eprintln!(
        "{MEMBERS} reached, {unrelated} unrelated ({long} long), {decodes} reached-row decodes in {:?}",
        start.elapsed()
    );
    assert_eq!(decodes, 0);
}

#[test]
fn publication_comparison_can_run_while_scheduler_is_unlocked() {
    use crate::local::agent::{Scheduler, check_publication};
    let post = candidate(&"x".repeat(160));
    let work = PublicationTree::new();
    work.pack(&inventory(&post, json!({"type":"public_human"})));
    let scheduler = Scheduler(&work.config);
    scheduler.update(|_| Ok(())).unwrap();
    let lock_name = "openmayhem-scheduler-v1.lock";
    #[cfg(unix)]
    let lock = work.config.open_read(lock_name).unwrap();
    let checked = std::cell::Cell::new(false);
    check_publication(&work.data, scheduler, &[post], Destination::Post, |text| {
        const EXPECT_FREE: &str = "publication comparisons must leave the scheduler lock free";
        #[cfg(unix)]
        {
            lock.try_lock().expect(EXPECT_FREE);
            lock.unlock().unwrap();
        }
        #[cfg(windows)]
        {
            use nacre_host::windows::{
                files::Name,
                lease::{Lease, Mode},
            };
            let directory = work.config.private_directory().unwrap();
            let name = Name::text(lock_name).unwrap();
            let _lease = Lease::try_acquire(&directory, &name, Mode::Exclusive)
                .expect("open the scheduler lease")
                .expect(EXPECT_FREE);
        }
        checked.set(true);
        encode(text)
    })
    .unwrap();
    assert!(checked.get());
}

#[test]
fn paged_root_and_rows_are_independently_verified() {
    use crate::local::agent::{HISTORY_CHECKPOINT, INVENTORY, hex};
    use crate::local::private;
    let c = candidate(&"a".repeat(160));
    let mut doc = inventory(&c, json!({"type":"public_human"}));
    for n in 0..64 {
        doc.history
            .active
            .push(history(&format!("filler {n}"), [5; 32], vec![]));
    }
    let tree = PublicationTree::new();
    let pack = tree.pack(&doc);
    let dir = tree.config.open_dir(pages::DIRECTORY).unwrap();
    let root0 = pack["history"].clone();
    let pin0 = pack["checkpoint"].clone();
    let run = |root: &Value, pin: &Value| {
        let v = json!({"version":3,"history":root,"reviews":doc.reviews,"scripts":{}});
        private::replace(&tree.config, INVENTORY, &serde_json::to_vec(&v).unwrap()).unwrap();
        private::replace(
            &tree.config,
            HISTORY_CHECKPOINT,
            &serde_json::to_vec(pin).unwrap(),
        )
        .unwrap();
        tree.publish(&c, Destination::Post).map(|_| ())
    };
    let update = |root: &mut Value, pin: &mut Value| {
        let typed: HistoryRoot = serde_json::from_value(root.clone()).unwrap();
        let data = serde_json::to_string(&typed).unwrap();
        let idx = data
            .split_once("\"index\":")
            .unwrap()
            .1
            .rsplit_once(",\"index_digest\":")
            .unwrap()
            .0;
        root["index_digest"] = json!(digest(idx.as_bytes()));
        let typed: HistoryRoot = serde_json::from_value(root.clone()).unwrap();
        pin["index_digest"] = json!(digest(&serde_json::to_vec(&typed).unwrap()));
    };
    let mut root = root0.clone();
    let mut pin = pin0.clone();
    update(&mut root, &mut pin);
    assert_eq!(pin, pin0);
    assert_eq!(root, root0);
    assert_eq!(run(&root, &pin), Ok(()));
    for name in ["catalog_revision", "opening_checkpoint", "index_digest"] {
        let mut p = pin.clone();
        p[name] = json!(([19; 32]));
        assert_eq!(run(&root, &p), Err(Error::Provenance));
    }
    let mut p = pin.clone();
    p["counts"]["retired"] = json!(1);
    assert_eq!(run(&root, &p), Err(Error::Provenance));
    let mut r = root.clone();
    r["index_digest"] = json!(([33; 32]));
    let typed: HistoryRoot = serde_json::from_value(r.clone()).unwrap();
    let mut p = pin.clone();
    p["index_digest"] = json!(digest(&serde_json::to_vec(&typed).unwrap()));
    assert_eq!(run(&r, &p), Err(Error::Provenance));
    for count in [0u64, 31, 32, 63, 65] {
        let mut r = root.clone();
        let mut p = pin.clone();
        r["index"]["active"]["count"] = json!(count);
        p["counts"]["active"] = json!(count);
        update(&mut r, &mut p);
        assert_eq!(run(&r, &p), Err(Error::Provenance));
    }
    let mut r = root.clone();
    r["index"].as_object_mut().unwrap().remove("excluded");
    assert_eq!(run(&r, &pin), Err(Error::Provenance));
    let head: Hash = serde_json::from_value(root["index"]["active"]["head"].clone()).unwrap();
    let first: Value = read_inventory(&dir, &hex(&head)).unwrap();
    let tail: Hash = serde_json::from_value(first["next"].clone()).unwrap();
    let last: Value = read_inventory(&dir, &hex(&tail)).unwrap();
    let write = |page: Value| {
        let bytes = serde_json::to_vec(&page).unwrap();
        let address = digest(&bytes);
        private::replace(&dir, &hex(&address), &bytes).unwrap();
        address
    };
    let a = write(json!({"rows":first["rows"],"next":null}));
    let b = write(json!({"rows":last["rows"],"next":a}));
    assert_eq!(run(&root, &pin), Ok(())); // other pages in the directory are not members
    let mut r = root.clone();
    r["index"]["active"]["head"] = json!(b);
    let mut p = pin.clone();
    update(&mut r, &mut p);
    assert_eq!(run(&r, &pin), Err(Error::Provenance)); // same rows and counts, reversed order, old checkpoint
    assert_eq!(run(&r, &p), Ok(()));
    for which in ["original", "rendered"] {
        let mut page = first.clone();
        page["rows"][0][which]["tokens"] = json!([]);
        r["index"]["active"]["head"] = json!(write(page));
        update(&mut r, &mut p);
        assert_eq!(run(&r, &p), Err(Error::Provenance));
    }
}

#[test]
fn normalized_only_matches_in_each_history_partition() {
    let post = candidate(&"a b ".repeat(48));
    let variant = post.rendered.text.replace(' ', "\r\n\t");
    let mut row = history("no direct overlap", [8; 32], Vec::new());
    row.rendered = history(&variant, [8; 32], Vec::new()).rendered;
    assert_ne!(row.rendered.original_id(), post.rendered.original_id());
    assert_ne!(row.rendered.tokens, post.rendered.tokens);
    assert!(!row.rendered.record().similar(&post.rendered.record()));

    for partition in 0..7 {
        let mut doc = inventory(&post, json!({"type":"public_human"}));
        let h = &mut doc.history;
        let partitions = [
            &mut h.active,
            &mut h.retired,
            &mut h.proposed,
            &mut h.openings,
            &mut h.audit,
            &mut h.reserved,
            &mut h.excluded,
        ];
        partitions
            .into_iter()
            .nth(partition)
            .unwrap()
            .push(row.clone());
        let work = PublicationTree::new();
        work.pack(&doc);
        let expected = if partition < 4 {
            Error::Novelty
        } else {
            Error::Contamination
        };
        assert_eq!(work.publish(&post, Destination::Pool), Err(expected));
    }
}
#[cfg(unix)]
#[test]
fn rev_c97c_checkpoint_switch() {
    use crate::local::{
        agent::{HISTORY_CHECKPOINT, INVENTORY, Scheduler, check_publication},
        private,
    };

    let draft = candidate(&"x".repeat(160));
    for which in [
        "history",
        "checkpoint",
        "review",
        "fixture",
        "fixture contents",
    ] {
        let work = PublicationTree::new();
        let other = PublicationTree::new();
        let mut current = inventory(&draft, json!({"type":"public_human"}));
        current
            .history
            .active
            .push(history(&"y".repeat(160), [7; 32], vec![]));
        let before = work.pack(&current);
        let fixture_path = work.tree.0.join("agent-fixtures/contributor/same");
        if which == "fixture contents" {
            std::fs::write(&fixture_path, "z".repeat(160)).unwrap();
        }
        let expected = match which {
            "history" | "checkpoint" => {
                current.history.active[0] = history(&draft.rendered.text, draft.family, vec![]);
                if which == "history" {
                    Error::Novelty
                } else {
                    Error::Provenance
                }
            }
            "review" => {
                current.reviews.get_mut("owner-review").unwrap().origin = Origin::Excluded;
                Error::Contamination
            }
            _ => Error::Contamination,
        };
        let after = other.pack(&current);
        for field in ["counts", "catalog_revision", "opening_checkpoint"] {
            assert_eq!(before["checkpoint"][field], after["checkpoint"][field]);
        }
        if matches!(which, "history" | "checkpoint") {
            assert_ne!(
                before["checkpoint"]["index_digest"],
                after["checkpoint"]["index_digest"]
            );
        }
        let swapped = std::cell::Cell::new(false);
        let first = check_publication(
            &work.data,
            Scheduler(&work.config),
            std::slice::from_ref(&draft),
            Destination::Post,
            |text| {
                if text == draft.rendered.text && !swapped.replace(true) {
                    Scheduler(&work.config).update(|_| {
                        let replace = |name| -> Result<()> {
                            Ok(private::replace(
                                &work.config,
                                name,
                                &private::read(&other.config, name, 1 << 20)?,
                            )?)
                        };
                        match which {
                            "fixture" => private::replace(
                                &work.data.open_dir("agent-fixtures/contributor")?,
                                "same",
                                text.as_bytes(),
                            )?,
                            "fixture contents" => std::fs::write(&fixture_path, text.as_bytes())?,
                            "review" => replace(INVENTORY)?,
                            "checkpoint" => replace(HISTORY_CHECKPOINT)?,
                            _ => {
                                let dest = work.config.open_dir(pages::DIRECTORY)?;
                                for file in std::fs::read_dir(
                                    other.tree.0.join("config").join(pages::DIRECTORY),
                                )? {
                                    let file = file?;
                                    private::replace(
                                        &dest,
                                        file.file_name().to_str().unwrap(),
                                        &std::fs::read(file.path())?,
                                    )?;
                                }
                                replace(INVENTORY)?;
                                replace(HISTORY_CHECKPOINT)?;
                            }
                        }
                        Ok(())
                    })?;
                }
                encode(text)
            },
        )
        .map(|_| ());
        assert!(swapped.get());
        let again = work.publish(&draft, Destination::Post).map(|_| ());
        eprintln!(
            "{which} changed under scheduler lock during comparison: first={first:?}, fresh={again:?}"
        );
        assert_eq!(first, Err(Error::Provenance), "{which}");
        assert_eq!(again, Err(expected), "{which}");
    }
}

#[test]
fn common_prefixes_keep_reached_row_work_linear() {
    let mut measurements = Vec::new();
    for n in [16, 32, 64] {
        let mut draft = candidate(&"x".repeat(160));
        draft.links.push([0; 32]);
        draft.family = [0; 32];
        let mut doc = inventory(&draft, json!({"type":"public_human"}));
        // Share a fixed prompt, with disjoint content below both thresholds.
        for i in 0..n {
            let text = format!("Shared prefix: item {i:04} {}", "z".repeat(50));
            doc.history
                .retired
                .push(history(&text, blob_id(text.as_bytes()), vec![]));
            doc.history.active.push(history(
                &format!("Shared prefix: part {i:04} {}", "q".repeat(50)),
                [0; 32],
                vec![],
            ));
        }
        let w = PublicationTree::new();
        w.pack(&doc);
        pages::REACHED_DECODES.set(0);
        pages::REACHED_POSTINGS.set(0);
        let start = std::time::Instant::now();
        w.publish(&draft, Destination::Pool).unwrap();
        let count = pages::REACHED_DECODES.replace(0);
        let postings = pages::REACHED_POSTINGS.replace(0);
        eprintln!(
            "reached={n} unrelated={n} shared syntax decodes={count} postings={postings} elapsed={:?}",
            start.elapsed()
        );
        measurements.push((n, count, postings));
    }
    assert!(
        measurements
            .iter()
            .all(|&(rows, decodes, postings)| decodes <= 2 * rows && postings <= 2 * rows),
        "{measurements:?}"
    );
}

#[test]
fn seal_500_provenance_matches_opening_bytes() {
    use nacre_codec::{HashContext, h};
    use nacre_ledger::ExamOpen;

    let text = "A legally reviewed fixture with unique public text. ".repeat(4);
    let candidate = candidate(&text);
    let mut inventory = inventory(&candidate, json!({"type": "public_human"}));
    let mut state = State::default();
    let report = gate(
        &inventory,
        &candidate,
        Destination::Post,
        BTreeSet::new(),
        &mut state,
    )
    .unwrap();
    let report = serde_json::to_value(&report[0]).unwrap();
    let post = candidate.post(&report, [5; 32], 37, [9; 32]).unwrap();
    let mut action = vec![57];
    [11_u8; 32].encode(&mut action);
    action.extend_from_slice(&post);
    let open = ExamOpen::from_action(&action).unwrap();
    assert_eq!(open.length, action.len());
    assert_eq!(open.terms().digest, h(HashContext::ExamSeal, &post));
    assert_eq!(open.terms().deposit, 37);
    assert!(open.exact_action(&action));
    action[33] ^= 1;
    assert!(!open.exact_action(&action));
    assert_ne!(
        open.terms().digest,
        ExamOpen::from_action(&action).unwrap().terms().digest
    );

    let fixtures = BTreeSet::from([blob_id(text.as_bytes())]);
    assert!(matches!(
        gate(
            &inventory,
            &candidate,
            Destination::Post,
            fixtures,
            &mut state
        ),
        Err(Error::Contamination)
    ));
    inventory
        .reviews
        .get_mut("owner-review")
        .unwrap()
        .rights_evidence
        .clear();
    assert!(matches!(
        gate(
            &inventory,
            &candidate,
            Destination::Post,
            BTreeSet::new(),
            &mut state
        ),
        Err(Error::Provenance)
    ));
}

#[cfg(windows)]
#[test]
fn win_agent_legacy_inventory_reports_scratch_shortage() {
    use crate::local::agent::{scheduler::TEST_SPACE, tests::TestTree};

    let tree = TestTree::new();
    let config = tree.root();
    let draft = candidate(&"a".repeat(160));
    let bytes = serde_json::to_vec(&inventory(&draft, json!({"type": "public_human"}))).unwrap();
    TEST_SPACE.set(Some((0, 4096, None)));
    let result = LegacyInventory::read(&config, bytes.as_slice(), &BTreeSet::new());
    TEST_SPACE.set(None);
    assert!(matches!(result, Err(Error::Storage)));
    LegacyInventory::read(&config, bytes.as_slice(), &BTreeSet::new()).unwrap();
}
