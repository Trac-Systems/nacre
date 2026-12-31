use std::{fs, os::unix::fs::PermissionsExt, path::Path};

use super::*;
use crate::local::roots::tests::TestTree;

const HASH: &str = "4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b";

/// A data directory with the files a loop wrote, readable by everyone and
/// writable by this account only.
fn data(files: &[(&str, &str)]) -> (TestTree, Root) {
    let tree = TestTree::new();
    let root = Root::test_approved(&tree.0);
    if !files.is_empty() {
        fs::create_dir(tree.0.join(DIRECTORY)).unwrap();
        mode(&tree.0.join(DIRECTORY), 0o755);
    }
    for (name, text) in files {
        let path = tree.0.join(DIRECTORY).join(name);
        fs::write(&path, text).unwrap();
        mode(&path, 0o644);
    }
    (tree, root)
}

fn mode(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn plain(value: Value) -> Json {
    match value {
        Value::Null => Json::Null,
        Value::Bool(value) => value.into(),
        Value::Integer(value) => json!(value),
        Value::String(text) => text.into(),
        Value::Array(items) => items.into_iter().map(plain).collect(),
        Value::Object(fields) => fields
            .into_iter()
            .map(|(name, value)| (name, plain(value)))
            .collect::<Map<_, _>>()
            .into(),
    }
}

fn input(value: Json) -> Value {
    match value {
        Json::Null => Value::Null,
        Json::Bool(value) => Value::Bool(value),
        Json::String(text) => Value::String(text),
        Json::Object(fields) => Value::Object(
            fields
                .into_iter()
                .map(|(name, value)| (name, input(value)))
                .collect(),
        ),
        other => panic!("{other}"),
    }
}

fn entry(id: &str, status: &str) -> Json {
    json!({"id": id, "name": id, "url": format!("https://example.org/{id}"), "revision": "1",
           "license": "cc0-1.0", "license_evidence_url": "https://example.org/license",
           "size_bytes": 12, "origin": "proposed-by-agent", "provenance_note": "Found by a search.",
           "status": status, "decided_by": null, "decided_at": null})
}

fn registry(entries: &[Json]) -> String {
    json!({"version": 1, "sources": entries}).to_string()
}

fn stored(tree: &TestTree) -> Json {
    let raw = fs::read(tree.0.join(DIRECTORY).join(SOURCES_FILE)).unwrap();
    serde_json::from_slice(&raw).unwrap()
}

#[test]
fn without_a_loop_there_is_only_the_default_control() {
    let (tree, root) = data(&[]);
    assert_eq!(
        plain(read_status(&root, None).unwrap()),
        json!({"loop": null, "control": {"run": true, "max_memory": null, "steering": "auto"}, "models": [],
               "objectives": {"repair": true, "bounties": true, "safety_reports": true}})
    );
    assert!(attempts(&root).unwrap().0.is_empty());
    assert!(Registry::read(&root).unwrap().entries.is_empty());
    assert!(!tree.0.join(DIRECTORY).exists(), "a read creates nothing");
}

#[test]
fn status_keeps_the_known_fields_in_exact_units() {
    let status = json!({
        "version": 1, "state": "training", "since": 1_798_000_000_000_u64, "paused_reason": null,
        "trial": {"anchor": HASH, "start": 40, "seal": 41, "draw_height": 46, "last": 57},
        "plan": {"method": "gradient", "regions": ["blocks.2"], "data": [{"source": "a", "weight": 0.25}],
                 "rationale": "one\ntwo", "steering": {"model": "m", "request_ids": ["r-1"]}},
        "local": {"exam_gain": 41_800_000_000_u64, "heldout_before": 2.5, "heldout_after": 2.25, "floor": "9"},
        "resources": {"memory_gb": 12.5, "memory_cap_gb": 24, "gpu": null},
        "spend_today": {"contributor_usd": 1.25, "caps_usd": [4, 1]},
        "machine": "studio", "secret": "not a known field",
    });
    let (_tree, root) = data(&[
        (STATUS_FILE, &status.to_string()),
        (
            CONTROL_FILE,
            r#"{"run":false,"max_memory_gb":8.5,"steering":"off"}"#,
        ),
    ]);
    let value = read_status(&root, None).unwrap();
    let shown = plain(value.clone());
    let running = &shown["loop"];
    assert_eq!(running["state"], "training");
    assert_eq!(running["trial"]["last"], "57");
    assert_eq!(running["plan"]["rationale"], "one two");
    assert_eq!(
        running["plan"]["data"],
        json!([{"source": "a", "weight": "250000"}])
    );
    assert_eq!(
        running["local"],
        json!({"exam_gain": "41800000000", "floor": "9", "heldout_before": "2500000", "heldout_after": "2250000"})
    );
    assert_eq!(
        running["resources"],
        json!({"memory": "12500000000", "memory_cap": "24000000000", "gpu": null})
    );
    // Nothing about money is shown, whatever the file holds.
    assert!(running.get("spend").is_none());
    assert!(!shown.to_string().contains("caps"));
    assert!(!shown.to_string().contains("secret"));
    assert!(
        !shown.to_string().contains("r-1"),
        "request IDs stay in the file"
    );
    assert_eq!(
        shown["control"],
        json!({"run": false, "max_memory": "8500000000", "steering": "off"})
    );
    // The declared shape takes it.
    OperationCodec::new(STATUS)
        .unwrap()
        .encode_result(&value)
        .unwrap();
}

/// Another program wrote these. Whatever they hold, the answer fits its shape.
#[test]
fn strange_values_become_nothing() {
    let long = "x".repeat(10_000);
    let status = json!({
        "state": 5, "since": -1, "trial": [], "plan": {"method": long, "regions": "all", "data": [{"weight": 1}, 7]},
        "local": {"exam_gain": true, "heldout_before": "2"}, "resources": null,
        "machine": long,
    });
    let line = json!({"time": "soon", "trial": 4, "commit": "zz", "award": -5, "submitted": "yes", "why": long});
    let (_tree, root) = data(&[
        (STATUS_FILE, &status.to_string()),
        (HISTORY_FILE, &format!("{line}\n")),
    ]);
    let value = read_status(&root, None).unwrap();
    OperationCodec::new(STATUS)
        .unwrap()
        .encode_result(&value)
        .unwrap();
    let shown = plain(value);
    assert_eq!(shown["loop"]["state"], Json::Null);
    assert_eq!(shown["loop"]["since"], Json::Null);
    assert_eq!(
        shown["loop"]["machine"].as_str().unwrap().len(),
        LABEL_BYTES
    );
    let (rows, _) = attempts(&root).unwrap();
    let page = object([
        ("items", Value::Array(rows.iter().map(attempt).collect())),
        ("next_cursor", Value::Null),
    ]);
    OperationCodec::new(HISTORY)
        .unwrap()
        .encode_result(&page)
        .unwrap();
    let shown = plain(page);
    assert_eq!(shown["items"][0]["award"], Json::Null);
    assert_eq!(shown["items"][0]["submitted"], false);
}

#[test]
fn history_is_the_newest_lines_first() {
    let mut text = String::new();
    for time in 0..260 {
        text += &format!(
            "{}\n",
            json!({"time": time, "submitted": true, "verdict": "accepted", "gain": "5", "award": "400000"})
        );
    }
    // The loop is in the middle of its next line.
    text += r#"{"time": 260, "subm"#;
    let (_tree, root) = data(&[(HISTORY_FILE, &text)]);
    let (rows, digest) = attempts(&root).unwrap();
    assert_eq!(rows.len(), HISTORY_ROWS);
    assert_eq!(rows[0]["time"], 259);
    assert_eq!(rows[199]["time"], 60);
    let shown = plain(attempt(&rows[0]));
    assert_eq!(shown["award"], "400000");
    assert_eq!(shown["gain"], "5");
    assert_eq!(attempts(&root).unwrap().1, digest);
}

#[test]
fn a_long_history_is_read_from_its_end() {
    let filler = "y".repeat(3_000);
    let text: String = (0..900)
        .map(|time| format!("{}\n", json!({"time": time, "why": filler})))
        .collect();
    assert!(text.len() as u64 > HISTORY_BYTES);
    let (_tree, root) = data(&[(HISTORY_FILE, &text)]);
    let (rows, _) = attempts(&root).unwrap();
    assert_eq!(rows.len(), HISTORY_ROWS);
    assert_eq!(rows[0]["time"], 899);
}

#[test]
fn history_exposes_the_last_complete_row_for_each_cycle() {
    let rows = concat!(
        "{\"cycle\":1,\"submitted\":true,\"burn\":9,\"why\":\"The edit was registered.\"}\n",
        "{\"cycle\":2,\"submitted\":false,\"why\":\"provider failed at /private/log\"}\n",
        "{\"cycle\":1,\"submitted\":false,\"why\":\"Registration was detached. Checking the signed ID again.\"}\n",
        "{\"cycle\":1,\"submitted\":true,\"burn\":9}"
    );
    let (_tree, root) = data(&[(HISTORY_FILE, rows)]);
    let (rows, _) = attempts(&root).unwrap();
    assert_eq!(rows.len(), 2);
    let first = plain(attempt(&rows[0]));
    assert_eq!(first["submitted"], false);
    assert_eq!(first["burn"], Json::Null);
    assert_eq!(
        first["why"],
        "Registration was detached. Checking the signed ID again."
    );
    assert_eq!(plain(attempt(&rows[1]))["why"], Json::Null);
}

#[test]
fn training_status_keeps_the_pending_registration_visible() {
    let status = json!({
        "version":1,"state":"training","paused_reason":null,
        "duty":{"phase":"filed","trial":{"last":12},"next_check":3000,"why":"Bearer private"},
    });
    let output = loop_value(&status, 1000);
    let shown = plain(output);
    assert_eq!(shown["state"], "training");
    assert_eq!(shown["trial"]["last"], "12");
    assert_eq!(
        shown["paused_reason"],
        "Registration is unconfirmed. Checking the signed ID again. The next check is in 2 seconds."
    );
}

#[test]
fn a_person_decides_on_the_entry_they_saw() {
    let mut second = entry("second", "pending");
    second["extra"] = json!("kept");
    let (tree, root) = data(&[(
        SOURCES_FILE,
        &registry(&[entry("first", "pending"), second]),
    )]);
    let seen = |id: &str| {
        let registry = Registry::read(&root).unwrap();
        digest(
            registry
                .entries
                .iter()
                .find(|entry| entry["id"] == id)
                .unwrap(),
        )
    };
    let old = seen("second");
    let choice = |digest: &str, approve: bool| {
        let input = input(json!({"id": "second", "digest": digest, "approve": approve}));
        decide(&root, &decision(&input).unwrap(), 77)
    };
    choice(&old, true).unwrap();
    let file = stored(&tree);
    assert_eq!(file["sources"][0], entry("first", "pending"));
    let second = &file["sources"][1];
    assert_eq!(second["status"], "approved");
    assert_eq!(second["decided_by"], "human");
    assert_eq!(second["decided_at"], 77);
    assert_eq!(second["extra"], "kept");

    // The same look is worth one decision, and a new one can take it back.
    assert_eq!(choice(&old, false), Err(Code::StaleReference));
    choice(&seen("second"), false).unwrap();
    assert_eq!(stored(&tree)["sources"][1]["status"], "rejected");

    let gone = input(json!({"id": "third", "digest": old, "approve": true}));
    assert_eq!(
        decide(&root, &decision(&gone).unwrap(), 78),
        Err(Code::NotFound)
    );
}

#[test]
fn an_approval_without_a_person_reads_as_pending() {
    let mut own = entry("own", "approved");
    assert_eq!(plain(source_value(&own))["status"], "pending");
    own["decided_by"] = "human".into();
    assert_eq!(plain(source_value(&own))["status"], "approved");
}

fn source(url: &str) -> Json {
    json!({"name": "Public Text (EN)", "url": url, "revision": "2026-12", "license": "cc-by-4.0",
           "license_evidence_url": "https://example.org/license", "size": "1000"})
}

#[test]
fn a_source_added_by_hand_still_waits_for_a_decision() {
    let (tree, root) = data(&[]);
    let add_url = |url: &str| add(&root, new_source(&input(source(url)))?);
    add_url("https://example.org/a").unwrap();
    add_url("https://example.org/b").unwrap();
    let file = stored(&tree);
    assert_eq!(file["version"], 1);
    let first = &file["sources"][0];
    assert_eq!(first["id"], "public-text-en");
    assert_eq!(first["origin"], "added-by-human");
    assert_eq!(first["status"], "pending");
    assert_eq!(first["size_bytes"], 1000);
    assert_eq!(first["decided_by"], Json::Null);
    assert_eq!(file["sources"][1]["id"], "public-text-en-2");
    // The same address and revision once.
    assert_eq!(add_url("https://example.org/a"), Err(Code::InvalidArgument));
    for url in [
        "http://example.org/a",
        "javascript:alert(1)",
        "https://",
        "https://user@example.org",
        "https://example.org/a b",
    ] {
        assert_eq!(add_url(url), Err(Code::InvalidArgument), "{url}");
    }
}

#[test]
fn a_change_of_the_loop_in_between_wins() {
    let (tree, root) = data(&[(SOURCES_FILE, &registry(&[entry("first", "pending")]))]);
    let read = Registry::read(&root).unwrap();
    let path = tree.0.join(DIRECTORY).join(SOURCES_FILE);
    let newer = registry(&[entry("first", "pending"), entry("second", "pending")]);
    fs::write(&path, &newer).unwrap();
    assert_eq!(read.write(&root), Err(Code::StaleReference));
    assert_eq!(fs::read_to_string(&path).unwrap(), newer);
}

#[test]
fn control_has_the_three_values_the_loop_reads() {
    let (tree, root) = data(&[]);
    let set = |value: Json| set_control(&root, &control_file(&input(value), None)?);
    set(json!({"run": false, "max_memory": "12500000000", "steering": "off"})).unwrap();
    let raw = fs::read(tree.0.join(DIRECTORY).join(CONTROL_FILE)).unwrap();
    let file: Json = serde_json::from_slice(&raw).unwrap();
    assert_eq!(
        file,
        json!({"run": false, "max_memory_gb": 12.5, "steering": "off"})
    );
    set(json!({"run": true, "steering": "auto"})).unwrap();
    assert_eq!(
        plain(read_status(&root, None).unwrap())["control"],
        json!({"run": true, "max_memory": null, "steering": "auto"})
    );
    for wrong in [
        json!({"run": true, "steering": "other"}),
        json!({"run": true, "max_memory": "0", "steering": "auto"}),
        json!({"steering": "auto"}),
    ] {
        assert_eq!(set(wrong), Err(Code::InvalidArgument));
    }
}

#[test]
fn steering_names_auto_off_or_a_model_of_the_list() {
    let (tree, root) = data(&[]);
    let models = Models::parse(
        br#"{"version":1,"endpoint":"https://models.example/v1/chat/completions",
            "models":[{"id":"example-model-a","roles":["contributor"]},
                      {"id":"example-org/example-model-b","roles":["teacher"]},
                      {"id":"example-model-c","roles":["interactive"]},
                      {"id":"example-org/example-model-d","roles":["contributor","teacher"]}]}"#,
    )
    .unwrap();
    let listed = Some(&models);
    let set = |steering: &str, models| {
        set_control(
            &root,
            &control_file(&input(json!({"run": true, "steering": steering})), models)?,
        )
    };
    for choice in [
        "auto",
        "off",
        "example-model-a",
        "example-org/example-model-d",
    ] {
        set(choice, listed).unwrap();
        let shown = plain(read_status(&root, listed).unwrap());
        assert_eq!(shown["control"]["steering"], choice);
        assert_eq!(steering_in_force(&root, listed).unwrap(), choice);
        // Only the models that may plan unattended attempts are offered.
        assert_eq!(
            shown["models"],
            json!(["example-model-a", "example-org/example-model-d"])
        );
    }
    for wrong in [
        "example-org/example-model-b",
        "example-model-c",
        "example-model-e",
        "EXAMPLE-MODEL-A",
        "constructor",
        "",
    ] {
        assert_eq!(set(wrong, listed), Err(Code::InvalidArgument), "{wrong}");
    }
    // Without the list only the two words remain.
    assert_eq!(set("example-model-a", None), Err(Code::InvalidArgument));
    set("off", None).unwrap();
    assert_eq!(steering_in_force(&root, None).unwrap(), "off");

    // A choice the list no longer has, or no longer has with the contributor
    // role, shows as automatic, and the loop reads it the same way.
    for pinned in ["example-model-a", "example-org/example-model-b"] {
        fs::write(
            tree.0.join(DIRECTORY).join(CONTROL_FILE),
            format!(r#"{{"run":true,"max_memory_gb":null,"steering":"{pinned}"}}"#),
        )
        .unwrap();
        assert_eq!(
            plain(read_status(&root, None).unwrap())["control"]["steering"],
            "auto"
        );
        assert_eq!(steering_in_force(&root, None).unwrap(), "auto");
    }
    assert_eq!(
        plain(read_status(&root, listed).unwrap())["control"]["steering"],
        "auto"
    );
    assert_eq!(steering_in_force(&root, listed).unwrap(), "auto");
    fs::write(
        tree.0.join(DIRECTORY).join(CONTROL_FILE),
        r#"{"run":true,"max_memory_gb":null,"steering":"example-model-a"}"#,
    )
    .unwrap();
    let value = read_status(&root, listed).unwrap();
    assert_eq!(
        plain(value.clone())["control"]["steering"],
        "example-model-a"
    );
    assert_eq!(steering_in_force(&root, listed).unwrap(), "example-model-a");
    OperationCodec::new(STATUS)
        .unwrap()
        .encode_result(&value)
        .unwrap();

    // An ID as long as the list allows passes the interface.
    let long = "m".repeat(MAX_ID_BYTES);
    let models = Models::parse(
        format!(
            r#"{{"version":1,"endpoint":"https://models.example/v1/chat/completions",
            "models":[{{"id":"{long}","roles":["contributor"]}}]}}"#
        )
        .as_bytes(),
    )
    .unwrap();
    let input = OperationCodec::new(CONTROL)
        .unwrap()
        .decode_request(format!(r#"{{"run":true,"steering":"{long}"}}"#).as_bytes())
        .unwrap();
    control_file(&input, Some(&models)).unwrap();
}

#[test]
fn files_somebody_else_can_write_are_refused() {
    let (tree, root) = data(&[(SOURCES_FILE, &registry(&[]))]);
    let path = tree.0.join(DIRECTORY).join(SOURCES_FILE);
    mode(&path, 0o666);
    assert_eq!(
        Registry::read(&root).map(|_| ()),
        Err(Code::PermissionDenied)
    );
    mode(&path, 0o644);
    mode(&tree.0.join(DIRECTORY), 0o775);
    assert_eq!(
        Registry::read(&root).map(|_| ()),
        Err(Code::PermissionDenied)
    );
}

fn lock(tree: &TestTree) -> std::path::PathBuf {
    tree.0.join(DIRECTORY).join(LOCK_FILE)
}

/// A lock of the loop, written `age` ago.
fn locked(tree: &TestTree, age: Duration) -> String {
    let text = r#"{"pid":1,"at":5,"by":"loop"}"#;
    let path = lock(tree);
    fs::write(&path, text).unwrap();
    mode(&path, 0o644);
    let file = fs::File::options().write(true).open(&path).unwrap();
    file.set_modified(std::time::SystemTime::now() - age)
        .unwrap();
    text.into()
}

#[test]
fn a_change_waits_for_the_lock_of_the_loop() {
    let (tree, root) = data(&[(SOURCES_FILE, &registry(&[entry("first", "pending")]))]);
    let before = stored(&tree);
    let text = locked(&tree, Duration::from_secs(5));
    assert!(held(&root));
    let try_add = || {
        add(
            &root,
            new_source(&input(source("https://example.org/a"))).unwrap(),
        )
    };
    assert_eq!(try_add(), Err(Code::Busy));
    assert_eq!(stored(&tree), before);
    assert_eq!(
        fs::read_to_string(lock(&tree)).unwrap(),
        text,
        "a live lock stays"
    );

    fs::remove_file(lock(&tree)).unwrap();
    assert!(!held(&root));
    try_add().unwrap();
    assert!(!lock(&tree).exists(), "the node gives its own lock back");
    assert_eq!(stored(&tree)["sources"].as_array().unwrap().len(), 2);
}

#[test]
fn a_lock_left_behind_is_removed() {
    let (tree, root) = data(&[(SOURCES_FILE, &registry(&[entry("first", "pending")]))]);
    locked(&tree, Duration::from_secs(31));
    assert!(!held(&root));
    let taken = Lock::take(&root).unwrap();
    let file: Json = serde_json::from_slice(&fs::read(lock(&tree)).unwrap()).unwrap();
    assert_eq!(file["by"], "node");
    assert_eq!(file["pid"], std::process::id());
    assert!(file["at"].is_u64());
    assert_eq!(Lock::take(&root).map(|_| ()), Err(Code::Busy), "one owner");

    // Someone else took over while this owner was away. Their lock stays.
    fs::remove_file(lock(&tree)).unwrap();
    locked(&tree, Duration::ZERO);
    drop(taken);
    assert!(lock(&tree).exists());
}

#[test]
fn a_refused_change_gives_the_lock_back() {
    let (tree, root) = data(&[(SOURCES_FILE, &registry(&[entry("first", "pending")]))]);
    let gone = input(json!({"id": "third", "digest": HASH, "approve": true}));
    assert_eq!(
        decide(&root, &decision(&gone).unwrap(), 1),
        Err(Code::NotFound)
    );
    assert!(!lock(&tree).exists());
}

#[test]
fn a_new_decision_is_later_than_the_old_one() {
    let mut row = entry("first", "approved");
    row["decided_by"] = "human".into();
    row["decided_at"] = json!(9_000);
    let (tree, root) = data(&[(SOURCES_FILE, &registry(&[row.clone()]))]);
    let input = input(json!({"id": "first", "digest": digest(&row), "approve": false}));
    decide(&root, &decision(&input).unwrap(), 100).unwrap();
    let now = &stored(&tree)["sources"][0];
    assert_eq!(now["status"], "rejected");
    assert_eq!(now["decided_at"], 9_001);
}
