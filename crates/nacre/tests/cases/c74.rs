//! The files a contributor loop shares with the node: the reads, the
//! controls and the data sources on a running node. A source waits until a
//! person decides on exactly the entry they saw. An MCP request for a change
//! needs a fresh approval and leaves the files alone without one.

use std::{fs, path::Path};

use nacre_order::node::Check;
use serde_json::{Value, json};

use super::{
    Case, Key, Outcome,
    c22::{provision, publish_first},
    c30::check_owners,
    clients::{Binaries, Fixture},
    foreground::start,
    matrix::Clients,
    text,
};

const STATUS: &str = "work/training-status";
const HISTORY: &str = "work/training-history";
const SOURCES: &str = "work/data-sources";
const CONTROL: &str = "work/training-control";
const ADD: &str = "work/source-add";
const DECIDE: &str = "work/source-decide";
const SCOPE: &[&str] = &["chain/head", SOURCES, ADD, DECIDE, CONTROL, HISTORY, STATUS];

pub(super) const CASES: &[Case] = &[Case {
    name: "contributor_files",
    covers: &[
        Key::Operation(SOURCES),
        Key::Operation(ADD),
        Key::Operation(DECIDE),
        Key::Operation(CONTROL),
        Key::Operation(HISTORY),
        Key::Operation(STATUS),
    ],
    run: contributor_files,
}];

#[test]
#[ignore = "The interface coverage runner executes this case by default"]
fn contributor_files_real_daemon() {
    let target = Path::new(env!("CARGO_TARGET_TMPDIR")).join("interface");
    let binaries = Binaries::build_in(&target);
    let mut fixture = Fixture::new(&binaries);
    match contributor_files(&mut fixture, &super::inventory()) {
        Outcome::Passed => {}
        Outcome::BindSkipped => println!("Bind unavailable for c74/contributor_files"),
        Outcome::Failed => panic!("c74/contributor_files failed"),
    }
}

fn ok(data: Value) -> Value {
    json!({"ok":true,"data":data})
}

fn contributor_files(fixture: &mut Fixture<'_>, inventory: &Value) -> Outcome {
    check_owners(inventory, &SCOPE[1..], true);
    let data = fixture.data();
    let genesis = provision(&data);
    let head = publish_first(&data, &genesis, Check::Sample);
    fixture.grants(SCOPE, SCOPE);
    let Some((_daemon, endpoints)) = start(fixture, head) else {
        return Outcome::BindSkipped;
    };
    let mut clients = Clients::new(fixture, endpoints, SCOPE);
    let folder = data.join("contributor");
    let file = |name: &str| -> Value {
        serde_json::from_slice(&fs::read(folder.join(name)).unwrap()).unwrap()
    };

    // Without a loop the reads are empty, and they create nothing.
    let nothing = ok(json!({"items":[],"next_cursor":null}));
    let control = json!({"run":true,"max_memory":null,"steering":"auto"});
    assert_eq!(
        clients.same(STATUS, &[], json!({})),
        ok(json!({"loop":null,"control":control}))
    );
    assert_eq!(clients.same(HISTORY, &[], json!({})), nothing);
    assert_eq!(clients.same(SOURCES, &[], json!({})), nothing);
    assert!(!folder.exists());

    let accepted = ok(json!({"accepted":true}));
    let args = [
        "--run",
        "false",
        "--max-memory",
        "8500000000",
        "--steering",
        "off",
    ];
    assert_eq!(clients.cli(CONTROL, &args, 0), accepted);
    assert_eq!(
        file("control.json"),
        json!({"run":false,"max_memory_gb":8.5,"steering":"off"})
    );

    let source = [
        "--name",
        "Village songs",
        "--url",
        "https://example.org/songs",
        "--revision",
        "2026-12",
        "--license",
        "cc0-1.0",
        "--license-evidence-url",
        "https://example.org/songs/license",
    ];
    assert_eq!(clients.cli(ADD, &source, 0), accepted);
    assert_eq!(
        clients.cli(ADD, &source, 3)["error"]["code"],
        "invalid-argument"
    );
    let listed = clients.same(SOURCES, &[], json!({}));
    let entry = &listed["data"]["items"][0];
    assert_eq!(entry["id"], "village-songs");
    assert_eq!(entry["origin"], "added-by-human");
    assert_eq!(entry["status"], "pending");

    // An agent can only ask. The entry stays as it is until a person approves.
    let digest = text(&entry["digest"]);
    let before = file("sources.json");
    let approve = json!({"id":"village-songs","digest":digest,"approve":true});
    assert_eq!(
        clients.tool_without_approval(DECIDE, &approve)["error"]["code"],
        "human-action-required"
    );
    assert_eq!(file("sources.json"), before);
    assert_eq!(clients.tool(DECIDE, &approve), accepted);
    let decided = &file("sources.json")["sources"][0];
    assert_eq!(decided["status"], "approved");
    assert_eq!(decided["decided_by"], "human");

    // The look is spent: the entry changed with the decision.
    let args = [
        "--id",
        "village-songs",
        "--digest",
        digest,
        "--approve",
        "false",
    ];
    assert_eq!(
        clients.cli(DECIDE, &args, 3)["error"]["code"],
        "stale-reference"
    );
    assert_eq!(file("sources.json")["sources"][0]["status"], "approved");
    Outcome::Passed
}
