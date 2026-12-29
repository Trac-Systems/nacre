use std::{thread, time::{Duration, Instant}};

use nacre_order::node::Check;
use serde_json::{Value, json};

use super::{
    Case, Key, Outcome,
    c22::{bind_denied, endpoints, foreground, provision, publish_first},
    c29::{attach, stop},
    c30::{Call, check_owners},
    checked_archive::first_trial_commitments,
    clients::{Fixture, Transport::Unix},
    daemon_process::STARTUP_WAIT,
    text,
};

const BACKENDS: &str = "compute/scorer-backends";
const BENCHMARK: &str = "compute/benchmark";
const BLOCK: &str = "verify/block";
const EDIT: &str = "verify/edit";
const MODEL: &str = "verify/model-hash";
const TRIAL: &str = "work/check-trial";

pub(super) const CASES: &[Case] = &[Case {
    name: "checker_bindings",
    covers: &[
        Key::Operation(BACKENDS),
        Key::Operation(BENCHMARK),
        Key::Operation(BLOCK),
        Key::Operation(EDIT),
        Key::Operation(MODEL),
        Key::Operation(TRIAL),
    ],
    run: checker_bindings,
}];

#[test]
#[ignore = "The interface coverage runner executes this case by default"]
fn checker_bindings_real_daemon() {
    let binaries = std::env::var_os("CARGO_TARGET_DIR")
        .map_or_else(super::Binaries::build, |target| {
            super::Binaries::build_in(std::path::Path::new(&target))
        });
    let mut fixture = Fixture::new(&binaries);
    // The case checks its owners against the compiled inventory.
    let status = checker_bindings(&mut fixture, &super::inventory());
    assert!(!matches!(status, Outcome::Failed));
    if matches!(status, Outcome::BindSkipped) {
        println!("Local listener bind denied for checker_bindings");
    }
}

fn checker_bindings(fixture: &mut Fixture<'_>, inventory: &Value) -> Outcome {
    check_owners(
        inventory,
        &[BACKENDS, BENCHMARK, BLOCK, EDIT, MODEL, TRIAL],
        true,
    );
    let path = fixture.data();
    let genesis = provision(&path);
    let at = publish_first(&path, &genesis, Check::Sample);
    let scope = [
        BENCHMARK,
        BACKENDS,
        "jobs/page",
        "jobs/status",
        "node/stop",
        BLOCK,
        EDIT,
        MODEL,
        TRIAL,
    ];
    fixture.grants(&scope, &[BACKENDS, "jobs/status", BLOCK]);
    let (mut child, started) = foreground(fixture, &[]);
    if bind_denied(&started) {
        assert_eq!(child.0.wait().unwrap().code(), Some(3));
        return Outcome::BindSkipped;
    }
    assert_eq!(started["ok"], true, "{started}");
    assert_eq!(started["data"]["head"]["block_id"], super::fixture::hash_text(at.block_id));
    let api = endpoints(&path);
    let grant = attach(fixture, &api, &scope);
    let handle = text(&grant["handle"]);
    let mut mcp = fixture.mcp();

    let list = Call::new(BACKENDS, json!({}));
    let devices = list.cli(fixture, 0);
    assert!(devices["data"]["items"].as_array().unwrap().contains(&json!("cpu")));
    assert_eq!(list.approved_mcp(fixture, &mut mcp), devices);
    list.http(&api, handle, 200, &devices);

    let source = json!({"head":true});
    let benchmark = Call::new(BENCHMARK, json!({"source":source,"backend":"cpu"})).cli(fixture, 0);
    let id = text(&benchmark["data"]["job_id"]);
    let status = settle(id, |call| call.cli(fixture, 0));
    assert_eq!(status["state"], "complete", "{status}");
    let page = Call::new("jobs/page", json!({"job_id":id})).cli(fixture, 0);
    assert!(page["data"]["items"].as_array().unwrap().iter()
        .any(|row| row["name"] == "cpu.cpu-parity" && row["value"] == "1"));

    let block = Call::new(BLOCK, json!({"source":source,"check":"all"}))
        .approved_mcp(fixture, &mut mcp);
    assert_eq!(block["ok"], true, "{block}");
    let status = settle(text(&block["data"]["job_id"]), |call| {
        call.approved_mcp(fixture, &mut mcp)
    });
    assert_eq!(status["state"], "complete", "{status}");
    let model = Call::new(MODEL, json!({"source":source})).cli(fixture, 0);
    assert_eq!(model["ok"], true, "{model}");
    let status = settle(text(&model["data"]["job_id"]), |call| call.cli(fixture, 0));
    assert_eq!(status["state"], "complete", "{status}");

    let (_, commit) = first_trial_commitments();
    let edit = api.post(Unix, "/v1/verify/edit", handle,
        &json!({"source":source,"commit":commit}).to_string(), 200);
    let status = settle(text(&edit["data"]["job_id"]), |call| call.cli(fixture, 0));
    assert_eq!(status["state"], "failed", "{status}");
    assert_eq!(status["error"], "unverified", "{status}");

    // The dry run is a job on the same checker queue. This node holds
    // no training policy or provisioned opening, so the job fails closed.
    let opening = json!({"id":commit,"bytes":"1","type":"Reveal"});
    let trial = Call::new(TRIAL, json!({"opening":opening,"source":source})).cli(fixture, 0);
    assert_eq!(trial["ok"], true, "{trial}");
    let status = settle(text(&trial["data"]["job_id"]), |call| call.cli(fixture, 0));
    assert_eq!(status["state"], "failed", "{status}");
    assert_eq!(status["error"], "human-action-required", "{status}");

    mcp.close();
    stop(fixture, child);
    Outcome::Passed
}

fn settle(id: &str, mut call: impl FnMut(&Call) -> Value) -> Value {
    let status = Call::new("jobs/status", json!({"job_id":id}));
    let deadline = Instant::now() + STARTUP_WAIT;
    loop {
        let reply = call(&status);
        assert_eq!(reply["ok"], true, "{reply}");
        match reply["data"]["state"].as_str() {
            Some("queued" | "running") if Instant::now() < deadline => thread::sleep(Duration::from_millis(20)),
            Some("complete" | "failed") => return reply["data"].clone(),
            _ => panic!("unexpected checker job state: {reply}"),
        }
    }
}
