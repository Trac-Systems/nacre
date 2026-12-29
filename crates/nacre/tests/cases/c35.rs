use std::{thread, time::{Duration, Instant}};

use serde_json::{Value, json};

use super::{
    Case, Key, Outcome,
    c22::{bind_denied, foreground, provision},
    c30::Call,
    clients::Fixture,
    fixture::{atomic_write, copy_node_catalog},
};

#[path = "../support/trainhost.rs"]
mod trainhost;

pub(super) const CASES: &[Case] = &[Case {
    name: "foreground_training",
    covers: &[
        Key::Operation("work/agent-start"),
        Key::Operation("work/agent-status"),
        Key::Operation("work/agent-stop"),
        Key::Operation("work/build"),
        Key::Operation("work/commit"),
        Key::Operation("work/my-edits"),
        Key::Operation("work/results"),
        Key::Operation("work/reveal"),
    ],
    run: foreground_training,
}];

#[test]
#[ignore = "The interface coverage runner executes this case by default"]
fn foreground_training_real_daemon() {
    let binaries = std::env::var_os("CARGO_TARGET_DIR").map_or_else(
        super::Binaries::build,
        |target| super::Binaries::build_in(std::path::Path::new(&target)),
    );
    let mut fixture = Fixture::new(&binaries);
    let status = foreground_training(&mut fixture, &Value::Null);
    assert!(!matches!(status, Outcome::Failed));
    if matches!(status, Outcome::BindSkipped) {
        println!("Local listener bind denied for foreground training");
    }
}

fn foreground_training(fixture: &mut Fixture<'_>, _: &Value) -> Outcome {
    let data = fixture.data();
    let genesis = provision(&data);
    copy_node_catalog(&data);
    let principal = "fixture-operator";
    let traces = trainhost::archive(genesis.hash());
    let terms = trainhost::write(&data, traces, principal, genesis.network.id());
    let operations = [
        "jobs/status", "node/status", "work/agent-start", "work/agent-status", "work/agent-stop",
        "work/build", "work/check-local", "work/commit", "work/my-edits", "work/results", "work/reveal",
    ];
    let grants: Vec<_> = ["cli", "mcp"].map(|client| json!({
        "client":client,"principal":principal,"network":genesis.network.id(),"fork":0,
        "operations":operations,
    })).into();
    atomic_write(&fixture.config().join("grants.json"), &json!({"version":1,"grants":grants}).to_string().into_bytes()).unwrap();

    let (mut child, started) = foreground(fixture, &[]);
    if bind_denied(&started) {
        assert_eq!(child.0.wait().unwrap().code(), Some(3));
        return Outcome::BindSkipped;
    }
    assert_eq!(started["ok"], true, "{started}");
    assert_eq!(started["data"]["head"]["height"], "0");
    let scorer = started["data"]["scoring"].clone();
    assert!(matches!(scorer["backend"].as_str(), Some("cpu" | "metal" | "cuda")));
    assert_eq!(scorer["workers"], "0");
    let status = fixture.cli_json(&["node", "status"], 0);
    assert_eq!(status["data"]["scoring"], scorer);


    let agent = trainhost::agent(terms.work_account);
    let agent_arg = agent.to_string();
    let start = || fixture.cli_json(&["work", "agent-start", "--agent", &agent_arg], 0);
    let first = start();
    let first_id = first["data"]["job_id"].as_str().unwrap();
    let status = fixture.cli_json(&["work", "agent-status", "--job-id", first_id], 0);
    assert_eq!(status["data"]["state"], "complete", "{status}");
    let second = start();
    let second_id = second["data"]["job_id"].as_str().unwrap();
    let stopped = fixture.cli_json(&["work", "agent-stop", "--job-id", second_id], 0);
    assert_eq!(stopped["data"]["accepted"], true);
    let status = fixture.cli_json(&["work", "agent-status", "--job-id", second_id], 0);
    assert_eq!(status["data"]["state"], "cancelled", "{status}");

    let mut mcp = fixture.mcp();
    let status = Call::new("node/status", json!({})).approved_mcp(fixture, &mut mcp);
    assert_eq!(status["ok"], true, "{status}");
    assert_eq!(status["data"]["scoring"], scorer);

    let built = Call::new("work/build", json!({"agent":agent})).approved_mcp(fixture, &mut mcp);
    assert_eq!(built["ok"], true, "{built}");
    let id = built["data"]["job_id"].as_str().unwrap();
    let status = fixture.cli_json(&["jobs", "status", "--job-id", id], 0);
    assert_eq!(status["data"]["state"], "complete", "{status}");
    let check = fixture.cli_json(
        &["work", "check-local", "--source", "head", "--payload", &terms.payload.to_string()], 0,
    );
    assert!(check["data"]["job_id"].as_str().is_some(), "{check}");

    let submitted = fixture.cli_json(&[
        "work", "commit", "--commit", &terms.commit["commit"].to_string(),
        "--budget", &terms.commit["budget"].to_string(),
    ], 0);
    let commit = trainhost::hex(terms.commitment);
    assert_eq!(submitted["data"]["id"], commit);
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let status = fixture.cli_json(&["node", "status"], 0);
        if status["data"]["head"]["height"] == "1" {
            break;
        }
        assert!(Instant::now() < deadline, "the submitted commitment was never published");
        thread::sleep(Duration::from_millis(100));
    }

    let edits = fixture.cli_json(&["work", "my-edits", "--account", &trainhost::hex(terms.account)], 0);
    assert_eq!(edits["data"]["items"][0]["id"], commit, "{edits}");
    let results = Call::new("work/results", json!({"commit":commit})).approved_mcp(fixture, &mut mcp);
    assert_eq!(results["ok"], true, "{results}");
    assert!(results["data"]["items"].as_array().unwrap().iter().any(|row| row["name"] == "measured.available"));

    let early = Call::new("work/reveal", terms.reveal).approved_mcp(fixture, &mut mcp);
    assert_eq!(early["error"]["code"], "missing-data", "{early}");
    mcp.close();
    child.0.kill().unwrap();
    child.0.wait().unwrap();
    Outcome::Passed
}
