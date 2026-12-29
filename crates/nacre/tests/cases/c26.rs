use std::{
    fs,
    path::Path,
    thread,
    time::{Duration, Instant},
};

use nacre_order::node::{At, Check};
use nacre_rules::GenesisDocuments;
use serde_json::{Value, json};

use super::{Case, Key};
use super::{
    Outcome,
    c22::{
        Detached, bind_denied, endpoints, foreground, killed, provision, publish_first,
        wait_for_status,
    },
    clients::{
        Fixture, Identity,
        Transport::{Tcp, Unix},
    },
    daemon_process::STARTUP_WAIT,
    error,
    fixture::{atomic_write, hash_text},
};

const READS: &[&str] = &["node/start-info", "node/status"];

pub(super) const CASES: &[Case] = &[
    Case {
        name: "status_owners",
        covers: &[
            Key::Operation("node/status"),
            Key::Operation("node/start-info"),
            Key::Operation("chain/block"),
        ],
        run: status_owners,
    },
    Case {
        name: "foreground_status",
        covers: &[
            Key::Operation("node/status"),
            Key::Operation("node/start-info"),
            Key::Operation("chain/block"),
            Key::Local("nacre node start"),
            Key::Local("nacre://status"),
        ],
        run: foreground_status,
    },
    Case {
        name: "launch_job_status",
        covers: &[Key::Local("nacre_node_start")],
        run: launch_job_status,
    },
];

fn status_owners(_: &mut Fixture<'_>, inventory: &Value) -> Outcome {
    for name in READS.iter().chain(&["chain/block"]) {
        let row = inventory["data"]["registries"]["http"]["operations"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["name"] == *name)
            .unwrap();
        assert_eq!(row["handler_registered"], true, "{name}");
    }
    Outcome::Passed
}

fn verify_status(status: &Value, head: At, genesis: [u8; 32], kind: &str, check: &str) {
    assert_eq!(status["ok"], true, "{status}");
    let status = &status["data"];
    assert_eq!(
        status["head"],
        json!({
            "network":head.network,"fork":head.fork,"height":"1","block_id":hash_text(head.block_id)
        })
    );
    assert_eq!(status["verified"], status["head"]);
    assert_eq!(status["finalized"]["height"], "0");
    assert_eq!(status["finalized"]["block_id"], hash_text(genesis));
    assert_eq!(status["genesis"], hash_text(genesis));
    assert_eq!(status["kind"], kind);
    assert_eq!(status["check"], check);
    assert_eq!(status["sync"], "genesis");
    assert_eq!(status["checkpoint"], Value::Null);
    assert_eq!(status["claimed_work"], "8");
    assert_eq!(status["verified_work"], "8");
    assert_eq!(status["improvements"], "0");
    assert_eq!(status["lag"], "0");
    assert_eq!(status["sources"], json!([]));
    let skipped = if check == "sample" {
        json!(["all-item-score-audit"])
    } else {
        json!([])
    };
    assert_eq!(status["skipped"], skipped);
    assert!(status["pending"].is_null());
    let docs = GenesisDocuments::pinned().unwrap();
    assert_eq!(
        status["work"],
        json!({
            "mode":"cache","definition":hash_text(docs.formats().catalog()[6].definition),
            "key_height":"0","key":hash_text(genesis),"difficulty":"8",
            "threshold":"2305843009213693952","prepared":true,"trust":"local replay"
        })
    );
}

pub(super) fn stable_status(mut reply: Value) -> Value {
    if let Some(fields) = reply["data"].as_object_mut() {
        fields.remove("resources");
    }
    reply
}

fn foreground_status(fixture: &mut Fixture<'_>, _: &Value) -> Outcome {
    let data = fixture.data();
    let genesis = provision(&data);
    let at = publish_first(&data, &genesis, Check::Sample);
    for verb in ["status", "start-info"] {
        assert_eq!(fixture.cli_json(&["node", verb], 2), error("unavailable"));
    }
    fixture.agent_reads(&["node/status"]);
    fixture.grants(
        &[
            "chain/block",
            "chain/head",
            "node/start-info",
            "node/status",
        ],
        READS,
    );
    let (mut child, started) = foreground(fixture, &[]);
    if bind_denied(&started) {
        assert_eq!(child.0.wait().unwrap().code(), Some(3));
        return Outcome::BindSkipped;
    }
    verify_status(&started, at, genesis.hash(), "full", "sample");
    let started = stable_status(started);
    let endpoints = endpoints(&data);
    let token = fixture.bootstrap();
    let attach = |operations| {
        let mut input = fixture.attach_body(Identity::Cli, operations);
        input["seconds"] = json!(60);
        endpoints.post(Unix, "/v1/auth/attach", &token, &input.to_string(), 200)["data"]["handle"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let allowed = attach(READS);
    let denied = attach(&["chain/head"]);
    let mut mcp = fixture.mcp();
    for (verb, tool) in [
        ("status", "nacre_node_status"),
        ("start-info", "nacre_node_start_info"),
    ] {
        assert_eq!(stable_status(fixture.cli_json(&["node", verb], 0)), started);
        let display = if verb == "status" {
            mcp.call(tool, "{}")
        } else {
            fixture.approved_tool(&mut mcp, "node/start-info", "{}").unwrap()
        };
        assert_eq!(stable_status(display["structuredContent"].clone()), started);
        assert!(
            display["content"][1]["text"]
                .as_str()
                .unwrap()
                .contains(&format!("Genesis: {}", hash_text(genesis.hash())))
        );
        let cli = fixture
            .cli_command()
            .arg("--data")
            .arg(&data)
            .args(["node", verb])
            .output()
            .unwrap();
        assert!(cli.status.success(), "{cli:?}");
        assert!(
            String::from_utf8(cli.stdout)
                .unwrap()
                .contains(&format!("Genesis: {}", hash_text(genesis.hash())))
        );
        let path = format!("/v1/node/{verb}");
        for transport in [Unix, Tcp] {
            assert_eq!(
                stable_status(endpoints.post(transport, &path, &allowed, "{}", 200)),
                started
            );
            assert_eq!(
                endpoints.post(transport, &path, &denied, "{}", 403),
                error("permission-denied")
            );
            assert_eq!(
                endpoints.post(transport, &path, &allowed, r#"{"head":true}"#, 400),
                error("invalid-argument")
            );
        }
    }
    let resource = |mcp: &mut super::mcp::Session| {
        let reply = mcp.request("resources/read", r#"{"uri":"nacre://status"}"#);
        assert_eq!(reply["contents"][0]["mimeType"], "application/json");
        serde_json::from_str::<Value>(reply["contents"][0]["text"].as_str().unwrap()).unwrap()
    };
    assert_eq!(stable_status(resource(&mut mcp)), started);

    let genesis_read = fixture.cli_json(&["chain", "block", "--source", "0"], 0);
    assert_eq!(genesis_read["data"]["type"], "Genesis");
    assert_eq!(genesis_read["data"]["id"], hash_text(genesis.hash()));
    fixture.grants(
        &["chain/head"],
        &["chain/block", "node/start-info", "node/status"],
    );
    let display = mcp.call("nacre_node_status", "{}");
    assert_eq!(stable_status(display["structuredContent"].clone()), started);
    assert!(
        display["content"][1]["text"]
            .as_str()
            .unwrap()
            .contains(&format!("Genesis: {}", hash_text(genesis.hash())))
    );

    fixture.grants(&["chain/head"], &["chain/head"]);
    let denied = error("permission-denied");
    assert_eq!(fixture.cli_json(&["node", "status"], 3), denied);
    assert_eq!(fixture.cli_json(&["node", "start-info"], 3), denied);
    assert_eq!(
        mcp.call("nacre_node_status", "{}")["structuredContent"],
        denied
    );
    assert_eq!(
        mcp.call("nacre_node_start_info", "{}")["structuredContent"],
        denied
    );
    assert_eq!(resource(&mut mcp), denied);
    mcp.close();
    Outcome::Passed
}

fn launch_job_status(fixture: &mut Fixture<'_>, _: &Value) -> Outcome {
    let data = fixture.data();
    let genesis = provision(&data);
    let at = publish_first(&data, &genesis, Check::All);
    fixture.grants(READS, READS);
    let mut mcp = fixture.mcp();
    assert_eq!(
        mcp.call("nacre_node_start", "{}")["structuredContent"],
        error("permission-denied")
    );
    atomic_write(
        &fixture.config().join("mcp-launch.json"),
        json!({"version":1,"principal":"fixture-mcp","data":data})
            .to_string()
            .as_bytes(),
    )
    .unwrap();
    let reply = fixture
        .reviewed_tool(&mut mcp, "node/start", r#"{"kind":"archive","check":"all"}"#)
        .unwrap();
    let job = &reply["structuredContent"];
    assert_eq!(job["ok"], true, "{job}");
    let id = job["data"]["job_id"].as_str().unwrap();
    let jobs = data.join("launch-jobs");
    let record_path = jobs.join(format!("{id}.json"));
    let record: Value = serde_json::from_slice(&fs::read(&record_path).unwrap()).unwrap();
    assert_eq!(record["principal"], "fixture-mcp");
    let mut detached = Detached::from_record(&record_path);
    mcp.close();
    let status = wait_for_status(jobs.join(format!("{id}.status")));
    if status["ok"] == false {
        detached.exited();
    }
    if bind_denied(&status) {
        assert_eq!(wait_exit(&record_path), json!({"code":3,"signal":null}));
        return Outcome::BindSkipped;
    }
    verify_status(&status, at, genesis.hash(), "archive", "all");
    let status = stable_status(status);
    assert_eq!(stable_status(fixture.cli_json(&["node", "status"], 0)), status);
    assert_eq!(stable_status(fixture.cli_json(&["node", "start-info"], 0)), status);
    assert_eq!(detached.terminate(), killed());
    let (_child, direct) = foreground(fixture, &["--kind", "archive", "--check", "all"]);
    assert_eq!(stable_status(direct), status);
    Outcome::Passed
}

pub(super) fn wait_exit(record: &Path) -> Value {
    let deadline = Instant::now() + STARTUP_WAIT;
    loop {
        let value: Value = serde_json::from_slice(&fs::read(record).unwrap()).unwrap();
        if !value["exit"].is_null() {
            return value["exit"].clone();
        }
        assert!(Instant::now() < deadline, "launch Job has no exit outcome");
        thread::sleep(Duration::from_millis(20));
    }
}
