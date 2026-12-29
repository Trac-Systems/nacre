use std::{
    thread,
    time::{Duration, Instant},
};

use nacre_order::node::Check;
use serde_json::{Value, json};

use super::{Case, Key};
use super::{
    Outcome,
    c22::{
        Detached, bind_denied, endpoints, foreground, provision, publish_first, wait_for_status,
    },
    c26::{stable_status, wait_exit},
    clients::{
        Endpoints, Fixture, Identity, Transport,
        Transport::{Tcp, Unix},
    },
    daemon_process::STARTUP_WAIT,
    error,
    fixture::{atomic_write, hash_text},
};

const STOP: &str = "node/stop";
const PATH: &str = "/v1/node/stop";
const TOOL: &str = "nacre_node_stop";
const ALLOWED: &[&str] = &["node/status", STOP];
const READER: &[&str] = &["node/status"];

pub(super) const CASES: &[Case] = &[
    Case {
        name: "stop_owner",
        covers: &[Key::Operation(STOP)],
        run: stop_owner,
    },
    Case {
        name: "stop_clients",
        covers: &[Key::Operation(STOP)],
        run: stop_clients,
    },
    Case {
        name: "stop_launch_job",
        covers: &[Key::Operation(STOP), Key::Local("nacre_node_start")],
        run: stop_launch_job,
    },
];

fn stop_owner(_: &mut Fixture<'_>, inventory: &Value) -> Outcome {
    let rows = inventory["data"]["registries"]["http"]["operations"]
        .as_array()
        .unwrap();
    let stop = rows.iter().find(|row| row["name"] == STOP).unwrap();
    assert_eq!(stop["handler_registered"], true);
    Outcome::Passed
}

fn attach(fixture: &Fixture<'_>, endpoints: &Endpoints, operations: &[&str]) -> String {
    let mut body = fixture.attach_body(Identity::Cli, operations);
    body["seconds"] = json!(60);
    endpoints.post(
        Unix,
        "/v1/auth/attach",
        &fixture.bootstrap(),
        &body.to_string(),
        200,
    )["data"]["handle"]
        .as_str()
        .unwrap()
        .into()
}

fn seed(fixture: &Fixture<'_>, phase: &str) {
    let output = fixture
        .test_command()
        .args([
            "--exact",
            "local::daemon::tests::stop::stop_fixture_child",
            "--ignored",
        ])
        .env("NACRE_C28_SEED", phase)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("1 passed"),
        "{output:?}"
    );
}

fn denied(fixture: &Fixture<'_>, endpoints: &Endpoints) {
    let handle = attach(fixture, endpoints, READER);
    let permission = error("permission-denied");
    assert_eq!(fixture.cli_json(&["node", "stop"], 3), permission);
    let mut mcp = fixture.mcp();
    assert_eq!(mcp.call(TOOL, "{}")["structuredContent"], permission);
    mcp.close();
    for transport in [Unix, Tcp] {
        assert_eq!(
            endpoints.post(transport, PATH, &handle, "{}", 403),
            permission
        );
    }
}

fn busy(fixture: &Fixture<'_>, endpoints: &Endpoints, deadline: &Value) {
    let allowed = attach(fixture, endpoints, &[STOP]);
    let expected = json!({"ok":false,"error":{
        "code":"busy","message":"The operation is busy.","hint":"","deadline":deadline
    }});
    assert_eq!(fixture.cli_json(&["node", "stop"], 3), expected);
    let mut mcp = fixture.mcp();
    let reply = match fixture.reviewed_tool(&mut mcp, STOP, "{}") {
        Ok(reply) => reply["structuredContent"].clone(),
        Err(refusal) => refusal,
    };
    assert_eq!(reply, expected);
    mcp.close();
    for transport in [Unix, Tcp] {
        assert_eq!(
            endpoints.post(transport, PATH, &allowed, "{}", 409),
            expected
        );
        assert_eq!(
            endpoints.post(transport, PATH, &allowed, r#"{"force":true}"#, 400),
            error("invalid-argument")
        );
    }
}

fn stop_clients(fixture: &mut Fixture<'_>, _: &Value) -> Outcome {
    let data = fixture.data();
    let genesis = provision(&data);
    publish_first(&data, &genesis, Check::Sample);
    assert_eq!(fixture.cli_json(&["node", "stop"], 2), error("unavailable"));
    fixture.grants(READER, READER);
    seed(fixture, "prepare");
    let (child, status) = foreground(fixture, &[]);
    if bind_denied(&status) {
        return Outcome::BindSkipped;
    }
    assert_eq!(status["ok"], true, "{status}");
    assert!(status["data"]["pending"].is_null());
    assert!(
        status["data"]["warning"]
            .as_str()
            .unwrap()
            .contains("Protected work")
    );
    denied(fixture, &endpoints(&data));
    fixture.grants(ALLOWED, ALLOWED);
    busy(fixture, &endpoints(&data), &Value::Null);
    drop(child);

    seed(fixture, "assign");
    let (child, status) = foreground(fixture, &[]);
    assert_eq!(status["ok"], true, "{status}");
    let deadline = json!({"anchor":hash_text(genesis.hash()),"start":"1","trial":"0","seal":"2",
        "draw_height":"5","first":"8","last":"18"});
    assert_eq!(status["data"]["pending"], deadline);
    busy(fixture, &endpoints(&data), &deadline);
    drop(child);

    seed(fixture, "settle");
    for transport in [None, Some(Unix), Some(Tcp)] {
        let (mut child, started) = foreground(fixture, &[]);
        assert_eq!(started["ok"], true, "{started}");
        let ack = json!({"ok":true,"data":{"accepted":true}});
        let reply = match transport {
            None => fixture.cli_json(&["node", "stop"], 0),
            Some(transport) => stop_http(fixture, &endpoints(&data), transport),
        };
        assert_eq!(reply, ack);
        let deadline = Instant::now() + STARTUP_WAIT;
        loop {
            if let Some(exit) = child.0.try_wait().unwrap() {
                assert!(exit.success(), "{exit}");
                break;
            }
            assert!(
                Instant::now() < deadline,
                "stop did not release foreground writer"
            );
            thread::sleep(Duration::from_millis(20));
        }
        Endpoints::assert_closed(&data);
    }
    Outcome::Passed
}

fn stop_http(fixture: &Fixture<'_>, endpoints: &Endpoints, transport: Transport) -> Value {
    let allowed = attach(fixture, endpoints, &[STOP]);
    endpoints.post(transport, PATH, &allowed, "{}", 200)
}

fn stop_launch_job(fixture: &mut Fixture<'_>, _: &Value) -> Outcome {
    let data = fixture.data();
    let genesis = provision(&data);
    publish_first(&data, &genesis, Check::All);
    fixture.grants(ALLOWED, ALLOWED);
    atomic_write(
        &fixture.config().join("mcp-launch.json"),
        json!({"version":1,"principal":"fixture-mcp","data":data})
            .to_string()
            .as_bytes(),
    )
    .unwrap();
    let mut mcp = fixture.mcp();
    let reply = fixture
        .reviewed_tool(&mut mcp, "node/start", r#"{"kind":"archive","check":"all"}"#)
        .unwrap();
    let job = &reply["structuredContent"];
    assert_eq!(job["ok"], true, "{job}");
    let id = job["data"]["job_id"].as_str().unwrap();
    let jobs = data.join("launch-jobs");
    let record_path = jobs.join(format!("{id}.json"));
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
    assert_eq!(status["ok"], true, "{status}");
    let mut mcp = fixture.mcp();
    assert_eq!(
        fixture.reviewed_tool(&mut mcp, STOP, "{}").unwrap()["structuredContent"],
        json!({"ok":true,"data":{"accepted":true}})
    );
    mcp.close();
    assert_eq!(wait_exit(&record_path), json!({"code":0,"signal":null}));
    detached.exited();
    Endpoints::assert_closed(&data);
    let (_child, restarted) = foreground(fixture, &["--kind", "archive", "--check", "all"]);
    assert_eq!(stable_status(restarted), stable_status(status));
    Outcome::Passed
}
