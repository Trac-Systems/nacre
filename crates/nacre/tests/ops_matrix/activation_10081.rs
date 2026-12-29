//! The checked activation boundary across the daemon and both foreground clients.

use std::{fs, os::unix::fs::DirBuilderExt, path::Path};

use serde_json::{Value, json};

use super::{
    Clients, Fixture, binaries,
    clients::{
        Endpoints, Identity,
        Transport::{Tcp, Unix},
    },
    daemon_process::{ChildMode, DaemonProcess},
    error,
    fixture::{atomic_write, copy_node_catalog, copy_tokenizer, write_node_definition},
    op33::Terminal,
};

const STATUS: &str = "node/status";
const START_INFO: &str = "node/start-info";
const SIGNALS: &str = "upgrade/set-signals";
const WINDOW: &str = "upgrade/signal-window";
const REJECT: &str = "upgrade/reject";
const STOP: &str = "node/stop";
const SYNC: &str = "node/sync";
const JOB_STATUS: &str = "jobs/status";
const JOB_CANCEL: &str = "jobs/cancel";
const JOB_LIST: &str = "jobs/list";
const TAB_TOTAL: &str = "serve/tab-total";
const SCOPE: &[&str] = &[
    "chain/head",
    JOB_CANCEL,
    JOB_LIST,
    JOB_STATUS,
    START_INFO,
    STATUS,
    STOP,
    SYNC,
    TAB_TOTAL,
    REJECT,
    SIGNALS,
    WINDOW,
];

fn install_inputs(fixture: &Fixture<'_>) {
    write_node_definition(&fixture.data());
    copy_node_catalog(&fixture.data());
    copy_tokenizer(&fixture.data());
}

fn launch(fixture: &Fixture<'_>) -> (DaemonProcess, Endpoints, Value) {
    let command = fixture.test_command();
    let child = DaemonProcess::launch(
        Path::new(command.get_program()),
        fixture.root(),
        ChildMode::Activation,
    );
    let ready: Value = serde_json::from_str(&child.event()).unwrap();
    let endpoints = Endpoints {
        tcp: ready["tcp"].as_str().unwrap().parse().unwrap(),
        unix: Endpoints::private_endpoint(&fixture.data()),
    };
    assert!(endpoints.tcp.ip().is_loopback());
    (child, endpoints, ready)
}

fn compare_status(clients: &mut Clients<'_, '_>, at: &Value, message: &str) -> Value {
    let status = clients.same(STATUS, &[], json!({}));
    let start_info = clients.same(START_INFO, &[], json!({}));
    for result in [&status, &start_info] {
        assert_eq!(&result["data"]["head"], at);
        assert!(
            result["data"]["warning"]
                .as_str()
                .unwrap()
                .contains(message),
            "{result}"
        );
    }
    status
}

fn refused(clients: &mut Clients<'_, '_>, op: &str, args: &[&str], input: Value, code: &str) {
    let result = clients.http(op, &input, 409);
    assert_eq!(result["error"]["code"], code);
    assert_eq!(clients.cli(op, args, 3), result);
    // Outside the agents' read allowlist, the review on the host's terminal
    // answers the same refusal.
    assert_eq!(clients.agent(op, &input)["error"]["code"], code, "MCP {op}");
}

fn copy_tree(from: &Path, to: &Path) {
    fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(to)
        .unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let dest = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &dest);
        } else {
            fs::copy(entry.path(), dest).unwrap();
        }
    }
}

fn split_grants(fixture: &Fixture<'_>, at: &Value, scope: &[&str]) {
    let mut grants = Vec::new();
    for (name, identity) in [("cli", Identity::Cli), ("mcp", Identity::Mcp)] {
        let mut grant = fixture.attach_body(identity, scope);
        grant.as_object_mut().unwrap().remove("seconds");
        grant["fork"] = at["fork"].clone();
        atomic_write(&fixture.config().join(format!("{name}.json")), &json!({
            "version":1,"principal":identity.principal(),"network":at["network"],"fork":at["fork"],
        }).to_string().into_bytes()).unwrap();
        grants.push(grant);
    }
    atomic_write(
        &fixture.config().join("grants.json"),
        &json!({"version":1,"grants":grants})
            .to_string()
            .into_bytes(),
    )
    .unwrap();
}

#[test]
fn activation_10081() {
    let old = Fixture::new(binaries());
    install_inputs(&old);
    old.grants(SCOPE, SCOPE);
    // Agents read node status unattended. Every other request of this case
    // needs the person's approval.
    old.agent_reads(&[STATUS]);
    let (mut child, endpoints, ready) = launch(&old);
    let mut clients = Clients::new(&old, endpoints, SCOPE);
    let proposal = ready["proposal"].as_str().unwrap();
    let job = ready["job"].as_str().unwrap();
    let job_args = &["--job-id", job];
    let job_input = json!({"job_id":job});
    let lock = &ready["at"];
    assert_eq!(lock["height"], "2");
    let locked = compare_status(&mut clients, lock, "locked in for activation at 10081");
    assert!(
        locked["data"]["warning"]
            .as_str()
            .unwrap()
            .contains("8:ScoreDeposit")
    );
    let window = clients.same(
        WINDOW,
        &["--id", proposal, "--source", "head"],
        json!({"id":proposal,"source":{"head":true}}),
    );
    assert_eq!(window["data"]["live"]["lock"], "8065");
    assert_eq!(window["data"]["live"]["activation"], "10081");
    let account = "01".repeat(32);
    let signals = |at: &Value| json!({"account":account,"signals":0,"at":at});
    let args = |at: String| {
        [
            "--account".to_owned(),
            account.clone(),
            "--signals".to_owned(),
            "0".to_owned(),
            "--at".to_owned(),
            at,
        ]
    };
    let set = args(lock.to_string());
    clients.same(SIGNALS, &set.each_ref().map(String::as_str), signals(lock));
    let old_job = clients.same(JOB_STATUS, job_args, job_input.clone());
    assert_eq!(old_job["data"]["state"], "queued");
    let mut retry_input = ready["retry"].clone();
    // Each binding call counts against the same CLI grant or the MCP grant.
    retry_input["budget"]["requests"] = json!(4);
    let retry = &retry_input;
    let response = retry["response"].to_string();
    let budget = retry["budget"].to_string();
    let tab_args = &[
        "--tab",
        retry["tab"].as_str().unwrap(),
        "--response",
        &response,
        "--budget",
        &budget,
    ];
    let total = clients.cli(TAB_TOTAL, tab_args, 0);
    assert_eq!(total["data"]["type"], "SignedTotal");
    assert_eq!(clients.http(TAB_TOTAL, retry, 200), total);
    assert_eq!(clients.agent(TAB_TOTAL, retry), total);
    let follow = clients.cli(SYNC, &[], 0)["data"]["job_id"].clone();
    assert!(follow.is_string());

    let parent: Value = serde_json::from_str(&child.control("boundary")).unwrap();
    assert_eq!(parent["height"], "3");
    let stopped = compare_status(&mut clients, &parent, "Stopped before activation 4");
    assert_eq!(stopped["data"]["verified"], parent);
    assert!(
        stopped["data"]["warning"]
            .as_str()
            .unwrap()
            .contains("read-only")
    );
    let rejected = args(parent.to_string());
    refused(
        &mut clients,
        SIGNALS,
        &rejected.each_ref().map(String::as_str),
        signals(&parent),
        "unsupported",
    );
    refused(&mut clients, SYNC, &[], json!({}), "unsupported");

    let at = parent.to_string();
    let review_args = ["upgrade", "reject", proposal, "--at", &at];
    let input = json!({"proposal":proposal,"at":parent});
    let mut guarded = None;
    for listener in [Unix, Tcp] {
        for handle in [&clients.allowed, &clients.denied] {
            let response = clients.endpoints.post(
                listener,
                "/v1/upgrade/reject",
                handle,
                &input.to_string(),
                403,
            );
            assert_eq!(response["error"]["code"], "human-action-required");
            assert_eq!(guarded.get_or_insert(response.clone()), &response);
        }
    }
    assert_eq!(clients.tool(REJECT, &input), guarded.unwrap());
    assert_eq!(
        Terminal::start(&old, &review_args)
            .finish()
            .envelope(3, &[])["error"]["code"],
        "busy"
    );

    clients.refused(&[
        (STATUS, &[], json!({})),
        (START_INFO, &[], json!({})),
        (
            SIGNALS,
            &rejected.each_ref().map(String::as_str),
            signals(&parent),
        ),
    ]);
    old.grants(SCOPE, SCOPE);
    assert_eq!(clients.cli(STOP, &[], 0)["data"], json!({"accepted":true}));
    drop(clients);
    let review: Value = serde_json::from_str(&child.event()).unwrap();
    let digest = review["split"].as_str().unwrap();
    assert_eq!(digest.len(), 64);
    for text in [
        digest,
        "Unpaid service",
        "Open tab totals need new signatures",
    ] {
        assert!(review["review"].as_str().unwrap().contains(text));
    }
    let decision = old.data().join("governance/splits.json");
    for invalid in [&digest[..8], &"ff".repeat(32)] {
        assert_eq!(
            serde_json::from_str::<Value>(&child.control(invalid)).unwrap(),
            json!({"error":"cancelled"})
        );
        assert!(!decision.exists());
    }
    assert_eq!(
        serde_json::from_str::<Value>(&child.control(digest)).unwrap(),
        json!({"discarded":2})
    );
    child.stop();
    let restart = old.cli_json(&["node", "start"], 3);
    assert_eq!(restart["error"]["code"], "wrong-branch");
    assert!(
        restart["error"]["hint"]
            .as_str()
            .unwrap()
            .contains("fresh data directory")
    );

    let fresh = Fixture::new(binaries());
    install_inputs(&fresh);
    fresh.agent_reads(&[STATUS]);
    fs::DirBuilder::new()
        .mode(0o700)
        .create(fresh.data().join("governance"))
        .unwrap();
    fs::copy(decision, fresh.data().join("governance/splits.json")).unwrap();
    for name in ["proposal.header", "proposal.body"] {
        fs::copy(old.root().join(name), fresh.root().join(name)).unwrap();
    }
    // Deliberately carry the old job records over to test their domain gate.
    let records = "local-objects/job-records";
    copy_tree(&old.data().join(records), &fresh.data().join(records));
    copy_tree(&old.data().join("follow"), &fresh.data().join("follow"));
    copy_tree(
        &old.data().join("service/tabs"),
        &fresh.data().join("service/tabs"),
    );
    let (child, endpoints, ready) = launch(&fresh);
    let at = &ready["at"];
    assert_eq!(at["height"], "4");
    let fork = u32::from_le_bytes(
        blake3::Hash::from_hex(digest).unwrap().as_bytes()[..4]
            .try_into()
            .unwrap(),
    );
    assert_eq!(at["fork"], fork);
    let retired: Value =
        serde_json::from_slice(&fs::read(fresh.data().join("follow/job.json")).unwrap()).unwrap();
    assert_eq!(retired["state"], "failed");
    assert_eq!(retired["error"], "wrong-branch");
    split_grants(&fresh, at, SCOPE);
    let mut clients = Clients::at(&fresh, endpoints, SCOPE, fork);
    let status = compare_status(&mut clients, at, &format!("Selected split {digest}"));
    assert!(
        !status["data"]["warning"]
            .as_str()
            .unwrap()
            .contains("Stopped before activation")
    );
    refused(
        &mut clients,
        JOB_STATUS,
        job_args,
        job_input.clone(),
        "wrong-branch",
    );
    refused(
        &mut clients,
        JOB_CANCEL,
        job_args,
        job_input,
        "wrong-branch",
    );
    let missing_total = clients.http(TAB_TOTAL, retry, 404);
    assert_eq!(missing_total, error("not-found"));
    assert_eq!(clients.cli(TAB_TOTAL, tab_args, 3), missing_total);
    assert_eq!(
        clients.agent(TAB_TOTAL, retry)["error"]["code"],
        "not-found"
    );
    assert_eq!(
        clients.same(JOB_LIST, &[], json!({}))["data"]["items"],
        json!([])
    );
    let new_follow = clients.cli(SYNC, &[], 0);
    assert!(new_follow["data"]["job_id"].is_string());
    assert_ne!(new_follow["data"]["job_id"], follow);
    split_grants(&fresh, at, &["chain/head"]);
    assert_eq!(
        clients.cli(JOB_STATUS, job_args, 3),
        error("permission-denied")
    );
    assert_eq!(
        clients.tool(JOB_STATUS, &json!({"job_id":job}))["error"]["code"],
        "permission-denied"
    );
    assert_eq!(
        clients.cli(TAB_TOTAL, tab_args, 3),
        error("permission-denied")
    );
    assert_eq!(clients.tool(TAB_TOTAL, retry), error("permission-denied"));
    split_grants(&fresh, at, SCOPE);
    clients.cli(STOP, &[], 0);
    child.stop();
}
