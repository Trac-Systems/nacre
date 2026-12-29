//! `isolated_job`: reviewed fixture agent jobs on the real foreground
//! node. A listed principal starts a fixture process group. Another
//! principal can neither start that profile nor poll or stop the job. An
//! absent profile is refused for everyone. Stop and completion drain the
//! whole group, a crash leaves it for the next start to end, and the grant's
//! usage survives both restarts. A client that only uses the
//! generic job reads sees runs settle and can cancel them.

use std::{
    fs,
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

use nacre_codec::Hash;
use nacre_order::node::At;
use nacre_replay::Stage;
use serde_json::{Value, json};

use super::{
    Clients, Fixture, binaries, checked_archive,
    clients::{
        Endpoints, Identity,
        Transport::{Tcp, Unix},
    },
    error,
    fixture::{atomic_write, copy_tokenizer, hash_text, write_node_definition},
    foreground::start,
};

const START: &str = "work/agent-start";
const STATUS: &str = "work/agent-status";
const STOP: &str = "work/agent-stop";
const AGENT: &[&str] = &[START, STATUS, STOP];
const JOBS_CANCEL: &str = "jobs/cancel";
const JOBS_STATUS: &str = "jobs/status";
/// Agent starts with only the generic job reads and cancellation.
const GENERIC: &[&str] = &[JOBS_CANCEL, JOBS_STATUS, START];
/// The scopes granted to both clients, in strictly ascending order.
const GRANTED: &[&str] = &["chain/head", JOBS_CANCEL, JOBS_STATUS, START, STATUS, STOP];
/// The operator's work grant allows five starts.
const REQUESTS: u32 = 5;
const ELAPSED_MS: u64 = 600_000;

/// A reviewed fixture that starts one child and waits for it.
const WAITING: &[u8] =
    b"#!/bin/sh\nsleep 600 &\necho \"$$ $!\" > pids.next\nmv pids.next pids\nwait\n";
/// A reviewed fixture that leaves one child behind and exits successfully.
const QUICK: &[u8] =
    b"#!/bin/sh\nsleep 600 &\necho \"$$ $!\" > pids.next\nmv pids.next pids\nexit 0\n";

fn operator() -> &'static str {
    Identity::Cli.principal()
}

fn other() -> &'static str {
    Identity::Mcp.principal()
}

fn work_account(principal: &str) -> Hash {
    blake3::derive_key("nacre/local/job-principal/v1", principal.as_bytes())
}

/// The `work/agent-start` input. The CLI takes its `agent` field.
fn agent(principal: &str, profile: &str) -> Value {
    json!({"agent":{
        "source":{"head":true},"profile":profile,"signals":0,
        "budget":{"account":hash_text(work_account(principal)),"key_id":0,"requests":20,
                  "expiry":"25","fee_cap":"0","spend_cap":"0"},
    }})
}

fn cli_agent(input: &Value) -> String {
    input["agent"].to_string()
}

fn training(data: &Path, at: At) {
    let directory = data.join("training");
    std::os::unix::fs::DirBuilderExt::mode(&mut fs::DirBuilder::new(), 0o700)
        .create(&directory)
        .unwrap();
    let grant = |principal: &str, seed: u8| {
        json!({
            "principal":principal,"network":at.network,"fork":at.fork,"account":([seed; 32]),
            "work":([seed + 1; 32]),"filing":([seed + 2; 32]),"requests":REQUESTS,"expiry":25,
            "fees":0,"device_millis":u64::from(REQUESTS) * ELAPSED_MS,
        })
    };
    atomic_write(
        &directory.join("policy.json"),
        json!({"version":1,"payout":null,"grants":[grant(operator(), 1), grant(other(), 4)]})
            .to_string()
            .as_bytes(),
    )
    .unwrap();
    let mut profiles = Vec::new();
    for (label, image, jobs) in [
        ("fixture", WAITING, 4),
        ("fixture-once", QUICK, 1),
        ("fixture-quick", QUICK, 4),
    ] {
        let digest = *blake3::hash(image).as_bytes();
        let path = directory.join(format!("profile-{}.bin", hash_text(digest)));
        atomic_write(&path, image).unwrap();
        profiles.push(json!({
            "label":label,"principals":[operator()],"image":digest,"bytes":image.len(),
            "elapsed_ms":ELAPSED_MS,"drain_ms":2000,"jobs":jobs,"processes":8,
            "rss":1u64 << 30,"scratch":65536,
        }));
    }
    atomic_write(
        &directory.join("profiles.json"),
        json!({"version":1,"profiles":profiles})
            .to_string()
            .as_bytes(),
    )
    .unwrap();
}

/// Grants for both clients. Without `shared`, MCP attaches as the second
/// principal.
fn grants(fixture: &Fixture<'_>, at: At, shared: bool) {
    let grants = [
        ("cli", operator()),
        ("mcp", if shared { operator() } else { other() }),
    ]
    .map(|(client, principal)| {
        json!({"client":client,"principal":principal,"network":at.network,"fork":at.fork,
                   "operations":GRANTED})
    });
    atomic_write(
        &fixture.config().join("grants.json"),
        json!({"version":1,"grants":grants}).to_string().as_bytes(),
    )
    .unwrap();
}

fn run(data: &Path, job: &str) -> PathBuf {
    data.join("training/agents").join(job)
}

/// The fixture's leader and child, once it has recorded them.
fn pids(data: &Path, job: &str) -> [i32; 2] {
    let path = run(data, job).join("scratch/pids");
    let until = Instant::now() + Duration::from_secs(60);
    loop {
        if let Ok(text) = fs::read_to_string(&path) {
            let pids: Vec<i32> = text
                .split_whitespace()
                .map(|pid| pid.parse().unwrap())
                .collect();
            return pids.try_into().unwrap();
        }
        assert!(Instant::now() < until, "fixture {job} never started");
        thread::sleep(Duration::from_millis(20));
    }
}

fn alive(pid: i32) -> bool {
    rustix::process::test_kill_process(rustix::process::Pid::from_raw(pid).unwrap()).is_ok()
}

fn assert_drained(data: &Path, job: &str, pids: [i32; 2]) {
    for pid in pids {
        assert!(!alive(pid), "process {pid} of job {job} outlived its group");
    }
    assert!(!run(data, job).exists(), "run directory of {job} remains");
}

fn job_id(reply: &Value) -> String {
    let id = reply["data"]["job_id"].as_str();
    let id = id.unwrap_or_else(|| panic!("{reply}"));
    assert_eq!(id.len(), 64);
    id.to_owned()
}

/// A handle for the second principal on the HTTP listeners.
fn other_handle(fixture: &Fixture<'_>, endpoints: &Endpoints) -> String {
    let mut body = fixture.attach_body(Identity::Mcp, AGENT);
    body["seconds"] = json!(600);
    let reply = endpoints.post(
        Unix,
        "/v1/auth/attach",
        &fixture.bootstrap(),
        &body.to_string(),
        200,
    );
    reply["data"]["handle"].as_str().unwrap().to_owned()
}

fn requires_approval(endpoints: &Endpoints, handle: &str, operation: &str, input: &Value) {
    let path = format!("/v1/{operation}");
    let body = input.to_string();
    let unix = endpoints.post(Unix, &path, handle, &body, 403);
    let tcp = endpoints.post(Tcp, &path, handle, &body, 403);
    assert_eq!(unix, tcp, "{operation} differs between the listeners");
    assert_eq!(unix["error"]["code"], "human-action-required");
}

fn cli_job(clients: &Clients<'_, '_>, operation: &str, job: &str, exit: i32) -> Value {
    clients.cli(operation, &["--job-id", job], exit)
}

/// The operator's status of `job` on both listeners and the CLI.
fn status(clients: &Clients<'_, '_>, job: &str) -> Value {
    let input = json!({"job_id":job});
    let http = clients.http(STATUS, &input, 200);
    assert_eq!(http["ok"], true, "{http}");
    assert_eq!(cli_job(clients, STATUS, job, 0), http, "CLI {STATUS}");
    http
}

fn settled(clients: &Clients<'_, '_>, job: &str) -> Value {
    let until = Instant::now() + Duration::from_secs(60);
    loop {
        let reply = status(clients, job);
        if reply["data"]["state"] != "running" || Instant::now() > until {
            return reply;
        }
        thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn isolated_job() {
    let fixture = Fixture::new(binaries());
    let data = fixture.data();
    let genesis = write_node_definition(&data);
    copy_tokenizer(&data);
    let at = checked_archive::publish(
        &data,
        &checked_archive::bundle(&genesis),
        Stage::MainOne,
        1..=1,
    );
    training(&data, at);
    grants(&fixture, at, false);

    let Some((node, endpoints)) = start(&fixture, at) else {
        println!("Local listener bind denied for isolated agent jobs");
        return;
    };
    let mut clients = Clients::new(&fixture, endpoints, AGENT);
    let endpoints = Endpoints {
        tcp: clients.endpoints.tcp,
        unix: clients.endpoints.unix.clone(),
    };
    let second = other_handle(&fixture, &endpoints);

    // An unlisted profile is refused for every principal before any effect.
    // A profile listed only for the operator is refused for the other one.
    let absent = agent(operator(), "absent");
    let denied = clients.http(START, &absent, 403);
    assert_eq!(denied, error("permission-denied"));
    let text = cli_agent(&absent);
    assert_eq!(
        clients.cli(START, &["--agent", &text], 3),
        denied,
        "CLI absent"
    );
    let absent_other = agent(other(), "absent");
    assert_eq!(clients.tool(START, &absent_other), denied, "MCP absent");
    requires_approval(&endpoints, &second, START, &absent_other);
    let forbidden = agent(other(), "fixture");
    assert_eq!(clients.tool(START, &forbidden), denied, "MCP forbidden");
    requires_approval(&endpoints, &second, START, &forbidden);

    // The operator starts three waiting fixtures: one on each listener and
    // one through the CLI.
    let waiting = agent(operator(), "fixture");
    let [unix, tcp] = clients.http_jobs(START, &waiting);
    let text = cli_agent(&waiting);
    let cli = job_id(&clients.cli(START, &["--agent", &text], 0));
    let mut groups = Vec::new();
    for job in [&unix, &tcp, &cli] {
        let running = status(&clients, job);
        assert_eq!(running["data"]["state"], "running", "{running}");
        let started = pids(&data, job);
        assert!(started.iter().all(|&pid| alive(pid)), "{job} {started:?}");
        groups.push(started);
    }

    // The other principal can neither poll nor stop the operator's job.
    let missing = error("not-found");
    for job in [&unix, &cli] {
        let input = json!({"job_id":job});
        for operation in [STATUS, STOP] {
            assert_eq!(clients.tool(operation, &input), missing, "MCP {operation}");
            requires_approval(&endpoints, &second, operation, &input);
        }
        assert_eq!(status(&clients, job)["data"]["state"], "running");
    }
    assert!(groups.iter().flatten().all(|&pid| alive(pid)));

    // Stopping drains the whole group, the child included.
    let accepted = json!({"ok":true,"data":{"accepted":true}});
    let stopped = endpoints.post(
        Unix,
        &format!("/v1/{STOP}"),
        &clients.allowed,
        &json!({"job_id":unix}).to_string(),
        200,
    );
    assert_eq!(stopped, accepted);
    assert_drained(&data, &unix, groups[0]);
    assert_eq!(cli_job(&clients, STOP, &cli, 0), accepted, "CLI stop");
    assert_drained(&data, &cli, groups[2]);
    for job in [&unix, &cli] {
        assert_eq!(status(&clients, job)["data"]["state"], "cancelled");
    }
    // A repeated stop has nothing left to cancel.
    let repeated = json!({"ok":true,"data":{"accepted":false}});
    assert_eq!(cli_job(&clients, STOP, &unix, 0), repeated);

    // A fixture that exits successfully completes, and the child it left
    // behind is drained with its group.
    let quick = agent(operator(), "fixture-quick");
    let text = cli_agent(&quick);
    let quick = job_id(&clients.cli(START, &["--agent", &text], 0));
    let left = pids(&data, &quick);
    let complete = settled(&clients, &quick);
    assert_eq!(complete["data"]["state"], "complete", "{complete}");
    assert_drained(&data, &quick, left);

    // A crash leaves the remaining group running. The next start ends it
    // before serving, and the interrupted job is paused.
    clients.mcp.close();
    drop(node);
    assert!(
        groups[1].iter().all(|&pid| alive(pid)),
        "the crashed node's group is still running"
    );
    assert!(run(&data, &tcp).exists());
    grants(&fixture, at, true);
    let Some((node, endpoints)) = start(&fixture, at) else {
        panic!("the listeners bound before the restart");
    };
    assert_drained(&data, &tcp, groups[1]);
    let mut clients = Clients::new(&fixture, endpoints, AGENT);
    let paused = status(&clients, &tcp);
    assert_eq!(paused["data"]["state"], "paused", "{paused}");
    assert_eq!(clients.tool(STATUS, &json!({"job_id":tcp})), paused, "MCP");
    for (job, state) in [
        (&unix, "cancelled"),
        (&cli, "cancelled"),
        (&quick, "complete"),
    ] {
        let after = status(&clients, job);
        assert_eq!(after["data"]["state"], state, "{after}");
        assert_eq!(clients.tool(STATUS, &json!({"job_id":job})), after, "MCP");
    }

    // The same principal on MCP starts, polls and stops its fifth job.
    let started = clients.tool(START, &waiting);
    let fifth = job_id(&started);
    let group = pids(&data, &fifth);
    let running = status(&clients, &fifth);
    assert_eq!(running["data"]["state"], "running", "{running}");
    assert_eq!(clients.tool(STATUS, &json!({"job_id":fifth})), running);
    assert_eq!(
        clients.tool(STOP, &json!({"job_id":fifth})),
        accepted,
        "MCP stop"
    );
    assert_drained(&data, &fifth, group);
    let cancelled = status(&clients, &fifth);
    assert_eq!(cancelled["data"]["state"], "cancelled");
    assert_eq!(clients.tool(STATUS, &json!({"job_id":fifth})), cancelled);
    assert_eq!(cli_job(&clients, STOP, &tcp, 0), accepted, "stop paused");
    assert_eq!(status(&clients, &tcp)["data"]["state"], "cancelled");

    // Four starts before the restart and one after exhaust the grant.
    let exhausted = |clients: &mut Clients<'_, '_>| {
        let refused = clients.http(START, &waiting, 409);
        assert_eq!(refused["error"]["code"], "limit-exceeded", "{refused}");
        assert_eq!(
            clients.cli(START, &["--agent", &cli_agent(&waiting)], 3),
            refused,
            "CLI exhausted"
        );
        assert_eq!(clients.tool(START, &waiting), refused, "MCP exhausted");
        refused
    };
    let refused = exhausted(&mut clients);
    clients.mcp.close();
    drop(node);

    // A second restart keeps the same usage and the settled jobs.
    let Some((_node, endpoints)) = start(&fixture, at) else {
        panic!("the listeners bound before the second restart");
    };
    let mut clients = Clients::new(&fixture, endpoints, AGENT);
    assert_eq!(exhausted(&mut clients), refused);
    for job in [&unix, &tcp, &cli, &fifth] {
        assert_eq!(status(&clients, job)["data"]["state"], "cancelled");
    }
    assert!(
        !data
            .join("training/agents")
            .read_dir()
            .unwrap()
            .any(|_| true)
    );
    clients.mcp.close();
}

/// `jobs/status` of `job` on the Unix listener.
fn generic_status(endpoints: &Endpoints, handle: &str, job: &str) -> Value {
    let body = json!({"job_id":job}).to_string();
    endpoints.post(Unix, &format!("/v1/{JOBS_STATUS}"), handle, &body, 200)
}

/// `jobs/status` of `job` until it leaves `running`, at most 60 s.
fn generic_settled(endpoints: &Endpoints, handle: &str, job: &str) -> Value {
    let until = Instant::now() + Duration::from_secs(60);
    loop {
        let reply = generic_status(endpoints, handle, job);
        if reply["data"]["state"] != "running" || Instant::now() > until {
            return reply;
        }
        thread::sleep(Duration::from_millis(50));
    }
}

/// A client with only the generic job reads and
/// cancellation. A one-slot fixture that exits settles without any
/// `work/agent-status` and frees its slot. `jobs/cancel` drains a running
/// fixture's whole group like `work/agent-stop`.
#[test]
fn isolated_job_generic_reads() {
    let fixture = Fixture::new(binaries());
    let data = fixture.data();
    let genesis = write_node_definition(&data);
    copy_tokenizer(&data);
    let at = checked_archive::publish(
        &data,
        &checked_archive::bundle(&genesis),
        Stage::MainOne,
        1..=1,
    );
    training(&data, at);
    grants(&fixture, at, false);
    let Some((_node, endpoints)) = start(&fixture, at) else {
        println!("Local listener bind denied for generic agent job reads");
        return;
    };
    let clients = Clients::new(&fixture, endpoints, GENERIC);
    let endpoints = Endpoints {
        tcp: clients.endpoints.tcp,
        unix: clients.endpoints.unix.clone(),
    };
    let start_job = |profile: &str| {
        let input = agent(operator(), profile);
        let reply = endpoints.post(
            Unix,
            &format!("/v1/{START}"),
            &clients.allowed,
            &input.to_string(),
            200,
        );
        job_id(&reply)
    };

    // Nobody polls the agent status: the node itself records completion,
    // drains the child left behind and frees the only slot.
    for _ in 0..2 {
        let once = start_job("fixture-once");
        let left = pids(&data, &once);
        let complete = generic_settled(&endpoints, &clients.allowed, &once);
        assert_eq!(complete["data"]["state"], "complete", "{complete}");
        assert_drained(&data, &once, left);
    }

    // The generic cancellation ends the whole group before it replies.
    let waiting = start_job("fixture");
    let group = pids(&data, &waiting);
    let running = generic_status(&endpoints, &clients.allowed, &waiting);
    assert_eq!(running["data"]["state"], "running", "{running}");
    let cancel = |job: &str| {
        endpoints.post(
            Unix,
            &format!("/v1/{JOBS_CANCEL}"),
            &clients.allowed,
            &json!({"job_id":job}).to_string(),
            200,
        )
    };
    assert_eq!(
        cancel(&waiting),
        json!({"ok":true,"data":{"accepted":true}})
    );
    assert_drained(&data, &waiting, group);
    let cancelled = generic_status(&endpoints, &clients.allowed, &waiting);
    assert_eq!(cancelled["data"]["state"], "cancelled", "{cancelled}");
    assert_eq!(
        cancel(&waiting),
        json!({"ok":true,"data":{"accepted":false}})
    );
    clients.mcp.close();
}
