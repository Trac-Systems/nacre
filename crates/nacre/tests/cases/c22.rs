use std::{
    fs,
    io::{self, BufRead, BufReader},
    path::{Path, PathBuf},
    process::{Child, Stdio},
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

use nacre_codec::Encode;
use nacre_exam::{CatalogSource, ObjectKey};
use nacre_model::Profile;
use nacre_order::node::{At, BlockInput, Check, Coordinator, Select};
use nacre_replay::Stage;
use nacre_rules::{Genesis, GenesisBundle, GenesisDocuments, ParameterTable, PoolCommitments};
#[cfg(unix)]
use rustix::process::{Pid, Signal, kill_process};
use serde_json::{Value, json};

use super::{Case, Key};
use super::{
    Outcome,
    clients::{
        Endpoints, Fixture, Identity,
        Transport::{Tcp, Unix},
        assert_private_file,
    },
    daemon_process::{IO_WAIT, STARTUP_WAIT},
    error,
    fixture::{atomic_write, copy_tokenizer, hash_text, traces, write_node_definition},
};

pub(super) const CASES: &[Case] = &[
    Case {
        name: "startup_refusals",
        covers: &[
            Key::Local("nacre node start"),
            Key::Fixture("validating node startup refusals"),
        ],
        run: startup_refusals,
    },
    Case {
        name: "checked_head",
        covers: &[Key::Operation("chain/head")],
        run: checked_head,
    },
    Case {
        name: "mcp_launch_job",
        covers: &[
            Key::Local("nacre_node_start"),
            Key::Fixture("detached launch process tracking"),
        ],
        run: mcp_launch_job,
    },
];

const ATTACH: &str = "/v1/auth/attach";
const HEAD: &str = "/v1/chain/head";
const BIND_DENIED: &str = "The operating system denied a local listener bind.";

fn at_json(at: At) -> Value {
    json!({"network":at.network,"fork":at.fork,"height":at.height.to_string(),"block_id":hash_text(at.block_id)})
}

pub(super) fn provision(data: &Path) -> Genesis {
    let genesis = write_node_definition(data);
    copy_tokenizer(data);
    genesis
}

fn writer(data: &Path, genesis: &Genesis, check: Check) -> Coordinator<impl CatalogSource> {
    let table = ParameterTable::private_tiny();
    let traces = traces();
    let pool = PoolCommitments::from_raw(
        traces
            .get(Stage::Genesis, "Pool", &genesis.pool)
            .unwrap()
            .wire(),
        traces
            .get(Stage::Genesis, "Suites", &genesis.guards)
            .unwrap()
            .wire(),
    )
    .unwrap();
    let bundle = GenesisBundle::build(
        genesis.network,
        genesis.time_ms,
        Profile::NacreTiny,
        &GenesisDocuments::pinned().unwrap(),
        &table,
        pool,
    )
    .unwrap();
    assert_eq!(&bundle.genesis, genesis);
    let tokenizer = nacre_text::Tokenizer::load(data.join("tokenizer")).unwrap();
    Coordinator::open(
        data,
        &bundle,
        &table,
        Arc::new(tokenizer),
        |key: ObjectKey, _| {
            Ok(traces
                .get(Stage::Genesis, key.kind.name(), &key.id)
                .ok()
                .map(|record| record.wire().to_vec()))
        },
        vec![],
        check,
    )
    .unwrap()
}

pub(super) fn publish_first(data: &Path, genesis: &Genesis, check: Check) -> At {
    let mut writer = writer(data, genesis, check);
    let traces = traces();
    let stage = Stage::MainOne;
    let block = traces.block(stage, 1).unwrap();
    let input = BlockInput {
        header: traces
            .get(stage, "BlockHeader", &block.id)
            .unwrap()
            .wire()
            .to_vec(),
        body: traces
            .get(stage, "BlockBody", &block.body)
            .unwrap()
            .wire()
            .to_vec(),
        payloads: Default::default(),
    };
    assert_eq!(writer.stage(input).unwrap(), block.id);
    writer.follow([]).unwrap();
    let at = writer.read(Select::Head).unwrap().at();
    assert_eq!(at.height, 1);
    assert_eq!(at.block_id, block.id);
    at
}

fn startup_refusals(fixture: &mut Fixture<'_>, _: &Value) -> Outcome {
    for kind in ["light", "sampler"] {
        assert_eq!(
            fixture.cli_json(&["node", "start", "--kind", kind, "--check", "sample"], 1)["error"]["code"],
            "invalid-argument"
        );
        assert_eq!(
            fixture.cli_json(&["node", "start", "--kind", kind, "--home-router"], 3),
            error("unsupported")
        );
    }
    assert_eq!(
        fixture.cli_json(&["node", "start", "--relay"], 3),
        error("unsupported")
    );
    assert_eq!(
        fixture.cli_json(&["node", "start", "--repo-root", "."], 1)["error"]["code"],
        "invalid-argument"
    );

    let data = fixture.data();
    let genesis = provision(&data);
    let mut invalid = genesis.clone();
    invalid.initial_state[0] ^= 1;
    let path = data.join("genesis.nbe");
    atomic_write(&path, &invalid.encode_to_vec()).unwrap();
    assert_eq!(
        fixture.cli_json(&["node", "start"], 3)["error"]["code"],
        "wrong-branch"
    );
    assert!(!data.join("chain").exists());
    assert!(!data.join("api.token").exists());
    atomic_write(&path, &genesis.encode_to_vec()).unwrap();

    let writer = writer(&data, &genesis, Check::Sample);
    assert_eq!(
        fixture.cli_json(&["node", "start"], 3)["error"]["code"],
        "busy"
    );
    assert!(!data.join("api.token").exists());
    drop(writer);
    let writer_file = data.join("chain/writer");
    fs::remove_file(&writer_file).unwrap();
    let audit = fixture.cli_json(&["node", "start", "--kind", "archive", "--check", "all"], 3);
    assert_eq!(audit["error"]["code"], "unverified");
    #[cfg(windows)]
    assert_eq!(audit["error"]["hint"], "");
    #[cfg(unix)]
    assert!(
        audit["error"]["hint"]
            .as_str()
            .unwrap()
            .contains("replay from genesis")
    );
    assert!(
        !writer_file.exists(),
        "an incompatible check mode opened the writer"
    );

    let identity = data.join("chain/00000000000000000000.nbe");
    let previous = fs::read(&identity).unwrap();
    let mut mismatch = previous.clone();
    // A fresh identity is magic, u64 sealed boundary, then the genesis.
    mismatch[b"D21-NODE-3".len() + 8] ^= 1;
    #[cfg(unix)]
    atomic_write(&identity, &mismatch).unwrap();
    #[cfg(windows)]
    {
        use nacre_host::windows::{
            commit::{Journal, StorageAllowance},
            files::{Directory, Name},
        };

        // Publish the mismatched identity with valid redo metadata so startup
        // reaches the genesis comparison after verifying the file generation.
        let directory = Directory::open_private(identity.parent().unwrap()).unwrap();
        let target = Name::native(identity.file_name().unwrap()).unwrap();
        let workspace = Name::text("redo-00000000000000000000.nbe").unwrap();
        let (mut journal, _) = Journal::open_for_recovery(
            &directory,
            &workspace,
            &target,
            StorageAllowance::UNLIMITED,
            |_| Ok(()),
            &mut |_| Ok(()),
        )
        .unwrap();
        journal
            .commit(
                mismatch.as_slice(),
                mismatch.len() as u64,
                false,
                |_| Ok(()),
                &mut |_| Ok(()),
            )
            .unwrap();
    }
    assert_eq!(
        fixture.cli_json(&["node", "start"], 3)["error"]["code"],
        "wrong-branch"
    );
    assert_eq!(fs::read(&identity).unwrap(), mismatch);
    assert!(!data.join("api.token").exists());
    Outcome::Passed
}

pub(super) struct Foreground(pub(super) Child);

impl Drop for Foreground {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

pub(super) fn foreground(fixture: &Fixture<'_>, options: &[&str]) -> (Foreground, Value) {
    let mut child = Foreground(
        fixture
            .cli_command()
            .args(["node", "start", "--json", "--data"])
            .arg(fixture.data())
            .args(options)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let stdout = child.0.stdout.take().unwrap();
    let (send, receive) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let mut line = String::new();
        BufReader::new(stdout).read_line(&mut line).unwrap();
        let _ = send.send(line);
    });
    let line = receive.recv_timeout(STARTUP_WAIT).unwrap();
    let status = serde_json::from_str(&line).unwrap();
    (child, status)
}

pub(super) fn bind_denied(status: &Value) -> bool {
    if status["error"]["message"] != BIND_DENIED {
        return false;
    }
    assert_eq!(status["error"]["code"], "unavailable");
    assert_eq!(
        std::env::var("NACRE_TEST_ALLOW_BIND_SKIP").as_deref(),
        Ok("1")
    );
    true
}

pub(super) fn endpoints(data: &Path) -> Endpoints {
    let port: u16 = fs::read_to_string(data.join("api.port"))
        .unwrap()
        .parse()
        .unwrap();
    assert_ne!(port, 0);
    Endpoints {
        tcp: std::net::SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, port),
        unix: Endpoints::private_endpoint(data),
    }
}

fn checked_head(fixture: &mut Fixture<'_>, _: &Value) -> Outcome {
    let data = fixture.data();
    let genesis = provision(&data);
    let at = publish_first(&data, &genesis, Check::Sample);
    assert_eq!(
        fixture.cli_json(&["chain", "head"], 2),
        error("unavailable")
    );
    let (mut child, started) = foreground(fixture, &[]);
    if bind_denied(&started) {
        assert_eq!(child.0.wait().unwrap().code(), Some(3));
        return Outcome::BindSkipped;
    }
    assert_eq!(started["ok"], true, "{started}");
    assert_eq!(started["data"]["kind"], "full");
    assert_eq!(started["data"]["check"], "sample");
    assert_eq!(started["data"]["head"], at_json(at));
    assert!(child.0.try_wait().unwrap().is_none());
    let endpoints = endpoints(&data);
    let expected = json!({"ok":true,"data":at_json(at)});
    fixture.grants(&["chain/head", "node/status"], &["chain/head"]);
    let token = fixture.bootstrap();
    let attach = |ops| {
        endpoints.post(
            Unix,
            ATTACH,
            &token,
            &fixture.attach_body(Identity::Cli, ops).to_string(),
            200,
        )
    };
    let head = attach(&["chain/head"]);
    let other = attach(&["node/status"]);
    let handle = |reply: &Value| reply["data"]["handle"].as_str().unwrap().to_owned();
    let mut mcp = fixture.mcp();
    assert_eq!(fixture.cli_json(&["chain", "head"], 0), expected);
    let reply = mcp.call("nacre_chain_head", "{}");
    assert_eq!(reply["structuredContent"], expected);
    assert!(reply["isError"] != true);
    for transport in [Unix, Tcp] {
        assert_eq!(
            endpoints.post(transport, HEAD, &handle(&head), "{}", 200),
            expected
        );
        assert_eq!(
            endpoints.post(transport, HEAD, &handle(&other), "{}", 403),
            error("permission-denied")
        );
        assert_eq!(
            endpoints.post(transport, HEAD, &handle(&head), r#"{"head":true}"#, 400),
            error("invalid-argument")
        );
        assert_eq!(
            endpoints.post(transport, "/v1/node/start", &handle(&head), "{}", 404),
            error("not-found")
        );
        assert_eq!(
            endpoints.post(transport, HEAD, &token, "{}", 401),
            error("unauthenticated")
        );
    }
    assert_eq!(
        endpoints.post(
            Tcp,
            ATTACH,
            &token,
            &fixture
                .attach_body(Identity::Cli, &["chain/head"])
                .to_string(),
            401
        ),
        error("unauthenticated")
    );
    fixture.grants(&["node/status"], &["node/status"]);
    assert_eq!(
        fixture.cli_json(&["chain", "head"], 3),
        error("permission-denied")
    );
    assert_eq!(
        mcp.call("nacre_chain_head", "{}")["structuredContent"],
        error("permission-denied")
    );
    mcp.close();
    assert_eq!(
        fixture.cli_json(&["node", "start", "--kind", "archive"], 3)["error"]["code"],
        "busy"
    );
    Outcome::Passed
}

pub(super) fn wait_for_status(status: PathBuf) -> Value {
    let deadline = Instant::now() + STARTUP_WAIT;
    loop {
        if let Some(reply) = read_startup_status(&status, cfg!(unix)) {
            return reply;
        }
        assert!(Instant::now() < deadline, "node did not report startup");
        thread::sleep(Duration::from_millis(20));
    }
}

fn read_startup_status(status: &Path, newline_framed: bool) -> Option<Value> {
    let raw = match fs::read_to_string(status) {
        Ok(raw) => raw,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return None,
        Err(error) => panic!("read startup status {}: {error}", status.display()),
    };
    // Windows atomically publishes the complete JSON envelope; Unix emits a line.
    let json = if newline_framed {
        raw.split_once('\n')?.0
    } else {
        &raw
    };
    Some(serde_json::from_str(json).unwrap())
}

#[test]
fn launch_status_retries_missing_files_and_reads_windows_json_without_a_newline() {
    let tree = super::fixture::TempTree::new();
    let status = tree.0.join("launch.status");
    let reply = json!({"ok": true});
    assert_eq!(read_startup_status(&status, false), None);
    atomic_write(&status, reply.to_string().as_bytes()).unwrap();
    assert_eq!(read_startup_status(&status, false), Some(reply.clone()));
    assert_eq!(read_startup_status(&status, true), None);
    atomic_write(&status, format!("{reply}\n").as_bytes()).unwrap();
    assert_eq!(read_startup_status(&status, true), Some(reply));
}

/// A launch worker owned by its detached observer. The test ends it only by
/// a confirmed termination: the observer must record the abrupt exit.
pub(super) struct Detached {
    #[cfg(unix)]
    pid: Option<Pid>,
    /// The transport record identifies the process by its PID and creation time.
    #[cfg(windows)]
    pid: Option<nacre_host::windows::process::ProcessIdentity>,
    record: PathBuf,
}

/// The exit the observer records for a worker the test terminated.
#[cfg(unix)]
pub(super) fn killed() -> Value {
    json!({"code": null, "signal": 9})
}

/// Windows has no signal. The observer records the code given to
/// `TerminateProcess` uses `STATUS_CONTROL_C_EXIT`.
#[cfg(windows)]
const TERMINATED: u32 = 0xc000_013a;

#[cfg(windows)]
pub(super) fn killed() -> Value {
    json!({"code": TERMINATED as i32, "signal": null})
}

#[cfg(windows)]
fn generation(value: &Value) -> nacre_host::windows::process::ProcessIdentity {
    nacre_host::windows::process::ProcessIdentity {
        pid: value["pid"].as_u64().unwrap().try_into().unwrap(),
        created: value["created"].as_u64().unwrap(),
    }
}

#[cfg(unix)]
fn end_worker(pid: Pid) -> std::io::Result<()> {
    kill_process(pid, Signal::KILL).map_err(Into::into)
}

#[cfg(windows)]
fn end_worker(worker: nacre_host::windows::process::ProcessIdentity) -> std::io::Result<()> {
    super::clients::process_windows::terminate_generation(worker, TERMINATED)
}

fn recorded_exit(record: &Path) -> Value {
    let value: Value = serde_json::from_slice(&fs::read(record).unwrap()).unwrap();
    value["exit"].clone()
}

impl Detached {
    pub(super) fn from_record(record: &Path) -> Self {
        let value: Value = serde_json::from_slice(&fs::read(record).unwrap()).unwrap();
        #[cfg(unix)]
        let pid = Pid::from_raw(i32::try_from(value["pid"].as_u64().unwrap()).unwrap()).unwrap();
        // The handoff released the worker before MCP replied.
        #[cfg(windows)]
        let pid = {
            assert_eq!(value["native"]["released"], true, "{value}");
            generation(&value["native"]["worker"])
        };
        Self {
            pid: Some(pid),
            record: record.to_owned(),
        }
    }

    /// The worker's announcement at a fixture barrier names this worker.
    fn announced(&self, barrier: &str) -> bool {
        let pid = self.pid.expect("live detached worker");
        #[cfg(unix)]
        return barrier == pid.as_raw_nonzero().to_string();
        #[cfg(windows)]
        return generation(&serde_json::from_str(barrier).unwrap()) == pid;
    }

    /// The worker ends by itself. Its observer records that exit.
    pub(super) fn exited(&mut self) {
        self.pid = None;
    }

    /// End the live worker and return the exit its observer recorded.
    pub(super) fn terminate(&mut self) -> Value {
        let pid = self.pid.take().expect("live detached worker");
        // Without a recorded exit the observer has not reaped this PID, so it
        // still names the worker and not a reused process.
        assert!(
            recorded_exit(&self.record).is_null(),
            "the worker ended before its termination"
        );
        end_worker(pid).unwrap();
        let exit = super::c26::wait_exit(&self.record);
        assert_eq!(
            exit,
            killed(),
            "the observer did not confirm the termination"
        );
        exit
    }
}

impl Drop for Detached {
    fn drop(&mut self) {
        let Some(pid) = self.pid.take() else { return };
        if !recorded_exit(&self.record).is_null() {
            return;
        }
        let _ = end_worker(pid);
        let deadline = Instant::now() + IO_WAIT;
        while recorded_exit(&self.record).is_null() {
            if Instant::now() >= deadline {
                // Report rather than panic while a failed case unwinds.
                eprintln!("unconfirmed termination of detached worker {pid:?}");
                return;
            }
            thread::sleep(Duration::from_millis(20));
        }
    }
}

fn mcp_launch_job(fixture: &mut Fixture<'_>, _: &Value) -> Outcome {
    let data = fixture.data();
    fixture.grants(&["chain/head"], &["chain/head"]);
    let mut mcp = fixture.mcp();
    assert_eq!(
        mcp.call("nacre_node_start", "{}")["structuredContent"],
        error("permission-denied")
    );
    let jobs = data.join("launch-jobs");
    assert!(!jobs.exists());
    let policy = fixture.config().join("mcp-launch.json");
    atomic_write(
        &policy,
        json!({"version":1,"principal":"fixture-operator","data":data})
            .to_string()
            .as_bytes(),
    )
    .unwrap();
    assert_eq!(
        mcp.call("nacre_node_start", "{}")["structuredContent"],
        error("permission-denied")
    );
    assert!(!jobs.exists());
    atomic_write(
        &policy,
        json!({"version":1,"principal":"fixture-mcp","data":data})
            .to_string()
            .as_bytes(),
    )
    .unwrap();
    let genesis = provision(&data);
    assert_eq!(
        mcp.call("nacre_node_start", "{}")["structuredContent"],
        error("human-action-required")
    );
    assert!(!jobs.exists());
    interrupted_launch(fixture, mcp, &jobs);
    let mut mcp = fixture.mcp();
    drop(writer(&data, &genesis, Check::All));
    let result = fixture
        .approved_tool(
            &mut mcp,
            "node/start",
            r#"{"kind":"archive","check":"all","home_router":true}"#,
        )
        .expect("approve archive launch");
    let result = &result["structuredContent"];
    assert_eq!(result["ok"], true, "{result}");
    let id = result["data"]["job_id"].as_str().unwrap();
    assert_eq!(blake3::Hash::from_hex(id).unwrap().to_hex().as_str(), id);
    let path = jobs.join(format!("{id}.json"));
    let record: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert_eq!(record["principal"], "fixture-mcp");
    let mut detached = Detached::from_record(&path);
    assert_eq!(
        mcp.call("nacre_node_start", r#"{"relay":true}"#)["structuredContent"],
        error("unsupported")
    );
    mcp.close();
    let status = wait_for_status(jobs.join(format!("{id}.status")));
    if status["ok"] == false {
        detached.exited();
    }
    if bind_denied(&status) {
        return Outcome::BindSkipped;
    }
    assert_eq!(status["ok"], true, "{status}");
    assert_eq!(status["data"]["kind"], "archive");
    assert_eq!(status["data"]["check"], "all");
    assert_eq!(
        fixture.cli_json(&["chain", "head"], 0)["data"],
        status["data"]["head"]
    );
    assert_private_file(&path);
    Outcome::Passed
}

/// The deterministic test pause replaces SIGSTOP. The worker passed its
/// startup gate and waits at the fixture barrier before opening the node.
const WORKER_CUT: &str = "worker-after-gate";

fn interrupted_launch(fixture: &Fixture<'_>, mut mcp: crate::mcp::Session, jobs: &Path) {
    let data = fixture.data();
    let cut = data.join("test-launch-cut");
    let paused = data.join(format!("test-launch-paused-{WORKER_CUT}"));
    atomic_write(&cut, WORKER_CUT.as_bytes()).unwrap();
    let reply = fixture
        .approved_tool(&mut mcp, "node/start", "{}")
        .expect("approve interrupted launch");
    let result = &reply["structuredContent"];
    assert_eq!(result["ok"], true, "{result}");
    let id = result["data"]["job_id"].as_str().unwrap();
    let path = jobs.join(format!("{id}.json"));
    // The guard confirms termination even if closing MCP panics.
    let mut worker = Detached::from_record(&path);
    let deadline = Instant::now() + STARTUP_WAIT;
    let announced = loop {
        match fs::read_to_string(&paused) {
            Ok(pid) => break pid,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => panic!("read the worker barrier: {error}"),
        }
        assert!(
            Instant::now() < deadline,
            "the worker never reached {WORKER_CUT}"
        );
        thread::sleep(Duration::from_millis(20));
    };
    assert!(worker.announced(&announced), "{announced}");
    // MCP exit after the handoff keeps the observer and its paused worker.
    mcp.close();
    assert!(recorded_exit(&path).is_null(), "MCP exit ended the launch");
    assert!(
        !data.join("api.token").exists(),
        "the paused worker started"
    );
    assert_eq!(worker.terminate(), killed());
    fs::remove_file(cut).unwrap();
    fs::remove_file(paused).unwrap();
}
