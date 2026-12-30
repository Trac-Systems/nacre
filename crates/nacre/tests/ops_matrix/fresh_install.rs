//! A fresh AgentHub install of the release executable that
//! `ci/agenthub.sh` names in `NACRE_TEST_APP`. The account has
//! only the host's files: approvals, grants, consent and agent reads. PATH names no
//! program, so no system JavaScript runtime can run. Every Hub step uses the
//! exact agenthub.json argv with `{data}` = `{home}/.nacre/data`, and the
//! Hub's own decisions come from the manifest's `run` block. The daemon
//! envelope on both listeners, CLI JSON and the real stdio tool are compared
//! for allowed and denied principals. Each step prints one `fresh_install: `
//! line for the gate log. No failure message carries command output, a reply
//! body or a header: those can hold tickets, handles and bootstrap secrets.

use std::{
    fs::{self, DirBuilder, File},
    io::{BufRead, BufReader, Read, Write},
    net::TcpStream,
    os::unix::fs::{DirBuilderExt, FileTypeExt},
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    sync::mpsc::{self, Receiver, RecvTimeoutError},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use nacre_order::node::Select;
use nacre_replay::Stage;
use serde_json::{Value, json};

use super::{
    cargo, checked_archive,
    clients::{
        Endpoints, Identity,
        Transport::{Tcp, Unix},
        python_executable, terminal_review,
    },
    error,
    fixture::{TempTree, copy_node_catalog, copy_tokenizer, hash_text, write_node_definition},
    foreground::point,
    keyless::{self, PAYOUT, private_file},
    matrix,
    mcp::Session,
};

const APP: &str = "NACRE_TEST_APP";
const START: &str = "/run/start/argv";
const STATUS: &str = "/run/status/argv";
const GUARD: &str = "/run/stopGuard/argv";
const STOP: &str = "/run/stop/argv";
const MCP: &str = "/mcp/argv";
const TICKET: &str = "/dashboard/ticket";
const ALLOWED: &[&str] = &["chain/head", "node/status", "node/stop"];
const RESTRICTED: &[&str] = &["chain/head"];
const MINER: &[&str] = &[
    "chain/head",
    "node/status",
    "node/stop",
    "work/mining-status",
];
/// The first start extracts the runtime and replays the archive.
const STARTUP: Duration = Duration::from_secs(600);
/// How long a process that closed stdout may take to exit before it is killed.
const EXIT_WAIT: Duration = Duration::from_secs(10);
/// How long a log reader may take to finish after its process exited.
const READER_WAIT: Duration = Duration::from_secs(30);
/// Dataset setup and two rowless hits on a loaded host.
const MINING: Duration = Duration::from_secs(1_800);
/// The sidecar handshake each checked start records in `sidecar/startup.log`.
const TRANSPORT: &str = "Home router mode: off\n";
const POLICY: &str = "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; \
     img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; \
     require-trusted-types-for 'script'; trusted-types 'none'; frame-ancestors 'none'";
/// The dashboard's static routes, embedded apart from the sidecar payload.
const DASHBOARD: &str = include_str!("../../src/local/dashboard.rs");

fn step(text: &str) {
    println!("fresh_install: {text}");
}

/// A comparison whose failure names only `what`.
#[track_caller]
fn same<T: PartialEq + ?Sized>(found: &T, wanted: &T, what: &str) {
    assert!(found == wanted, "{what} differs from the expected value");
}

#[track_caller]
fn same_status(found: &Value, wanted: &Value, what: &str) {
    for reply in [found, wanted] {
        let resources = reply["data"]["resources"]
            .as_object()
            .unwrap_or_else(|| panic!("{what} has no status resources object"));
        check(
            resources.len() == 3,
            &format!("{what} has unexpected status resource fields"),
        );
        for field in ["resident_bytes", "disk_used_bytes", "graphics_bytes"] {
            let valid = resources.get(field).is_some_and(|sample| {
                sample.is_null()
                    || sample.as_str().is_some_and(|text| {
                        text.parse::<u64>()
                            .is_ok_and(|bytes| bytes.to_string() == text)
                    })
            });
            check(valid, &format!("{what} has an invalid {field} sample"));
        }
    }
    same(&matrix::stable(found), &matrix::stable(wanted), what);
}

#[track_caller]
fn check(condition: bool, what: &str) {
    assert!(condition, "{what}");
}

fn manifest() -> Value {
    serde_json::from_str(include_str!("../../../../agenthub.json")).unwrap()
}

/// One account as AgentHub gives it to the app: a home with the host's
/// `.nacre` config and `{home}/.nacre/data`, a private temporary folder, an
/// empty PATH and captured logs. The tree root keeps the stop-fixture layout.
struct Install {
    tree: TempTree,
    app: PathBuf,
    home: PathBuf,
    config: PathBuf,
    data: PathBuf,
    path: PathBuf,
    logs: PathBuf,
}

impl Install {
    fn new(app: &Path) -> Self {
        let tree = TempTree::new();
        let home = tree.0.join("account");
        let config = home.join(".nacre");
        let data = config.join("data");
        let path = tree.0.join("bin");
        let logs = tree.0.join("logs");
        for dir in [&home, &config, &data, &path, &logs, &tree.0.join("tmp")] {
            DirBuilder::new().mode(0o700).create(dir).unwrap();
        }
        private_file(
            &config.join("approvals.json"),
            &json!({"version": 1, "data": data}),
        );
        Self {
            app: app.to_owned(),
            tree,
            home,
            config,
            data,
            path,
            logs,
        }
    }

    fn root(&self) -> &Path {
        &self.tree.0
    }

    /// The release executable in the clean account environment.
    fn command(&self) -> Command {
        let mut command = Command::new(&self.app);
        self.account_environment(&mut command);
        command
    }

    fn account_environment(&self, command: &mut Command) {
        command
            .env_clear()
            .env("HOME", &self.home)
            .env("TMPDIR", self.root().join("tmp"))
            .env("PATH", &self.path)
            .current_dir(&self.home)
            .stdin(Stdio::null());
    }

    fn review_mcp_stop(&self) -> String {
        let python = PathBuf::from(python_executable());
        let python = if python.components().count() == 1 {
            let path = std::env::var_os("PATH").unwrap_or_default();
            std::env::split_paths(&path)
                .map(|dir| dir.join(&python))
                .find(|candidate| candidate.is_file())
                .expect("find the host Python for the private terminal")
        } else {
            python
        };
        let mut command = Command::new(std::path::absolute(python).unwrap());
        self.account_environment(&mut command);
        terminal_review(command, &self.app, &self.data, "node/stop", "{}", "mcp")
            .unwrap_or_else(|_| panic!("the private terminal did not approve the MCP node stop"))
    }

    /// The agenthub.json argv at `entry`, with `{binary}` and `{data}`.
    fn hub(&self, entry: &str) -> Command {
        let mut argv = manifest()
            .pointer(entry)
            .unwrap()
            .as_array()
            .unwrap()
            .clone()
            .into_iter();
        assert_eq!(argv.next().unwrap(), "{binary}");
        let mut command = self.command();
        for argument in argv {
            match argument.as_str().unwrap() {
                "{data}" => command.arg(&self.data),
                text => command.arg(text),
            };
        }
        command
    }

    fn hub_json(&self, entry: &str) -> Command {
        let mut command = self.hub(entry);
        command.arg("--json");
        command
    }

    /// Run to completion and keep both streams in the captured log. A wrong
    /// exit names `what` and the code only.
    fn output(&self, mut command: Command, exit: i32, what: &str) -> Output {
        let output = command
            .output()
            .unwrap_or_else(|_| panic!("{what} did not start"));
        let mut log = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.logs.join("commands.log"))
            .expect("open the command log");
        log.write_all(&output.stdout)
            .expect("write the command log");
        log.write_all(&output.stderr)
            .expect("write the command log");
        let code = output.status.code();
        assert!(
            code == Some(exit),
            "{what} exited with {code:?}, expected {exit}"
        );
        output
    }

    fn json(&self, command: Command, exit: i32, what: &str) -> Value {
        let output = self.output(command, exit, what);
        serde_json::from_slice(&output.stdout).unwrap_or_else(|_| panic!("{what} printed no JSON"))
    }

    fn cli(&self, args: &[&str], exit: i32) -> Value {
        let mut command = self.command();
        command
            .args(["--json", "--data"])
            .arg(&self.data)
            .args(args);
        self.json(command, exit, &args.join(" "))
    }

    fn grants(&self, network: u32, scopes: &[(Identity, &[&str])]) {
        let client = |identity: Identity| match identity {
            Identity::Cli => "cli",
            Identity::Mcp => "mcp",
            Identity::Dashboard => "dashboard",
        };
        let rows: Vec<_> = scopes
            .iter()
            .map(|(identity, operations)| {
                json!({"principal":identity.principal(),"client":client(*identity),
                    "network":network,"fork":0,"operations":operations})
            })
            .collect();
        private_file(
            &self.config.join("grants.json"),
            &json!({"version":1,"grants":rows}),
        );
    }

    fn bootstrap(&self) -> String {
        fs::read_to_string(self.data.join("api.token")).expect("read the bootstrap file")
    }

    fn endpoints(&self) -> Endpoints {
        let port = fs::read_to_string(self.data.join("api.port"))
            .unwrap()
            .parse()
            .unwrap();
        Endpoints {
            tcp: std::net::SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, port),
            unix: Endpoints::private_endpoint(&self.data),
        }
    }

    fn attach(&self, network: u32, identity: Identity, client: &str, scope: &[&str]) -> String {
        let body = json!({"principal":identity.principal(),"client":client,"network":network,
            "fork":0,"operations":scope,"seconds":600});
        self.endpoints().post(
            Unix,
            "/v1/auth/attach",
            &self.bootstrap(),
            &body.to_string(),
            200,
        )["data"]["handle"]
            .as_str()
            .expect("an attached handle")
            .to_owned()
    }

    /// A checked node start: the release process and its startup line, after
    /// the sidecar recorded its transport handshake. A start whose sidecar
    /// failed still serves the API, so the line alone proves nothing.
    fn start(&self, command: Command, name: &str) -> (Running, String) {
        let log = self.data.join("sidecar/startup.log");
        match fs::remove_file(&log) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => panic!("cannot clear the startup log before {name}"),
        }
        let (running, line) = Running::spawn(&self.logs, command, name, STARTUP);
        check(
            transport_ready(&fs::read_to_string(&log).unwrap_or_default()),
            &format!("{name} started without its sidecar transport"),
        );
        (running, line)
    }
}

/// True if a startup log records the successful sidecar handshake.
fn transport_ready(log: &str) -> bool {
    log == TRANSPORT
}

/// A long-running release process with captured stdout and stderr. The guard
/// owns the child from the moment it is spawned, so every early return or
/// failure kills and reaps it.
struct Running {
    child: Child,
    reader: Option<(JoinHandle<()>, Receiver<()>)>,
}

impl Running {
    /// Spawn and wait up to `timeout` for the first stdout line. A timeout
    /// or an end of stdout before the line fails, and the guard kills the
    /// process instead of leaving it or waiting on it without a bound.
    fn spawn(logs: &Path, mut command: Command, name: &str, timeout: Duration) -> (Self, String) {
        let stderr = File::create(logs.join(format!("{name}.err"))).expect("create the stderr log");
        let mut stdout_log =
            File::create(logs.join(format!("{name}.out"))).expect("create the stdout log");
        let child = command
            .stdout(Stdio::piped())
            .stderr(stderr)
            .spawn()
            .unwrap_or_else(|_| panic!("{name} did not start"));
        let mut running = Self {
            child,
            reader: None,
        };
        let stdout = running.child.stdout.take().expect("piped stdout");
        let (send, receive) = mpsc::channel();
        let (finished, done) = mpsc::channel();
        let reader = thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            let mut line = String::new();
            let _ = reader.read_line(&mut line);
            let _ = stdout_log.write_all(line.as_bytes());
            let _ = send.send(line);
            let _ = std::io::copy(&mut reader, &mut stdout_log);
            let _ = finished.send(());
        });
        running.reader = Some((reader, done));
        match receive.recv_timeout(timeout) {
            Ok(line) if !line.is_empty() => (running, line),
            Ok(_) | Err(RecvTimeoutError::Disconnected) => {
                let status = running.exit_within(EXIT_WAIT);
                panic!("{name} closed stdout before its startup line ({status})");
            }
            Err(RecvTimeoutError::Timeout) => {
                panic!("{name} printed no startup line within {timeout:?}")
            }
        }
    }

    /// The exit status within `limit`, else "still running" (the guard
    /// then kills it).
    fn exit_within(&mut self, limit: Duration) -> String {
        let end = Instant::now() + limit;
        loop {
            match self.child.try_wait() {
                Ok(Some(status)) => return status.to_string(),
                Ok(None) if Instant::now() < end => thread::sleep(Duration::from_millis(50)),
                Ok(None) => return "still running".to_owned(),
                Err(_) => return "unknown status".to_owned(),
            }
        }
    }

    fn assert_running(&mut self) {
        check(
            matches!(self.child.try_wait(), Ok(None)),
            "the node exited early",
        );
    }

    /// The node drained and exited, and its stdout log is complete.
    fn wait(mut self) {
        let end = Instant::now() + Duration::from_secs(300);
        loop {
            if let Some(status) = self.child.try_wait().expect("poll the node") {
                assert!(status.success(), "the node exited with {status}");
                check(
                    self.join_reader(READER_WAIT),
                    "the node's stdout stayed open",
                );
                return;
            }
            check(Instant::now() < end, "the node did not drain");
            thread::sleep(Duration::from_millis(100));
        }
    }

    /// Wait up to `limit` for the stdout copy to end. A grandchild holding
    /// the pipe keeps it open, so the wait is bounded.
    fn join_reader(&mut self, limit: Duration) -> bool {
        let Some((reader, done)) = self.reader.take() else {
            return true;
        };
        match done.recv_timeout(limit) {
            Ok(()) | Err(RecvTimeoutError::Disconnected) => {
                let _ = reader.join();
                true
            }
            Err(RecvTimeoutError::Timeout) => false,
        }
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        self.join_reader(READER_WAIT);
    }
}

fn app() -> PathBuf {
    let app =
        PathBuf::from(std::env::var_os(APP).expect("set NACRE_TEST_APP to the release executable"));
    assert!(app.is_absolute(), "NACRE_TEST_APP must be absolute");
    app
}

fn money_tools(inventory: &Value) -> Vec<String> {
    let mut tools: Vec<String> = inventory["registries"]["mcp"]["operations"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|operation| operation["money_sensitive"] == true)
        .map(|operation| operation["spelling"].as_str().unwrap().to_owned())
        .collect();
    tools.sort();
    tools
}

/// AgentHub's `run.status.running` selector and `run.stopGuard.expect`
/// expression on a JSON reply: an optional `!`, then a dotted path, with
/// JavaScript truthiness.
pub(super) fn hub_expression(expression: &str, reply: &Value) -> bool {
    let (negate, path) = match expression.strip_prefix('!') {
        Some(path) => (true, path),
        None => (false, expression),
    };
    let value = path
        .split('.')
        .try_fold(reply, |value, key| value.get(key))
        .unwrap_or(&Value::Null);
    let truthy = match value {
        Value::Null => false,
        Value::Bool(value) => *value,
        Value::Number(number) => number.as_f64().is_some_and(|value| value != 0.0),
        Value::String(text) => !text.is_empty(),
        Value::Array(_) | Value::Object(_) => true,
    };
    truthy != negate
}

#[test]
#[ignore = "needs NACRE_TEST_APP; ci/agenthub.sh runs it in the loopback sandbox"]
fn fresh_install() {
    let app = app();
    let manifest = manifest();
    let install = Install::new(&app);
    check(
        fs::read_dir(&install.path).unwrap().count() == 0,
        "PATH is empty",
    );
    step("fresh account with an empty PATH: no node, npm, bare, deno or bun");

    let version = install.output(
        {
            let mut command = install.command();
            command.arg("--version");
            command
        },
        0,
        "--version",
    );
    same(
        version.stdout.as_slice(),
        format!("nacre {}\n", env!("CARGO_PKG_VERSION")).as_bytes(),
        "--version",
    );
    let inventory = {
        let mut command = install.command();
        command.args(["interface", "inventory", "--json"]);
        install.json(command, 0, "interface inventory")
    };
    let declared: Vec<String> =
        serde_json::from_value(manifest["permissions"]["moneyTools"].clone()).unwrap();
    same(
        &money_tools(&inventory["data"]),
        &declared,
        "the money tools",
    );
    let source = Command::new(env!("CARGO_BIN_EXE_nacre"))
        .args(["interface", "inventory", "--json"])
        .output()
        .unwrap();
    let source: Value = serde_json::from_slice(&source.stdout).unwrap();
    same(
        &inventory,
        &source,
        "the artifact's inventory (stale artifact)",
    );
    same(
        &manifest["permissions"]["network"],
        &json!([
            "p2p",
            "localhost",
            "github.com",
            "release-assets.githubusercontent.com"
        ]),
        "permissions.network",
    );
    step(&format!(
        "version {} and {} declared money tools match the interface inventory",
        env!("CARGO_PKG_VERSION"),
        declared.len()
    ));

    let (miner, mut secrets) = work_modes(&app);
    secrets.extend(hub_lifecycle(&install, &manifest, &declared));
    let files = scan(install.root(), &secrets, &[install.data.join("api.token")])
        + scan(miner.root(), &secrets, &[miner.data.join("api.token")]);
    step(&format!(
        "{files} files of both accounts and every captured log hold none of {} tickets, cookies, \
         CSRF tokens, handles or bootstrap secrets",
        secrets.len()
    ));
}

/// Full-mode search and light-mode checks on the release executable: a
/// keyless `mining run` mines on the fresh genesis, a restarted node replays
/// its blocks, and this test's own build checks every header again. Returns
/// the account and the bootstrap secret of each start for the scan.
fn work_modes(app: &Path) -> (Install, Vec<String>) {
    let miner = Install::new(app);
    let genesis = write_node_definition(&miner.data);
    copy_node_catalog(&miner.data);
    copy_tokenizer(&miner.data);
    let network = genesis.network.id();
    miner.grants(network, &[(Identity::Cli, MINER)]);
    private_file(
        &miner.config.join("mining.json"),
        &json!({"version":1,"payout":keyless::hex(PAYOUT),"isolated":true}),
    );
    let started = Instant::now();
    let mut command = miner.command();
    command
        .args(["--json", "mining", "run", "--data"])
        .arg(&miner.data)
        .args(["--payout", &keyless::hex(PAYOUT)]);
    let (mut running, line) = miner.start(command, "mining");
    let mut secrets = vec![miner.bootstrap()];
    let report: Value =
        serde_json::from_str(&line).unwrap_or_else(|_| panic!("mining run printed no JSON"));
    check(report["ok"] == true, "mining run did not start");
    same(
        &report["data"]["payout"],
        &json!(keyless::hex(PAYOUT)),
        "the mining payout",
    );
    let mut height = 0;
    while height < 2 {
        check(started.elapsed() < MINING, "no second mined block");
        running.assert_running();
        let head = miner.cli(&["chain", "head"], 0);
        height = head["data"]["height"]
            .as_str()
            .and_then(|height| height.parse().ok())
            .expect("a head height");
        thread::sleep(Duration::from_secs(1));
    }
    let status = miner.cli(&["work", "mining-status", &keyless::hex(PAYOUT)], 0);
    check(status["data"]["active"] == true, "mining is not active");
    same(
        &miner.cli(&["node", "stop"], 0),
        &json!({"ok":true,"data":{"accepted":true}}),
        "node stop",
    );
    running.wait();
    step(&format!(
        "mining run found {height} blocks in full mode after {:?}",
        started.elapsed()
    ));

    let mut command = miner.command();
    command
        .args(["node", "start", "--json", "--data"])
        .arg(&miner.data);
    let (running, line) = miner.start(command, "replay");
    secrets.push(miner.bootstrap());
    let started: Value =
        serde_json::from_str(&line).unwrap_or_else(|_| panic!("node start printed no JSON"));
    check(started["ok"] == true, "the replay start failed");
    let replayed: u64 = started["data"]["head"]["height"]
        .as_str()
        .and_then(|height| height.parse().ok())
        .expect("a replayed height");
    check(replayed >= height, "the restart lost mined blocks");
    same(
        &started["data"]["work"]["mode"],
        &json!("cache"),
        "the restarted work mode",
    );
    same(
        &miner.cli(&["node", "stop"], 0),
        &json!({"ok":true,"data":{"accepted":true}}),
        "node stop",
    );
    running.wait();
    let node = keyless::open_archive(&miner.data, &genesis);
    let head = node.read(Select::Head).unwrap().at();
    same(&head.height, &replayed, "the archive head");
    for height in 1..=head.height {
        let pin = node.read(Select::Height(height)).unwrap();
        check(
            pin.header().unwrap().producer == PAYOUT,
            &format!("the producer at height {height}"),
        );
    }
    drop(node);
    step(&format!(
        "a restarted node replayed {replayed} blocks in light mode, and so did this test's build; \
         both starts had their sidecar transport"
    ));
    (miner, secrets)
}

/// The Hub lifecycle on `{home}/.nacre/data`. Returns every credential the
/// sessions used: each start's bootstrap, the handles and the browser secrets.
fn hub_lifecycle(install: &Install, manifest: &Value, declared: &[String]) -> Vec<String> {
    let data = &install.data;
    let genesis = write_node_definition(data);
    copy_tokenizer(data);
    let network = genesis.network.id();
    // The Hub decides from these fields; hub_attach.rs checks the same values.
    same(
        &manifest["run"]["start"]["mode"],
        &json!("foreground"),
        "run.start.mode",
    );
    same(
        &manifest["run"]["status"]["json"],
        &json!(true),
        "run.status.json",
    );
    let running = manifest["run"]["status"]["running"]
        .as_str()
        .expect("run.status.running");
    let guard = manifest["run"]["stopGuard"]["expect"]
        .as_str()
        .expect("run.stopGuard.expect");
    same(running, "ok", "run.status.running");
    same(guard, "!data.pending", "run.stopGuard.expect");
    // A checked block from the reference traces: its RandomX work comes from
    // the reference implementation of the pin.
    let at = checked_archive::publish(
        data,
        &checked_archive::bundle(&genesis),
        Stage::MainOne,
        1..=1,
    );
    install.grants(
        network,
        &[
            (Identity::Cli, ALLOWED),
            (Identity::Mcp, ALLOWED),
            (Identity::Dashboard, &["chain/head", "node/status"]),
        ],
    );
    // An exam opening duty the stop guard must honor, staged by the fixture child.
    let duty = |phase: &str| {
        let target = Path::new(env!("CARGO_TARGET_TMPDIR")).join("ops-matrix");
        let child = cargo::executable(
            &target,
            &[
                "test",
                "--locked",
                "--bin",
                "nacre",
                "--no-run",
                "--message-format=json",
            ],
            true,
        );
        let output = install
            .tree
            .command(child)
            .args([
                "--exact",
                "local::daemon::tests::stop::stop_fixture_child",
                "--ignored",
            ])
            .env("NACRE_C28_SEED", phase)
            .env("NACRE_C28_DATA", data)
            .output()
            .unwrap();
        check(
            output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
            &format!("the fixture child failed to {phase} the duty"),
        );
    };
    duty("prepare");
    duty("assign");
    step("provisioned {home}/.nacre/data with a reference block and a pending exam duty");

    // Foreground start with the exact run.start argv and captured logs.
    let (mut writer, line) = install.start(install.hub(START), "writer");
    check(!line.trim().is_empty(), "run.start printed no status");
    let token = install.bootstrap();
    let cache = install.home.join(if cfg!(target_os = "macos") {
        "Library/Caches/nacre/runtime"
    } else {
        ".cache/nacre/runtime"
    });
    let entries: Vec<_> = fs::read_dir(&cache)
        .expect("the runtime cache")
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| !name.starts_with('.'))
        .collect();
    check(entries.len() == 1, "one extracted runtime");
    check(
        entries[0].starts_with(&format!("{}-", env!("CARGO_PKG_VERSION"))),
        "the runtime is named by version",
    );
    check(
        cache.join(&entries[0]).join("sidecar/bare").is_file(),
        "the extracted runtime has Bare",
    );
    let read = install.json(install.hub(STATUS), 0, "run.status");
    check(
        hub_expression(running, &read),
        "run.status.running does not select the running node",
    );
    same(
        &read["data"]["head"],
        &point(network, at.height, at.block_id),
        "the served head",
    );
    same(
        &read["data"]["work"]["mode"],
        &json!("cache"),
        "the work mode",
    );
    let deadline = json!({"anchor":hash_text(genesis.hash()),"start":"1","trial":"0","seal":"2",
        "draw_height":"5","first":"8","last":"18"});
    same(&read["data"]["pending"], &deadline, "the pending deadline");
    let guarded = install.json(install.hub(GUARD), 0, "run.stopGuard");
    same(
        &guarded,
        &json!({"ok":true,"data":{"running":true,"pending":deadline}}),
        "run.stopGuard",
    );
    check(
        !hub_expression(guard, &guarded),
        "run.stopGuard.expect allows a stop during the pending duty",
    );
    step(&format!(
        "run.start extracted runtime {} with its sidecar transport and serves the reference \
         block; run.status selects it as running",
        entries[0]
    ));

    // Reattach: the same command reuses the one writer.
    install.output(install.hub(START), 0, "run.start again");
    same_status(
        &install.json(install.hub_json(START), 0, "run.start --json again"),
        &read,
        "run.start --json again",
    );
    check(install.bootstrap() == token, "a second writer started");
    writer.assert_running();
    step("run.start again attached to the standalone writer");

    let mut secrets = vec![token];
    secrets.extend(default_status_refusals(install, network));
    drop(writer);
    private_file(
        &install.config.join("agent-reads.json"),
        &json!({"version":1,"reads":["node/status"]}),
    );
    let (mut writer, _) = install.start(install.hub(START), "writer-with-agent-reads");
    secrets.push(install.bootstrap());

    // The stop guard blocks the pending duty on every client.
    let cli = install.attach(network, Identity::Cli, "cli", ALLOWED);
    let mcp_handle = install.attach(network, Identity::Mcp, "mcp", ALLOWED);
    let denied = install.attach(network, Identity::Cli, "cli", RESTRICTED);
    let mut stdio = install.hub(MCP);
    stdio.stderr(File::create(install.logs.join("mcp.err")).expect("create the MCP stderr log"));
    let mut mcp = Session::open_stdio(stdio, "fresh-install");
    let tools = mcp.request("tools/list", "{}");
    let listed: Vec<_> = tools["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tool| tool["name"].as_str().unwrap().to_owned())
        .collect();
    for name in declared {
        check(listed.contains(name), &format!("MCP lacks {name}"));
    }
    check(
        !listed.iter().any(|name| name.contains("ticket")),
        "MCP lists a ticket tool",
    );
    let status_tool = mcp.call("nacre_node_status", "{}");
    let busy = json!({"ok":false,"error":{
        "code":"busy","message":"The operation is busy.","hint":"","deadline":deadline
    }});
    let endpoints = install.endpoints();
    check(
        endpoints.tcp.ip().is_loopback(),
        "the TCP listener is loopback",
    );
    for transport in [Unix, Tcp] {
        same_status(
            &endpoints.post(transport, "/v1/node/status", &cli, "{}", 200),
            &read,
            "node/status for the CLI handle",
        );
        same_status(
            &endpoints.post(transport, "/v1/node/status", &mcp_handle, "{}", 200),
            &status_tool["structuredContent"],
            "node/status for the MCP handle",
        );
        same(
            &endpoints.post(transport, "/v1/node/stop", &cli, "{}", 409),
            &busy,
            "the busy node/stop",
        );
        for path in ["/v1/node/status", "/v1/node/stop"] {
            same(
                &endpoints.post(transport, path, &denied, "{}", 403),
                &error("permission-denied"),
                "a denied listener call",
            );
        }
    }
    step("the operator's agent-reads.json allows node/status after restart");
    install.output(install.hub(STOP), 3, "the guarded run.stop");
    same(
        &install.json(install.hub_json(STOP), 3, "run.stop --json"),
        &busy,
        "the busy run.stop",
    );
    let stop_tool = "nacre_node_stop";
    let unreviewed = mcp.call(stop_tool, "{}");
    same(
        &unreviewed["isError"],
        &json!(true),
        "the unreviewed stop result",
    );
    same(
        &unreviewed["structuredContent"]["error"]["code"],
        &json!("human-action-required"),
        "the unreviewed stdio node stop",
    );
    let approval = install.review_mcp_stop();
    same(
        &mcp.call_decided(stop_tool, "{}", &approval)["structuredContent"],
        &busy,
        "the approved stdio node stop",
    );
    same(
        &mcp.call_decided(stop_tool, "{}", &approval)["structuredContent"]["error"]["code"],
        &json!("stale-reference"),
        "the replayed stdio node stop approval",
    );
    writer.assert_running();
    step(
        "run.stopGuard.expect blocks the stop while data.pending is set; node stop is busy on \
         both listeners, CLI and MCP with a one-use approval",
    );

    // Denied principals on the CLI and the stdio tool.
    install.grants(
        network,
        &[(Identity::Cli, RESTRICTED), (Identity::Mcp, RESTRICTED)],
    );
    same(
        &install.json(install.hub_json(START), 3, "a denied run.start"),
        &error("permission-denied"),
        "a denied run.start",
    );
    same(
        &install.json(install.hub(STATUS), 3, "a denied run.status"),
        &error("permission-denied"),
        "a denied run.status",
    );
    same(
        &install.json(install.hub_json(STOP), 3, "a denied run.stop"),
        &error("permission-denied"),
        "a denied run.stop",
    );
    for tool in ["nacre_node_status", "nacre_node_stop"] {
        same(
            &mcp.call(tool, "{}")["structuredContent"],
            &error("permission-denied"),
            "a denied stdio tool",
        );
    }
    mcp.close();
    install.grants(
        network,
        &[
            (Identity::Cli, ALLOWED),
            (Identity::Mcp, ALLOWED),
            (Identity::Dashboard, &["chain/head", "node/status"]),
        ],
    );
    writer.assert_running();
    step("denied principals get permission-denied from the CLI, the stdio tool and both listeners");

    secrets.extend([cli, mcp_handle, denied]);
    secrets.extend(hosted_consent(install, network, &read));
    secrets.extend(dashboard(install, &endpoints, &read));

    // An interrupted session, then the duty settles offline. With nothing
    // pending the guard allows the Hub's stop.
    drop(writer);
    duty("settle");
    let (writer, line) = install.start(install.hub(START), "restart");
    check(!line.trim().is_empty(), "the restart printed no status");
    secrets.push(install.bootstrap());
    let idle = install.json(install.hub(GUARD), 0, "the idle run.stopGuard");
    same(
        &install.json(install.hub(STATUS), 0, "run.status after restart")["data"]["head"],
        &read["data"]["head"],
        "the restarted head",
    );
    same(
        &idle,
        &json!({"ok":true,"data":{"running":true,"pending":null}}),
        "the idle run.stopGuard",
    );
    check(
        hub_expression(guard, &idle),
        "run.stopGuard.expect blocks the idle stop",
    );
    same(
        install
            .output(install.hub(STOP), 0, "the idle run.stop")
            .stdout
            .as_slice(),
        b"accepted: true\n".as_slice(),
        "the idle run.stop",
    );
    writer.wait();
    Endpoints::assert_closed(data);
    let stopped = install.json(install.hub(STATUS), 2, "run.status after the stop");
    same(
        &stopped["error"]["code"],
        &json!("unavailable"),
        "run.status after the stop",
    );
    check(
        !hub_expression(running, &stopped),
        "run.status.running selects a stopped node",
    );
    let stopped_guard = install.json(install.hub(GUARD), 0, "run.stopGuard after the stop");
    same(
        &stopped_guard,
        &json!({"ok":true,"data":{"running":false,"pending":null}}),
        "run.stopGuard after the stop",
    );
    check(
        hub_expression(guard, &stopped_guard),
        "run.stopGuard.expect blocks an already stopped node",
    );
    check(
        cache.join(&entries[0]).join("sidecar/bare").is_file(),
        "the runtime cache entry outlives the stop",
    );
    same(
        &manifest["update"],
        &json!({"agentGuide":"SKILL.md#update-with-agenthub","channel":"github-releases",
            "keepPrevious":true,"whenIdle":true}),
        "the update block",
    );
    step(
        "with data.pending null run.stopGuard.expect allows the stop and run.stop drained the \
         node; run.status no longer selects it; the runtime cache entry stays",
    );
    secrets
}

fn default_status_refusals(install: &Install, network: u32) -> [String; 2] {
    let endpoints = install.endpoints();
    let mcp = install.attach(network, Identity::Mcp, "mcp", ALLOWED);
    let consent = install.config.join("hub.json");
    private_file(&consent, &consent_record(network, 1, &["localhost", "p2p"]));
    let hosted = install.attach(network, Identity::Cli, "cli", ALLOWED);
    for (handle, what) in [(&mcp, "MCP node/status"), (&hosted, "hosted node/status")] {
        for transport in [Unix, Tcp] {
            let reply = endpoints.post(transport, "/v1/node/status", handle, "{}", 403);
            same(&reply["ok"], &json!(false), what);
            same(
                &reply["error"]["code"],
                &json!("human-action-required"),
                what,
            );
        }
    }
    fs::remove_file(consent).unwrap();
    step("MCP and hosted node/status require approval on both listeners with default agent reads");
    [mcp, hosted]
}

fn consent_record(network: u32, consent: u8, permissions: &[&str]) -> Value {
    json!({"version":1,"consents":[{"principal":Identity::Cli.principal(),"client":"cli",
        "network":network,"fork":0,"consent":hex([consent; 32]),"permissions":permissions,
        "requests":1,"fees":0,"spend":0,"expiry":10_000}]})
}

/// AgentHub's consent record: without `localhost` a hosted
/// handle cannot use the loopback listener. A new record needs a new
/// attachment, and the record outlives a restart because the host owns it.
/// Returns both handles.
fn hosted_consent(install: &Install, network: u32, read: &Value) -> Vec<String> {
    let path = install.config.join("hub.json");
    private_file(&path, &consent_record(network, 2, &["p2p"]));
    let endpoints = install.endpoints();
    let hosted = install.attach(network, Identity::Cli, "cli", ALLOWED);
    same_status(
        &endpoints.post(Unix, "/v1/node/status", &hosted, "{}", 200),
        read,
        "hosted node/status on the socket",
    );
    same(
        &endpoints.post(Tcp, "/v1/node/status", &hosted, "{}", 403),
        &error("permission-denied"),
        "hosted node/status without localhost",
    );
    private_file(
        &path,
        &consent_record(network, 3, &["localhost", "money", "p2p"]),
    );
    for transport in [Unix, Tcp] {
        same(
            &endpoints.post(transport, "/v1/node/status", &hosted, "{}", 403),
            &error("permission-denied"),
            "a handle from the old consent",
        );
    }
    let approved = install.attach(network, Identity::Cli, "cli", ALLOWED);
    for transport in [Unix, Tcp] {
        same_status(
            &endpoints.post(transport, "/v1/node/status", &approved, "{}", 200),
            read,
            "node/status under the new consent",
        );
    }
    // The CLI is hosted too and reads over the private socket.
    same_status(
        &install.json(install.hub(STATUS), 0, "hosted run.status"),
        read,
        "hosted run.status",
    );
    fs::remove_file(&path).unwrap();
    step("hub.json consent: no loopback without localhost, a changed consent needs a new attach");
    vec![hosted, approved]
}

fn hex(bytes: [u8; 32]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The ticket from `dashboard.ticket` output. AgentHub reads the link from
/// this command's stdout. It is the ticket's delivery channel, so it stays
/// out of the captured logs and out of every failure message.
fn dashboard_link(output: &Output, port: u16) -> String {
    check(output.status.success(), "dashboard.ticket failed");
    check(output.stderr.is_empty(), "dashboard.ticket wrote to stderr");
    let hub: Value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|_| panic!("dashboard.ticket printed no JSON"));
    check(
        hub.as_object().map(|fields| fields.len()) == Some(2),
        "dashboard.ticket printed fields beside url and expiresIn",
    );
    check(
        hub["expiresIn"]
            .as_u64()
            .is_some_and(|seconds| (1..=120).contains(&seconds)),
        "dashboard.ticket expiresIn",
    );
    let url = hub["url"]
        .as_str()
        .unwrap_or_else(|| panic!("dashboard.ticket printed no url"));
    check(url.len() <= 4096, "the dashboard link is too long");
    url.strip_prefix(&format!("http://127.0.0.1:{port}/#ticket="))
        .unwrap_or_else(|| panic!("the dashboard link leaves the loopback listener"))
        .to_owned()
}

/// The isolated `dashboard.ticket` command, the page and every static asset,
/// one exchange, then sign-out. Returns every browser secret for the scan.
fn dashboard(install: &Install, endpoints: &Endpoints, read: &Value) -> Vec<String> {
    let output = install
        .hub(TICKET)
        .output()
        .unwrap_or_else(|_| panic!("dashboard.ticket did not start"));
    let ticket = dashboard_link(&output, endpoints.tcp.port());

    let (head, _) = browser(endpoints, "GET", "/", "", "");
    check(
        head.starts_with("HTTP/1.1 200 OK\r\n"),
        "the page is not served",
    );
    check(
        head.lines()
            .any(|line| line == format!("Content-Security-Policy: {POLICY}")),
        "the page has another Content-Security-Policy",
    );
    let assets = check_assets(|route| {
        let (head, body) = browser(endpoints, "GET", route, "", "");
        let status = head
            .split(' ')
            .nth(1)
            .and_then(|code| code.parse().ok())
            .unwrap_or(0);
        let mime = head
            .lines()
            .find_map(|line| line.strip_prefix("Content-Type: "))
            .unwrap_or("")
            .to_owned();
        (status, mime, body)
    });
    let exchange = json!({ "ticket": ticket }).to_string();
    let (head, body) = browser(endpoints, "POST", "/v1/auth/exchange", "", &exchange);
    let session: Value = serde_json::from_slice(&body).expect("an exchange reply");
    check(session["ok"] == true, "the ticket exchange failed");
    let cookie = head
        .lines()
        .find_map(|line| line.strip_prefix("Set-Cookie: "))
        .expect("a session cookie");
    let (cookie, attributes) = cookie.split_once("; ").expect("cookie attributes");
    check(
        attributes.starts_with("Path=/v1/; HttpOnly; SameSite=Strict; Max-Age="),
        "the session cookie attributes",
    );
    let (_, again) = browser(endpoints, "POST", "/v1/auth/exchange", "", &exchange);
    let again: Value = serde_json::from_slice(&again).expect("a second exchange reply");
    check(
        again["error"]["code"] == "unauthenticated",
        "the ticket worked twice",
    );
    let csrf = session["data"]["csrf"].as_str().expect("a CSRF token");
    let signed_in = format!("Cookie: {cookie}\r\nX-Nacre-CSRF: {csrf}\r\n");
    let (_, status) = browser(endpoints, "POST", "/v1/node/status", &signed_in, "{}");
    let status: Value = serde_json::from_slice(&status).expect("a browser status reply");
    same(
        &status["data"]["head"],
        &read["data"]["head"],
        "the browser status",
    );
    let revoke = json!({"id": session["data"]["id"]}).to_string();
    let (head, body) = browser(endpoints, "POST", "/v1/auth/revoke", &signed_in, &revoke);
    let signed_out: Value = serde_json::from_slice(&body).expect("a sign-out reply");
    same(
        &signed_out,
        &json!({"ok":true,"data":{"accepted":true}}),
        "the sign-out",
    );
    check(
        head.contains("Set-Cookie: nacre_session=; "),
        "sign-out does not clear the cookie",
    );
    let (_, after) = browser(endpoints, "POST", "/v1/node/status", &signed_in, "{}");
    let after: Value = serde_json::from_slice(&after).expect("a status reply after sign-out");
    check(
        after["error"]["code"] == "unauthenticated",
        "the session outlived sign-out",
    );
    step(&format!(
        "dashboard.ticket: the page and its {assets} static assets equal the checkout; one \
         exchange, a second is refused, sign-out ends the session"
    ));
    vec![
        ticket,
        cookie
            .strip_prefix("nacre_session=")
            .expect("the session cookie")
            .to_owned(),
        csrf.to_owned(),
    ]
}

/// The dashboard's static routes as dashboard.rs declares them: (route,
/// Content-Type, checkout file).
fn dashboard_assets() -> Vec<(String, String, PathBuf)> {
    let constant = |name: &str| {
        let prefix = format!("const {name}: &str = \"");
        DASHBOARD
            .lines()
            .find_map(|line| line.strip_prefix(&prefix))
            .and_then(|rest| rest.split('"').next())
            .unwrap_or_else(|| panic!("dashboard.rs has no {name}"))
            .to_owned()
    };
    let rows = DASHBOARD
        .split_once("const ASSETS: &[Asset] = assets![")
        .and_then(|(_, rest)| rest.split_once("];"))
        .expect("the ASSETS table")
        .0;
    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/local/dashboard");
    rows.lines()
        .filter_map(|line| {
            let (head, file) = line.trim().trim_end_matches(',').split_once(" => ")?;
            let (route, mime) = head.strip_prefix('"')?.split_once('"')?;
            let mime = match mime.trim() {
                quoted if quoted.starts_with('"') => quoted.trim_matches('"').to_owned(),
                name => constant(name),
            };
            Some((route.to_owned(), mime, folder.join(file.trim_matches('"'))))
        })
        .collect()
}

/// Every static asset the page needs is served with its type and the
/// checkout's bytes, and so is the operation list. `fetch` returns the
/// status, Content-Type and body of one GET. Returns the asset count.
fn check_assets(fetch: impl Fn(&str) -> (u16, String, Vec<u8>)) -> usize {
    let assets = dashboard_assets();
    check(
        assets.len() >= 20 && assets.iter().any(|(route, ..)| route == "/app.js"),
        "dashboard.rs declares the assets",
    );
    let page = fs::read_to_string(&assets[0].2).expect("the checkout page");
    for reference in page
        .split(['"', '\''])
        .filter(|part| part.starts_with('/') && part.len() > 1)
    {
        check(
            assets.iter().any(|(route, ..)| route == reference),
            &format!("the page needs {reference}, which has no route"),
        );
    }
    for (route, mime, file) in &assets {
        let (status, content_type, body) = fetch(route);
        check(status == 200, &format!("{route} is not served"));
        check(
            content_type == *mime,
            &format!("{route} has another Content-Type"),
        );
        check(
            body == fs::read(file).expect("a checkout asset"),
            &format!("{route} differs from the checkout"),
        );
    }
    let (status, content_type, body) = fetch("/operations.json");
    check(
        status == 200 && content_type == "application/json",
        "/operations.json is not served",
    );
    let operations: Value = serde_json::from_slice(&body).expect("the operation list");
    same(
        &operations["version"],
        &json!(env!("CARGO_PKG_VERSION")),
        "the operation list version",
    );
    assets.len()
}

/// One same-origin browser request on the loopback listener.
fn browser(
    endpoints: &Endpoints,
    method: &str,
    path: &str,
    headers: &str,
    body: &str,
) -> (String, Vec<u8>) {
    let host = endpoints.tcp;
    let wire = if method == "GET" {
        format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n")
    } else {
        format!(
            "POST {path} HTTP/1.1\r\nHost: {host}\r\nOrigin: http://{host}\r\n\
             Sec-Fetch-Site: same-origin\r\nAccept: application/json\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\n{headers}\r\n{body}",
            body.len()
        )
    };
    let mut stream = TcpStream::connect(endpoints.tcp).expect("connect the listener");
    stream
        .write_all(wire.as_bytes())
        .expect("send a browser request");
    let mut reply = Vec::new();
    stream
        .read_to_end(&mut reply)
        .expect("read a browser reply");
    let end = reply
        .windows(4)
        .position(|part| part == b"\r\n\r\n")
        .expect("an HTTP reply");
    let body = reply.split_off(end + 4);
    let head =
        String::from_utf8(reply).unwrap_or_else(|_| panic!("a reply head that is not UTF-8"));
    (head, body)
}

/// Read every file below `root`, logs included. None may hold a secret,
/// except a bootstrap file that stores its own current token. An entry that
/// cannot be read fails the scan.
fn scan(root: &Path, secrets: &[String], token_files: &[PathBuf]) -> usize {
    let mut files = 0;
    for entry in fs::read_dir(root).unwrap_or_else(|_| panic!("cannot list {}", root.display())) {
        let entry = entry.unwrap_or_else(|_| panic!("cannot list {}", root.display()));
        let path = entry.path();
        let kind = entry
            .file_type()
            .unwrap_or_else(|_| panic!("cannot stat {}", path.display()));
        let bytes = if kind.is_dir() {
            files += scan(&path, secrets, token_files);
            continue;
        } else if kind.is_socket() {
            continue;
        } else if kind.is_symlink() {
            fs::read_link(&path)
                .unwrap_or_else(|_| panic!("cannot read the link {}", path.display()))
                .into_os_string()
                .into_encoded_bytes()
        } else if kind.is_file() {
            if token_files.contains(&path) {
                continue;
            }
            fs::read(&path).unwrap_or_else(|_| panic!("cannot read {}", path.display()))
        } else {
            panic!("an unexpected file kind at {}", path.display());
        };
        files += 1;
        for secret in secrets {
            check(!secret.is_empty(), "an empty secret");
            check(
                !bytes
                    .windows(secret.len())
                    .any(|part| part == secret.as_bytes()),
                &format!("{} holds a secret", path.display()),
            );
        }
    }
    files
}

#[cfg(test)]
mod tests {
    use std::{
        os::unix::process::ExitStatusExt,
        panic::{AssertUnwindSafe, catch_unwind},
        process::ExitStatus,
    };

    use super::*;

    const SECRET: &str = "Ab0_Ab0_Ab0_Ab0_Ab0_Ab0_Ab0_Ab0_Ab0_Ab0_Ab0";

    fn panic_text(run: impl FnOnce()) -> String {
        let payload = catch_unwind(AssertUnwindSafe(run)).expect_err("a failure");
        payload
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| {
                payload
                    .downcast_ref::<&str>()
                    .map(|text| (*text).to_owned())
            })
            .unwrap_or_default()
    }

    fn shell(script: &str) -> Command {
        let mut command = Command::new("/bin/sh");
        command.args(["-c", script]).stdin(Stdio::null());
        command
    }

    fn gone(pid: i32) -> bool {
        let pid = rustix::process::Pid::from_raw(pid).expect("a process ID");
        rustix::process::test_kill_process(pid).is_err()
    }

    fn pid(file: &Path) -> i32 {
        fs::read_to_string(file).unwrap().trim().parse().unwrap()
    }

    #[test]
    fn status_comparisons_allow_live_samples_to_change() {
        let wanted = json!({"ok":true,"data":{"head":{"height":"1"},"pending":{"first":"8"},
            "resources":{"resident_bytes":"100","disk_used_bytes":"200","graphics_bytes":null}}});
        let mut found = wanted.clone();
        found["data"]["resources"] =
            json!({"resident_bytes":"101","disk_used_bytes":"201","graphics_bytes":"0"});
        same_status(&found, &wanted, "node status");

        found["data"]["pending"]["first"] = json!("9");
        assert_eq!(
            panic_text(|| same_status(&found, &wanted, "node status")),
            "node status differs from the expected value"
        );
        found["data"]["pending"] = wanted["data"]["pending"].clone();

        let mut malformed = found.clone();
        malformed["data"]["resources"]["disk_used_bytes"] = json!(201);
        assert!(catch_unwind(|| same_status(&malformed, &wanted, "node status")).is_err());
        malformed["data"]["resources"] = json!({"resident_bytes":"101","disk_used_bytes":"201"});
        assert!(catch_unwind(|| same_status(&found, &malformed, "node status")).is_err());
    }

    #[test]
    fn failure_messages_hold_no_output_or_secret() {
        let install = Install::new(Path::new("/bin/sh"));
        let mut command = install.command();
        command.args([
            "-c",
            &format!("echo http://127.0.0.1:1/#ticket={SECRET}; echo {SECRET} >&2; exit 3"),
        ]);
        let text = panic_text(|| {
            install.output(command, 0, "the ticket command");
        });
        assert_eq!(text, "the ticket command exited with Some(3), expected 0");
        let url = format!(r#"{{"url":"http://127.0.0.1:9/#ticket={SECRET}","expiresIn":60}}"#);
        let output = |stdout: String, stderr: &str| Output {
            status: ExitStatus::from_raw(0),
            stdout: stdout.into_bytes(),
            stderr: stderr.as_bytes().to_vec(),
        };
        assert_eq!(dashboard_link(&output(url.clone(), ""), 9), SECRET);
        for (stdout, stderr, expected) in [
            (
                url.clone(),
                "warning: slow disk\n",
                "dashboard.ticket wrote to stderr",
            ),
            (
                url.replace("}", r#","extra":1}"#),
                "",
                "dashboard.ticket printed fields beside url and expiresIn",
            ),
            (
                url.clone(),
                "",
                "the dashboard link leaves the loopback listener",
            ),
        ] {
            let port = if expected.contains("leaves") { 10 } else { 9 };
            let text = panic_text(|| {
                dashboard_link(&output(stdout, stderr), port);
            });
            assert_eq!(text, expected);
            assert!(!text.contains(SECRET));
        }
        let text = panic_text(|| {
            same(
                &format!("{SECRET}a"),
                &format!("{SECRET}b"),
                "the bootstrap",
            )
        });
        assert_eq!(text, "the bootstrap differs from the expected value");
    }

    #[test]
    fn a_start_without_its_transport_fails() {
        assert!(transport_ready("Home router mode: off\n"));
        for log in [
            "",
            "Transport unavailable (sidecar startup failed).\n",
            "Transport unavailable (sidecar bundle missing).\n",
            "Home router mode: on\n",
        ] {
            assert!(!transport_ready(log), "{log}");
        }
        // A process that prints its line but leaves the stale or missing
        // startup log fails the checked start, and is killed.
        let install = Install::new(Path::new("/bin/sh"));
        DirBuilder::new()
            .mode(0o700)
            .create(install.data.join("sidecar"))
            .unwrap();
        fs::write(install.data.join("sidecar/startup.log"), TRANSPORT).unwrap();
        let pidfile = install.root().join("pid");
        let command = shell(&format!(
            "echo $$ > {}; echo started; exec sleep 600",
            pidfile.display()
        ));
        let text = panic_text(|| {
            install.start(command, "writer");
        });
        assert_eq!(text, "writer started without its sidecar transport");
        assert!(gone(pid(&pidfile)), "the process outlived the failed start");
    }

    #[test]
    fn a_stalled_start_is_killed_and_reaped() {
        let install = Install::new(Path::new("/bin/sh"));
        let pidfile = install.root().join("pid");
        let command = shell(&format!("echo $$ > {}; exec sleep 600", pidfile.display()));
        let text = panic_text(|| {
            Running::spawn(&install.logs, command, "miner", Duration::from_secs(2));
        });
        assert_eq!(text, "miner printed no startup line within 2s");
        assert!(
            gone(pid(&pidfile)),
            "the stalled process was left alive or unreaped"
        );
    }

    #[test]
    fn a_closed_stdout_does_not_hang_the_start() {
        let install = Install::new(Path::new("/bin/sh"));
        let pidfile = install.root().join("pid");
        let command = shell(&format!(
            "echo $$ > {}; exec >&-; exec sleep 600",
            pidfile.display()
        ));
        let started = Instant::now();
        let text = panic_text(|| {
            Running::spawn(&install.logs, command, "miner", STARTUP);
        });
        assert_eq!(
            text,
            "miner closed stdout before its startup line (still running)"
        );
        assert!(started.elapsed() < EXIT_WAIT + Duration::from_secs(20));
        assert!(gone(pid(&pidfile)), "the process outlived the failed start");
    }

    #[test]
    fn the_stop_decision_follows_the_manifest() {
        let manifest = manifest();
        let guard = manifest["run"]["stopGuard"]["expect"].as_str().unwrap();
        let running = manifest["run"]["status"]["running"].as_str().unwrap();
        let pending = json!({"ok":true,"data":{"pending":{"first":"8"}}});
        let idle = json!({"ok":true,"data":{"pending":null}});
        let stopped = json!({"ok":false,"error":{"code":"unavailable"}});
        assert!(!hub_expression(guard, &pending));
        assert!(hub_expression(guard, &idle));
        assert!(hub_expression(running, &pending));
        assert!(!hub_expression(running, &stopped));
        // A reversed guard would allow the stop during a duty and block it idle.
        assert!(hub_expression("data.pending", &pending));
        assert!(!hub_expression("data.pending", &idle));
        for (value, truthy) in [
            (json!(0), false),
            (json!(""), false),
            (json!([]), true),
            (json!("0"), true),
            (json!(false), false),
        ] {
            assert_eq!(hub_expression("a", &json!({ "a": value })), truthy);
        }
        assert!(!hub_expression("a.b.c", &json!({"a":{"b":7}})));
    }

    #[test]
    fn missing_dashboard_assets_fail() {
        let assets = dashboard_assets();
        assert!(assets.iter().any(|(route, mime, file)| route == "/app.js"
            && mime == "text/javascript; charset=utf-8"
            && file.ends_with("dashboard/app.js")));
        assert!(
            assets
                .iter()
                .any(|(route, mime, _)| route == "/fonts/OFL-Exo.txt"
                    && mime == "text/plain; charset=utf-8")
        );
        let served = |skip: &'static str| {
            let assets = assets.clone();
            move |route: &str| {
                if route == "/operations.json" {
                    let body = json!({"version": env!("CARGO_PKG_VERSION")}).to_string();
                    return (200, "application/json".to_owned(), body.into_bytes());
                }
                match assets.iter().find(|(path, ..)| path == route) {
                    Some((_, mime, file)) if route != skip => {
                        (200, mime.clone(), fs::read(file).unwrap())
                    }
                    _ => (404, "application/json".to_owned(), Vec::new()),
                }
            }
        };
        assert_eq!(check_assets(served("")), assets.len());
        assert_eq!(
            panic_text(|| {
                check_assets(served("/app.js"));
            }),
            "/app.js is not served"
        );
        assert_eq!(
            panic_text(|| {
                check_assets(served("/views/home.js"));
            }),
            "/views/home.js is not served"
        );
    }

    #[test]
    fn the_scan_finds_secrets_and_fails_on_unreadable_files() {
        let tree = TempTree::new();
        fs::create_dir(tree.0.join("logs")).unwrap();
        fs::write(tree.0.join("logs/mcp.err"), format!("warn {SECRET}\n")).unwrap();
        let secrets = vec![SECRET.to_owned()];
        assert_eq!(
            panic_text(|| {
                scan(&tree.0, &secrets, &[]);
            }),
            format!("{} holds a secret", tree.0.join("logs/mcp.err").display())
        );
        assert_eq!(scan(&tree.0, &secrets, &[tree.0.join("logs/mcp.err")]), 0);
        fs::write(tree.0.join("logs/mcp.err"), b"clean\n").unwrap();
        std::os::unix::fs::symlink(format!("/tmp/{SECRET}"), tree.0.join("link")).unwrap();
        assert!(
            panic_text(|| {
                scan(&tree.0, &secrets, &[]);
            })
            .ends_with("link holds a secret")
        );
        fs::remove_file(tree.0.join("link")).unwrap();
        let locked = tree.0.join("locked");
        fs::write(&locked, b"x").unwrap();
        fs::set_permissions(&locked, std::os::unix::fs::PermissionsExt::from_mode(0o000)).unwrap();
        let text = panic_text(|| {
            scan(&tree.0, &secrets, &[]);
        });
        fs::set_permissions(&locked, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
        assert_eq!(text, format!("cannot read {}", locked.display()));
        assert_eq!(scan(&tree.0, &secrets, &[]), 2);
    }
}
