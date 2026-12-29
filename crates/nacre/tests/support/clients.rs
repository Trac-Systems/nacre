#[cfg(unix)]
use std::os::unix::{fs::PermissionsExt, net::UnixStream};
use std::{
    fs,
    io::{Read, Write},
    net::{SocketAddrV4, TcpStream},
    path::{Path, PathBuf},
    process::{Command, Output},
    time::Duration,
};

#[cfg(windows)]
use nacre_host::windows::{
    files::{Directory, Name, ReaderShare},
    pipe::{RENDEZVOUS_FILE, connect_api},
};

use nacre_order::node::{At, Select};
use nacre_replay::Stage;
use serde_json::{Value, json};

use super::{
    cargo,
    daemon_process::{ChildMode, DaemonProcess, IO_WAIT, STARTUP_WAIT},
    fixture::{History, TempTree, atomic_write},
    mcp::Session,
};

pub(super) struct Binaries {
    /// Windows node starts need the installed CLI and its loopback testnet.
    #[cfg(windows)]
    package: Option<windows_package::Package>,
    _tree: Option<TempTree>,
    cli: PathBuf,
    daemon: PathBuf,
    /// The console adapter that gives the CLI a real Windows console.
    #[cfg(windows)]
    adapter: PathBuf,
}

impl Binaries {
    pub(super) fn build() -> Self {
        let (tree, target) = build_target();
        Self::build_at(&target, tree)
    }

    /// Build into a caller-owned target that later runs reuse.
    #[allow(dead_code, reason = "The interface runner builds in a fresh tree.")]
    pub(super) fn build_in(target: &Path) -> Self {
        Self::build_at(target, None)
    }

    fn build_at(target: &Path, tree: Option<TempTree>) -> Self {
        let cli = cargo::build_cli(target);
        let daemon = cargo::executable(
            target,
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
        #[cfg(windows)]
        let package = windows_package::install(&daemon, &cli);
        #[cfg(windows)]
        let cli = package.as_ref().map_or(cli, |package| package.cli.clone());
        Self {
            #[cfg(windows)]
            adapter: windows_terminal::adapter(target),
            #[cfg(windows)]
            package,
            _tree: tree,
            cli,
            daemon,
        }
    }
}

/// The Windows foreground node always starts the Bare transport. It needs
/// the verified package beside the CLI and, kept local, a loopback testnet.
#[cfg(windows)]
mod windows_package {
    use std::{
        fs::{self, File},
        net::SocketAddrV4,
        path::{Path, PathBuf},
        process::{Child, Command, Stdio},
        time::{Duration, Instant},
    };

    use super::{DaemonProcess, TempTree};

    const PACKAGE: &str = "NACRE_TEST_SIDECAR_PACKAGE";
    const TESTNET_WAIT: Duration = Duration::from_secs(30);

    pub(in super::super) struct Package {
        testnet: Child,
        pub(super) bootstrap: String,
        pub(super) cli: PathBuf,
        _tree: TempTree,
    }

    impl Drop for Package {
        fn drop(&mut self) {
            let _ = self.testnet.kill();
            let _ = self.testnet.wait();
        }
    }

    pub(super) fn install(daemon: &Path, cli: &Path) -> Option<Package> {
        let Some(source) = std::env::var_os(PACKAGE) else {
            eprintln!("{PACKAGE} is not set: Windows node starts will refuse");
            return None;
        };
        let tree = TempTree::new();
        let installer = DaemonProcess::install(daemon, &tree.0, cli, Path::new(&source));
        assert_eq!(installer.event(), "installed");
        installer.stop();
        let runtime = tree.0.join("sidecar");
        let output = tree.0.join("testnet-bootstrap");
        let mut testnet = Command::new(runtime.join("bare.exe"))
            .arg(runtime.join("test/testnet.js"))
            .stdin(Stdio::piped())
            .stdout(File::create(&output).unwrap())
            .spawn()
            .expect("start the loopback Bare testnet");
        let deadline = Instant::now() + TESTNET_WAIT;
        let bootstrap = loop {
            if let Ok(text) = fs::read_to_string(&output)
                && text.ends_with('\n')
            {
                break text.trim().to_owned();
            }
            if Instant::now() >= deadline || testnet.try_wait().unwrap().is_some() {
                let _ = testnet.kill();
                panic!("the loopback Bare testnet did not report its bootstrap");
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        assert!(bootstrap.split(',').all(|entry| {
            entry
                .parse::<SocketAddrV4>()
                .is_ok_and(|address| address.ip().is_loopback())
        }));
        Some(Package {
            testnet,
            bootstrap,
            cli: tree.0.join("nacre.exe"),
            _tree: tree,
        })
    }
}

#[cfg(unix)]
fn build_target() -> (Option<TempTree>, PathBuf) {
    let tree = TempTree::new();
    let target = tree.0.join("target");
    (Some(tree), target)
}

/// Build scripts cannot run from a private fixture tree. Share the transport test CLI
/// directory below the outer Cargo target, or use the artifact directory.
/// The startup test builds the same `nacre_nt1_cli_test` CLI there.
#[cfg(windows)]
fn build_target() -> (Option<TempTree>, PathBuf) {
    match std::env::var_os("CARGO_TARGET_DIR") {
        Some(path) => (None, PathBuf::from(path).join("cli")),
        None => {
            let tree = TempTree::build_tree().expect("fixture build tree");
            let target = tree.0.join("target");
            (Some(tree), target)
        }
    }
}

pub(super) struct Fixture<'a> {
    daemon: Option<DaemonProcess>,
    tree: TempTree,
    bins: &'a Binaries,
}

#[derive(Clone, Copy)]
pub(super) enum Identity {
    Cli,
    Mcp,
    Dashboard,
}

impl Identity {
    fn name(self) -> &'static str {
        match self {
            Self::Cli => "cli",
            Self::Mcp => "mcp",
            Self::Dashboard => "dashboard",
        }
    }

    pub(super) fn principal(self) -> &'static str {
        match self {
            Self::Cli => "fixture-operator",
            Self::Mcp => "fixture-mcp",
            Self::Dashboard => "fixture-dashboard",
        }
    }
}

impl<'a> Fixture<'a> {
    pub(super) fn new(bins: &'a Binaries) -> Self {
        let tree = TempTree::new();
        let setup = DaemonProcess::launch(&bins.daemon, &tree.0, ChildMode::Prepare);
        let domain: Value = serde_json::from_str(&setup.event()).expect("fixture domain");
        setup.stop();
        assert_eq!(domain["network"], u32::from_le_bytes(*b"NT1\0"));
        // The test CLI keeps a Windows node's transport on the testnet.
        #[cfg(windows)]
        if let Some(package) = &bins.package {
            atomic_write(
                &tree.0.join("data/test-launch-bootstrap"),
                package.bootstrap.as_bytes(),
            )
            .unwrap();
        }
        Self {
            daemon: None,
            tree,
            bins,
        }
    }

    pub(super) fn root(&self) -> &Path {
        &self.tree.0
    }

    pub(super) fn data(&self) -> PathBuf {
        self.root().join("data")
    }

    pub(super) fn config(&self) -> PathBuf {
        self.root().join("account").join(".nacre")
    }

    fn command(&self, executable: impl AsRef<Path>) -> Command {
        self.tree.command(executable)
    }

    pub(super) fn cli_command(&self) -> Command {
        self.command(&self.bins.cli)
    }

    pub(super) fn test_command(&self) -> Command {
        self.command(&self.bins.daemon)
    }

    pub(super) fn cli(&self, args: &[&str]) -> Output {
        self.command(&self.bins.cli)
            .args(args)
            .output()
            .expect("run nacre CLI")
    }

    pub(super) fn cli_json(&self, args: &[&str], exit: i32) -> Value {
        let output = self
            .command(&self.bins.cli)
            .args(["--json", "--data"])
            .arg(self.data())
            .args(args)
            .output()
            .expect("run nacre CLI");
        assert_eq!(
            output.status.code(),
            Some(exit),
            "nacre {args:?}: {output:?}"
        );
        assert!(output.stderr.is_empty(), "nacre {args:?}: {output:?}");
        serde_json::from_slice(&output.stdout).expect("nacre --json envelope")
    }

    pub(super) fn mcp(&self) -> Session {
        let mut command = self.command(&self.bins.cli);
        command.arg("--data").arg(self.data());
        Session::open(command, "interface-fixture")
    }

    #[cfg(unix)]
    pub(super) fn review(
        &self,
        operation: &str,
        body: &str,
        client: &str,
    ) -> Result<String, Value> {
        terminal_review(
            self.command(python_executable()),
            &self.bins.cli,
            &self.data(),
            operation,
            body,
            client,
        )
    }

    #[cfg(windows)]
    pub(super) fn review(
        &self,
        operation: &str,
        body: &str,
        client: &str,
    ) -> Result<String, Value> {
        let request = self.root().join("approval-input.json");
        atomic_write(&request, body.as_bytes()).unwrap();
        let data = self.data();
        let args = [
            "--json",
            "--data",
            data.to_str().unwrap(),
            "approval",
            "approve",
            "--client",
            client,
            "--operation",
            operation,
            "--request",
            request.to_str().unwrap(),
        ];
        let mut command = self.command(&self.bins.cli);
        command.args(args);
        let outcome = crate::terminal::windows::run_approval(&command, &self.bins.adapter)
            .unwrap_or_else(|error| panic!("review {operation}: {error}"));
        approval_reference(operation, outcome.exit, &outcome.stdout)
    }

    pub(super) fn approved_tool(
        &self,
        session: &mut Session,
        operation: &str,
        body: &str,
    ) -> Result<Value, Value> {
        let reference = self.review(operation, body, "mcp")?;
        let tool = format!("nacre_{}", operation.replace(['/', '-'], "_"));
        // Redeeming a launch approval reopens the checked archive.
        if operation == "node/start" {
            return Ok(session.call_decided_with_timeout(&tool, body, &reference, STARTUP_WAIT));
        }
        Ok(session.call_decided(&tool, body, &reference))
    }

    /// Check the admission boundary before reviewing these exact arguments.
    #[allow(dead_code, reason = "Used by the interface coverage fixtures.")]
    pub(super) fn reviewed_tool(
        &self,
        session: &mut Session,
        operation: &str,
        body: &str,
    ) -> Result<Value, Value> {
        let tool = format!("nacre_{}", operation.replace(['/', '-'], "_"));
        let reply = session.call(&tool, body);
        assert_eq!(reply["isError"], true, "MCP {operation} without approval");
        assert_eq!(
            reply["structuredContent"]["error"]["code"], "human-action-required",
            "MCP {operation} without approval"
        );
        self.approved_tool(session, operation, body)
    }

    #[cfg(unix)]
    pub(super) fn terminal(&self, args: &[&str], prompt: &str, answer: &str) -> Value {
        let python = self.command(python_executable());
        private_terminal(python, self.bins.cli.as_os_str(), args, prompt, answer)
    }

    /// The host's read allowlist for agents in `agent-reads.json`. The
    /// daemon reads it when it starts.
    #[allow(dead_code, reason = "Only some fixtures list agent reads.")]
    pub(super) fn agent_reads(&self, reads: &[&str]) {
        atomic_write(
            &self.config().join("agent-reads.json"),
            &serde_json::to_vec(&json!({"version":1,"reads":reads})).unwrap(),
        )
        .unwrap();
    }

    /// The person's one-use approval of exactly this MCP request on the
    /// host's private terminal, as `nacre approval approve --client mcp`
    /// gives it once they type yes. The console reviews the request before
    /// it asks, so a request that its review refuses gets that refusal.
    pub(super) fn approve_mcp(&self, operation: &str, input: &Value) -> Result<String, Value> {
        let request = self.root().join("approval-request.json");
        fs::write(&request, input.to_string()).unwrap();
        let data = self.data();
        let args = [
            "--json",
            "--data",
            data.to_str().unwrap(),
            "approval",
            "approve",
            "--client",
            "mcp",
            "--operation",
            operation,
            "--request",
            request.to_str().unwrap(),
        ];
        let refused = self.approval_probe(operation, &args);
        if refused["error"]["code"] != "human-action-required" {
            return Err(refused);
        }
        let prompt = "Type yes to confirm. ";
        #[cfg(unix)]
        let outcome = match terminal_driver::unix(
            self.command(python_executable()),
            self.bins.cli.as_os_str(),
            &args,
            prompt,
            b"yes",
            true,
        ) {
            Ok(outcome) => serde_json::to_value(outcome).unwrap(),
            // The review itself needs the person: nothing to confirm.
            Err(terminal_driver::Error::Refused(terminal_driver::Refusal::PromptMissing)) => {
                return Err(refused);
            }
            Err(error) => panic!("approval of {operation}: {error}"),
        };
        #[cfg(windows)]
        let outcome = self.terminal(&args, prompt, "yes");
        assert_eq!(outcome["exit"], 0, "approval of {operation}: {outcome}");
        let approval: Value = serde_json::from_str(outcome["stdout"].as_str().unwrap())
            .unwrap_or_else(|_| panic!("approval of {operation}: {outcome}"));
        Ok(approval["data"]["id"].as_str().unwrap().to_owned())
    }

    /// Without a terminal the CLI returns the review's refusal, or
    /// human-action-required where it would ask for confirmation.
    fn approval_probe(&self, operation: &str, args: &[&str]) -> Value {
        let probe = self
            .command(&self.bins.cli)
            .args(args)
            .stdin(std::process::Stdio::null())
            .output()
            .expect("run nacre approval approve");
        let refused: Value = serde_json::from_slice(&probe.stdout)
            .unwrap_or_else(|_| panic!("approval of {operation} returned no JSON envelope"));
        assert_eq!(refused["ok"], false, "approval probe for {operation}");
        refused
    }

    /// Run one fixture child mode to completion and return its event.
    #[allow(dead_code, reason = "Only the operations matrix stages builds.")]
    pub(super) fn child_event(&self, mode: ChildMode) -> String {
        let child = self.child(mode);
        let event = child.event();
        child.stop();
        event
    }

    pub(super) fn child(&self, mode: ChildMode) -> DaemonProcess {
        DaemonProcess::launch(&self.bins.daemon, self.root(), mode)
    }

    /// Run one fixture child mode on one JSON request line and return the
    /// JSON event it answers with.
    #[cfg(unix)]
    #[allow(
        dead_code,
        reason = "The opening matrix stages disposable transactions."
    )]
    pub(super) fn child_request(&self, mode: ChildMode, request: &Value) -> Value {
        let mut child = DaemonProcess::launch(&self.bins.daemon, self.root(), mode);
        let response = child.control(&request.to_string());
        child.stop();
        serde_json::from_str(&response).unwrap()
    }

    /// Type the answer into a real console, as a person would.
    #[cfg(windows)]
    pub(super) fn terminal(&self, args: &[&str], prompt: &str, answer: &str) -> Value {
        let mut command = self.command(&self.bins.cli);
        command.args(args);
        windows_terminal::run(&command, &self.bins.adapter, prompt, answer)
    }

    pub(super) fn start(&mut self) -> Option<Endpoints> {
        assert!(self.daemon.is_none(), "stop before starting the fixture");
        let mut daemon = DaemonProcess::launch(&self.bins.daemon, self.root(), ChildMode::Listen);
        let event = daemon.event();
        if event == "bind-denied" {
            assert_eq!(
                std::env::var("NACRE_TEST_ALLOW_BIND_SKIP").as_deref(),
                Ok("1")
            );
            daemon.stop();
            return None;
        }
        let tcp: SocketAddrV4 = event
            .parse()
            .unwrap_or_else(|_| panic!("fixture startup: {event}"));
        assert!(tcp.ip().is_loopback() && tcp.port() != 0);
        let unix = Endpoints::private_endpoint(&self.data());
        assert_eq!(daemon.control("identity cli"), "cli");
        self.daemon = Some(daemon);
        Some(Endpoints { tcp, unix })
    }

    pub(super) fn stop(&mut self) {
        self.daemon.take().expect("started fixture").stop();
        Endpoints::assert_closed(&self.data());
    }

    pub(super) fn identity(&mut self, identity: Identity) {
        let name = identity.name();
        let daemon = self.daemon.as_mut().expect("started fixture");
        assert_eq!(daemon.control(&format!("identity {name}")), name);
    }

    pub(super) fn advance(&mut self, millis: u64) -> u64 {
        let daemon = self.daemon.as_mut().expect("started fixture");
        daemon
            .control(&format!("advance {millis}"))
            .parse()
            .unwrap()
    }

    #[allow(dead_code, reason = "The interface fixture reviews captured effects.")]
    pub(super) fn sync_clock(&mut self) -> u64 {
        let daemon = self.daemon.as_mut().expect("started fixture");
        daemon.control("sync-clock").parse().unwrap()
    }

    pub(super) fn head(&self) -> At {
        History::reopen(&self.data().join("history"))
            .unwrap()
            .read(Select::Head)
            .unwrap()
    }

    pub(super) fn select(&self, stage: Stage, height: u64) -> At {
        let history = History::reopen(&self.data().join("history")).unwrap();
        history.install(stage, height).unwrap();
        history.publish(stage, height).unwrap()
    }

    pub(super) fn grants(&self, cli: &[&str], mcp: &[&str]) {
        self.grants_for([(Identity::Cli, cli), (Identity::Mcp, mcp)]);
    }

    pub(super) fn grants_for<'scope>(
        &self,
        scopes: impl IntoIterator<Item = (Identity, &'scope [&'scope str])>,
    ) {
        let at = self.head();
        let grants: Vec<_> = scopes
            .into_iter()
            .filter(|(_, operations)| !operations.is_empty())
            .map(|(identity, operations)| {
                json!({
                    "principal":identity.principal(), "client":identity.name(),
                    "network":at.network, "fork":at.fork, "operations":operations,
                })
            })
            .collect();
        atomic_write(
            &self.config().join("grants.json"),
            &serde_json::to_vec(&json!({"version":1,"grants":grants})).unwrap(),
        )
        .unwrap();
    }

    pub(super) fn publish_mining_status(
        &self,
        payout: nacre_codec::Hash,
        configured: nacre_codec::Hash,
    ) {
        let mut process = DaemonProcess::launch(
            &self.bins.daemon,
            self.root(),
            ChildMode::PublishMiningStatus,
        );
        assert_eq!(
            process.control(&json!([payout, configured]).to_string()),
            "published"
        );
        process.stop();
    }

    pub(super) fn attach_body(&self, identity: Identity, operations: &[&str]) -> Value {
        let at = self.head();
        json!({
            "principal":identity.principal(), "client":identity.name(),
            "network":at.network, "fork":at.fork, "operations":operations, "seconds":1,
        })
    }

    pub(super) fn bootstrap(&self) -> String {
        fs::read_to_string(self.data().join("api.token")).unwrap()
    }

    pub(super) fn packets(&self) -> Vec<Value> {
        let mut files: Vec<_> = fs::read_dir(self.data().join("outbox"))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        files.sort();
        files
            .iter()
            .map(|file| serde_json::from_slice(&fs::read(file).unwrap()).unwrap())
            .collect()
    }

    pub(super) fn usage(&self) -> Value {
        assert!(
            self.daemon.is_none(),
            "read usage after stopping the fixture"
        );
        let process = DaemonProcess::launch(&self.bins.daemon, self.root(), ChildMode::Usage);
        let usage = serde_json::from_str(&process.event()).unwrap();
        process.stop();
        usage
    }
}

#[cfg(unix)]
pub(super) fn terminal_review(
    python: Command,
    executable: &Path,
    data: &Path,
    operation: &str,
    body: &str,
    client: &str,
) -> Result<String, Value> {
    let request = data.parent().unwrap().join("approval-input.json");
    atomic_write(&request, body.as_bytes()).unwrap();
    let outcome = terminal_driver::unix_approval(
        python,
        executable.as_os_str(),
        &[
            "--json",
            "--data",
            data.to_str().unwrap(),
            "approval",
            "approve",
            "--client",
            client,
            "--operation",
            operation,
            "--request",
            request.to_str().unwrap(),
        ],
    )
    .unwrap_or_else(|error| panic!("review {operation}: {error}"));
    approval_reference(operation, outcome.exit, &outcome.stdout)
}

fn approval_reference(operation: &str, exit: i64, stdout: &str) -> Result<String, Value> {
    let reply: Value = serde_json::from_str(stdout)
        .unwrap_or_else(|_| panic!("review {operation} returned no JSON envelope"));
    if exit == 0 {
        Ok(reply["data"]["id"]
            .as_str()
            .expect("approval reference")
            .to_owned())
    } else {
        assert_eq!(reply["ok"], false, "review {operation} exit {exit}");
        Err(reply)
    }
}

#[cfg(unix)]
pub(super) fn python_executable() -> std::ffi::OsString {
    std::env::var_os("NACRE_TEST_PYTHON").unwrap_or_else(|| "python3".into())
}

#[cfg(unix)]
#[path = "terminal.rs"]
mod terminal_driver;

#[cfg(windows)]
#[path = "process_windows.rs"]
pub(super) mod process_windows;

/// The interface runner's own console driver and adapter build.
#[cfg(windows)]
mod windows_terminal {
    use std::{
        path::{Path, PathBuf},
        process::Command,
    };

    use serde_json::Value;

    use crate::{
        native_helper,
        terminal::windows::{Attachment, run as attached},
    };

    pub(super) fn adapter(target: &Path) -> PathBuf {
        std::fs::create_dir_all(target).expect("fixture build directory");
        native_helper::terminal_adapter(target)
    }

    pub(super) fn run(command: &Command, adapter: &Path, prompt: &str, answer: &str) -> Value {
        let mut typed = answer.as_bytes().to_vec();
        typed.push(b'\r');
        let outcome = attached(command, Attachment::Console { adapter, prompt }, &typed)
            .unwrap_or_else(|error| panic!("{error}"));
        serde_json::to_value(outcome).expect("serializable terminal outcome")
    }
}

#[cfg(unix)]
pub(super) fn private_terminal(
    python: Command,
    executable: &std::ffi::OsStr,
    args: &[&str],
    prompt: &str,
    answer: &str,
) -> Value {
    let outcome = terminal_driver::unix(python, executable, args, prompt, answer.as_bytes(), true)
        .unwrap_or_else(|error| panic!("{error}"));
    serde_json::to_value(outcome).expect("serializable terminal outcome")
}

/// Create the missing directories of `path` owner-only, as the product's
/// private roots expect. Windows needs a protected DACL, not an inherited one.
pub(super) fn private_dirs(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;

        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)
            .unwrap();
    }
    #[cfg(windows)]
    {
        let mut missing = Vec::new();
        let mut existing = path;
        while !existing.exists() {
            missing.push(existing.file_name().expect("named fixture directory"));
            existing = existing.parent().expect("fixture directory parent");
        }
        let mut directory = Directory::open(existing).expect("fixture directory parent");
        for name in missing.into_iter().rev() {
            directory = directory
                .create_private_child(&Name::native(name).unwrap())
                .expect("private fixture directory");
        }
    }
}

/// The product wrote `path` as an owner-only, single-link file.
pub(super) fn assert_private_file(path: &Path) {
    #[cfg(unix)]
    assert_eq!(
        fs::metadata(path).unwrap().permissions().mode() & 0o777,
        0o600,
        "{}",
        path.display()
    );
    #[cfg(windows)]
    {
        let parent = Directory::open_private(path.parent().unwrap()).expect("private parent");
        let name = Name::native(path.file_name().unwrap()).unwrap();
        parent
            .open_read(&name, ReaderShare::Replaceable)
            .unwrap_or_else(|error| panic!("private file {}: {error}", path.display()));
    }
}

/// The loopback TCP endpoint and the private endpoint. `unix` is the Unix
/// socket path, or on Windows the data root whose rendezvous names the pipe.
pub(super) struct Endpoints {
    pub(super) tcp: SocketAddrV4,
    pub(super) unix: PathBuf,
}

/// `Unix` is the private local transport: the socket, or the pipe on Windows.
#[derive(Clone, Copy)]
pub(super) enum Transport {
    Tcp,
    Unix,
}

impl Endpoints {
    /// The socket file must be owner-only.
    #[cfg(unix)]
    pub(super) fn private_endpoint(data: &Path) -> PathBuf {
        let unix = data.join("api.sock");
        assert_private_file(&unix);
        unix
    }

    /// The rendezvous must be a private, single-link file in the private
    /// data root. The rendezvous reader checks owner, DACL and link count.
    #[cfg(windows)]
    pub(super) fn private_endpoint(data: &Path) -> PathBuf {
        assert_private_file(&data.join(RENDEZVOUS_FILE));
        data.to_owned()
    }

    /// The private endpoint of a node serving `data`, unchecked.
    pub(super) fn private_path(data: &Path) -> PathBuf {
        #[cfg(unix)]
        return data.join("api.sock");
        #[cfg(windows)]
        return data.to_owned();
    }

    #[cfg(unix)]
    pub(super) fn assert_closed(data: &Path) {
        assert!(!data.join("api.sock").exists());
    }

    /// The rendezvous stays behind. Its pipe must not accept a connection.
    #[cfg(windows)]
    pub(super) fn assert_closed(data: &Path) {
        let root = Directory::open_private(data).expect("private data root");
        assert!(connect_api(&root).is_err(), "pipe accepts after stop");
    }

    fn host(&self, transport: Transport) -> String {
        match transport {
            Transport::Tcp => self.tcp.to_string(),
            Transport::Unix => "localhost".to_owned(),
        }
    }

    pub(super) fn wire(&self, transport: Transport, wire: &[u8]) -> Vec<u8> {
        self.wire_with_timeout(transport, wire, IO_WAIT)
    }

    fn wire_with_timeout(&self, transport: Transport, wire: &[u8], timeout: Duration) -> Vec<u8> {
        fn exchange(mut stream: impl Read + Write, wire: &[u8]) -> Vec<u8> {
            stream.write_all(wire).expect("write fixture HTTP request");
            let mut reply = Vec::new();
            stream
                .take(17 * 1024 * 1024)
                .read_to_end(&mut reply)
                .expect("read fixture HTTP reply");
            reply
        }
        match transport {
            Transport::Tcp => {
                let stream = TcpStream::connect_timeout(&self.tcp.into(), IO_WAIT).unwrap();
                stream.set_read_timeout(Some(timeout)).unwrap();
                stream.set_write_timeout(Some(IO_WAIT)).unwrap();
                exchange(stream, wire)
            }
            #[cfg(unix)]
            Transport::Unix => {
                let stream = UnixStream::connect(&self.unix).unwrap();
                stream.set_read_timeout(Some(timeout)).unwrap();
                stream.set_write_timeout(Some(IO_WAIT)).unwrap();
                exchange(stream, wire)
            }
            #[cfg(windows)]
            Transport::Unix => {
                let pipe = connect_pipe(&self.unix);
                let deadline = std::time::Instant::now() + IO_WAIT;
                pipe.writer(deadline, None)
                    .write_all(wire)
                    .expect("write fixture HTTP request");
                let mut reply = Vec::new();
                pipe.reader(deadline, None)
                    .take(17 * 1024 * 1024)
                    .read_to_end(&mut reply)
                    .expect("read fixture HTTP reply");
                reply
            }
        }
    }

    pub(super) fn request(
        &self,
        transport: Transport,
        path: &str,
        bearer: &str,
        body: &str,
    ) -> Request {
        Request {
            method: "POST",
            path: path.to_owned(),
            host: self.host(transport),
            headers: vec![
                ("Accept", "application/json".to_owned()),
                ("Content-Type", "application/json".to_owned()),
                ("Authorization", format!("Bearer {bearer}")),
                ("Content-Length", body.len().to_string()),
            ],
            body: body.to_owned(),
        }
    }

    pub(super) fn post(
        &self,
        transport: Transport,
        path: &str,
        bearer: &str,
        body: &str,
        status: u16,
    ) -> Value {
        self.send(
            transport,
            self.request(transport, path, bearer, body),
            status,
        )
    }

    pub(super) fn send(&self, transport: Transport, request: Request, status: u16) -> Value {
        self.send_with_timeout(transport, request, status, IO_WAIT)
    }

    pub(super) fn send_with_timeout(
        &self,
        transport: Transport,
        request: Request,
        status: u16,
        timeout: Duration,
    ) -> Value {
        let mut wire = format!(
            "{} {} HTTP/1.1\r\nHost: {}\r\n",
            request.method, request.path, request.host
        );
        for (key, value) in request.headers {
            use std::fmt::Write;
            write!(wire, "{key}: {value}\r\n").unwrap();
        }
        wire.push_str("\r\n");
        wire.push_str(&request.body);
        let response = self.wire_with_timeout(transport, wire.as_bytes(), timeout);
        let response = std::str::from_utf8(&response).expect("UTF-8 HTTP response");
        let (head, body) = response
            .split_once("\r\n\r\n")
            .expect("complete HTTP response");
        let mut lines = head.split("\r\n");
        let status_line = lines.next().unwrap();
        assert_eq!(
            status_line
                .split_ascii_whitespace()
                .take(2)
                .collect::<Vec<_>>(),
            ["HTTP/1.1", &status.to_string()],
            "{}",
            request.path
        );
        let headers: Vec<_> = lines.map(|line| line.split_once(": ").unwrap()).collect();
        assert_eq!(headers.len(), 4);
        for header in [
            ("Content-Type", "application/json"),
            ("Cache-Control", "no-store"),
            ("Connection", "close"),
            ("Content-Length", body.len().to_string().as_str()),
        ] {
            assert!(
                headers.contains(&header),
                "missing response header {}",
                header.0
            );
        }
        serde_json::from_str(body).expect("fixture HTTP response JSON")
    }
}

/// Connect as the product client does, retrying while every pipe instance
/// is busy (ERROR_PIPE_BUSY).
#[cfg(windows)]
fn connect_pipe(data: &Path) -> nacre_host::windows::pipe::SyncPipe {
    let root = Directory::open_private(data).expect("private data root");
    let deadline = std::time::Instant::now() + IO_WAIT;
    loop {
        match connect_api(&root) {
            Ok(connector) => return connector.into_sync(),
            Err(error)
                if error.raw_os_error() == Some(231) && std::time::Instant::now() < deadline =>
            {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(error) => panic!("connect the fixture pipe: {error}"),
        }
    }
}

pub(super) struct Request {
    pub(super) method: &'static str,
    pub(super) path: String,
    pub(super) host: String,
    pub(super) headers: Vec<(&'static str, String)>,
    pub(super) body: String,
}
