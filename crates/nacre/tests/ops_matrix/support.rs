//! Live loopback harness for the operations matrix.
//!
//! The shipping binary is the daemon, the CLI and the MCP server. Its
//! sidecar bundle is a staged copy of the pinned Bare runtime behind a shim
//! that selects an isolated HyperDHT seed on 127.0.0.1. Publisher peers run
//! in this process with their own supervised sidecars, serving fixture
//! chains and injecting the faults a case selects. Run inside the loopback
//! sandbox: `NACRE_TEST_OUTBOUND_SANDBOX=1 sandbox-exec -f macos-loopback-only.sb`.

use std::{
    collections::BTreeMap,
    env, fs,
    io::{self, BufRead, BufReader},
    net::UdpSocket,
    os::unix::{
        fs::{DirBuilderExt, PermissionsExt, symlink},
        net::UnixListener,
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use nacre_codec::{Decode, Hash, List};
use nacre_exam::ObjectKey;
use nacre_model::Profile;
use nacre_order::{
    BlockHeader, WORK_UNAVAILABLE,
    node::{BlockInput, Check, Coordinator, Select},
};
use nacre_p2p::{
    Control, CoreMessage, Data, Get, Hello, Net, Part, Route, Sidecar, SidecarConfig,
    SidecarMessage,
};
use nacre_replay::Stage;
use nacre_rules::{Genesis, GenesisBundle, GenesisDocuments, ParameterTable, PoolCommitments};
use serde_json::{Value, json};

use crate::clients::{python_executable, terminal_review};

use super::{
    fixture::{self, hash_text, traces},
    mcp::Session,
};

/// Generous on a loaded host: the follower checks real light-VM work and
/// replays every block in a debug build.
pub(crate) const WAIT: Duration = Duration::from_secs(900);

/// Reads retried after the client's reply-head timeout.
pub(crate) static BUSY_READS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
const POLL: Duration = Duration::from_millis(100);

/// Prove the loopback-only isolation before any transport starts.
pub(crate) fn preflight(root: &Path) {
    UdpSocket::bind("127.0.0.1:0").expect("loopback UDP bind");
    let probe = root.join("probe.sock");
    drop(UnixListener::bind(&probe).expect("Unix IPC bind"));
    fs::remove_file(probe).unwrap();
    #[cfg(target_os = "linux")]
    {
        let interfaces = fs::read_to_string("/proc/net/dev").expect("test network namespace");
        let devices: Vec<_> = interfaces
            .lines()
            .skip(2)
            .map(|line| line.split_once(':').unwrap().0.trim())
            .collect();
        assert_eq!(
            devices,
            ["lo"],
            "run in a network namespace with only loopback"
        );
    }
    #[cfg(target_os = "macos")]
    {
        assert!(
            env::var_os("NACRE_TEST_OUTBOUND_SANDBOX").is_some(),
            "loopback sandbox required"
        );
        for (bind, target) in [
            ("127.0.0.1:0", "192.0.2.1:9"),
            ("[::1]:0", "[2001:db8::1]:9"),
        ] {
            let socket = UdpSocket::bind(bind).expect("loopback UDP bind");
            assert!(
                socket.send_to(b"x", target).is_err(),
                "non-loopback UDP send to {target}"
            );
            assert!(
                std::net::TcpStream::connect_timeout(
                    &target.parse().unwrap(),
                    Duration::from_secs(2)
                )
                .is_err(),
                "non-loopback TCP connect to {target}"
            );
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    panic!("loopback isolation check unavailable on this Unix");
}

pub(crate) fn directory(parent: &Path, name: &str) -> PathBuf {
    let path = parent.join(name);
    fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
    path
}

fn copy_tree(from: &Path, to: &Path) {
    fs::create_dir(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let destination = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &destination);
        } else {
            fs::copy(entry.path(), destination).unwrap();
        }
    }
}

fn bare() -> PathBuf {
    if let Some(path) = env::var_os("NACRE_TEST_BARE") {
        return PathBuf::from(path).canonicalize().unwrap();
    }
    let deps =
        PathBuf::from(env::var_os("NACRE_TEST_SIDECAR_DEPS").expect("staged sidecar dependencies"));
    let platform = match (env::consts::OS, env::consts::ARCH) {
        ("macos", "aarch64") => "darwin-arm64",
        ("macos", "x86_64") => "darwin-x64",
        ("linux", "aarch64") => "linux-arm64",
        ("linux", "x86_64") => "linux-x64",
        other => panic!("no pinned Bare runtime for {other:?}"),
    };
    deps.join(format!("node_modules/bare-runtime-{platform}/bin/bare"))
        .canonicalize()
        .expect("pinned Bare executable")
}

/// A copy of the shipping binary beside a sidecar bundle. The bundle's
/// `bare` shim adds the isolated seed and loopback-only mode.
pub(crate) struct Install {
    pub(crate) nacre: PathBuf,
    pub(crate) bare: PathBuf,
    pub(crate) script: PathBuf,
    runtime: PathBuf,
}

impl Install {
    pub(crate) fn new(root: &Path) -> Self {
        let repository = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let sidecar = repository.join("sidecar");
        let deps =
            env::var_os("NACRE_TEST_SIDECAR_DEPS").map_or_else(|| sidecar.clone(), PathBuf::from);
        assert_eq!(
            fs::read(deps.join("package-lock.json")).unwrap(),
            fs::read(sidecar.join("package-lock.json")).unwrap(),
            "staged sidecar dependencies match the lock file"
        );
        let directory = directory(root, "install");
        let nacre = directory.join("nacre");
        fs::copy(env!("CARGO_BIN_EXE_nacre"), &nacre).unwrap();
        let runtime = directory.join("sidecar");
        fs::create_dir(&runtime).unwrap();
        symlink(
            deps.join("node_modules").canonicalize().unwrap(),
            runtime.join("node_modules"),
        )
        .unwrap();
        for file in ["main.js", "package.json"] {
            fs::copy(sidecar.join(file), runtime.join(file)).unwrap();
        }
        for name in ["src", "vendor"] {
            copy_tree(&sidecar.join(name), &runtime.join(name));
        }
        let bare = bare();
        symlink(&bare, runtime.join("real-bare")).unwrap();
        Self {
            nacre,
            script: runtime.join("main.js"),
            bare,
            runtime,
        }
    }

    /// Point the daemon's bundle at the isolated seed.
    pub(crate) fn seed(&self, endpoints: &[String]) {
        let shim = self.runtime.join("bare");
        let _ = fs::remove_file(&shim);
        fs::write(
            &shim,
            format!(
                "#!/bin/sh\nNACRE_SIDECAR_BOOTSTRAP='{}'\nNACRE_SIDECAR_LOCAL_ONLY=1\nexport NACRE_SIDECAR_BOOTSTRAP NACRE_SIDECAR_LOCAL_ONLY\nexec \"${{0%/*}}/real-bare\" \"$@\"\n",
                endpoints.join(",")
            ),
        )
        .unwrap();
        fs::set_permissions(&shim, fs::Permissions::from_mode(0o700)).unwrap();
    }
}

const SEED: &str = r#"
import fs from 'bare-fs';
import process from 'bare-process';
import createTestnet from 'hyperdht/testnet.js';
import { loadTransportKeys } from './src/keys.js';

const ids = JSON.parse(process.env.NACRE_OPS_STORES).map(directory => {
  const keys = loadTransportKeys(directory);
  const noise = Array.from(keys.swarm.publicKey);
  keys.swarm.secretKey.fill(0);
  keys.peer.secretKey.fill(0);
  return noise;
});
const network = await createTestnet(3, { host: '127.0.0.1' });
const endpoints = network.bootstrap.map(({ host, port }) => host + ':' + port);
const temporary = new URL('./seed-ready.tmp', import.meta.url);
fs.writeFileSync(temporary, JSON.stringify([ids, endpoints]));
fs.renameSync(temporary, new URL('./seed-ready.json', import.meta.url));
process.stdin.resume();
process.stdin.once('end', async () => {
  await network.destroy();
  process.exit(0);
});
"#;

/// An isolated three-node HyperDHT testnet on 127.0.0.1. It also creates
/// the transport identities of the named sidecar stores and reports their
/// Noise keys, in order.
pub(crate) struct Seed {
    child: Child,
    pub(crate) endpoints: Vec<String>,
    pub(crate) keys: Vec<Hash>,
}

impl Seed {
    pub(crate) fn start(install: &Install, stores: &[&Path]) -> Self {
        fs::write(install.runtime.join("seed.mjs"), SEED).unwrap();
        let ready = install.runtime.join("seed-ready.json");
        let _ = fs::remove_file(&ready);
        let child = Command::new(&install.bare)
            .arg(install.runtime.join("seed.mjs"))
            .env_clear()
            .env("NACRE_OPS_STORES", serde_json::to_string(stores).unwrap())
            .stdin(Stdio::piped())
            .spawn()
            .expect("start loopback seed service");
        let mut seed = Self {
            child,
            endpoints: Vec::new(),
            keys: Vec::new(),
        };
        let start = Instant::now();
        let (keys, endpoints): (Vec<Hash>, Vec<String>) = loop {
            assert!(seed.child.try_wait().unwrap().is_none(), "seed exited");
            match fs::read(&ready) {
                Ok(raw) => break serde_json::from_slice(&raw).unwrap(),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => panic!("seed readiness: {error}"),
            }
            assert!(start.elapsed() < WAIT, "seed readiness deadline");
            thread::sleep(Duration::from_millis(25));
        };
        for endpoint in &endpoints {
            let address: std::net::SocketAddrV4 = endpoint.parse().unwrap();
            assert!(address.ip().is_loopback());
        }
        seed.keys = keys;
        seed.endpoints = endpoints;
        install.seed(&seed.endpoints);
        seed
    }
}

impl Drop for Seed {
    fn drop(&mut self) {
        drop(self.child.stdin.take());
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(10) {
            if self.child.try_wait().ok().flatten().is_some() {
                return;
            }
            thread::sleep(Duration::from_millis(25));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A scratch account home with one approved data root holding the NT1
/// definition, tokenizer and catalog.
pub(crate) struct Home {
    pub(crate) home: PathBuf,
    pub(crate) config: PathBuf,
    pub(crate) data: PathBuf,
    pub(crate) genesis: Genesis,
}

pub(crate) const CLI: &str = "ops-operator";
pub(crate) const MCP: &str = "ops-assistant";

impl Home {
    pub(crate) fn new(root: &Path, name: &str) -> Self {
        let home = directory(root, name);
        let config = directory(&home, ".nacre");
        let data = directory(&home, "data");
        let genesis = fixture::write_node_definition(&data);
        fixture::copy_tokenizer(&data);
        fixture::copy_node_catalog(&data);
        directory(&data, "sidecar");
        private(
            &config.join("approvals.json"),
            &json!({"version":1,"data":data.canonicalize().unwrap()}),
        );
        Self {
            home,
            config,
            data,
            genesis,
        }
    }

    pub(crate) fn sidecar(&self) -> PathBuf {
        self.data.join("sidecar")
    }

    pub(crate) fn net(&self) -> (u32, u32) {
        (self.genesis.network.id(), 0)
    }

    pub(crate) fn hello(&self, kinds: Vec<u8>) -> Hello {
        Hello {
            protocol: nacre_p2p::DataProtocol::Origin,
            route: Route {
                net: Net {
                    network: self.genesis.network.id(),
                    fork: 0,
                },
                genesis: self.genesis.hash(),
            },
            split: None,
            kinds: List::new(kinds).unwrap(),
        }
    }

    /// One CLI and one MCP grant. Each client selects its only grant.
    pub(crate) fn grants(&self, cli: &[&str], mcp: &[&str]) {
        let (network, fork) = self.net();
        let mut grants = Vec::new();
        for (principal, client, operations) in [(CLI, "cli", cli), (MCP, "mcp", mcp)] {
            let mut operations = operations.to_vec();
            operations.sort_unstable();
            grants.push(json!({
                "principal":principal,"client":client,"network":network,"fork":fork,
                "operations":operations,
            }));
        }
        let path = self.config.join("grants.json");
        let _ = fs::remove_file(&path);
        private(&path, &json!({"version":1,"grants":grants}));
    }

    pub(crate) fn command(&self, install: &Install) -> Command {
        let mut command = Command::new(&install.nacre);
        command
            .env_clear()
            .env("HOME", &self.home)
            .env("TMPDIR", &self.home)
            .current_dir(&self.home)
            .stdin(Stdio::null());
        command
    }

    /// `nacre --json --data DATA ARGS` with the expected exit status.
    pub(crate) fn cli(&self, install: &Install, args: &[&str], exit: i32) -> Value {
        let output = self
            .command(install)
            .args(["--json", "--data"])
            .arg(&self.data)
            .args(args)
            .output()
            .expect("run nacre CLI");
        assert_eq!(output.status.code(), Some(exit), "{args:?}: {output:?}");
        serde_json::from_slice(&output.stdout).unwrap_or_else(|_| panic!("{args:?}: {output:?}"))
    }

    /// A read through the CLI. The client waits five seconds for a reply
    /// head. While the writer runs one long checked step (a block's work and
    /// replay, or a switch) a read can time out as `unavailable`. Retry those,
    /// and count them for the run's report.
    pub(crate) fn read(&self, install: &Install, args: &[&str]) -> Value {
        loop {
            let output = self
                .command(install)
                .args(["--json", "--data"])
                .arg(&self.data)
                .args(args)
                .output()
                .expect("run nacre CLI");
            let value: Value = serde_json::from_slice(&output.stdout)
                .unwrap_or_else(|_| panic!("{args:?}: {output:?}"));
            if output.status.code() == Some(3) && value["error"]["code"] == "unavailable" {
                BUSY_READS.fetch_add(1, Ordering::Relaxed);
                thread::sleep(POLL);
                continue;
            }
            assert_eq!(output.status.code(), Some(0), "{args:?}: {output:?}");
            return value;
        }
    }

    /// Like [`Home::cli`] without `--data`, returning the exit status too.
    pub(crate) fn run(&self, install: &Install, args: &[&str]) -> (Option<i32>, Value) {
        let output = self
            .command(install)
            .arg("--json")
            .args(args)
            .output()
            .expect("run nacre CLI");
        let value = serde_json::from_slice(&output.stdout)
            .unwrap_or_else(|_| panic!("{args:?}: {output:?}"));
        (output.status.code(), value)
    }

    pub(crate) fn mcp(&self, install: &Install) -> Session {
        let mut command = self.command(install);
        command.arg("--data").arg(&self.data);
        Session::open(command, "ops-matrix")
    }

    pub(crate) fn review(
        &self,
        install: &Install,
        operation: &str,
        body: &str,
    ) -> Result<String, Value> {
        let mut python = Command::new(python_executable());
        python
            .env_clear()
            .env("HOME", &self.home)
            .env("TMPDIR", &self.home);
        terminal_review(python, &install.nacre, &self.data, operation, body, "mcp")
    }

    pub(crate) fn approved_tool(
        &self,
        install: &Install,
        mcp: &mut Session,
        operation: &str,
        body: &str,
    ) -> Result<Value, Value> {
        let reference = self.review(install, operation, body)?;
        let tool = format!("nacre_{}", operation.replace(['/', '-'], "_"));
        Ok(mcp.call_decided(&tool, body, &reference))
    }

    pub(crate) fn start(&self, install: &Install) -> Daemon {
        self.start_with(install, &[])
    }

    pub(crate) fn start_with(&self, install: &Install, args: &[&str]) -> Daemon {
        self.start_with_transport(install, args, "Home router mode: off")
    }

    pub(crate) fn start_with_transport(
        &self,
        install: &Install,
        args: &[&str],
        expected_transport: &str,
    ) -> Daemon {
        let mut child = self
            .command(install)
            .args(["node", "start", "--json", "--data"])
            .arg(&self.data)
            .args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stdout = child.stdout.take().unwrap();
        let stderr = child.stderr.take().unwrap();
        let (send, receive) = std::sync::mpsc::channel();
        thread::spawn(move || {
            let mut line = String::new();
            let _ = BufReader::new(stdout).read_line(&mut line);
            let _ = send.send(line);
        });
        let transport = thread::spawn(move || {
            let mut line = String::new();
            let _ = BufReader::new(stderr).read_line(&mut line);
            line
        });
        let line = receive.recv_timeout(WAIT).expect("startup envelope");
        let status: Value = serde_json::from_str(&line).unwrap_or_else(|_| panic!("{line}"));
        assert_eq!(status["ok"], true, "{status}");
        let transport = transport.join().unwrap();
        assert_eq!(transport.trim(), expected_transport, "transport startup");
        Daemon { child }
    }
}

pub(crate) fn private(path: &Path, value: &Value) {
    use std::{io::Write, os::unix::fs::OpenOptionsExt};
    fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .unwrap()
        .write_all(&serde_json::to_vec(value).unwrap())
        .unwrap();
}

/// The foreground writer. Dropping it kills the process.
pub(crate) struct Daemon {
    child: Child,
}

/// A foreground writer the caller started and checked itself.
pub(crate) fn adopt(child: Child) -> Daemon {
    Daemon { child }
}

impl Daemon {
    pub(crate) fn pid(&self) -> u32 {
        self.child.id()
    }

    /// Forced interruption, as in a crash or power loss.
    pub(crate) fn kill(mut self) {
        self.child.kill().unwrap();
        self.child.wait().unwrap();
    }

    /// Guarded `node stop`, then wait for the process to exit.
    pub(crate) fn stop(mut self, home: &Home, install: &Install) {
        let reply = home.cli(install, &["node", "stop"], 0);
        assert_eq!(reply["data"]["accepted"], true, "{reply}");
        let start = Instant::now();
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                assert!(status.success(), "daemon exit {status}");
                return;
            }
            assert!(start.elapsed() < WAIT, "daemon stop deadline");
            thread::sleep(POLL);
        }
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Poll `check` until it returns a value, or fail at the deadline.
pub(crate) fn eventually<T>(what: &str, mut check: impl FnMut() -> Option<T>) -> T {
    let start = Instant::now();
    loop {
        if let Some(value) = check() {
            return value;
        }
        assert!(start.elapsed() < WAIT, "timed out waiting for {what}");
        thread::sleep(POLL);
    }
}

pub(crate) fn tool(result: &Value) -> &Value {
    &result["structuredContent"]
}

/// One publisher chain: block IDs by height and owner bytes by kind and ID.
#[derive(Clone, Default)]
pub(crate) struct Chain {
    pub(crate) ids: Vec<Hash>,
    raw: BTreeMap<(u8, Hash), Vec<u8>>,
}

impl Chain {
    pub(crate) fn new(genesis: Hash) -> Self {
        Self {
            ids: vec![genesis],
            raw: BTreeMap::new(),
        }
    }

    /// The chain of these consecutive blocks from genesis.
    pub(crate) fn from_inputs(genesis: Hash, inputs: &[BlockInput]) -> Self {
        let mut chain = Self::new(genesis);
        for input in inputs {
            chain.append(input);
        }
        chain
    }

    /// Announced work through the tip. The follower checks every puzzle.
    pub(crate) fn work(&self) -> u128 {
        self.ids[1..]
            .iter()
            .map(|id| u128::from(header(&self.raw[&(5, *id)]).1.work))
            .sum()
    }

    pub(crate) fn append(&mut self, input: &BlockInput) {
        let (id, header) = header(&input.header);
        assert_eq!(self.ids.last(), Some(&header.parent));
        self.ids.push(id);
        self.raw.insert((5, id), input.header.clone());
        self.raw.insert((6, header.body_id), input.body.clone());
        for (&id, bytes) in &input.payloads {
            self.raw.insert((20, id), bytes.clone());
        }
    }

    /// Serve one more checked object of `kind` under its ID, such as a
    /// catalog record or a supplement the blocks name.
    pub(crate) fn insert(&mut self, kind: u8, id: Hash, raw: Vec<u8>) {
        self.raw.insert((kind, id), raw);
    }

    pub(crate) fn tip(&self) -> Hash {
        *self.ids.last().unwrap()
    }

    /// This chain with one more block.
    pub(crate) fn with(&self, input: &BlockInput) -> Self {
        let mut chain = self.clone();
        chain.append(input);
        chain
    }

    pub(crate) fn height(&self) -> u64 {
        self.ids.len() as u64 - 1
    }

    /// The header and body IDs of one block.
    pub(crate) fn objects(&self, height: u64) -> (Hash, Hash) {
        let id = self.ids[height as usize];
        (id, header(&self.raw[&(5, id)]).1.body_id)
    }
}

/// The NT1 genesis catalog from the checked traces.
#[derive(Clone, Copy)]
pub(crate) struct Traced;

impl nacre_exam::CatalogSource for Traced {
    fn fetch(&mut self, key: ObjectKey, _: usize) -> nacre_exam::Result<Option<Vec<u8>>> {
        Ok(traces()
            .get(Stage::Genesis, key.kind.name(), &key.id)
            .ok()
            .map(|record| record.wire().to_vec()))
    }
}

/// A publisher archive on the NT1 definition, producing empty keyless
/// blocks with real light-VM work.
pub(crate) struct Producer {
    node: Coordinator<Traced>,
    pub(crate) chain: Chain,
    pub(crate) blocks: Vec<BlockInput>,
}

impl Producer {
    pub(crate) fn open(home: &Home, path: &Path) -> Self {
        let table = ParameterTable::private_tiny();
        let traces = traces();
        let genesis = &home.genesis;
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
        let tokenizer = nacre_text::Tokenizer::load(home.data.join("tokenizer")).unwrap();
        let node = Coordinator::open(
            path,
            &bundle,
            &table,
            std::sync::Arc::new(tokenizer),
            Traced,
            vec![],
            Check::All,
        )
        .unwrap();
        Self {
            node,
            chain: Chain::new(genesis.hash()),
            blocks: Vec::new(),
        }
    }

    /// Mine one block on the published head with block time `time_ms`.
    pub(crate) fn extend(&mut self, payout: Hash, time_ms: u64) {
        let input = self.mine(payout, time_ms, true);
        assert_eq!(self.node.stage(input.clone()).unwrap(), id(&input));
        self.node.follow([]).unwrap();
        self.chain.append(&input);
        self.blocks.push(input);
    }

    /// Stage and follow an already mined block, as if mined here.
    pub(crate) fn replay(&mut self, input: &BlockInput) {
        assert_eq!(self.node.stage(input.clone()).unwrap(), id(input));
        self.node.follow([]).unwrap();
        self.chain.append(input);
        self.blocks.push(input.clone());
    }

    /// A mined child of the published head that this archive does not stage.
    pub(crate) fn sibling(&self, payout: Hash, time_ms: u64) -> BlockInput {
        self.mine(payout, time_ms, true)
    }

    /// A child of the published head whose nonce fails the work check.
    pub(crate) fn invalid(&self, payout: Hash, time_ms: u64) -> BlockInput {
        self.mine(payout, time_ms, false)
    }

    fn mine(&self, payout: Hash, time_ms: u64, solved: bool) -> BlockInput {
        let before = self.node.read(Select::Head).unwrap().snapshot();
        let (mut input, _, key) = self
            .node
            .prepare_empty_block(before, payout, time_ms)
            .unwrap();
        let mut header = BlockHeader::decode_exact(&input.header).unwrap();
        for nonce in 0..1 << 16 {
            header.nonce = nonce;
            let verdict = header.verify_work(&key);
            match verdict {
                Ok(()) | Err(nacre_codec::Error::InvalidValue("block puzzle")) => {}
                Err(WORK_UNAVAILABLE) => panic!("light work unavailable"),
                Err(error) => panic!("work check: {error}"),
            }
            if verdict.is_ok() == solved {
                input.header = nacre_codec::Encode::encode_to_vec(&header);
                return input;
            }
        }
        panic!("no matching nonce below 65536");
    }
}

/// Mined fixture block lists, cached under Cargo's test temporary directory.
/// The nonce search is deterministic, so the cache only skips repeated work.
/// The follower still checks every block.
pub(crate) fn mined(
    name: &str,
    home: &Home,
    build: impl FnOnce() -> Vec<Vec<BlockInput>>,
) -> Vec<Vec<BlockInput>> {
    if let Some(lists) = cached(name, home) {
        return lists;
    }
    let path = cache_path(name, home);
    let lists = build();
    let mut raw = Vec::new();
    raw.extend((lists.len() as u32).to_le_bytes());
    for list in &lists {
        raw.extend((list.len() as u32).to_le_bytes());
        for input in list {
            assert!(
                input.payloads.is_empty(),
                "fixture blocks carry no payloads"
            );
            for bytes in [&input.header, &input.body] {
                raw.extend((bytes.len() as u32).to_le_bytes());
                raw.extend(bytes);
            }
        }
    }
    let temporary = path.with_extension(format!("{}.tmp", std::process::id()));
    fs::write(&temporary, raw).unwrap();
    fs::rename(temporary, &path).unwrap();
    lists
}

fn cache_path(name: &str, home: &Home) -> PathBuf {
    Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "ops-matrix-{name}-{}.bin",
        hex(home.genesis.hash())
    ))
}

/// A previously mined set of block lists, when present and well formed.
pub(crate) fn cached(name: &str, home: &Home) -> Option<Vec<Vec<BlockInput>>> {
    decode_lists(&fs::read(cache_path(name, home)).ok()?)
}

fn decode_lists(mut raw: &[u8]) -> Option<Vec<Vec<BlockInput>>> {
    fn take<'a>(raw: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
        let (head, rest) = raw.split_at_checked(n)?;
        *raw = rest;
        Some(head)
    }
    fn count(raw: &mut &[u8]) -> Option<usize> {
        Some(u32::from_le_bytes(take(raw, 4)?.try_into().ok()?) as usize)
    }
    let mut lists = Vec::new();
    for _ in 0..count(&mut raw)? {
        let mut list = Vec::new();
        for _ in 0..count(&mut raw)? {
            let length = count(&mut raw)?;
            let header = take(&mut raw, length)?.to_vec();
            let length = count(&mut raw)?;
            let body = take(&mut raw, length)?.to_vec();
            BlockHeader::decode_exact(&header).ok()?;
            list.push(BlockInput {
                header,
                body,
                payloads: BTreeMap::new(),
            });
        }
        lists.push(list);
    }
    raw.is_empty().then_some(lists)
}

/// One fault, applied to the first matching requests.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Fault {
    /// Corrupt the content of this object's next `count` replies.
    Wrong { kind: u8, id: Hash, count: u32 },
    /// Reply with no content for this object until cleared.
    Withhold { kind: u8, id: Hash },
}

#[derive(Default)]
struct Serving {
    chain: Chain,
    faults: Vec<Fault>,
    served: BTreeMap<(u8, Hash), u32>,
    /// Get requests by requesting peer, kind and object ID.
    by_peer: BTreeMap<(Hash, u8, Hash), u32>,
    /// Each peer's Hello on this publisher's domain, as last received.
    hellos: BTreeMap<Hash, Hello>,
}

/// A publisher peer: a supervised sidecar on the seed, answering Locate
/// from its chain and Get from its owner bytes.
pub(crate) struct Publisher {
    state: Arc<Mutex<Serving>>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Publisher {
    pub(crate) fn start(
        install: &Install,
        store: &Path,
        seed: &Seed,
        hello: Hello,
        chain: Chain,
    ) -> Self {
        let mut config = SidecarConfig::new(
            install.bare.clone(),
            install.script.clone(),
            store.to_owned(),
        );
        config.bootstrap = Some(seed.endpoints.clone());
        config.local_only = true;
        config.domains = vec![hello.clone()];
        let sidecar = Sidecar::spawn(config).expect("publisher sidecar");
        let state = Arc::new(Mutex::new(Serving {
            chain,
            ..Serving::default()
        }));
        let stop = Arc::new(AtomicBool::new(false));
        let thread = {
            let (state, stop) = (Arc::clone(&state), Arc::clone(&stop));
            thread::spawn(move || serve(sidecar, &hello, &state, &stop))
        };
        Self {
            state,
            stop,
            thread: Some(thread),
        }
    }

    pub(crate) fn set_chain(&self, chain: Chain) {
        self.state.lock().unwrap().chain = chain;
    }

    pub(crate) fn fault(&self, fault: Fault) {
        self.state.lock().unwrap().faults.push(fault);
    }

    pub(crate) fn clear_faults(&self) {
        self.state.lock().unwrap().faults.clear();
    }

    /// Get requests served for one object, including faulted replies.
    pub(crate) fn served(&self, kind: u8, id: Hash) -> u32 {
        *self
            .state
            .lock()
            .unwrap()
            .served
            .get(&(kind, id))
            .unwrap_or(&0)
    }

    /// Get requests one peer made for one object, including faulted replies.
    pub(crate) fn served_to(&self, peer: Hash, kind: u8, id: Hash) -> u32 {
        *self
            .state
            .lock()
            .unwrap()
            .by_peer
            .get(&(peer, kind, id))
            .unwrap_or(&0)
    }

    /// Get requests by object kind over all peers, including faulted
    /// replies.
    pub(crate) fn requests_by_kind(&self) -> BTreeMap<u8, u32> {
        let mut kinds = BTreeMap::new();
        for (&(kind, _), &count) in &self.state.lock().unwrap().served {
            *kinds.entry(kind).or_default() += count;
        }
        kinds
    }

    /// Every peer that requested an object, with its request count.
    pub(crate) fn requests_by_peer(&self) -> BTreeMap<Hash, u32> {
        let mut peers = BTreeMap::new();
        for (&(peer, _, _), &count) in &self.state.lock().unwrap().by_peer {
            *peers.entry(peer).or_default() += count;
        }
        peers
    }

    /// The Hello each connected peer sent on this domain.
    pub(crate) fn hellos(&self) -> BTreeMap<Hash, Hello> {
        self.state.lock().unwrap().hellos.clone()
    }

    /// Shut down the sidecar: the follower observes connection loss.
    pub(crate) fn shutdown(mut self) {
        self.halt();
    }

    fn halt(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            thread.join().unwrap();
        }
    }
}

impl Drop for Publisher {
    fn drop(&mut self) {
        self.halt();
    }
}

fn serve(sidecar: Sidecar, hello: &Hello, state: &Mutex<Serving>, stop: &AtomicBool) {
    while !stop.load(Ordering::Acquire) {
        let Ok(received) = sidecar.receive_timeout(Duration::from_millis(20)) else {
            continue;
        };
        match &received {
            SidecarMessage::ReceiveControl {
                route,
                peer,
                packet: Control::Hello(remote),
            } if *route == hello.route => {
                state.lock().unwrap().hellos.insert(*peer, remote.clone());
            }
            SidecarMessage::ReceiveControl {
                route,
                peer,
                packet: Control::Locate(query),
            } if *route == hello.route => {
                let page = {
                    let state = state.lock().unwrap();
                    query.reply(*route, |height| {
                        state.chain.ids.get(usize::try_from(height).ok()?).copied()
                    })
                };
                if let Ok(page) = page {
                    let _ = sidecar.send(CoreMessage::SendControl {
                        route: *route,
                        peer: *peer,
                        packet: Control::Page(page),
                    });
                }
            }
            SidecarMessage::ServeRequest { get, peer, .. } => {
                let data = {
                    let mut state = state.lock().unwrap();
                    *state.by_peer.entry((*peer, get.kind, get.id)).or_default() += 1;
                    respond(&mut state, *get)
                };
                let _ = sidecar.serve(&received, data);
            }
            _ => {}
        }
    }
    let _ = sidecar.shutdown();
}

fn respond(state: &mut Serving, get: Get) -> Data {
    *state.served.entry((get.kind, get.id)).or_default() += 1;
    let absent = Data {
        get,
        total: 0,
        content: None,
    };
    let mut corrupt = false;
    for fault in &mut state.faults {
        match fault {
            Fault::Withhold { kind, id } if (*kind, *id) == (get.kind, get.id) => return absent,
            Fault::Wrong { kind, id, count }
                if (*kind, *id) == (get.kind, get.id) && *count > 0 =>
            {
                *count -= 1;
                corrupt = true;
            }
            _ => {}
        }
    }
    let Some(raw) = state.chain.raw.get(&(get.kind, get.id)) else {
        return absent;
    };
    let Some(rest) = usize::try_from(get.offset)
        .ok()
        .and_then(|start| raw.get(start..))
    else {
        return absent;
    };
    let mut part = rest[..rest.len().min(get.length as usize)].to_vec();
    if corrupt && let Some(last) = part.last_mut() {
        *last ^= 0x5a;
    }
    Data {
        get,
        total: raw.len() as u64,
        content: Some(Part::new(part).unwrap()),
    }
}

pub(crate) fn hex(id: Hash) -> String {
    hash_text(id)
}

/// The block ID of an input.
pub(crate) fn id(input: &BlockInput) -> Hash {
    header(&input.header).0
}

/// The ID and fields of a BlockHeader 6 copy or, by its version prefix, a
/// founding BlockHeader 8 copy.
pub(crate) fn header(raw: &[u8]) -> (Hash, BlockHeader) {
    if raw.starts_with(&nacre_order::founding::VERSION.to_le_bytes()) {
        let header =
            BlockHeader::decode_founding(raw, BlockHeader::MAX_ENCODED_LEN as u64, 65_536).unwrap();
        (header.founding_id(), header)
    } else {
        let header = BlockHeader::decode_exact(raw).unwrap();
        (header.id(), header)
    }
}
