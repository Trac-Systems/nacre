//! `nacre relay serve` from an empty data folder (11 §7): it creates its key
//! owner-only, keeps it across restarts, prints it only through
//! `nacre relay key`, and relays for two loopback nodes that cannot reach
//! each other directly (`sidecar/test/nat-fixture.js`). It needs the
//! loopback sandbox and the pinned Bare runtime:
//! `NACRE_TEST_OUTBOUND_SANDBOX=1 sandbox-exec -f macos-loopback-only.sb`.
#![cfg(unix)]

use std::{
    env, fs,
    io::{BufRead, BufReader},
    os::unix::fs::{DirBuilderExt, PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

use nacre_codec::List;
use nacre_p2p::{
    DataProtocol, Hello, Net, RelayMode, Route, Sidecar, SidecarConfig, SidecarMessage,
};
use serde_json::Value;

const WAIT: Duration = Duration::from_secs(120);

fn repository() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

fn bare() -> PathBuf {
    PathBuf::from(env::var_os("NACRE_TEST_BARE").expect("pinned Bare executable required"))
        .canonicalize()
        .unwrap()
}

struct Helper(Child);

impl Drop for Helper {
    fn drop(&mut self) {
        drop(self.0.stdin.take());
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A private loopback HyperDHT bootstrap.
fn testnet() -> (Helper, Vec<String>) {
    let mut helper = Helper(
        Command::new(bare())
            .arg(repository().join("sidecar/test/testnet.js"))
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("start the loopback bootstrap"),
    );
    let stdout = helper.0.stdout.take().unwrap();
    let (send, receive) = mpsc::sync_channel(1);
    thread::spawn(move || {
        let mut line = String::new();
        let _ = send.send(BufReader::new(stdout).read_line(&mut line).map(|_| line));
    });
    let line = receive.recv_timeout(WAIT).unwrap().unwrap();
    let bootstrap: Vec<String> = line.trim().split(',').map(str::to_owned).collect();
    assert!(
        bootstrap
            .iter()
            .all(|entry| entry.starts_with("127.0.0.1:"))
    );
    (helper, bootstrap)
}

/// A private scratch folder on the target volume, so the CLI can be linked.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let path = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("relay-serve-{:016x}", getrandom::u64().unwrap()));
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&path)
            .unwrap();
        Self(path.canonicalize().unwrap())
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The installed layout without an embedded payload: the CLI beside a
/// `sidecar` folder holding the Bare runtime and the sidecar sources.
fn install(root: &Path) -> PathBuf {
    let bin = root.join("bin");
    fs::create_dir(&bin).unwrap();
    let cli = bin.join("nacre");
    fs::hard_link(env!("CARGO_BIN_EXE_nacre"), &cli)
        .or_else(|_| fs::copy(env!("CARGO_BIN_EXE_nacre"), &cli).map(drop))
        .unwrap();
    let runtime = bin.join("sidecar");
    fs::create_dir(&runtime).unwrap();
    symlink(bare(), runtime.join("bare")).unwrap();
    let source = repository().join("sidecar");
    for name in ["main.js", "package.json", "src", "vendor", "test"] {
        symlink(source.join(name), runtime.join(name)).unwrap();
    }
    let modules = env::var_os("NACRE_TEST_SIDECAR_DEPS")
        .map_or_else(|| source.clone(), PathBuf::from)
        .join("node_modules")
        .canonicalize()
        .expect("sidecar dependency tree");
    symlink(modules, runtime.join("node_modules")).unwrap();
    cli
}

fn cli_json(cli: &Path, args: &[&str], data: &Path) -> Value {
    let output = Command::new(cli)
        .arg("--json")
        .args(args)
        .arg("--data")
        .arg(data)
        .output()
        .unwrap();
    let reply: Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|_| {
        panic!(
            "{args:?}: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    });
    assert_eq!(reply["ok"], true, "{args:?}: {reply}");
    reply["data"].clone()
}

fn status(cli: &Path, data: &Path) -> Value {
    cli_json(cli, &["relay", "status"], data)
}

fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + WAIT;
    while Instant::now() < deadline {
        if done() {
            return;
        }
        thread::sleep(Duration::from_millis(200));
    }
    panic!("timed out waiting for {what}");
}

/// `nacre relay serve` on the loopback DHT, its output in `log`.
fn serve(cli: &Path, data: &Path, bootstrap: &[String], log: &Path, json: bool) -> Helper {
    let helper = Helper(
        Command::new(cli)
            .args(json.then_some("--json"))
            .args(["relay", "serve", "--data"])
            .arg(data)
            .env("NACRE_TEST_RELAY_BOOTSTRAP", bootstrap.join(","))
            .stdin(Stdio::null())
            .stdout(fs::File::create(log).unwrap())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap(),
    );
    wait_for("a running relay with its UDP port", || {
        let status = status(cli, data);
        status["running"] == true && status["port"].is_u64()
    });
    helper
}

fn hello() -> Hello {
    let hello = Hello {
        protocol: DataProtocol::Origin,
        route: Route {
            net: Net {
                network: 4,
                fork: 0,
            },
            genesis: [0x52; 32],
        },
        split: None,
        kinds: List::new(vec![5, 6]).unwrap(),
    };
    hello.check().unwrap();
    hello
}

/// A loopback node behind a NAT that cannot be hole punched, a client of `relay`.
fn node(root: &Path, name: &str, bootstrap: &[String], relay: [u8; 32]) -> Sidecar {
    let data = root.join(name);
    fs::DirBuilder::new().mode(0o700).create(&data).unwrap();
    let mut config = SidecarConfig::new(
        bare(),
        repository().join("sidecar/test/nat-fixture.js"),
        data,
    );
    config.local_only = true;
    config.bootstrap = Some(bootstrap.to_vec());
    config.domains = vec![hello()];
    config.relay_mode = RelayMode::Client;
    config.relays = vec![relay];
    Sidecar::spawn(config).unwrap()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[test]
#[ignore = "requires the loopback sandbox and the pinned Bare runtime"]
fn relay_serve_keeps_its_key_and_relays_for_two_nodes() {
    assert!(
        env::var_os("NACRE_TEST_OUTBOUND_SANDBOX").is_some(),
        "loopback sandbox required"
    );
    let (_testnet, bootstrap) = testnet();
    let scratch = Scratch::new();
    let cli = install(&scratch.0);
    // A short path for the two nodes' sockets.
    let nodes = tempfile_short();
    let data = scratch.0.join("relay");
    fs::DirBuilder::new().mode(0o700).create(&data).unwrap();
    assert_eq!(fs::read_dir(&data).unwrap().count(), 0);
    let stopped = status(&cli, &data);
    assert_eq!(stopped["running"], false);
    assert_eq!(stopped["key"], Value::Null);

    let log = scratch.0.join("serve-1.log");
    let first = serve(&cli, &data, &bootstrap, &log, false);
    let key = cli_json(&cli, &["relay", "key"], &data)["key"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(key.len(), 64);
    let seed = data.join("keys/swarm.key");
    let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&seed), 0o600);
    assert_eq!(mode(&data.join("keys")), 0o700);
    let saved = fs::read(&seed).unwrap();
    assert_eq!(saved.len(), 32);
    let running = status(&cli, &data);
    assert_eq!(running["key"], key.as_str());
    assert_eq!(
        (running["sessions"].as_u64(), running["bytes"].as_u64()),
        (Some(0), Some(0))
    );

    // Two nodes that cannot reach each other directly connect through it.
    let relay = {
        let mut bytes = [0; 32];
        for (i, byte) in bytes.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&key[2 * i..2 * i + 2], 16).unwrap();
        }
        bytes
    };
    let a = node(&nodes.0, "a", &bootstrap, relay);
    let b = node(&nodes.0, "b", &bootstrap, relay);
    // Each child creates its identity once it starts.
    let identity = |sidecar: &Sidecar| {
        wait_for("a node identity", || sidecar.swarm_key().is_ok());
        sidecar.swarm_key().unwrap()
    };
    let keys = [identity(&a), identity(&b)];
    for (i, sidecar) in [&a, &b].into_iter().enumerate() {
        let other = keys[1 - i];
        let deadline = Instant::now() + WAIT;
        let (mut direct, mut relayed) = (false, false);
        while Instant::now() < deadline && !relayed {
            if let Ok(SidecarMessage::PeerEvent {
                peer,
                up: true,
                via_relay,
            }) = sidecar.receive_timeout(Duration::from_millis(200))
                && peer == other
            {
                direct |= !via_relay;
                relayed |= via_relay;
            }
        }
        assert!(relayed, "node {i} has no relayed connection");
        assert!(!direct, "node {i} reached the other directly");
    }
    wait_for("relayed sessions and bytes in the relay status", || {
        let status = status(&cli, &data);
        status["sessions"].as_u64() >= Some(1) && status["bytes"].as_u64() > Some(0)
    });
    println!("Relay status while relaying: {}", status(&cli, &data));

    // The key survives a restart and never appears in the service output.
    drop(first);
    wait_for("a stopped relay", || {
        status(&cli, &data)["running"] == false
    });
    let second_log = scratch.0.join("serve-2.log");
    let second = serve(&cli, &data, &bootstrap, &second_log, true);
    assert_eq!(fs::read(&seed).unwrap(), saved);
    assert_eq!(
        cli_json(&cli, &["relay", "key"], &data)["key"],
        key.as_str()
    );
    for log in [&log, &second_log] {
        let output = fs::read_to_string(log).unwrap();
        assert!(
            !output.contains(&key) && !output.contains(&key.to_uppercase()),
            "{output}"
        );
    }
    let output = fs::read_to_string(&log).unwrap();
    assert!(output.contains("Relay serving on UDP port"), "{output}");
    // With --json, stdout carries JSON only: the serving envelope.
    let output = fs::read_to_string(&second_log).unwrap();
    let lines: Vec<Value> = output
        .lines()
        .map(|line| serde_json::from_str(line).unwrap_or_else(|_| panic!("not JSON: {output}")))
        .collect();
    assert_eq!(lines.len(), 1, "{output}");
    assert_eq!(lines[0]["ok"], true);
    assert_eq!(lines[0]["data"]["serving"], true);
    assert!(lines[0]["data"]["port"].is_u64(), "{output}");
    assert_eq!(hex(&relay), key);
    a.shutdown().unwrap();
    b.shutdown().unwrap();
    drop(second);
}

/// A short private directory for sidecar sockets.
struct Short(PathBuf);

impl Drop for Short {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn tempfile_short() -> Short {
    let path = Path::new("/tmp").join(format!("nacre-rs-{:016x}", getrandom::u64().unwrap()));
    fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
    Short(path.canonicalize().unwrap())
}
