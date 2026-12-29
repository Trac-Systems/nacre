//! Local-only tests. Run on the host with the prepared Bare runtime:
//! `NACRE_TEST_ALLOW_BIND_SKIP=0 cargo test --locked -p nacre-p2p --test integration -- --ignored --test-threads=1 --show-output`.
#![cfg(any(unix, windows))]

use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use nacre_codec::{Encode, List};
use nacre_p2p::framing::{read_frame, write_frame};
use nacre_p2p::message::{LogLevel, LogText, MAX_INLINE, decode_sidecar, encode_core};
use nacre_p2p::{
    AckStatus, Channel, Control, CoreMessage, Hello, Inv, Locate, Net, Payload, RelayKeys,
    RelayMode, Route, Sidecar, SidecarConfig, SidecarMessage, StatsReply,
};
use std::fs;
#[cfg(unix)]
use std::fs::{DirBuilder, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::UdpSocket;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

const WAIT: Duration = Duration::from_secs(60);
const CHANNEL: &str = "nacre/3/0/txs";

fn keeper_config(config: SidecarConfig) -> SidecarConfig {
    #[cfg(windows)]
    let config = {
        let mut config = config;
        // Run the same native keeper through the integration test harness.
        config.windows_keeper_arguments =
            ["--exact", "windows::win_supervisor_crash_reaps_grandchild"]
                .map(Into::into)
                .to_vec();
        config
    };
    config
}

fn sidecar_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("sidecar")
}

fn bare() -> PathBuf {
    if let Some(path) = std::env::var_os("NACRE_TEST_BARE") {
        return path.into();
    }
    #[cfg(unix)]
    return sidecar_dir().join("node_modules/bare-runtime-darwin-arm64/bin/bare");
    #[cfg(windows)]
    panic!("set NACRE_TEST_BARE to the matching native Bare runtime");
}

#[cfg(unix)]
fn create_private_dir(path: &Path) -> io::Result<()> {
    DirBuilder::new().mode(0o700).create(path)
}

#[cfg(windows)]
fn create_private_dir(path: &Path) -> io::Result<()> {
    use nacre_host::windows::files::{Directory, Name};
    Directory::open(path.parent().unwrap())?
        .create_private_child(&Name::native(path.file_name().unwrap())?)?;
    Ok(())
}

#[cfg(unix)]
fn fixture_parent() -> PathBuf {
    // Leave room for the AF_UNIX path beside the fixture data.
    PathBuf::from("/tmp")
}

#[cfg(windows)]
fn fixture_parent() -> PathBuf {
    std::env::var_os("NACRE_TEST_FILE_ROOT").map_or_else(std::env::temp_dir, PathBuf::from)
}

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        loop {
            let mut random = [0u8; 8];
            getrandom::fill(&mut random).unwrap();
            let directory = fixture_parent().join(format!("nacre-b6-{}", hex::encode(random)));
            match create_private_dir(&directory) {
                Ok(()) => return Self(directory),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("temporary directory: {error}"),
            }
        }
    }

    fn subdir(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(unix)]
fn local_bind_allowed(directory: &TestDir, test: &str, needs_udp: bool) -> bool {
    let unix = UnixListener::bind(directory.subdir("probe.sock")).map(drop);
    let udp = if needs_udp {
        UdpSocket::bind(("127.0.0.1", 0)).map(drop)
    } else {
        Ok(())
    };
    for (kind, result) in [("Unix socket", unix), ("loopback UDP", udp)] {
        if let Err(error) = result {
            if error.kind() == io::ErrorKind::PermissionDenied
                && std::env::var_os("NACRE_TEST_ALLOW_BIND_SKIP").is_some_and(|value| value == "1")
            {
                eprintln!("bind skipped: {test}: {kind}: {error}");
                return false;
            }
            panic!("local {kind} bind: {error}");
        }
    }
    true
}

/// Windows sockets fail to start without this variable.
fn system_root() -> Option<(&'static str, std::ffi::OsString)> {
    let name = "SystemRoot";
    cfg!(windows)
        .then(|| std::env::var_os(name).map(|value| (name, value)))
        .flatten()
}

struct Helper(Child);

impl Helper {
    /// Wait for one public readiness line, with bounded startup/teardown.
    fn start(script: &str, args: &[String]) -> (Self, String) {
        let mut helper = Self(
            Command::new(bare())
                .arg(sidecar_dir().join("test").join(script))
                .args(args)
                .env_clear()
                .envs(system_root())
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn()
                .expect("start local Bare helper"),
        );
        let stdout = helper.0.stdout.take().unwrap();
        let (tx, rx) = mpsc::sync_channel(1);
        let reader = thread::spawn(move || {
            let mut line = String::new();
            let result = BufReader::new(stdout)
                .read_line(&mut line)
                .map(|size| (size, line));
            let _ = tx.send(result);
        });
        match rx.recv_timeout(WAIT) {
            Ok(Ok((size, line))) if size > 0 => {
                reader.join().unwrap();
                (helper, line.trim().to_owned())
            }
            _ => {
                drop(helper);
                reader.join().unwrap();
                panic!("local Bare helper did not become ready (check loopback UDP permission)");
            }
        }
    }
}

impl Drop for Helper {
    fn drop(&mut self) {
        drop(self.0.stdin.take());
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            match self.0.try_wait() {
                Ok(Some(_)) => return,
                Ok(None) => thread::sleep(Duration::from_millis(50)),
                Err(_) => break,
            }
        }
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn testnet() -> (Helper, Vec<String>) {
    let (helper, line) = Helper::start("testnet.js", &[]);
    let bootstrap: Vec<_> = line.split(',').map(str::to_owned).collect();
    assert!(!bootstrap.is_empty());
    assert!(
        bootstrap.iter().all(|entry| entry.starts_with("127.0.0.1:")
            && entry.parse::<std::net::SocketAddr>().is_ok())
    );
    (helper, bootstrap)
}

fn domains() -> Vec<Hello> {
    vec![Hello {
        protocol: nacre_p2p::DataProtocol::Origin,
        route: Route {
            net: Net {
                network: 3,
                fork: 0,
            },
            genesis: [4; 32],
        },
        split: None,
        kinds: List::new(vec![5, 6, 13]).unwrap(),
    }]
}

fn private_domain() -> Hello {
    let mut domain = domains().remove(0);
    domain.route.net.network = 4;
    domain
}

fn config(data_dir: PathBuf, bootstrap: &[String]) -> SidecarConfig {
    let mut config = SidecarConfig::new(bare(), sidecar_dir().join("main.js"), data_dir);
    config.domains = domains();
    config.local_only = true;
    config.bootstrap = Some(bootstrap.to_vec());
    config.home_router = test_home_router();
    keeper_config(config)
}

fn test_home_router() -> bool {
    std::env::var_os("NACRE_TEST_HOME_ROUTER").is_some_and(|value| value == "1")
}

fn channel() -> Channel {
    Channel::new(CHANNEL.into()).unwrap()
}

fn gossip_payload(bytes: Vec<u8>) -> Payload {
    let net = channel().net();
    let mut raw = Vec::new();
    1u16.encode(&mut raw); // SignedTx
    1u16.encode(&mut raw); // Tx
    net.encode(&mut raw);
    // The transport checks the signed transaction prefix (inline.rs signed_tx_prefix):
    // 50 bytes of fixed fields, nonce form 0 and the external authorization marker,
    // then at least 106 bytes after the two versions. The test bytes come last: they
    // keep each payload distinct, and the supervisor fixture reads the final byte.
    assert!(
        raw.len() <= 4 + 50,
        "network field longer than the fixed fields"
    );
    raw.resize(4 + 50, 0);
    raw.push(0); // nonce form
    raw.push(1); // authorization carried outside the prefix
    raw.resize(raw.len().max((4 + 106usize).saturating_sub(bytes.len())), 0);
    raw.extend(bytes);
    let id = nacre_p2p::gossip::gossip_id(net, 13, &raw).unwrap();
    let inv = Inv {
        net,
        kind: 13,
        length: raw.len() as u64,
        id,
    };
    Payload::announce(&channel(), inv, Some(&raw), MAX_INLINE).unwrap()
}

fn ack(sidecar: &Sidecar, message: CoreMessage) -> AckStatus {
    let reply = sidecar
        .send(message)
        .unwrap()
        .receive_timeout(WAIT)
        .unwrap()
        .unwrap();
    assert_ne!(reply.request, 0);
    let SidecarMessage::Ack { status } = reply.message else {
        panic!("expected Ack")
    };
    status
}

fn stats_until(sidecar: &Sidecar, predicate: impl Fn(&StatsReply) -> bool) -> StatsReply {
    let deadline = Instant::now() + WAIT;
    while Instant::now() < deadline {
        if let Ok(pending) = sidecar.send(CoreMessage::Stats)
            && let Ok(Ok(reply)) = pending.receive_timeout(Duration::from_secs(2))
            && let SidecarMessage::StatsReply(stats) = reply.message
            && predicate(&stats)
        {
            assert_ne!(reply.request, 0);
            return stats;
        }
        thread::sleep(Duration::from_millis(50));
    }
    panic!("sidecar did not reach expected Stats state");
}

fn join_pair(a: &Sidecar, b: &Sidecar, channel: Channel, early_peer: Option<[u8; 32]>) -> [u8; 32] {
    // Join sequentially to exercise discovery on the local test network.
    assert_eq!(
        ack(
            a,
            CoreMessage::Join {
                channel: channel.clone()
            }
        ),
        AckStatus::Queued
    );
    assert_eq!(ack(b, CoreMessage::Join { channel }), AckStatus::Queued);
    stats_until(a, |s| s.peers >= 1 && s.relayed == 0);
    stats_until(b, |s| s.peers >= 1 && s.relayed == 0);
    if let Some(peer) = early_peer {
        return peer;
    }
    let deadline = Instant::now() + WAIT;
    while Instant::now() < deadline {
        if let Ok(SidecarMessage::PeerEvent {
            peer,
            up: true,
            via_relay: false,
        }) = b.receive_timeout(Duration::from_millis(500))
        {
            return peer;
        }
    }
    panic!("receiving peer did not connect");
}

fn publish_and_receive(a: &Sidecar, b: &Sidecar, from_peer: [u8; 32]) {
    let bytes: Vec<u8> = (0..256).map(|value| value as u8).collect();
    let payload = gossip_payload(bytes);
    let deadline = Instant::now() + WAIT;
    while Instant::now() < deadline {
        // Discovery and Protomux opening can trail the swarm connection event.
        let _ = ack(
            a,
            CoreMessage::Publish {
                channel: channel(),
                payload: payload.clone(),
            },
        );
        let round = Instant::now() + Duration::from_secs(1);
        while Instant::now() < round {
            match b.receive_timeout(round.saturating_duration_since(Instant::now())) {
                Ok(SidecarMessage::Deliver {
                    channel: actual_channel,
                    from_peer: actual_peer,
                    payload: actual_payload,
                }) => {
                    assert_eq!(actual_channel, channel());
                    assert_eq!(actual_peer, from_peer);
                    assert_eq!(actual_payload, payload);
                    return;
                }
                Ok(_) | Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => panic!("receiving sidecar stopped"),
            }
        }
    }
    panic!("signed sidechannel publish was not delivered");
}

#[test]
#[ignore = "requires local UDP and prepared Bare runtime"]
fn local_publish_deliver_home_router_off() {
    local_publish_deliver(false);
}

#[test]
#[ignore = "requires local UDP and prepared Bare runtime"]
fn local_publish_deliver_home_router_on() {
    local_publish_deliver(true);
}

fn local_publish_deliver(home_router: bool) {
    let directory = TestDir::new();
    let mode = if home_router { "on" } else { "off" };
    #[cfg(unix)]
    if !local_bind_allowed(
        &directory,
        &format!("local_publish_deliver_home_router_{mode}"),
        true,
    ) {
        return;
    }

    let (_testnet, bootstrap) = testnet();
    let start = |name| {
        let mut settings = config(directory.subdir(name), &bootstrap);
        settings.home_router = home_router;
        let sidecar = Sidecar::spawn(settings).unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        let mut peer = None;
        loop {
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .expect("sidecar did not report home router mode");
            match sidecar.receive_timeout(remaining).unwrap() {
                message @ SidecarMessage::Log { .. } => {
                    assert_eq!(
                        message,
                        SidecarMessage::Log {
                            level: LogLevel::Info,
                            text: LogText::new(format!("Home router mode: {mode}")).unwrap(),
                        }
                    );
                    break;
                }
                SidecarMessage::PeerEvent {
                    peer: connected,
                    up: true,
                    via_relay: false,
                } => {
                    peer = Some(connected);
                }
                SidecarMessage::PeerEvent {
                    peer: disconnected,
                    up: false,
                    ..
                } if peer == Some(disconnected) => {
                    peer = None;
                }
                _ => {}
            }
        }
        (sidecar, peer)
    };
    let (a, _) = start("a");
    let (b, peer) = start("b");
    let peer = join_pair(&a, &b, channel(), peer);
    publish_and_receive(&a, &b, peer);
    assert_eq!(
        ack(&b, CoreMessage::Leave { channel: channel() }),
        AckStatus::Queued
    );
    a.shutdown().unwrap();
    b.shutdown().unwrap();
}

// Trust only the public key for a fixture seed created inside this test store.
// The sidecar creates its separate envelope-signing identity on startup.
fn private_identity(data_dir: &Path, seed: [u8; 32]) -> [u8; 32] {
    write_test_seed(data_dir, "swarm.key", &seed);
    Ed25519KeyPair::from_seed_unchecked(&seed)
        .unwrap()
        .public_key()
        .as_ref()
        .try_into()
        .unwrap()
}

#[cfg(unix)]
fn write_test_seed(data_dir: &Path, name: &str, seed: &[u8; 32]) {
    let keys = data_dir.join("keys");
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&keys)
        .unwrap();
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(keys.join(name))
        .unwrap()
        .write_all(seed)
        .unwrap();
}

#[cfg(windows)]
fn write_test_seed(data_dir: &Path, name: &str, seed: &[u8; 32]) {
    use nacre_host::windows::files::{Directory, Name};
    for path in [data_dir.to_owned(), data_dir.join("keys")] {
        match create_private_dir(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => panic!("fixture directory: {error}"),
        }
    }
    let keys = Directory::open_private(&data_dir.join("keys")).unwrap();
    let file = keys.create_file(&Name::text(name).unwrap()).unwrap();
    file.io().write_all_at(0, seed).unwrap();
    file.io().flush().unwrap();
}

fn expect_control(sidecar: &Sidecar, from: [u8; 32], route: Route, expected: Control) {
    let deadline = Instant::now() + WAIT;
    while Instant::now() < deadline {
        let event = sidecar
            .receive_timeout(deadline.saturating_duration_since(Instant::now()))
            .expect("private control record was not delivered");
        if let SidecarMessage::ReceiveControl {
            peer,
            route: actual_route,
            packet,
        } = event
        {
            assert_eq!(peer, from);
            assert_eq!(actual_route, route);
            assert_eq!(packet, expected);
            return;
        }
    }
    panic!("private control record was not delivered");
}

fn expect_no_private_traffic(sidecar: &Sidecar, duration: Duration, seedless: bool) {
    let deadline = Instant::now() + duration;
    while Instant::now() < deadline {
        match sidecar.receive_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(
                event @ (SidecarMessage::ReceiveControl { .. } | SidecarMessage::Deliver { .. }),
            ) => {
                panic!("unexpected domain traffic: {event:?}")
            }
            Ok(SidecarMessage::PeerEvent { up: true, .. }) if seedless => {
                panic!("peer connected after seed loss")
            }
            Ok(_) => {}
            Err(mpsc::RecvTimeoutError::Timeout) => return,
            Err(error) => panic!("private sidecar stopped: {error}"),
        }
    }
}

#[test]
#[ignore = "requires local UDP and prepared Bare runtime"]
fn pilot_private_pair() {
    #[cfg(unix)]
    if !local_bind_allowed(&TestDir::new(), "pilot_private_pair", true) {
        return;
    }
    let (testnet, bootstrap) = testnet();
    let directory = TestDir::new();
    let dir_a = directory.subdir("a");
    let dir_b = directory.subdir("b");
    let peer_a = private_identity(&dir_a, [51; 32]);
    let peer_b = private_identity(&dir_b, [52; 32]);
    assert_ne!(peer_a, peer_b);

    let domain = private_domain();
    let channel = Channel::new("nacre/4/0/txs".into()).unwrap();
    let launch = |directory: &Path, peer, domain| {
        Sidecar::spawn(keeper_config(
            SidecarConfig::new_private(
                bare(),
                sidecar_dir().join("main.js"),
                directory.to_path_buf(),
                bootstrap.clone(),
                peer,
                domain,
            )
            .unwrap(),
        ))
        .unwrap()
    };
    let a = launch(&dir_a, peer_b, domain.clone());
    let b = launch(&dir_b, peer_a, domain.clone());
    assert_eq!(join_pair(&a, &b, channel.clone(), None), peer_a);
    let route = domain.route;
    expect_control(&a, peer_b, route, Control::Hello(domain.clone()));
    expect_control(&b, peer_a, route, Control::Hello(domain.clone()));
    let packet = Control::Locate(Locate::from_history(1, 0, 1, |_| Some(route.genesis)).unwrap());
    let send = CoreMessage::SendControl {
        route,
        peer: peer_b,
        packet: packet.clone(),
    };
    assert_eq!(ack(&a, send.clone()), AckStatus::Queued);
    expect_control(&b, peer_a, route, packet);
    a.shutdown().unwrap();
    b.shutdown().unwrap();

    let mut wrong = domain.clone();
    wrong.route.genesis[0] ^= 1;
    let a = launch(&dir_a, peer_b, domain.clone());
    let b = launch(&dir_b, peer_a, wrong);
    // Dial by the pinned key so the differing discovery topics cannot make
    // this pass without an actual authenticated transport connection.
    assert_eq!(
        ack(&a, CoreMessage::AddPeer { key: peer_b }),
        AckStatus::Queued
    );
    assert_eq!(join_pair(&a, &b, channel, None), peer_a);
    assert!(matches!(
        a.send(send).unwrap().receive_timeout(WAIT),
        Ok(Err(error)) if error.kind() == io::ErrorKind::NotConnected
    ));
    expect_no_private_traffic(&a, Duration::from_secs(2), false);
    expect_no_private_traffic(&b, Duration::from_secs(2), false);
    a.shutdown().unwrap();
    b.shutdown().unwrap();

    drop(testnet);
    // Keep the old UDP addresses unavailable as DHT listeners. Nothing
    // responds to bootstrap requests at these addresses.
    let _silent_seeds: Vec<_> = bootstrap
        .iter()
        .map(|entry| UdpSocket::bind(entry).unwrap())
        .collect();
    let a = launch(&dir_a, peer_b, domain.clone());
    let b = launch(&dir_b, peer_a, domain);
    for participant in [&a, &b] {
        expect_no_private_traffic(participant, Duration::from_secs(5), true);
        let stats = stats_until(participant, |_| true);
        assert_eq!((stats.peers, stats.outbound, stats.relayed), (0, 0, 0));
    }
    a.shutdown().unwrap();
    b.shutdown().unwrap();
}

#[test]
#[ignore = "requires local IPC and prepared Bare runtime"]
fn pilot_private_pair_supervisor_restart() {
    #[cfg(unix)]
    if !local_bind_allowed(
        &TestDir::new(),
        "pilot_private_pair_supervisor_restart",
        false,
    ) {
        return;
    }
    let directory = TestDir::new();
    let data_dir = directory.subdir("restart");
    create_private_dir(&data_dir).unwrap();
    let marker = data_dir.join("second-start");
    fs::write(&marker, []).unwrap();
    let config = SidecarConfig::new_private(
        bare(),
        sidecar_dir().join("test/supervisor-fixture.js"),
        data_dir,
        vec!["127.0.0.1:1".into()],
        [7; 32],
        private_domain(),
    )
    .unwrap();
    let sidecar = Sidecar::spawn(keeper_config(config)).unwrap();
    wait_restart(&sidecar, 2);
    assert!(!marker.exists());
    assert_eq!(stats_until(&sidecar, |_| true).relayed, 0);
    assert!(matches!(
        sidecar.send(CoreMessage::AddPeer { key: [8; 32] }),
        Err(error) if error.kind() == io::ErrorKind::InvalidInput
    ));
    sidecar.shutdown().unwrap();
}

#[test]
#[ignore = "requires local UDP and prepared Bare runtime"]
fn relay_modes_are_unavailable() {
    #[cfg(unix)]
    if !local_bind_allowed(&TestDir::new(), "relay_modes_are_unavailable", true) {
        return;
    }
    let (_testnet, bootstrap) = testnet();
    let directory = TestDir::new();
    for (serve, keys) in [(true, vec![]), (false, vec![[7; 32]])] {
        let mut settings = config(directory.subdir("disabled"), &bootstrap);
        settings.serve_relay = serve;
        settings.relays = keys;
        assert!(
            matches!(Sidecar::spawn(keeper_config(settings)), Err(error) if error.kind() == io::ErrorKind::Unsupported)
        );
    }
    let sidecar = Sidecar::spawn(config(directory.subdir("direct"), &bootstrap)).unwrap();
    for (mode, expected) in [
        (RelayMode::Direct, AckStatus::Queued),
        (RelayMode::Client, AckStatus::Unavailable),
        (RelayMode::Serve, AckStatus::Unavailable),
    ] {
        assert_eq!(
            ack(
                &sidecar,
                CoreMessage::SetRelay {
                    mode,
                    list: RelayKeys::new(vec![[7; 32]; 128]).unwrap()
                }
            ),
            expected
        );
    }
    assert_eq!(stats_until(&sidecar, |_| true).relayed, 0);
    sidecar.shutdown().unwrap();
}

fn fixture_config(data_dir: PathBuf) -> SidecarConfig {
    let mut config = SidecarConfig::new(
        bare(),
        sidecar_dir().join("test/supervisor-fixture.js"),
        data_dir,
    );
    config.domains = domains();
    keeper_config(config)
}

fn wait_restart(sidecar: &Sidecar, generation: u64) {
    let deadline = Instant::now() + WAIT;
    while Instant::now() < deadline && sidecar.generation() < generation {
        thread::sleep(Duration::from_millis(50));
    }
    assert!(
        sidecar.generation() >= generation,
        "sidecar did not restart"
    );
}

fn publish_byte(value: u8) -> CoreMessage {
    CoreMessage::Publish {
        channel: channel(),
        payload: gossip_payload(vec![value]),
    }
}

#[test]
#[ignore = "requires local IPC and prepared Bare runtime"]
fn supervisor_auth_restart_health_and_cleanup() {
    #[cfg(unix)]
    if !local_bind_allowed(
        &TestDir::new(),
        "supervisor_auth_restart_health_and_cleanup",
        false,
    ) {
        return;
    }
    let directory = TestDir::new();
    for marker in [
        "reject-start",
        "old-start",
        "premature-frame",
        "truncated-start",
        "exit-before-start",
        "stall-start",
    ] {
        let invalid = directory.subdir(marker);
        create_private_dir(&invalid).unwrap();
        fs::write(invalid.join(marker), []).unwrap();
        let rejected = Sidecar::spawn(fixture_config(invalid.clone()));
        assert!(rejected.is_err(), "accepted {marker}");
        assert!(!invalid.join("sidecar.sock").exists());
    }
    let data_dir = directory.subdir("valid");
    let settings = fixture_config(data_dir.clone());
    let sidecar = Sidecar::spawn(settings.clone()).unwrap();
    #[cfg(unix)]
    {
        assert_eq!(
            fs::metadata(&data_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(data_dir.join("sidecar.sock"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert!(
            UnixStream::connect(data_dir.join("sidecar.sock")).is_err(),
            "extra connection accepted"
        );
    }
    #[cfg(windows)]
    {
        use nacre_host::windows::files::{Directory, Name, ReaderShare};
        let root = Directory::open_private(&data_dir).unwrap();
        let keys = root
            .open_private_child(&Name::text("keys").unwrap())
            .unwrap();
        for name in ["peer.key", "swarm.key"] {
            assert_eq!(
                keys.open_read(&Name::text(name).unwrap(), ReaderShare::Pinned)
                    .unwrap()
                    .stamp()
                    .unwrap()
                    .length,
                32
            );
            assert!(
                fs::OpenOptions::new()
                    .write(true)
                    .open(data_dir.join("keys").join(name))
                    .is_err(),
                "seed opened for writing"
            );
        }
    }
    assert!(
        matches!(Sidecar::spawn(settings), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
    );

    assert_eq!(
        ack(&sidecar, CoreMessage::Join { channel: channel() }),
        AckStatus::Queued
    );
    let first = stats_until(&sidecar, |s| s.peers == 1);
    assert_eq!(
        ack(
            &sidecar,
            CoreMessage::Join {
                channel: Channel::new("nacre/3/0/releases".into()).unwrap()
            }
        ),
        AckStatus::Refused
    );
    let slow = sidecar
        .send(CoreMessage::Join {
            channel: Channel::new("nacre/3/0/headers".into()).unwrap(),
        })
        .unwrap();
    let stats = sidecar
        .send(CoreMessage::Stats)
        .unwrap()
        .receive_timeout(Duration::from_secs(2))
        .unwrap()
        .unwrap();
    assert!(matches!(stats.message, SidecarMessage::StatsReply(_)));
    let joined = slow.receive().unwrap();
    assert!(joined.request < stats.request);
    assert!(matches!(
        joined.message,
        SidecarMessage::Ack {
            status: AckStatus::Queued
        }
    ));
    assert_eq!(
        ack(
            &sidecar,
            CoreMessage::Leave {
                channel: Channel::new("nacre/3/0/headers".into()).unwrap()
            }
        ),
        AckStatus::Queued
    );
    assert_eq!(ack(&sidecar, publish_byte(5)), AckStatus::Refused);
    let flood_deadline = Instant::now() + WAIT;
    while sidecar.dropped_events() == 0 {
        assert!(
            Instant::now() < flood_deadline,
            "event queue never applied backpressure"
        );
        assert_eq!(ack(&sidecar, publish_byte(6)), AckStatus::Queued);
    }

    let crashed = sidecar.send(publish_byte(1)).unwrap();
    assert!(crashed.receive().is_err());
    wait_restart(&sidecar, 2);
    let second = stats_until(&sidecar, |s| s.peers == 1 && s.sent != first.sent);
    assert_eq!(ack(&sidecar, publish_byte(2)), AckStatus::Queued);
    let start = Instant::now();
    let hung = sidecar.send(CoreMessage::Stats).unwrap();
    assert!(
        matches!(hung.receive(), Err(error) if error.kind() == io::ErrorKind::TimedOut || error.kind() == io::ErrorKind::NotConnected)
    );
    assert!(start.elapsed() >= Duration::from_secs(9));
    wait_restart(&sidecar, 3);
    stats_until(&sidecar, |s| s.peers == 1 && s.sent != second.sent);
    // Wrong reply type, duplicate and stale Stats each tear down the session.
    let mismatch = sidecar.send(publish_byte(3)).unwrap();
    assert!(mismatch.receive().is_err());
    wait_restart(&sidecar, 4);
    let _ = sidecar.send(publish_byte(4)).unwrap().receive();
    wait_restart(&sidecar, 5);
    stats_until(&sidecar, |s| s.peers == 1);
    let _ = sidecar.send(publish_byte(7)).unwrap().receive();
    wait_restart(&sidecar, 6);
    stats_until(&sidecar, |s| s.peers == 1);
    sidecar.shutdown().unwrap();
    assert!(!data_dir.join("sidecar.sock").exists());
}

#[test]
#[ignore = "requires local IPC and prepared Bare runtime"]
fn wrong_local_peer_and_second_start() {
    #[cfg(unix)]
    if !local_bind_allowed(&TestDir::new(), "wrong_local_peer_and_second_start", false) {
        return;
    }
    let directory = TestDir::new();
    wrong_local_peer(&directory);

    let data_dir = directory.subdir("second-start");
    create_private_dir(&data_dir).unwrap();
    let marker = data_dir.join("second-start");
    fs::write(&marker, []).unwrap();
    let sidecar = Sidecar::spawn(fixture_config(data_dir)).unwrap();
    wait_restart(&sidecar, 2);
    assert!(
        !marker.exists(),
        "fixture did not consume second-start marker"
    );
    stats_until(&sidecar, |_| true);
    sidecar.shutdown().unwrap();
}

#[test]
#[ignore = "requires local IPC and prepared Bare runtime"]
fn supervisor_delivers_full_domain_list() {
    #[cfg(unix)]
    if !local_bind_allowed(
        &TestDir::new(),
        "supervisor_delivers_full_domain_list",
        false,
    ) {
        return;
    }
    let directory = TestDir::new();
    for count in [116, 117, 118, 255, 256, 257] {
        let data = directory.subdir(&format!("domains-{count}"));
        let mut config = fixture_config(data.clone());
        config.domains = (1..=count)
            .map(|network| {
                let mut hello = private_domain();
                hello.route.net.network = network;
                hello.route.net.fork = 1;
                let mut split = [5; 32];
                split[..4].copy_from_slice(&1u32.to_le_bytes());
                hello.split = Some(split);
                hello.kinds = List::new(
                    (0..=u8::MAX)
                        .filter(|kind| nacre_p2p::gossip::enabled(*kind))
                        .collect(),
                )
                .unwrap();
                hello
            })
            .collect();
        let launch = Sidecar::spawn(config);
        if count == 257 {
            assert!(matches!(launch, Err(error) if error.kind() == io::ErrorKind::InvalidInput));
            assert!(
                !data.exists(),
                "oversized config reached launch preparation"
            );
        } else {
            let child = launch.unwrap();
            let stats = stats_until(&child, |_| true);
            assert_eq!(u32::from(stats.outbound), count);
            child.shutdown().unwrap();
        }
        println!("{count} configured domains verified");
    }
}

#[test]
#[ignore = "requires local IPC and prepared Bare runtime"]
fn main_refuses_wrong_server_before_start() {
    #[cfg(unix)]
    if !local_bind_allowed(
        &TestDir::new(),
        "main_refuses_wrong_server_before_start",
        false,
    ) {
        return;
    }
    let directory = TestDir::new();
    let data = directory.subdir("wrong-server");
    let (mut child, mut peer) = launch_main(&data, None, true);
    assert_child_rejected(&mut child);
    let mut unexpected = [0];
    match peer.read(&mut unexpected) {
        Ok(0) => {}
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
            ) => {}
        result => panic!("unexpected traffic from rejected connection: {result:?}"),
    }
    assert_transport_inactive(&data);
}

#[cfg(unix)]
fn wrong_local_peer(directory: &TestDir) {
    let data_dir = directory.subdir("wrong-peer");
    create_private_dir(&data_dir).unwrap();
    fs::write(data_dir.join("delay-connect"), []).unwrap();
    let config = fixture_config(data_dir.clone());
    let spawn = thread::spawn(move || Sidecar::spawn(keeper_config(config)));
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut stream = loop {
        match UnixStream::connect(data_dir.join("sidecar.sock")) {
            Ok(stream) => break stream,
            Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(10)),
            Err(error) => panic!("connect wrong peer: {error}"),
        }
    };
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let start = [2, 0].into_iter().chain([0; 32]).collect::<Vec<_>>();
    write_frame(&mut stream, &start).unwrap();
    assert_eq!(read_frame(&mut stream).unwrap(), [2, 0, 0]);
    assert!(
        matches!(spawn.join().unwrap(), Err(error) if error.kind() == io::ErrorKind::PermissionDenied)
    );
}

fn authenticate_main(peer: &mut impl Read) {
    // Independent Spec 11 §4 transcript, including the frame length.
    let mut start = [0; 38];
    peer.read_exact(&mut start).unwrap();
    assert_eq!(
        hex::encode(start),
        format!("220000000200{}", "07".repeat(32))
    );
}

#[cfg(unix)]
fn launch_main(
    data_dir: &Path,
    bootstrap: Option<&[String]>,
    wrong_server: bool,
) -> (Helper, UnixStream) {
    DirBuilder::new().mode(0o700).create(data_dir).unwrap();
    let socket = data_dir.join("core.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o600)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let mut command = if wrong_server {
        let mut shell = Command::new("/bin/sh");
        shell
            .args(["-c", r#""$1" "$2"; exit $?"#, "launcher"])
            .arg(bare());
        shell
    } else {
        Command::new(bare())
    };
    command
        .arg(sidecar_dir().join("main.js"))
        .env_clear()
        .env("NACRE_SIDECAR_SOCKET", &socket)
        .env("NACRE_SIDECAR_SECRET", "07".repeat(32))
        .env("NACRE_SIDECAR_DATA_DIR", data_dir)
        .env(
            "NACRE_SIDECAR_HOME_ROUTER",
            if test_home_router() { "1" } else { "0" },
        )
        .env("NACRE_SIDECAR_DOMAINS_COUNT", "1")
        .env("NACRE_SIDECAR_DOMAINS_0", "0000")
        .env(
            "NACRE_SIDECAR_DOMAINS_DIGEST",
            "96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7",
        )
        .env("NACRE_SIDECAR_SERVE_RELAY", "1")
        .env("NACRE_SIDECAR_RELAYS", "08".repeat(32))
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    command.env("NACRE_SIDECAR_LOCAL_ONLY", "1").env(
        "NACRE_SIDECAR_BOOTSTRAP",
        bootstrap.map_or_else(|| "127.0.0.1:1".into(), |seeds| seeds.join(",")),
    );
    let child = Helper(command.spawn().unwrap());
    let deadline = Instant::now() + Duration::from_secs(5);
    let peer = loop {
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline =>
            {
                thread::sleep(Duration::from_millis(10))
            }
            Err(error) => panic!("Bare connection: {error}"),
        }
    };
    // Darwin accepts sockets with the listener's nonblocking mode. Use
    // blocking frame reads with a timeout, just like Session::start.
    peer.set_nonblocking(false).unwrap();
    if let Err(error) = peer.set_read_timeout(Some(Duration::from_secs(5))) {
        // A child that refuses the server can close first. Darwin then
        // returns EINVAL here, and the following read sees end of file.
        assert!(
            wrong_server && error.kind() == io::ErrorKind::InvalidInput,
            "set the read timeout: {error}"
        );
    }
    (child, peer)
}

#[cfg(unix)]
fn assert_child_rejected(child: &mut Helper) {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            assert!(!status.success());
            break;
        }
        assert!(
            Instant::now() < deadline,
            "child did not reject invalid IPC"
        );
        thread::sleep(Duration::from_millis(10));
    }
}

#[test]
#[ignore = "requires local IPC and prepared Bare runtime"]
fn main_rejects_ready_false_and_premature_frames() {
    #[cfg(unix)]
    if !local_bind_allowed(
        &TestDir::new(),
        "main_rejects_ready_false_and_premature_frames",
        false,
    ) {
        return;
    }
    let directory = TestDir::new();
    for (name, body) in [
        ("false", vec![2, 0, 0]),
        ("old-version", vec![1, 0, 1]),
        ("premature", encode_core(1, &CoreMessage::Stats).unwrap()),
    ] {
        let data_dir = directory.subdir(name);
        let (mut child, mut peer) = launch_main(&data_dir, None, false);
        authenticate_main(&mut peer);
        assert_transport_inactive(&data_dir);
        // A non-Ready length is rejected as soon as the prefix arrives.
        // Send the whole input together so that rejection cannot race a
        // separate write of the body.
        let mut frame = Vec::new();
        write_frame(&mut frame, &body).unwrap();
        peer.write_all(&frame).unwrap();
        assert_child_rejected(&mut child);
        assert_transport_inactive(&data_dir);
    }
}

fn command_reply(
    peer: &mut (impl Read + Write),
    request: u64,
    message: &CoreMessage,
) -> SidecarMessage {
    write_frame(peer, &encode_core(request, message).unwrap()).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        let reply = decode_sidecar(&read_frame(peer).unwrap()).unwrap();
        if reply.request != 0 {
            assert_eq!(reply.request, request);
            return reply.message;
        }
    }
    panic!("no correlated reply");
}

#[test]
#[ignore = "requires local UDP and prepared Bare runtime"]
fn main_rejects_second_ready_and_reused_core_handle() {
    #[cfg(unix)]
    if !local_bind_allowed(
        &TestDir::new(),
        "main_rejects_second_ready_and_reused_core_handle",
        true,
    ) {
        return;
    }
    let (_testnet, bootstrap) = testnet();
    let directory = TestDir::new();
    for (name, invalid) in [
        ("second-ready", vec![2, 0, 1]),
        (
            "reused-handle",
            encode_core(3, &CoreMessage::Stats).unwrap(),
        ),
    ] {
        // Main starts with inherited legacy relay options, direct-only config
        // must still start and acknowledge unavailable relay modes.
        let data_dir = directory.subdir(name);
        let (mut child, mut peer) = launch_main(&data_dir, Some(&bootstrap), false);
        assert_transport_inactive(&data_dir);
        authenticate_main(&mut peer);
        peer.write_all(&[3, 0, 0, 0, 2, 0, 1]).unwrap();
        let SidecarMessage::StatsReply(stats) = command_reply(&mut peer, 1, &CoreMessage::Stats)
        else {
            panic!("expected StatsReply")
        };
        assert_eq!(stats.relayed, 0);
        for (request, mode) in [(2, RelayMode::Client), (3, RelayMode::Serve)] {
            assert_eq!(
                command_reply(
                    &mut peer,
                    request,
                    &CoreMessage::SetRelay {
                        mode,
                        list: RelayKeys::new(vec![[8; 32]]).unwrap()
                    }
                ),
                SidecarMessage::Ack {
                    status: AckStatus::Unavailable
                }
            );
        }
        write_frame(&mut peer, &invalid).unwrap();
        assert_child_rejected(&mut child);
    }
}

fn assert_transport_inactive(path: &Path) {
    #[cfg(unix)]
    assert!(
        !path.join("keys").exists(),
        "transport started before Ready"
    );
    #[cfg(windows)]
    assert!(
        !path.join("seen/.writer.lock").exists(),
        "transport started before Ready"
    );
}

#[cfg(windows)]
use windows::{assert_child_rejected, launch_main, wrong_local_peer};

#[cfg(windows)]
mod windows {
    use super::*;
    use nacre_host::Request;
    use nacre_host::windows::files::{Directory, Name, PinnedFile, ReaderShare};
    use nacre_host::windows::pipe::{SidecarListener, SyncPipe, sidecar_storage_pair};
    use nacre_host::windows::process::{
        InheritedHandle, JobBudget, JobProcess, Launch, SuspendedProcess, job_budget,
    };
    use std::ffi::OsStr;
    use std::num::NonZeroUsize;
    use std::os::windows::io::AsHandle;
    use std::sync::Arc;

    const IO_WAIT: Duration = Duration::from_secs(5);
    const SEEN_MEMORY: u64 = 1_000_000;
    // The generated entry point is outside the module package.
    const RUNTIME_FIXTURE: &str = "runtime fixture.mjs";
    const RUNTIME_STDERR: &str = "runtime fixture.stderr";

    fn launch(
        jobs: &JobBudget,
        script: &str,
        data_dir: &Path,
        address: &str,
        bootstrap: Option<&[String]>,
        wrong_server: bool,
        storage_input: Option<&fs::File>,
    ) -> SuspendedProcess {
        let bare = bare().canonicalize().unwrap();
        let script = sidecar_dir().join(script);
        let seed = "07".repeat(32);
        let bootstrap = bootstrap.map_or_else(|| "127.0.0.1:1".into(), |seeds| seeds.join(","));
        let arguments = [script.as_os_str()];
        let owner = if wrong_server {
            "S-1-0-0".into()
        } else {
            nacre_host::windows::security::current_owner_sid().unwrap()
        };
        let mut environment = vec![
            (OsStr::new("NACRE_SIDECAR_OWNER_SID"), OsStr::new(&owner)),
            (OsStr::new("NACRE_SIDECAR_DOMAINS_COUNT"), OsStr::new("1")),
            (OsStr::new("NACRE_SIDECAR_DOMAINS_0"), OsStr::new("0000")),
            (
                OsStr::new("NACRE_SIDECAR_DOMAINS_DIGEST"),
                OsStr::new("96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7"),
            ),
            (OsStr::new("NACRE_SIDECAR_SOCKET"), OsStr::new(address)),
            (OsStr::new("NACRE_SIDECAR_SECRET"), OsStr::new(&seed)),
            (OsStr::new("NACRE_SIDECAR_DATA_DIR"), data_dir.as_os_str()),
            (
                OsStr::new("NACRE_SIDECAR_HOME_ROUTER"),
                OsStr::new(if test_home_router() { "1" } else { "0" }),
            ),
            (OsStr::new("NACRE_SIDECAR_SERVE_RELAY"), OsStr::new("1")),
            (OsStr::new("NACRE_SIDECAR_RELAYS"), OsStr::new("08")),
            (OsStr::new("NACRE_SIDECAR_LOCAL_ONLY"), OsStr::new("1")),
            (
                OsStr::new("NACRE_SIDECAR_BOOTSTRAP"),
                OsStr::new(&bootstrap),
            ),
        ];
        let input = storage_input.map(|file| InheritedHandle::duplicate(file.as_handle()).unwrap());
        let seen_memory = SEEN_MEMORY.to_string();
        let mut standard_output = None;
        if input.is_some() {
            environment.extend([
                (OsStr::new("NACRE_SIDECAR_NATIVE_SEEN"), OsStr::new("1")),
                (
                    OsStr::new("NACRE_SIDECAR_SEEN_MEMORY"),
                    OsStr::new(&seen_memory),
                ),
            ]);
            let null = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open("NUL")
                .unwrap();
            standard_output = Some(InheritedHandle::duplicate(null.as_handle()).unwrap());
        }
        let mut launch = Launch::new(&bare);
        launch.arguments = &arguments;
        launch.environment = &environment;
        if let Some((input, output)) = input.as_ref().zip(standard_output.as_ref()) {
            launch.standard = Some([input, output, output]);
        }
        launch
            .create(
                jobs,
                &Request {
                    fixed_bytes: nacre_host::available_memory().unwrap() / 4,
                    setup_bytes: 0,
                    workers: NonZeroUsize::MIN,
                    max_buffers: 0,
                    bytes_per_buffer: 0,
                },
            )
            .unwrap()
    }

    pub(super) struct TestChild {
        child: JobProcess,
        _root: Directory,
        _keys: Directory,
        storage: Option<thread::JoinHandle<io::Result<()>>>,
        _seeds: [PinnedFile; 2],
    }

    pub(super) struct TestPipe(SyncPipe);

    impl Read for TestPipe {
        fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
            self.0.reader(Instant::now() + IO_WAIT, None).read(bytes)
        }
    }

    impl Write for TestPipe {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.writer(Instant::now() + IO_WAIT, None).write(bytes)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    pub(super) fn launch_main(
        data_dir: &Path,
        bootstrap: Option<&[String]>,
        wrong_server: bool,
    ) -> (TestChild, TestPipe) {
        write_test_seed(data_dir, "peer.key", &[51; 32]);
        write_test_seed(data_dir, "swarm.key", &[52; 32]);
        let root = Directory::open_private(data_dir).unwrap();
        let keys = root
            .open_private_child(&Name::text("keys").unwrap())
            .unwrap();
        let seen = root
            .create_private_child(&Name::text("seen").unwrap())
            .unwrap();
        let seeds = ["peer.key", "swarm.key"].map(|name| {
            keys.open_read(&Name::text(name).unwrap(), ReaderShare::Pinned)
                .unwrap()
        });
        let listener = SidecarListener::bind().unwrap();
        let jobs = job_budget(u64::MAX);
        let (storage_parent, storage_input) = sidecar_storage_pair().unwrap();
        let suspended = launch(
            &jobs,
            "main.js",
            data_dir,
            &listener.address().to_string(),
            bootstrap,
            wrong_server,
            Some(&storage_input),
        );
        drop(storage_input);
        let storage = nacre_p2p::serve_test_seen_storage(
            seen,
            suspended.identity(),
            SEEN_MEMORY,
            storage_parent,
        )
        .unwrap();
        let child = suspended.resume().unwrap();
        let address = listener.address().to_string();
        let peer = TestPipe(
            listener
                .accept(child.identity(), Instant::now() + IO_WAIT, None)
                .unwrap(),
        );
        if !wrong_server {
            assert!(
                fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(address)
                    .is_err(),
                "a second Windows pipe connection was admitted"
            );
        }
        (
            TestChild {
                child,
                _root: root,
                _keys: keys,
                storage: Some(storage),
                _seeds: seeds,
            },
            peer,
        )
    }

    pub(super) fn assert_child_rejected(child: &mut TestChild) {
        let exit = child.child.wait(Instant::now() + IO_WAIT, None).unwrap();
        assert_ne!(exit, 0);
        child.child.wait_empty(Instant::now() + IO_WAIT).unwrap();
        child.storage.take().unwrap().join().unwrap().unwrap();
    }

    pub(super) fn wrong_local_peer(directory: &TestDir) {
        let data_dir = directory.subdir("wrong-peer");
        create_private_dir(&data_dir).unwrap();
        let jobs = job_budget(u64::MAX);
        let listener = SidecarListener::bind().unwrap();
        let address = listener.address().to_string();
        let expected = launch(
            &jobs,
            "test/supervisor-fixture.js",
            &data_dir,
            &address,
            None,
            false,
            None,
        );
        let impostor = launch(
            &jobs,
            "test/supervisor-fixture.js",
            &data_dir,
            &address,
            None,
            false,
            None,
        )
        .resume()
        .unwrap();
        let error = match listener.accept(expected.identity(), Instant::now() + IO_WAIT, None) {
            Ok(_) => panic!("accepted a different process with the correct secret"),
            Err(error) => error,
        };
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        drop(expected);
        impostor
            .terminate_and_wait(1, Instant::now() + IO_WAIT)
            .unwrap();
    }

    // Resolve imports from the disposable script by file URL, including when
    // the checkout contains spaces.
    fn url(relative: &str) -> String {
        let native = sidecar_dir().join(relative).canonicalize().unwrap();
        let path = native.to_str().unwrap().strip_prefix(r"\\?\").unwrap();
        let mut url = String::from("file:///");
        for byte in path.bytes() {
            match byte {
                b'\\' => url.push('/'),
                b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z' | b'/' | b':' | b'.' | b'_' | b'-' => {
                    url.push(char::from(byte))
                }
                _ => url.push_str(&format!("%{byte:02X}")),
            }
        }
        url
    }

    fn runtime_fixture(directory: &TestDir) {
        let mut script = format!(
            "import b4a from '{}';\nimport Pipe from '{}';\nimport process from '{}';\nimport os from '{}';\nimport fs from '{}';\nimport childProcess from '{}';\nimport {{FrameDecoder, decodeCore, decodeReady, encodeSidecar, encodeStart, frame}} from '{}';\n",
            url("node_modules/b4a/index.js"),
            url("node_modules/bare-pipe/index.js"),
            url("node_modules/bare-process/index.js"),
            url("node_modules/bare-os/index.js"),
            url("node_modules/bare-fs/index.js"),
            url("node_modules/bare-subprocess/index.js"),
            url("src/nbe.js"),
        );
        script.push_str(
            r#"
const data = process.env.NACRE_SIDECAR_DATA_DIR;
if (fs.existsSync(data + '/competing-owner')) fs.writeFileSync(data + '/replacement-started', '');
const grandchild = data + '/grandchild-exe';
const trace = message => {
  try { fs.writeSync(2, b4a.from(`Bare fixture: ${message}\n`)); } catch {}
};
trace(`PID ${process.pid} loaded, connecting to Core`);

const secret = b4a.from(process.env.NACRE_SIDECAR_SECRET, 'hex');
os.unsetEnv('NACRE_SIDECAR_SECRET');
if (process.env.NACRE_SIDECAR_SECRET !== undefined) throw new Error('Fixture could not clear the launch secret');
const pipe = Pipe.createConnection(process.env.NACRE_SIDECAR_SOCKET);
const decoder = new FrameDecoder(3);
let phase = 'ready';
pipe.once('connect', () => {
  trace('connected, sending Start');
  const start = frame(encodeStart(secret));
  secret.fill(0);
  pipe.write(start, () => start.fill(0));
});
let startedGrandchild = false;
pipe.on('data', bytes => decoder.push(bytes, body => {
  if (phase === 'ready') {
    if (!decodeReady(body)) throw new Error('Fixture did not receive Ready');
    trace('received Ready');
    decoder.expectedBody = null;
    phase = 'commands';
    return;
  }
  const message = decodeCore(body);
  if (message.type === 'Stats') {
    if (!startedGrandchild && fs.existsSync(grandchild)) {
      // Start the descendant on the first command, after Core has finished
      // authentication. Keep its process creation separate from startup.
      startedGrandchild = true;
      trace('creating grandchild');
      const test = fs.readFileSync(grandchild, 'utf8');
      const child = childProcess.spawn(test, ['--exact', 'windows::win_supervisor_crash_reaps_grandchild', '--nocapture'], {
        env: { SystemRoot: process.env.SystemRoot, NACRE_SUPERVISOR_TREE_ROLE: 'grandchild', NACRE_SUPERVISOR_TREE_ROOT: data },
        stdio: ['ignore', 'ignore', 'inherit']
      });
      trace(`created grandchild PID ${child.pid}`);
      child.once('exit', (code, signal) => {
        throw new Error(`Fixture grandchild exited with code ${code}, signal ${signal}`);
      });
    }
    if (fs.existsSync(data + '/truncate-next')) {
      fs.unlinkSync(data + '/truncate-next');
      pipe.write(b4a.from([7, 0, 0, 0, 2]), () => process.exit(17));
      return;
    }
    pipe.write(frame(encodeSidecar({ type: 'StatsReply', request: message.request,
      peers: 0, outbound: 0, relayed: 0, in_flight: 0, sent: 0n, received: 0n })));
  } else if (message.type === 'Shutdown') {
    if (fs.existsSync(data + '/hold-reader')) {
      fs.writeFileSync(data + '/shutdown-seen', '');
      return;
    }
    pipe.write(frame(encodeSidecar({type: 'Ack', request: message.request, status: 0})),
      () => process.exit(0));
  }
}));
pipe.on('error', error => { throw error; });
pipe.on('end', () => {
  if (phase !== 'commands') throw new Error(`Fixture connection closed during ${phase}`);
  process.exit(0);
});
"#,
        );
        fs::write(directory.subdir(RUNTIME_FIXTURE), script).unwrap();
    }

    fn runtime_config(data: PathBuf) -> SidecarConfig {
        let directory = data.parent().unwrap();
        let stderr = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(directory.join(RUNTIME_STDERR))
            .unwrap();
        let script = directory.join(RUNTIME_FIXTURE);
        let mut config = keeper_config(SidecarConfig::new(bare(), script, data));
        config.windows_stderr = Some(Arc::new(stderr));
        config
    }

    struct RuntimeDiagnostics(PathBuf);

    impl Drop for RuntimeDiagnostics {
        fn drop(&mut self) {
            if thread::panicking() {
                match fs::read(&self.0) {
                    Ok(bytes) if bytes.is_empty() => eprintln!("Bare fixture stderr was empty"),
                    Ok(bytes) => {
                        eprintln!("Bare fixture stderr:\n{}", String::from_utf8_lossy(&bytes))
                    }
                    Err(error) => eprintln!("Reading Bare fixture stderr failed: {error}"),
                }
            }
        }
    }

    #[test]
    fn win_sidecar_clock_and_domain_hex() {
        let directory = TestDir::new();
        let script = directory.subdir("ipc clock.mjs");
        let mut source = format!(
            "import b4a from '{}';\nimport EventEmitter from '{}';\nimport crypto from '{}';\nimport process from '{}';\nimport {{startSidecar}} from '{}';\nimport {{encodeReady, encodeCore, frame}} from '{}';\n",
            url("node_modules/b4a/index.js"),
            url("node_modules/bare-events/index.js"),
            url("node_modules/bare-crypto/index.js"),
            url("node_modules/bare-process/index.js"),
            url("main.js"),
            url("src/nbe.js"),
        );
        source.push_str(r#"
const assert = (label, observed, expected) => {
  console.log(`${label}: expected ${expected}, observed ${observed}`);
  if (observed !== expected) throw new Error(label);
};
function fixture() {
  const pipe = new EventEmitter();
  const env = {NACRE_SIDECAR_SOCKET: 'fixture', NACRE_SIDECAR_SECRET: '12'.repeat(32),
    NACRE_SIDECAR_DATA_DIR: 'fixture', NACRE_SIDECAR_OWNER_SID: 'S-1-5-21-1',
    NACRE_SIDECAR_NATIVE_SEEN: '1', NACRE_SIDECAR_SEEN_MEMORY: '1048576',
    NACRE_SIDECAR_DOMAINS_COUNT: '1', NACRE_SIDECAR_DOMAINS_0: '0000',
    NACRE_SIDECAR_DOMAINS_DIGEST: '96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7'};
  let exit;
  pipe.write = (_bytes, done) => done();
  const ready = payload => {
    if (payload) {
      env.NACRE_SIDECAR_DOMAINS_0 = b4a.toString(payload, 'hex');
      env.NACRE_SIDECAR_DOMAINS_DIGEST = crypto.createHash('sha256').update(payload).digest('hex');
    }
    pipe.emit('data', frame(encodeReady(true)));
  };
  pipe.destroy = () => {};
  pipe.remoteCredentials = () => ({pid: process.ppid, sid: env.NACRE_SIDECAR_OWNER_SID});
  startSidecar({env, unsetEnv: name => { delete env[name]; }, connect: () => pipe,
    createTransport: () => ({start: async () => {}, join: () => new Promise(() => {}), close: async () => {}}),
    exit: code => { exit = code; }});
  pipe.emit('connect');
  return {pipe, ready, exited: () => exit !== undefined};
}
const tick = () => new Promise(resolve => setImmediate(resolve));
const cases = [['auth', 15000], ['command', 10000]];
for (const [phase, limit] of cases) {
  for (const elapsed of [limit - 1, limit, limit + 1]) {
    const timers = new Map();
    const realSet = globalThis.setTimeout;
    const realClear = globalThis.clearTimeout;
    let counter = 0;
    let now = 0;
    globalThis.setTimeout = (call, delay) => {
      const id = ++counter;
      timers.set(id, {at: now + delay, call});
      return id;
    };
    globalThis.clearTimeout = id => timers.delete(id);
    try {
      const child = fixture();
      if (phase === 'command') {
        child.ready();
        child.pipe.emit('data', frame(encodeCore({type: 'Join', request: 1n, channel: 'nacre/1/0/blocks'})));
      }
      await tick();
      assert(`${phase} scheduled milliseconds`, [...timers.values()][0].at, limit);
      now = elapsed;
      for (const [id, timer] of [...timers]) {
        if (timer.at <= now) {
          timers.delete(id);
          timer.call();
        }
      }
      await tick();
      assert(`${phase} ${elapsed} ms expired`, child.exited(), elapsed >= limit);
      child.pipe.emit('end');
      await tick();
    } finally {
      globalThis.setTimeout = realSet;
      globalThis.clearTimeout = realClear;
    }
  }
}
for (const length of [207, 208, 209]) {
  const child = fixture();
  const payload = b4a.alloc(4 + length);
  const view = new DataView(payload.buffer, payload.byteOffset, payload.byteLength);
  view.setUint16(0, 1, true);
  view.setUint16(2, length, true);
  child.ready(payload);
  await tick();
  assert(`${length} bytes of invalid domain refused`, child.exited(), true);
}
"#);
        fs::write(&script, source).unwrap();
        let result = Command::new(bare())
            .arg(script)
            .env_clear()
            .output()
            .unwrap();
        print!("{}", String::from_utf8_lossy(&result.stdout));
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
    }

    #[test]
    fn win_sidecar_minimal_environment_private_pair_restart() {
        const TEST: &str = "windows::win_sidecar_minimal_environment_private_pair_restart";
        const BOOTSTRAP: &str = "NACRE_SIDECAR_AUDIT_BOOTSTRAP";
        if std::env::var_os("NACRE_JOB_FENCE_HANDLES").is_some() {
            nacre_host::windows::fence::FenceKeeper::run().unwrap();
            return;
        }
        if let Ok(bootstrap) = std::env::var(BOOTSTRAP) {
            let mode = std::env::var("NACRE_SIDECAR_AUDIT_SYSTEM_ROOT_CASE").unwrap();
            let root = std::env::var_os("SystemRoot");
            match mode.as_str() {
                "absent" => assert!(root.is_none(), "Core inherited a SystemRoot"),
                "empty" => assert_eq!(root.unwrap(), ""),
                "stale" => assert_eq!(root.unwrap(), r"C:\nacre-fixture-missing"),
                _ => panic!("unknown SystemRoot case"),
            }
            let directory = TestDir::new();
            let dir_a = directory.subdir("a");
            let dir_b = directory.subdir("b");
            let peer_a = private_identity(&dir_a, [51; 32]);
            let peer_b = private_identity(&dir_b, [52; 32]);
            let domain = private_domain();
            let route = domain.route;
            let make = |directory: PathBuf, peer| {
                let mut config = SidecarConfig::new_private(
                    bare(),
                    sidecar_dir().join("main.js"),
                    directory,
                    bootstrap.split(',').map(str::to_owned).collect(),
                    peer,
                    domain.clone(),
                )
                .unwrap();
                config.windows_keeper_arguments = ["--exact", TEST].map(Into::into).to_vec();
                config
            };
            let config_a = make(dir_a, peer_b);
            let config_b = make(dir_b, peer_a);
            let channel = Channel::new("nacre/4/0/txs".into()).unwrap();
            for generation in 1..=2 {
                let a = Sidecar::spawn(config_a.clone()).unwrap();
                let b = Sidecar::spawn(config_b.clone()).unwrap();
                assert_eq!(join_pair(&a, &b, channel.clone(), None), peer_a);
                expect_control(&a, peer_b, route, Control::Hello(domain.clone()));
                expect_control(&b, peer_a, route, Control::Hello(domain.clone()));
                let packet = Control::Locate(
                    Locate::from_history(generation, 0, 1, |_| Some(route.genesis)).unwrap(),
                );
                assert_eq!(
                    ack(
                        &a,
                        CoreMessage::SendControl {
                            route,
                            peer: peer_b,
                            packet: packet.clone(),
                        }
                    ),
                    AckStatus::Queued
                );
                expect_control(&b, peer_a, route, packet);
                a.shutdown().unwrap();
                b.shutdown().unwrap();
                println!("{mode} SystemRoot, private pair launch {generation}");
            }
            return;
        }
        let (_testnet, bootstrap) = testnet();
        let executable = std::env::current_exe().unwrap();
        let bare = bare();
        let temp = fixture_parent();
        for (mode, system_root) in [
            ("absent", None),
            ("empty", Some("")),
            ("stale", Some(r"C:\nacre-fixture-missing")),
        ] {
            let mut command = Command::new(&executable);
            command
                .args(["--exact", TEST, "--nocapture"])
                .env_clear()
                .env(BOOTSTRAP, bootstrap.join(","))
                .env("NACRE_TEST_BARE", &bare)
                .env("NACRE_TEST_FILE_ROOT", &temp)
                .env("NACRE_SIDECAR_AUDIT_SYSTEM_ROOT_CASE", mode)
                .stdout(Stdio::null());
            if let Some(value) = system_root {
                command.env("SystemRoot", value);
            }
            let mut child = Helper(command.spawn().unwrap());
            let deadline = Instant::now() + 4 * WAIT;
            loop {
                if let Some(status) = child.0.try_wait().unwrap() {
                    assert!(status.success(), "{mode} SystemRoot child: {status}");
                    break;
                }
                assert!(
                    Instant::now() < deadline,
                    "{mode} SystemRoot private pair expired"
                );
                thread::sleep(Duration::from_millis(50));
            }
        }
    }

    #[test]
    fn win_supervisor_truncated_frame_retry_and_blocked_reader() {
        let directory = TestDir::new();
        let data = directory.subdir("private data");
        runtime_fixture(&directory);
        let _diagnostics = RuntimeDiagnostics(directory.subdir(RUNTIME_STDERR));
        let config = runtime_config(data.clone());
        let child = Sidecar::spawn(config.clone()).unwrap();
        stats_until(&child, |_| true);
        fs::write(data.join("truncate-next"), []).unwrap();
        let result = child.send(CoreMessage::Stats);
        if let Ok(pending) = result {
            assert!(matches!(pending.receive_timeout(WAIT), Ok(Err(_))));
        }
        wait_restart(&child, 2);
        stats_until(&child, |_| true);
        fs::write(data.join("hold-reader"), []).unwrap();
        let start = Instant::now();
        thread::scope(|scope| {
            let shutdown = scope.spawn(|| child.shutdown());
            let deadline = Instant::now() + WAIT;
            while !data.join("shutdown-seen").exists() {
                assert!(Instant::now() < deadline, "child did not receive Shutdown");
                thread::sleep(Duration::from_millis(10));
            }
            let refused = matches!(
                Sidecar::spawn(config.clone()),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock
            );
            println!(
                "competing owner while old core is waiting for Shutdown: expected WouldBlock, observed refused={refused}"
            );
            assert!(refused);
            let error = shutdown.join().unwrap().unwrap_err();
            println!(
                "blocked Shutdown: expected TimedOut, observed {:?}",
                error.kind()
            );
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        });
        assert!(start.elapsed() < WAIT, "blocked reader did not cancel");
        fs::remove_file(data.join("hold-reader")).unwrap();
        let replacement = Sidecar::spawn(config).unwrap();
        stats_until(&replacement, |_| true);
        replacement.shutdown().unwrap();
    }

    #[test]
    fn win_supervisor_crash_reaps_grandchild() {
        if std::env::var_os("NACRE_JOB_FENCE_HANDLES").is_some() {
            nacre_host::windows::fence::FenceKeeper::run().unwrap();
            return;
        }
        let role = std::env::var("NACRE_SUPERVISOR_TREE_ROLE").ok();
        if let Some(role) = role.as_deref() {
            let data = PathBuf::from(std::env::var_os("NACRE_SUPERVISOR_TREE_ROOT").unwrap());
            if role == "grandchild" {
                let file = fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create_new(true)
                    .open(data.join("grandchild.lock"))
                    .unwrap();
                file.lock().unwrap();
                fs::write(data.join("grandchild-ready"), []).unwrap();
                loop {
                    thread::park();
                }
            }
            assert_eq!(role, "core");
            let child = Sidecar::spawn(runtime_config(data)).unwrap();
            stats_until(&child, |_| true);
            loop {
                thread::park();
            }
        }
        let directory = TestDir::new();
        runtime_fixture(&directory);
        let _diagnostics = RuntimeDiagnostics(directory.subdir(RUNTIME_STDERR));
        let data = directory.subdir("crash data");
        create_private_dir(&data).unwrap();
        let exe = std::env::current_exe().unwrap();
        fs::write(data.join("grandchild-exe"), exe.to_str().unwrap()).unwrap();
        let mut core = Helper(
            Command::new(&exe)
                .args([
                    "--exact",
                    "windows::win_supervisor_crash_reaps_grandchild",
                    "--nocapture",
                ])
                .env("NACRE_SUPERVISOR_TREE_ROLE", "core")
                .env("NACRE_SUPERVISOR_TREE_ROOT", &data)
                .stdout(Stdio::null())
                .spawn()
                .unwrap(),
        );
        let deadline = Instant::now() + WAIT;
        while !data.join("grandchild-ready").exists() {
            if let Some(status) = core.0.try_wait().unwrap() {
                panic!("core fixture exited before grandchild readiness with {status}");
            }
            assert!(Instant::now() < deadline, "grandchild never became ready");
            thread::sleep(Duration::from_millis(10));
        }
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(data.join("grandchild.lock"))
            .unwrap();
        assert!(
            matches!(file.try_lock(), Err(fs::TryLockError::WouldBlock)),
            "grandchild did not hold its lock"
        );
        fs::remove_file(data.join("grandchild-exe")).unwrap();
        fs::write(data.join("competing-owner"), []).unwrap();
        let config = runtime_config(data.clone());
        assert!(
            matches!(Sidecar::spawn(config.clone()), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
        );
        assert!(!data.join("replacement-started").exists());

        let kill_started = Instant::now();
        core.0.kill().unwrap();
        let deadline = Instant::now() + WAIT;
        let recovered = thread::scope(|scope| {
            // Enter replacement admission immediately after requesting core
            // termination, while the parent watches the old grandchild lock.
            let (done, result) = mpsc::sync_channel(1);
            scope.spawn(move || {
                let mut refusals = 0;
                let mut last_refusal = String::new();
                let result = loop {
                    match Sidecar::spawn(config.clone()) {
                        Err(error)
                            if error.kind() == io::ErrorKind::WouldBlock
                                && Instant::now() < deadline =>
                        {
                            refusals += 1;
                            let message = error.to_string();
                            if message != last_refusal {
                                eprintln!("Replacement startup deferred: {message}");
                                last_refusal = message;
                            }
                            thread::yield_now();
                        }
                        result => break result,
                    }
                };
                if let Err(error) = &result {
                    eprintln!("Replacement startup failed: {error}");
                }
                done.send((result, refusals)).unwrap();
            });
            let marker = data.join("replacement-started");
            let mut observed_held = false;
            let released = loop {
                match file.try_lock() {
                    Ok(()) => break kill_started.elapsed(),
                    Err(fs::TryLockError::WouldBlock) if Instant::now() < deadline => {
                        observed_held = true;
                        if marker.exists() {
                            // Recheck because release may race reading the marker.
                            assert!(
                                file.try_lock().is_ok(),
                                "replacement started while the old grandchild still held its lock"
                            );
                            break kill_started.elapsed();
                        }
                        thread::yield_now();
                    }
                    result => panic!("grandchild lock after core crash: {result:?}"),
                }
            };
            let (recovered, refusals) = result.recv_timeout(WAIT).unwrap();
            println!(
                "replacement after core death: old lock observed free at {} µs, replacement Ready observed at {} µs, observed held after kill={observed_held}, retryable refusals={refusals}",
                released.as_micros(),
                kill_started.elapsed().as_micros(),
            );
            recovered.unwrap()
        });
        core.0.wait().unwrap();
        assert!(data.join("replacement-started").exists());
        stats_until(&recovered, |_| true);
        recovered.shutdown().unwrap();
    }
}
