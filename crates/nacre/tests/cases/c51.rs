use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use serde_json::{Value, json};

use super::{
    Binaries, Case, Fixture, Key, Outcome,
    c22::{bind_denied, endpoints, provision},
    c29::attach,
    clients::{
        Endpoints, Identity,
        Transport::{Tcp, Unix},
    },
    daemon_process::IO_WAIT,
    error,
    fixture::copy_node_catalog,
    foreground::Foreground,
    text,
};

#[cfg(unix)]
use super::{fixture, mcp};
#[cfg(unix)]
#[path = "../ops_matrix/support.rs"]
#[allow(
    dead_code,
    clippy::duplicate_mod,
    reason = "The transport log case uses the loopback installation."
)]
mod loopback;

const LOGS: &str = "node/logs";
const PATH: &str = "/v1/node/logs";
const RAW: &str = "fixture-ticket fixture-private-key fixture-private-prompt";
const ROUTER: &str = "Home router mode: on (32 peers, 3 parallel connection attempts, random-port hole punching disabled).";
const CONNECTED: &str = "Direct peer connected.";
const DISCONNECTED: &str = "Direct peer disconnected.";

pub(super) const CASES: &[Case] = &[Case {
    name: "transport_logs",
    covers: &[Key::Operation(LOGS)],
    run: transport_logs,
}];

#[test]
#[ignore = "The interface coverage runner executes this case by default"]
fn transport_logs_real_daemon() {
    let target = Path::new(env!("CARGO_TARGET_TMPDIR")).join("interface");
    let binaries = Binaries::build_in(&target);
    let mut fixture = Fixture::new(&binaries);
    assert!(matches!(
        transport_logs(&mut fixture, &super::inventory()),
        Outcome::Passed
    ));
}

#[cfg(unix)]
fn install(fixture: &Fixture<'_>, cli: &Command) -> (PathBuf, PathBuf) {
    loopback::preflight(fixture.root());
    let install = loopback::Install::new(fixture.root());
    fs::copy(cli.get_program(), &install.nacre).unwrap();
    install.seed(&[]);
    (install.nacre, install.script)
}

#[cfg(windows)]
fn install(fixture: &Fixture<'_>, cli: &Command) -> (PathBuf, PathBuf) {
    use super::daemon_process::DaemonProcess;

    let source = std::env::var_os("NACRE_TEST_SIDECAR_PACKAGE").expect("Windows sidecar package");
    let daemon = fixture.test_command();
    let child = DaemonProcess::install(
        Path::new(daemon.get_program()),
        fixture.root(),
        Path::new(cli.get_program()),
        Path::new(&source),
    );
    assert_eq!(child.event(), "installed");
    child.stop();
    (
        fixture.root().join("nacre.exe"),
        fixture.root().join("sidecar/main.js"),
    )
}

fn simulated_transport(script: &Path) {
    // Keep the production sidecar protocol and replace its
    // network backend with deterministic peer transitions and untrusted text.
    let main = fs::read_to_string(script).unwrap();
    let entry = "try { startSidecar(); }";
    assert_eq!(main.matches(entry).count(), 1);
    let fake = format!(
        r#"try {{ startSidecar({{
          createTransport: (_config, emit) => {{
            let dial = 0;
            return {{
              start: async () => {{}},
              close: async () => {{}},
              join: async () => true,
              leave: async () => true,
              stats: request => ({{
                type: 'StatsReply', request, peers: 0, outbound: 0, relayed: 0,
                in_flight: 0, sent: 0n, received: 0n,
              }}),
              addPeer: peer => {{
                emit({{ type: 'Log', request: 0n, level: 2, text: '{RAW}' }});
                emit({{ type: 'PeerEvent', request: 0n, peer, up: ++dial === 1, via_relay: false }});
                return true;
              }},
            }};
          }},
        }}); }}"#
    );
    fs::write(script, main.replace(entry, &fake)).unwrap();
}

fn redacted(reply: Value, key: &str) -> Value {
    let encoded = reply.to_string();
    for private in RAW.split_ascii_whitespace().chain([key]) {
        assert!(
            !encoded.contains(private),
            "log reply contains private text"
        );
    }
    reply
}

fn read(api: &Endpoints, handle: &str, query: &Value, status: u16, key: &str) -> Value {
    let body = query.to_string();
    let private = redacted(api.post(Unix, PATH, handle, &body, status), key);
    let tcp = redacted(api.post(Tcp, PATH, handle, &body, status), key);
    assert_eq!(private, tcp);
    private
}

fn check_page(reply: &Value, level: &str, message: &str) -> String {
    assert_eq!(reply["ok"], true);
    let time = text(&reply["data"]["items"][0]["time_ms"]);
    assert_eq!(time.parse::<u64>().unwrap().to_string(), time);
    assert_eq!(
        reply["data"]["items"],
        json!([{"time_ms":time,"level":level,"text":message}])
    );
    text(&reply["data"]["next_cursor"]).to_owned()
}

fn transport_logs(fixture: &mut Fixture<'_>, _: &Value) -> Outcome {
    let data = fixture.data();
    provision(&data);
    copy_node_catalog(&data);
    let scope = &[LOGS, "node/peer-add", "node/stop"];
    let reader = &["chain/head"];
    fixture.grants(scope, reader);

    let cli = fixture.cli_command();
    let (binary, script) = install(fixture, &cli);
    simulated_transport(&script);
    let mut command = Command::new(binary);
    command
        .env_clear()
        .envs(
            cli.get_envs()
                .filter_map(|(name, value)| Some((name, value?))),
        )
        .current_dir(fixture.root())
        .args(["node", "start", "--json", "--home-router", "--data"])
        .arg(&data)
        .stdin(Stdio::null())
        .stdout(Stdio::piped());
    let mut daemon = Foreground::spawn(command);
    let started: Value = serde_json::from_str(&daemon.startup_line()).unwrap();
    if bind_denied(&started) {
        return Outcome::BindSkipped;
    }
    assert_eq!(started["ok"], true, "{started}");
    let api = endpoints(&data);
    let allowed = attach(fixture, &api, scope);
    let handle = text(&allowed["handle"]);

    let key = "42".repeat(32);
    for event in [CONNECTED, DISCONNECTED] {
        let ack = fixture.cli_json(&["node", "peer-add", "--key", &key], 0);
        assert_eq!(ack["data"]["accepted"], true);
        let deadline = Instant::now() + IO_WAIT;
        loop {
            let reply = redacted(api.post(Unix, PATH, handle, "{}", 200), &key);
            if reply["data"]["items"]
                .as_array()
                .unwrap()
                .iter()
                .any(|row| row["text"] == event)
            {
                break;
            }
            assert!(Instant::now() < deadline, "missing simulated event {event}");
            thread::sleep(Duration::from_millis(100));
        }
    }

    let first = read(&api, handle, &json!({"limit":1}), 200, &key);
    let cursor = check_page(&first, "info", ROUTER);
    assert_eq!(
        redacted(fixture.cli_json(&["node", "logs", "--limit", "1"], 0), &key),
        first
    );
    let input = json!({"limit":1,"cursor":cursor});
    let second = read(&api, handle, &input, 200, &key);
    assert_ne!(check_page(&second, "info", CONNECTED), cursor);
    assert_eq!(
        redacted(
            fixture.cli_json(&["node", "logs", "--limit", "1", "--cursor", &cursor], 0),
            &key
        ),
        second
    );

    let invalid = read(&api, handle, &json!({"limit":0}), 400, &key);
    assert_eq!(invalid["error"]["code"], "invalid-argument");
    let invalid_cli = redacted(fixture.cli_json(&["node", "logs", "--limit", "0"], 1), &key);
    assert_eq!(invalid_cli["error"]["code"], "invalid-argument");

    let mut attach = fixture.attach_body(Identity::Mcp, reader);
    attach["seconds"] = json!(60);
    let denied = api.post(
        Unix,
        "/v1/auth/attach",
        &fixture.bootstrap(),
        &attach.to_string(),
        200,
    );
    let denied = read(&api, text(&denied["data"]["handle"]), &json!({}), 403, &key);
    assert_eq!(denied, error("permission-denied"));
    let mut mcp = fixture.mcp();
    let refused = redacted(mcp.call("nacre_node_logs", "{}"), &key);
    assert_eq!(refused["isError"], true);
    assert_eq!(refused["structuredContent"], denied);
    mcp.close();

    let stopped = fixture.cli_json(&["node", "stop"], 0);
    assert_eq!(stopped["data"]["accepted"], true);
    daemon.wait();
    Outcome::Passed
}
