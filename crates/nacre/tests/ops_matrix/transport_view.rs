//! Run the shipping daemon and stdio server with a deterministic
//! sidecar transport that emits peer transitions and untrusted log text.

use std::{
    fs,
    net::{Ipv4Addr, SocketAddrV4},
    time::{Duration, Instant},
};

use serde_json::{Value, json};

use super::{
    clients::{Endpoints, Transport},
    fixture::TempTree,
    mcp::Session,
    support::{CLI, Home, Install, MCP, eventually, hex, preflight, tool},
};

const LOGS: &str = "/v1/node/logs";
const MISSING: &str = "Transport unavailable (sidecar bundle missing).";
const ROUTER: &str = "Home router mode: on (32 peers, 3 parallel connection attempts, random-port hole punching disabled).";
const CONNECTED: &str = "Direct peer connected.";
const DISCONNECTED: &str = "Direct peer disconnected.";
const RECONNECTED: &str = "Direct peer reconnected.";
const RAW: &str = "fixture-ticket fixture-private-key fixture-private-prompt";

fn simulated_transport(install: &Install) {
    let main = fs::read_to_string(&install.script).unwrap();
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
                emit({{ type: 'PeerEvent', request: 0n, peer, up: ++dial !== 2, via_relay: false }});
                return true;
              }},
            }};
          }},
        }}); }}"#
    );
    fs::write(&install.script, main.replace(entry, &fake)).unwrap();
    install.seed(&[]);
}

fn endpoints(home: &Home) -> Endpoints {
    let port = fs::read_to_string(home.data.join("api.port")).unwrap();
    Endpoints {
        tcp: SocketAddrV4::new(Ipv4Addr::LOCALHOST, port.parse().unwrap()),
        unix: Endpoints::private_path(&home.data),
    }
}

fn attach(endpoints: &Endpoints, home: &Home, principal: &str, operation: &str) -> String {
    let (network, fork) = home.net();
    let arguments = json!({
        "principal":principal, "client":if principal == CLI {"cli"} else {"mcp"},
        "network":network, "fork":fork, "seconds":60, "operations":[operation],
    });
    let bootstrap = fs::read_to_string(home.data.join("api.token")).unwrap();
    let reply = endpoints.post(
        Transport::Unix,
        "/v1/auth/attach",
        &bootstrap,
        &arguments.to_string(),
        200,
    );
    reply["data"]["handle"].as_str().unwrap().to_owned()
}

fn daemon_logs(endpoints: &Endpoints, bearer: &str, query: &Value, status: u16) -> Value {
    let query = query.to_string();
    let unix = endpoints.post(Transport::Unix, LOGS, bearer, &query, status);
    assert_eq!(
        unix,
        endpoints.post(Transport::Tcp, LOGS, bearer, &query, status)
    );
    unix
}

fn approved_logs(
    endpoints: &Endpoints,
    home: &Home,
    install: &Install,
    bearer: &str,
    query: &Value,
    status: u16,
) -> Value {
    let body = query.to_string();
    let get = |transport| {
        let approval = match home.review(install, "node/logs", &body) {
            Ok(reference) => reference,
            Err(refusal) => {
                assert_eq!(status, 409, "{refusal}");
                assert_eq!(refusal["error"]["code"], "stale-cursor");
                return refusal;
            }
        };
        let mut request = endpoints.request(transport, LOGS, bearer, &body);
        request.headers.push(("X-Nacre-Decision", approval));
        endpoints.send(transport, request, status)
    };
    let unix = get(Transport::Unix);
    assert_eq!(unix, get(Transport::Tcp));
    unix
}

fn mcp_logs(
    home: &Home,
    install: &Install,
    mcp: &mut Session,
    query: &Value,
    error: bool,
) -> Value {
    let body = query.to_string();
    let result = match home.approved_tool(install, mcp, "node/logs", &body) {
        Ok(result) => result,
        Err(refusal) => {
            assert!(error, "{refusal}");
            return refusal;
        }
    };
    assert_eq!(result["isError"], error);
    let text = result.to_string();
    assert!(
        RAW.split_ascii_whitespace()
            .all(|secret| !text.contains(secret))
    );
    assert!(!text.contains(&hex([0x42; 32])));
    tool(&result).clone()
}

fn rows(reply: &Value, expected: &[(&str, &str)]) {
    assert_eq!(reply["ok"], true);
    let items = reply["data"]["items"].as_array().unwrap();
    assert_eq!(items.len(), expected.len());
    for (row, (level, text)) in items.iter().zip(expected) {
        let time = row["time_ms"].as_str().unwrap();
        assert_eq!(time.parse::<u64>().unwrap().to_string(), time);
        assert_eq!(row, &json!({"time_ms":time,"level":level,"text":text}));
    }
}

#[test]
fn transport_view() {
    let tree = TempTree::new();
    preflight(&tree.0);
    let install = Install::new(&tree.0);
    let home = Home::new(&tree.0, "net");
    let scope = ["node/logs", "node/peer-add", "node/status", "node/stop"];
    home.grants(&scope, &scope);
    simulated_transport(&install);

    let daemon = home.start_with_transport(&install, &["--home-router"], "Home router mode: on");
    let api = endpoints(&home);
    let cli = attach(&api, &home, CLI, "node/logs");
    let agent = attach(&api, &home, MCP, "node/logs");
    let mut mcp = home.mcp(&install);
    let initial = daemon_logs(&api, &cli, &json!({}), 200);
    rows(&initial, &[("info", ROUTER)]);
    assert_eq!(initial, home.cli(&install, &["node", "logs"], 0));
    assert_eq!(
        initial,
        mcp_logs(&home, &install, &mut mcp, &json!({}), false)
    );

    let dial = |event: &str| {
        let key = hex([0x42; 32]);
        let ack = home.cli(&install, &["node", "peer-add", "--key", &key], 0);
        assert_eq!(ack["data"]["accepted"], true);
        let deadline = Instant::now() + Duration::from_secs(10);
        eventually(event, || {
            assert!(Instant::now() < deadline, "missing simulated event {event}");
            let reply = home.cli(&install, &["node", "logs"], 0);
            reply["data"]["items"]
                .as_array()
                .unwrap()
                .iter()
                .any(|row| row["text"] == event)
                .then_some(())
        });
    };
    dial(CONNECTED);
    dial(DISCONNECTED);

    let query = json!({"limit":1});
    let first = daemon_logs(&api, &cli, &query, 200);
    let first_mcp = approved_logs(&api, &home, &install, &agent, &query, 200);
    rows(&first, &[("info", ROUTER)]);
    assert_eq!(
        first,
        home.cli(&install, &["node", "logs", "--limit", "1"], 0)
    );
    assert_eq!(
        first_mcp,
        mcp_logs(&home, &install, &mut mcp, &query, false)
    );
    assert_eq!(first["data"]["items"], first_mcp["data"]["items"]);
    let cursor = first["data"]["next_cursor"].as_str().unwrap();
    let agent_cursor = first_mcp["data"]["next_cursor"].as_str().unwrap();
    assert_ne!(cursor, agent_cursor);
    let continuation = json!({"cursor":cursor,"limit":100});
    let stale = approved_logs(&api, &home, &install, &agent, &continuation, 409);
    assert_eq!(stale["error"]["code"], "stale-cursor");
    assert_eq!(
        stale,
        mcp_logs(&home, &install, &mut mcp, &continuation, true)
    );

    // Appends during pagination stay outside either principal's frozen view.
    dial(RECONNECTED);
    let tail = daemon_logs(&api, &cli, &continuation, 200);
    let agent_tail = json!({"cursor":agent_cursor,"limit":100});
    assert_eq!(
        tail,
        home.cli(
            &install,
            &["node", "logs", "--limit", "100", "--cursor", cursor],
            0
        )
    );
    assert_eq!(
        tail,
        approved_logs(&api, &home, &install, &agent, &agent_tail, 200)
    );
    assert_eq!(
        tail,
        mcp_logs(&home, &install, &mut mcp, &agent_tail, false)
    );
    assert!(tail["data"]["next_cursor"].is_null());
    rows(&tail, &[("info", CONNECTED), ("warn", DISCONNECTED)]);
    let latest = daemon_logs(&api, &cli, &json!({}), 200);
    rows(
        &latest,
        &[
            ("info", ROUTER),
            ("info", CONNECTED),
            ("warn", DISCONNECTED),
            ("info", RECONNECTED),
        ],
    );
    assert_eq!(latest, home.cli(&install, &["node", "logs"], 0));
    assert_eq!(
        latest,
        mcp_logs(&home, &install, &mut mcp, &json!({}), false)
    );
    for (limit, value) in [("0", 0), ("101", 101)] {
        let query = json!({"limit":value});
        let invalid = daemon_logs(&api, &cli, &query, 400);
        assert_eq!(invalid["error"]["code"], "invalid-argument");
        assert_eq!(
            invalid["error"]["code"],
            home.cli(&install, &["node", "logs", "--limit", limit], 1)["error"]["code"]
        );
        assert_eq!(
            invalid["error"]["code"],
            mcp_logs(&home, &install, &mut mcp, &query, true)["error"]["code"]
        );
    }

    home.grants(&["node/status", "node/stop"], &["node/status"]);
    let reader = attach(&api, &home, CLI, "node/status");
    let denied = daemon_logs(&api, &reader, &json!({}), 403);
    assert_eq!(denied["error"]["code"], "permission-denied");
    assert_eq!(denied, daemon_logs(&api, &cli, &json!({}), 403));
    assert_eq!(denied, home.cli(&install, &["node", "logs"], 3));
    assert_eq!(
        denied,
        mcp_logs(&home, &install, &mut mcp, &json!({}), true)
    );
    mcp.close();
    daemon.stop(&home, &install);

    fs::rename(
        install.script.parent().unwrap(),
        tree.0.join("unused-sidecar"),
    )
    .unwrap();
    home.grants(&scope, &scope);
    let daemon = home.start_with_transport(&install, &[], MISSING);
    let api = endpoints(&home);
    let cli = attach(&api, &home, CLI, "node/logs");
    let mut mcp = home.mcp(&install);
    let missing = daemon_logs(&api, &cli, &json!({}), 200);
    rows(&missing, &[("warn", MISSING)]);
    assert_eq!(missing, home.cli(&install, &["node", "logs"], 0));
    assert_eq!(
        missing,
        mcp_logs(&home, &install, &mut mcp, &json!({}), false)
    );
    let expired = daemon_logs(&api, &cli, &continuation, 409);
    assert_eq!(expired, stale);
    assert_eq!(
        expired,
        home.cli(
            &install,
            &["node", "logs", "--cursor", cursor, "--limit", "100"],
            3
        )
    );
    mcp.close();
    daemon.stop(&home, &install);
}
