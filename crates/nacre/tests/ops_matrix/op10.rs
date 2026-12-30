//! 10 Direct peer control: add a manual key, report connection loss, select
//! each blind relay mode (11 §7) and keep it across a restart. A peer that
//! is reachable directly stays a direct connection. The local transport key
//! matches the key the peer authenticates, and a peer is usable on the
//! checked domain only with a fresh Hello, also after a redial.

use serde_json::{Value, json};

use crate::fixture::TempTree;

use super::support::{Home, Install, Publisher, Seed, directory, eventually, hex, preflight, tool};

const READS: [&str; 4] = [
    "node/peers",
    "node/relay-status",
    "node/status",
    "node/transport",
];

fn peers(home: &Home, install: &Install, operation: &str) -> Vec<Value> {
    let reply = home.cli(install, &["node", operation], 0);
    assert_eq!(reply["ok"], true, "{reply}");
    reply["data"]["items"].as_array().unwrap().clone()
}

/// The domain this home offers and authenticates its peers on.
fn domain(home: &Home) -> Value {
    let (network, fork) = home.net();
    json!({"network":network,"fork":fork,"genesis":hex(home.genesis.hash()),"split":null})
}

/// A listed key: a connected source pins the home's domain with its Hello.
fn row(home: &Home, key: [u8; 32], up: bool) -> Value {
    if up {
        json!({
            "key":hex(key),"up":true,"via_relay":false,
            "usable":true,"protocol":"nacre-data/7","domain":domain(home)
        })
    } else {
        json!({
            "key":hex(key),"up":false,"via_relay":false,
            "usable":false,"protocol":null,"domain":null
        })
    }
}

/// The running daemon's own transport key through the CLI. An MCP call
/// waits for a person's approval like every scoped MCP read but three.
fn transport(home: &Home, install: &Install, mcp: Option<&mut crate::mcp::Session>) -> Value {
    let reply = home.cli(install, &["node", "transport"], 0);
    assert_eq!(reply["ok"], true, "{reply}");
    if let Some(mcp) = mcp {
        let via_mcp = mcp.call("nacre_node_transport", "{}");
        assert_eq!(error(tool(&via_mcp)), APPROVAL, "{via_mcp}");
    }
    reply["data"].clone()
}

/// A scoped MCP call without a person's approval.
const APPROVAL: &str = "human-action-required";

fn error(reply: &Value) -> &str {
    reply["error"]["code"]
        .as_str()
        .unwrap_or_else(|| panic!("{reply}"))
}

#[test]
fn direct_peers() {
    let tree = TempTree::new();
    preflight(&tree.0);
    let install = Install::new(&tree.0);
    let home = Home::new(&tree.0, "home");
    let store = directory(&tree.0, "peer");
    let seed = Seed::start(&install, &[&home.sidecar(), &store]);
    let (own, key) = (seed.keys[0], seed.keys[1]);
    assert_ne!(own, key);
    let mut cli = vec!["node/peer-add", "node/relay-set", "node/stop"];
    cli.extend(READS);
    // The MCP principal may read and select a relay mode. It may not add keys.
    let mut mcp_ops = vec!["node/relay-set"];
    mcp_ops.extend(READS);
    home.grants(&cli, &mcp_ops);

    // Refusals before any daemon: a light node has no transport to relay
    // with, and the relay-only service has no start command.
    let data = home.data.to_str().unwrap();
    let (_, reply) = home.run(
        &install,
        &[
            "node", "start", "--kind", "light", "--relay", "--data", data,
        ],
    );
    assert_eq!(error(&reply), "unsupported", "{reply}");
    let (_, reply) = home.run(&install, &["relay", "start"]);
    assert_eq!(error(&reply), "invalid-argument", "{reply}");

    let daemon = home.start(&install);
    assert!(peers(&home, &install, "peers").is_empty());
    assert!(peers(&home, &install, "relay-status").is_empty());
    let mut mcp = home.mcp(&install);
    // The daemon reports the public key its transport seed derives, the key
    // the isolated seed found for this home.
    let identity = json!({
        "running":true,"key":hex(own),"protocol":"nacre-data/7","domain":domain(&home)
    });
    assert_eq!(transport(&home, &install, Some(&mut mcp)), identity);

    // A node without a saved setting is a client of the built-in relays.
    let relaying = |home: &Home| {
        let status = home.cli(&install, &["node", "status"], 0);
        let live = home.cli(&install, &["node", "relay-status"], 0);
        assert_eq!(
            status["data"]["relaying"], live["data"]["relaying"],
            "{live}"
        );
        status["data"]["relaying"].clone()
    };
    let default = relaying(&home);
    assert_eq!(default["mode"], 1, "{default}");
    assert_eq!(default["relayed"], "0", "{default}");
    let builtin: u32 = default["relays"].as_str().unwrap().parse().unwrap();
    assert!(builtin >= 1, "{default}");

    // Every mode is accepted through both clients. The MCP principal's call
    // waits for the person's one-use approval (spec 16, Admission and
    // launch). Mode 3 is not a mode.
    let direct = home.cli(
        &install,
        &["node", "relay-set", "--mode", "0", "--keys", "[]"],
        0,
    );
    assert_eq!(direct["data"]["accepted"], true, "{direct}");
    let via_mcp = mcp.call("nacre_node_relay_set", r#"{"mode":0,"keys":[]}"#);
    assert_eq!(error(tool(&via_mcp)), APPROVAL, "{via_mcp}");
    let via_mcp = home
        .approved_tool(
            &install,
            &mut mcp,
            "node/relay-set",
            r#"{"mode":0,"keys":[]}"#,
        )
        .unwrap();
    assert_eq!(tool(&via_mcp), &direct, "{via_mcp}");
    assert_eq!(relaying(&home)["relays"], "0");
    for mode in ["1", "2"] {
        let keys = format!(r#"["{}"]"#, hex(key));
        let accepted = home.cli(
            &install,
            &["node", "relay-set", "--mode", mode, "--keys", &keys],
            0,
        );
        assert_eq!(
            accepted["data"]["accepted"], true,
            "mode {mode}: {accepted}"
        );
        let body = format!(r#"{{"mode":{mode},"keys":{keys}}}"#);
        let via_mcp = mcp.call("nacre_node_relay_set", &body);
        assert_eq!(error(tool(&via_mcp)), APPROVAL, "{via_mcp}");
        let via_mcp = home
            .approved_tool(&install, &mut mcp, "node/relay-set", &body)
            .unwrap();
        assert_eq!(tool(&via_mcp), &accepted, "mode {mode}: {via_mcp}");
        let state = relaying(&home);
        assert_eq!(state["mode"], mode.parse::<u32>().unwrap(), "{state}");
        assert_eq!(state["relays"], (builtin + 1).to_string(), "{state}");
    }
    // Back to a client of the built-in relays and one own key.
    let keys = format!(r#"["{}"]"#, hex(key));
    let client = home.cli(
        &install,
        &["node", "relay-set", "--mode", "1", "--keys", &keys],
        0,
    );
    assert_eq!(client["data"]["accepted"], true, "{client}");
    let (_, undefined) = home.run(
        &install,
        &[
            "--data",
            home.data.to_str().unwrap(),
            "node",
            "relay-set",
            "--mode",
            "3",
            "--keys",
            "[]",
        ],
    );
    assert_eq!(error(&undefined), "invalid-argument", "{undefined}");
    let via_mcp = mcp.call("nacre_node_relay_set", r#"{"mode":3,"keys":[]}"#);
    assert_eq!(error(tool(&via_mcp)), "invalid-argument", "{via_mcp}");

    // Only the CLI principal may add a key. A zero key is not a key.
    let denied = mcp.call(
        "nacre_node_peer_add",
        &format!(r#"{{"key":"{}"}}"#, hex(key)),
    );
    assert_eq!(error(tool(&denied)), "permission-denied", "{denied}");
    let zero = home.cli(&install, &["node", "peer-add", "--key", &hex([0; 32])], 3);
    assert_eq!(error(&zero), "invalid-argument", "{zero}");
    assert!(peers(&home, &install, "peers").is_empty());

    // The released alias and the canonical name both add a manual key. The
    // unreachable second key stays listed as down.
    let added = home.cli(&install, &["node", "peer", "add", "--key", &hex(key)], 0);
    assert_eq!(added["data"]["accepted"], true, "{added}");
    let absent = [0x42; 32];
    let added = home.cli(&install, &["node", "peer-add", "--key", &hex(absent)], 0);
    assert_eq!(added["data"]["accepted"], true, "{added}");
    let own_key = home.cli(&install, &["node", "peer-add", "--key", &hex(own)], 0);
    assert_eq!(
        own_key["data"]["accepted"], false,
        "the sidecar refuses its own key"
    );
    let mut expected = vec![row(&home, key, false), row(&home, absent, false)];
    expected.sort_by_key(|value| value["key"].as_str().unwrap().to_owned());
    assert_eq!(peers(&home, &install, "peers"), expected);

    // The peer comes up on the isolated seed and is reported as a direct
    // connection; the approved MCP read matches the CLI.
    let peer = Publisher::start(
        &install,
        &store,
        &seed,
        home.hello(vec![5, 6]),
        Default::default(),
    );
    eventually("manual peer up", || {
        peers(&home, &install, "peers")
            .contains(&row(&home, key, true))
            .then_some(())
    });
    let live = peers(&home, &install, "relay-status");
    assert_eq!(live, [row(&home, key, true)]);
    let cli_page = home.cli(&install, &["node", "relay-status"], 0);
    let mcp_page = mcp.call("nacre_node_relay_status", "{}");
    assert_eq!(error(tool(&mcp_page)), APPROVAL, "{mcp_page}");
    let mcp_page = home
        .approved_tool(&install, &mut mcp, "node/relay-status", "{}")
        .unwrap();
    assert_eq!(tool(&mcp_page), &cli_page, "{mcp_page}");

    // Pages of one row: the cursor continues in key order.
    let first = home.cli(&install, &["node", "peers", "--limit", "1"], 0);
    let cursor = first["data"]["next_cursor"]
        .as_str()
        .expect("next page")
        .to_owned();
    let second = home.cli(
        &install,
        &["node", "peers", "--limit", "1", "--cursor", &cursor],
        0,
    );
    let mut paged = first["data"]["items"].as_array().unwrap().clone();
    paged.extend(second["data"]["items"].as_array().unwrap().iter().cloned());
    assert_eq!(paged, peers(&home, &install, "peers"));
    assert_eq!(second["data"]["next_cursor"], Value::Null);

    // Connection loss is reported: the key stays listed and goes down.
    peer.shutdown();
    eventually("connection loss", || {
        peers(&home, &install, "peers")
            .contains(&row(&home, key, false))
            .then_some(())
    });
    assert!(peers(&home, &install, "relay-status").is_empty());
    // A cursor from before the loss is stale.
    let stale = home.cli(
        &install,
        &["node", "peers", "--limit", "1", "--cursor", &cursor],
        3,
    );
    assert_eq!(error(&stale), "stale-cursor", "{stale}");
    let status = home.cli(&install, &["node", "status"], 0);
    assert_eq!(status["ok"], true, "{status}");
    mcp.close();

    // The manual keys survive a restart and the daemon dials them again
    // under the same identity. The peer is usable again only with the Hello
    // the new transport child authenticates.
    daemon.stop(&home, &install);
    let daemon = home.start(&install);
    assert_eq!(transport(&home, &install, None), identity);
    assert_eq!(peers(&home, &install, "peers"), expected);
    // The relay setting survives the restart.
    let restarted = relaying(&home);
    assert_eq!(restarted["mode"], 1, "{restarted}");
    assert_eq!(
        restarted["relays"],
        (builtin + 1).to_string(),
        "{restarted}"
    );
    let peer = Publisher::start(
        &install,
        &store,
        &seed,
        home.hello(vec![5, 6]),
        Default::default(),
    );
    eventually("redialed peer up", || {
        peers(&home, &install, "peers")
            .contains(&row(&home, key, true))
            .then_some(())
    });
    peer.shutdown();
    daemon.stop(&home, &install);
}
