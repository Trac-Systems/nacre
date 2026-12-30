//! Synchronization on a daemon without a transport bundle: direct peer
//! control, the local transport identity and the follow job. The live
//! loopback cases are `direct_peers` and `resume_follow` in
//! `tests/ops_matrix.rs`.
//!
//! A Windows node always has its transport: a Windows start refuses
//! without the bundled sidecar, so the fixture runs every Windows node on
//! its loopback testnet. There the transport effects are accepted, and the
//! manual key stays listed as down; the rest of the case is the same.

use std::{thread, time::Duration};

use nacre_order::node::Check;
use serde_json::{Value, json};

use super::{
    Case, Key, Outcome,
    c22::{bind_denied, endpoints, foreground, provision, publish_first},
    c29::{attach, stop},
    c30::{Call, check_owners},
    clients::Fixture,
    error, text,
};

const READS: &[&str] = &["node/peers", "node/relay-status"];
const OWNED: &[&str] = &[
    "node/peers",
    "node/relay-set",
    "node/relay-status",
    "node/sync",
    "node/transport",
];

pub(super) const CASES: &[Case] = &[Case {
    name: "direct_controls_without_transport",
    covers: &[
        Key::Operation("node/peer-add"),
        Key::Operation("node/peers"),
        Key::Operation("node/relay-set"),
        Key::Operation("node/relay-status"),
        Key::Operation("node/sync"),
        Key::Operation("node/transport"),
    ],
    run: direct_controls,
}];

fn ok(data: Value) -> Value {
    json!({"ok":true,"data":data})
}

fn direct_controls(fixture: &mut Fixture<'_>, inventory: &Value) -> Outcome {
    check_owners(inventory, OWNED, true);
    // The released alias keeps node/peer-add out of check_owners.
    for binding in ["cli", "mcp", "http"] {
        let rows = super::array(&inventory["data"]["registries"][binding]["operations"]);
        let row = rows.iter().find(|row| row["name"] == "node/peer-add").unwrap();
        assert_eq!(row["handler_registered"], true, "{binding}");
    }
    let data = fixture.data();
    let genesis = provision(&data);
    publish_first(&data, &genesis, Check::Sample);
    let operator = [
        "jobs/cancel",
        "jobs/status",
        "node/peer-add",
        "node/peers",
        "node/relay-set",
        "node/relay-status",
        "node/status",
        "node/stop",
        "node/sync",
        "node/transport",
    ];
    // The MCP principal may read and select a relay mode.
    fixture.grants(
        &operator,
        &[
            "node/peers",
            "node/relay-set",
            "node/relay-status",
            "node/transport",
        ],
    );
    let (mut child, started) = foreground(fixture, &[]);
    if bind_denied(&started) {
        assert_eq!(child.0.wait().unwrap().code(), Some(3));
        return Outcome::BindSkipped;
    }
    assert_eq!(started["ok"], true, "{started}");
    let bound = endpoints(&data);
    let scope = attach(fixture, &bound, &operator);
    let handle = text(&scope["handle"]);
    let mut mcp = fixture.mcp();

    // No connection and no saved keys (no transport off Windows): both
    // reads are empty pages. The live page also shows the default relay
    // mode 1 with the built-in relay list and no relayed peer. A scoped
    // MCP call waits for a person's approval.
    let empty = ok(json!({"items":[],"next_cursor":null}));
    let approval = error("human-action-required");
    for operation in READS {
        let call = Call::new(operation, json!({}));
        let reply = call.cli(fixture, 0);
        if *operation == "node/relay-status" {
            let relaying = &reply["data"]["relaying"];
            assert_eq!(relaying["mode"], 1, "{reply}");
            assert_eq!(relaying["relayed"], "0", "{reply}");
            assert!(text(&relaying["relays"]).parse::<u32>().unwrap() >= 1, "{reply}");
            let mut page = reply.clone();
            page["data"].as_object_mut().unwrap().remove("relaying");
            assert_eq!(page, empty, "{operation}");
        } else {
            assert_eq!(reply, empty, "{operation}");
        }
        assert_eq!(call.mcp(&mut mcp), approval, "{operation}");
        call.http(&bound, handle, 200, &reply);
    }

    // The local identity: without a transport there is no key and no
    // offered domain. A Windows node reports its pinned key and domain.
    let transport = Call::new("node/transport", json!({}));
    let identity = transport.cli(fixture, 0);
    assert_eq!(transport.mcp(&mut mcp), approval);
    transport.http(&bound, handle, 200, &identity);
    #[cfg(unix)]
    assert_eq!(
        identity,
        ok(json!({"running":false,"key":null,"protocol":null,"domain":null}))
    );
    #[cfg(windows)]
    {
        let data = &identity["data"];
        assert_eq!(data["running"], true, "{identity}");
        assert_eq!(text(&data["key"]).len(), 64, "{identity}");
        assert_eq!(data["protocol"], "nacre-data/7", "{identity}");
        assert_eq!(data["domain"]["fork"], 0, "{identity}");
        assert_eq!(data["domain"]["split"], Value::Null, "{identity}");
    }

    // Every relay mode needs the transport: the CLI exit, HTTP status and
    // reply of a transport effect. The MCP call waits for approval first.
    #[cfg(unix)]
    let (exit, status, effect) = (
        3,
        409,
        super::c30::envelope("unavailable", "The operation is unavailable.", ""),
    );
    #[cfg(windows)]
    let (exit, status, effect) = (0, 200, ok(json!({"accepted":true})));
    for mode in [0, 1, 2] {
        let relay = Call::new("node/relay-set", json!({"mode":mode,"keys":[]}));
        assert_eq!(relay.cli(fixture, exit), effect, "mode {mode}");
        assert_eq!(relay.mcp(&mut mcp), approval, "mode {mode}");
        relay.http(&bound, handle, status, &effect);
    }
    let zero = Call::new(
        "node/relay-set",
        json!({"mode":1,"keys":["00".repeat(32)]}),
    );
    assert_eq!(zero.cli(fixture, 3), error("invalid-argument"));
    zero.http(&bound, handle, 400, &error("invalid-argument"));
    let undefined = Call::new("node/relay-set", json!({"mode":3,"keys":[]}));
    assert_eq!(undefined.mcp(&mut mcp), error("invalid-argument"));
    undefined.http(&bound, handle, 400, &error("invalid-argument"));

    // A manual key needs the transport too; adding it again is the same
    // effect. A zero key is refused first. The MCP principal has no grant
    // for either effect.
    let key = "07".repeat(32);
    let add = Call::new("node/peer-add", json!({"key":key}));
    assert_eq!(add.cli(fixture, exit), effect);
    add.http(&bound, handle, status, &effect);
    assert_eq!(add.mcp(&mut mcp), error("permission-denied"));
    let zero = Call::new("node/peer-add", json!({"key":"00".repeat(32)}));
    assert_eq!(zero.cli(fixture, 3), error("invalid-argument"));
    zero.http(&bound, handle, 400, &error("invalid-argument"));
    // No peer on the testnet has the Windows node's manual key.
    #[cfg(unix)]
    let listed = empty;
    #[cfg(windows)]
    let listed = ok(json!({
        "items":[{
            "key":key,"up":false,"via_relay":false,
            "usable":false,"protocol":null,"domain":null
        }],
        "next_cursor":null
    }));
    assert_eq!(Call::new("node/peers", json!({})).cli(fixture, 0), listed);

    // The follow job starts once per daemon, waits without peers and is
    // cancelled through the shared job controls.
    let sync = Call::new("node/sync", json!({}));
    assert_eq!(sync.mcp(&mut mcp), error("permission-denied"));
    let started = sync.cli(fixture, 0);
    let id = started["data"]["job_id"].as_str().unwrap().to_owned();
    assert_eq!(sync.cli(fixture, 0), started, "one follow job per daemon");
    let status = Call::new("jobs/status", json!({"job_id":id}));
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    let paused = loop {
        let reply = status.cli(fixture, 0);
        if reply["data"]["state"] == "paused" {
            break reply;
        }
        assert!(std::time::Instant::now() < deadline, "{reply}");
        thread::sleep(Duration::from_millis(50));
    };
    assert_eq!(paused["data"]["done"], "1", "{paused}");
    assert_eq!(paused["data"]["total"], "1");
    assert_eq!(paused["data"]["error"], Value::Null);
    status.http(&bound, handle, 200, &paused);
    let checked = Call::new("node/status", json!({})).cli(fixture, 0);
    assert!(
        checked["data"]["warning"]
            .as_str()
            .unwrap()
            .contains("No usable direct peer"),
        "{checked}"
    );
    let cancel = Call::new("jobs/cancel", json!({"job_id":id}));
    assert_eq!(cancel.cli(fixture, 0), ok(json!({"accepted":true})));
    let cancelled = status.cli(fixture, 0);
    assert_eq!(cancelled["data"]["state"], "cancelled", "{cancelled}");
    assert_eq!(cancel.cli(fixture, 0), ok(json!({"accepted":false})));
    mcp.close();
    stop(fixture, child);
    Outcome::Passed
}
