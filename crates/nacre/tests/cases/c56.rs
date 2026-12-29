//! Choosing a history after a finality stop is a decision on the
//! stopped node's private terminal. Both listeners, the detached CLI and MCP
//! keep the human guard, for a principal with and without the operation in
//! its grant. The operations matrix (`pin_conflict`) runs the terminal choice
//! on a real stop and the restart that follows it.

use std::path::Path;

use nacre_order::node::Check;
use serde_json::{Value, json};

use super::{
    Case, Key, Outcome, array,
    c22::{provision, publish_first},
    c30::check_owners,
    clients::{Binaries, Fixture, Transport},
    error,
    foreground::{point, start},
    matrix::Clients,
    text,
};

const RECOVER: &str = "node/finality-recover";
const PATH: &str = "/v1/node/finality-recover";
const TOOL: &str = "nacre_node_finality_recover";

pub(super) const CASES: &[Case] = &[Case {
    name: "finality_recovery_guard",
    covers: &[Key::Operation(RECOVER)],
    run: finality_recovery_guard,
}];

#[test]
#[ignore = "The interface coverage runner executes this case by default"]
fn finality_recovery_guard_real_daemon() {
    let target = Path::new(env!("CARGO_TARGET_TMPDIR")).join("interface");
    let binaries = Binaries::build_in(&target);
    let mut fixture = Fixture::new(&binaries);
    match finality_recovery_guard(&mut fixture, &super::inventory()) {
        Outcome::Passed => {}
        Outcome::BindSkipped => println!("Bind unavailable for c56/finality_recovery_guard"),
        Outcome::Failed => panic!("c56/finality_recovery_guard failed"),
    }
}

/// The exported row on every binding: a human branch decision with no money
/// effect, one At input and an Ack result.
fn check_rows(inventory: &Value) {
    check_owners(inventory, &[RECOVER], false);
    for binding in ["cli", "mcp", "http"] {
        let rows = array(&inventory["data"]["registries"][binding]["operations"]);
        let row = rows.iter().find(|row| row["name"] == RECOVER).unwrap();
        assert_eq!(row["role"], "H", "{binding}");
        assert_eq!(row["human_guarded"], true, "{binding}");
        assert_eq!(row["money_sensitive"], false, "{binding}");
        assert_eq!(row["result"], "Ack", "{binding}");
        assert_eq!(row["job"], false, "{binding}");
        let guard = if binding == "cli" {
            Value::Null
        } else {
            json!("human-action-required")
        };
        assert_eq!(row["guard_error"], guard, "{binding}");
        assert_eq!(row["input"]["additional_properties"], false, "{binding}");
        let fields = array(&row["input"]["fields"]);
        assert_eq!(fields.len(), 1, "{binding}");
        assert_eq!(text(&fields[0]["name"]), "history", "{binding}");
        assert_eq!(text(&fields[0]["schema"]), "At", "{binding}");
        assert_eq!(fields[0]["required"], true, "{binding}");
        if binding == "cli" {
            assert_eq!(text(&fields[0]["cli_flag"]), "--history");
        }
    }
}

fn finality_recovery_guard(fixture: &mut Fixture<'_>, inventory: &Value) -> Outcome {
    check_rows(inventory);
    let data = fixture.data();
    let genesis = provision(&data);
    let head = publish_first(&data, &genesis, Check::Sample);
    // Grant and attach lists are strictly ascending.
    let scope = &["chain/head", RECOVER, "node/status"];
    fixture.grants(scope, scope);
    let Some((_daemon, endpoints)) = start(fixture, head) else {
        return Outcome::BindSkipped;
    };
    let mut clients = Clients::new(fixture, endpoints, scope);
    let tools = clients.mcp.request("tools/list", "{}");
    let tool = array(&tools["tools"])
        .iter()
        .find(|tool| tool["name"] == TOOL)
        .expect("the guarded tool is listed");
    assert_eq!(tool["_meta"]["nacre"]["humanGuarded"], true, "{tool}");

    let at = point(head.network, head.height, head.block_id);
    let input = json!({ "history": at });
    let body = input.to_string();
    let history = at.to_string();
    let args = ["--history", history.as_str()];
    let guarded = error("human-action-required");
    for transport in [Transport::Unix, Transport::Tcp] {
        for handle in [&clients.allowed, &clients.denied] {
            let reply = clients.endpoints.post(transport, PATH, handle, &body, 403);
            assert_eq!(reply, guarded, "HTTP");
        }
    }
    // No terminal is attached here, so the CLI names the human step.
    assert_eq!(clients.cli(RECOVER, &args, 3), guarded, "CLI");
    assert_eq!(clients.tool(RECOVER, &input), guarded, "MCP");
    assert_eq!(
        clients.tool(RECOVER, &json!({}))["error"]["code"],
        "invalid-argument"
    );
    assert_eq!(
        clients.cli(RECOVER, &[], 1)["error"]["code"],
        "invalid-argument"
    );

    // Without the operation in either grant the decision is refused the
    // same way: no handle can make it.
    fixture.grants(&["chain/head"], &["chain/head"]);
    assert_eq!(clients.cli(RECOVER, &args, 3), guarded, "CLI");
    assert_eq!(clients.tool(RECOVER, &input), guarded, "MCP");

    // The running node is not stopped on a conflict, and nothing changed.
    fixture.grants(scope, scope);
    let status = clients.http("node/status", &json!({}), 200);
    assert_eq!(status["data"]["finality_conflict"], Value::Null);
    assert_eq!(status["data"]["head"], at);
    assert!(!data.join("governance").join("finality.json").exists());
    Outcome::Passed
}
