//! The requesting handle's exact scope and expiry through the real bindings.

use nacre_order::node::Check;
use serde_json::{Value, json};

use super::{
    Case, Fixture, Key, Outcome,
    c22::{provision, publish_first},
    clients::{Identity, Transport::Unix},
    foreground::start,
    matrix::Clients,
};

const SESSION: &str = "wallet/session-status";
const SCOPE: &[&str] = &["chain/head", SESSION];

// These owners already have foreground cases in ops_matrix. Their route
// declarations are also checked in the interface inventory on both platforms.
pub(super) const CASES: &[Case] = &[
    Case {
        name: "own_session_scope",
        covers: &[Key::Operation(SESSION)],
        run: own_session_scope,
    },
    Case {
        name: "existing_route_owners",
        covers: &[
            Key::Operation("chain/relay-dispute"),
            Key::Operation("exam/view"),
            Key::Operation("model/patch"),
            Key::Operation("model/release"),
            Key::Operation("node/logs"),
            Key::Operation("upgrade/signal-window"),
            Key::Operation("verify/ancestry"),
            Key::Operation("verify/dispute"),
            Key::Operation("verify/receipt"),
            Key::Operation("verify/state"),
            Key::Operation("verify/transaction"),
            Key::Operation("wallet/claim"),
            Key::Operation("wallet/escrow-open"),
            Key::Operation("wallet/hash-lock"),
            Key::Operation("wallet/refund"),
            Key::Operation("wallet/schedule-claim"),
            Key::Operation("wallet/schedule-open"),
            Key::Operation("wallet/stream-open"),
            Key::Operation("wallet/stream-withdraw"),
            Key::Operation("wallet/swap-plan"),
            Key::Operation("wallet/tab-close"),
            Key::Operation("wallet/tab-open"),
            Key::Operation("wallet/tab-top-up"),
            Key::Operation("wallet/time-lock"),
            Key::Operation("work/mining-templates"),
        ],
        run: existing_route_owners,
    },
];

fn existing_route_owners(_: &mut Fixture<'_>, inventory: &Value) -> Outcome {
    let operations: Vec<_> = CASES[1].covers.iter().filter_map(|key| match key {
        Key::Operation(operation) => Some(*operation),
        _ => None,
    }).collect();
    super::c30::check_owner_rows(inventory, &operations, true);
    Outcome::Passed
}

fn verify_scope(reply: &Value, scope: &[&str]) {
    assert_eq!(reply["ok"], true, "{reply}");
    assert_eq!(reply["data"]["session"], Value::Null);
    assert_eq!(reply["data"]["approved_sessions"], json!([]));
    assert_eq!(reply["data"]["grant"]["operations"], json!(scope));
    let expires = reply["data"]["grant"]["expires_ms"]
        .as_str()
        .unwrap()
        .parse::<u64>()
        .unwrap();
    assert!(expires > 0);
}

fn own_session_scope(fixture: &mut Fixture<'_>, _: &Value) -> Outcome {
    let data = fixture.data();
    let genesis = provision(&data);
    let at = publish_first(&data, &genesis, Check::Sample);
    fixture.grants(SCOPE, &[SESSION]);
    let Some((_node, endpoints)) = start(fixture, at) else {
        return Outcome::BindSkipped;
    };
    let mut clients = Clients::new(fixture, endpoints, SCOPE);
    let input = json!({});
    verify_scope(&clients.http(SESSION, &input, 200), SCOPE);
    verify_scope(&clients.cli(SESSION, &[], 0), &[SESSION]);
    verify_scope(&clients.tool(SESSION, &input), &[SESSION]);

    let mut attach = fixture.attach_body(Identity::Cli, &[SESSION]);
    attach["seconds"] = json!(60);
    let reply = clients.endpoints.post(
        Unix,
        "/v1/auth/attach",
        &fixture.bootstrap(),
        &attach.to_string(),
        200,
    );
    let grant = &reply["data"];
    let read = clients.endpoints.post(
        Unix,
        "/v1/wallet/session-status",
        grant["handle"].as_str().unwrap(),
        "{}",
        200,
    );
    verify_scope(&read, &[SESSION]);
    assert_eq!(read["data"]["grant"]["expires_ms"], grant["expires_ms"]);

    clients.refused(&[(SESSION, &[], input)]);
    clients.mcp.close();
    Outcome::Passed
}
