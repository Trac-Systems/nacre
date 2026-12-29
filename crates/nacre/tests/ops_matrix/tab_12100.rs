//! Run the same settlement windows on a short checked chain through
//! both daemon listeners, CLI JSON and the actual stdio tool. The local
//! settlement test uses the literal 12100, 12243 and 12244 heights.

use std::path::Path;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nacre_codec::{BoundedBytes, Encode, Hash};
use nacre_crypto::HybridSecretKey;
use serde_json::{Value, json};

use super::{
    Clients, Fixture, binaries,
    clients::{Endpoints, Transport},
    daemon_process::{ChildMode, DaemonProcess},
    error,
    fixture::{copy_node_catalog, copy_tokenizer, write_node_definition},
};

const OPEN: &str = "wallet/tab-open";
const TOP_UP: &str = "wallet/tab-top-up";
const CLOSE: &str = "wallet/tab-close";
const REDEEM: &str = "wallet/tab-redeem";
const TABS: &str = "serve/tabs";
const SCOPE: &[&str] = &["chain/head", TABS, CLOSE, OPEN, TOP_UP];

const EXPIRY: u64 = 11;
const LAST_REDEMPTION: u64 = EXPIRY + 143;

pub(super) fn hash(text: &Value) -> Hash {
    blake3::Hash::from_hex(text.as_str().unwrap())
        .unwrap()
        .into()
}

pub(super) fn open(provider: Hash, deposit: u128, total_key: &BoundedBytes<4096>) -> String {
    let mut action = vec![36];
    provider.encode(&mut action);
    deposit.encode(&mut action);
    EXPIRY.encode(&mut action);
    total_key.encode(&mut action);
    URL_SAFE_NO_PAD.encode(action)
}

pub(super) fn tab_action(tag: u8, id: Hash, increase: Option<u128>) -> String {
    let mut action = vec![tag];
    id.encode(&mut action);
    if let Some(amount) = increase {
        amount.encode(&mut action);
    }
    URL_SAFE_NO_PAD.encode(action)
}

pub(super) fn submit(at: &Value, account: &Value, nonce: u64, key_id: u32) -> Value {
    let next = at["height"].as_str().unwrap().parse::<u64>().unwrap() + 1;
    json!({"at":at,"sender":account,"lane":1,"nonce":nonce.to_string(),
        "max_base_fee":"1","tip":"0","unit_limit":"1500000","valid_until":next.to_string(),
        "sponsor":null,"payer_proof":null,"memo":"",
        "budget":{"account":account,"key_id":key_id,"fee_cap":"100000000",
            "spend_cap":"100000000","expiry":"10000","requests":40}})
}

pub(super) fn advance(child: &mut DaemonProcess, command: &str, height: u64) -> Value {
    let at: Value = serde_json::from_str(&child.control(command)).unwrap();
    assert_eq!(at["height"], height.to_string());
    at
}

fn refused(
    clients: &mut Clients<'_, '_>,
    operation: &str,
    submit: &Value,
    action: &str,
    status: u16,
    code: &str,
) {
    let input = json!({"submit":submit,"action":action});
    let http = clients.http(operation, &input, status);
    assert_eq!(http["error"]["code"], code, "{operation}: {http}");
    let args = ["--submit", &submit.to_string(), "--action", action];
    assert_eq!(clients.cli(operation, &args, 3), http);
    assert_eq!(clients.tool(operation, &input), http);
}

pub(super) fn accepted(
    clients: &mut Clients<'_, '_>,
    operation: &str,
    submit: &Value,
    action: &str,
) -> Hash {
    let args = ["--submit", &submit.to_string(), "--action", action];
    let reply = clients.same(operation, &args, json!({"submit":submit,"action":action}));
    hash(&reply["data"]["id"])
}

pub(super) fn tabs(clients: &mut Clients<'_, '_>, account: &Value) -> Vec<Value> {
    let args = ["--account", account.as_str().unwrap()];
    clients.same(TABS, &args, json!({"account":account}))["data"]["items"]
        .as_array()
        .unwrap()
        .clone()
}

pub(super) fn start_market(
    fixture: &Fixture<'_>,
    scope: &[&str],
) -> (DaemonProcess, Endpoints, Value) {
    let data = fixture.data();
    write_node_definition(&data);
    copy_node_catalog(&data);
    copy_tokenizer(&data);
    fixture.grants(scope, scope);
    let daemon = fixture.test_command();
    let child = DaemonProcess::launch(
        Path::new(daemon.get_program()),
        fixture.root(),
        ChildMode::TabSettlement,
    );
    let ready: Value = serde_json::from_str(&child.event()).unwrap();
    let endpoints = Endpoints {
        tcp: ready["tcp"].as_str().unwrap().parse().unwrap(),
        unix: Endpoints::private_endpoint(&data),
    };
    assert!(endpoints.tcp.ip().is_loopback());
    (child, endpoints, ready)
}

#[test]
fn tab_12100() {
    let fixture = Fixture::new(binaries());
    let (mut child, endpoints, ready) = start_market(&fixture, SCOPE);
    let mut clients = Clients::new(&fixture, endpoints, SCOPE);
    let account = &ready["client"];
    let provider = hash(&ready["provider"]);
    let total_key = BoundedBytes::new(
        HybridSecretKey::from_seeds(&[13; 32], &[14; 32])
            .unwrap()
            .public_key()
            .unwrap()
            .to_nbe(),
    )
    .unwrap();
    let first = open(provider, 5_000_000, &total_key);
    let other = open(provider, 3_000_000, &total_key);
    let initial = submit(&ready["at"], account, 0, 0);
    let mut capped = initial.clone();
    capped["budget"]["spend_cap"] = json!("5000000");
    // The spend cap must also cover the space 12 deposit.
    refused(&mut clients, OPEN, &capped, &first, 409, "limit-exceeded");
    let over_ring = open(provider, 50_000_000, &total_key);
    refused(
        &mut clients,
        OPEN,
        &initial,
        &over_ring,
        409,
        "limit-exceeded",
    );
    let tx = accepted(&mut clients, OPEN, &initial, &first);
    let first_tab = nacre_state::object_id(&tx, 0, 0, 12);
    let at = advance(&mut child, "land", 5);
    let tx = accepted(&mut clients, OPEN, &submit(&at, account, 1, 0), &other);
    let other_tab = nacre_state::object_id(&tx, 0, 0, 12);
    advance(&mut child, "land", 6);

    let at = advance(&mut child, "rotate", EXPIRY - 2);
    let top_up = tab_action(37, first_tab, Some(1_000_000));
    refused(
        &mut clients,
        TOP_UP,
        &submit(&at, account, 2, 0),
        &top_up,
        401,
        "expired",
    );
    accepted(&mut clients, TOP_UP, &submit(&at, account, 2, 1), &top_up);
    let at = advance(&mut child, "land", EXPIRY - 1);
    refused(
        &mut clients,
        TOP_UP,
        &submit(&at, account, 3, 1),
        &top_up,
        401,
        "expired",
    );
    let listed = tabs(&mut clients, account);
    assert_eq!(listed.len(), 2);
    let tab = listed
        .iter()
        .find(|row| hash(&row["tab_id"]) == first_tab)
        .unwrap();
    let updated = URL_SAFE_NO_PAD
        .decode(open(provider, 6_000_000, &total_key))
        .unwrap();
    assert_eq!(tab["terms"], URL_SAFE_NO_PAD.encode(&updated[1..]));

    let at = advance(
        &mut child,
        &format!("advance {}", LAST_REDEMPTION - 1),
        LAST_REDEMPTION - 1,
    );
    let close = tab_action(39, other_tab, None);
    let early = submit(&at, account, 3, 1);
    refused(&mut clients, CLOSE, &early, &close, 409, "busy");
    let first_id = blake3::Hash::from_bytes(first_tab);
    let redeem: String =
        serde_json::from_str(&child.control(&format!("redeem-wire {first_id}"))).unwrap();
    let input = json!({"submit":early,"action":redeem});
    let path = "/v1/wallet/tab-redeem";
    let args = ["--submit", &early.to_string(), "--action", &redeem];
    let http = clients.endpoints.post(
        Transport::Unix,
        path,
        &clients.allowed,
        &input.to_string(),
        403,
    );
    assert_eq!(http["error"]["code"], "human-action-required");
    assert_eq!(clients.cli(REDEEM, &args, 3), http);
    assert_eq!(clients.tool_without_approval(REDEEM, &input), http);
    for transport in [Transport::Unix, Transport::Tcp] {
        assert_eq!(
            clients
                .endpoints
                .post(transport, path, &clients.denied, &input.to_string(), 403),
            http
        );
    }

    let at = advance(&mut child, &format!("redeem {first_id}"), LAST_REDEMPTION);
    let close_submit = submit(&at, account, 3, 1);
    let consumed = tab_action(39, first_tab, None);
    refused(
        &mut clients,
        CLOSE,
        &close_submit,
        &consumed,
        404,
        "not-found",
    );
    accepted(&mut clients, CLOSE, &close_submit, &close);
    let at = advance(&mut child, "land", LAST_REDEMPTION + 1);
    assert!(tabs(&mut clients, account).is_empty());

    let current = submit(&at, account, 4, 1);
    let text = current.to_string();
    fixture.grants(&["chain/head"], &["chain/head"]);
    for (operation, action) in [(OPEN, first), (TOP_UP, top_up), (CLOSE, close)] {
        let args = ["--submit", &text, "--action", &action];
        let input = json!({"submit":current,"action":action});
        let expected = error("permission-denied");
        assert_eq!(clients.cli(operation, &args, 3), expected);
        assert_eq!(clients.tool(operation, &input), expected);
    }
    drop(clients);
    child.stop();
}
