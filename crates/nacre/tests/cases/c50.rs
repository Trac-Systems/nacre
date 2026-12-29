#![cfg(unix)]

use std::path::Path;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nacre_codec::{BoundedBytes, Encode, Hash, HashContext, h};
use nacre_ledger::Principal;
#[cfg(unix)]
use nacre_replay::parse_hash;
use serde_json::{Value, json};

use super::{Binaries, Case, Fixture, Key, Outcome, matrix::Clients, text};

#[cfg(unix)]
use super::{
    clients::Endpoints,
    daemon_process::{ChildMode, DaemonProcess},
    fixture::{atomic_write, copy_node_catalog, copy_tokenizer, write_node_definition},
};
#[cfg(windows)]
use super::{
    c22::{provision, publish_first},
    c30::check_owner_rows,
    fixture::hash_text,
    foreground::{point, start},
};

const CLAIM: &str = "wallet/claim";
const OPEN: &str = "wallet/escrow-open";
const HASH_LOCK: &str = "wallet/hash-lock";
const REFUND: &str = "wallet/refund";
const PLAN: &str = "wallet/swap-plan";
const LOCK: &str = "wallet/time-lock";
const PREIMAGE: &[u8] = b"fixture preimage";

pub(super) const CASES: &[Case] = &[Case {
    name: "claim_edges",
    covers: &[
        Key::Operation(CLAIM),
        Key::Operation(OPEN),
        Key::Operation(HASH_LOCK),
        Key::Operation(REFUND),
        Key::Operation(PLAN),
        Key::Operation(LOCK),
    ],
    run: claim_edges,
}];

#[test]
#[ignore = "The interface coverage runner executes this case by default"]
fn claim_edges_real_daemon() {
    let target = Path::new(env!("CARGO_TARGET_TMPDIR")).join("interface");
    let binaries = Binaries::build_in(&target);
    let mut fixture = Fixture::new(&binaries);
    assert!(matches!(
        claim_edges(&mut fixture, &super::inventory()),
        Outcome::Passed
    ));
}

fn fund(tag: u8, to: Hash, arbiter: Hash, deadline: u64) -> String {
    let mut action = vec![tag];
    Principal {
        asset: [0; 32],
        amount: 500_000,
        to,
    }
    .encode(&mut action);
    if tag == 10 {
        true.encode(&mut action);
        h(HashContext::Htlc, PREIMAGE).encode(&mut action);
    }
    if tag == 13 {
        arbiter.encode(&mut action);
    }
    deadline.encode(&mut action);
    URL_SAFE_NO_PAD.encode(action)
}

fn close(tag: u8, id: Hash, preimage: Option<&[u8]>) -> String {
    let mut action = vec![tag];
    id.encode(&mut action);
    if tag == 11 {
        preimage
            .map(|bytes| BoundedBytes::<64>::new(bytes.to_vec()).unwrap())
            .encode(&mut action);
    }
    URL_SAFE_NO_PAD.encode(action)
}

fn submit(at: &Value, account: &Value, nonce: u64) -> Value {
    let next = text(&at["height"]).parse::<u64>().unwrap() + 1;
    json!({
        "at":at, "sender":account, "lane":1, "nonce":nonce.to_string(),
        "max_base_fee":"1", "tip":"0", "unit_limit":"1500000", "valid_until":next.to_string(),
        "sponsor":null, "payer_proof":null, "memo":"",
        "budget":{"account":account,"key_id":0,"fee_cap":"100000000",
            "spend_cap":"100000000","expiry":"100","requests":100}
    })
}

#[cfg(unix)]
fn advance(child: &mut DaemonProcess, command: &str, height: u64) -> Value {
    let at: Value = serde_json::from_str(&child.control(command)).unwrap();
    assert_eq!(at["height"], height.to_string());
    at
}

#[cfg(unix)]
fn accepted(clients: &mut Clients<'_, '_>, operation: &str, submit: &Value, action: &str) -> Hash {
    let args = ["--submit", &submit.to_string(), "--action", action];
    let reply = clients.same(operation, &args, json!({"submit":submit,"action":action}));
    parse_hash(text(&reply["data"]["id"])).unwrap()
}

#[cfg(unix)]
fn rejected(
    clients: &mut Clients<'_, '_>,
    operation: &str,
    submit: &Value,
    action: &str,
    status: u16,
    code: &str,
) {
    let args = ["--submit", &submit.to_string(), "--action", action];
    let input = json!({"submit":submit,"action":action});
    let reply = clients.http(operation, &input, status);
    assert_eq!(reply["error"]["code"], code, "{operation}: {reply}");
    assert_eq!(clients.cli(operation, &args, 3), reply, "CLI {operation}");
    // MCP needs the person's approval first. The review on the host's
    // terminal refuses the request as the daemon does.
    assert_eq!(
        clients.agent(operation, &input)["error"]["code"],
        code,
        "MCP {operation}"
    );
}

fn plan_request(refund_height: &str) -> ([&str; 8], Value) {
    (
        [
            "--chain",
            "BTC",
            "--amount",
            "500000",
            "--refund-height",
            refund_height,
            "--counter-deadline",
            "912345",
        ],
        json!({"chain":"BTC","amount":"500000","refund_height":refund_height,"counter_deadline":"912345"}),
    )
}

#[cfg(unix)]
fn check_plan(clients: &mut Clients<'_, '_>, data: &Path, at: &Value) {
    use std::os::unix::fs::DirBuilderExt;

    let dir = data.join("swap-endpoints");
    std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let binding = dir.join("BTC.json");
    let write_binding = |endpoint_unit| {
        let record = json!({
            "endpoint":"BTC fixture adapter", "contract":"BTC fixture contract",
            "endpoint_unit":endpoint_unit, "contract_unit":"bitcoin-blocks"
        });
        atomic_write(&binding, record.to_string().as_bytes()).unwrap();
    };
    let (args, input) = plan_request("11");
    write_binding("relative-blocks");
    let reply = clients.http(PLAN, &input, 409);
    assert_eq!(reply["error"]["code"], "unsupported");
    assert_eq!(clients.cli(PLAN, &args, 3), reply);
    assert_eq!(
        clients.agent(PLAN, &input)["error"]["code"],
        "unsupported"
    );

    write_binding("bitcoin-blocks");
    let reply = clients.same(PLAN, &args, input);
    let metrics = reply["data"]["items"].as_array().unwrap();
    assert!(metrics.iter().all(|metric| metric["at"] == *at));
    assert_eq!(metrics[0]["value"], "500000");
    assert_eq!(metrics[1]["value"], "11");
    assert_eq!(metrics[1]["unit"], "nacre-work-blocks");
    assert_eq!(metrics[2]["value"], "9");
    assert_eq!(
        metrics[3],
        json!({"at":at,"name":"counter_deadline","value":"912345","unit":"bitcoin-blocks"})
    );
    assert_eq!(reply["data"]["next_cursor"], Value::Null);
}

#[cfg(unix)]
fn claim_edges(fixture: &mut Fixture<'_>, _: &Value) -> Outcome {
    let data = fixture.data();
    write_node_definition(&data);
    copy_node_catalog(&data);
    copy_tokenizer(&data);
    let scope = &["chain/head", CLAIM, OPEN, HASH_LOCK, REFUND, PLAN, LOCK];
    fixture.grants(scope, scope);
    let daemon = fixture.test_command();
    let mut child = DaemonProcess::launch(
        Path::new(daemon.get_program()),
        fixture.root(),
        ChildMode::ClaimEdges,
    );
    let ready: Value = serde_json::from_str(&child.event()).unwrap();
    let endpoints = Endpoints {
        tcp: text(&ready["tcp"]).parse().unwrap(),
        unix: Endpoints::private_endpoint(&data),
    };
    assert!(endpoints.tcp.ip().is_loopback());
    let mut clients = Clients::new(fixture, endpoints, scope);
    let creator = &ready["creator"];
    let payee = parse_hash(text(&ready["payee"])).unwrap();
    let arbiter = parse_hash(text(&ready["arbiter"])).unwrap();
    check_plan(&mut clients, &data, &ready["at"]);

    let initial = submit(&ready["at"], creator, 0);
    let timelock = fund(9, payee, arbiter, 6);
    let mut cap = initial.clone();
    cap["budget"]["spend_cap"] = json!("500000");
    rejected(&mut clients, LOCK, &cap, &timelock, 409, "limit-exceeded");
    accepted(&mut clients, LOCK, &initial, &timelock);
    let at = advance(&mut child, "land", 3);

    let next = submit(&at, creator, 1);
    let hashlock = fund(10, payee, arbiter, 11);
    let expired = fund(10, payee, arbiter, 4);
    rejected(&mut clients, HASH_LOCK, &next, &expired, 401, "expired");
    let tx = accepted(&mut clients, HASH_LOCK, &next, &hashlock);
    let claim_id = nacre_state::object_id(&tx, 0, 0, 4);
    let at = advance(&mut child, "land", 4);
    let tx = accepted(&mut clients, HASH_LOCK, &submit(&at, creator, 2), &hashlock);
    let refund_id = nacre_state::object_id(&tx, 0, 0, 4);
    let at = advance(&mut child, "land", 5);

    let next = submit(&at, creator, 3);
    let wrong = close(11, claim_id, Some(b"wrong"));
    rejected(&mut clients, CLAIM, &next, &wrong, 400, "invalid-argument");
    let claim = close(11, claim_id, Some(PREIMAGE));
    accepted(&mut clients, CLAIM, &next, &claim);
    let at = advance(&mut child, "land", 6);

    let next = submit(&at, creator, 4);
    let escrow = fund(13, payee, arbiter, 14);
    let expired = fund(13, payee, arbiter, 7);
    rejected(&mut clients, OPEN, &next, &expired, 401, "expired");
    accepted(&mut clients, OPEN, &next, &escrow);
    let at = advance(&mut child, "land", 7);

    let refund = close(12, refund_id, None);
    let early = submit(&at, creator, 5);
    rejected(&mut clients, REFUND, &early, &refund, 409, "busy");
    advance(&mut child, "advance", 8);
    advance(&mut child, "advance", 9);
    let at = advance(&mut child, "advance", 10);
    accepted(&mut clients, REFUND, &submit(&at, creator, 5), &refund);
    let at = advance(&mut child, "land", 11);

    let submit = submit(&at, creator, 6);
    let terms = submit.to_string();
    let calls = [
        (LOCK, &timelock),
        (HASH_LOCK, &hashlock),
        (CLAIM, &claim),
        (REFUND, &refund),
        (OPEN, &escrow),
    ]
    .map(|(op, action)| {
        let args = ["--submit", terms.as_str(), "--action", action.as_str()];
        (op, args, json!({"submit":submit,"action":action}))
    });
    let mut denied: Vec<_> = calls
        .iter()
        .map(|(op, args, input)| (*op, args.as_slice(), input.clone()))
        .collect();
    let (plan_args, plan_input) = plan_request("20");
    denied.push((PLAN, &plan_args, plan_input));
    clients.refused(&denied);
    clients.mcp.close();
    child.stop();
    Outcome::Passed
}

#[cfg(windows)]
fn claim_edges(fixture: &mut Fixture<'_>, inventory: &Value) -> Outcome {
    check_owner_rows(inventory, &[CLAIM, OPEN, HASH_LOCK, REFUND, PLAN, LOCK], true);
    let data = fixture.data();
    let genesis = provision(&data);
    let head = publish_first(&data, &genesis, nacre_order::node::Check::Sample);
    let scope = &["chain/head", CLAIM, OPEN, HASH_LOCK, REFUND, PLAN, LOCK];
    fixture.grants(scope, scope);
    let Some((_daemon, endpoints)) = start(fixture, head) else {
        return Outcome::BindSkipped;
    };
    let mut clients = Clients::new(fixture, endpoints, scope);

    let submit = submit(
        &point(head.network, head.height, head.block_id),
        &json!(hash_text([7; 32])),
        0,
    );
    let terms = submit.to_string();
    let actions = [
        (LOCK, fund(9, [8; 32], [9; 32], 6)),
        (HASH_LOCK, fund(10, [8; 32], [9; 32], 11)),
        (CLAIM, close(11, [0; 32], Some(PREIMAGE))),
        (REFUND, close(12, [0; 32], None)),
        (OPEN, fund(13, [8; 32], [9; 32], 14)),
    ];
    let mut invalid = |operation, args: &[&str], input: &Value| {
        let reply = clients.http(operation, input, 400);
        assert_eq!(reply["error"]["code"], "invalid-argument", "{operation}");
        assert_eq!(
            clients.cli(operation, args, 1)["error"]["code"],
            "invalid-argument",
            "CLI {operation}"
        );
        assert_eq!(clients.tool(operation, input), reply, "MCP {operation}");
    };
    // AA encodes tag zero, which belongs to none of these five operations.
    let args = ["--submit", terms.as_str(), "--action", "AA"];
    let input = json!({"submit":submit,"action":"AA"});
    for (operation, _) in &actions {
        invalid(operation, &args, &input);
    }
    let (args, input) = plan_request("invalid");
    invalid(PLAN, &args, &input);

    let calls = actions.each_ref().map(|(operation, action)| {
        let args = ["--submit", terms.as_str(), "--action", action.as_str()];
        (*operation, args, json!({"submit":submit,"action":action}))
    });
    let mut denied: Vec<_> = calls
        .iter()
        .map(|(operation, args, input)| (*operation, args.as_slice(), input.clone()))
        .collect();
    let (plan_args, plan_input) = plan_request("20");
    denied.push((PLAN, &plan_args, plan_input));
    clients.refused(&denied);
    clients.mcp.close();
    Outcome::Passed
}
