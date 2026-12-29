use std::{
    fs,
    os::unix::{
        fs::{DirBuilderExt, PermissionsExt},
        process::CommandExt,
    },
    path::Path,
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nacre_codec::{BoundedBytes, Encode, Hash, HashContext, h};
use serde_json::{Value, json};

use super::{
    Clients, Fixture, binaries,
    clients::{Endpoints, Transport},
    daemon_process::{ChildMode, DaemonProcess},
    error,
    fixture::{copy_node_catalog, copy_tokenizer, write_node_definition},
};

const PLAN: &str = "wallet/swap-plan";
const LOCK: &str = "wallet/time-lock";
const HASH_LOCK: &str = "wallet/hash-lock";
const CLAIM: &str = "wallet/claim";
const REFUND: &str = "wallet/refund";
const OPEN: &str = "wallet/escrow-open";
const RELEASE: &str = "wallet/escrow-release";
const ESCROW_REFUND: &str = "wallet/escrow-refund";
const SCOPE: &[&str] = &["chain/head", CLAIM, OPEN, HASH_LOCK, REFUND, PLAN, LOCK];
const PREIMAGE: &[u8] = b"fixture preimage";

fn hash(value: &Value) -> Hash {
    blake3::Hash::from_hex(value.as_str().unwrap())
        .unwrap()
        .into()
}

fn fund(tag: u8, to: Hash, arbiter: Hash, deadline: u64) -> String {
    let mut action = vec![tag];
    [0u8; 32].encode(&mut action);
    500_000u128.encode(&mut action);
    to.encode(&mut action);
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
    let next = at["height"].as_str().unwrap().parse::<u64>().unwrap() + 1;
    json!({"at":at,"sender":account,"lane":1,"nonce":nonce.to_string(),
        "max_base_fee":"1","tip":"0","unit_limit":"1500000","valid_until":next.to_string(),
        "sponsor":null,"payer_proof":null,"memo":"",
        "budget":{"account":account,"key_id":0,"fee_cap":"100000000",
            "spend_cap":"100000000","expiry":"100","requests":100}})
}

fn advance(child: &mut DaemonProcess, command: &str, height: u64) -> Value {
    let at: Value = serde_json::from_str(&child.control(command)).unwrap();
    assert_eq!(at["height"], height.to_string());
    at
}

fn accepted(
    clients: &mut Clients<'_, '_>,
    operation: &str,
    alias: Option<&str>,
    submit: &Value,
    action: &str,
) -> Hash {
    let args = ["--submit", &submit.to_string(), "--action", action];
    let reply = clients.same(operation, &args, json!({"submit":submit,"action":action}));
    if let Some(alias) = alias {
        assert_eq!(clients.cli(alias, &args, 0), reply, "{alias}");
    }
    hash(&reply["data"]["id"])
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
    let reply = clients.http(operation, &input, status);
    assert_eq!(reply["error"]["code"], code, "{operation}: {reply}");
    assert_eq!(
        clients.cli(
            operation,
            &["--submit", &submit.to_string(), "--action", action],
            3
        ),
        reply
    );
    // MCP needs the person's approval first. The review on the host's
    // terminal refuses the request as the daemon does.
    assert_eq!(
        clients.agent(operation, &input)["error"]["code"],
        code,
        "MCP {operation}"
    );
}

fn write_binding(dir: &Path, chain: &str, endpoint_unit: &str, contract_unit: &str) {
    let file = dir.join(format!("{chain}.json"));
    let record = json!({
        "endpoint":format!("{chain} fixture adapter"),
        "contract":format!("{chain} fixture contract"),
        "endpoint_unit":endpoint_unit,
        "contract_unit":contract_unit,
    });
    fs::write(&file, record.to_string()).unwrap();
    fs::set_permissions(file, fs::Permissions::from_mode(0o600)).unwrap();
}

fn plan(clients: &mut Clients<'_, '_>, data: &Path, at: &Value) {
    let dir = data.join("swap-endpoints");
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    for (chain, unit, counter) in [
        ("BTC", "bitcoin-blocks", "912345"),
        ("TAP", "bitcoin-blocks", "912346"),
        ("ETH", "unix-seconds", "1800000001"),
        ("TNK", "trac-blocks", "1234567"),
    ] {
        let args = [
            "--chain",
            chain,
            "--amount",
            "500000",
            "--refund-height",
            "11",
            "--counter-deadline",
            counter,
        ];
        let input = json!({"chain":chain,"amount":"500000","refund_height":"11","counter_deadline":counter});
        for (endpoint, contract) in [("relative-blocks", unit), (unit, "relative-seconds")] {
            write_binding(&dir, chain, endpoint, contract);
            let reply = clients.http(PLAN, &input, 409);
            assert_eq!(reply["error"]["code"], "unsupported");
            assert_eq!(clients.cli(PLAN, &args, 3), reply);
            assert_eq!(clients.agent(PLAN, &input)["error"]["code"], "unsupported");
        }
        write_binding(&dir, chain, unit, unit);
        let reply = clients.same(PLAN, &args, input.clone());
        let metrics = reply["data"]["items"].as_array().unwrap();
        assert!(metrics.iter().all(|metric| metric["at"] == *at));
        assert_eq!(metrics[0]["value"], "500000");
        assert_eq!(metrics[1]["value"], "11");
        assert_eq!(metrics[1]["unit"], "nacre-work-blocks");
        assert_eq!(metrics[2]["value"], "9");
        assert_eq!(
            metrics[3],
            json!({"at":at,"name":"counter_deadline","value":counter,"unit":unit})
        );
        assert_eq!(reply["data"]["next_cursor"], Value::Null);
        if chain == "ETH" {
            let mut first = input;
            first["limit"] = json!(4);
            let page = clients.http(PLAN, &first, 200);
            assert_eq!(page["data"]["items"], json!(metrics[..4]));
            let cursor = page["data"]["next_cursor"].as_str().unwrap();
            first["cursor"] = json!(cursor);
            let mut next_args = args.to_vec();
            next_args.extend(["--limit", "4", "--cursor", cursor]);
            let next = clients.http(PLAN, &first, 200);
            assert_eq!(next["data"]["items"], json!(metrics[4..]));
            assert_eq!(clients.cli(PLAN, &next_args, 0), next);
            assert_eq!(clients.agent(PLAN, &first)["error"]["code"], "stale-cursor");
        }
    }
}

fn human_guard(
    fixture: &Fixture<'_>,
    clients: &mut Clients<'_, '_>,
    operation: &str,
    submit: &Value,
    action: &str,
) {
    let input = json!({"submit":submit,"action":action});
    let mut expected = None;
    for handle in [&clients.allowed, &clients.denied] {
        for transport in [Transport::Unix, Transport::Tcp] {
            let reply = clients.endpoints.post(
                transport,
                &format!("/v1/{operation}"),
                handle,
                &input.to_string(),
                403,
            );
            assert_eq!(reply["error"]["code"], "human-action-required");
            let canonical = expected.get_or_insert(reply.clone());
            assert_eq!(*canonical, reply);
        }
    }
    let expected = expected.unwrap();
    let (group, method) = operation.split_once('/').unwrap();
    let output = fixture
        .cli_command()
        .process_group(0)
        .args(["--json", "--data"])
        .arg(fixture.data())
        .args([
            group,
            method,
            "--submit",
            &submit.to_string(),
            "--action",
            action,
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(3));
    assert!(output.stderr.is_empty());
    assert_eq!(
        serde_json::from_slice::<Value>(&output.stdout).unwrap(),
        expected
    );
    assert_eq!(clients.tool(operation, &input), expected);
}

#[test]
fn claim_edges() {
    let fixture = Fixture::new(binaries());
    let data = fixture.data();
    write_node_definition(&data);
    copy_node_catalog(&data);
    copy_tokenizer(&data);
    fixture.grants(SCOPE, SCOPE);
    let daemon = fixture.test_command();
    let mut child = DaemonProcess::launch(
        Path::new(daemon.get_program()),
        fixture.root(),
        ChildMode::ClaimEdges,
    );
    let ready: Value = serde_json::from_str(&child.event()).unwrap();
    let endpoints = Endpoints {
        tcp: ready["tcp"].as_str().unwrap().parse().unwrap(),
        unix: Endpoints::private_endpoint(&data),
    };
    assert!(endpoints.tcp.ip().is_loopback());
    let mut clients = Clients::new(&fixture, endpoints, SCOPE);
    let creator = &ready["creator"];
    let payee = hash(&ready["payee"]);
    let arbiter = hash(&ready["arbiter"]);
    let initial = submit(&ready["at"], creator, 0);
    plan(&mut clients, &data, &ready["at"]);

    let timelock = fund(9, payee, arbiter, 6);
    let hashlock = fund(10, payee, arbiter, 11);
    let escrow = fund(13, payee, arbiter, 14);
    let mut cap = initial.clone();
    cap["budget"]["spend_cap"] = json!("500000");
    refused(&mut clients, LOCK, &cap, &timelock, 409, "limit-exceeded");
    let outsider = fund(9, hash(&ready["outsider"]), arbiter, 6);
    refused(
        &mut clients,
        LOCK,
        &initial,
        &outsider,
        403,
        "permission-denied",
    );
    assert_eq!(
        clients.http(LOCK, &json!({"submit":initial,"action":hashlock}), 400)["error"]["code"],
        "invalid-argument"
    );

    let tx = accepted(&mut clients, LOCK, Some("wallet/lock"), &initial, &timelock);
    let time = nacre_state::object_id(&tx, 0, 0, 4);
    let at = advance(&mut child, "land", 3);
    let next = submit(&at, creator, 1);
    refused(
        &mut clients,
        CLAIM,
        &next,
        &close(11, time, None),
        409,
        "busy",
    );
    let tx = accepted(
        &mut clients,
        HASH_LOCK,
        Some("wallet/swap-open"),
        &next,
        &hashlock,
    );
    let locked = nacre_state::object_id(&tx, 0, 0, 4);
    let at = advance(&mut child, "land", 4);
    let next = submit(&at, creator, 2);
    let tx = accepted(&mut clients, HASH_LOCK, None, &next, &hashlock);
    let refund_id = nacre_state::object_id(&tx, 0, 0, 4);
    let at = advance(&mut child, "land", 5);
    let next = submit(&at, creator, 3);
    refused(
        &mut clients,
        CLAIM,
        &next,
        &close(11, time, Some(PREIMAGE)),
        400,
        "invalid-argument",
    );
    accepted(&mut clients, CLAIM, None, &next, &close(11, time, None));
    let at = advance(&mut child, "land", 6);
    let next = submit(&at, creator, 4);
    refused(
        &mut clients,
        CLAIM,
        &next,
        &close(11, locked, None),
        400,
        "invalid-argument",
    );
    refused(
        &mut clients,
        CLAIM,
        &next,
        &close(11, locked, Some(b"wrong")),
        400,
        "invalid-argument",
    );
    let claim = close(11, locked, Some(PREIMAGE));
    accepted(
        &mut clients,
        CLAIM,
        Some("wallet/swap-claim"),
        &next,
        &claim,
    );
    let at = advance(&mut child, "land", 7);
    let next = submit(&at, creator, 5);
    refused(&mut clients, CLAIM, &next, &claim, 404, "not-found");
    let tx = accepted(&mut clients, OPEN, None, &next, &escrow);
    let escrow_id = nacre_state::object_id(&tx, 0, 0, 5);
    let at = advance(&mut child, "land", 8);
    let next = submit(&at, creator, 6);
    let refund = close(12, refund_id, None);
    refused(&mut clients, REFUND, &next, &refund, 409, "busy");
    human_guard(
        &fixture,
        &mut clients,
        RELEASE,
        &next,
        &close(14, escrow_id, None),
    );
    human_guard(
        &fixture,
        &mut clients,
        ESCROW_REFUND,
        &next,
        &close(15, escrow_id, None),
    );
    advance(&mut child, "advance", 9);
    let at = advance(&mut child, "advance", 10);
    let boundary = submit(&at, creator, 6);
    refused(
        &mut clients,
        CLAIM,
        &boundary,
        &close(11, refund_id, Some(PREIMAGE)),
        401,
        "expired",
    );
    accepted(
        &mut clients,
        REFUND,
        Some("wallet/swap-refund"),
        &boundary,
        &refund,
    );
    let at = advance(&mut child, "land", 11);

    let submit = submit(&at, creator, 7);
    let terms = submit.to_string();
    let calls = [
        (LOCK, &timelock),
        ("wallet/lock", &timelock),
        (HASH_LOCK, &hashlock),
        ("wallet/swap-open", &hashlock),
        (CLAIM, &claim),
        ("wallet/swap-claim", &claim),
        (REFUND, &refund),
        ("wallet/swap-refund", &refund),
        (OPEN, &escrow),
    ];
    let args = |action| ["--submit", terms.as_str(), "--action", action];
    let denied = error("permission-denied");
    fixture.grants(&["chain/head"], &["chain/head"]);
    for (operation, action) in calls {
        assert_eq!(clients.cli(operation, &args(action), 3), denied);
    }
    for (operation, action) in [
        (LOCK, &timelock),
        (HASH_LOCK, &hashlock),
        (CLAIM, &claim),
        (REFUND, &refund),
        (OPEN, &escrow),
    ] {
        assert_eq!(
            clients.tool(operation, &json!({"submit":submit,"action":action})),
            denied
        );
    }
    let plan_input =
        json!({"chain":"BTC","amount":"500000","refund_height":"20","counter_deadline":"912345"});
    let plan_args = [
        "--chain",
        "BTC",
        "--amount",
        "500000",
        "--refund-height",
        "20",
        "--counter-deadline",
        "912345",
    ];
    assert_eq!(clients.cli(PLAN, &plan_args, 3), denied);
    assert_eq!(clients.tool(PLAN, &plan_input), denied);
    drop(clients);
    child.stop();
}
