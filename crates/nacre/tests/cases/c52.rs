//! Dashboard reads over the checked foreground daemon, CLI and MCP bindings.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nacre_codec::{Encode, Hash};
use nacre_ledger::Principal;
use nacre_replay::parse_hash;
use serde_json::{Value, json};

use super::{
    Case, Fixture, Key, Outcome,
    clients::{Endpoints, Identity, Transport},
    daemon_process::{ChildMode, DaemonProcess},
    fixture::{copy_node_catalog, copy_tokenizer, hash_text, write_node_definition},
    matrix::Clients,
    text,
};

const EXAMS: &str = "exam/posts";
const IDENTITY: &str = "node/principal";
const STATUS: &str = "node/status";
const LOGS: &str = "node/logs";
const KEYS: &str = "serve/tab-keys";
const CREATE: &str = "serve/tab-key-create";
const HISTORY: &str = "wallet/history";
const HOLDINGS: &str = "wallet/holdings";
const LOCKS: &str = "wallet/locks";
const PAYMENTS: &str = "wallet/recurring-payments";
const SESSION: &str = "wallet/session-status";
const PRICE: &str = "wallet/storage-price";
const PROFILES: &str = "work/agent-profiles";

const SCOPE: &[&str] = &[
    "chain/head",
    EXAMS,
    LOGS,
    IDENTITY,
    STATUS,
    CREATE,
    KEYS,
    "wallet/claim",
    "wallet/escrow-open",
    HISTORY,
    HOLDINGS,
    LOCKS,
    PAYMENTS,
    "wallet/schedule-open",
    SESSION,
    PRICE,
    "wallet/stream-open",
    "wallet/stream-withdraw",
    "wallet/time-lock",
    PROFILES,
    "work/agent-start",
];

pub(super) const CASES: &[Case] = &[Case {
    name: "dashboard_reads",
    covers: &[
        Key::Operation(EXAMS),
        Key::Operation(IDENTITY),
        Key::Operation(STATUS),
        Key::Operation(LOGS),
        Key::Operation(KEYS),
        Key::Operation(HISTORY),
        Key::Operation(HOLDINGS),
        Key::Operation(LOCKS),
        Key::Operation(PAYMENTS),
        Key::Operation(SESSION),
        Key::Operation(PRICE),
        Key::Operation(PROFILES),
    ],
    run: dashboard_reads,
}];

/// Scoped pages bind their cursor to the principal. Compare the CLI and MCP
/// outputs to separate HTTP attachments for their own principals.
fn scoped(
    clients: &mut Clients<'_, '_>,
    mcp: &str,
    operation: &str,
    args: &[&str],
    input: &Value,
    status: u16,
) -> [Value; 2] {
    let cli = clients.http(operation, input, status);
    assert_eq!(
        clients.cli(operation, args, if status == 200 { 0 } else { 3 }),
        cli,
        "{operation}"
    );
    let mcp_http = clients.reviewed_mcp_http(mcp, operation, input, status);
    assert_eq!(clients.agent(operation, input), mcp_http, "{operation}");
    [cli["data"].clone(), mcp_http["data"].clone()]
}

fn local_reads(clients: &mut Clients<'_, '_>, mcp: &str, at: &Value) {
    let [cli, tool] = scoped(clients, mcp, IDENTITY, &[], &json!({}), 200);
    for (row, principal) in [
        (cli, Identity::Cli.principal()),
        (tool, Identity::Mcp.principal()),
    ] {
        assert_eq!(row["principal"], principal);
        assert_eq!(
            row["work_account"],
            hash_text(blake3::derive_key(
                "nacre/local/job-principal/v1",
                principal.as_bytes()
            ))
        );
        assert_eq!(
            row["work_approval"],
            json!({
                "height":at["height"],"expiry":"100","requests_remaining":10,"device_millis_remaining":"60000"
            })
        );
    }

    let [cli, tool] = scoped(clients, mcp, PROFILES, &[], &json!({}), 200);
    assert_eq!(cli["items"][0]["label"], "inert");
    assert_eq!(tool["items"][0], cli["items"][0]);
    assert_eq!(cli["items"][0]["elapsed_ms"], "5000");
    if cfg!(target_os = "macos") {
        assert_eq!(cli["items"][1]["label"], "operator-only");
        assert_eq!(cli["items"][2], tool["items"][1]);
        assert_eq!(
            tool["items"][1],
            json!({
                "label":"reviewed","elapsed_ms":"5000","drain_ms":"2000","jobs":2,"processes":"4",
                "cpu_slots":"1","rss":"268435456","output":"0","scratch":"4096","signals":0
            })
        );
    } else {
        assert_eq!(cli["items"].as_array().unwrap().len(), 1);
        assert_eq!(tool, cli);
    }

    let [cli, tool] = scoped(
        clients,
        mcp,
        EXAMS,
        &["--limit", "1"],
        &json!({"limit":1}),
        200,
    );
    assert_eq!(cli["items"][0]["id"], hash_text([70; 32]));
    assert_eq!(tool["items"][0]["id"], hash_text([72; 32]));
    assert_eq!(cli["items"][0]["state"], "signed");
    assert!(tool["next_cursor"].is_null());
    let cursor = text(&cli["next_cursor"]);
    let after = json!({"limit":1,"cursor":cursor});
    let next = clients.http(EXAMS, &after, 200);
    assert_eq!(next["data"]["items"][0]["id"], hash_text([71; 32]));
    assert_eq!(
        clients.cli(EXAMS, &["--limit", "1", "--cursor", cursor], 0),
        next
    );
    assert_eq!(clients.agent(EXAMS, &after)["error"]["code"], "stale-cursor");
    assert_eq!(
        clients.reviewed_mcp_http(mcp, EXAMS, &after, 409)["error"]["code"],
        "stale-cursor",
    );

    let first = clients.cli(CREATE, &[], 0)["data"].clone();
    let second = clients.cli(CREATE, &[], 0)["data"].clone();
    let third = clients.tool(CREATE, &json!({}))["data"].clone();
    let [cli, tool] = scoped(
        clients,
        mcp,
        KEYS,
        &["--limit", "1"],
        &json!({"limit":1}),
        200,
    );
    assert_eq!(tool["items"], json!([third]));
    assert!(tool["next_cursor"].is_null());
    let cursor = text(&cli["next_cursor"]);
    let next = clients.http(KEYS, &json!({"cursor":cursor}), 200);
    let mut keys = [first, second];
    keys.sort_by(|a, b| text(&a["digest"]).cmp(text(&b["digest"])));
    assert_eq!(cli["items"], json!([keys[0]]));
    assert_eq!(next["data"]["items"], json!([keys[1]]));
    assert_eq!(clients.cli(KEYS, &["--cursor", cursor], 0), next);
    for key in [&keys[0], &keys[1], &third] {
        let bytes = URL_SAFE_NO_PAD.decode(text(&key["key"])).unwrap();
        assert!(nacre_crypto::PublicKey::from_nbe(&bytes).is_ok());
        assert_eq!(key["digest"], blake3::hash(&bytes).to_hex().as_str());
    }

    let profile = if cfg!(target_os = "macos") {
        "reviewed"
    } else {
        "inert"
    };
    let agent = json!({"source":{"head":true},"profile":profile,"signals":0,
        "budget":{"account":hash_text(blake3::derive_key("nacre/local/job-principal/v1",Identity::Cli.principal().as_bytes())),
        "key_id":0,"expiry":"100","requests":10,"fee_cap":"0","spend_cap":"0"}});
    let launch = clients.endpoints.post(
        Transport::Unix,
        "/v1/work/agent-start",
        &clients.allowed,
        &json!({"agent":agent}).to_string(),
        200,
    );
    assert_eq!(launch["ok"], true, "{launch}");
    let [cli, tool] = scoped(clients, mcp, IDENTITY, &[], &json!({}), 200);
    assert_eq!(cli["work_approval"]["requests_remaining"], 9);
    assert_eq!(
        cli["work_approval"]["device_millis_remaining"],
        if cfg!(target_os = "macos") {
            "55000"
        } else {
            "60000"
        }
    );
    assert_eq!(tool["work_approval"]["requests_remaining"], 10);
}

fn chat_status(clients: &mut Clients<'_, '_>, expected: Value) {
    for transport in [Transport::Unix, Transport::Tcp] {
        let reply =
            clients
                .endpoints
                .post(transport, "/v1/node/status", &clients.allowed, "{}", 200);
        assert_eq!(reply["data"]["openai"], expected);
        let denied =
            clients
                .endpoints
                .post(transport, "/v1/node/status", &clients.denied, "{}", 403);
        assert_eq!(denied["error"]["code"], "permission-denied");
    }
    assert_eq!(clients.cli(STATUS, &[], 0)["data"]["openai"], expected);
    assert_eq!(clients.tool(STATUS, &json!({}))["data"]["openai"], expected);
}

fn terms(tag: u8, to: Hash, amount: u128, heights: &[u64]) -> Vec<u8> {
    let mut action = vec![tag];
    Principal {
        asset: [0; 32],
        amount,
        to,
    }
    .encode(&mut action);
    for height in heights {
        height.encode(&mut action);
    }
    action
}

fn pay(
    clients: &mut Clients<'_, '_>,
    op: &str,
    at: &Value,
    account: &str,
    nonce: u64,
    action: Vec<u8>,
) -> Hash {
    let next = text(&at["height"]).parse::<u64>().unwrap() + 1;
    let input = json!({
        "submit":{"at":at,"sender":account,"lane":1,"nonce":nonce.to_string(),
        "max_base_fee":"1","tip":"0","unit_limit":"1500000","valid_until":next.to_string(),
        "sponsor":null,"payer_proof":null,"memo":"",
        "budget":{"account":account,"key_id":0,"fee_cap":"100000000",
        "spend_cap":"100000000","expiry":"100","requests":100}},
        "action":URL_SAFE_NO_PAD.encode(action),
    });
    let reply = clients.http(op, &input, 200);
    parse_hash(text(&reply["data"]["id"])).unwrap()
}

fn nonce(clients: &mut Clients<'_, '_>, account: &str, chain: &str, queued: &str) {
    let selector = json!({"account":account,"key_id":0});
    let input = json!({"session":selector});
    let replies = [
        clients.http(SESSION, &input, 200),
        clients.cli(SESSION, &["--session", &selector.to_string()], 0),
        clients.tool(SESSION, &input),
    ];
    for reply in replies {
        assert_eq!(reply["data"]["session"]["lanes"][1], chain, "{reply}");
        assert_eq!(
            reply["data"]["session"]["queued_lanes"][1], queued,
            "{reply}"
        );
    }
}

fn land(child: &mut DaemonProcess) -> Value {
    serde_json::from_str(&child.control("land")).unwrap()
}

fn wallet_reads(
    clients: &mut Clients<'_, '_>,
    mcp: &str,
    child: &mut DaemonProcess,
    ready: &Value,
) {
    let account = text(&ready["creator"]);
    let creator = parse_hash(account).unwrap();
    let payee = parse_hash(text(&ready["payee"])).unwrap();
    let arbiter = parse_hash(text(&ready["arbiter"])).unwrap();
    let outsider = text(&ready["outsider"]);
    let at = &ready["at"];
    let height = text(&at["height"]).parse::<u64>().unwrap();
    let input = json!({"account":account});
    let args = ["--account", account];
    assert_eq!(
        clients.same(PRICE, &[], json!({}))["data"],
        json!({"at":at,"per_byte":"64"})
    );

    let held = clients.same(HOLDINGS, &args, input.clone());
    let holdings = held["data"]["items"].as_array().unwrap();
    assert_eq!(holdings.len(), 3);
    for (kind, field, expected) in [
        ("asset", "authority", account),
        ("stake", "amount", "500000"),
        ("name", "name", "fixture-name"),
    ] {
        let value = holdings.iter().find(|row| row["kind"] == kind).unwrap();
        assert_eq!(value["state"]["record"][field], expected);
    }
    scoped(
        clients,
        mcp,
        HOLDINGS,
        &["--account", account, "--limit", "1"],
        &json!({"account":account,"limit":1}),
        200,
    );
    for op in [HOLDINGS, LOCKS, PAYMENTS] {
        let reply = clients.http(op, &json!({"account":outsider}), 403);
        assert_eq!(reply["error"]["code"], "permission-denied");
        assert_eq!(clients.cli(op, &["--account", outsider], 3), reply);
        assert_eq!(clients.tool(op, &json!({"account":outsider})), reply);
    }

    let tx = pay(
        clients,
        "wallet/time-lock",
        at,
        account,
        0,
        terms(9, payee, 500_000, &[height + 3]),
    );
    let lock_id = nacre_state::object_id(&tx, 0, 0, 4);
    nonce(clients, account, "0", "1");
    let at = land(child);
    nonce(clients, account, "1", "1");
    let mut escrow = terms(13, payee, 600_000, &[]);
    arbiter.encode(&mut escrow);
    (height + 19).encode(&mut escrow);
    pay(clients, "wallet/escrow-open", &at, account, 1, escrow);
    let at = land(child);
    let locks = clients.same(LOCKS, &args, input.clone());
    assert_eq!(locks["data"]["items"][0]["arbiter"], hash_text(arbiter));
    assert_eq!(locks["data"]["items"][0]["settled"], false);
    assert_eq!(locks["data"]["items"][1]["id"], hash_text(lock_id));
    let [first, _] = scoped(
        clients,
        mcp,
        LOCKS,
        &["--account", account, "--limit", "1"],
        &json!({"account":account,"limit":1}),
        200,
    );

    let mut claim = vec![11];
    lock_id.encode(&mut claim);
    Option::<nacre_codec::BoundedBytes<64>>::None.encode(&mut claim);
    pay(clients, "wallet/claim", &at, account, 2, claim);
    let at = land(child);
    let locks = clients.same(LOCKS, &args, input.clone());
    assert_eq!(locks["data"]["items"][1]["settled"], true);
    let cursor = text(&first["next_cursor"]);
    let next = clients.http(LOCKS, &json!({"account":account,"cursor":cursor}), 200);
    assert_eq!(next["data"]["items"][0]["settled"], false);

    let start = height + 3;
    let stream = pay(
        clients,
        "wallet/stream-open",
        &at,
        account,
        3,
        terms(16, creator, 510_000, &[start, start + 30, start]),
    );
    let at = land(child);
    let schedule = pay(
        clients,
        "wallet/schedule-open",
        &at,
        account,
        4,
        terms(19, creator, 40_000, &[start + 4, 2, 3]),
    );
    let at = land(child);
    let mut withdraw = vec![17];
    let stream_id = nacre_state::object_id(&stream, 0, 0, 6);
    stream_id.encode(&mut withdraw);
    pay(clients, "wallet/stream-withdraw", &at, account, 5, withdraw);
    land(child);
    let paid = clients.same(PAYMENTS, &args, input.clone());
    let rows = paid["data"]["items"].as_array().unwrap();
    let stream_row = rows.iter().find(|row| row["kind"] == "stream").unwrap();
    assert_eq!(stream_row["id"], hash_text(stream_id));
    assert_eq!(stream_row["collected"], "51000");
    assert_eq!(stream_row["payment_deposit"], "510000");
    assert!(
        text(&stream_row["storage_deposit"])
            .parse::<u128>()
            .unwrap()
            > 0
    );
    let schedule_row = rows.iter().find(|row| row["kind"] == "schedule").unwrap();
    assert_eq!(schedule_row["terms"]["count"], "3");
    assert_eq!(schedule_row["payment_deposit"], "120000");
    assert_eq!(schedule_row["collected"], "0");
    assert_eq!(rows.len(), 2);

    let [history, tool] = scoped(clients, mcp, HISTORY, &args, &input, 200);
    assert_eq!(history["items"], tool["items"]);
    let history = history["items"].as_array().unwrap();
    for (kind, tx, amount) in [
        ("stream-open", stream, "510000"),
        ("schedule-open", schedule, "120000"),
    ] {
        let row = history.iter().find(|row| row["kind"] == kind).unwrap();
        assert_eq!(row["id"], hash_text(tx));
        assert_eq!(row["payment_deposit"], amount);
        assert!(
            history
                .iter()
                .any(|entry| entry["id"] == row["id"] && entry["kind"] == "deposit")
        );
    }
}

fn dashboard_reads(fixture: &mut Fixture<'_>, _: &Value) -> Outcome {
    let data = fixture.data();
    write_node_definition(&data);
    copy_node_catalog(&data);
    copy_tokenizer(&data);
    fixture.grants(SCOPE, SCOPE);
    let mut child = fixture.child(ChildMode::DashboardReads);
    let ready: Value = serde_json::from_str(&child.event()).unwrap();
    let endpoints = Endpoints {
        tcp: text(&ready["tcp"]).parse().unwrap(),
        unix: Endpoints::private_endpoint(&data),
    };
    assert!(endpoints.tcp.ip().is_loopback());
    let mut clients = Clients::new(fixture, endpoints, SCOPE);
    let mut attach = fixture.attach_body(Identity::Mcp, SCOPE);
    attach["seconds"] = json!(600);
    let mcp = clients.endpoints.post(
        Transport::Unix,
        "/v1/auth/attach",
        &fixture.bootstrap(),
        &attach.to_string(),
        200,
    );
    let credential = text(&mcp["data"]["handle"]);

    assert_eq!(
        clients.same(LOGS, &[], json!({}))["data"]["items"],
        json!([])
    );
    chat_status(&mut clients, json!({"enabled":false,"address":null}));
    let port: u16 = child.control("chat-on").parse().unwrap();
    chat_status(
        &mut clients,
        json!({"enabled":true,"address":format!("http://127.0.0.1:{port}/v1")}),
    );
    local_reads(&mut clients, credential, &ready["at"]);
    wallet_reads(&mut clients, credential, &mut child, &ready);

    let account = text(&ready["creator"]);
    let input = json!({"account":account});
    let args = ["--account", account];
    let selector = json!({"account":account,"key_id":0});
    clients.refused(&[
        (IDENTITY, &[], json!({})),
        (STATUS, &[], json!({})),
        (LOGS, &[], json!({})),
        (PROFILES, &[], json!({})),
        (EXAMS, &[], json!({})),
        (KEYS, &[], json!({})),
        (PRICE, &[], json!({})),
        (LOCKS, &args, input.clone()),
        (PAYMENTS, &args, input.clone()),
        (HOLDINGS, &args, input.clone()),
        (HISTORY, &args, input),
        (
            SESSION,
            &["--session", &selector.to_string()],
            json!({"session":selector}),
        ),
    ]);
    clients.mcp.close();
    child.stop();
    Outcome::Passed
}
