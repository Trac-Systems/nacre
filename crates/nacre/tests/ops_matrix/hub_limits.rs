//! AgentHub consent and caps for hosted principals, on a
//! funded wallet session behind the real node policy. The reviewed browser
//! path exercises caps while both bearer clients require a human decision.

use std::{
    io::{Read, Write},
    net::TcpStream,
    path::Path,
    thread,
    time::{Duration, Instant},
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nacre_codec::{Encode, Hash};
use serde_json::{Value, json};

use super::{
    Clients, Fixture, binaries,
    clients::{
        Endpoints, Identity,
        Transport::{Tcp, Unix},
    },
    daemon_process::{ChildMode, DaemonProcess},
    error,
    fixture::{atomic_write, copy_node_catalog, copy_tokenizer, write_node_definition},
    matrix::stable,
};

const SEND: &str = "wallet/send";
const STATUS: &str = "node/status";
const SYNC: &str = "node/sync";
const SCOPE: &[&str] = &["chain/head", "jobs/status", STATUS, SYNC, SEND];
const BIG: u128 = 100_000_000;
/// Two transfers of `AMOUNT` exhaust the host's spend cap and requests=2.
const AMOUNT: u128 = 1_000;

fn hash(text: &Value) -> Hash {
    blake3::Hash::from_hex(text.as_str().unwrap())
        .unwrap()
        .into()
}

fn hex(id: Hash) -> String {
    blake3::Hash::from_bytes(id).to_hex().to_string()
}

/// One host record for each principal: consent ID, permissions, fees and spend.
type Row<'a> = (u8, &'a [&'a str], u128, u128);

fn record(fixture: &Fixture<'_>, cli: Row<'_>, mcp: Row<'_>, dashboard: Row<'_>) {
    let at = fixture.head();
    let row = |identity: Identity, client: &str, (consent, permissions, fees, spend): Row<'_>| {
        json!({"principal":identity.principal(),"client":client,"network":at.network,
            "fork":at.fork,"consent":hex([consent; 32]),"permissions":permissions,
            "requests":2,"fees":fees,"spend":spend,"expiry":10_000})
    };
    let rows = [
        row(Identity::Cli, "cli", cli),
        row(Identity::Mcp, "mcp", mcp),
        row(Identity::Dashboard, "dashboard", dashboard),
    ];
    atomic_write(
        &fixture.config().join("hub.json"),
        json!({"version":1,"consents":rows}).to_string().as_bytes(),
    )
    .unwrap();
}

fn launch(fixture: &Fixture<'_>) -> (DaemonProcess, Endpoints, Value) {
    let daemon = fixture.test_command();
    let child = DaemonProcess::launch(
        Path::new(daemon.get_program()),
        fixture.root(),
        ChildMode::HubLimits,
    );
    // Setup reports progress before the ready object.
    let ready = loop {
        if let Ok(ready @ Value::Object(_)) = serde_json::from_str(&child.event()) {
            break ready;
        }
    };
    let endpoints = Endpoints {
        tcp: ready["tcp"].as_str().unwrap().parse().unwrap(),
        unix: Endpoints::private_endpoint(&fixture.data()),
    };
    assert!(endpoints.tcp.ip().is_loopback());
    (child, endpoints, ready)
}

fn send_input(ready: &Value, amount: u128, fee_cap: &str) -> Value {
    let at = &ready["at"];
    let account = &ready["client"];
    let next = at["height"].as_str().unwrap().parse::<u64>().unwrap() + 1;
    let mut action = vec![0];
    hash(&ready["recipient"]).encode(&mut action);
    [0u8; 32].encode(&mut action);
    amount.encode(&mut action);
    json!({"submit":{"at":at,"sender":account,"lane":1,"nonce":"0","max_base_fee":"1",
        "tip":"0","unit_limit":"500000","valid_until":next.to_string(),"sponsor":null,
        "payer_proof":null,"memo":"","budget":{"account":account,"key_id":0,
        "fee_cap":fee_cap,"spend_cap":BIG.to_string(),"expiry":"10000","requests":40}},
        "action":URL_SAFE_NO_PAD.encode(action)})
}

fn send_args(input: &Value) -> [String; 4] {
    [
        "--submit".into(),
        input["submit"].to_string(),
        "--action".into(),
        input["action"].as_str().unwrap().into(),
    ]
}

/// The CLI principal's handle on the given listeners, its out-of-scope handle,
/// the CLI and the MCP principal's tool agree on stable response fields.
fn every(
    clients: &mut Clients<'_, '_>,
    operation: &str,
    input: &Value,
    args: &[&str],
    status: u16,
    transports: &[super::clients::Transport],
) -> Value {
    let path = format!("/v1/{operation}");
    let body = input.to_string();
    let cli = clients.cli(operation, args, if status == 200 { 0 } else { 3 });
    for transport in transports {
        let http = clients
            .endpoints
            .post(*transport, &path, &clients.allowed, &body, status);
        assert_eq!(stable(&http), stable(&cli), "{operation} HTTP and CLI");
        assert_eq!(
            clients
                .endpoints
                .post(*transport, &path, &clients.denied, &body, 403),
            error("permission-denied"),
            "{operation} outside the handle's scope"
        );
    }
    let mcp = clients.tool_without_approval(operation, input);
    assert_eq!(stable(&mcp), stable(&cli), "{operation} MCP");
    cli
}

fn approved_status(
    fixture: &Fixture<'_>,
    clients: &mut Clients<'_, '_>,
    transports: &[super::clients::Transport],
) {
    let path = "/v1/node/status";
    let cli = clients.cli(STATUS, &[], 3);
    assert_eq!(cli["error"]["code"], "human-action-required");
    let mcp = clients.tool(STATUS, &json!({}));
    assert_eq!(mcp["ok"], true, "{mcp}");
    for &transport in transports {
        let refused = clients
            .endpoints
            .post(transport, path, &clients.allowed, "{}", 403);
        assert_eq!(refused["error"]["code"], "human-action-required");
        assert_eq!(
            clients
                .endpoints
                .post(transport, path, &clients.denied, "{}", 403),
            error("permission-denied")
        );
        let reference = fixture.review(STATUS, "{}", "cli").unwrap();
        let mut request = clients
            .endpoints
            .request(transport, path, &clients.allowed, "{}");
        request.headers.push(("X-Nacre-Decision", reference));
        assert_eq!(
            stable(&clients.endpoints.send(transport, request, 200)),
            stable(&mcp)
        );
    }
}

fn bearer_send(clients: &mut Clients<'_, '_>, input: &Value, code: &str, both: bool) {
    let args = send_args(input);
    let args: Vec<_> = args.iter().map(String::as_str).collect();
    let transports = if both { &[Unix, Tcp][..] } else { &[Unix][..] };
    let reply = every(clients, SEND, input, &args, 403, transports);
    assert_eq!(reply["error"]["code"], code, "{reply}");
}

fn browser_wire(endpoints: &Endpoints, operation: &str, body: &Value, headers: &str) -> String {
    let (host, body) = (endpoints.tcp, body.to_string());
    format!(
        "POST /v1/{operation} HTTP/1.1\r\nHost: {host}\r\nOrigin: http://{host}\r\n\
         Accept: application/json\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
         {headers}\r\n{body}",
        body.len()
    )
}

fn browser_post(
    endpoints: &Endpoints,
    operation: &str,
    body: &Value,
    headers: &str,
) -> (String, Value) {
    let wire = browser_wire(endpoints, operation, body, headers);
    let reply = endpoints.wire(Tcp, wire.as_bytes());
    let (head, body) = std::str::from_utf8(&reply)
        .unwrap()
        .split_once("\r\n\r\n")
        .unwrap();
    (head.to_owned(), serde_json::from_str(body).unwrap())
}

fn browser_session(fixture: &Fixture<'_>, endpoints: &Endpoints) -> String {
    let mut attach = fixture.attach_body(Identity::Dashboard, SCOPE);
    attach["seconds"] = json!(600);
    let bearer = endpoints.post(
        Unix,
        "/v1/auth/attach",
        &fixture.bootstrap(),
        &attach.to_string(),
        200,
    );
    let ticket = endpoints.post(
        Unix,
        "/v1/auth/ticket",
        bearer["data"]["handle"].as_str().unwrap(),
        &json!({"origin": format!("http://{}", endpoints.tcp)}).to_string(),
        200,
    );
    let (head, reply) = browser_post(
        endpoints,
        "auth/exchange",
        &json!({"ticket":ticket["data"]["ticket"]}),
        "",
    );
    let cookie = head
        .lines()
        .find_map(|line| line.strip_prefix("Set-Cookie: "))
        .unwrap();
    let cookie = cookie.split_once(';').unwrap().0;
    let csrf = reply["data"]["csrf"].as_str().unwrap();
    format!("Cookie: {cookie}\r\nX-Nacre-CSRF: {csrf}\r\n")
}

fn review(endpoints: &Endpoints, session: &str, input: &Value) -> Result<String, Value> {
    let (head, reply) = browser_post(endpoints, SEND, input, session);
    head.lines()
        .find_map(|line| line.strip_prefix("X-Nacre-Consent: "))
        .map(|consent| format!("{session}X-Nacre-Consent: {consent}\r\n"))
        .ok_or(reply)
}

fn send(endpoints: &Endpoints, session: &str, input: &Value) -> Value {
    match review(endpoints, session, input) {
        Ok(confirmed) => browser_post(endpoints, SEND, input, &confirmed).1,
        Err(refusal) => refusal,
    }
}

/// Give up on the reply after sending the confirmed request.
fn abandon(endpoints: &Endpoints, confirmed: &str, input: &Value) -> TcpStream {
    let wire = browser_wire(endpoints, SEND, input, confirmed);
    let mut stream = TcpStream::connect(endpoints.tcp).unwrap();
    stream.write_all(wire.as_bytes()).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_millis(1)))
        .unwrap();
    let mut reply = Vec::new();
    let _ = stream.read_to_end(&mut reply);
    stream
}

fn queued(child: &mut DaemonProcess, expected: usize) {
    let until = Instant::now() + Duration::from_secs(60);
    while child.control("queued") != expected.to_string() {
        assert!(Instant::now() < until, "the abandoned attempt never ran");
        thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn hub_limits() {
    let fixture = Fixture::new(binaries());
    let data = fixture.data();
    write_node_definition(&data);
    copy_node_catalog(&data);
    copy_tokenizer(&data);
    fixture.grants_for([Identity::Cli, Identity::Mcp, Identity::Dashboard].map(|id| (id, SCOPE)));
    let both = &["localhost", "money", "p2p"][..];
    let private = &["money", "p2p"][..];
    record(
        &fixture,
        (1, &["localhost", "p2p"], BIG, BIG),
        (2, &["p2p"], BIG, BIG),
        (3, &["localhost", "p2p"], BIG, BIG),
    );
    let (mut child, endpoints, ready) = launch(&fixture);
    let mut clients = Clients::new(&fixture, endpoints, SCOPE);
    let input = send_input(&ready, AMOUNT, &BIG.to_string());
    let denied = error("permission-denied");
    let session = browser_session(&fixture, &clients.endpoints);

    // Standing consent for the operation and transport is still required.
    bearer_send(&mut clients, &input, "permission-denied", true);
    assert_eq!(send(&clients.endpoints, &session, &input), denied);
    approved_status(&fixture, &mut clients, &[Unix, Tcp]);
    record(
        &fixture,
        (1, &["localhost", "money"], BIG, BIG),
        (2, &["money"], BIG, BIG),
        (3, &["localhost", "money"], BIG, BIG),
    );
    bearer_send(&mut clients, &input, "permission-denied", true);
    assert_eq!(send(&clients.endpoints, &session, &input), denied);
    assert_eq!(
        every(&mut clients, SYNC, &json!({}), &[], 403, &[Unix, Tcp]),
        denied
    );

    record(
        &fixture,
        (1, private, BIG, BIG),
        (2, private, BIG, BIG),
        (3, both, 1, BIG),
    );
    for (path, body) in [
        ("/v1/node/status", "{}".to_owned()),
        ("/v1/wallet/send", input.to_string()),
    ] {
        assert_eq!(
            clients
                .endpoints
                .post(Tcp, path, &clients.allowed, &body, 403),
            denied
        );
    }
    approved_status(&fixture, &mut clients, &[Unix]);
    bearer_send(&mut clients, &input, "human-action-required", false);
    assert_eq!(
        send(&clients.endpoints, &session, &input)["error"]["code"],
        "limit-exceeded"
    );

    // Even full standing consent cannot start an unattended payment or job.
    record(
        &fixture,
        (1, both, BIG, BIG),
        (2, both, BIG, BIG),
        (3, both, BIG, BIG),
    );
    bearer_send(&mut clients, &input, "human-action-required", true);
    assert_eq!(
        every(&mut clients, SYNC, &json!({}), &[], 403, &[Unix, Tcp])["error"]["code"],
        "human-action-required"
    );
    queued(&mut child, 0);
    let ring: u128 = ready["ring"].as_str().unwrap().parse().unwrap();
    for input in [
        send_input(&ready, ring + 1, &BIG.to_string()),
        send_input(&ready, AMOUNT, "1"),
    ] {
        assert_eq!(
            send(&clients.endpoints, &session, &input)["error"]["code"],
            "limit-exceeded"
        );
    }

    record(
        &fixture,
        (1, both, BIG, BIG),
        (2, both, BIG, BIG),
        (3, both, BIG, 2 * AMOUNT),
    );
    assert_eq!(
        send(
            &clients.endpoints,
            &session,
            &send_input(&ready, 2 * AMOUNT + 1, &BIG.to_string())
        )["error"]["code"],
        "limit-exceeded"
    );
    let job = browser_post(&clients.endpoints, SYNC, &json!({}), &session).1;
    let job_id = job["data"]["job_id"].as_str().unwrap();
    assert_eq!(
        browser_post(
            &clients.endpoints,
            "jobs/status",
            &json!({"job_id":job_id}),
            &session
        )
        .1["ok"],
        true
    );

    // A confirmed attempt counts after a client timeout. The exact retry
    // consumes the second request and reuses the already queued transaction.
    let confirmed = review(&clients.endpoints, &session, &input).unwrap();
    let pending = abandon(&clients.endpoints, &confirmed, &input);
    queued(&mut child, 1);
    drop(pending);
    assert_eq!(send(&clients.endpoints, &session, &input)["ok"], true);
    queued(&mut child, 1);
    assert_eq!(
        send(&clients.endpoints, &session, &input)["error"]["code"],
        "limit-exceeded"
    );

    let renewed = browser_session(&fixture, &clients.endpoints);
    assert_eq!(
        send(&clients.endpoints, &renewed, &input)["error"]["code"],
        "limit-exceeded"
    );

    // The durable host counter also survives a daemon restart.
    let old = clients.allowed.clone();
    drop(clients);
    child.kill();
    let (child, endpoints, after) = launch(&fixture);
    assert_eq!(after["at"], ready["at"]);
    let reply = endpoints.post(Unix, "/v1/node/status", &old, "{}", 401);
    assert_eq!(reply["error"]["code"], "unauthenticated");
    let mut clients = Clients::new(&fixture, endpoints, SCOPE);
    let session = browser_session(&fixture, &clients.endpoints);
    assert_eq!(
        send(&clients.endpoints, &session, &input)["error"]["code"],
        "limit-exceeded"
    );
    approved_status(&fixture, &mut clients, &[Unix, Tcp]);

    // A replaced consent requires a new browser session and starts a new counter.
    record(
        &fixture,
        (1, both, BIG, BIG),
        (2, both, BIG, BIG),
        (4, both, BIG, 2 * AMOUNT),
    );
    assert_eq!(send(&clients.endpoints, &session, &input), denied);
    let session = browser_session(&fixture, &clients.endpoints);
    assert_eq!(send(&clients.endpoints, &session, &input)["ok"], true);
    drop(clients);
    child.stop();
}
