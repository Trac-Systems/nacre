use std::fs;

use nacre_replay::Stage;
use serde_json::{Value, json};

use super::{
    checked_archive,
    clients::{
        Endpoints, Fixture, Identity,
        Transport::{Tcp, Unix},
        private_dirs,
    },
    fixture::{atomic_write, copy_node_catalog, copy_tokenizer, hash_text, write_node_definition},
    foreground::{point, start_with},
};

use super::action_wire;

fn attach(
    fixture: &Fixture<'_>,
    endpoints: &Endpoints,
    identity: Identity,
    scope: &[&str],
) -> String {
    let mut body = fixture.attach_body(identity, scope);
    body["seconds"] = json!(600);
    let reply = endpoints.post(
        Unix,
        "/v1/auth/attach",
        &fixture.bootstrap(),
        &body.to_string(),
        200,
    );
    reply["data"]["handle"].as_str().unwrap().to_owned()
}

fn browser_post(
    endpoints: &Endpoints,
    operation: &str,
    body: &Value,
    headers: &str,
    status: u16,
) -> (String, Value) {
    let host = endpoints.tcp;
    let body = body.to_string();
    let wire = format!(
        "POST /v1/{operation} HTTP/1.1\r\nHost: {host}\r\nOrigin: http://{host}\r\n\
         Accept: application/json\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
         {headers}\r\n{body}",
        body.len()
    );
    let response = endpoints.wire(Tcp, wire.as_bytes());
    let (head, body) = std::str::from_utf8(&response)
        .unwrap()
        .split_once("\r\n\r\n")
        .unwrap();
    assert!(
        head.starts_with(&format!("HTTP/1.1 {status} ")),
        "dashboard {operation}: {body}"
    );
    (head.to_owned(), serde_json::from_str(body).unwrap())
}

fn browser_session(fixture: &Fixture<'_>, endpoints: &Endpoints, scope: &[&str]) -> String {
    let bearer = attach(fixture, endpoints, Identity::Dashboard, scope);
    let ticket = endpoints.post(
        Unix,
        "/v1/auth/ticket",
        &bearer,
        &json!({"origin": format!("http://{}", endpoints.tcp)}).to_string(),
        200,
    );
    let (head, reply) = browser_post(
        endpoints,
        "auth/exchange",
        &json!({"ticket":ticket["data"]["ticket"]}),
        "",
        200,
    );
    let cookie = head
        .lines()
        .find_map(|line| line.strip_prefix("Set-Cookie: "))
        .unwrap();
    let cookie = cookie.split_once(';').unwrap().0;
    let csrf = reply["data"]["csrf"].as_str().unwrap();
    format!("Cookie: {cookie}\r\nX-Nacre-CSRF: {csrf}\r\n")
}

fn tool_name(operation: &str) -> String {
    format!("nacre_{}", operation.replace(['/', '-'], "_"))
}

fn cli(fixture: &Fixture<'_>, operation: &str, input: &Value, exit: i32) -> Value {
    let flags: Vec<_> = input
        .as_object()
        .unwrap()
        .iter()
        .map(|(name, value)| {
            let name = name.replace('_', "-");
            match value.as_str() {
                Some(text) => format!("--{name}={text}"),
                None => format!("--{name}={value}"),
            }
        })
        .collect();
    let mut args: Vec<_> = operation.split('/').collect();
    args.extend(flags.iter().map(String::as_str));
    fixture.cli_json(&args, exit)
}

fn refused(operation: &str, reply: &Value, code: &str) {
    assert_eq!(reply["ok"], false, "{operation}: {reply}");
    assert_eq!(reply["error"]["code"], code, "{operation}: {reply}");
}

pub(super) fn exercise(fixture: &Fixture<'_>) {
    let data = fixture.data();
    let import = fixture.root().join("import");
    private_dirs(&import);
    atomic_write(
        &fixture.config().join("approvals.json"),
        json!({"version":1,"data":data,"import":import})
            .to_string()
            .as_bytes(),
    )
    .unwrap();
    let genesis = write_node_definition(&data);
    copy_tokenizer(&data);
    copy_node_catalog(&data);
    let head = checked_archive::publish(
        &data,
        &checked_archive::bundle(&genesis),
        Stage::MainOne,
        1..=1,
    );
    let at = point(head.network, head.height, head.block_id);
    let account = hash_text([0x42; 32]);
    let submit = json!({
        "at":at,"sender":account,"lane":0,"nonce":"0","max_base_fee":"1","tip":"0",
        "unit_limit":"500000","valid_until":"2","sponsor":null,"payer_proof":null,"memo":"",
        "budget":{"account":account,"key_id":0,"fee_cap":"0","spend_cap":"0","expiry":"2","requests":1}
    });
    let missing = json!({"path":"absent-safety-input"});
    let selected = json!({"source":{"head":true}});
    let reads = [
        ("consent/status", json!({})),
        ("model/selection", json!({"source":{"latest":true}})),
        ("model/skipped", json!({})),
        ("safety/findings", json!({})),
        ("safety/payments", json!({})),
        ("safety/status", selected),
        (
            "wallet/safety",
            json!({"account":account,"source":{"head":true}}),
        ),
    ];
    let human = [
        (
            "safety/commit",
            json!({"submit":submit,"action":action_wire::action(58)}),
        ),
        (
            "safety/open",
            json!({"submit":submit,"action":action_wire::action(59),"disclose":true}),
        ),
        ("safety/prepare", missing.clone()),
        ("safety/preview", missing.clone()),
        ("work/pledge", missing.clone()),
        ("work/repair-submit", missing),
    ];
    let batch = |tag| json!({"submit":submit,"actions":[action_wire::action(tag)],"disclose":true});
    let approvals = [
        "approval/list",
        "approval/show",
        "approval/approve",
        "approval/deny",
    ];
    let mut scope: Vec<_> = reads
        .iter()
        .chain(&human)
        .map(|(name, _)| *name)
        .chain(approvals)
        .chain([
            "chain/head",
            "jobs/list",
            "node/status",
            "node/stop",
            "wallet/actions",
        ])
        .collect();
    scope.sort_unstable();
    fixture.grants_for([
        (Identity::Cli, scope.as_slice()),
        (Identity::Mcp, scope.as_slice()),
        (Identity::Dashboard, scope.as_slice()),
    ]);
    let (node, endpoints) =
        start_with(fixture, head, &["--openai-port=0"]).expect("local listeners");
    let handle = attach(fixture, &endpoints, Identity::Cli, &scope);
    let session = browser_session(fixture, &endpoints, &scope);
    let http = |transport, operation, input: &Value, status| {
        endpoints.post(
            transport,
            &format!("/v1/{operation}"),
            &handle,
            &input.to_string(),
            status,
        )
    };
    let browser = |operation, input: &Value, status| {
        browser_post(&endpoints, operation, input, &session, status)
    };
    let snapshot = || {
        (
            http(Unix, "chain/head", &json!({}), 200),
            http(Unix, "jobs/list", &json!({}), 200),
            fixture.packets(),
        )
    };
    let before = snapshot();
    let pending = data.join("wallet-pending");
    let pending_count = || match fs::read_dir(&pending) {
        Ok(entries) => entries.count(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => 0,
        Err(error) => panic!("read transaction queue: {error}"),
    };
    assert_eq!(pending_count(), 0);
    let mut mcp = fixture.mcp();
    let tools = mcp.request("tools/list", "{}");
    for (name, body) in &reads {
        let (headers, page) = browser(name, body, 200);
        assert!(
            headers
                .lines()
                .all(|line| !line.starts_with("X-Nacre-Consent:"))
        );
        assert_eq!(page["ok"], true, "{name}: {page}");
        let local = http(Unix, name, body, 200);
        let remote = http(Tcp, name, body, 200);
        let terminal = cli(fixture, name, body, 0);
        if *name == "consent/status" {
            for reply in [&page, &local, &remote, &terminal] {
                assert_eq!(reply["ok"], true, "{name}: {reply}");
                assert!(reply["data"]["host"].is_null());
                assert!(
                    reply["data"]["operations"]
                        .as_array()
                        .unwrap()
                        .contains(&json!(name))
                );
            }
        } else {
            assert_eq!(page, local, "dashboard {name}");
            assert_eq!(remote, local, "TCP {name}");
            assert_eq!(terminal, local, "CLI {name}");
        }
        let tool = tool_name(name);
        let advertised = tools["tools"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["name"] == tool)
            .unwrap();
        let metadata = &advertised["_meta"]["nacre"];
        assert_eq!(metadata["role"], "R", "{tool}");
        assert_eq!(metadata["moneySensitive"], false, "{tool}");
        assert_eq!(metadata["job"], false, "{tool}");
        assert_eq!(metadata["approvalRequired"], true, "{tool}");
        refused(
            name,
            &mcp.call(&tool, &body.to_string())["structuredContent"],
            "human-action-required",
        );
    }

    for (name, body) in &human {
        let (headers, reply) = browser(name, body, 403);
        assert!(
            headers
                .lines()
                .all(|line| !line.starts_with("X-Nacre-Consent:"))
        );
        refused(name, &reply, "human-action-required");
        for transport in [Unix, Tcp] {
            refused(
                name,
                &http(transport, name, body, 403),
                "human-action-required",
            );
        }
        let terminal = cli(fixture, name, body, 3);
        let code = if body.get("path").is_some() {
            "missing-data"
        } else {
            "human-action-required"
        };
        refused(name, &terminal, code);
        refused(
            name,
            &mcp.call(&tool_name(name), &body.to_string())["structuredContent"],
            "human-action-required",
        );
    }
    for tag in [58, 59] {
        let body = batch(tag);
        for transport in [Unix, Tcp] {
            refused(
                "wallet/actions",
                &http(transport, "wallet/actions", &body, 403),
                "human-action-required",
            );
        }
        let reply = mcp.call("nacre_wallet_actions", &body.to_string());
        refused(
            "wallet/actions",
            &reply["structuredContent"],
            "human-action-required",
        );
    }

    let source = json!({"source":{"head":true}});
    let tool = tool_name("safety/status");
    let requested = mcp.call(&tool, &source.to_string());
    refused(
        "safety/status",
        &requested["structuredContent"],
        "human-action-required",
    );
    let inbox = browser("approval/list", &json!({}), 200).1;
    let pending = inbox["data"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["operation"] == "safety/status" && row["state"] == "pending")
        .expect("protected MCP read in approval inbox");
    let id = &pending["id"];
    let shown = browser("approval/show", &json!({"id":id}), 200).1;
    assert_eq!(shown["data"]["id"], *id);
    let requests = [
        ("approval/list", json!({})),
        ("approval/show", json!({"id":id})),
        (
            "approval/approve",
            json!({"id":id,"terms":shown["data"]["terms"]}),
        ),
        ("approval/deny", json!({"id":id})),
    ];
    for (name, body) in &requests {
        for transport in [Unix, Tcp] {
            refused(name, &http(transport, name, body, 404), "not-found");
        }
        refused(name, &cli(fixture, name, body, 3), "not-found");
        let tool = tool_name(name);
        let body = body.to_string();
        refused(
            name,
            &mcp.call(&tool, &body)["structuredContent"],
            "not-found",
        );
        refused(
            name,
            &mcp.call_decided(&tool, &body, &hash_text([0x71; 32]))["structuredContent"],
            "not-found",
        );
    }
    let (_, approve) = &requests[2];
    let (_, deny) = &requests[3];
    let (headers, reply) = browser("approval/deny", deny, 403);
    refused("approval/deny", &reply, "human-action-required");
    assert!(
        headers
            .lines()
            .any(|line| line.starts_with("X-Nacre-Consent: "))
    );
    let (headers, reply) = browser("approval/approve", approve, 403);
    refused("approval/approve", &reply, "human-action-required");
    let consent = headers
        .lines()
        .find(|line| line.starts_with("X-Nacre-Consent: "))
        .unwrap();
    let confirmed = format!("{session}{consent}\r\n");
    let approved = browser_post(&endpoints, "approval/approve", approve, &confirmed, 200).1;
    let decision = approved["data"]["id"].as_str().unwrap();
    let read = mcp.call_decided(&tool, &source.to_string(), decision);
    assert_eq!(
        read["structuredContent"],
        browser("safety/status", &source, 200).1,
        "approved safety status"
    );
    let replay = mcp.call_decided(&tool, &source.to_string(), decision);
    refused(
        "safety/status",
        &replay["structuredContent"],
        "stale-reference",
    );

    let status = http(Unix, "node/status", &json!({}), 200);
    let chat = Endpoints {
        tcp: status["data"]["openai"]["address"]
            .as_str()
            .unwrap()
            .strip_prefix("http://")
            .unwrap()
            .strip_suffix("/v1")
            .unwrap()
            .parse()
            .unwrap(),
        unix: endpoints.unix.clone(),
    };
    assert!(chat.tcp.ip().is_loopback());
    let key = fs::read_to_string(data.join("chat.key")).unwrap();
    let chat_post = |name: &str, body: &Value, status| {
        let body = body.to_string();
        let host = chat.tcp;
        let wire = format!(
            "POST /v1/{name} HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {key}\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let response = chat.wire(Tcp, wire.as_bytes());
        let (head, reply) = std::str::from_utf8(&response)
            .unwrap()
            .split_once("\r\n\r\n")
            .unwrap();
        assert!(
            head.starts_with(&format!("HTTP/1.1 {status} ")),
            "expected HTTP {status} for OpenAI-compatible {name}"
        );
        serde_json::from_str::<Value>(reply).unwrap()
    };
    for (name, body) in &human {
        // Spec 16 reserves human-only operations for the human CLI and
        // requires human-action-required for remote attempts.
        let reply = chat_post(name, body, 403);
        assert!(
            reply["error"]["code"].as_str() == Some("human-action-required"),
            "expected human-action-required for {name}"
        );
        assert!(
            reply["error"]["type"].as_str() == Some("permission_error"),
            "expected permission_error for {name}"
        );
    }
    for (name, body) in reads.iter().chain(&requests) {
        // Unmapped chat routes retain the unknown URL refusal.
        let reply = chat_post(name, body, 404);
        assert!(
            reply["error"]["code"].as_str() == Some("unknown_url"),
            "expected unknown_url for {name}"
        );
    }
    assert_eq!(snapshot(), before);
    assert_eq!(pending_count(), 0);
    mcp.close();
    assert_eq!(
        http(Unix, "node/stop", &json!({}), 200)["data"]["accepted"],
        true
    );
    node.wait();
}
