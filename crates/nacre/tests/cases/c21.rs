use std::fs;

use nacre_replay::Stage;
use serde_json::{Value, json};

use super::{Case, Key};
use super::{
    Outcome, array,
    clients::{
        Endpoints, Fixture, Identity,
        Transport::{self, Tcp, Unix},
    },
    compare_reply, error, text,
};

pub(super) const CASES: &[Case] = &[
    Case {
        name: "private_terminal",
        covers: &[Key::Fixture("private terminal approval")],
        run: private_terminal,
    },
    Case {
        name: "detached_and_human_guards",
        covers: &[
            Key::Local("nacre mcp"),
            Key::Local("nacre wallet sign"),
            Key::Local("nacre_node_start"),
            Key::Fixture("detached CLI and MCP and generic H guards"),
        ],
        run: detached_and_human_guards,
    },
    Case {
        name: "bound_denials_and_captured_effects",
        covers: &[
            Key::Control("/v1/auth/attach"),
            Key::Control("/v1/auth/revoke"),
            Key::Control("/v1/auth/ticket"),
            Key::Control("/v1/auth/exchange"),
            Key::Fixture("both HTTP endpoints and bound CLI and MCP"),
        ],
        run: bound,
    },
];

const STOP: &str = "/v1/serve/stop";
const ATTACH: &str = "/v1/auth/attach";
const REVOKE: &str = "/v1/auth/revoke";
const OP: &str = "serve/stop";

fn private_terminal(fixture: &mut Fixture<'_>, _: &Value) -> Outcome {
    let path = fixture.root().join("import");
    fs::create_dir(&path).unwrap();
    let args = ["approve-dir", "--import", path.to_str().unwrap()];
    let approvals = fixture.config().join("approvals.json");
    let before = fs::read(&approvals).unwrap();

    let piped = fixture.cli(&args);
    assert_eq!(piped.status.code(), Some(3));
    assert!(piped.stdout.is_empty());
    assert_eq!(fs::read(&approvals).unwrap(), before);

    let prompt = "Type yes to confirm. ";
    // ConPTY can draw the prompt's final space as a cursor move.
    let prompt = if cfg!(windows) {
        prompt.trim_end_matches(' ')
    } else {
        prompt
    };
    let refused = fixture.terminal(&args, prompt, "no");
    assert_eq!(refused["exit"], 3);
    assert_eq!(refused["stdout"], "");
    assert!(text(&refused["terminal"]).contains(prompt));
    assert!(!text(&refused["stderr"]).contains(prompt));
    assert_eq!(fs::read(&approvals).unwrap(), before);

    let accepted = fixture.terminal(&args, prompt, "yes");
    assert_eq!(accepted["exit"], 0);
    assert_eq!(accepted["stderr"], "");
    assert!(text(&accepted["terminal"]).contains(prompt));
    assert!(!text(&accepted["stdout"]).contains(prompt));
    let mut after: Value = serde_json::from_slice(&fs::read(&approvals).unwrap()).unwrap();
    // The confirmed directory's device and inode, or volume serial and file ID.
    #[cfg(unix)]
    let pin = {
        use std::os::unix::fs::MetadataExt;

        let metadata = fs::metadata(&path).unwrap();
        format!("{}:{}", metadata.dev(), metadata.ino())
    };
    #[cfg(windows)]
    let pin = {
        let identity = nacre_host::windows::files::Directory::open(&path)
            .unwrap()
            .identity();
        let id: String = identity
            .id
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        format!("{}:{id}", identity.volume_serial)
    };
    assert_eq!(
        after.as_object_mut().unwrap().remove("import_identity"),
        Some(json!(pin))
    );
    assert_eq!(
        after,
        json!({"version":1,"data":fixture.data(),"import":path})
    );
    Outcome::Passed
}

fn assert_reply(actual: &Value, expected: &Value) {
    compare_reply(actual, expected).unwrap_or_else(|message| panic!("{message}"));
}

fn mcp_error(result: &Value, code: &str) {
    let expected = error(code);
    assert_reply(&result["structuredContent"], &expected);
    assert_eq!(result["isError"], true);
    // Refusals with a known remedy show it to the agent as well.
    let message = text(&expected["error"]["message"]);
    let summary = match code {
        "permission-denied" | "unavailable" => {
            format!("{message}\n{}", text(&expected["error"]["hint"]))
        }
        _ => message.to_owned(),
    };
    assert_eq!(result["content"], json!([{"type":"text","text":summary}]));
}

fn detached_and_human_guards(fixture: &mut Fixture<'_>, _: &Value) -> Outcome {
    assert_reply(
        &fixture.cli_json(&["serve", "stop"], 2),
        &error("unavailable"),
    );
    let signed = json!({"id":"a".repeat(64),"type":"SignedTx","bytes":"1"});
    assert_reply(
        &fixture.cli_json(&["wallet", "submit", "--signed", &signed.to_string()], 3),
        &error("human-action-required"),
    );

    // Wallet signing requires review on a private terminal. A detached
    // CLI receives the human-action error.
    let tx = json!({"id":"b".repeat(64),"type":"Tx","bytes":"1"});
    assert_reply(
        &fixture.cli_json(&["wallet", "sign", "--tx", &tx.to_string()], 3),
        &error("human-action-required"),
    );
    let mut mcp = fixture.mcp();
    let tools = mcp.request("tools/list", "{}");
    assert!(
        !array(&tools["tools"])
            .iter()
            .any(|tool| tool["name"] == "nacre_wallet_sign")
    );
    mcp_error(&mcp.call("nacre_node_start", "{}"), "permission-denied");
    mcp_error(&mcp.call("nacre_serve_stop", "{}"), "unavailable");
    mcp_error(
        &mcp.call("nacre_wallet_submit", &json!({"signed":signed}).to_string()),
        "human-action-required",
    );
    mcp_error(
        &mcp.call("nacre_wallet_sponsor_sign", &json!({"tx":tx}).to_string()),
        "human-action-required",
    );
    mcp_error(
        &mcp.call("nacre_wallet_submit", r#"{"signed":null}"#),
        "invalid-argument",
    );
    mcp.close();
    assert!(fixture.packets().is_empty());
    assert!(!fixture.data().join("api.token").exists());
    Outcome::Passed
}

fn guarded_wire(endpoints: &Endpoints, transport: Transport, bootstrap: &str, body: &str) {
    let request = || endpoints.request(transport, ATTACH, bootstrap, body);
    let mut wrong_host = request();
    wrong_host.host = "wrong.invalid".to_owned();
    let mut wrong_method = request();
    wrong_method.method = "GET";
    let mut query = request();
    query.path.push_str("?unused=1");
    let mut duplicate_length = request();
    duplicate_length
        .headers
        .push(("Content-Length", body.len().to_string()));
    let mut foreign_origin = request();
    foreign_origin
        .headers
        .push(("Origin", "http://127.0.0.1:1".to_owned()));
    let mut cookie = request();
    cookie
        .headers
        .push(("Cookie", "session=fixture".to_owned()));
    let mut transfer_encoding = request();
    transfer_encoding
        .headers
        .push(("Transfer-Encoding", "chunked".to_owned()));
    for request in [
        wrong_host,
        wrong_method,
        query,
        duplicate_length,
        foreign_origin,
        cookie,
        transfer_encoding,
    ] {
        assert_reply(
            &endpoints.send(transport, request, 400),
            &error("invalid-argument"),
        );
    }
    assert!(
        endpoints
            .wire(transport, b"not an HTTP request\r\n\r\n")
            .is_empty()
    );
    let mut missing_bearer = request();
    missing_bearer
        .headers
        .retain(|(key, _)| *key != "Authorization");
    assert_reply(
        &endpoints.send(transport, missing_bearer, 401),
        &error("unauthenticated"),
    );
    assert_reply(
        &endpoints.post(transport, STOP, bootstrap, "{}", 401),
        &error("unauthenticated"),
    );
}

fn attach(
    fixture: &Fixture<'_>,
    endpoints: &Endpoints,
    identity: Identity,
    operations: &[&str],
    now: u64,
) -> Value {
    let bootstrap = fixture.bootstrap();
    let body = fixture.attach_body(identity, operations).to_string();
    let envelope = endpoints.post(Unix, ATTACH, &bootstrap, &body, 200);
    let data = &envelope["data"];
    let id = text(&data["id"]);
    let handle = text(&data["handle"]);
    assert_eq!(id.len(), 64);
    assert!(
        id.bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    );
    assert_eq!(handle.len(), 43);
    assert!(
        handle
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    );
    assert!(
        handle != bootstrap,
        "attachment echoed the bootstrap credential"
    );
    assert_reply(
        &envelope,
        &json!({"ok":true,"data":{"id":id,"handle":handle,"expires_ms":(now + 1000).to_string()}}),
    );
    data.clone()
}

fn handle(attachment: &Value) -> &str {
    text(&attachment["handle"])
}

fn bound(fixture: &mut Fixture<'_>, document: &Value) -> Outcome {
    const START: u64 = 1_800_000_000_000;
    fixture.grants_for([
        (Identity::Cli, [OP].as_slice()),
        (Identity::Mcp, [OP].as_slice()),
        (Identity::Dashboard, ["node/status"].as_slice()),
    ]);
    let Some(endpoints) = fixture.start() else {
        return Outcome::BindSkipped;
    };
    let ack = json!({"ok":true,"data":{"accepted":true}});
    let bootstrap = fixture.bootstrap();
    let cli_request = fixture.attach_body(Identity::Cli, &[OP]).to_string();
    let mcp_request = fixture.attach_body(Identity::Mcp, &[OP]).to_string();

    for endpoint in [Unix, Tcp] {
        guarded_wire(&endpoints, endpoint, &bootstrap, &cli_request);
    }
    assert_reply(
        &endpoints.post(Tcp, ATTACH, &bootstrap, &cli_request, 401),
        &error("unauthenticated"),
    );
    assert_reply(
        &endpoints.post(Unix, ATTACH, &bootstrap, &mcp_request, 403),
        &error("permission-denied"),
    );
    fixture.identity(Identity::Mcp);
    assert_reply(
        &endpoints.post(Unix, ATTACH, &bootstrap, &cli_request, 403),
        &error("permission-denied"),
    );
    let mcp = attach(fixture, &endpoints, Identity::Mcp, &[OP], START);
    fixture.identity(Identity::Cli);
    let cli = attach(fixture, &endpoints, Identity::Cli, &[OP], START);
    assert_ne!(mcp["id"], cli["id"]);
    assert!(
        handle(&mcp) != handle(&cli),
        "the fixtures shared a scoped credential"
    );
    fixture.identity(Identity::Dashboard);
    let dashboard = attach(
        fixture,
        &endpoints,
        Identity::Dashboard,
        &["node/status"],
        START,
    );
    fixture.identity(Identity::Cli);

    for endpoint in [Unix, Tcp] {
        const TICKET: &str = "/v1/auth/ticket";
        const FOREIGN: &str = r#"{"origin":"http://127.0.0.1:1"}"#;
        let origin = json!({"origin":format!("http://{}", endpoints.tcp)}).to_string();
        for (bearer, body) in [
            (handle(&cli), FOREIGN),
            (handle(&cli), origin.as_str()),
            (handle(&dashboard), FOREIGN),
        ] {
            assert_reply(
                &endpoints.post(endpoint, TICKET, bearer, body, 403),
                &error("permission-denied"),
            );
        }
        let issued = endpoints.post(endpoint, TICKET, handle(&dashboard), &origin, 200);
        assert_eq!(issued["ok"], true);
        assert_eq!(issued["data"]["expires_ms"], (START + 1000).to_string());
        let ticket = text(&issued["data"]["ticket"]);
        assert!(
            ticket.len() == 43
                && ticket.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')
                })
        );
        // A bearer request cannot use the browser exchange on either build.
        assert_reply(
            &endpoints.post(
                endpoint,
                "/v1/auth/exchange",
                handle(&cli),
                r#"{"ticket":"fixture"}"#,
                409,
            ),
            &error("unsupported"),
        );
        let other_id = json!({"id":mcp["id"]}).to_string();
        assert_reply(
            &endpoints.post(endpoint, REVOKE, handle(&cli), &other_id, 403),
            &error("permission-denied"),
        );
        assert_reply(
            &endpoints.post(endpoint, ATTACH, handle(&cli), &cli_request, 401),
            &error("unauthenticated"),
        );
        let rows = array(&document["data"]["registries"]["http"]["operations"]);
        for row in rows.iter().filter(|row| row["role"] == "H") {
            let path = text(&row["spelling"]);
            assert_reply(
                &endpoints.post(endpoint, path, handle(&cli), "{}", 403),
                &error("human-action-required"),
            );
        }
        assert_reply(
            &endpoints.post(endpoint, "/v1/wallet/sign", handle(&cli), "{}", 404),
            &error("not-found"),
        );
        assert_reply(
            &endpoints.post(endpoint, STOP, handle(&cli), r#"{"extra":true}"#, 400),
            &error("invalid-argument"),
        );
    }
    if array(&document["data"]["registries"]["http"]["operations"])
        .iter()
        .any(|row| row["name"] == "node/status" && row["handler_registered"] == false)
    {
        assert_reply(
            &endpoints.post(Unix, "/v1/node/status", handle(&cli), "{}", 404),
            &error("not-found"),
        );
    }
    assert_reply(
        &fixture.cli_json(&["node", "status"], 3),
        &error("permission-denied"),
    );
    fixture.grants(&["node/status", OP], &[]);
    fixture.identity(Identity::Mcp);
    let mut stdio = fixture.mcp();
    mcp_error(&stdio.call("nacre_serve_stop", "{}"), "permission-denied");
    stdio.close();
    fixture.identity(Identity::Cli);
    // Removing host approval invalidates an already attached principal.
    assert_reply(
        &endpoints.post(Tcp, STOP, handle(&mcp), "{}", 403),
        &error("permission-denied"),
    );
    fixture.grants(&["node/status", OP], &[OP]);
    let limited = attach(fixture, &endpoints, Identity::Cli, &["node/status"], START);
    for endpoint in [Unix, Tcp] {
        assert_reply(
            &endpoints.post(endpoint, STOP, handle(&limited), "{}", 403),
            &error("permission-denied"),
        );
    }
    let revoke = json!({"id":cli["id"]}).to_string();
    assert_reply(
        &endpoints.post(Unix, REVOKE, handle(&cli), &revoke, 200),
        &ack,
    );
    assert_reply(
        &endpoints.post(Tcp, STOP, handle(&cli), "{}", 401),
        &error("unauthenticated"),
    );
    let now = fixture.advance(1000);
    assert_eq!(now, START + 1000);
    assert_reply(
        &endpoints.post(Unix, STOP, handle(&limited), "{}", 401),
        &error("unauthenticated"),
    );
    assert!(fixture.packets().is_empty());

    let saved = attach(fixture, &endpoints, Identity::Cli, &[OP], now);
    fixture.stop();
    assert_reply(
        &fixture.cli_json(&["serve", "stop"], 2),
        &error("unavailable"),
    );
    let endpoints = fixture
        .start()
        .expect("previously bound fixture must restart");
    assert!(
        fixture.bootstrap() != bootstrap,
        "restart reused the bootstrap credential"
    );
    assert_reply(
        &endpoints.post(Tcp, STOP, handle(&saved), "{}", 401),
        &error("unauthenticated"),
    );

    let before = fixture.head();
    let selected = fixture.select(Stage::Retry, 18);
    assert_ne!(selected, before);
    let cli = attach(fixture, &endpoints, Identity::Cli, &[OP], START);
    assert_reply(&endpoints.post(Unix, STOP, handle(&cli), "{}", 200), &ack);
    assert_reply(&fixture.cli_json(&["serve", "stop"], 0), &ack);

    // The local reviewer issues decisions against the system clock.
    let now = fixture.sync_clock();
    fixture.identity(Identity::Mcp);
    let mcp = attach(fixture, &endpoints, Identity::Mcp, &[OP], now);
    assert_reply(
        &endpoints.post(Tcp, STOP, handle(&mcp), "{}", 403),
        &error("human-action-required"),
    );
    let mut stdio = fixture.mcp();
    for _ in 0..2 {
        let result = fixture.reviewed_tool(&mut stdio, OP, "{}").unwrap();
        assert_reply(&result["structuredContent"], &ack);
        assert_ne!(result["isError"], true);
    }
    stdio.close();

    fixture.stop();
    let packet = json!({
        "device":"nacre-nt1-fake-device","operation":OP,"network":selected.network,
        "fork":selected.fork,"height":selected.height,"block":super::fixture::hash_text(selected.block_id),
    });
    assert_eq!(fixture.packets(), vec![packet; 4]);
    assert_eq!(
        fixture.usage(),
        json!([
            {"requests":2,"zero_debit":true},
            {"requests":2,"zero_debit":true}
        ])
    );
    Outcome::Passed
}
