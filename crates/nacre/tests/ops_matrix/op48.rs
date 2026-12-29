//! One grant on the foreground daemon: the human-only tag 42 setup and
//! tag 43 revoke or close return human-action-required on both daemon
//! listeners and through MCP, and from the CLI without a foreground private
//! terminal, before any effect. A mismatched action tag is an invalid
//! argument through MCP and the CLI. The daemon answers its human-only
//! guard first. Only the human CLI on the host's own terminal
//! reviews, signs and binds a grant. Mining status agrees across clients.

use std::os::unix::process::CommandExt;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nacre_replay::Stage;
use serde_json::{Value, json};

use super::{
    Clients, binaries,
    checked_archive::{bundle, publish},
    clients::Fixture,
    clients::Transport::{Tcp, Unix},
    fixture::{copy_tokenizer, write_node_definition},
    foreground::start,
};

// Grant scopes list operations in strictly ascending order.
const SCOPE: &[&str] = &[
    "wallet/mining-close",
    "wallet/mining-grant",
    "work/mining-status",
];
const CLI_GRANT: &[&str] = &[
    "chain/head",
    "wallet/mining-close",
    "wallet/mining-grant",
    "work/mining-status",
];

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Run one CLI request in its own process group, so no foreground private
/// terminal is available even when the test runs from a shell.
fn detached_cli(fixture: &Fixture<'_>, operation: &str, args: &[&str]) -> (i32, Value) {
    let (group, method) = operation.split_once('/').unwrap();
    let output = fixture
        .cli_command()
        .args(["--json", "--data"])
        .arg(fixture.data())
        .args([group, method])
        .args(args)
        .process_group(0)
        .output()
        .unwrap();
    assert!(output.stderr.is_empty(), "{output:?}");
    (
        output.status.code().unwrap(),
        serde_json::from_slice(&output.stdout).unwrap(),
    )
}

#[test]
fn one_grant_surfaces() {
    let fixture = Fixture::new(binaries());
    let data = fixture.data();
    let genesis = write_node_definition(&data);
    copy_tokenizer(&data);
    let head = publish(&data, &bundle(&genesis), Stage::MainOne, 1..=2);
    fixture.grants(CLI_GRANT, SCOPE);
    let Some((_node, endpoints)) = start(&fixture, head) else {
        assert_eq!(
            std::env::var("NACRE_TEST_ALLOW_BIND_SKIP").as_deref(),
            Ok("1")
        );
        return;
    };
    let mut clients = Clients::new(&fixture, endpoints, SCOPE);
    let payout = "a".repeat(64);
    let submit = json!({
        "at": {
            "network": head.network,
            "fork": head.fork,
            "height": head.height.to_string(),
            "block_id": hex(&head.block_id),
        },
        "sender": payout, "lane": 0, "nonce": "0", "max_base_fee": "1", "tip": "0",
        "unit_limit": "500000", "valid_until": (head.height + 1).to_string(),
        "sponsor": null, "payer_proof": null, "memo": "",
        "budget": {"account": payout, "key_id": 0, "fee_cap": "0", "spend_cap": "0",
                   "expiry": "0", "requests": 1}
    });
    let mut setup = vec![42];
    setup.extend([0; 1985]);
    setup.extend(1_000_000u128.to_le_bytes());
    let mut close = vec![43];
    close.extend([7; 32]);

    for (operation, action, other) in [
        ("wallet/mining-grant", &setup, &close),
        ("wallet/mining-close", &close, &setup),
    ] {
        let wire = URL_SAFE_NO_PAD.encode(action);
        let input = json!({"submit": submit, "action": wire});
        // The human-only guard precedes the scope check, so both handles on
        // both listeners get the same refusal and nothing runs.
        let path = format!("/v1/{operation}");
        let mut replies = Vec::new();
        for handle in [&clients.allowed, &clients.denied] {
            for transport in [Unix, Tcp] {
                replies.push(clients.endpoints.post(
                    transport,
                    &path,
                    handle,
                    &input.to_string(),
                    403,
                ));
            }
        }
        assert!(
            replies.iter().all(|reply| reply == &replies[0]),
            "{replies:?}"
        );
        assert_eq!(
            replies[0]["error"]["code"], "human-action-required",
            "{operation}: {}",
            replies[0]
        );
        let tool = clients.tool(operation, &input);
        assert_eq!(
            tool["error"]["code"], "human-action-required",
            "MCP {operation}: {tool}"
        );
        let submit_text = submit.to_string();
        let (exit, cli) = detached_cli(
            &fixture,
            operation,
            &["--submit", &submit_text, "--action", &wire],
        );
        assert_eq!(exit, 3, "CLI {operation}: {cli}");
        assert_eq!(cli["error"]["code"], "human-action-required", "{cli}");

        // Another row's tag: the daemon's human-only guard still answers
        // first, while MCP and the CLI reject the argument. Nothing runs.
        let wrong = URL_SAFE_NO_PAD.encode(other);
        let input = json!({"submit": submit, "action": wrong});
        for transport in [Unix, Tcp] {
            let reply =
                clients
                    .endpoints
                    .post(transport, &path, &clients.allowed, &input.to_string(), 403);
            assert_eq!(reply, replies[0], "{operation} with another tag");
        }
        assert_eq!(
            clients.tool(operation, &input)["error"]["code"],
            "invalid-argument"
        );
        let (exit, cli) = detached_cli(
            &fixture,
            operation,
            &["--submit", &submit_text, "--action", &wrong],
        );
        assert_eq!(
            (exit, &cli["error"]["code"]),
            (1, &json!("invalid-argument"))
        );
    }

    // No signed bytes, enrolment record or configured grant were written.
    let host = data.join("mining-host");
    let written: Vec<_> = std::fs::read_dir(&host)
        .map(|entries| {
            entries
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .collect()
        })
        .unwrap_or_default();
    assert!(
        written
            .iter()
            .all(|name| !name.starts_with("grant-tx-") && name != "enrolled-v1.json"),
        "{written:?}"
    );

    // Grant status is the same checked read on every client.
    let status = clients.same("work/mining-status", &[&payout], json!({"payout": payout}));
    assert_eq!(status["data"]["grant"], Value::Null);
    assert_eq!(status["data"]["usable_bond"], "0");
    assert_eq!(status["data"]["mode"], "idle");
}
