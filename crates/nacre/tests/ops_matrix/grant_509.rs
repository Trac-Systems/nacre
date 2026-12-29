//! Host template history and checked grant reads through all local clients.

use std::{
    io::BufRead,
    process::Stdio,
    sync::Arc,
    time::{Duration, Instant},
};

use nacre_order::node::{Check, Coordinator, Select};
use serde_json::{Value, json};

use super::{
    Clients, Fixture, binaries, checked_payments as grants,
    clients::{Endpoints, Transport::Unix},
    daemon_process::STARTUP_WAIT,
    fixture::{atomic_write, copy_node_catalog, copy_tokenizer, hash_text, write_node_definition},
    foreground::start_finalized,
    keyless::Directory,
};

const STATUS: &str = "work/mining-status";
const EXPOSURE: &str = "work/mining-exposure";
const TEMPLATES: &str = "work/mining-templates";
const SCOPE: &[&str] = &["chain/head", "node/stop", EXPOSURE, STATUS, TEMPLATES];

/// `Clients::same` for a read outside the unattended read allowlist. HTTP and
/// the CLI answer the CLI principal directly. The MCP principal is refused
/// until the person approves exactly this request on the host's private
/// terminal, then gets the same envelope once (spec 16, Admission and launch).
fn same_approved(
    fixture: &Fixture<'_>,
    clients: &mut Clients<'_, '_>,
    operation: &str,
    args: &[&str],
    input: Value,
) -> Value {
    use super::matrix::stable;

    let http = clients.http(operation, &input, 200);
    assert_eq!(http["ok"], true, "{operation}: {http}");
    assert_eq!(
        stable(&clients.cli(operation, args, 0)),
        stable(&http),
        "CLI {operation}"
    );
    assert_eq!(
        clients.tool_without_approval(operation, &input)["error"]["code"],
        "human-action-required",
        "MCP {operation} without a decision"
    );
    let body = input.to_string();
    let reference = fixture
        .review(operation, &body, "mcp")
        .unwrap_or_else(|refusal| panic!("review {operation}: {refusal}"));
    let tool = format!("nacre_{}", operation.replace(['/', '-'], "_"));
    let mcp = clients.mcp.call_decided(&tool, &body, &reference);
    assert_eq!(
        stable(&mcp["structuredContent"]),
        stable(&http),
        "MCP {operation}"
    );
    let replay = clients.mcp.call_decided(&tool, &body, &reference);
    assert_eq!(
        replay["structuredContent"]["error"]["code"], "stale-reference",
        "MCP {operation} replay"
    );
    http
}

#[test]
fn grant_509() {
    let fixture = Fixture::new(binaries());
    let data = fixture.data();
    write_node_definition(&data);
    copy_tokenizer(&data);
    copy_node_catalog(&data);
    let (bundle, table) = grants::short_definition_with(&data, &[(8, "state_deposit_per_byte", 1)]);
    let open = || {
        Coordinator::open(
            &data,
            &bundle,
            &table,
            Arc::new(nacre_text::Tokenizer::load(data.join("tokenizer")).unwrap()),
            Directory(data.join("objects")),
            vec![],
            Check::Sample,
        )
        .unwrap()
    };
    let mut node = open();
    // Mature enough BlockPay to cover even the full fee reserve of each
    // grant action in the close-and-reopen sequence.
    let grants = grants::seed_at(&mut node, 76, 0);
    let close = grants.tip.height - 1;
    drop(node);
    let payout = hash_text(grants.payout);
    let configured = hash_text(*grants.ids.last().unwrap());
    atomic_write(
        &fixture.config().join("mining.json"),
        json!({"version":1,"payout":payout,"grant":configured,"isolated":true})
            .to_string()
            .as_bytes(),
    )
    .unwrap();
    fixture.grants(SCOPE, SCOPE);

    // Start the shipping miner with the grant but without a key or wallet.
    // Stop after it stages a keyless block and saves the observed job.
    let child = fixture
        .cli_command()
        .args([
            "--json",
            "mining",
            "run",
            "--payout",
            &payout,
            "--grant",
            &configured,
            "--data",
        ])
        .arg(&data)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    struct Kill(std::process::Child);
    impl Drop for Kill {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let mut child = Kill(child);
    let mut stdout = std::io::BufReader::new(child.0.stdout.take().unwrap());
    let mut line = String::new();
    stdout.read_line(&mut line).unwrap();
    let startup: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(startup["ok"], true, "{startup}");
    assert_eq!(startup["data"]["configured"], configured);
    assert_eq!(startup["data"]["warning"], "unavailable");
    assert_eq!(startup["data"]["usable_bond"], "0");
    assert!(startup["data"]["authority"]["key_fingerprint"].is_string());
    assert!(startup["data"]["authority"]["setup_fee"].is_string());
    assert_eq!(startup["data"]["remaining_risk"], "2000000");

    let port = std::fs::read_to_string(data.join("api.port"))
        .unwrap()
        .parse()
        .unwrap();
    let endpoints = Endpoints {
        tcp: std::net::SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, port),
        unix: Endpoints::private_path(&data),
    };
    let mut attach = fixture.attach_body(super::clients::Identity::Cli, SCOPE);
    attach["seconds"] = json!(600);
    let handle = endpoints.post(
        Unix,
        "/v1/auth/attach",
        &fixture.bootstrap(),
        &attach.to_string(),
        200,
    );
    let handle = handle["data"]["handle"].as_str().unwrap();
    let input = json!({"payout":payout});
    let deadline = Instant::now() + STARTUP_WAIT - Duration::from_secs(30);
    loop {
        let reply = endpoints.post(
            Unix,
            "/v1/work/mining-templates",
            handle,
            &input.to_string(),
            200,
        );
        let rows = reply["data"]["items"].as_array().unwrap();
        if rows.iter().any(|row| row["state"] == "selected") {
            break;
        }
        assert!(Instant::now() < deadline, "no mined template: {reply}");
        std::thread::sleep(Duration::from_millis(100));
    }
    let stopped = endpoints.post(Unix, "/v1/node/stop", handle, "{}", 200);
    assert_eq!(stopped, json!({"ok":true,"data":{"accepted":true}}));
    assert!(child.0.wait().unwrap().success());

    // Replace the grant close and all local jobs above it.
    let mut node = open();
    let end = node.read(Select::Head).unwrap().at();
    assert!(node.checkpoint().0 < close);
    let mut rival = grants.common;
    for _ in close - 1..=end.height {
        rival = node.stage_fixture_payment(rival, [0x73; 32]).unwrap();
    }
    node.follow([]).unwrap();
    let head = node.read(Select::Head).unwrap().at();
    assert_eq!(head.block_id, rival);
    let finalized = node.checkpoint().0;
    drop(node);

    let (daemon, endpoints) = start_finalized(&fixture, head, finalized).unwrap();
    let mut clients = Clients::new(&fixture, endpoints, SCOPE);
    let args = ["--payout", &payout];
    let status = same_approved(&fixture, &mut clients, STATUS, &args, input.clone());
    assert_eq!(status["data"]["active"], false);
    let restored = hash_text(grants.ids[0]);
    assert_eq!(status["data"]["configured"], configured);
    assert_eq!(status["data"]["grant"], restored);
    assert_eq!(status["data"]["warning"], "wrong-grant");
    let templates = same_approved(&fixture, &mut clients, TEMPLATES, &args, input.clone());
    let rows = templates["data"]["items"].as_array().unwrap();
    let reversed = rows.iter().find(|row| row["state"] == "reversed").unwrap();
    assert_eq!(reversed["mode"], "rowless");
    assert_eq!(reversed["block_pay"], "100000");
    assert_eq!(reversed["producer_award"], "100000");
    assert_eq!(reversed["forfeited_producer_award"], "100000");
    for amount in ["gross", "cut", "authors", "tips", "required", "bond"] {
        assert_eq!(reversed[amount], "0", "{amount}");
    }
    let at = &status["data"]["at"];
    let exposure_args = [
        "--payout",
        &payout,
        "--at",
        &at.to_string(),
        "--limit",
        "100",
    ];
    let exposure_input = json!({"payout":payout,"source":{"at":at},"limit":100});
    let exposure = same_approved(
        &fixture,
        &mut clients,
        EXPOSURE,
        &exposure_args,
        exposure_input.clone(),
    );
    let rows = exposure["data"]["items"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["grant"], restored);
    assert!(rows[0]["closed"].is_null());
    clients.refused(&[
        (STATUS, &args, input.clone()),
        (TEMPLATES, &args, input),
        (EXPOSURE, &exposure_args, exposure_input),
    ]);
    clients.mcp.close();
    drop(daemon);
    println!("Daemon, CLI and stdio agree on restored exposure and reversed template awards.");
}
