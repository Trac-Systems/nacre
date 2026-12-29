//! Dashboard read fields through both daemon listeners, CLI JSON and MCP.

use nacre_codec::BoundedBytes;
use nacre_crypto::HybridSecretKey;
use nacre_replay::Stage;
use serde_json::{Value, json};

use super::{
    Clients, Fixture, binaries,
    checked_archive::{bundle, publish},
    clients::Transport::{Tcp, Unix},
    error,
    fixture::{atomic_write, copy_tokenizer, hash_text, write_node_definition},
    foreground::{point, start},
    support::eventually,
    tab_12100::{accepted, advance, hash, open, start_market, submit, tab_action},
};

const SESSION: &str = "wallet/session-status";
const HISTORY: &str = "wallet/history";
const STATUS: &str = "node/status";
const MINING: &str = "work/mining-status";
const PROGRESS: &str = "jobs/status";
const PULL: &str = "model/pull";
const UPDATE: &str = "model/update";

fn unsigned(value: &Value) -> u64 {
    value.as_str().unwrap().parse().unwrap()
}

/// The HTTP, CLI and MCP handles can have different expiries and usage.
/// Compare each principal's wallet state and check its own grant separately.
fn sessions(clients: &mut Clients<'_, '_>, account: &Value, key_id: u32) -> Vec<Value> {
    let selector = json!({"account":account,"key_id":key_id});
    let input = json!({"session":selector});
    let args = ["--session", &selector.to_string()];
    let replies = [
        clients.http(SESSION, &input, 200),
        clients.cli(SESSION, &args, 0),
        clients.agent(SESSION, &input),
    ];
    replies
        .into_iter()
        .map(|reply| {
            assert_eq!(reply["ok"], true, "{reply}");
            assert_eq!(
                reply["data"]["approved_sessions"],
                json!([
                    {"account":account,"key_id":0}, {"account":account,"key_id":1}
                ])
            );
            assert!(unsigned(&reply["data"]["grant"]["expires_ms"]) > 0);
            assert!(
                reply["data"]["grant"]["operations"]
                    .as_array()
                    .unwrap()
                    .contains(&json!(SESSION))
            );
            reply["data"]["session"].clone()
        })
        .collect()
}

fn own_budget(rows: &[Value], funded: u64) {
    for row in rows {
        assert_eq!(row["active"], true);
        assert_eq!(row["period_blocks"], 144);
        assert_eq!(row["budget_expiry"], "10000");
        assert_eq!(row["fee_cap"], "100000000");
        assert_eq!(row["spend_cap"], "100000000");
        assert_eq!(row["requests"], 40);
        let asset = &row["assets"][0];
        assert_eq!(asset["asset"], hash_text([0; 32]));
        assert_eq!(asset["period_limit"], "50000000");
        assert!(asset["grant_limit"].is_null());
        assert!(asset["grant_remaining"].is_null());
        if funded == 0 {
            assert_eq!(asset["period_remaining"], "50000000");
            assert_eq!(row["fee_remaining"], "100000000");
            assert_eq!(row["spend_remaining"], "100000000");
            assert_eq!(row["requests_remaining"], 40);
        } else {
            assert!(unsigned(&asset["period_remaining"]) < 50_000_000 - funded);
        }
        assert_eq!(asset, &rows[0]["assets"][0]);
        assert_eq!(
            row["assets"][1],
            json!({
                "asset":hash_text([0x88;32]), "period_limit":"25000", "period_remaining":"25000",
                "grant_limit":"12345", "grant_remaining":"12345",
            })
        );
    }
}

fn own_lanes(rows: &[Value], key_id: u32, next: u64) {
    let mut lanes = vec!["0".to_owned(); 16];
    lanes[0] = if key_id == 0 { "1" } else { "3" }.to_owned();
    lanes[1] = next.to_string();
    for row in rows {
        assert_eq!(row["key_id"], key_id);
        assert_eq!(row["session_key_next_id"], key_id + 1);
        assert_eq!(row["lane"], 1);
        assert_eq!(row["lanes"], json!(lanes));
    }
}

fn own_authority(rows: &[Value], provider: &Value) {
    for row in rows {
        assert_eq!(
            row["actions"],
            ((1u64 << 36) | (1 << 37) | (1 << 39)).to_string()
        );
        assert_eq!(row["chain_expiry"], "10000");
        assert_eq!(row["recipients"], json!([provider]));
    }
}

#[test]
fn wallet_session_and_tab_history() {
    let fixture = Fixture::new(binaries());
    let scope = &[
        "chain/head",
        HISTORY,
        SESSION,
        "wallet/tab-open",
        "wallet/tab-top-up",
    ];
    let (mut node, endpoints, ready) = start_market(&fixture, scope);
    let mut clients = Clients::new(&fixture, endpoints, scope);
    let account = &ready["client"];
    let provider = &ready["provider"];
    let rows = sessions(&mut clients, account, 0);
    own_budget(&rows, 0);
    own_lanes(&rows, 0, 0);
    own_authority(&rows, provider);

    let foreign = json!({"account":provider,"key_id":0});
    let foreign_input = json!({"session":foreign});
    let denied = error("permission-denied");
    for transport in [Unix, Tcp] {
        assert_eq!(
            clients.endpoints.post(
                transport,
                "/v1/wallet/session-status",
                &clients.allowed,
                &foreign_input.to_string(),
                403
            ),
            denied
        );
    }
    assert_eq!(
        clients.cli(SESSION, &["--session", &foreign.to_string()], 3),
        denied
    );
    // The review of a foreign session read refuses it as the read would.
    assert_eq!(
        clients.agent(SESSION, &foreign_input)["error"]["code"],
        "permission-denied"
    );

    let key = BoundedBytes::new(
        HybridSecretKey::from_seeds(&[13; 32], &[14; 32])
            .unwrap()
            .public_key()
            .unwrap()
            .to_nbe(),
    )
    .unwrap();
    let initial = submit(&ready["at"], account, 0, 0);
    let funding = open(hash(provider), 5_000_000, &key);
    let opened = accepted(&mut clients, "wallet/tab-open", &initial, &funding);
    let tab = nacre_state::object_id(&opened, 0, 0, 12);
    let at = advance(&mut node, "land", 5);
    let rows = sessions(&mut clients, account, 0);
    own_budget(&rows, 5_000_000);
    own_lanes(&rows, 0, 1);
    assert!(
        rows[..2]
            .iter()
            .all(|row| row["requests_remaining"].as_u64().unwrap() < 40)
    );

    let top_up = tab_action(37, tab, Some(1_000_000));
    let funded = accepted(
        &mut clients,
        "wallet/tab-top-up",
        &submit(&at, account, 1, 0),
        &top_up,
    );
    advance(&mut node, "land", 6);
    let history_args = ["--account", account.as_str().unwrap()];
    let history_input = json!({"account":account});
    let history = clients.same(HISTORY, &history_args, history_input.clone());
    let history = history["data"]["items"].as_array().unwrap();
    for (transaction, kind, amount) in [
        (opened, "tab-open", "5000000"),
        (funded, "tab-top-up", "1000000"),
    ] {
        let id = hash_text(transaction);
        let row = history
            .iter()
            .find(|row| row["id"] == id && row["kind"] == kind)
            .unwrap();
        assert_eq!(row["tab_deposit"], amount);
        assert_eq!(row["amount"], amount);
        assert!(
            history
                .iter()
                .any(|row| row["id"] == id && row["kind"] == "fee" && row["tab_deposit"].is_null())
        );
        if kind == "tab-open" {
            assert!(history.iter().any(|row| row["id"] == id
                && row["kind"] == "deposit"
                && row["tab_deposit"].is_null()));
        }
    }
    advance(&mut node, "rotate", 9);
    for row in sessions(&mut clients, account, 0) {
        assert_eq!(row["active"], false);
        assert_eq!(row["fee_remaining"], "0");
        assert_eq!(row["spend_remaining"], "0");
        assert_eq!(row["requests_remaining"], 0);
        assert_eq!(row["assets"][0]["period_remaining"], "0");
        assert_eq!(row["assets"][1]["grant_remaining"], "0");
    }
    let rows = sessions(&mut clients, account, 1);
    own_budget(&rows, 0);
    own_lanes(&rows, 1, 2);
    own_authority(&rows, provider);
    let selector = json!({"account":account,"key_id":0});
    clients.refused(&[
        (
            SESSION,
            &["--session", &selector.to_string()],
            json!({"session":selector}),
        ),
        (HISTORY, &history_args, history_input),
    ]);
    clients.mcp.close();
    node.stop();
}

fn status_sample(mut reply: Value) -> Value {
    assert_eq!(reply["ok"], true, "{reply}");
    let resources = reply["data"]
        .as_object_mut()
        .unwrap()
        .remove("resources")
        .unwrap();
    assert!(unsigned(&resources["resident_bytes"]) > 0);
    assert!(unsigned(&resources["disk_used_bytes"]) > 0);
    if !resources["graphics_bytes"].is_null() {
        unsigned(&resources["graphics_bytes"]);
    }
    reply
}

#[test]
fn node_model_resources_profiles_job_and_mining_reads() {
    let fixture = Fixture::new(binaries());
    let data = fixture.data();
    let genesis = write_node_definition(&data);
    copy_tokenizer(&data);
    let at = publish(&data, &bundle(&genesis), Stage::MainOne, 1..=1);
    let scope = &["chain/head", PROGRESS, PULL, UPDATE, STATUS, MINING];
    fixture.grants(scope, scope);
    // Agents read node and mining status unattended, as an agent that
    // keeps a miner in care does.
    fixture.agent_reads(&[STATUS, MINING]);
    // The person's model list, read once at start. Node status names the
    // models the contributor agent may use, in the order of the file.
    let models = json!({
        "version": 1,
        "endpoint": "https://models.example/v1/chat/completions",
        "models": [
            {"id": "example-model-a", "roles": ["interactive", "contributor"]},
            {"id": "example-teacher", "roles": ["teacher"]},
            {"id": "example-model-b", "roles": ["contributor"], "max_in_flight": 2},
        ],
    });
    let models_file = fixture.config().join("models.json");
    atomic_write(&models_file, &serde_json::to_vec(&models).unwrap()).unwrap();
    let Some((_node, endpoints)) = start(&fixture, at) else {
        return;
    };
    let mut clients = Clients::new(&fixture, endpoints, scope);
    let status_path = "/v1/node/status";
    eventually("follow job waits for a peer", || {
        let reply = clients.http(STATUS, &json!({}), 200);
        (reply["data"]["follow_reason"] == "waiting-for-peer").then_some(())
    });
    {
        let mut status = || {
            let unix = status_sample(clients.endpoints.post(
                Unix,
                status_path,
                &clients.allowed,
                "{}",
                200,
            ));
            assert_eq!(
                status_sample(clients.endpoints.post(
                    Tcp,
                    status_path,
                    &clients.allowed,
                    "{}",
                    200
                )),
                unix
            );
            for transport in [Unix, Tcp] {
                assert_eq!(
                    clients
                        .endpoints
                        .post(transport, status_path, &clients.denied, "{}", 403),
                    error("permission-denied")
                );
            }
            assert_eq!(status_sample(clients.cli(STATUS, &[], 0)), unix);
            assert_eq!(status_sample(clients.tool(STATUS, &json!({}))), unix);
            unix["data"].clone()
        };
        let initial = status();
        assert_eq!(initial["following"], false);
        assert_eq!(initial["follow_reason"], "waiting-for-peer");
        assert!(initial["installed_model"].is_null());
        assert!(initial["installed_at"].is_null());
        let listed = json!(["example-model-a", "example-model-b"]);
        assert_eq!(initial["training_profiles"], listed);
        // A changed list takes effect only at the next start.
        atomic_write(&models_file, b"{}").unwrap();
        assert_eq!(status()["training_profiles"], listed);
    }

    let source = json!({"source":{"head":true}});
    let cli = clients.cli(PULL, &["--source", "head"], 0);
    let job = cli["data"]["job_id"].as_str().unwrap();
    let expected = clients.http_status(job);
    assert_eq!(expected["data"]["operation"], PULL);
    assert_eq!(expected["data"]["state"], "complete", "{expected}");
    assert_eq!(clients.cli_status(job), expected);
    for id in clients.http_jobs(PULL, &source) {
        let status = clients.http_status(&id);
        assert_eq!(status["data"]["state"], "complete", "{status}");
        assert_eq!(status["data"]["result"], expected["data"]["result"]);
    }

    assert_eq!(
        clients.agent(PROGRESS, &json!({"job_id": job}))["error"]["code"],
        "not-found"
    );
    let mcp = clients.agent(PULL, &source);
    let id = mcp["data"]["job_id"]
        .as_str()
        .unwrap_or_else(|| panic!("{mcp}"));
    assert_ne!(id, job);
    let status = clients.mcp_status(id);
    assert_eq!(status["data"]["operation"], PULL);
    assert_eq!(status["data"]["state"], "complete", "{status}");
    assert_eq!(status["data"]["result"], expected["data"]["result"]);
    let pulled = status_sample(clients.cli(STATUS, &[], 0));
    assert!(pulled["data"]["installed_at"].is_null());

    let update = clients.cli(UPDATE, &["--to", "head"], 0);
    let update_id = update["data"]["job_id"].as_str().unwrap();
    let activated = clients.http_status(update_id);
    assert_eq!(activated["data"]["state"], "complete", "{activated}");
    assert_eq!(activated["data"]["operation"], UPDATE);
    let installed = status_sample(clients.cli(STATUS, &[], 0));
    assert_eq!(
        installed["data"]["installed_at"],
        point(at.network, at.height, at.block_id)
    );
    assert_eq!(
        installed["data"]["installed_model"].as_str().unwrap().len(),
        64
    );
    for transport in [Unix, Tcp] {
        let other = status_sample(clients.endpoints.post(
            transport,
            status_path,
            &clients.allowed,
            "{}",
            200,
        ));
        assert_eq!(other, installed);
    }
    assert_eq!(status_sample(clients.tool(STATUS, &json!({}))), installed);

    let payout = hash_text([0x73; 32]);
    let mining_args = ["--payout", &payout];
    let mining_input = json!({"payout":payout});
    let mining = clients.same(MINING, &mining_args, mining_input.clone());
    assert!(mining["data"]["hash_rate"].is_null());
    assert_eq!(mining["data"]["blocks_won"], "0");
    assert_eq!(mining["data"]["stale_work"], "0");
    clients.refused(&[
        (STATUS, &[], json!({})),
        (PROGRESS, &["--job-id", job], json!({"job_id":job})),
        (MINING, &mining_args, mining_input),
    ]);
    clients.mcp.close();
}

#[test]
fn miner_records_won_blocks_on_its_checked_head() {
    use super::{
        fixture::copy_node_catalog,
        keyless::{PAYOUT, Shipping},
    };

    let host = Shipping::new();
    let genesis = write_node_definition(&host.data);
    copy_node_catalog(&host.data);
    copy_tokenizer(&host.data);
    host.grant_operations(
        genesis.network.id(),
        &["chain/head", STATUS, "node/stop", MINING],
    );
    host.configure(PAYOUT, None);
    let (mut miner, initial) = host.start();
    assert_eq!(initial["ok"], true, "{initial}");
    assert_eq!(initial["data"]["blocks_won"], "0");
    assert_eq!(initial["data"]["stale_work"], "0");
    host.wait_for(1, &mut miner);
    let status = host.mining_status();
    assert!(unsigned(&status["blocks_won"]) >= 1);
    unsigned(&status["stale_work"]);
    if !status["hash_rate"].is_null() {
        unsigned(&status["hash_rate"]);
    }
    let output = host.stop(miner);
    assert!(output.status.success(), "{output:?}");

    // Every block of this chain paid this account. The next run reports them
    // all before it finds its first one.
    let (mut miner, restarted) = host.start();
    assert_eq!(restarted["ok"], true, "{restarted}");
    let restarted = &restarted["data"];
    assert_eq!(restarted["blocks_won"], restarted["at"]["height"]);
    assert!(unsigned(&restarted["blocks_won"]) >= unsigned(&status["blocks_won"]));
    assert_eq!(restarted["stale_work"], "0");
    // The report can come before the local API answers a stop.
    host.wait_for(1, &mut miner);
    let output = host.stop(miner);
    assert!(output.status.success(), "{output:?}");
}
