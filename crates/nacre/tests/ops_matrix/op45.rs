//! Closed profiles: VM actions, relay modes 1 and 2 and the
//! service paths that need the disabled private profile return unsupported
//! before any effect, also inside a batch and in imported transaction bytes.
//! An approved principal sees unsupported. A principal outside the scope is
//! denied first. Generic human guards stay human-action-required.

use std::{fs, os::unix::fs::DirBuilderExt, path::Path};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nacre_codec::{Encode, Hash, HashContext, VarU64, h};
use nacre_ledger::{AuthorityPolicy, Signer, TxParticipant, TxSender};
use nacre_replay::Stage;
use nacre_rules::ParameterTable;
use serde_json::{Value, json};

use super::{
    binaries,
    checked_archive::{bundle, publish},
    clients::{Fixture, Transport},
    fixture::{atomic_write, copy_tokenizer, hash_text, write_node_definition},
    foreground::{point, start},
    matrix::Clients,
};

use super::action_wire;

const ABSENT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
/// The approved scope of both principals, in the ascending order grants need.
const SCOPE: &[&str] = &[
    "jobs/import",
    "jobs/list",
    "jobs/status",
    "node/relay-set",
    "serve/check-external",
    "serve/dispute",
    "serve/paid-check",
    "serve/provider-register",
    "serve/request",
    "serve/set-price",
    "serve/start",
    "wallet/actions",
    "wallet/contract-call",
    "wallet/contract-deploy",
    "wallet/estimate-fee",
];
const ACCOUNT: Hash = [0x42; 32];
const VM_TX: &str = "vm-tx";

fn reference(kind: &str) -> Value {
    json!({"type":kind,"id":ABSENT,"bytes":"1"})
}

fn budget() -> Value {
    json!({"account":hash_text(ACCOUNT),"key_id":0,"fee_cap":"0","spend_cap":"0",
           "expiry":"25","requests":1})
}

fn submit(at: &Value) -> Value {
    json!({"at":at,"sender":hash_text(ACCOUNT),"lane":0,"nonce":"0","max_base_fee":"1",
           "tip":"0","unit_limit":"500000","valid_until":"25","sponsor":null,
           "payer_proof":null,"memo":"","budget":budget()})
}

fn batch(at: &Value, tags: &[u8]) -> Value {
    let actions: Vec<_> = tags.iter().map(|&tag| action_wire::action(tag)).collect();
    json!({"submit":submit(at),"actions":actions})
}

/// Requests every client must refuse as unsupported for an approved
/// principal: each closed row and each batch with a VM action.
fn closed(at: &Value) -> Vec<(&'static str, Value)> {
    let price = json!({"price_in":"0","price_out":"0"});
    vec![
        (
            "wallet/contract-call",
            json!({"submit":submit(at),"action":action_wire::action(41)}),
        ),
        ("wallet/actions", batch(at, &[0, 41])),
        ("wallet/actions", batch(at, &[40])),
        (
            "serve/start",
            json!({"account":hash_text(ACCOUNT),"release":reference("Release"),"price":price,
                   "budget":budget()}),
        ),
        (
            "serve/set-price",
            json!({"account":hash_text(ACCOUNT),"price":price}),
        ),
        (
            "serve/request",
            json!({"request":reference("Request"),"quote":reference("Announcement"),
                   "unprotected":false,"budget":budget()}),
        ),
        (
            "serve/check-external",
            json!({"evidence":reference("DisputeEvidence"),"checker":ABSENT,"disclose":false}),
        ),
        (
            "serve/paid-check",
            json!({"evidence":reference("DisputeEvidence"),"payment":reference("SignedTx"),
                   "checker":ABSENT,"disclose":false,"budget":budget()}),
        ),
        ("node/relay-set", json!({"mode":1,"keys":[]})),
        (
            "node/relay-set",
            json!({"mode":2,"keys":[hash_text([7; 32])]}),
        ),
    ]
}

/// H rows next to the closed ones keep the generic guard on every client,
/// whatever the principal's scope.
fn guarded(at: &Value) -> Vec<(&'static str, Value)> {
    let action = |tag| json!({"submit":submit(at),"action":action_wire::action(tag)});
    let mut dispute = action(53);
    dispute["disclose"] = json!(true);
    vec![
        ("wallet/contract-deploy", action(40)),
        ("serve/provider-register", action(51)),
        ("serve/dispute", dispute),
    ]
}

/// CLI flags as the generated parser reads them: strings verbatim, other
/// values as JSON text.
fn flags(input: &Value) -> Vec<String> {
    input
        .as_object()
        .unwrap()
        .iter()
        .map(|(name, value)| {
            let value = value
                .as_str()
                .map_or_else(|| value.to_string(), str::to_owned);
            format!("--{}={value}", name.replace('_', "-"))
        })
        .collect()
}

fn cli(clients: &Clients<'_, '_>, operation: &str, input: &Value, exit: i32) -> Value {
    let flags = flags(input);
    let args: Vec<&str> = flags.iter().map(String::as_str).collect();
    clients.cli(operation, &args, exit)
}

fn code(reply: &Value) -> &str {
    reply["error"]["code"]
        .as_str()
        .unwrap_or_else(|| panic!("{reply}"))
}

/// An unsigned Tx whose only action is a VM call, framed under the
/// archive's authority policy.
fn vm_tx(at: &Value) -> Vec<u8> {
    let policy = AuthorityPolicy::from_table(&ParameterTable::default()).unwrap();
    let mut core = policy.transaction_version().encode_to_vec();
    u32::try_from(at["network"].as_u64().unwrap())
        .unwrap()
        .encode(&mut core);
    0u32.encode(&mut core);
    TxSender {
        participant: TxParticipant {
            account: ACCOUNT,
            lane: 0,
            nonce: 0,
            initial: None,
        },
        signer: Signer::Session { key_id: 0 },
    }
    .encode_with_caps(policy.caps, &mut core)
    .unwrap();
    1u128.encode(&mut core);
    0u128.encode(&mut core);
    500_000u64.encode(&mut core);
    25u64.encode(&mut core);
    Option::<TxParticipant>::None.encode(&mut core);
    VarU64(1).encode(&mut core);
    core.extend(URL_SAFE_NO_PAD.decode(action_wire::action(41)).unwrap());
    VarU64(0).encode(&mut core);
    core
}

/// The relay gate holds before any daemon or launch job exists.
fn relay_start(fixture: &Fixture<'_>) {
    let start = fixture.cli_json(&["node", "start", "--relay"], 3);
    assert_eq!(code(&start), "unsupported", "{start}");
    // The relay service entry takes no data root.
    let output = fixture
        .cli_command()
        .args(["--json", "relay", "start"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    let relay: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(code(&relay), "unsupported", "{relay}");
    let data = fixture.data();
    let jobs = data.join("launch-jobs");
    let policy = fixture.config().join("mcp-launch.json");
    let mut mcp = fixture.mcp();
    let relay = r#"{"relay":true}"#;
    // Without launch permission the MCP principal is denied first.
    let denied = mcp.call("nacre_node_start", relay);
    assert_eq!(code(&denied["structuredContent"]), "permission-denied");
    atomic_write(
        &policy,
        json!({"version":1,"principal":"fixture-mcp","data":data})
            .to_string()
            .as_bytes(),
    )
    .unwrap();
    let refused = mcp.call("nacre_node_start", relay);
    assert_eq!(code(&refused["structuredContent"]), "unsupported");
    assert_eq!(refused["isError"], true);
    mcp.close();
    assert!(!jobs.exists(), "a refused launch created a job");
    fs::remove_file(policy).unwrap();
}

#[test]
fn closed_profiles() {
    assert!(SCOPE.windows(2).all(|pair| pair[0] < pair[1]));
    let fixture = Fixture::new(binaries());
    assert!(
        !Path::new(fixture.cli_command().get_program())
            .with_file_name("sidecar")
            .exists(),
        "closed_profiles runs a node without a transport bundle"
    );
    fixture.grants(&["chain/head"], &["chain/head"]);
    relay_start(&fixture);

    let data = fixture.data();
    let genesis = write_node_definition(&data);
    copy_tokenizer(&data);
    let head = publish(&data, &bundle(&genesis), Stage::MainOne, 1..=2);
    let at = point(head.network, head.height, head.block_id);
    let import = fixture.root().join("import");
    fs::DirBuilder::new().mode(0o700).create(&import).unwrap();
    let tx = vm_tx(&at);
    fs::write(import.join(VM_TX), &tx).unwrap();
    atomic_write(
        &fixture.config().join("approvals.json"),
        json!({"version":1,"data":data,"import":import})
            .to_string()
            .as_bytes(),
    )
    .unwrap();
    let mut cli_grant = SCOPE.to_vec();
    cli_grant.insert(0, "chain/head");
    fixture.grants(&cli_grant, SCOPE);
    let Some((_node, endpoints)) = start(&fixture, head) else {
        println!("closed_profiles skipped the daemon: local listener bind denied");
        return;
    };
    let mut clients = Clients::new(&fixture, endpoints, SCOPE);

    // Closed rows and batches: the approved handle gets unsupported on both
    // listeners, the handle outside the scope permission-denied (checked
    // in Clients::http), and CLI --json returns the same envelope. A
    // protected row without a registered owner cannot be reviewed.
    let refusals = closed(&at);
    for (operation, input) in &refusals {
        let http = clients.http(operation, input, 409);
        assert_eq!(code(&http), "unsupported", "{operation} {input}");
        assert_eq!(cli(&clients, operation, input, 3), http, "CLI {operation}");
        let mcp = clients.tool(operation, input);
        if *operation == "wallet/contract-call" {
            assert_eq!(code(&mcp), "not-found", "review {operation}");
            assert_eq!(
                clients.tool_without_approval(operation, input),
                http,
                "MCP {operation}"
            );
        } else {
            assert_eq!(mcp, http, "MCP {operation}");
        }
    }
    // The same batch without a VM action passes the profile and reaches the
    // session check, which this node has no key for.
    let open = batch(&at, &[0, 0]);
    let session = clients.http("wallet/actions", &open, 403);
    assert_eq!(code(&session), "human-action-required");
    assert_eq!(cli(&clients, "wallet/actions", &open, 3), session);
    assert_eq!(
        clients.tool_without_approval("wallet/actions", &open),
        session
    );

    // Generic human guards: every client, both handles.
    for (operation, input) in guarded(&at) {
        let path = format!("/v1/{operation}");
        let body = input.to_string();
        for transport in [Transport::Unix, Transport::Tcp] {
            for handle in [&clients.allowed, &clients.denied] {
                let reply = clients.endpoints.post(transport, &path, handle, &body, 403);
                assert_eq!(code(&reply), "human-action-required", "{operation}");
            }
        }
        let guard = cli(&clients, operation, &input, 3);
        assert_eq!(code(&guard), "human-action-required", "CLI {operation}");
        let guard = clients.tool_without_approval(operation, &input);
        assert_eq!(code(&guard), "human-action-required", "MCP {operation}");
    }

    // Nothing above started a job for either principal.
    let none = json!({"ok":true,"data":{"items":[],"next_cursor":null}});
    assert_eq!(clients.http("jobs/list", &json!({}), 200), none);
    assert_eq!(clients.cli("jobs/list", &[], 0), none);
    assert_eq!(clients.tool("jobs/list", &json!({})), none);

    // Imported Tx bytes with a VM action fail their import job as
    // unsupported on every client and leave no object to reference.
    let input = json!({"path":VM_TX,"type":"Tx","bytes":tx.len().to_string(),
                       "digest":hash_text(h(HashContext::Tx, &tx))});
    let mut failed = Vec::new();
    for job in clients.http_jobs("jobs/import", &input) {
        failed.push(clients.http_status(&job));
    }
    let job = cli(&clients, "jobs/import", &input, 0);
    failed.push(clients.cli_status(job["data"]["job_id"].as_str().unwrap()));
    let job = clients.tool("jobs/import", &input);
    assert_eq!(job["ok"], true, "MCP import: {}", job["error"]["code"]);
    let job = job["data"]["job_id"].as_str().unwrap().to_owned();
    failed.push(clients.mcp_status(&job));
    for status in &failed {
        assert_eq!(status["data"]["state"], "failed", "{status}");
        assert_eq!(status["data"]["error"], "unsupported", "{status}");
    }
    let reference = json!({"tx":{"type":"Tx","id":input["digest"],"bytes":input["bytes"]}});
    let missing = clients.http("wallet/estimate-fee", &reference, 404);
    assert_eq!(code(&missing), "not-found", "{missing}");
    assert_eq!(cli(&clients, "wallet/estimate-fee", &reference, 3), missing);
    assert_eq!(clients.tool("wallet/estimate-fee", &reference), missing);

    // With the operations removed from both grants, CLI and MCP deny each
    // request before the profile check.
    let texts: Vec<Vec<String>> = refusals.iter().map(|(_, input)| flags(input)).collect();
    let args: Vec<Vec<&str>> = texts
        .iter()
        .map(|texts| texts.iter().map(String::as_str).collect())
        .collect();
    let denied: Vec<(&str, &[&str], Value)> = refusals
        .iter()
        .zip(&args)
        .map(|((operation, input), args)| (*operation, args.as_slice(), input.clone()))
        .collect();
    clients.refused(&denied);
}
