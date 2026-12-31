//! The operator's read allowlist for agents (spec 16, Admission and launch)
//! through the real MCP stdio tool, the scoped launcher and the local HTTP
//! path. `agent-reads.json` is read once at start.

use std::sync::Arc;

use super::*;
use crate::local::{agent_reads, agent_standing, mcp};

const PAYOUT: &str = "0101010101010101010101010101010101010101010101010101010101010101";

/// The reads the mining care prompts use, as the manual's file lists them.
const CARE: &[&str] = &[
    "node/status",
    "node/peers",
    "node/logs",
    "work/mining-status",
    "work/mining-templates",
    "wallet/earnings",
];
const DEFAULTS: &[&str] = &["chain/head", "model/info", "model/versions"];
/// Eligible reads outside the care file.
const UNLISTED: &[&str] = &[
    "node/transport",
    "work/mining-exposure",
    "chain/blocks",
    "chain/search",
    "model/selection",
    "model/skipped",
];
/// Reads and controls that no entry can cover, including the Status reply
/// under its other name.
const SENSITIVE: &[&str] = &[
    "node/start-info",
    "node/principal",
    "chain/tx",
    "chain/block",
    "wallet/balance",
    "wallet/history",
    "wallet/safety",
    "jobs/list",
    "node/peer-add",
    "node/stop",
];

fn input(operation: &str, genesis: &str) -> serde_json::Value {
    let head = json!({"head":true});
    match operation {
        "work/mining-status" | "work/mining-templates" => json!({"payout":PAYOUT}),
        "work/mining-exposure" => json!({"payout":PAYOUT,"source":head}),
        "wallet/earnings" | "wallet/history" => json!({"account":PAYOUT}),
        "wallet/balance" => json!({"account":PAYOUT,"asset":"0".repeat(64),"source":head}),
        "wallet/safety" => json!({"account":PAYOUT,"source":head}),
        "chain/search" | "chain/tx" => json!({"id":genesis}),
        "chain/blocks" | "chain/block" | "model/info" | "model/versions" => {
            json!({"source":head})
        }
        "node/peer-add" => json!({"key":PAYOUT}),
        _ => json!({}),
    }
}

/// Every operation of this module, granted to both principals. A scoped
/// handle names its operations in order.
fn operations() -> Vec<&'static str> {
    let mut operations = [CARE, DEFAULTS, UNLISTED, SENSITIVE].concat();
    operations.sort_unstable();
    operations
}

fn grant(launcher: &Launcher, at: At, mcp: &[&str]) {
    let grants = [
        ("cli", "operator", operations()),
        ("mcp", "assistant", mcp.to_vec()),
    ]
    .map(|(client, principal, operations)| {
        json!({"client":client,"principal":principal,"network":at.network,"fork":at.fork,
                "operations":operations})
    });
    private::replace(
        launcher.config(),
        "grants.json",
        json!({"version":1,"grants":grants}).to_string().as_bytes(),
    )
    .unwrap();
}

/// A daemon over the launcher's root as the start opens it: the allowlist
/// comes from `agent-reads.json` in the config root.
fn start(launcher: &Launcher, mcp: &[&str]) -> (Arc<Admission<Node>>, String) {
    let (node, lock) = open(
        launcher,
        &Options::from_fields(&object([])).unwrap(),
        &Headroom(u128::MAX),
    )
    .unwrap();
    let at = node.checked_head().unwrap();
    grant(launcher, at, mcp);
    let reads = agent_reads::read(launcher.config()).unwrap();
    let data = launcher.root(RootKind::Data).unwrap();
    let auth = Auth::start_locked(
        data,
        launcher.config().clone(),
        Net::new(at.network, at.fork).unwrap(),
        lock,
    )
    .unwrap();
    let admission = Admission::new(
        auth,
        Journal::open(data).unwrap(),
        node,
        Hosting::Standalone,
    )
    .with_reads(reads.unwrap_or_default())
    .with_standing(agent_standing::Source::config(launcher.config().clone()));
    let genesis = blake3::Hash::from_bytes(at.block_id).to_hex().to_string();
    (Arc::new(admission), genesis)
}

fn configure(launcher: &Launcher, reads: &[&str]) {
    private::replace(
        launcher.config(),
        agent_reads::CONFIG,
        json!({"version":1,"reads":reads}).to_string().as_bytes(),
    )
    .unwrap();
}

/// The reply without its live host measurements, which differ per call.
fn stable(reply: &serde_json::Value) -> serde_json::Value {
    let mut reply = reply.clone();
    if let Some(data) = reply
        .get_mut("data")
        .and_then(serde_json::Value::as_object_mut)
    {
        data.remove("resources");
    }
    reply
}

/// The scoped launcher's reply for `client`, as the CLI and the MCP server
/// send it.
async fn launched(
    admission: &Admission<Node>,
    host: &Launcher,
    client: Client,
    operation: &str,
    input: &serde_json::Value,
) -> serde_json::Value {
    let codec = OperationCodec::new(operation).unwrap();
    let body = codec
        .encode_request(&codec.decode_request(input.to_string().as_bytes()).unwrap())
        .unwrap();
    let (launcher, served) = super::harness::host_launcher(admission, host, 2);
    let operation = operation.to_owned();
    let (reply, ()) = tokio::join!(
        async move {
            let reply = launcher.request(&codec, &body, client).await;
            drop(launcher);
            reply
        },
        served
    );
    // A refusal before the request, at the attachment, keeps its envelope.
    match reply {
        Ok(response) => serde_json::from_slice(&response.into_safe_bytes().unwrap()).unwrap(),
        Err(crate::failure::Failure::DaemonReply { envelope, .. }) => {
            serde_json::from_slice(&envelope).unwrap()
        }
        Err(failure) => panic!("{operation}: {failure:?}"),
    }
}

/// The MCP stdio tool's result. Each request takes two launcher streams,
/// its attachment and the request itself. Mining status checks the active
/// policy and, if listed, reads one page of exposure.
async fn tool(
    admission: &Admission<Node>,
    host: &Launcher,
    operation: &str,
    input: &serde_json::Value,
    answered: bool,
) -> serde_json::Value {
    let name = format!("nacre_{}", operation.replace(['/', '-'], "_"));
    let streams = 2 + if answered && operation == "work/mining-status" {
        1 + 2 * usize::from(
            admission
                .agent_reads()
                .names()
                .any(|name| name == "work/mining-exposure"),
        )
    } else {
        0
    };
    let (launcher, served) = super::harness::host_launcher(admission, host, streams);
    let (result, ()) = tokio::join!(mcp::call_once(launcher, &name, input.clone()), served);
    result
}

async fn assert_tool_flags(admission: &Admission<Node>, host: &Launcher, reads: &[&str]) {
    let (launcher, served) = super::harness::host_launcher(admission, host, 1);
    let (result, ()) = tokio::join!(mcp::list_once(launcher), served);
    let tools = result["tools"].as_array().unwrap();
    let mut unattended: Vec<_> = tools
        .iter()
        .filter_map(
            |tool| match tool["_meta"]["nacre"]["approvalRequired"].as_bool() {
                Some(false) => tool["name"].as_str(),
                Some(true) => None,
                None => panic!("missing approval flag: {tool}"),
            },
        )
        .collect();
    unattended.sort_unstable();
    let mut expected: Vec<_> = [DEFAULTS, reads]
        .concat()
        .into_iter()
        .map(|name| format!("nacre_{}", name.replace(['/', '-'], "_")))
        .collect();
    expected.sort_unstable();
    assert_eq!(unattended, expected);
}

fn assert_inbox_empty(admission: &Admission<Node>) {
    admission
        .update(|auth, _| {
            assert!(auth.waiting_operations().is_empty());
            let inbox = auth.approval_inbox().unwrap();
            assert_eq!(inbox.get("items").and_then(Value::as_array).unwrap(), &[]);
            assert_eq!(inbox.get("next_cursor"), Some(&Value::Null));
        })
        .unwrap();
}

async fn cli_http(
    admission: &Admission<Node>,
    handle: &str,
    operation: &str,
    input: &serde_json::Value,
) -> serde_json::Value {
    request(
        admission,
        &format!("/v1/{operation}"),
        handle,
        input.to_string().as_bytes(),
    )
    .await
}

/// A request with `authorization` as its only credential header, written
/// as raw HTTP so that no client check runs first.
async fn unauthenticated(
    admission: &Admission<Node>,
    path: &str,
    authorization: &str,
) -> serde_json::Value {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let (mut client, server) = UnixStream::pair().unwrap();
    let peer = crate::local::auth::Peer::from_host_unix(&server).unwrap();
    let head = format!(
        "POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n\
         Accept: application/json\r\nContent-Length: 2\r\n{authorization}\
         Connection: close\r\n\r\n{{}}"
    );
    let (reply, ()) = tokio::join!(
        async move {
            client.write_all(head.as_bytes()).await.unwrap();
            let mut reply = Vec::new();
            client.read_to_end(&mut reply).await.unwrap();
            reply
        },
        connection::serve_one(admission, server, "localhost", Some(peer)),
    );
    let reply = String::from_utf8(reply).unwrap();
    let (_, body) = reply.split_once("\r\n\r\n").unwrap();
    serde_json::from_str(body).unwrap_or_else(|_| panic!("{reply}"))
}

/// MCP and the scoped launcher answer `operation` for the assistant as the
/// CLI answers the operator, without a decision.
async fn answered(
    admission: &Admission<Node>,
    host: &Launcher,
    handle: &str,
    operation: &str,
    genesis: &str,
) {
    let input = input(operation, genesis);
    let cli = cli_http(admission, handle, operation, &input).await;
    assert_ne!(
        cli["error"]["code"], "human-action-required",
        "{operation}: {cli}"
    );
    assert_ne!(
        cli["error"]["code"], "permission-denied",
        "{operation}: {cli}"
    );
    let scoped = launched(admission, host, Client::Mcp, operation, &input).await;
    assert_eq!(stable(&scoped), stable(&cli), "scoped launcher {operation}");
    let result = tool(admission, host, operation, &input, true).await;
    if CARE.contains(&operation) {
        assert_eq!(
            result["structuredContent"]["ok"], true,
            "{operation}: {result}"
        );
    }
    if operation == "node/status" {
        assert_eq!(result["structuredContent"]["data"]["genesis"], genesis);
        assert_eq!(
            result["content"][1]["text"],
            format!("Genesis: {genesis}\n")
        );
    }
    assert_eq!(
        stable(&result["structuredContent"]),
        stable(&cli),
        "MCP {operation}"
    );
}

/// MCP and the scoped launcher refuse `operation` until the person decides.
async fn refused(admission: &Admission<Node>, host: &Launcher, operation: &str, genesis: &str) {
    let input = input(operation, genesis);
    let scoped = launched(admission, host, Client::Mcp, operation, &input).await;
    assert_eq!(
        scoped["error"]["code"], "human-action-required",
        "scoped launcher {operation}: {scoped}"
    );
    let result = tool(admission, host, operation, &input, false).await;
    assert_eq!(
        result["structuredContent"]["error"]["code"], "human-action-required",
        "MCP {operation}: {result}"
    );
}

#[tokio::test]
async fn agent_reads_follow_the_start_allowlist() {
    let (_tree, launcher) = fixture();
    copy_node_catalog(launcher.data_path());
    copy_tokenizer(launcher.data_path());
    let everything = operations();

    // Nothing configured: only the default three answer unattended.
    let (admission, genesis) = start(&launcher, &everything);
    let handle = super::harness::attach(&admission, &launcher, &everything).await;
    assert_tool_flags(&admission, &launcher, &[]).await;
    for operation in DEFAULTS {
        answered(&admission, &launcher, &handle, operation, &genesis).await;
    }
    for operation in [CARE, UNLISTED, SENSITIVE].concat() {
        refused(&admission, &launcher, operation, &genesis).await;
    }
    drop(admission);

    // The mining care file: each listed read answers without a decision.
    configure(&launcher, CARE);
    let (admission, genesis) = start(&launcher, &everything);
    let handle = super::harness::attach(&admission, &launcher, &everything).await;
    assert_tool_flags(&admission, &launcher, CARE).await;
    for operation in CARE {
        answered(&admission, &launcher, &handle, operation, &genesis).await;
    }
    let calls: Vec<_> = CARE
        .iter()
        .chain(CARE)
        .map(|operation| {
            (
                format!("nacre_{}", operation.replace(['/', '-'], "_")),
                input(operation, &genesis),
            )
        })
        .collect();
    // The second pass reuses diagnostic handles. Each pass also checks the
    // active policy after mining status.
    let reused = CARE
        .iter()
        .filter(|operation| crate::local::diagnostic::tracks(operation))
        .count();
    let streams = 2 * calls.len() - reused + 2;
    let (scoped, served) = super::harness::host_launcher(&admission, &launcher, streams);
    let (replies, ()) = tokio::join!(
        mcp::call_tools(
            scoped,
            calls
                .iter()
                .map(|(name, input)| (name.as_str(), input.clone())),
        ),
        served
    );
    for reply in replies {
        assert_eq!(reply["structuredContent"]["ok"], true, "{reply}");
    }
    assert_inbox_empty(&admission);

    // A companion based on a previous daemon's policy can reach a daemon
    // where it is disabled. The refusal must leave the inbox empty.
    let codec = OperationCodec::new("work/mining-exposure").unwrap();
    let body = input(codec.operation().name, &genesis).to_string();
    let (scoped, served) = super::harness::host_launcher(&admission, &launcher, 2);
    let (response, ()) = tokio::join!(
        scoped.request_mcp_with_header(
            &codec,
            body.as_bytes(),
            crate::local::auth::decision::Header::Unattended
        ),
        served
    );
    let reply: serde_json::Value =
        serde_json::from_slice(&response.unwrap().into_safe_bytes().unwrap()).unwrap();
    assert_eq!(reply["error"]["code"], "human-action-required");
    assert_inbox_empty(&admission);

    // An eligible read the file leaves out, another name of a listed read
    // and every sensitive operation still need the person.
    for operation in [UNLISTED, SENSITIVE].concat() {
        refused(&admission, &launcher, operation, &genesis).await;
    }
    // The node read the file at start. A changed file takes effect only at
    // the next start.
    let unlisted_status: Vec<_> = [CARE, UNLISTED]
        .concat()
        .into_iter()
        .filter(|operation| *operation != "node/status")
        .collect();
    configure(&launcher, &unlisted_status);
    assert_tool_flags(&admission, &launcher, CARE).await;
    answered(&admission, &launcher, &handle, "node/status", &genesis).await;
    refused(&admission, &launcher, "chain/search", &genesis).await;

    // An entry needs an authenticated request whose grant names the read.
    let at = admission
        .update(|_, node| node.checked_head().unwrap())
        .unwrap();
    grant(&launcher, at, &["chain/head"]);
    for operation in ["node/status", "node/logs"] {
        let input = input(operation, &genesis);
        let scoped = launched(&admission, &launcher, Client::Mcp, operation, &input).await;
        assert_eq!(scoped["error"]["code"], "permission-denied", "{scoped}");
        let result = tool(&admission, &launcher, operation, &input, false).await;
        assert_eq!(
            result["structuredContent"]["error"]["code"], "permission-denied",
            "{result}"
        );
        let path = format!("/v1/{operation}");
        let unknown = "A".repeat(43);
        for authorization in [
            String::new(),
            "Authorization: Bearer not-a-handle\r\n".to_owned(),
            format!("Authorization: Bearer {unknown}\r\n"),
        ] {
            let reply = unauthenticated(&admission, &path, &authorization).await;
            assert_eq!(reply["ok"], false, "{authorization}: {reply}");
            assert!(reply.get("data").is_none(), "{reply}");
            assert_ne!(reply["error"]["code"], "human-action-required", "{reply}");
        }
        let reply = request(&admission, &path, &unknown, b"{}").await;
        assert_eq!(reply["error"]["code"], "unauthenticated", "{reply}");
    }
    drop(admission);

    // The next start reads the changed file: the rest of the eligible set.
    let (admission, genesis) = start(&launcher, &everything);
    let handle = super::harness::attach(&admission, &launcher, &everything).await;
    assert_tool_flags(&admission, &launcher, &unlisted_status).await;
    refused(&admission, &launcher, "node/status", &genesis).await;
    for operation in [&unlisted_status[..], DEFAULTS].concat() {
        answered(&admission, &launcher, &handle, operation, &genesis).await;
    }
    for operation in SENSITIVE {
        refused(&admission, &launcher, operation, &genesis).await;
    }
}

#[test]
fn an_ineligible_or_malformed_allowlist_refuses_the_start() {
    let (_tree, launcher) = fixture();
    for (contents, message) in [
        (
            json!({"version":1,"reads":["node/status","wallet/send"]}).to_string(),
            "The agent read allowlist names an operation that agents cannot read without \
             approval.",
        ),
        (
            json!({"version":1,"reads":["node/start-info"]}).to_string(),
            "The agent read allowlist names an operation that agents cannot read without \
             approval.",
        ),
        (
            json!({"version":1,"reads":["no/such-read"]}).to_string(),
            "The agent read allowlist names an operation that agents cannot read without \
             approval.",
        ),
        (
            json!({"version":1,"reads":["node/status","node/status"]}).to_string(),
            "The agent read allowlist is invalid.",
        ),
        (
            json!({"version":2,"reads":[]}).to_string(),
            "The agent read allowlist is invalid.",
        ),
        ("{".to_owned(), "The agent read allowlist is invalid."),
    ] {
        private::replace(launcher.config(), agent_reads::CONFIG, contents.as_bytes()).unwrap();
        let failure = crate::local::daemon::run_foreground(
            &launcher,
            Options::from_fields(&object([])).unwrap(),
            true,
            None,
            None,
            Default::default(),
            None,
            || panic!("the start must refuse before it reports ready"),
        )
        .unwrap_err();
        let (exit, code, text, _) = failure.details();
        assert_eq!(
            (exit, code, text),
            (3, Code::InvalidArgument, message),
            "{contents}"
        );
    }
    private::remove(launcher.config(), agent_reads::CONFIG).unwrap();
    for (contents, message) in [
        (
            json!({"version":1,"grants":[{"principal":"t","client":"mcp","rows":["wallet/send"]}]})
                .to_string(),
            "The standing agent consent names a row that always needs a decision.",
        ),
        ("{".to_owned(), "The standing agent consent is invalid."),
    ] {
        private::replace(
            launcher.config(),
            agent_standing::CONFIG,
            contents.as_bytes(),
        )
        .unwrap();
        let failure = crate::local::daemon::run_foreground(
            &launcher,
            Options::from_fields(&object([])).unwrap(),
            true,
            None,
            None,
            Default::default(),
            None,
            || panic!("the start must refuse before it reports ready"),
        )
        .unwrap_err();
        let (exit, code, text, _) = failure.details();
        assert_eq!(
            (exit, code, text),
            (3, Code::InvalidArgument, message),
            "{contents}"
        );
    }
}

/// The person's standing consent stands in for the one-use decision for the
/// named principal, client and rows only, and a changed file applies without
/// a restart. Every later check still runs: here the missing import answers.
#[tokio::test]
async fn standing_consent_replaces_the_decision_for_named_rows_only() {
    let (_tree, launcher) = fixture();
    copy_node_catalog(launcher.data_path());
    copy_tokenizer(launcher.data_path());
    let rows = ["jobs/import", "node/status", "work/commit-prepare"];
    let (admission, _) = start(&launcher, &rows);
    let import =
        json!({"path":"missing.nbe","type":"EditPayload","bytes":"1","digest":"0".repeat(64)});
    let code = |reply: &serde_json::Value| reply["error"]["code"].as_str().unwrap_or("").to_owned();
    let asked = launched(&admission, &launcher, Client::Mcp, "jobs/import", &import).await;
    assert_eq!(code(&asked), "human-action-required", "{asked}");

    let consent = |principal: &str, client: &str, until: Option<u64>| {
        let mut grant = json!({"principal":principal,"client":client,"rows":["jobs/import"]});
        if let Some(until) = until {
            grant["until_ms"] = until.to_string().into();
        }
        private::replace(
            launcher.config(),
            agent_standing::CONFIG,
            json!({"version":1,"grants":[grant]}).to_string().as_bytes(),
        )
        .unwrap();
    };
    // Another principal, another client or a past expiry still asks.
    for (principal, client, until) in [
        ("operator", "mcp", None),
        ("assistant", "dashboard", None),
        ("assistant", "mcp", Some(1)),
    ] {
        consent(principal, client, until);
        let reply = launched(&admission, &launcher, Client::Mcp, "jobs/import", &import).await;
        assert_eq!(
            code(&reply),
            "human-action-required",
            "{principal} {client}: {reply}"
        );
    }

    // The written consent applies to the running node without a restart.
    consent("assistant", "mcp", Some(4_102_444_800_000));
    let reply = launched(&admission, &launcher, Client::Mcp, "jobs/import", &import).await;
    assert_eq!(reply["ok"], false, "{reply}");
    assert_ne!(code(&reply), "human-action-required", "{reply}");
    // A row the consent does not list still needs its decision.
    let prepare = json!({"payload":{"type":"EditPayload","id":"0".repeat(64),"bytes":"1"}});
    let reply = launched(
        &admission,
        &launcher,
        Client::Mcp,
        "work/commit-prepare",
        &prepare,
    )
    .await;
    assert_eq!(code(&reply), "human-action-required", "{reply}");

    // A file that stops parsing grants nothing until it is fixed.
    private::replace(launcher.config(), agent_standing::CONFIG, b"{").unwrap();
    let reply = launched(&admission, &launcher, Client::Mcp, "jobs/import", &import).await;
    assert_eq!(code(&reply), "human-action-required", "{reply}");
}
